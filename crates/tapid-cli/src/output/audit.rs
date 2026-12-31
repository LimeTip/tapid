//! Human audit findings: one entry per installed package instead of one per report.
use crate::application::audit::{AuditReport, OsvAudit, OsvFinding};
use std::{cmp::Reverse, collections::BTreeMap};
use tapid_protocol::{ReportClassification, ReportState};

/// Packages printed before the display is cut.
const MAX_PACKAGES: usize = 100;
const PATH_LABEL: &str = "  Path: ";

/// Lines for the findings that fail the audit, then counts of the rest. The flag is
/// false when a display limit hid findings.
pub(crate) fn osv_findings(report: &AuditReport, osv: &OsvAudit) -> (Vec<String>, bool) {
    let mut packages = BTreeMap::<&str, Vec<&OsvFinding>>::new();
    let (mut ignored, mut below, mut withdrawn) = (0, 0, 0);
    for finding in &osv.findings {
        if finding.report.state == ReportState::Withdrawn {
            withdrawn += 1;
        } else if report.is_ignored(&finding.key, &finding.report) {
            ignored += 1;
        } else if !report.threshold.matches(&finding.report) {
            below += 1;
        } else {
            packages.entry(&finding.key).or_default().push(finding);
        }
    }
    let mut packages = packages.into_values().collect::<Vec<_>>();
    for findings in &mut packages {
        findings.sort_by_key(|finding| (Reverse(rank(finding)), &finding.report.id));
    }
    packages.sort_by_key(|findings| {
        let first = findings[0];
        (
            !is_malware(first),
            report.is_development_only(&first.key) == Some(true),
            Reverse(rank(first)),
            &first.name,
            &first.version,
        )
    });

    let mut lines = Vec::new();
    let mut complete = packages.len() <= MAX_PACKAGES;
    for findings in packages.iter().take(MAX_PACKAGES) {
        for line in package_lines(report, findings) {
            let (line, shortened) = super::json::text(line);
            // A path is only an example. Anything else may name a finding.
            complete &= !shortened || line.starts_with(PATH_LABEL);
            lines.push(line);
        }
    }
    if packages.len() > MAX_PACKAGES {
        lines.push(format!(
            "Findings display truncated at {MAX_PACKAGES} of {} packages",
            packages.len()
        ));
    }
    for (label, number) in [
        ("Below the threshold", below),
        ("Ignored in development-only packages", ignored),
        ("Withdrawn", withdrawn),
    ] {
        if number > 0 {
            lines.push(format!(
                "{label}: {}",
                count(number, "advisory", "advisories")
            ));
        }
    }
    (lines, complete)
}

fn package_lines(report: &AuditReport, findings: &[&OsvFinding]) -> Vec<String> {
    let first = findings[0];
    let malware = is_malware(first);
    let mut headline = format!(
        "{}: {}@{}, {}",
        if malware { "MALWARE" } else { severity(first) },
        first.name,
        first.version,
        if malware {
            count(findings.len(), "report", "reports")
        } else {
            count(findings.len(), "advisory", "advisories")
        },
    );
    match report.is_development_only(&first.key) {
        Some(true) => headline.push_str(", development only"),
        Some(false) => headline.push_str(", used by the app"),
        None => {}
    }
    if !malware {
        match &first.shared_fix {
            Some(version) => headline.push_str(&format!(". Fixed in {version}")),
            None => headline.push_str(". No listed version fixes everything"),
        }
    }
    let mut lines = vec![headline];
    if let Some(path) = first.paths.first() {
        let path = path
            .steps
            .iter()
            .map(|step| step.via.as_deref().unwrap_or(&step.key))
            .collect::<Vec<_>>()
            .join(" -> ");
        lines.push(format!("{PATH_LABEL}{path}"));
    }
    let reports = findings
        .iter()
        .map(|finding| format!("{} ({})", finding.report.id, severity(finding)))
        .collect::<Vec<_>>()
        .join(", ");
    lines.push(format!("  {reports}"));
    lines
}

fn is_malware(finding: &OsvFinding) -> bool {
    finding.report.classification == ReportClassification::ReportedMalware
}

fn severity(finding: &OsvFinding) -> &str {
    finding
        .report
        .severity
        .as_deref()
        .unwrap_or("unknown severity")
}

/// Unknown severities sort with the highest, as they always meet the threshold.
fn rank(finding: &OsvFinding) -> (bool, u8) {
    let severity = match finding.report.severity.as_deref() {
        Some("low") => 1,
        Some("moderate") => 2,
        Some("high") => 3,
        _ => 4,
    };
    (is_malware(finding), severity)
}

fn count(number: usize, one: &str, many: &str) -> String {
    format!("{number} {}", if number == 1 { one } else { many })
}
