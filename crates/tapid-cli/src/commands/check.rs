use crate::application::check::{
    CheckReport, Excuse, LockfileFindings, Lookups, NotChecked, RuleStatus,
};
use crate::output::json::text;
use clap::Args as ClapArgs;
use std::{path::PathBuf, process::ExitCode};
use tapid_lockfile::NpmLockedPackage;
use tapid_policy::{check::REASON_INSTALL_SCRIPT, provenance, release_age};
use tapid_protocol::ReportClassification;

#[derive(Debug, ClapArgs)]
pub(crate) struct Args {
    /// Folder to search for npm lockfiles, including its subfolders.
    #[arg(default_value = ".", value_name = "PATH")]
    path: PathBuf,
    /// Also check release age, lost provenance and known vulnerabilities. Sends the names
    /// of packages locked from registry.npmjs.org to that registry, and their names and
    /// versions to api.osv.dev. Packages from other sources are not sent. Without this
    /// flag, nothing is sent.
    #[arg(long)]
    online: bool,
    /// Exit 1 when any package would be blocked, has a known vulnerability, or could not
    /// be checked although it comes from the public npm registry, to stop a CI job. Exceptions
    /// under [[check.exceptions]] in PATH/tapid.toml excuse reviewed findings until a date.
    #[arg(long)]
    fail_on_findings: bool,
}

/// Render the check; a lockfile or lookup that failed always fails the command.
pub(crate) fn run(args: Args, json: bool) -> ExitCode {
    if args.online && !json {
        eprintln!("Looking up public npm packages at registry.npmjs.org and api.osv.dev.");
    }
    // Shown in human output only; JSON carries the code.
    let mut registry_error = None;
    let result = crate::application::check::inspect(
        &args.path,
        args.online.then_some(Lookups {
            registry: &mut |packages| {
                crate::online::check_public_npm(packages).map_err(|error| {
                    let code = error.kind.code();
                    registry_error = Some(error);
                    code
                })
            },
            advisories: &mut crate::application::audit::query_osv,
        }),
    );
    if json {
        return crate::output::json::check(&args.path, &result, args.fail_on_findings);
    }
    let report = match result {
        Ok(report) => report,
        Err(error) => {
            eprintln!("error: {}", text(error).0);
            return ExitCode::from(1);
        }
    };
    for lockfile in &report.lockfiles {
        let path = text(lockfile.display_path()).0;
        match &lockfile.result {
            Ok(findings) => print_findings(&path, findings, &report),
            Err(error) => eprintln!("error: {path}: {}", text(error).0),
        }
    }
    if let Some(error) = registry_error {
        eprintln!(
            "error: release age and provenance were not checked: {}",
            text(error).0
        );
    }
    if let Some(code) = report
        .online
        .as_ref()
        .and_then(|online| online.advisory_error)
    {
        eprintln!("error: known vulnerabilities were not checked: {code}");
    }
    print_scope(&report);
    let failed = !report.error_codes().is_empty();
    ExitCode::from(u8::from(
        failed || (args.fail_on_findings && report.needs_attention()),
    ))
}

fn print_findings(path: &str, findings: &LockfileFindings, report: &CheckReport) {
    let packages = match findings.packages {
        1 => "1 package".to_owned(),
        count => format!("{count} packages"),
    };
    let blocked = findings.blocked.len();
    let mut summary = format!("{path}: {packages}, {blocked} blocked");
    if report.advisories() != RuleStatus::NotEvaluated {
        let vulnerable = findings.vulnerable.len();
        summary.push_str(&format!(", {vulnerable} with known vulnerabilities"));
    }
    if !findings.not_checked.is_empty() {
        let gaps = findings.not_checked.len();
        summary.push_str(&format!(", {gaps} not fully checked"));
    }
    println!("{summary}");
    for blocked in &findings.blocked {
        let reasons = blocked
            .reasons
            .iter()
            .map(|(reason, excuse)| format!("{}{}", describe_reason(reason), note(excuse)))
            .collect::<Vec<_>>()
            .join("; ");
        println!("  - {}: {reasons}", identity(&blocked.package));
    }
    for vulnerable in &findings.vulnerable {
        for (advisory, excuse) in &vulnerable.advisories {
            let kind = match advisory.classification {
                ReportClassification::ReportedMalware => "reported malware",
                ReportClassification::Advisory => "known vulnerability",
            };
            let fixes = advisory
                .fixes
                .iter()
                .map(|fix| fix.version.as_str())
                .collect::<Vec<_>>()
                .join(", ");
            println!(
                "  - {}: {kind} {}, severity {}, fixed in {}{}",
                identity(&vulnerable.package),
                text(&advisory.id).0,
                text(advisory.severity.as_deref().unwrap_or("unknown")).0,
                if fixes.is_empty() {
                    "no listed version".to_owned()
                } else {
                    text(fixes).0
                },
                note(excuse)
            );
        }
    }
    for (package, reason) in &findings.not_checked {
        let reason = match reason {
            NotChecked::OtherSource => "not recorded as coming from registry.npmjs.org",
            NotChecked::VersionNotFound => "version not found on registry.npmjs.org",
            NotChecked::PublicationTimeUnknown => "publication time unknown",
            NotChecked::SecurityFixUnknown => {
                "OSV could not say whether this is a security fix that need not wait"
            }
            NotChecked::AdvisoryUnsupported => "an advisory could not be evaluated",
        };
        println!("  - {}: not fully checked, {reason}", identity(package));
    }
}

fn note(excuse: &Excuse) -> String {
    match excuse {
        Excuse::None => String::new(),
        Excuse::Excepted(reason) => format!(" (excepted: {})", text(reason).0),
        Excuse::Expired => " (its exception has expired)".to_owned(),
    }
}

fn identity(package: &NpmLockedPackage) -> String {
    let version = package.version.as_deref().unwrap_or("unknown version");
    format!("{}@{version}", package.name)
}

fn describe_reason(reason: &str) -> &str {
    match reason {
        REASON_INSTALL_SCRIPT => "install script",
        release_age::REASON_COOLDOWN => "published less than 24 hours ago",
        release_age::REASON_TIMES_UNAVAILABLE => "publication times could not be fetched",
        provenance::REASON_DOWNGRADE => {
            "published in the last 30 days without the provenance earlier versions had"
        }
        other => other,
    }
}

fn print_scope(report: &CheckReport) {
    if report.blocked() > 0 {
        println!(
            "Blocked means Tapid's default rules would not run the script or select the version in a new install."
        );
    }
    let mut missing = Vec::new();
    if report.registry_rules() == RuleStatus::NotEvaluated {
        missing.extend(["release age", "lost provenance"]);
    }
    if report.advisories() == RuleStatus::NotEvaluated {
        missing.push("known vulnerabilities");
    }
    match (&report.online, missing.is_empty()) {
        (None, _) => println!(
            "Only install scripts were checked. Not checked: {}. Add --online to check them. Zero blocked does not mean safe.",
            missing.join(", ")
        ),
        (Some(_), false) => println!(
            "Not checked: {}. Zero findings does not mean safe.",
            missing.join(", ")
        ),
        (Some(_), true) => println!(
            "Checked install scripts, release age, lost provenance and known vulnerabilities{}. Package contents were not inspected. Zero findings does not mean safe.",
            if report.registry_rules() == RuleStatus::Incomplete
                || report.advisories() == RuleStatus::Incomplete
            {
                ", except for the packages listed as not fully checked"
            } else {
                ""
            }
        ),
    }
}
