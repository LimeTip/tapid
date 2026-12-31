use super::{emit, envelope};
use crate::application::{audit::AuditReport, outcome::OperationOutcome};
use serde_json::json;
use std::{path::Path, process::ExitCode};

pub(crate) fn audit(project: &Path, report: Result<AuditReport, &'static str>) -> ExitCode {
    let (result, status) = audit_value(project, &report);
    emit(result, status)
}

pub(crate) fn audit_value(
    project: &Path,
    report: &Result<AuditReport, &'static str>,
) -> (serde_json::Value, u8) {
    let changes = OperationOutcome::unchanged(project);
    let mut result = envelope(
        "audit",
        if report.is_ok() { "partial" } else { "failure" },
        Some(&changes),
    );
    result["data"] = json!({
        "assessment": "not_checked", "provider": "unavailable", "live_requests": 0,
        "coverage": { "complete": false, "advisory": "not_checked", "reported_malware": "not_checked", "artifact": "not_checked" },
        "findings": [], "checked_at": null, "freshness": "not_checked",
    });
    let mut status = 3;
    match report {
        Ok(report) => {
            result["data"]["threshold"] = json!(match report.threshold {
                tapid_policy::AuditThreshold::Any => "any",
                tapid_policy::AuditThreshold::Low => "low",
                tapid_policy::AuditThreshold::Moderate => "moderate",
                tapid_policy::AuditThreshold::High => "high",
                tapid_policy::AuditThreshold::Critical => "critical",
            });
            status = report.outcome.exit_code();
            result["outcome"] = json!(if status == 3 { "partial" } else { "success" });
            if !report.failures.is_empty() {
                result["data"]["live_requests"] = serde_json::Value::Null;
            }
            if !report.evidence.is_empty() {
                result["data"]["assessment"] = json!(match report.outcome {
                    tapid_policy::AuditOutcome::BelowThreshold
                        if report.evidence.iter().all(|e| e.result.findings.is_empty()) =>
                        "no_known_findings",
                    tapid_policy::AuditOutcome::BelowThreshold => "below_threshold",
                    tapid_policy::AuditOutcome::Findings => "findings",
                    tapid_policy::AuditOutcome::Incomplete => "incomplete",
                });
                result["data"]["provider"] = json!("verified_evidence");
                result["data"]["live_requests"] = serde_json::Value::Null;
                result["data"]["coverage"]["complete"] = json!(status != 3);
                result["data"]["evidence"] = json!(
                    report
                        .evidence
                        .iter()
                        .take(100)
                        .map(|e| json!({"key":e.key,"development_only":report.is_development_only(&e.key),"result":e.result,"paths":e.paths,"paths_truncated":e.paths_truncated}))
                        .collect::<Vec<_>>()
                );
                // Findings retain the exact signed request, issuer, revision,
                // check time, expiry and status rather than flattening contexts.
                result["data"]["findings"] = json!(report.evidence.iter().flat_map(|e| e.result.findings.iter().map(move |f| json!({"key":e.key,"development_only":report.is_development_only(&e.key),"subject":e.result.request.subject,"report":f}))).take(100).collect::<Vec<_>>());
                result["data"]["coverage"]["advisory"] =
                    json!(if status == 3 { "incomplete" } else { "checked" });
                result["data"]["coverage"]["reported_malware"] =
                    result["data"]["coverage"]["advisory"].clone();
                result["data"]["freshness"] = json!("per_evidence");
            }
            if let Some(osv) = &report.osv {
                osv_data(&mut result["data"], report, osv, status);
            }
            result["data"]["failures"] =
                json!(report.failures.iter().take(100).collect::<Vec<_>>());
            result["data"]["not_checked"] = json!(report.not_checked);
            result["data"]["ignored_development_findings"] = json!(
                report
                    .findings()
                    .filter(|(key, finding)| report.is_ignored(key, finding))
                    .count()
            );
            let mut truncated = Vec::new();
            if report.failures.len() > 100 {
                truncated.push("/data/failures".to_owned());
            }
            if let Some(osv) = &report.osv {
                if osv.findings.len() > 100 {
                    truncated.push("/data/findings".to_owned());
                }
                if osv.unsupported.len() > 100 {
                    truncated.push("/data/coverage/unsupported".to_owned());
                }
                if osv.limitations.len() > 100 {
                    truncated.push("/data/coverage/limitations".to_owned());
                }
            }
            if report.evidence.len() > 100 {
                truncated.push("/data/evidence".to_owned());
            }
            if report
                .evidence
                .iter()
                .map(|e| e.result.findings.len())
                .sum::<usize>()
                > 100
            {
                truncated.push("/data/findings".to_owned());
            }
            super::status_text(&mut result["data"], "/data", &mut truncated);
            if !truncated.is_empty() {
                status = 3;
                result["outcome"] = json!("partial");
                result["data"]["coverage"]["complete"] = json!(false);
            }
            // Example paths explain a finding; a shortened list hides no finding.
            if report
                .osv
                .iter()
                .any(|osv| osv.findings.iter().any(|f| f.paths_truncated))
            {
                truncated.push("/data/findings/paths".to_owned());
            }
            if report.evidence.iter().any(|e| e.paths_truncated) {
                truncated.push("/data/evidence/paths".to_owned());
            }
            truncated.sort_unstable();
            truncated.dedup();
            if !truncated.is_empty() {
                result["truncated_fields"] = json!(truncated);
            }
            result["data"]["lock_format"] = json!(report.format);
            result["data"]["recorded_subjects"] = json!(report.recorded_subjects);
            result["data"]["reachable_subjects"] = json!(report.reachable_subjects);
            result["data"]["graph_coverage"] = json!({
                "roots_recorded": report.roots_recorded,
                "unresolved_peers": report.unresolved_peers,
                "requestable_occurrences": report.requestable_occurrences,
                "excluded_occurrences": report.excluded_occurrences,
            });
        }
        Err(code) => result["errors"] = json!([{ "code": code }]),
    }
    super::add_error_messages(&mut result);
    (result, status)
}

/// Unsigned OSV snapshot results (ADR 0014). Never labelled verified evidence.
fn osv_data(
    data: &mut serde_json::Value,
    report: &AuditReport,
    osv: &crate::application::audit::OsvAudit,
    status: u8,
) {
    data["assessment"] = json!(match report.outcome {
        tapid_policy::AuditOutcome::BelowThreshold if osv.findings.is_empty() =>
            "no_known_findings",
        tapid_policy::AuditOutcome::BelowThreshold => "below_threshold",
        tapid_policy::AuditOutcome::Findings => "findings",
        tapid_policy::AuditOutcome::Incomplete => "incomplete",
    });
    let source = if osv.online {
        "osv_online"
    } else {
        "osv_snapshot"
    };
    data["provider"] = json!(source);
    data["authenticated"] = json!(false);
    // Online mode batches and fetches records; the exact count is not a contract.
    data["live_requests"] = if osv.online { json!(null) } else { json!(0) };
    data["checked_at"] = json!(osv.checked_at);
    data["freshness"] = json!(if osv.stale {
        "stale"
    } else {
        "within_snapshot"
    });
    data["advisory_source"] = json!({
        "kind": if osv.online { "osv_api" } else { "osv" },
        "digest": osv.digest,
        "records": osv.records,
        "newest_modified": osv.newest_modified,
        "stale": osv.stale,
    });
    let complete = status != 3;
    let checked = if complete { "checked" } else { "incomplete" };
    data["coverage"] = json!({
        "complete": complete,
        "advisory": checked,
        "reported_malware": checked,
        "artifact": "not_checked",
        "checked_packages": osv.checked,
        "unsupported": osv.unsupported.iter().take(100).collect::<Vec<_>>(),
        "limitations": osv.limitations.iter().take(100).collect::<Vec<_>>(),
    });
    data["findings"] = json!(
        osv.findings
            .iter()
            .take(100)
            .map(|f| json!({
                "key": f.key,
                "source": source,
                "subject": {
                    "package": { "registry": f.registry, "name": f.name, "version": f.version },
                    "requestedNames": f.requested_names,
                },
                "report": f.report,
                "development_only": report.is_development_only(&f.key),
                "shared_fix": f.shared_fix,
                "paths": f.paths,
                "paths_truncated": f.paths_truncated,
            }))
            .collect::<Vec<_>>()
    );
}
