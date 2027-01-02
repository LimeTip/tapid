use super::*;
use crate::application::check::{CheckError, CheckReport, RuleStatus};
use std::path::Path;

/// Findings from readable lockfiles stay in `data` even when another lockfile failed.
pub(crate) fn check(
    root: &Path,
    result: &Result<CheckReport, CheckError>,
    fail_on_findings: bool,
) -> ExitCode {
    let outcome = OperationOutcome::unchanged(root);
    let mut envelope = envelope("check", "success", Some(&outcome));
    let codes = match result {
        Ok(report) => {
            envelope["data"] = data(report);
            report.error_codes()
        }
        Err(error) => vec![error.code()],
    };
    if !codes.is_empty() {
        envelope["outcome"] = json!("failure");
        envelope["retry"] = json!("after_correction");
        envelope["errors"] = codes
            .iter()
            .map(|code| json!({"code":code,"phase":"operation"}))
            .collect();
    }
    let mut truncated: Vec<String> =
        serde_json::from_value(envelope["truncated_fields"].take()).expect("pointers are strings");
    status_text(&mut envelope["data"], "/data", &mut truncated);
    truncated.sort_unstable();
    envelope["truncated_fields"] = json!(truncated);
    let stop = fail_on_findings && result.as_ref().is_ok_and(CheckReport::needs_attention);
    emit(envelope, u8::from(!codes.is_empty() || stop))
}

fn data(report: &CheckReport) -> Value {
    let online = report.online.is_some();
    // Null, not empty or zero, when nobody looked.
    let advisories = report.advisories() != RuleStatus::NotEvaluated;
    let lockfiles = report
        .lockfiles
        .iter()
        .map(|lockfile| {
            let path = lockfile.display_path();
            match &lockfile.result {
                Ok(findings) => json!({
                    "path": path,
                    "status": "checked",
                    "packages": findings.packages,
                    "blocked": findings.blocked.iter().map(|blocked| json!({
                        "package": blocked.package.name.to_string(),
                        "version": blocked.package.version,
                        "reasons": blocked.reasons.iter().map(|(reason, _)| reason).collect::<Vec<_>>(),
                        "excepted": blocked.reasons.iter()
                            .filter(|(_, excuse)| excuse.excepted())
                            .map(|(reason, _)| reason)
                            .collect::<Vec<_>>(),
                    })).collect::<Vec<_>>(),
                    "vulnerable": advisories.then(|| findings.vulnerable.iter().map(|vulnerable| json!({
                        "package": vulnerable.package.name.to_string(),
                        "version": vulnerable.package.version,
                        "advisories": vulnerable.advisories.iter().map(|(advisory, excuse)| json!({
                            "id": advisory.id,
                            "classification": advisory.classification,
                            "severity": advisory.severity,
                            "summary": advisory.summary,
                            "fixed_versions": advisory.fixes.iter().map(|fix| &fix.version).collect::<Vec<_>>(),
                            "excepted": excuse.excepted(),
                        })).collect::<Vec<_>>(),
                    })).collect::<Vec<_>>()),
                    "not_checked": online.then(|| findings.not_checked.iter().map(|(package, reason)| json!({
                        "package": package.name.to_string(),
                        "version": package.version,
                        "reason": reason.code(),
                    })).collect::<Vec<_>>()),
                }),
                Err(error) => json!({"path": path, "status": "failed", "error": error.code()}),
            }
        })
        .collect::<Vec<_>>();
    json!({
        "lockfiles": lockfiles,
        "blocked": report.blocked(),
        "vulnerable": advisories.then(|| report.vulnerable()),
        "excepted": report.excepted(),
        "rules": {
            "install_scripts": "evaluated",
            "release_age": status(report.registry_rules()),
            "provenance": status(report.registry_rules()),
            "advisories": status(report.advisories()),
        },
    })
}

fn status(status: RuleStatus) -> &'static str {
    match status {
        RuleStatus::Evaluated => "evaluated",
        RuleStatus::Incomplete => "incomplete",
        RuleStatus::NotEvaluated => "not_evaluated",
    }
}
