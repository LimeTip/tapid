use super::*;
use crate::application::check::{CheckError, CheckReport};
use std::path::Path;

/// Findings from readable lockfiles stay in `data` even when another lockfile failed.
pub(crate) fn check(
    root: &Path,
    result: &Result<CheckReport, CheckError>,
    fail_on_blocked: bool,
) -> ExitCode {
    let outcome = OperationOutcome::unchanged(root);
    let mut envelope = envelope("check", "success", Some(&outcome));
    let codes = match result {
        Ok(report) => {
            envelope["data"] = data(report);
            report.errors().map(CheckError::code).collect::<Vec<_>>()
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
    let blocked = result.as_ref().is_ok_and(|report| report.blocked() > 0);
    emit(
        envelope,
        u8::from(!codes.is_empty() || (fail_on_blocked && blocked)),
    )
}

fn data(report: &CheckReport) -> Value {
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
                    "blocked": findings.blocked.iter().map(|package| json!({
                        "package": package.name.to_string(),
                        "version": package.version,
                        "reasons": ["INSTALL_SCRIPT"],
                    })).collect::<Vec<_>>(),
                }),
                Err(error) => json!({"path": path, "status": "failed", "error": error.code()}),
            }
        })
        .collect::<Vec<_>>();
    json!({
        "lockfiles": lockfiles,
        "blocked": report.blocked(),
        "rules": {
            "install_scripts": "evaluated",
            "release_age": "not_evaluated",
            "provenance": "not_evaluated",
            "advisories": "not_evaluated",
        },
    })
}
