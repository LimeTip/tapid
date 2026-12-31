pub(crate) mod audit;
pub(crate) mod install;
pub(crate) mod json;
pub(crate) mod preview;
pub(crate) mod sbom;

use std::process::ExitCode;

/// Convert a child status to the process status used by the CLI.
///
/// Windows needs to preserve the complete status. Unix exposes the low byte
/// through its normal process-status interface.
#[cfg(windows)]
pub(crate) fn child_exit_code(code: i32) -> ExitCode {
    std::process::exit(code);
}

#[cfg(not(windows))]
pub(crate) fn child_exit_code(code: i32) -> ExitCode {
    ExitCode::from(code as u8)
}

pub(crate) fn report_warnings(warnings: &[crate::application::outcome::Warning]) {
    for warning in warnings {
        eprintln!("warning: {warning}");
    }
}

pub(crate) fn report_failure(failure: &crate::application::outcome::OperationFailure) {
    use crate::application::outcome::{ChangeState, RetryAdvice};
    report_warnings(&failure.outcome.warnings);
    eprintln!("error: {failure}");
    // Never suggest repeating a committed operation or bypassing recovery.
    if failure.retry == RetryAdvice::AfterCorrection {
        report_next_step(&failure.error, &failure.outcome.project_dir);
    }
    eprintln!("diagnostic: {}", failure.error.kind.code());
    match failure.outcome.state {
        ChangeState::Committed => {
            eprintln!(
                "dependency changes committed in {}; do not repeat the operation",
                failure.outcome.project_dir.display()
            );
        }
        ChangeState::CommittedCleanupPending => {
            eprintln!(
                "dependency changes committed in {}; cleanup remains pending; do not repeat the operation",
                failure.outcome.project_dir.display()
            );
        }
        ChangeState::RecoveryRequired => {
            eprintln!(
                "recovery required in {}; inspect {} affected project output(s) before retrying",
                failure.outcome.project_dir.display(),
                failure.outcome.changed_files.len()
            );
        }
        ChangeState::Unchanged | ChangeState::RolledBack => {}
    }
    if failure.retry == RetryAdvice::AfterContention {
        eprintln!("retry after the competing operation finishes");
    }
}

/// Follows an error with what the person can do about it, when that is known.
pub(crate) fn report_next_step(
    error: &crate::application::outcome::OperationalError,
    project: &std::path::Path,
) {
    use crate::application::outcome::ErrorKind;
    let step = match error.kind {
        _ if error.next_step().is_some() => error.next_step().unwrap_or_default(),
        ErrorKind::Manifest | ErrorKind::Project if !project.join("package.json").exists() => {
            NO_MANIFEST_NEXT_STEP
        }
        ErrorKind::LockfileMissing => "Run 'tapid install' online to create tapid.lock.",
        ErrorKind::LockManifestMismatch => {
            "Run 'tapid install' online to update tapid.lock for the current manifest."
        }
        ErrorKind::StoreUnavailable => {
            "Run 'tapid install --frozen' online with the same store directory to fetch missing locked packages."
        }
        ErrorKind::RegistryCredentialMissing => {
            "Check the credentials configured for this package's registry."
        }
        ErrorKind::RegistryTransport => {
            "Check the registry address and network connection before retrying."
        }
        ErrorKind::Integrity => {
            "Check the package source and registry integrity metadata before retrying."
        }
        _ => return,
    };
    eprintln!("next: {step}");
}

const NO_MANIFEST_NEXT_STEP: &str =
    "Run 'tapid init' to create one, or pass the project's folder with --project-dir.";

pub(crate) fn report_progress(event: crate::application::install::Progress, json: bool) {
    if json {
        return;
    }
    use crate::application::install::Progress;
    match event {
        Progress::Metadata(count) => {
            eprintln!("Registry metadata progress: {count} package(s) fetched")
        }
        Progress::Artifact(completed, total) => {
            eprintln!("Artifact verification progress: {completed}/{total}")
        }
        Progress::Materialization(completed, total) => {
            eprintln!("Materialization progress: {completed}/{total}");
        }
        Progress::Replay(completed, total) => {
            eprintln!("Replay snapshot progress: {completed}/{total}")
        }
    }
}
