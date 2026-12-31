use crate::application::installer::Origin;
use std::{path::PathBuf, process::ExitCode};

#[derive(Debug, clap::Args)]
pub(crate) struct Args {
    record: PathBuf,
    sidecar: PathBuf,
    /// Explicit keyring for controlled offline fixtures. Installers never set this.
    #[arg(long, hide = true)]
    keyring: Option<PathBuf>,
}

pub(crate) fn run(args: Args) -> ExitCode {
    match crate::application::release_verification::verify(
        &args.record,
        &args.sidecar,
        args.keyring.as_deref(),
    ) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("release record signature verification failed: {error}");
            ExitCode::FAILURE
        }
    }
}

#[derive(Debug, clap::Args)]
pub(crate) struct InstallArgs {
    version: String,
    minimum: String,
    archive: PathBuf,
    destination: PathBuf,
    /// The archive was built on this machine instead of downloaded from a release.
    #[arg(long)]
    local_build: bool,
}

pub(crate) fn prepare_install(args: InstallArgs) -> ExitCode {
    match crate::application::installer::prepare(
        &args.version,
        &args.minimum,
        &args.archive,
        &args.destination,
        if args.local_build {
            Origin::LocalBuild
        } else {
            Origin::Release
        },
    ) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("installer release policy rejected: {error}");
            ExitCode::FAILURE
        }
    }
}

#[derive(Debug, clap::Args)]
pub(crate) struct ArchiveArgs {
    archive: PathBuf,
    expected_name: String,
}

pub(crate) fn verify_archive(args: ArchiveArgs) -> ExitCode {
    match crate::application::release_verification::verify_archive(
        &args.archive,
        &args.expected_name,
    ) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("release archive verification failed: {error}");
            ExitCode::FAILURE
        }
    }
}
