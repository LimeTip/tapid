use crate::output::json::text;
use clap::Args as ClapArgs;
use std::{path::PathBuf, process::ExitCode};

#[derive(Debug, ClapArgs)]
pub(crate) struct Args {
    /// Folder to search for npm lockfiles, including its subfolders.
    #[arg(default_value = ".", value_name = "PATH")]
    path: PathBuf,
    /// Exit 1 when any package would be blocked, to stop a CI job.
    #[arg(long)]
    fail_on_blocked: bool,
}

/// Render the offline check; a lockfile that could not be checked always fails.
pub(crate) fn run(args: Args, json: bool) -> ExitCode {
    let result = crate::application::check::inspect(&args.path);
    if json {
        return crate::output::json::check(&args.path, &result, args.fail_on_blocked);
    }
    let report = match result {
        Ok(report) => report,
        Err(error) => {
            eprintln!("error: {}", text(error).0);
            return ExitCode::from(1);
        }
    };
    let mut failed = false;
    for lockfile in &report.lockfiles {
        let path = text(lockfile.display_path()).0;
        match &lockfile.result {
            Ok(findings) => {
                println!(
                    "{path}: {} {}, {} blocked",
                    findings.packages,
                    if findings.packages == 1 {
                        "package"
                    } else {
                        "packages"
                    },
                    findings.blocked.len()
                );
                for package in &findings.blocked {
                    let version = package.version.as_deref().unwrap_or("unknown version");
                    println!("  - {}@{version}: install script", package.name);
                }
            }
            Err(error) => {
                failed = true;
                eprintln!("error: {path}: {}", text(error).0);
            }
        }
    }
    let blocked = report.blocked();
    if blocked > 0 {
        println!("Tapid does not run these install scripts unless you approve them.");
    }
    println!(
        "Only install scripts were checked. Not checked: release age, lost provenance, known vulnerabilities. Zero blocked does not mean safe."
    );
    ExitCode::from(u8::from(failed || (args.fail_on_blocked && blocked > 0)))
}
