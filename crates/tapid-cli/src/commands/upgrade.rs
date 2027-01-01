use crate::application::upgrade::{SourceBuildReport, UpgradeFailure, UpgradeReport};
use clap::Args as ClapArgs;
use std::{
    io::{BufRead, IsTerminal, Write},
    path::PathBuf,
    process::ExitCode,
};

#[derive(Debug, ClapArgs)]
pub(crate) struct Args {
    /// Legacy signed discovery URL. Repeat to try endpoints in order; cannot be combined with --release-url.
    #[arg(long = "endpoint", value_name = "HTTPS_URL")]
    pub(crate) endpoints: Vec<String>,
    /// Signed release record URL. Defaults to limetip.com; TAPID_RELEASE_RECORD_URL overrides the default.
    #[arg(long, value_name = "HTTPS_URL", conflicts_with_all = ["endpoints", "keyring"])]
    pub(crate) release_url: Option<String>,
    /// Trusted release keyring JSON for controlled testing. Defaults to the embedded production keyring.
    #[arg(long)]
    pub(crate) keyring: Option<PathBuf>,
    /// Executable path to replace. Defaults to the currently running Tapid executable.
    #[arg(long)]
    pub(crate) destination: Option<PathBuf>,
    /// Download and verify the selected release without replacing the executable.
    #[arg(long)]
    pub(crate) dry_run: bool,
    /// When the signed release has no prebuilt binary for this Mac, build that exact version from its crates.io source instead of stopping. Takes several minutes and uses Rust (a temporary private toolchain if none is installed) and Apple's Command Line Tools. TAPID_BUILD_FROM_SOURCE=1 does the same.
    #[arg(long)]
    pub(crate) build_from_source: bool,
}

/// Whether to build from source: an explicit flag or variable, or one answer at a terminal.
/// A non-interactive or JSON run never builds unless asked, so an agent is not surprised by a long build.
fn consent(args: &Args, json: bool) -> impl FnMut(&str, &str) -> bool {
    let explicit = args.build_from_source
        || std::env::var("TAPID_BUILD_FROM_SOURCE").is_ok_and(|value| value == "1");
    let interactive = !json && std::io::stdin().is_terminal() && std::io::stderr().is_terminal();
    move |version: &str, target: &str| {
        if explicit {
            return true;
        }
        if !interactive {
            return false;
        }
        eprint!(
            "Tapid {version} has no prebuilt binary for {target}. Build it from source now? This downloads and compiles Tapid and can take 5-15 minutes. [y/N] "
        );
        let _ = std::io::stderr().flush();
        let mut answer = String::new();
        std::io::stdin().lock().read_line(&mut answer).is_ok()
            && matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes")
    }
}

fn success_json(report: &UpgradeReport, status: &str) -> serde_json::Value {
    let verification = if report
        .source_build
        .as_ref()
        .is_some_and(|build| !build.planned)
    {
        "source_build"
    } else if !report.verification_known {
        "unknown"
    } else if report.signature_verified {
        "signature"
    } else {
        "checksum"
    };
    serde_json::json!({
        "schema": "tapid-upgrade-v1",
        "status": status,
        "version": report.version,
        "target": report.target,
        "destination": report.destination.display().to_string(),
        "verification": verification,
        "recovered": report.recovered,
        "release_record_from_github": report.used_fallback,
        "source_build": report.source_build.as_ref().map(|build: &SourceBuildReport| serde_json::json!({
            "planned": build.planned,
            "toolchain": build.toolchain,
            "installed_temporary_toolchain": build.installed_toolchain,
            "seconds": build.seconds,
        })),
    })
}

fn failure_json(failure: &UpgradeFailure) -> serde_json::Value {
    serde_json::json!({
        "schema": "tapid-upgrade-v1",
        "status": "error",
        "code": failure.code(),
        "message": failure.to_string(),
        "next_command": failure.next_command(),
    })
}

pub(crate) fn run(args: Args, json: bool) -> ExitCode {
    let mut confirm = consent(&args, json);
    let mut progress = |line: &str| eprintln!("{line}");
    match crate::application::upgrade::run(
        &args.endpoints,
        args.release_url.as_deref(),
        args.keyring.as_deref(),
        args.destination.as_deref(),
        args.dry_run,
        &mut confirm,
        &mut progress,
    ) {
        Ok(report) if json => {
            let status = if report.dry_run {
                "dry_run"
            } else if report.recovered {
                "restored"
            } else if report.already_current {
                "already_current"
            } else {
                "upgraded"
            };
            println!("{}", success_json(&report, status));
            ExitCode::SUCCESS
        }
        Ok(report) => {
            if let Some(build) = &report.source_build {
                if build.planned {
                    println!(
                        "Tapid {} has no prebuilt binary for {}; a real upgrade would build it from source (dry-run built nothing)",
                        report.version, report.target
                    );
                    return ExitCode::SUCCESS;
                }
                println!(
                    "Built Tapid {} from source with {} in {}s{}. This binary was not covered by a Tapid signature or published checksum",
                    report.version,
                    build
                        .toolchain
                        .as_deref()
                        .unwrap_or("the installed toolchain"),
                    build.seconds,
                    if build.installed_toolchain {
                        " (temporary toolchain removed)"
                    } else {
                        ""
                    }
                );
            }
            if report.used_fallback {
                println!(
                    "Note: limetip.com was unreachable; used the signed release record from the GitHub release assets (github.com/LimeTip/tapid). Signature and checksum verification are unchanged"
                );
            }
            if report.recovered {
                println!(
                    "Warning: using the cached release; could not check the latest stable release"
                );
            }
            if report.dry_run {
                println!(
                    "{} Tapid {} for {}; dry-run did not replace {}",
                    if !report.verification_known {
                        "Warning: provenance unknown"
                    } else if report.signature_verified {
                        "Verified"
                    } else {
                        "Warning: checksum-only"
                    },
                    report.version,
                    report.target,
                    report.destination.display()
                );
            } else {
                if report.source_build.is_some() {
                    // The build summary above already says how this binary was made.
                } else if !report.verification_known {
                    println!(
                        "Warning: verification provenance is unknown for the recovered artifact"
                    );
                } else if !report.signature_verified {
                    println!(
                        "Release checksum verified; independent signature verification was not performed"
                    );
                }
                if report.recovered {
                    if report.already_current {
                        println!(
                            "Tapid {} already matches the cached release; executable unchanged",
                            report.version
                        );
                    } else {
                        println!("Restored Tapid {} from the cached release", report.version);
                    }
                } else if report.already_current {
                    println!("Tapid {} is already up to date", report.version);
                } else {
                    println!("Upgraded Tapid to {}", report.version);
                }
            }
            ExitCode::SUCCESS
        }
        Err(failure) if json => {
            println!("{}", failure_json(&failure));
            ExitCode::from(failure.exit_status())
        }
        Err(failure) => {
            eprintln!("error: {failure}");
            ExitCode::from(failure.exit_status())
        }
    }
}
