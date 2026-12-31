use crate::application::outcome::OperationFailure;
use clap::Args as ClapArgs;
use std::{path::PathBuf, process::ExitCode};

#[derive(Debug, ClapArgs)]
pub(crate) struct Args {
    /// Resolve and report dependency changes without project or cache writes. May fetch registry metadata. It reads the project policy only, so the release-age and provenance flags are not accepted with it.
    #[arg(long)]
    pub(crate) dry_run: bool,
    /// Package to add to dependencies, such as react@^19.0.0. Without a version, or with @latest, saves a caret range of the version it installs. Online only.
    #[arg(value_parser = parse_package_argument)]
    pub(crate) package: Option<String>,
    /// Replay tapid.lock without network access. Requires a matching manifest and all verified trees in the store.
    #[arg(long)]
    pub(crate) offline: bool,
    /// Require pinned lockfile selections without re-resolution. Downloads missing artifacts unless --offline is set; imported locks may record verified tree receipts.
    #[arg(long)]
    pub(crate) frozen: bool,
    /// Permit npm metadata without registry-declared integrity. Not allowed with --offline or --frozen.
    #[arg(long)]
    pub(crate) allow_unverified_registry_artifacts: bool,
    /// Run unapproved dependency hooks for this invocation. Containment remains required.
    #[arg(long, conflicts_with_all = ["offline", "frozen", "allow_unverified_registry_artifacts"])]
    pub(crate) allow_unapproved_dependency_scripts: bool,
    /// UNSAFE: run dependency hooks without containment. Does not grant hook approval or create reusable verified build outputs.
    #[arg(long, conflicts_with_all = ["offline", "frozen", "allow_unverified_registry_artifacts"])]
    pub(crate) unsafe_no_dependency_sandbox: bool,
    /// Release-age rule for this invocation: enforce, warn or off. Unattended runs may only tighten the committed policy.
    #[arg(long, value_name = "MODE", value_parser = parse_rule_mode, conflicts_with = "dry_run")]
    pub(crate) release_age: Option<tapid_policy::RuleMode>,
    /// Minimum age before a new release is eligible, such as 24h, 7d or 90m. Unattended runs may only raise the committed value.
    #[arg(long, value_name = "DURATION", value_parser = parse_duration_seconds, conflicts_with = "dry_run")]
    pub(crate) min_release_age: Option<u64>,
    /// Allow one exact release inside the cooldown: NAME@VERSION=REASON. Interactive terminals only; agents and CI use an expiring exception in tapid.toml.
    #[arg(long, value_name = "NAME@VERSION=REASON", value_parser = parse_release_age_bypass, conflicts_with = "dry_run")]
    pub(crate) release_age_bypass: Vec<(String, String, String)>,
    /// Provenance-downgrade rule for this invocation: enforce, warn or off. Unattended runs may only tighten the committed policy.
    #[arg(long, value_name = "MODE", value_parser = parse_rule_mode, conflicts_with = "dry_run")]
    pub(crate) provenance_policy: Option<tapid_policy::RuleMode>,
    /// How long a version without provenance stays held back: a duration such as 30d or 12h, or always. Unattended runs may only lengthen the committed window.
    #[arg(long, value_name = "DURATION|always", value_parser = parse_provenance_window, conflicts_with = "dry_run")]
    pub(crate) provenance_window: Option<tapid_policy::provenance::Window>,
    /// Allow one exact version that lost provenance: NAME@VERSION=REASON. Interactive terminals only; agents and CI use an expiring exception in tapid.toml.
    #[arg(long, value_name = "NAME@VERSION=REASON", value_parser = parse_release_age_bypass, conflicts_with = "dry_run")]
    pub(crate) provenance_bypass: Vec<(String, String, String)>,
    /// Authenticated advisory provider that lets the lowest fixed version skip the release-age cooldown. Without it urgent fixes wait out the cooldown.
    #[command(flatten)]
    pub(crate) provider: crate::commands::audit::ProviderArgs,
    /// Project directory containing package.json and tapid.lock.
    #[arg(long, default_value = ".")]
    pub(crate) project_dir: PathBuf,
    /// Select a workspace member while installing the root workspace graph.
    #[arg(long, value_name = "NAME")]
    pub(crate) workspace: Option<String>,
    /// Verified package store directory. Defaults to tapid/store in the platform cache directory.
    #[arg(long)]
    pub(crate) store_dir: Option<PathBuf>,
    /// Local JSON registry fixture used by tests and air-gapped development.
    #[arg(long)]
    pub(crate) registry_fixture: Option<PathBuf>,
}

pub(crate) fn parse_provenance_window(
    value: &str,
) -> Result<tapid_policy::provenance::Window, String> {
    if value == "always" {
        return Ok(tapid_policy::provenance::Window::Always);
    }
    parse_duration_seconds(value).map(tapid_policy::provenance::Window::Seconds)
}

pub(crate) fn parse_rule_mode(value: &str) -> Result<tapid_policy::RuleMode, String> {
    match value {
        "enforce" => Ok(tapid_policy::RuleMode::Enforce),
        "warn" => Ok(tapid_policy::RuleMode::Warn),
        "off" => Ok(tapid_policy::RuleMode::Off),
        _ => Err("expected enforce, warn or off".into()),
    }
}

/// Parses `90s`, `30m`, `24h`, `7d` or bare seconds.
pub(crate) fn parse_duration_seconds(value: &str) -> Result<u64, String> {
    let (digits, unit) = match value.char_indices().last() {
        Some((index, unit @ ('s' | 'm' | 'h' | 'd'))) => (&value[..index], unit),
        _ => (value, 's'),
    };
    let amount: u64 = digits
        .parse()
        .map_err(|_| "expected a duration such as 24h, 7d, 90m or 3600s".to_owned())?;
    let seconds = match unit {
        'm' => 60,
        'h' => 3_600,
        'd' => 86_400,
        _ => 1,
    };
    amount
        .checked_mul(seconds)
        .ok_or_else(|| "duration is too large".to_owned())
}

/// Parses `NAME@VERSION=REASON`. Scoped names keep their leading `@`.
pub(crate) fn parse_release_age_bypass(value: &str) -> Result<(String, String, String), String> {
    let (identity, reason) = value
        .split_once('=')
        .ok_or_else(|| "expected NAME@VERSION=REASON".to_owned())?;
    let (name, version) = identity
        .rsplit_once('@')
        .filter(|(name, _)| !name.is_empty())
        .ok_or_else(|| "expected NAME@VERSION=REASON".to_owned())?;
    Ok((name.into(), version.into(), reason.into()))
}

/// A person at a terminal outside CI may weaken the committed release-age policy.
/// This is a guardrail against accidental agent bypass, not containment: an agent
/// with a pseudo-terminal can look interactive, so the reviewable path remains the
/// committed policy file.
pub(crate) fn is_interactive() -> bool {
    use std::io::IsTerminal;
    std::io::stdin().is_terminal()
        && std::io::stderr().is_terminal()
        && std::env::var_os("CI").is_none()
}

/// Reads authenticated evidence for the security fast path from the explicitly
/// configured provider. Anything short of verified evidence adds nothing here, and the
/// report says why. Public advisories are judged separately, under stricter conditions.
fn configure_fast_path(args: &Args, overrides: &mut crate::application::ExecutionOverrides) {
    let sink = &overrides.release_age_sink;
    match args.provider.inspect(&args.project_dir) {
        None => sink.set_fast_path_unavailable(crate::registry::NO_PROVIDER),
        Some(Err(code)) => sink.set_fast_path_unavailable(code),
        Some(Ok(report)) => {
            for evidence in &report.evidence {
                overrides.fix_index.add_result(&evidence.result);
            }
        }
    }
}

/// Rejects bare command words before project access while preserving explicit package specs.
fn parse_package_argument(value: &str) -> Result<String, String> {
    match value.trim() {
        "help" => Err(
            "'help' is ambiguous here. Use 'tapid install --help' or 'tapid help install' for usage; use an explicit package spec such as 'help@1.0.0' to install that package."
                .into(),
        ),
        "install" => Err(
            "'install' is ambiguous here. Use 'tapid install' to install project dependencies; use an explicit package spec such as 'install@1.0.0' to install that package."
                .into(),
        ),
        _ => Ok(value.into()),
    }
}

/// Runs installation or lockfile replay and reports progress, warnings, and the outcome.
pub(crate) fn run(mut args: Args, json: bool) -> ExitCode {
    if args.dry_run {
        return preview(&args, json);
    }
    let mut reporter = crate::output::install::Reporter::new(json);
    let overrides = crate::application::ExecutionOverrides {
        allow_unapproved: args.allow_unapproved_dependency_scripts,
        without_containment: args.unsafe_no_dependency_sandbox,
        release_age: tapid_policy::release_age::Overlay {
            mode: args.release_age,
            cooldown_seconds: args.min_release_age,
            bypasses: args.release_age_bypass.clone(),
        },
        provenance: tapid_policy::provenance::Overlay {
            mode: args.provenance_policy,
            window: args.provenance_window,
            bypasses: args.provenance_bypass.clone(),
        },
        unattended: Some(!is_interactive()),
        ..Default::default()
    };
    let mut overrides = overrides;
    configure_fast_path(&args, &mut overrides);
    reporter.warnings_before_execution(overrides.warnings());
    let target_manifest_path = if let Some(name) = args.workspace.as_deref() {
        match crate::application::lifecycle::resolve_workspace(&args.project_dir, Some(name)) {
            Ok(selection) => {
                args.project_dir = selection.root_dir;
                selection.manifest_path
            }
            Err(error) => {
                let mut failure = OperationFailure::unchanged(&args.project_dir, error);
                failure.outcome.warnings.extend(overrides.warnings());
                if json {
                    return crate::output::json::failure_or_human(&failure, "install", true);
                }
                reporter.failure(failure);
                return ExitCode::from(1);
            }
        }
    } else {
        PathBuf::from("package.json")
    };
    if !json && args.allow_unverified_registry_artifacts && !args.offline && !args.frozen {
        eprintln!(
            "warning: npm artifacts without registry integrity are not authenticated against a registry-declared digest"
        );
    }
    let mode = if args.offline {
        crate::application::install::InstallMode::Offline
    } else if args.frozen {
        crate::application::install::InstallMode::Frozen
    } else {
        crate::application::install::InstallMode::Online
    };
    let result = crate::application::install::run_with_execution(
        crate::application::install::InstallRequest {
            project_dir: &args.project_dir,
            target_manifest_path: &target_manifest_path,
            mutation: args.package.as_deref().map_or(
                crate::application::install::ManifestMutation::None,
                crate::application::install::ManifestMutation::AddPackage,
            ),
            store_root: args.store_dir.as_deref(),
            mode,
            registry_fixture: args.registry_fixture.as_deref(),
            allow_unverified_registry_artifacts: args.allow_unverified_registry_artifacts,
        },
        overrides,
        |event| reporter.progress(event),
    );
    match result {
        Ok(report) => {
            if json {
                return crate::output::json::installed(&report, "install");
            }
            reporter.summary(&report);
            ExitCode::SUCCESS
        }
        Err(error) if json => crate::output::json::failure_or_human(&error, "install", true),
        Err(error) => {
            reporter.failure(error);
            ExitCode::from(1)
        }
    }
}

fn preview(args: &Args, json: bool) -> ExitCode {
    let result = (|| {
        let selection = crate::application::lifecycle::resolve_workspace(
            &args.project_dir,
            args.workspace.as_deref(),
        )
        .map_err(|e| OperationFailure::unchanged(&args.project_dir, e))?;
        if args.package.is_some() && (args.offline || args.frozen) {
            return Err(OperationFailure::unchanged(
                &selection.root_dir,
                crate::application::outcome::OperationalError::new(
                    crate::application::outcome::ErrorKind::InvalidRequest,
                    "a package argument cannot be used with --offline or --frozen",
                ),
            ));
        }
        let next = if let Some(spec) = &args.package {
            let (name, requirement, _) = crate::package_spec::addition(spec);
            crate::application::lifecycle::plan_add(
                &selection.manifest,
                &[crate::application::lifecycle::DependencyMutation {
                    name: name.to_owned(),
                    requirement: Some(requirement.into_owned()),
                    kind: tapid_manifest::DependencyKind::Dependencies,
                }],
            )
            .map_err(|e| OperationFailure::unchanged(&selection.root_dir, e))?
            .manifest
        } else {
            selection.manifest.clone()
        };
        let open = crate::application::lifecycle::open_additions(
            &next,
            args.package
                .as_deref()
                .map(|spec| (tapid_manifest::DependencyKind::Dependencies, spec)),
        );
        crate::application::preview::run(
            &selection.root_dir,
            &selection.manifest_path,
            &selection.manifest,
            &next,
            if args.offline {
                crate::application::install::InstallMode::Offline
            } else if args.frozen {
                crate::application::install::InstallMode::Frozen
            } else {
                crate::application::install::InstallMode::for_additions(
                    open.as_ref(),
                    &selection.manifest_path,
                )
            },
            args.registry_fixture.as_deref(),
            args.allow_unverified_registry_artifacts,
        )
    })();
    match result {
        Ok(report) => crate::output::preview::report(&report, "install", json),
        Err(error) => crate::output::json::failure_or_human(&error, "install", json),
    }
}
