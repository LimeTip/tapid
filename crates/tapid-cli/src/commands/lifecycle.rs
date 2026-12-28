use crate::application::outcome::{ErrorKind, OperationFailure, OperationalError};
use clap::Args as ClapArgs;
use std::{path::PathBuf, process::ExitCode};
use tapid_manifest::DependencyKind;

#[cfg(test)]
#[path = "lifecycle_evaluation.rs"]
mod evaluation;

#[derive(Debug, ClapArgs)]
pub(crate) struct RebuildArgs {
    /// Package names, accepted only when unique in the lock.
    #[arg(value_name = "PACKAGE")]
    pub(crate) packages: Vec<String>,
    /// Exact serialized package key from tapid.lock. Repeat for multiple instances.
    #[arg(long, value_name = "LOCK_KEY")]
    pub(crate) instance: Vec<String>,
    /// Execute selected approved hooks even when authenticated outputs match.
    #[arg(long)]
    pub(crate) force: bool,
    #[command(flatten)]
    pub(crate) common: CommonArgs,
}

pub(crate) fn rebuild(args: RebuildArgs, json: bool) -> ExitCode {
    let result = (|| {
        if args.packages.is_empty() && args.instance.is_empty() {
            return Err(OperationFailure::unchanged(
                &args.common.project_dir,
                OperationalError::new(
                    ErrorKind::InvalidRequest,
                    "rebuild requires at least one package or --instance selector",
                ),
            ));
        }
        let selection = crate::application::lifecycle::resolve_workspace(
            &args.common.project_dir,
            args.common.workspace.as_deref(),
        )
        .map_err(|e| OperationFailure::unchanged(&args.common.project_dir, e))?;
        let request = crate::application::install::RebuildRequest {
            packages: &args.packages,
            instances: &args.instance,
            force: args.force,
        };
        crate::application::install::run(
            crate::application::install::InstallRequest {
                project_dir: &selection.root_dir,
                target_manifest_path: &selection.manifest_path,
                mutation: crate::application::install::ManifestMutation::None,
                store_root: args.common.store_dir.as_deref(),
                mode: crate::application::install::InstallMode::Rebuild(request),
                registry_fixture: args.common.registry_fixture.as_deref(),
                allow_unverified_registry_artifacts: args
                    .common
                    .allow_unverified_registry_artifacts,
            },
            |event| crate::output::report_progress(event, json),
        )
        .map(LifecycleReport::Installed)
    })();
    report(result, json, "rebuild", "Rebuilt dependency outputs")
}

#[derive(Debug, ClapArgs)]
pub(crate) struct AddArgs {
    /// Resolve and report dependency changes without project or cache writes. May fetch registry metadata.
    #[arg(long)]
    pub(crate) dry_run: bool,
    /// Packages to add, such as react@^19.0.0. Defaults to * without a requirement.
    #[arg(value_name = "PACKAGE")]
    pub(crate) packages: Vec<String>,
    #[arg(
        long,
        conflicts_with_all = ["optional", "peer"],
        help = "Add dependencies to devDependencies"
    )]
    pub(crate) dev: bool,
    #[arg(
        long,
        conflicts_with_all = ["dev", "peer"],
        help = "Add dependencies to optionalDependencies"
    )]
    pub(crate) optional: bool,
    #[arg(
        long,
        conflicts_with_all = ["dev", "optional"],
        help = "Record requirements in peerDependencies without installing them as regular dependencies"
    )]
    pub(crate) peer: bool,
    #[command(flatten)]
    pub(crate) common: CommonArgs,
}

#[derive(Debug, ClapArgs)]
pub(crate) struct RemoveArgs {
    /// Resolve and report dependency changes without project or cache writes. May fetch registry metadata.
    #[arg(long)]
    pub(crate) dry_run: bool,
    /// Declared package names to remove, without version requirements.
    #[arg(value_name = "PACKAGE")]
    pub(crate) packages: Vec<String>,
    #[command(flatten)]
    pub(crate) common: CommonArgs,
}

#[derive(Debug, ClapArgs)]
pub(crate) struct UpdateArgs {
    /// Resolve and report dependency changes without project or cache writes. May fetch registry metadata.
    #[arg(long)]
    pub(crate) dry_run: bool,
    /// Declared package names to select. Omit to select all direct dependencies.
    #[arg(value_name = "PACKAGE")]
    pub(crate) packages: Vec<String>,
    #[arg(
        long,
        help = "Update selected packages beyond their ranges and save resolved versions with a caret by default"
    )]
    pub(crate) latest: bool,
    #[arg(long, conflicts_with_all = ["save_caret", "save_tilde"], help = "Save selected resolved versions as exact requirements")]
    pub(crate) save_exact: bool,
    #[arg(long, conflicts_with_all = ["save_exact", "save_tilde"], help = "Save selected resolved versions with a caret range")]
    pub(crate) save_caret: bool,
    #[arg(long, conflicts_with_all = ["save_exact", "save_caret"], help = "Save selected resolved versions with a tilde range")]
    pub(crate) save_tilde: bool,
    #[command(flatten)]
    pub(crate) common: CommonArgs,
}

#[derive(Debug, ClapArgs)]
pub(crate) struct OutdatedArgs {
    /// Forbid registry access. Without a fixture, registry versions and impact are unknown.
    #[arg(long)]
    pub(crate) offline: bool,
    #[command(flatten)]
    pub(crate) common: CommonArgs,
    /// Maximum JSON entries, default 100. Use 0 to include all entries. Requires --json.
    #[arg(long)]
    pub(crate) json_limit: Option<usize>,
}

#[derive(Debug, ClapArgs)]
pub(crate) struct ReadOnlyArgs {
    #[command(flatten)]
    pub(crate) common: CommonArgs,
}

#[derive(Debug, ClapArgs)]
pub(crate) struct CommonArgs {
    #[arg(
        long,
        value_name = "PATH",
        default_value = ".",
        help = "Project directory containing package.json and tapid.lock"
    )]
    pub(crate) project_dir: PathBuf,
    #[arg(
        long,
        value_name = "NAME",
        help = "Select workspace member by name; default is the manifest in --project-dir"
    )]
    pub(crate) workspace: Option<String>,
    #[arg(
        long,
        value_name = "PATH",
        help = "Verified package store directory; defaults to tapid/store in the platform cache directory"
    )]
    pub(crate) store_dir: Option<PathBuf>,
    #[arg(
        long,
        value_name = "PATH",
        help = "Read registry metadata from a local JSON fixture for tests or air-gapped development"
    )]
    pub(crate) registry_fixture: Option<PathBuf>,
    #[arg(
        long,
        help = "Permit npm metadata without registry-declared integrity; resulting installs cannot use offline/frozen replay"
    )]
    pub(crate) allow_unverified_registry_artifacts: bool,
}

pub(crate) fn add(args: AddArgs, json: bool) -> ExitCode {
    #[cfg(test)]
    crate::application::dependency_edit_evaluation::observe(|counts| counts.command_entries += 1);
    if args.packages.is_empty() {
        return crate::output::json::failure_or_human(
            &OperationFailure::unchanged(
                &args.common.project_dir,
                OperationalError::new(
                    ErrorKind::InvalidRequest,
                    "add requires at least one package",
                ),
            ),
            "add",
            json,
        );
    }
    let kind = if args.dev {
        DependencyKind::DevDependencies
    } else if args.optional {
        DependencyKind::OptionalDependencies
    } else if args.peer {
        DependencyKind::PeerDependencies
    } else {
        DependencyKind::Dependencies
    };
    let mutations = args
        .packages
        .iter()
        .map(|spec| {
            let (name, requirement) = crate::package_spec::parse(spec);
            crate::application::lifecycle::DependencyMutation {
                name: name.to_owned(),
                requirement: Some(requirement.to_owned()),
                kind,
            }
        })
        .collect::<Vec<_>>();
    let result = mutate_and_install(&args.common, json, false, args.dry_run, |manifest| {
        crate::application::lifecycle::plan_add(manifest, &mutations)
    });
    report(result, json, "add", "Added dependencies")
}

pub(crate) fn remove(args: RemoveArgs, json: bool) -> ExitCode {
    #[cfg(test)]
    crate::application::dependency_edit_evaluation::observe(|counts| counts.command_entries += 1);
    if args.packages.is_empty() {
        return crate::output::json::failure_or_human(
            &OperationFailure::unchanged(
                &args.common.project_dir,
                OperationalError::new(
                    ErrorKind::InvalidRequest,
                    "remove requires at least one package",
                ),
            ),
            "remove",
            json,
        );
    }
    let result = mutate_and_install(&args.common, json, false, args.dry_run, |manifest| {
        crate::application::lifecycle::plan_remove(manifest, &args.packages)
    });
    report(result, json, "remove", "Removed dependencies")
}

pub(crate) fn update(args: UpdateArgs, json: bool) -> ExitCode {
    use crate::application::lifecycle::{SavePolicy, UpdateRequest};
    let result = (|| {
        let selection = crate::application::lifecycle::resolve_workspace(
            &args.common.project_dir,
            args.common.workspace.as_deref(),
        )
        .map_err(|error| OperationFailure::unchanged(&args.common.project_dir, error))?;
        let plan = crate::application::lifecycle::plan_update(
            &selection.manifest,
            &args.packages,
            args.latest,
        )
        .map_err(|error| OperationFailure::unchanged(&selection.root_dir, error))?;
        let save = if args.save_exact {
            Some(SavePolicy::Exact)
        } else if args.save_tilde {
            Some(SavePolicy::Tilde)
        } else if args.save_caret || args.latest {
            Some(SavePolicy::Caret)
        } else {
            None
        };
        let mode = crate::application::install::InstallMode::Update(UpdateRequest {
            plan: &plan,
            target: &selection.manifest_path,
            named: !args.packages.is_empty(),
            original_root_digest: None,
            save,
        });
        if args.dry_run {
            return crate::application::preview::run(
                &selection.root_dir,
                &selection.manifest_path,
                &selection.manifest,
                &plan.manifest,
                mode,
                args.common.registry_fixture.as_deref(),
                args.common.allow_unverified_registry_artifacts,
            )
            .map(LifecycleReport::Preview);
        }
        crate::application::install::run(
            crate::application::install::InstallRequest {
                project_dir: &selection.root_dir,
                target_manifest_path: &selection.manifest_path,
                mutation: crate::application::install::ManifestMutation::ReplaceManifest(
                    crate::application::install::ManifestEdit {
                        expected: &selection.manifest,
                        updated: &plan.manifest,
                    },
                ),
                store_root: args.common.store_dir.as_deref(),
                mode,
                registry_fixture: args.common.registry_fixture.as_deref(),
                allow_unverified_registry_artifacts: args
                    .common
                    .allow_unverified_registry_artifacts,
            },
            |event| crate::output::report_progress(event, json),
        )
        .map(LifecycleReport::Installed)
    })();
    report(result, json, "update", "Updated dependencies")
}

pub(crate) fn outdated(args: OutdatedArgs, json: bool) -> ExitCode {
    match crate::application::lifecycle::outdated_report(
        &args.common.project_dir,
        args.common.workspace.as_deref(),
        args.common.registry_fixture.as_deref(),
        args.offline,
    ) {
        Ok(report) => {
            if json {
                return crate::output::json::outdated(
                    &report,
                    "outdated",
                    args.json_limit.unwrap_or(100),
                );
            }
            crate::output::report_warnings(&report.outcome.warnings);
            println!(
                "Direct dependencies. Available is the highest published version, including prereleases, not the latest dist-tag."
            );
            println!(
                "Lockfile impact compares direct dependency pins if the shown version is selected."
            );
            println!(
                "Transitive lockfile changes require resolution. This report does not update dependencies."
            );
            if report.entries.is_empty() {
                println!("No direct dependencies.");
            }
            for entry in report.entries {
                println!(
                    "{}",
                    crate::application::lifecycle::format_outdated_entry(&entry)
                );
            }
            ExitCode::SUCCESS
        }
        Err(error) => crate::output::json::failure_or_human(&error, "outdated", json),
    }
}

pub(crate) fn prune(args: ReadOnlyArgs, json: bool) -> ExitCode {
    let selection = match crate::application::lifecycle::resolve_workspace(
        &args.common.project_dir,
        args.common.workspace.as_deref(),
    ) {
        Ok(selection) => selection,
        Err(error) => {
            return crate::output::json::failure_or_human(
                &OperationFailure::unchanged(&args.common.project_dir, error),
                "prune",
                json,
            );
        }
    };
    match crate::application::install::run(
        crate::application::install::InstallRequest {
            project_dir: &selection.root_dir,
            target_manifest_path: &selection.manifest_path,
            mutation: crate::application::install::ManifestMutation::None,
            store_root: args.common.store_dir.as_deref(),
            mode: crate::application::install::InstallMode::Offline,
            registry_fixture: None,
            allow_unverified_registry_artifacts: false,
        },
        |event| crate::output::report_progress(event, json),
    ) {
        Ok(report) => {
            if json {
                return crate::output::json::installed(&report, "prune");
            }
            crate::output::report_warnings(&report.outcome.warnings);
            println!("Pruned ({} package(s))", report.package_count);
            ExitCode::SUCCESS
        }
        Err(error) => crate::output::json::failure_or_human(&error, "prune", json),
    }
}

fn mutate_and_install(
    common: &CommonArgs,
    json: bool,
    refresh: bool,
    dry_run: bool,
    planner: impl FnOnce(
        &tapid_manifest::PackageManifest,
    ) -> Result<crate::application::lifecycle::LifecyclePlan, OperationalError>,
) -> Result<LifecycleReport, OperationFailure> {
    let selection = crate::application::lifecycle::resolve_workspace(
        &common.project_dir,
        common.workspace.as_deref(),
    )
    .map_err(|error| OperationFailure::unchanged(&common.project_dir, error))?;
    let plan = planner(&selection.manifest)
        .map_err(|error| OperationFailure::unchanged(&selection.root_dir, error))?;
    let mode = if refresh {
        crate::application::install::InstallMode::Refresh
    } else {
        crate::application::install::InstallMode::Online
    };
    if dry_run {
        return crate::application::preview::run(
            &selection.root_dir,
            &selection.manifest_path,
            &selection.manifest,
            &plan.manifest,
            mode,
            common.registry_fixture.as_deref(),
            common.allow_unverified_registry_artifacts,
        )
        .map(LifecycleReport::Preview);
    }
    crate::application::install::run(
        crate::application::install::InstallRequest {
            project_dir: &selection.root_dir,
            target_manifest_path: &selection.manifest_path,
            mutation: crate::application::install::ManifestMutation::ReplaceManifest(
                crate::application::install::ManifestEdit {
                    expected: &selection.manifest,
                    updated: &plan.manifest,
                },
            ),
            store_root: common.store_dir.as_deref(),
            mode,
            registry_fixture: common.registry_fixture.as_deref(),
            allow_unverified_registry_artifacts: common.allow_unverified_registry_artifacts,
        },
        |event| crate::output::report_progress(event, json),
    )
    .map(LifecycleReport::Installed)
}

#[derive(Debug)]
enum LifecycleReport {
    Installed(crate::application::install::InstallReport),
    Preview(crate::application::preview::PreviewReport),
}

fn report(
    result: Result<LifecycleReport, OperationFailure>,
    json: bool,
    operation: &str,
    action: &str,
) -> ExitCode {
    match result {
        Ok(LifecycleReport::Preview(report)) => {
            crate::output::preview::report(&report, operation, json)
        }
        Ok(LifecycleReport::Installed(report)) => {
            if json {
                return crate::output::json::installed(&report, operation);
            }
            crate::output::report_warnings(&report.outcome.warnings);
            println!("{action} ({} package(s))", report.package_count);
            if operation == "rebuild" {
                for line in crate::output::install::Reporter::lifecycle_lines(&report.outcome) {
                    println!("{line}");
                }
            }

            ExitCode::SUCCESS
        }
        Err(error) => crate::output::json::failure_or_human(&error, operation, json),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        time::{SystemTime, UNIX_EPOCH},
    };

    #[test]
    fn peer_add_records_peer_without_installing_it_as_a_regular_root() {
        let project = std::env::temp_dir().join(format!(
            "tapid-peer-add-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&project).unwrap();
        let package = project.join("package.json");
        let fixture = project.join("registry.json");
        fs::write(&package, r#"{"name":"app","version":"1.0.0"}"#).unwrap();
        fs::write(
            &fixture,
            r#"{"packages":[{"registry":"https://jsr.io","name":"@scope/peer","version":"1.0.0","artifact":"https://jsr.io/@scope/peer/1.0.0.tgz"}]}"#,
        )
        .unwrap();

        let result = add(
            AddArgs {
                dry_run: false,
                packages: vec!["react@^18.0.0".into()],
                dev: false,
                optional: false,
                peer: true,
                common: CommonArgs {
                    project_dir: project.clone(),
                    workspace: None,
                    store_dir: Some(project.join("store")),
                    registry_fixture: Some(fixture),
                    allow_unverified_registry_artifacts: false,
                },
            },
            false,
        );

        assert_eq!(result, ExitCode::SUCCESS);
        let manifest = crate::commands::manifest::read_manifest(&package).unwrap();
        assert!(!manifest.dependencies().contains_key("react"));
        assert_eq!(
            manifest
                .peer_dependencies()
                .get("react")
                .map(String::as_str),
            Some("^18.0.0")
        );
        assert!(project.join("tapid.lock").is_file());
        fs::remove_dir_all(project).unwrap();
    }

    #[test]
    fn formats_all_outdated_fields_without_fabricating_missing_versions() {
        let entry = crate::application::lifecycle::OutdatedEntry {
            identity: "npm:foo".into(),
            kind: "dependencies".into(),
            declared: "^1.0.0".into(),
            locked: Some("1.0.0".into()),
            newest_compatible: Some("1.4.0".into()),
            newest_available: None,
            diagnostic: Some("registry metadata unavailable".into()),
        };
        assert_eq!(
            crate::application::lifecycle::format_outdated_entry(&entry),
            "npm:foo [dependencies] declared=^1.0.0 locked=1.0.0 compatible=1.4.0 available=unavailable diagnostic=registry metadata unavailable\n  compatible-change=minor compatible-lockfile=changed\n  available-change=unknown available-lockfile=unknown available-manifest=unknown"
        );
    }
}

#[cfg(test)]
mod stale_tests {
    use super::*;
    use tapid_test_support::TempProject;

    #[test]
    fn stale_lifecycle_request_preserves_intervening_manifest_edit() {
        let project = TempProject::new("stale-lifecycle").unwrap();
        project
            .write("package.json", br#"{"name":"app","version":"1.0.0"}"#)
            .unwrap();
        let newer = br#"{"name":"app","version":"1.0.0","description":"another writer"}"#;
        let fixture = project.write("registry.json", br#"{"packages":[{"registry":"https://jsr.io","name":"@scope/placeholder","version":"1.0.0","artifact":"unused"}]}"#).unwrap();
        let common = CommonArgs {
            project_dir: project.path().to_owned(),
            workspace: None,
            store_dir: Some(project.path().join("store")),
            registry_fixture: Some(fixture),
            allow_unverified_registry_artifacts: false,
        };
        let result = mutate_and_install(&common, false, false, false, |manifest| {
            let plan = crate::application::lifecycle::plan_add(
                manifest,
                &[crate::application::lifecycle::DependencyMutation {
                    name: "react".into(),
                    requirement: Some("^18.0.0".into()),
                    kind: DependencyKind::PeerDependencies,
                }],
            )?;
            project.write("package.json", newer).unwrap();
            Ok(plan)
        });
        assert_eq!(
            std::fs::read(project.path().join("package.json")).unwrap(),
            newer,
            "intervening edit was overwritten"
        );
        let failure = result.unwrap_err();
        assert_eq!(failure.error.kind.code(), "PROJECT_CHANGED");
        assert_eq!(
            failure.outcome.state,
            crate::application::outcome::ChangeState::Unchanged
        );
        assert_eq!(
            std::fs::read(project.path().join("package.json")).unwrap(),
            newer
        );
        for path in ["tapid.lock", "node_modules", "store"] {
            assert!(!project.path().join(path).exists(), "{path}");
        }
    }
}

#[cfg(test)]
mod stale_update_tests {
    use crate::application::{
        install::{InstallMode, InstallRequest, ManifestEdit, ManifestMutation, run},
        lifecycle::{SavePolicy, UpdateRequest, plan_update},
    };
    use tapid_test_support::TempProject;

    #[test]
    fn stale_named_update_preserves_intervening_manifest_edit() {
        let project = TempProject::new("stale-named-update").unwrap();
        let path = project
            .write(
                "package.json",
                br#"{"name":"app","version":"1.0.0","dependencies":{"react":"^18"}}"#,
            )
            .unwrap();
        let before = crate::commands::manifest::read_manifest_typed(&path).unwrap();
        let plan = plan_update(&before, &["react".into()], true).unwrap();
        let newer = br#"{"name":"app","version":"1.0.0","dependencies":{"react":"^19"},"description":"another writer"}"#;
        project.write("package.json", newer).unwrap();
        let failure = run(
            InstallRequest {
                project_dir: project.path(),
                target_manifest_path: &path,
                mutation: ManifestMutation::ReplaceManifest(ManifestEdit {
                    expected: &before,
                    updated: &plan.manifest,
                }),
                store_root: Some(&project.path().join("store")),
                mode: InstallMode::Update(UpdateRequest {
                    plan: &plan,
                    target: &path,
                    named: true,
                    original_root_digest: None,
                    save: Some(SavePolicy::Exact),
                }),
                registry_fixture: None,
                allow_unverified_registry_artifacts: false,
            },
            |_| {},
        )
        .unwrap_err();
        assert_eq!(failure.error.kind.code(), "PROJECT_CHANGED");
        assert_eq!(std::fs::read(path).unwrap(), newer);
        for path in ["tapid.lock", "node_modules", "store"] {
            assert!(!project.path().join(path).exists(), "{path}");
        }
    }
}
