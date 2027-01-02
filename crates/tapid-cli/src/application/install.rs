#[derive(Clone, Copy)]
pub(crate) enum Progress {
    Metadata(usize),
    Artifact(usize, usize),
    Replay(usize, usize),
    Materialization(usize, usize),
}

use super::outcome::{
    ChangeState, ErrorKind, OperationFailure, OperationOutcome, OperationalError, Warning,
};
use crate::commands::manifest::read_project_manifest;
use crate::filesystem::activation::ActivationLock;
use crate::{online, package_spec};
use std::{
    collections::BTreeMap,
    ffi::OsString,
    fs,
    path::{Path, PathBuf},
};
use tapid_linker::{ManagedRoot, NamedLayoutInput, plan_workspace_layout};
use tapid_lockfile::Lockfile;
use tapid_manifest::PackageManifest;
use tapid_store::Store;

#[derive(Clone, Copy)]
pub(crate) struct ManifestEdit<'a> {
    pub(crate) expected: &'a PackageManifest,
    pub(crate) updated: &'a PackageManifest,
}

#[derive(Debug)]
pub(crate) struct InstallReport {
    pub(crate) release_age: Option<tapid_policy::release_age::ReleaseAgeReport>,
    pub(crate) provenance: Option<Box<tapid_policy::provenance::ProvenanceReport>>,
    pub(crate) malware: Option<Box<tapid_policy::malware::MalwareReport>>,
    pub(crate) candidate_exclusions: crate::application::outcome::CandidateExclusions,
    pub(crate) package_count: usize,
    pub(crate) replayed: bool,
    pub(crate) package_changes: Option<PackageChanges>,
    pub(crate) outcome: OperationOutcome,
}

/// Counts exact registry lock records, not filesystem or cache reuse. A version
/// change has a different key and therefore counts as one addition and removal.
#[derive(Debug, Default)]
pub(crate) struct PackageChanges {
    pub(crate) added: usize,
    pub(crate) changed: usize,
    pub(crate) reused: usize,
    pub(crate) removed: usize,
    pub(crate) records: Vec<GraphChange>,
    pub(crate) omitted: usize,
}

#[derive(Debug, serde::Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub(crate) enum GraphChange {
    Package {
        identity: String,
        action: &'static str,
    },
    Workspace {
        identity: String,
        action: &'static str,
    },
    Root {
        name: String,
        before: Option<String>,
        after: Option<String>,
    },
}

pub(crate) const MAX_GRAPH_CHANGES: usize = 256;

impl PackageChanges {
    fn record(&mut self, record: GraphChange) {
        if self.records.len() < MAX_GRAPH_CHANGES {
            self.records.push(record);
        } else {
            self.omitted += 1;
        }
    }
    fn between(previous: Option<&[u8]>, current: &Lockfile) -> Option<Self> {
        let previous = match previous {
            Some(bytes) => Some(Lockfile::from_json(std::str::from_utf8(bytes).ok()?).ok()?),
            None => None,
        };
        let empty = BTreeMap::new();
        let before = previous.as_ref().map_or(&empty, Lockfile::packages);
        let after = current.packages();
        let mut changes = Self::default();
        for (key, package) in after {
            match before.get(key) {
                None => {
                    changes.added += 1;
                    changes.record(GraphChange::Package {
                        identity: key.to_owned(),
                        action: "added",
                    });
                }
                Some(prior) if prior == package => changes.reused += 1,
                Some(_) => {
                    changes.changed += 1;
                    changes.record(GraphChange::Package {
                        identity: key.to_owned(),
                        action: "changed",
                    });
                }
            }
        }
        for key in before.keys().filter(|key| !after.contains_key(*key)) {
            changes.removed += 1;
            changes.record(GraphChange::Package {
                identity: key.to_owned(),
                action: "removed",
            });
        }
        let empty = BTreeMap::new();
        let before_workspace = previous
            .as_ref()
            .map_or(&empty, Lockfile::workspace_packages);
        let after_workspace = current.workspace_packages();
        for (key, package) in after_workspace {
            let action = match before_workspace.get(key) {
                None => "added",
                Some(prior) if prior == package => continue,
                Some(_) => "changed",
            };
            changes.record(GraphChange::Workspace {
                identity: key.to_owned(),
                action,
            });
        }
        for key in before_workspace
            .keys()
            .filter(|key| !after_workspace.contains_key(*key))
        {
            changes.record(GraphChange::Workspace {
                identity: key.to_owned(),
                action: "removed",
            });
        }
        let empty = BTreeMap::new();
        let before_roots = previous.as_ref().map_or(&empty, Lockfile::root_bindings);
        let after_roots = current.root_bindings();
        let names = before_roots
            .keys()
            .chain(after_roots.keys())
            .collect::<std::collections::BTreeSet<_>>();
        for name in names {
            if before_roots.get(name) != after_roots.get(name) {
                changes.record(GraphChange::Root {
                    name: name.to_owned(),
                    before: before_roots.get(name).cloned(),
                    after: after_roots.get(name).cloned(),
                });
            }
        }
        Some(changes)
    }
}

struct InstallSession {
    candidate_exclusions: super::outcome::CandidateExclusions,
    hook_stages: Vec<super::dependency_scripts::BuildStage>,
    journal: Option<crate::filesystem::lifecycle_journal::LifecycleJournal>,
    lock_backup: Option<PathBuf>,
    // Keep the lock through explicit settlement, including error paths.
    lock: Option<ActivationLock>,
    outcome: OperationOutcome,
    mutated: bool,
    committed: bool,
    package_changes: Option<PackageChanges>,
}
impl InstallSession {
    fn new(project: &Path) -> Self {
        Self {
            hook_stages: Vec::new(),
            journal: None,
            lock_backup: None,
            lock: None,
            outcome: {
                let mut outcome = OperationOutcome::unchanged(project);
                outcome.lifecycle = Some(super::outcome::LifecycleReport::new());
                outcome
            },
            mutated: false,
            committed: false,
            package_changes: None,
            candidate_exclusions: Default::default(),
        }
    }

    fn fail(mut self, error: OperationalError) -> OperationFailure {
        let recovery = self.journal.as_mut().map(|journal| journal.settle());
        let mut recovery_error = match recovery {
            Some(Ok(true)) => {
                self.outcome.state = ChangeState::Committed;
                None
            }
            Some(Ok(false)) => {
                self.outcome.state = if self.mutated {
                    ChangeState::RolledBack
                } else {
                    ChangeState::Unchanged
                };
                self.outcome.changed_files.clear();
                None
            }
            Some(Err(recovery)) => {
                self.outcome.state = if self.committed {
                    ChangeState::CommittedCleanupPending
                } else {
                    ChangeState::RecoveryRequired
                };
                Some(OperationalError::new(ErrorKind::Recovery, recovery))
            }
            None => {
                if error.kind == ErrorKind::Recovery {
                    self.outcome.state = ChangeState::RecoveryRequired;
                }
                None
            }
        };
        if let Some(backup) = self.lock_backup.as_deref()
            && recovery_error.is_none()
            && backup.exists()
            && let Err(cleanup) = crate::filesystem::atomic::discard_lockfile_backup(Some(backup))
        {
            self.outcome.state = if matches!(
                self.outcome.state,
                ChangeState::Committed | ChangeState::CommittedCleanupPending
            ) {
                ChangeState::CommittedCleanupPending
            } else {
                ChangeState::RecoveryRequired
            };
            recovery_error = Some(OperationalError::new(ErrorKind::Recovery, cleanup));
        }
        OperationFailure::new(error, self.outcome, recovery_error)
    }
}

#[derive(Clone, Copy)]
pub(crate) enum InstallMode<'a> {
    Online,
    Update(super::lifecycle::UpdateRequest<'a>),
    Offline,
    Frozen,
    Ci,
    CiOffline,
}

impl<'a> InstallMode<'a> {
    /// `open` holds the additions to `target` that leave their version open.
    pub(crate) fn for_additions(
        open: Option<&'a super::lifecycle::LifecyclePlan>,
        target: &'a Path,
    ) -> Self {
        open.map_or(Self::Online, |plan| {
            Self::Update(super::lifecycle::UpdateRequest::for_additions(plan, target))
        })
    }
}

fn default_store_root_for<F>(platform: &str, mut environment: F) -> Result<PathBuf, String>
where
    F: FnMut(&str) -> Option<OsString>,
{
    fn absolute(value: OsString, variable: &str, platform: &str) -> Result<PathBuf, String> {
        let path = PathBuf::from(value);
        let target_absolute = if platform == "windows" {
            path.to_str().is_some_and(|value| {
                let bytes = value.as_bytes();
                (bytes.len() >= 3
                    && bytes[0].is_ascii_alphabetic()
                    && bytes[1] == b':'
                    && matches!(bytes[2], b'\\' | b'/'))
                    || value.starts_with("\\\\")
            })
        } else {
            path.to_string_lossy().starts_with('/')
        };
        if !target_absolute {
            return Err(format!("{variable} must contain an absolute path"));
        }
        Ok(path)
    }

    let root = match platform {
        "macos" => absolute(
            environment("HOME").ok_or("HOME is required to locate Tapid's verified store")?,
            "HOME",
            platform,
        )?
        .join("Library/Caches"),
        "windows" => absolute(
            environment("LOCALAPPDATA")
                .ok_or("LOCALAPPDATA is required to locate Tapid's verified store")?,
            "LOCALAPPDATA",
            platform,
        )?,
        _ => {
            if let Some(cache) = environment("XDG_CACHE_HOME") {
                absolute(cache, "XDG_CACHE_HOME", platform)?
            } else {
                absolute(
                    environment("HOME")
                        .ok_or("HOME is required to locate Tapid's verified store")?,
                    "HOME",
                    platform,
                )?
                .join(".cache")
            }
        }
    };
    Ok(root.join("tapid/store"))
}

pub(crate) fn default_store_root() -> Result<PathBuf, String> {
    default_store_root_for(std::env::consts::OS, |name| std::env::var_os(name))
}

pub(crate) enum ManifestMutation<'a> {
    None,
    AddPackage(&'a str),
    ReplaceManifest(ManifestEdit<'a>),
}

pub(crate) struct InstallRequest<'a> {
    pub(crate) project_dir: &'a Path,
    pub(crate) target_manifest_path: &'a Path,
    pub(crate) mutation: ManifestMutation<'a>,
    pub(crate) store_root: Option<&'a Path>,
    pub(crate) mode: InstallMode<'a>,
    pub(crate) registry_fixture: Option<&'a Path>,
    pub(crate) allow_unverified_registry_artifacts: bool,
}

pub(crate) fn run(
    request: InstallRequest<'_>,
    report_replay_progress: impl FnMut(Progress),
) -> Result<InstallReport, OperationFailure> {
    run_with_execution(
        request,
        super::dependency_scripts::ExecutionOverrides::default(),
        report_replay_progress,
    )
}

pub(crate) fn run_with_execution(
    request: InstallRequest<'_>,
    overrides: super::dependency_scripts::ExecutionOverrides,
    report_replay_progress: impl FnMut(Progress),
) -> Result<InstallReport, OperationFailure> {
    let InstallRequest {
        project_dir,
        mode,
        allow_unverified_registry_artifacts,
        ..
    } = request;
    let mut session = InstallSession::new(project_dir);
    let config = match load_layered_config(project_dir, &overrides) {
        Ok(config) => config,
        Err(error) => {
            return Err(session.fail(OperationalError::new(
                ErrorKind::RegistryConfiguration,
                error,
            )));
        }
    };
    if let Some(policy) = config.security.clone() {
        let decision = policy
            .unavailable_evidence()
            .expect("loaded policy is validated");
        if decision.decision == tapid_policy::Decision::Deny {
            return Err(session.fail(OperationalError::new(
                ErrorKind::SecurityEvidenceUnavailable,
                "POLICY_SECURITY_EVIDENCE_UNAVAILABLE: required authenticated security evidence is unavailable; no dependency hooks or activation were performed",
            )));
        }
        if decision.decision == tapid_policy::Decision::Warn {
            session
                .outcome
                .warnings
                .push(Warning::SecurityEvidenceUnavailable);
        }
    }
    session.outcome.warnings.extend(overrides.warnings());
    if allow_unverified_registry_artifacts
        && matches!(mode, InstallMode::Online | InstallMode::Update(_))
    {
        session
            .outcome
            .warnings
            .push(Warning::UnverifiedRegistryArtifactsAllowed);
    }
    let release_age_sink = overrides.release_age_sink.clone();
    let provenance_sink = overrides.provenance_sink.clone();
    let malware_check = overrides.malware_check.clone();
    match perform_install(&mut session, request, overrides, report_replay_progress) {
        Ok((package_count, replayed)) => {
            let malware = malware_check.report();
            session
                .outcome
                .warnings
                .extend(malware.as_ref().and_then(super::malware::not_checked));
            Ok(InstallReport {
                release_age: release_age_sink
                    .report()
                    .map(|report| with_advisory_hints(report, &session.outcome.project_dir)),
                provenance: provenance_sink.report().map(Box::new),
                malware: malware.map(Box::new),
                candidate_exclusions: session.candidate_exclusions,
                package_count,
                replayed,
                package_changes: session.package_changes,
                outcome: session.outcome,
            })
        }
        Err(error) => Err(session.fail(error)),
    }
}

/// Adds the opt-in OSV notice to the release-age report. It only informs; nothing it
/// finds changes what was selected or held back.
fn with_advisory_hints(
    mut report: tapid_policy::release_age::ReleaseAgeReport,
    project_dir: &Path,
) -> tapid_policy::release_age::ReleaseAgeReport {
    if report.advisory_hints != tapid_policy::release_age::AdvisoryHints::Osv {
        return report;
    }
    match super::advisory_hints::collect(
        project_dir,
        &report.rejected,
        &mut super::advisory_hints::osv_online,
    ) {
        Ok(hints) => report.hints = hints,
        Err(code) => report.hints_unavailable = Some(code.to_owned()),
    }
    report
}

/// Loads project configuration and applies this invocation's release-age flags.
/// Every resolution pass loads through here so flags cannot be skipped by a reload.
fn load_layered_config(
    project_dir: &Path,
    overrides: &super::dependency_scripts::ExecutionOverrides,
) -> Result<crate::registry::RegistryConfig, String> {
    let config = load_reporting_config(project_dir, overrides)?;
    // Whether a flag weakens the rule depends on the organization's, which only
    // resolution reads; [`load_resolution_config`] judges the flags then.
    if super::organization::token().is_some() {
        // A replay never gets there, so refuse malformed values here. Interactively,
        // layering checks the values without asking whether they weaken a rule.
        let mut check = crate::registry::RegistryConfig::default();
        let anyone = tapid_policy::release_age::Invocation::Interactive;
        check.layer_release_age(&overrides.release_age, anyone)?;
        check.layer_provenance(&overrides.provenance, anyone)?;
        return Ok(config);
    }
    layer_flags(config, overrides)
}

fn load_reporting_config(
    project_dir: &Path,
    overrides: &super::dependency_scripts::ExecutionOverrides,
) -> Result<crate::registry::RegistryConfig, String> {
    Ok(crate::registry::RegistryConfig::load(project_dir)?
        .with_release_age_sink(&overrides.release_age_sink)
        .with_provenance_sink(&overrides.provenance_sink)
        .with_malware_check(&overrides.malware_check)
        .with_security_fixes(&overrides.security_fixes)
        .with_fix_index(overrides.fix_index.clone()))
}

fn layer_flags(
    mut config: crate::registry::RegistryConfig,
    overrides: &super::dependency_scripts::ExecutionOverrides,
) -> Result<crate::registry::RegistryConfig, String> {
    config.layer_release_age(&overrides.release_age, overrides.invocation())?;
    config.layer_provenance(&overrides.provenance, overrides.invocation())?;
    Ok(config)
}

/// [`load_layered_config`] with the organization's rules between the committed file and
/// the flags. Only resolution needs them, so a lockfile replay never contacts the portal.
fn load_resolution_config(
    project_dir: &Path,
    overrides: &super::dependency_scripts::ExecutionOverrides,
    warnings: &mut Vec<Warning>,
) -> Result<crate::registry::RegistryConfig, String> {
    let config = load_reporting_config(project_dir, overrides)?;
    layer_flags(
        super::organization::apply(config, super::organization::Cache::Update, warnings)?,
        overrides,
    )
}

fn perform_install(
    session: &mut InstallSession,
    request: InstallRequest<'_>,
    overrides: super::dependency_scripts::ExecutionOverrides,
    mut report_replay_progress: impl FnMut(Progress),
) -> Result<(usize, bool), OperationalError> {
    let InstallRequest {
        target_manifest_path,
        mutation,
        store_root,
        mode,
        registry_fixture,
        allow_unverified_registry_artifacts,
        ..
    } = request;
    let (manifest_override, package) = match mutation {
        ManifestMutation::None => (None, None),
        ManifestMutation::AddPackage(package) => (None, Some(package)),
        ManifestMutation::ReplaceManifest(manifest) => (Some(manifest), None),
    };
    let offline = matches!(mode, InstallMode::Offline | InstallMode::CiOffline);
    let ci = matches!(mode, InstallMode::Ci | InstallMode::CiOffline);
    let frozen = matches!(mode, InstallMode::Frozen) || ci;
    if overrides.enabled() && (offline || frozen || allow_unverified_registry_artifacts) {
        return Err(OperationalError::new(
            ErrorKind::InvalidRequest,
            "dependency execution overrides require an online install with verified registry artifacts",
        ));
    }
    if package.is_some() && (offline || frozen) {
        return Err(OperationalError::new(
            ErrorKind::InvalidRequest,
            "a package argument cannot be used with --offline or --frozen",
        ));
    }
    if allow_unverified_registry_artifacts && (offline || frozen) {
        return Err(OperationalError::new(
            ErrorKind::InvalidRequest,
            "--allow-unverified-registry-artifacts cannot be used with --offline or --frozen",
        ));
    }
    let project_dir = fs::canonicalize(&session.outcome.project_dir).map_err(|error| {
        OperationalError::from_source(ErrorKind::Project, error).context(format!(
            "cannot access project directory '{}'",
            session.outcome.project_dir.display()
        ))
    })?;
    if !project_dir.is_dir() {
        return Err(OperationalError::new(
            ErrorKind::Project,
            format!(
                "project directory is not a directory: {}",
                project_dir.display()
            ),
        ));
    }
    session.outcome.project_dir = project_dir.clone();
    let target_candidate = if target_manifest_path.is_absolute() {
        target_manifest_path.to_path_buf()
    } else {
        project_dir.join(target_manifest_path)
    };
    let target_metadata = fs::symlink_metadata(&target_candidate).map_err(|error| {
        OperationalError::from_read(ErrorKind::Manifest, error, &target_candidate)
    })?;
    if !target_metadata.file_type().is_file() {
        return Err(OperationalError::new(
            ErrorKind::Manifest,
            "target package.json must be a regular, non-symlink file",
        ));
    }
    let manifest_path = fs::canonicalize(&target_candidate).map_err(|error| {
        OperationalError::from_source(ErrorKind::Manifest, error)
            .context("cannot resolve target package.json")
    })?;
    if !manifest_path.starts_with(&project_dir) {
        return Err(OperationalError::new(
            ErrorKind::Manifest,
            "target package.json must be contained beneath workspace root",
        ));
    }
    let preflight_manifest =
        read_project_manifest(&project_dir, &project_dir.join("package.json"))?;
    online::validate_manifest_roots(&project_dir, &preflight_manifest)?;
    if let Some(updated) = manifest_override {
        online::validate_manifest_roots(&project_dir, updated.updated)?;
    }
    if let Some(spec) = package {
        let (name, requirement, _) = package_spec::addition(spec);
        let requirement = requirement.as_ref();
        if manifest_path != project_dir.join("package.json")
            && online::copied_declaration(requirement)?.is_some()
        {
            return Err(OperationalError::new(
                ErrorKind::InvalidRequest,
                format!(
                    "copied workspace member dependency '{name}' is unsupported; declare copied artifacts at the project root"
                ),
            ));
        }
        let candidate = read_project_manifest(&project_dir, &manifest_path)?
            .with_dependency(name, requirement)
            .map_err(|error| OperationalError::from_source(ErrorKind::InvalidRequest, error))?;
        online::validate_manifest_roots(&project_dir, &candidate)?;
    }
    let lock_path = project_dir.join("tapid.lock");
    // Preserve preflight rejection without activating anything. Pending recovery
    // must run first because its snapshot may replace the current lock format.
    if !crate::filesystem::lifecycle_journal::has_pending(&project_dir)
        .map_err(|error| OperationalError::new(ErrorKind::Recovery, error))?
        && lock_path.is_file()
    {
        let bytes = fs::read(&lock_path)
            .map_err(|error| OperationalError::from_source(ErrorKind::Lockfile, error))?;
        parse_install_lock(&bytes, &lock_path, ci, overrides.clone())?;
    }
    #[cfg(test)]
    outcome_tests::checkpoint("before_acquire", &project_dir, "")?;
    session.lock = Some(ActivationLock::acquire(&project_dir)?);
    let activation_lock = session.lock.as_ref().expect("project lock acquired");
    if activation_lock.recovered {
        session
            .outcome
            .warnings
            .push(Warning::PreviousTransactionRecovered);
    }
    if cfg!(debug_assertions) && std::env::var_os("TAPID_TEST_RECOVER_ONLY").is_some() {
        return Ok((0, false));
    }
    let lifecycle_policy = super::dependency_scripts::load_policy(&project_dir)?;
    let current_manifest = read_project_manifest(&project_dir, &manifest_path)?;
    if let Some(edit) = manifest_override
        && edit.expected != &current_manifest
    {
        return Err(OperationalError::new(
            ErrorKind::ProjectChanged,
            "package.json changed after planning; retry the dependency command against the current manifest",
        ));
    }
    let original_manifest = fs::read(&manifest_path).map_err(|error| {
        OperationalError::from_source(ErrorKind::Transaction, error)
            .context("cannot preserve package.json for recovery")
    })?;
    let original_lock = match fs::read(&lock_path) {
        Ok(bytes) => Some(bytes),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => {
            return Err(OperationalError::from_source(ErrorKind::Transaction, error)
                .context("cannot preserve tapid.lock for recovery"));
        }
    };
    // Recovery may restore a different lock format. Classify the current snapshot
    // under the project lock, before choosing native replay or npm hydration.
    let current_lock = original_lock
        .as_deref()
        .map(|bytes| parse_install_lock(bytes, &lock_path, ci, overrides.clone()))
        .transpose()?;
    let (previous_lock, mut imported) = match current_lock {
        Some(InstallLock::Native(lock)) => (Some(lock), None),
        Some(InstallLock::Imported(lock)) => (None, Some(lock)),
        None => (None, None),
    };
    if package.is_some() || manifest_override.is_some() {
        imported = None;
    }
    if offline || frozen || manifest_override.is_some() || package.is_some() {
        session.journal = Some(
            crate::filesystem::lifecycle_journal::LifecycleJournal::begin(
                &project_dir,
                &manifest_path,
                activation_lock.owner_line(),
                &original_manifest,
                original_lock.as_deref(),
            )
            .map_err(|error| OperationalError::new(ErrorKind::Transaction, error))?,
        );
    }
    let original_root_digest = online::root_digest(&project_dir)?;
    let preserve_manifest_bytes = matches!(mode, InstallMode::Update(request) if request.save.is_none())
        && manifest_override.is_some_and(|edit| edit.updated == &current_manifest);
    let manifest = if let Some(updated) = manifest_override {
        updated.updated.clone()
    } else if let Some(spec) = package {
        let (name, requirement, _) = package_spec::addition(spec);
        current_manifest
            .with_dependency(name, &requirement)
            .map_err(|error| {
                OperationalError::from_source(ErrorKind::InvalidRequest, error)
                    .context(format!("cannot add dependency '{spec}'"))
            })?
    } else {
        current_manifest
    };
    if (manifest_override.is_some() || package.is_some()) && !preserve_manifest_bytes {
        let bytes = manifest.to_json();
        if bytes.as_bytes() != original_manifest {
            session.outcome.changed_files.push(manifest_path.clone());
        }
        session.mutated = true;
        fs::write(&manifest_path, bytes).map_err(|error| {
            OperationalError::from_source(ErrorKind::Transaction, error)
                .context("cannot update package.json")
        })?;
        #[cfg(test)]
        outcome_tests::checkpoint(
            "manifest_written",
            &project_dir,
            activation_lock.owner_line(),
        )?;
    }
    let root_manifest_path = project_dir.join("package.json");
    let root_manifest = if manifest_path == root_manifest_path {
        manifest.clone()
    } else {
        read_project_manifest(&project_dir, &root_manifest_path)?
    };
    let store = Store::new(match store_root {
        Some(path) => path.to_owned(),
        None => {
            default_store_root().map_err(|error| OperationalError::new(ErrorKind::Store, error))?
        }
    });
    let mut replayable = true;
    if let Some(lock) = &previous_lock {
        match lock.validate_replay(lock.root_manifest_digest()) {
            Ok(()) => {}
            Err(tapid_lockfile::LockfileError::UnverifiedRegistryArtifact(_))
                if allow_unverified_registry_artifacts
                    && matches!(mode, InstallMode::Online | InstallMode::Update(_)) =>
            {
                // Compatibility installs must resolve these entries again, never replay them.
                replayable = false;
            }
            Err(error) => return Err(OperationalError::from(error)),
        }
    }
    let open_addition = super::lifecycle::open_additions(
        &manifest,
        package.map(|spec| (tapid_manifest::DependencyKind::Dependencies, spec)),
    );
    let update = match (mode, &open_addition) {
        (InstallMode::Update(request), _) => Some(request),
        (_, Some(plan)) => Some(super::lifecycle::UpdateRequest::for_additions(
            plan,
            &manifest_path,
        )),
        _ => None,
    }
    .map(|mut request| {
        request.original_root_digest = Some(&original_root_digest);
        request
    });
    let preserve =
        matches!(mode, InstallMode::Online) || update.is_some_and(|request| request.named);
    let replay_existing = if preserve && update.is_none() {
        if let Some(lock) = &previous_lock {
            let registry_config = load_layered_config(&project_dir, &overrides)
                .map_err(|error| OperationalError::new(ErrorKind::RegistryConfiguration, error))?;
            super::replay::can_replay_online(
                &project_dir,
                lock,
                &registry_config,
                &lifecycle_policy,
                &root_manifest,
            )? && replayable
                && !overrides.enabled()
        } else {
            false
        }
    } else {
        false
    };
    if imported.is_some() {
        session.outcome.lifecycle.as_mut().unwrap().reason = Some("imported_lock");
    }
    if imported.is_some() || !offline && !frozen && !replay_existing {
        // An imported lock already pins every version, so hydrating it resolves nothing.
        let registry_config = if imported.is_some() {
            load_layered_config(&project_dir, &overrides)
        } else {
            load_resolution_config(&project_dir, &overrides, &mut session.outcome.warnings)
        }
        .map_err(|error| OperationalError::new(ErrorKind::RegistryConfiguration, error))?;
        let online::PreparedInstall {
            peer_conflicts,
            candidate_exclusions,
            mut lock,
            layout:
                online::PreparedLayout {
                    mut input,
                    mut trees,
                    workspace: mut workspace_plan,
                },
            transaction: mut store_transaction,
        } = if let Some(imported) = imported.as_mut() {
            online::fetch_imported(
                imported,
                &project_dir,
                &store,
                offline,
                registry_fixture,
                &registry_config,
            )?
        } else {
            online::resolve_and_fetch_with_lock(
                &project_dir,
                &root_manifest,
                &store,
                registry_fixture,
                allow_unverified_registry_artifacts,
                &registry_config,
                if preserve {
                    previous_lock.as_ref()
                } else {
                    None
                },
                update,
                &mut report_replay_progress,
            )?
        };
        session.candidate_exclusions = candidate_exclusions;
        for conflict in peer_conflicts {
            session
                .outcome
                .bounded_warning(Warning::PeerDependencyMismatch(Box::new(conflict)));
        }

        session
            .outcome
            .lifecycle
            .as_mut()
            .unwrap()
            .selected_packages = Some(lock.packages().len());
        // Resolution may have saved the declarations that were there before.
        if update.is_some_and(|request| request.save.is_some())
            && fs::read(&manifest_path).is_ok_and(|bytes| bytes == original_manifest)
        {
            session
                .outcome
                .changed_files
                .retain(|path| path != &manifest_path);
        }
        if let (Some(request), Some(previous)) = (
            update.filter(|request| request.is_update()),
            previous_lock.as_ref(),
        ) {
            session
                .outcome
                .warnings
                .extend(super::lifecycle::update_change_warnings(
                    &project_dir,
                    request,
                    previous,
                    &lock,
                )?);
        }

        if session.journal.is_none() {
            session.journal = Some(
                crate::filesystem::lifecycle_journal::LifecycleJournal::begin(
                    &project_dir,
                    &manifest_path,
                    activation_lock.owner_line(),
                    &original_manifest,
                    original_lock.as_deref(),
                )
                .map_err(|error| OperationalError::new(ErrorKind::Transaction, error))?,
            );
        }
        workspace_plan
            .include_owned_members()
            .map_err(|e| OperationalError::new(ErrorKind::Materialization, e))?;
        let journal = session.journal.as_mut().expect("lifecycle journal created");
        journal
            .set_member_roots(workspace_plan.members.keys())
            .map_err(|e| OperationalError::new(ErrorKind::Transaction, e))?;
        journal
            .set_store_root(store.root())
            .map_err(|error| OperationalError::new(ErrorKind::Transaction, error))?;
        let mut lifecycle_snapshots = Vec::new();
        if imported.is_none() {
            super::dependency_scripts::apply(
                &project_dir,
                &lifecycle_policy,
                overrides,
                &mut session.hook_stages,
                &mut lock,
                &mut input,
                &mut trees,
                &store,
                Some(&mut store_transaction),
                activation_lock,
                &mut lifecycle_snapshots,
                &mut session.outcome,
            )?;
            workspace_plan.sync_member_trees(&mut input);
        }
        let lock_json = if let Some(imported) = imported.as_ref() {
            imported
                .to_json()
                .map_err(|e| OperationalError::new(ErrorKind::Lockfile, e.to_string()))?
        } else {
            lock.to_json().map_err(|error| {
                OperationalError::from(error).context("cannot serialize lockfile")
            })?
        };
        session.mutated = true;
        let publication = store_transaction
            .publish_for_lifecycle(&journal.coordinator_path())
            .map_err(|error| {
                OperationalError::from(error).context("cannot publish verified store trees")
            })?;
        crate::filesystem::activation::test_crash_at("store_published");
        let mut layout = online::PreparedLayout {
            input,
            trees,
            workspace: workspace_plan,
        };
        layout.rebase(&publication);
        let online::PreparedLayout {
            input,
            trees,
            workspace: workspace_plan,
        } = layout;
        if original_lock.as_deref() != Some(lock_json.as_bytes()) {
            session.outcome.changed_files.push(lock_path.clone());
        }
        let lock_backup = crate::filesystem::atomic::replace_lockfile(&lock_path, &lock_json)
            .map_err(|error| {
                OperationalError::new(ErrorKind::Transaction, error)
                    .context(format!("cannot replace lockfile {}", lock_path.display()))
            })?;
        session.lock_backup = lock_backup.clone();
        crate::filesystem::activation::test_crash_at("lockfile_replaced");
        session
            .outcome
            .changed_files
            .push(project_dir.join("node_modules"));
        session
            .outcome
            .warnings
            .extend(missing_folders(&workspace_plan.links));
        if let Err(error) = materialize_install(
            &project_dir,
            input,
            trees,
            workspace_plan,
            activation_lock,
            true,
            &mut report_replay_progress,
        ) {
            if crate::filesystem::atomic::rollback_lockfile(&lock_path, lock_backup.as_deref())
                .is_ok()
            {
                session.lock_backup = None;
            }
            // The journal's explicit settlement verifies recovery even when these
            // immediate rollback attempts fail.
            let _ = publication.rollback();
            return Err(error);
        }
        crate::filesystem::activation::test_crash_at("activation_complete");
        journal
            .mark_committed()
            .map_err(|error| OperationalError::new(ErrorKind::Transaction, error))?;
        session.committed = true;
        #[cfg(test)]
        super::dependency_edit_evaluation::observe(|counts| counts.durable_decisions += 1);
        session.outcome.state = ChangeState::Committed;
        crate::filesystem::activation::test_crash_at("commit_decision");
        publication.commit().map_err(|error| {
            OperationalError::from(error).context("cannot finalize verified store transaction")
        })?;
        #[cfg(test)]
        outcome_tests::checkpoint("after_commit", &project_dir, activation_lock.owner_line())?;
        crate::filesystem::atomic::discard_lockfile_backup(lock_backup.as_deref()).map_err(
            |error| {
                OperationalError::new(ErrorKind::Transaction, error)
                    .context("cannot discard lockfile backup")
            },
        )?;
        session.lock_backup = None;
        journal
            .finish()
            .map_err(|error| OperationalError::new(ErrorKind::Transaction, error))?;
        session.package_changes = PackageChanges::between(original_lock.as_deref(), &lock);
        return Ok((lock.packages().len(), imported.is_some()));
    }
    if !lock_path.is_file() {
        return Err(OperationalError::new(
            ErrorKind::LockfileMissing,
            format!(
                "{} install requires tapid.lock: {}",
                if ci {
                    "ci"
                } else if offline {
                    "offline"
                } else {
                    "frozen"
                },
                lock_path.display()
            ),
        ));
    }
    let lock = read_lock(&lock_path)?;
    session.package_changes = PackageChanges::between(original_lock.as_deref(), &lock);
    let current_manifest_digest = fs::read(project_dir.join("package.json"))
        .map(|bytes| crate::filesystem::atomic::digest_bytes(&bytes))
        .map_err(|error| {
            OperationalError::from_source(ErrorKind::Manifest, error)
                .context("cannot read root manifest for lockfile replay")
        })?;
    lock.validate_replay(&current_manifest_digest)
        .map_err(|error| {
            OperationalError::from(error)
                .at_manifest(&project_dir.join("package.json"))
                .context(format!("invalid lockfile {}", lock_path.display()))
        })?;
    let registry_config = crate::registry::RegistryConfig::load(&project_dir)
        .map_err(|error| OperationalError::new(ErrorKind::RegistryConfiguration, error))?
        .with_malware_check(&overrides.malware_check);
    let workspace = online::workspace_materialization(&project_dir, &registry_config)?;
    if !online::workspace_matches_lock(&workspace, &lock) {
        return Err(
            "workspace membership or member manifest changed; regenerate tapid.lock with an online install"
                .into(),
        );
    }
    let workspace_registry_dependencies = online::resolved_workspace_registry_dependencies(
        &root_manifest,
        &workspace,
        &registry_config,
    )?;
    super::replay::validate_workspace_dependency_edges(
        &workspace,
        &workspace_registry_dependencies,
        &lock,
    )?;
    crate::application::replay::validate_root_bindings(&lock, &root_manifest, &registry_config)?;
    session
        .outcome
        .lifecycle
        .as_mut()
        .unwrap()
        .selected_packages = Some(lock.packages().len());
    if ci {
        online::validate_locked_artifact_sources(&lock, registry_fixture)?;
    }
    registry_config.malware_check().require_clean_lock(
        &registry_config,
        &lock,
        super::malware::Evidence::of(offline, registry_fixture.is_some()),
    )?;
    store.recover_transactions().map_err(|error| {
        OperationalError::from(error).context("cannot prepare shared store for recovery")
    })?;
    if session.journal.is_none() {
        session.journal = Some(
            crate::filesystem::lifecycle_journal::LifecycleJournal::begin(
                &project_dir,
                &manifest_path,
                activation_lock.owner_line(),
                &original_manifest,
                original_lock.as_deref(),
            )
            .map_err(|error| OperationalError::new(ErrorKind::Transaction, error))?,
        );
    }
    let member_dirs = online::workspace_member_dirs(&project_dir, &workspace);
    let mut workspace_plan = online::WorkspaceInstallPlan::from(workspace.links);
    workspace_plan
        .reserve_member_directories(&lock, &member_dirs)
        .map_err(|e| OperationalError::new(ErrorKind::Materialization, e))?;
    workspace_plan
        .include_owned_members()
        .map_err(|e| OperationalError::new(ErrorKind::Materialization, e))?;
    let journal = session.journal.as_mut().expect("replay journal created");
    journal
        .set_member_roots(workspace_plan.members.keys())
        .map_err(|e| OperationalError::new(ErrorKind::Transaction, e))?;
    journal
        .set_store_root(store.root())
        .map_err(|error| OperationalError::new(ErrorKind::Transaction, error))?;
    online::validate_locked_files(&project_dir, &lock)?;
    if !online::validate_locked_routes(&lock, &registry_config)? {
        return Err(OperationalError::new(
            ErrorKind::Lockfile,
            "locked packages target a different platform; regenerate tapid.lock with tapid update and review the resulting changes",
        ));
    }
    if !offline
        && (ci
            || lock
                .packages()
                .values()
                .any(|p| !p.derived_hooks().is_empty()))
    {
        let online::PreparedLockedInstall {
            layout:
                online::PreparedLayout {
                    mut input,
                    mut trees,
                    ..
                },
            transaction,
            snapshots: _cached_snapshots,
            member_dependencies,
        } = online::prepare_locked_install(
            &lock,
            &root_manifest,
            &store,
            &registry_config,
            registry_fixture,
            &project_dir,
            frozen,
            |completed, total| report_replay_progress(Progress::Replay(completed, total)),
        )?;
        workspace_plan
            .place_member_dependencies(&mut input, member_dependencies, &member_dirs)
            .map_err(|e| OperationalError::new(ErrorKind::Materialization, e))?;
        let mut lifecycle_snapshots = Vec::new();
        super::dependency_scripts::apply(
            &project_dir,
            &lifecycle_policy,
            overrides,
            &mut session.hook_stages,
            &mut lock.clone(),
            &mut input,
            &mut trees,
            &store,
            None,
            activation_lock,
            &mut lifecycle_snapshots,
            &mut session.outcome,
        )?;
        workspace_plan.sync_member_trees(&mut input);
        session.mutated = true;
        let publication = transaction
            .publish_for_lifecycle(&journal.coordinator_path())
            .map_err(OperationalError::from)?;
        crate::filesystem::activation::test_crash_at("store_published");
        let mut layout = online::PreparedLayout {
            input,
            trees,
            workspace: workspace_plan,
        };
        layout.rebase(&publication);
        let online::PreparedLayout {
            input,
            trees,
            workspace: workspace_plan,
        } = layout;
        session
            .outcome
            .changed_files
            .push(project_dir.join("node_modules"));
        session
            .outcome
            .warnings
            .extend(missing_folders(&workspace_plan.links));
        materialize_install(
            &project_dir,
            input,
            trees,
            workspace_plan,
            activation_lock,
            true,
            &mut report_replay_progress,
        )?;
        crate::filesystem::activation::test_crash_at("activation_complete");
        journal
            .mark_committed()
            .map_err(|error| OperationalError::new(ErrorKind::Transaction, error))?;
        session.committed = true;
        session.outcome.state = ChangeState::Committed;
        crate::filesystem::activation::test_crash_at("commit_decision");
        publication.commit().map_err(OperationalError::from)?;
        journal
            .finish()
            .map_err(|error| OperationalError::new(ErrorKind::Transaction, error))?;
        return Ok((lock.packages().len(), true));
    }
    let mut publication = None;
    if !offline
        && let Some(transaction) = online::hydrate_locked(
            &lock,
            &store,
            &registry_config,
            registry_fixture,
            &project_dir,
            frozen,
        )?
    {
        session.mutated = true;
        publication = Some(
            transaction
                .publish_for_lifecycle(&journal.coordinator_path())
                .map_err(OperationalError::from)?,
        );
        crate::filesystem::activation::test_crash_at("store_published");
    }
    let crate::application::replay::ReplayInput {
        mut input,
        mut trees,
        mut snapshots,
        member_dependencies,
    } = crate::application::replay::replay_input_with_publication(
        &lock,
        &root_manifest,
        &store,
        &registry_config,
        |completed, total| report_replay_progress(Progress::Replay(completed, total)),
        publication.as_ref(),
    )?;
    workspace_plan
        .place_member_dependencies(&mut input, member_dependencies, &member_dirs)
        .map_err(|e| OperationalError::new(ErrorKind::Materialization, e))?;
    super::dependency_scripts::apply(
        &project_dir,
        &lifecycle_policy,
        overrides,
        &mut session.hook_stages,
        &mut lock.clone(),
        &mut input,
        &mut trees,
        &store,
        None,
        activation_lock,
        &mut snapshots,
        &mut session.outcome,
    )?;
    workspace_plan.sync_member_trees(&mut input);
    session.mutated = true;
    session
        .outcome
        .changed_files
        .push(project_dir.join("node_modules"));
    session
        .outcome
        .warnings
        .extend(missing_folders(&workspace_plan.links));
    materialize_with_lock(
        &project_dir,
        input,
        trees,
        workspace_plan,
        true,
        activation_lock,
        true,
        &mut report_replay_progress,
    )?;
    crate::filesystem::activation::test_crash_at("activation_complete");
    journal
        .mark_committed()
        .map_err(|error| OperationalError::new(ErrorKind::Transaction, error))?;
    session.committed = true;
    session.outcome.state = ChangeState::Committed;
    crate::filesystem::activation::test_crash_at("commit_decision");
    if let Some(publication) = publication {
        publication.commit().map_err(OperationalError::from)?;
    }
    journal
        .finish()
        .map_err(|error| OperationalError::new(ErrorKind::Transaction, error))?;
    Ok((lock.packages().len(), true))
}

enum InstallLock {
    Native(Lockfile),
    Imported(tapid_lockfile::ImportedNpmLockfile),
}

fn parse_install_lock(
    bytes: &[u8],
    path: &Path,
    ci: bool,
    overrides: super::dependency_scripts::ExecutionOverrides,
) -> Result<InstallLock, OperationalError> {
    let input = std::str::from_utf8(bytes)
        .map_err(|error| OperationalError::from_source(ErrorKind::Lockfile, error))?;
    let lock = if serde_json::from_str::<serde_json::Value>(input)
        .ok()
        .is_some_and(|value| value["lockfileVersion"] == 8)
    {
        tapid_lockfile::ImportedNpmLockfile::from_json(input)
            .map(InstallLock::Imported)
            .map_err(|error| OperationalError::new(ErrorKind::Lockfile, error.to_string()))?
    } else {
        Lockfile::from_json(input)
            .map(InstallLock::Native)
            .map_err(|error| {
                OperationalError::from(error)
                    .context(format!("invalid lockfile {}", path.display()))
            })?
    };
    if overrides.enabled() && matches!(lock, InstallLock::Imported(_)) {
        return Err(OperationalError::new(
            ErrorKind::InvalidRequest,
            "dependency execution overrides are unavailable for imported npm locks; create an ordinary Tapid lock first",
        ));
    }
    if ci && matches!(lock, InstallLock::Imported(_)) {
        return Err(OperationalError::new(
            ErrorKind::Lockfile,
            "ci requires an ordinary verified-tree lock; use install --frozen to install imported npm locks",
        ));
    }
    Ok(lock)
}

fn read_lock(path: &Path) -> Result<Lockfile, OperationalError> {
    let bytes = fs::read_to_string(path).map_err(|error| {
        OperationalError::from_source(ErrorKind::Lockfile, error)
            .context(format!("invalid lockfile {}", path.display()))
    })?;
    Lockfile::from_json(&bytes).map_err(|error| {
        OperationalError::from(error).context(format!("invalid lockfile {}", path.display()))
    })
}

fn missing_folders(links: &tapid_linker::WorkspaceLinkPlan) -> impl Iterator<Item = Warning> {
    let missing = links.folders.iter().filter(|link| !link.source.exists());
    missing.map(|link| Warning::LinkedFolderMissing {
        package: link.name.to_string(),
        folder: link.source.clone(),
    })
}

fn materialize_install(
    project_dir: &Path,
    input: NamedLayoutInput,
    trees: BTreeMap<String, PathBuf>,
    workspace_plan: online::WorkspaceInstallPlan,
    activation_lock: &ActivationLock,
    preserve_previous: bool,
    mut progress: impl FnMut(Progress),
) -> Result<(), OperationalError> {
    materialize_with_lock(
        project_dir,
        input,
        trees,
        workspace_plan,
        false,
        activation_lock,
        preserve_previous,
        &mut progress,
    )
}

#[allow(clippy::too_many_arguments)]
fn materialize_with_lock(
    project_dir: &Path,
    input: NamedLayoutInput,
    trees: BTreeMap<String, PathBuf>,
    workspace_plan: online::WorkspaceInstallPlan,
    replayed: bool,
    activation_lock: &ActivationLock,
    preserve_previous: bool,
    mut progress: impl FnMut(Progress),
) -> Result<(), OperationalError> {
    let mut stages = Vec::new();
    let result = (|| {
        // Finish every stage before replacing any live tree.
        for (member, member_plan) in &workspace_plan.members {
            let stage = stage_layout(
                project_dir,
                member,
                &member_plan.input,
                &trees,
                &member_plan.links,
                replayed,
                activation_lock,
                &mut progress,
            )?;
            stages.push((member.clone(), stage, member_plan.links.clone()));
        }
        let stage = stage_layout(
            project_dir,
            project_dir,
            &input,
            &trees,
            &workspace_plan.links,
            replayed,
            activation_lock,
            &mut progress,
        )?;
        stages.push((project_dir.to_owned(), stage, workspace_plan.links));
        for (root, stage, links) in &stages {
            if root != project_dir {
                crate::filesystem::lifecycle_journal::validate_member_root(project_dir, root)
                    .map_err(|e| OperationalError::new(ErrorKind::Materialization, e))?;
            }
            #[cfg(test)]
            super::dependency_edit_evaluation::observe(|counts| counts.activations += 1);
            crate::filesystem::activation::activate_node_modules_with_preflight(
                root,
                stage,
                activation_lock,
                preserve_previous,
                || crate::filesystem::tree::validate_workspace_links(project_dir, stage, links),
            )
            .map_err(|e| OperationalError::new(ErrorKind::Materialization, e))?;
            if root != project_dir {
                crate::filesystem::activation::test_crash_at("workspace_member_activated");
            }
        }
        Ok(())
    })();
    for (_, stage, _) in stages {
        let _ = fs::remove_dir_all(stage);
    }
    result
}

#[allow(clippy::too_many_arguments)]
fn stage_layout(
    workspace_root: &Path,
    project: &Path,
    input: &NamedLayoutInput,
    trees: &BTreeMap<String, PathBuf>,
    links: &tapid_linker::WorkspaceLinkPlan,
    replayed: bool,
    activation_lock: &ActivationLock,
    mut progress: impl FnMut(Progress),
) -> Result<PathBuf, OperationalError> {
    #[cfg(test)]
    outcome_tests::checkpoint("before_stage", workspace_root, activation_lock.owner_line())?;
    if project != workspace_root {
        crate::filesystem::lifecycle_journal::validate_member_root(workspace_root, project)
            .map_err(|e| OperationalError::new(ErrorKind::Materialization, e))?;
    }
    let root = ManagedRoot::new(project)
        .map_err(|e| OperationalError::from_source(ErrorKind::Materialization, e))?;
    let plan = plan_workspace_layout(
        root,
        input.clone(),
        links,
        crate::application::replay::current_platform(),
    )
    .map_err(|e| OperationalError::from_source(ErrorKind::Materialization, e))?;
    let stage = activation_lock
        .create_stage(project)
        .map_err(|e| OperationalError::new(ErrorKind::Materialization, e))?;
    #[cfg(test)]
    super::dependency_edit_evaluation::observe(|counts| counts.materializations += 1);
    if let Err(error) = crate::filesystem::tree::materialize_stage_with_workspace_links(
        &stage,
        &plan,
        &input.instances,
        trees,
        replayed,
        links,
        workspace_root,
        |completed, total| progress(Progress::Materialization(completed, total)),
    ) {
        let _ = fs::remove_dir_all(&stage);
        return Err(OperationalError::new(ErrorKind::Materialization, error));
    }
    Ok(stage)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsString;

    fn environment<'a>(
        entries: &'a [(&'a str, &'a str)],
    ) -> impl FnMut(&str) -> Option<OsString> + 'a {
        move |name| {
            entries
                .iter()
                .find(|(key, _)| *key == name)
                .map(|(_, value)| OsString::from(value))
        }
    }

    #[test]
    fn default_store_is_outside_a_macos_consumer_project() {
        let store =
            default_store_root_for("macos", environment(&[("HOME", "/Users/example")])).unwrap();

        assert_eq!(
            store,
            PathBuf::from("/Users/example/Library/Caches/tapid/store")
        );
        assert!(!store.starts_with("/Users/example/source/application"));
    }

    #[test]
    fn linux_default_store_prefers_absolute_xdg_cache_home() {
        let store = default_store_root_for(
            "linux",
            environment(&[
                ("XDG_CACHE_HOME", "/cache/example"),
                ("HOME", "/home/example"),
            ]),
        )
        .unwrap();

        assert_eq!(store, PathBuf::from("/cache/example/tapid/store"));
    }

    #[test]
    fn windows_default_store_uses_local_application_data() {
        let store = default_store_root_for(
            "windows",
            environment(&[("LOCALAPPDATA", "C:\\Users\\example\\AppData\\Local")]),
        )
        .unwrap();

        assert_eq!(
            store,
            PathBuf::from("C:\\Users\\example\\AppData\\Local").join("tapid/store")
        );
    }

    #[test]
    fn relative_cache_environment_is_rejected() {
        let error = default_store_root_for(
            "linux",
            environment(&[
                ("XDG_CACHE_HOME", "relative/cache"),
                ("HOME", "/home/example"),
            ]),
        )
        .unwrap_err();

        assert!(error.contains("absolute"));
    }
}

#[cfg(test)]
#[path = "install_outcome_tests.rs"]
mod outcome_tests;
