//! Read-only audit entry point. Never opens a store or project transaction.
use crate::filesystem::{atomic::digest_bytes, read::read_bounded_file};
use std::{collections::BTreeSet, path::Path};
use tapid_lockfile::{ImportedNpmLockfile, Lockfile, LockfilePackageSource};
use tapid_manifest::PackageManifest;
use tapid_protocol::{ReportClassification, ReportState, SecurityFindingV2};

mod collection;
mod configured;
mod osv;
mod requests;
pub(crate) use collection::{AuditEvidence, AuditFailure, Provider};
pub(crate) use configured::inspect_configured;
use osv::OsvSource;
pub(crate) use osv::{OsvAudit, OsvFinding, OsvFreshness, query_live as query_osv};

pub(crate) struct AuditReport {
    pub(crate) failures: Vec<AuditFailure>,
    pub(crate) not_checked: usize,
    pub(crate) evidence: Vec<AuditEvidence>,
    pub(crate) outcome: tapid_policy::AuditOutcome,
    pub(crate) threshold: tapid_policy::AuditThreshold,
    pub(crate) format: &'static str,
    pub(crate) recorded_subjects: usize,
    pub(crate) reachable_subjects: Option<usize>,
    pub(crate) roots_recorded: Option<bool>,
    pub(crate) unresolved_peers: Option<usize>,
    pub(crate) requestable_occurrences: Option<usize>,
    pub(crate) excluded_occurrences: Option<usize>,
    /// Unauthenticated public advisory snapshot results, when one was supplied.
    pub(crate) osv: Option<OsvAudit>,
    /// Graph keys that only `devDependencies` reach. `None` when the recorded
    /// inputs cannot tell, which must never read as "development only".
    pub(crate) development_only: Option<BTreeSet<String>>,
    /// Advisories in development-only packages do not fail the audit.
    pub(crate) ignore_dev: bool,
}

impl AuditReport {
    pub(crate) fn is_development_only(&self, key: &str) -> Option<bool> {
        self.development_only
            .as_ref()
            .map(|keys| keys.contains(key))
    }

    /// Reported malware is never ignored: development tools run on the
    /// developer's machine.
    pub(crate) fn is_ignored(&self, key: &str, finding: &SecurityFindingV2) -> bool {
        self.ignore_dev
            && finding.classification == ReportClassification::Advisory
            && finding.state == ReportState::Active
            && self.is_development_only(key) == Some(true)
    }

    /// Every finding with the graph key of its package.
    pub(crate) fn findings(&self) -> impl Iterator<Item = (&str, &SecurityFindingV2)> {
        let evidence = self.evidence.iter().flat_map(|entry| {
            entry
                .result
                .findings
                .iter()
                .map(|finding| (entry.key.as_str(), finding))
        });
        let osv = self.osv.iter().flat_map(|osv| {
            osv.findings
                .iter()
                .map(|finding| (finding.key.as_str(), &finding.report))
        });
        evidence.chain(osv)
    }

    pub(crate) fn with_threshold(mut self, threshold: tapid_policy::AuditThreshold) -> Self {
        self.outcome = tapid_policy::evaluate_audit(
            self.findings()
                .filter(|(key, finding)| !self.is_ignored(key, finding))
                .map(|(_, finding)| finding),
            self.outcome != tapid_policy::AuditOutcome::Incomplete,
            threshold,
        );
        self.threshold = threshold;
        self
    }
}

/// Inspect recorded inputs only. Projected requests do not authorize disclosure;
/// absent explicit provider configuration, empty graphs remain not checked too.
pub(crate) fn inspect(project: &Path) -> Result<AuditReport, &'static str> {
    inspect_with_provider(project, None)
}

pub(crate) fn inspect_with_provider(
    project: &Path,
    provider: Option<&mut Provider<'_>>,
) -> Result<AuditReport, &'static str> {
    inspect_sources(project, provider, None)
}

/// Check the locked graph against a caller-supplied OSV snapshot. Makes no
/// network request and writes nothing; snapshot inputs inside the project are
/// rejected so that an audited project cannot supply its own advisory data.
pub(crate) fn inspect_with_osv(
    project: &Path,
    snapshot_dir: &Path,
    freshness: OsvFreshness,
) -> Result<AuditReport, &'static str> {
    configured::external_path(project, snapshot_dir)?;
    let snapshot = tapid_advisories::OsvSnapshot::from_dir(snapshot_dir)
        .map_err(|_| "AUDIT_ADVISORY_DB_INVALID")?;
    inspect_sources(
        project,
        None,
        Some((&mut OsvSource::Snapshot(&snapshot), freshness)),
    )
}

/// Query the live OSV API for the exact versions of reachable packages locked
/// from the public npm registry. Callers must require an explicit opt-in; no
/// other registry identity, path or credential is sent.
pub(crate) fn inspect_with_osv_online(
    project: &Path,
    freshness: OsvFreshness,
    query: &mut osv::OnlineQuery<'_>,
) -> Result<AuditReport, &'static str> {
    inspect_sources(
        project,
        None,
        Some((&mut OsvSource::Online(query), freshness)),
    )
}

fn inspect_sources(
    project: &Path,
    provider: Option<&mut Provider<'_>>,
    osv: Option<(&mut OsvSource<'_>, OsvFreshness)>,
) -> Result<AuditReport, &'static str> {
    let threshold = provider
        .as_ref()
        .map_or_else(tapid_policy::AuditThreshold::default, |provider| {
            provider.threshold
        });
    const MAX_INPUT_BYTES: usize = 32 * 1024 * 1024;
    let manifest = read_bounded_file(&project.join("package.json"), MAX_INPUT_BYTES)
        .map_err(|_| "AUDIT_MANIFEST_UNREADABLE")?;
    let manifest = std::str::from_utf8(&manifest).map_err(|_| "AUDIT_MANIFEST_INVALID")?;
    let package = PackageManifest::parse(manifest).map_err(|_| "AUDIT_MANIFEST_INVALID")?;
    let bytes = read_bounded_file(&project.join("tapid.lock"), MAX_INPUT_BYTES)
        .map_err(|_| "AUDIT_LOCK_UNREADABLE")?;
    let input = std::str::from_utf8(&bytes).map_err(|_| "AUDIT_LOCK_INVALID")?;
    let digest = digest_bytes(manifest.as_bytes());
    if let Ok(lock) = Lockfile::from_json(input) {
        lock.validate_replay(&digest)
            .map_err(|_| "AUDIT_LOCK_MISMATCH")?;
        let graph = lock.graph().map_err(|_| "AUDIT_LOCK_INVALID")?;
        let reachable = graph.reachable();
        let inventory = requests::native(&graph);
        let (mut evidence, outcome, failures, not_checked) = collection::collect(
            &inventory,
            reachable.roots_recorded && reachable.unresolved_peers.is_empty(),
            provider,
        );
        let roots = graph
            .roots()
            .iter()
            .map(|(name, key)| tapid_lockfile::LockedGraphRoot {
                name: name.clone(),
                key: key.clone(),
                kind: "recorded".into(),
            })
            .collect::<Vec<_>>();
        for entry in &mut evidence {
            let paths = graph.paths_to_key(&roots, &entry.key);
            entry.paths = paths.paths;
            entry.paths_truncated = paths.truncated;
        }
        let osv = osv
            .map(|(source, freshness)| {
                osv::check(
                    source,
                    freshness,
                    // Workspace members are local project sources, not packages.
                    reachable.occurrences.iter().filter_map(|(key, names)| {
                        let identity = &graph.nodes()[key];
                        if matches!(identity.source, LockfilePackageSource::Workspace(_)) {
                            return None;
                        }
                        Some(osv::Subject {
                            key,
                            registry: identity.source.registry().map(ToString::to_string),
                            name: identity.name.to_string(),
                            version: identity.version.to_string(),
                            requested_names: names.iter().cloned().collect(),
                        })
                    }),
                    |key| graph.paths_to_key(&roots, key),
                )
            })
            .transpose()?;
        // A workspace member's own development dependencies are not recorded.
        let members = graph
            .nodes()
            .values()
            .any(|key| matches!(key.source, LockfilePackageSource::Workspace(_)));
        let development_only = (!members)
            .then(|| {
                development_only(&package, graph.roots(), &reachable, |roots| {
                    graph.reachable_from(roots)
                })
            })
            .flatten();
        // A peer with zero or several recorded providers may name a package that
        // was never checked, so it keeps the OSV result incomplete.
        let graph_complete = (reachable.roots_recorded || graph.nodes().is_empty())
            && reachable.unresolved_peers.is_empty();
        let outcome = osv_outcome(outcome, osv.as_ref(), graph_complete, threshold);
        let not_checked = osv_not_checked(osv.as_ref(), not_checked);
        Ok(AuditReport {
            failures,
            not_checked,
            evidence,
            outcome,
            threshold,
            osv,
            development_only,
            ignore_dev: false,
            format: "native",
            recorded_subjects: graph.nodes().len(),
            reachable_subjects: Some(reachable.occurrences.len()),
            roots_recorded: Some(reachable.roots_recorded),
            unresolved_peers: Some(reachable.unresolved_peers.len()),
            requestable_occurrences: Some(inventory.requests.len()),
            excluded_occurrences: Some(inventory.excluded),
        })
    } else {
        let lock = ImportedNpmLockfile::from_json(input).map_err(|_| "AUDIT_LOCK_INVALID")?;
        lock.validate_replay(manifest, &digest)
            .map_err(|_| "AUDIT_LOCK_MISMATCH")?;
        let graph = lock.graph().map_err(|_| "AUDIT_LOCK_INVALID")?;
        let reachable = graph.reachable();
        let inventory = requests::imported(&graph);
        let (mut evidence, outcome, failures, not_checked) =
            collection::collect(&inventory, true, provider);
        let roots =
            graph
                .roots
                .iter()
                .map(|(name, key)| tapid_lockfile::LockedGraphRoot {
                    name: name.clone(),
                    key: key.clone(),
                    kind: "recorded".into(),
                })
                .chain(graph.workspaces.iter().map(|(key, manifest)| {
                    tapid_lockfile::LockedGraphRoot {
                        name: manifest["name"].as_str().unwrap_or_default().into(),
                        key: key.clone(),
                        kind: "workspace".into(),
                    }
                }))
                .collect::<Vec<_>>();
        for entry in &mut evidence {
            let paths = graph.paths_to_key(&roots, &entry.key);
            entry.paths = paths.paths;
            entry.paths_truncated = paths.truncated;
        }
        let osv = osv
            .map(|(source, freshness)| {
                osv::check(
                    source,
                    freshness,
                    // Workspace members are local project sources, not packages.
                    reachable.occurrences.iter().filter_map(|(key, names)| {
                        let package = graph.packages.get(key)?;
                        Some(osv::Subject {
                            key,
                            registry: Some(package.registry.to_string()),
                            name: package.name.to_string(),
                            version: package.version.to_string(),
                            requested_names: names.iter().cloned().collect(),
                        })
                    }),
                    |key| graph.paths_to_key(&roots, key),
                )
            })
            .transpose()?;
        let recorded_roots = graph
            .roots
            .iter()
            .map(|(name, key)| (name.clone(), key.clone()))
            .collect::<Vec<_>>();
        let development_only = graph
            .workspaces
            .is_empty()
            .then(|| {
                development_only(&package, &recorded_roots, &reachable, |roots| {
                    graph.reachable_from(roots.into_iter().cloned())
                })
            })
            .flatten();
        let outcome = osv_outcome(outcome, osv.as_ref(), true, threshold);
        let not_checked = osv_not_checked(osv.as_ref(), not_checked);
        Ok(AuditReport {
            failures,
            not_checked,
            evidence,
            outcome,
            threshold,
            osv,
            development_only,
            ignore_dev: false,
            format: "imported_npm",
            recorded_subjects: graph.packages.len() + graph.workspaces.len(),
            reachable_subjects: Some(reachable.occurrences.len()),
            roots_recorded: Some(true),
            unresolved_peers: Some(0),
            requestable_occurrences: Some(inventory.requests.len()),
            excluded_occurrences: Some(inventory.excluded),
        })
    }
}

/// Keys that no entry point outside `devDependencies` reaches. `None` when a
/// declared dependency has no root under its own name, because its package could
/// then be mistaken for a development one.
fn development_only<'a>(
    manifest: &PackageManifest,
    roots: &'a [(String, String)],
    reachable: &tapid_lockfile::ReachableLockedGraph,
    reachable_from: impl FnOnce(Vec<&'a (String, String)>) -> tapid_lockfile::ReachableLockedGraph,
) -> Option<BTreeSet<String>> {
    let recorded = |name: &String| roots.iter().any(|(root, _)| root == name);
    // An optional package may be absent, but an absent alias hides its target name.
    let optional_aliases = manifest
        .optional_dependencies()
        .iter()
        .filter(|(_, requirement)| requirement.starts_with("npm:"))
        .map(|(name, _)| name);
    if !manifest
        .dependencies()
        .keys()
        .chain(optional_aliases)
        .all(recorded)
    {
        return None;
    }
    let development = |name: &String| {
        manifest.dev_dependencies().contains_key(name)
            && !manifest.dependencies().contains_key(name)
            && !manifest.optional_dependencies().contains_key(name)
            && !manifest.peer_dependencies().contains_key(name)
    };
    let used = reachable_from(
        roots
            .iter()
            .filter(|(name, _)| !development(name))
            .collect(),
    );
    Some(
        reachable
            .occurrences
            .keys()
            .filter(|key| !used.occurrences.contains_key(*key))
            .cloned()
            .collect(),
    )
}

/// Occurrences still unchecked. Signed-provider requests are never sent in OSV mode, so
/// their count would contradict a complete OSV result; the OSV gaps are the unchecked ones.
fn osv_not_checked(osv: Option<&OsvAudit>, provider_not_checked: usize) -> usize {
    osv.map_or(provider_not_checked, |osv| osv.unsupported.len())
}

/// Without a signed provider, an OSV snapshot alone decides the outcome. It is
/// complete only when every reachable package was evaluated against fresh data.
fn osv_outcome(
    outcome: tapid_policy::AuditOutcome,
    osv: Option<&OsvAudit>,
    graph_complete: bool,
    threshold: tapid_policy::AuditThreshold,
) -> tapid_policy::AuditOutcome {
    match osv {
        Some(osv) if outcome == tapid_policy::AuditOutcome::Incomplete => {
            tapid_policy::evaluate_audit(
                osv.findings.iter().map(|f| &f.report),
                graph_complete && osv.complete(),
                threshold,
            )
        }
        _ => outcome,
    }
}

#[cfg(test)]
mod collection_tests;
