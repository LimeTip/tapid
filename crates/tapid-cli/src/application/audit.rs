//! Read-only audit entry point. Never opens a store or project transaction.
use crate::filesystem::{atomic::digest_bytes, read::read_bounded_file};
use std::path::Path;
use tapid_lockfile::{ImportedNpmLockfile, Lockfile};

mod collection;
mod configured;
mod osv;
mod requests;
pub(crate) use collection::{AuditEvidence, AuditFailure, Provider};
pub(crate) use configured::inspect_configured;
use osv::OsvSource;
pub(crate) use osv::{OsvAudit, OsvFreshness, query_live as query_osv};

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
}

impl AuditReport {
    pub(crate) fn with_threshold(mut self, threshold: tapid_policy::AuditThreshold) -> Self {
        self.outcome = tapid_policy::evaluate_audit(
            self.evidence
                .iter()
                .flat_map(|entry| &entry.result.findings)
                .chain(
                    self.osv
                        .iter()
                        .flat_map(|osv| osv.findings.iter().map(|f| &f.report)),
                ),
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
    tapid_manifest::PackageManifest::parse(manifest).map_err(|_| "AUDIT_MANIFEST_INVALID")?;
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
                    reachable.occurrences.iter().map(|(key, names)| {
                        let identity = &graph.nodes()[key];
                        osv::Subject {
                            key,
                            registry: identity.source.registry().map(ToString::to_string),
                            name: identity.name.to_string(),
                            version: identity.version.to_string(),
                            requested_names: names.iter().cloned().collect(),
                        }
                    }),
                    |key| graph.paths_to_key(&roots, key),
                )
            })
            .transpose()?;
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
        let outcome = osv_outcome(outcome, osv.as_ref(), true, threshold);
        let not_checked = osv_not_checked(osv.as_ref(), not_checked);
        Ok(AuditReport {
            failures,
            not_checked,
            evidence,
            outcome,
            threshold,
            osv,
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
