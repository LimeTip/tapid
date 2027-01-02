use super::*;
use crate::application::lifecycle::UpdateRequest;

/// Release only selected root preferences. Other aliases of the same package
/// retain their root binding, and transitive version preferences remain intact.
/// An addition concerns the manifest it edits, the root or `member`; an update
/// refreshes the package in the whole workspace.
pub(super) fn refresh_selected(
    request: UpdateRequest<'_>,
    member: Option<&str>,
    roots: &[Dependency],
    preferred: &mut tapid_resolver::ResolutionPreferences,
    seed: &mut Vec<PackageRecord>,
    mut fetch: impl FnMut(&PackageSource, &PackageName) -> Result<Vec<PackageRecord>, OperationalError>,
) -> Result<(), OperationalError> {
    let selected = request
        .plan
        .mutations
        .iter()
        // A peer declaration selects no root, so it must not refresh one of the same name.
        .filter(|mutation| mutation.kind != tapid_manifest::DependencyKind::PeerDependencies)
        .map(|mutation| dep_parts(&mutation.name).map(|(_, name)| name))
        .collect::<Result<BTreeSet<_>, _>>()?;
    let mut identities = BTreeSet::new();
    let refreshes = |root: &Dependency| {
        selected.contains(&root.name) && (request.is_update() || root.scope.as_deref() == member)
    };
    for root in roots {
        if refreshes(root) {
            let actual = root.requirement.package_name(&root.name).clone();
            // The remembered version still serves the scopes that keep theirs.
            if !roots
                .iter()
                .any(|other| other.name == root.name && !refreshes(other))
            {
                preferred
                    .roots
                    .remove(&(root.registry.clone(), root.name.clone(), actual.clone()));
            }
            preferred.refresh_roots.insert((
                root.scope.clone(),
                root.registry.clone(),
                root.name.clone(),
                actual.clone(),
            ));
            identities.insert((root.registry.clone(), actual));
        }
    }
    for (registry, name) in identities {
        let fresh = fetch(&registry, &name)?;
        for mut record in fresh {
            if let Some(pinned) = seed.iter().find(|p| {
                p.registry == record.registry
                    && p.name == record.name
                    && p.version == record.version
            }) {
                record = resolution::preserve_pinned_record(record, pinned);
            }
            seed.retain(|p| {
                !(p.registry == record.registry
                    && p.name == record.name
                    && p.version == record.version)
            });
            seed.push(record);
        }
    }
    Ok(())
}

/// Compute saved declarations without writing, so installs and previews agree.
/// Workspace and copied source declarations keep their source semantics. `member` is
/// the lockfile key of the workspace member that the request targets.
pub(super) fn saved_manifest(
    project: &Path,
    request: UpdateRequest<'_>,
    member: Option<&str>,
    config: &crate::registry::RegistryConfig,
    resolution: &Resolution,
    mut fetch: impl FnMut(&PackageSource, &PackageName) -> Result<Vec<PackageRecord>, OperationalError>,
) -> Result<PackageManifest, OperationalError> {
    let Some(policy) = request.save else {
        return Ok(request.plan.manifest.clone());
    };
    let workspace = Workspace::discover(project)?;
    let mut manifest = request.plan.manifest.clone();
    let mut metadata = BTreeMap::new();
    for mutation in &request.plan.mutations {
        let declared = mutation.requirement.as_deref().expect("update requirement");
        if copied::declaration(declared)?.is_some()
            || is_local_declaration(declared)
            || request
                .plan
                .manifest
                .catalog_declaration(mutation.kind, &mutation.name)
                .is_some()
            || workspace
                .members()
                .iter()
                .any(|member| member.name() == mutation.name)
        {
            continue;
        }
        let requirement: Requirement = declared
            .parse()
            .map_err(|error| OperationalError::from_source(ErrorKind::InvalidRequest, error))?;
        let (_, local) = dep_parts(&mutation.name)?;
        let actual = requirement.package_name(&local);
        let registry = registry_for_requirement(config, &mutation.name, &requirement)?;
        let selected = member
            .and_then(|member| {
                resolution.scoped_bindings.get(&(
                    member.to_owned(),
                    registry.clone(),
                    local.clone(),
                ))
            })
            .or_else(|| {
                resolution
                    .root_bindings
                    .get(&(registry.clone(), local.clone()))
            })
            .filter(|id| &id.name == actual && requirement.matches_locked_version(&id.version));
        let version = if let Some(id) = selected {
            id.version.clone()
        } else {
            // Peer-only declarations do not create installed roots.
            let key = (registry.clone(), actual.clone());
            if !metadata.contains_key(&key) {
                metadata.insert(key.clone(), fetch(&registry, actual)?);
            }
            best_usable(&requirement, &metadata[&key])
                .cloned()
                .ok_or_else(|| {
                    OperationalError::new(
                        ErrorKind::Resolution,
                        format!(
                            "no version satisfies selected dependency '{}'",
                            mutation.name
                        ),
                    )
                })?
        };
        let range = policy.requirement(&version);
        let saved = if requirement.is_alias() {
            format!("npm:{actual}@{range}")
        } else {
            range
        };
        manifest = manifest
            .update_dependency_kind(mutation.kind, &mutation.name, &saved)
            .map_err(|error| OperationalError::from_source(ErrorKind::InvalidRequest, error))?;
    }
    Ok(manifest)
}

/// The version resolution would select: one that policy holds back is no reason to
/// require it, nor to prefer a later version that was never the default.
pub(super) fn best_usable<'a>(
    requirement: &Requirement,
    records: &'a [PackageRecord],
) -> Option<&'a PackageVersion> {
    let usable = |record: &&PackageRecord| resolution::normalize_record(record).is_ok();
    let withheld = records
        .iter()
        .find(|record| record.dist_tags.contains(tapid_resolver::LATEST_TAG) && !usable(record))
        .map(|record| &record.version);
    let best = |before: Option<&PackageVersion>| {
        requirement.best_match(
            records
                .iter()
                .filter(usable)
                .filter(|record| before.is_none_or(|before| &record.version < before))
                .map(|record| (&record.version, &record.dist_tags)),
        )
    };
    best(withheld).or_else(|| best(None))
}
