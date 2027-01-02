//! Metadata normalization, overrides, and incremental dependency graph resolution.
use crate::application::outcome::{ErrorKind, OperationalError};

use super::*;
use crate::application::outcome::{
    CandidateExclusions, DependencyCategory, ExclusionReason, RequirementDiagnostic,
};

mod exclusions;
use super::nested_overrides::NestedOverride;
use exclusions::{candidate_exclusions, with_exclusions};

fn resolution_error(
    error: ResolveError,
    roots: &[Dependency],
    records: &BTreeMap<PackageRecordKey, PackageRecord>,
) -> OperationalError {
    let mut result = OperationalError::from(error);
    if let Some(context) = &mut result.diagnostic
        && context.peer.is_some()
        && let Some(package) = &context.package
    {
        let record = records.get(&(
            package.source.clone(),
            package.name.clone(),
            package.version.clone().unwrap_or_default(),
        ));
        context.requirements = roots
            .iter()
            .filter(|root| {
                root.registry.to_string() == package.source
                    && root.requirement.package_name(&root.name).as_str() == package.name
                    && record.is_some_and(|record| {
                        root.requirement
                            .matches_tagged_version(&record.version, &record.dist_tags)
                    })
            })
            .map(|root| RequirementDiagnostic {
                local_name: Some(root.name.to_string()),
                requirement: root.requirement.raw.clone(),
                package: None,
                declaration: None,
            })
            .collect();
    }
    result
}

#[derive(Clone)]
pub(super) struct NormalizedRecord {
    pub(super) metadata: PackageVersionMetadata,
    pub(super) optional_dependencies: BTreeMap<PackageName, Requirement>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct CandidateRejection {
    pub(super) reason: ExclusionReason,
    pub(super) category: Option<DependencyCategory>,
    /// The version was also held back by the provenance rule, which the single
    /// reason code above does not show.
    pub(super) also_provenance: bool,
    /// What the reason code cannot say about this one version.
    pub(super) detail: Option<String>,
}

impl CandidateRejection {
    fn new(reason: ExclusionReason, category: Option<DependencyCategory>) -> Self {
        Self {
            reason,
            category,
            also_provenance: false,
            detail: None,
        }
    }
}

/// Optional dependencies of a usable record, whose edges depend on which candidates are
/// known. The rest of the record is only kept in the resolver's metadata, since a graph
/// can involve hundreds of thousands of versions.
#[derive(Default)]
struct OptionalEdges {
    requirements: BTreeMap<PackageName, Requirement>,
    /// Regular requirements for the same names, used while an optional one has no candidate.
    regular: BTreeMap<PackageName, Requirement>,
}

type NormalizedRecords = BTreeMap<PackageRecordKey, Result<OptionalEdges, CandidateRejection>>;

// Parsing is shared; callers choose either typed exclusion evidence or the
// existing explanatory error contract used outside candidate normalization.
enum RegistryRequirementRejection {
    Empty,
    Unsupported(ResolveError),
}

fn parse_registry_range(requirement: &str) -> Result<Requirement, RegistryRequirementRejection> {
    if requirement.trim().is_empty() {
        return Err(RegistryRequirementRejection::Empty);
    }
    requirement
        .parse()
        .map_err(RegistryRequirementRejection::Unsupported)
}

pub(super) fn parse_registry_requirement(
    name: &str,
    kind: &str,
    requirement: &str,
) -> Result<Requirement, String> {
    parse_registry_range(requirement).map_err(|rejection| match rejection {
        RegistryRequirementRejection::Empty => format!("{kind} {name} has an empty requirement"),
        RegistryRequirementRejection::Unsupported(error) => {
            format!("{kind} {name} has unsupported requirement {requirement}: {error}")
        }
    })
}

fn normalize_dependencies(
    values: &BTreeMap<String, String>,
    category: DependencyCategory,
) -> Result<BTreeMap<PackageName, Requirement>, CandidateRejection> {
    values
        .iter()
        .map(|(name, requirement)| {
            let name = name.parse().map_err(|_| {
                CandidateRejection::new(ExclusionReason::UnsupportedDependencyName, Some(category))
            })?;
            let requirement = parse_registry_range(requirement).map_err(|rejection| {
                CandidateRejection::new(
                    match rejection {
                        RegistryRequirementRejection::Empty => {
                            ExclusionReason::EmptyDependencyRequirement
                        }
                        RegistryRequirementRejection::Unsupported(_) => {
                            ExclusionReason::UnsupportedDependencyRequirement
                        }
                    },
                    Some(category),
                )
            })?;
            Ok((name, requirement))
        })
        .collect()
}

pub(super) fn normalize_record(
    package: &PackageRecord,
) -> Result<NormalizedRecord, CandidateRejection> {
    use DependencyCategory::*;
    match package.release_age_hold {
        super::ReleaseAgeHold::None => {}
        super::ReleaseAgeHold::Cooldown => {
            return Err(CandidateRejection {
                also_provenance: package.provenance_hold != super::ProvenanceHold::None,
                ..CandidateRejection::new(ExclusionReason::ReleaseAgeCooldown, None)
            });
        }
        super::ReleaseAgeHold::TimesUnavailable => {
            return Err(CandidateRejection::new(
                ExclusionReason::ReleaseAgeTimesUnavailable,
                None,
            ));
        }
    }
    match &package.provenance_hold {
        super::ProvenanceHold::None => {}
        super::ProvenanceHold::Downgrade => {
            return Err(CandidateRejection::new(
                ExclusionReason::ProvenanceDowngrade,
                None,
            ));
        }
        super::ProvenanceHold::SourceChanged(detail) => {
            return Err(CandidateRejection {
                detail: Some(detail.clone()),
                ..CandidateRejection::new(ExclusionReason::ProvenanceSourceChanged, None)
            });
        }
    }
    if !current_platform_matches(&package.platform) {
        return Err(CandidateRejection::new(
            ExclusionReason::PlatformMismatch,
            None,
        ));
    }
    let dependencies = normalize_dependencies(&package.dependencies, Dependency)?;
    let peer_dependencies = normalize_dependencies(&package.peer_dependencies, PeerDependency)?;
    let optional_peer_dependencies = package
        .optional_peer_dependencies
        .iter()
        .map(|name| {
            name.parse::<PackageName>().map_err(|_| {
                CandidateRejection::new(
                    ExclusionReason::UnsupportedDependencyName,
                    Some(OptionalPeer),
                )
            })
        })
        .collect::<Result<BTreeSet<_>, _>>()?;
    if optional_peer_dependencies
        .iter()
        .any(|name| !peer_dependencies.contains_key(name))
    {
        return Err(CandidateRejection::new(
            ExclusionReason::UndeclaredOptionalPeer,
            Some(OptionalPeer),
        ));
    }
    let metadata = PackageVersionMetadata {
        dist_tags: package.dist_tags.clone(),
        name: package.name.clone(),
        version: package.version.clone(),
        dependencies,
        peer_dependencies,
        optional_peer_dependencies,
    };
    let optional_dependencies =
        normalize_dependencies(&package.optional_dependencies, OptionalDependency)?;
    if package.registry.as_str() == JSR
        && metadata
            .dependencies
            .values()
            .chain(metadata.peer_dependencies.values())
            .chain(optional_dependencies.values())
            .any(Requirement::is_alias)
    {
        return Err(CandidateRejection::new(
            ExclusionReason::UnsupportedJsrAlias,
            None,
        ));
    }
    Ok(NormalizedRecord {
        metadata,
        optional_dependencies,
    })
}

type ResolvedRecords = (
    Resolution,
    BTreeMap<PackageRecordKey, PackageRecord>,
    CandidateExclusions,
);

#[cfg(test)]
thread_local! {
    pub(super) static RESOLVER_METADATA_BUILD_COUNT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    pub(super) static RESOLVER_METADATA_VERSION_VISITS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    pub(super) static RESOLVER_METADATA_PARENT_VISITS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Whether a version can be installed on this platform or on another one.
pub(super) fn usable_somewhere<T>(record: &Result<T, CandidateRejection>) -> bool {
    match record {
        Ok(_) => true,
        Err(rejection) => rejection.reason == ExclusionReason::PlatformMismatch,
    }
}

/// Order in which versions of an optional dependency are chosen. As in npm, the platform
/// is checked for the chosen version only: an old `fsevents` that does not say it is for
/// macOS must not be installed on Linux because every newer one does.
pub(super) fn optional_preference(record: &PackageRecord) -> (bool, &PackageVersion) {
    (
        record.dist_tags.contains(tapid_resolver::LATEST_TAG),
        &record.version,
    )
}

/// `locked` versions keep an optional dependency that a newer version would drop.
#[allow(clippy::too_many_arguments)]
fn insert_records<F>(
    records: &mut BTreeMap<PackageRecordKey, PackageRecord>,
    normalized: &mut NormalizedRecords,
    metadata: &mut Vec<RegistryMetadata>,
    overrides: &BTreeMap<PackageName, Requirement>,
    malware: &BTreeSet<PackageRecordKey>,
    locked: &BTreeSet<(PackageSource, PackageName, PackageVersion)>,
    packages: Vec<PackageRecord>,
    registry_for_dependency: &mut F,
) -> Result<(), String>
where
    F: FnMut(&PackageSource, &PackageName) -> Result<PackageSource, String>,
{
    let mut inserted = BTreeMap::<PackageRecordKey, Option<PackageVersionMetadata>>::new();
    let mut inserted_names = BTreeMap::<String, BTreeSet<PackageName>>::new();
    for mut package in packages {
        apply_overrides(&mut package, overrides);
        let registry = package.registry.to_string();
        let key = (
            registry.clone(),
            package.name.to_string(),
            package.version.to_string(),
        );
        inserted_names
            .entry(registry)
            .or_default()
            .insert(package.name.clone());
        let record = if malware.contains(&key) {
            Err(CandidateRejection::new(ExclusionReason::KnownMalware, None))
        } else {
            normalize_record(&package)
        };
        let (edges, package_metadata) = match record {
            Ok(record) => {
                let regular = record
                    .optional_dependencies
                    .keys()
                    .filter_map(|name| record.metadata.dependencies.get_key_value(name))
                    .map(|(name, requirement)| (name.clone(), requirement.clone()))
                    .collect();
                let edges = OptionalEdges {
                    requirements: record.optional_dependencies,
                    regular,
                };
                (Ok(edges), Some(record.metadata))
            }
            Err(rejection) => (Err(rejection), None),
        };
        normalized.insert(key.clone(), edges);
        records.insert(key.clone(), package);
        inserted.insert(key, package_metadata);
    }

    // Platform packages have thousands of versions, and each version of their parent names
    // one of them, so the usable versions of a package are collected once.
    let mut usable = BTreeMap::<(String, String), BTreeMap<&str, (bool, &PackageRecord)>>::new();
    let mut candidate_matches =
        |registry: &PackageSource, name: &PackageName, requirement: &Requirement| {
            let usable = usable
                .entry((registry.to_string(), name.to_string()))
                .or_insert_with_key(|(registry, name)| {
                    records
                        .range((registry.clone(), name.clone(), String::new())..)
                        .take_while(|(key, _)| key.0 == *registry && key.1 == *name)
                        .filter(|(key, _)| normalized.get(*key).is_some_and(usable_somewhere))
                        .map(|(key, record)| {
                            let identity = (
                                record.registry.clone(),
                                record.name.clone(),
                                record.version.clone(),
                            );
                            (key.2.as_str(), (locked.contains(&identity), record))
                        })
                        .collect()
                });
            let matches = |(_, candidate): &&(bool, &PackageRecord)| {
                requirement.matches_tagged_version(&candidate.version, &candidate.dist_tags)
            };
            // An exact requirement usually names its version directly.
            usable
                .get(requirement.raw.as_str())
                .filter(|candidate| matches(candidate))
                .or_else(|| {
                    usable
                        .values()
                        .filter(|candidate| matches(candidate))
                        .max_by_key(|(locked, candidate)| (*locked, optional_preference(candidate)))
                })
                .is_some_and(|(_, candidate)| current_platform_matches(&candidate.platform))
        };

    let mut additions = BTreeMap::<PackageSource, Vec<PackageVersionMetadata>>::new();
    for (key, package_metadata) in &mut inserted {
        let package = records.get(key).expect("record inserted before metadata");
        // Listed even without a usable version, so that a version that became unusable
        // is removed below.
        let additions = additions.entry(package.registry.clone()).or_default();
        let (Some(Ok(edges)), Some(mut package_metadata)) =
            (normalized.get(key), package_metadata.take())
        else {
            continue;
        };
        #[cfg(test)]
        RESOLVER_METADATA_VERSION_VISITS.set(RESOLVER_METADATA_VERSION_VISITS.get() + 1);
        for (name, requirement) in &edges.requirements {
            let actual_name = requirement.package_name(name);
            let (target_registry, actual_name) = routing::dependency_target(
                &package.registry,
                actual_name,
                registry_for_dependency,
            )?;
            if candidate_matches(&target_registry, &actual_name, requirement) {
                package_metadata
                    .dependencies
                    .insert(name.clone(), requirement.clone());
            }
        }
        additions.push(package_metadata);
    }

    for (registry, additions) in additions {
        let registry_index =
            if let Some(index) = metadata.iter().position(|entry| entry.registry == registry) {
                index
            } else {
                metadata.push(
                    RegistryMetadata::normalize(registry.clone(), Vec::new())
                        .map_err(|error| error.to_string())?,
                );
                metadata.sort_by(|left, right| left.registry.cmp(&right.registry));
                metadata
                    .iter()
                    .position(|entry| entry.registry == registry)
                    .expect("inserted registry metadata")
            };
        let mut combined = std::mem::take(&mut metadata[registry_index].packages);
        combined.retain(|package| {
            !inserted_names
                .get(registry.as_str())
                .is_some_and(|names| names.contains(&package.name))
                || !inserted.contains_key(&(
                    registry.to_string(),
                    package.name.to_string(),
                    package.version.to_string(),
                ))
        });
        combined.extend(additions);
        metadata[registry_index] =
            RegistryMetadata::normalize(registry, combined).map_err(|error| error.to_string())?;
    }

    for registry_metadata in metadata {
        let parent_registry = registry_metadata.registry.clone();
        for parent in &mut registry_metadata.packages {
            #[cfg(test)]
            RESOLVER_METADATA_PARENT_VISITS.set(RESOLVER_METADATA_PARENT_VISITS.get() + 1);
            let parent_key = (
                parent_registry.to_string(),
                parent.name.to_string(),
                parent.version.to_string(),
            );
            let Some(Ok(edges)) = normalized.get(&parent_key) else {
                continue;
            };
            for (name, requirement) in &edges.requirements {
                let actual_name = requirement.package_name(name);
                let (target_registry, actual_name) = routing::dependency_target(
                    &parent_registry,
                    actual_name,
                    registry_for_dependency,
                )?;
                if !inserted_names
                    .get(&target_registry.to_string())
                    .is_some_and(|names| names.contains(&actual_name))
                {
                    continue;
                }
                if candidate_matches(&target_registry, &actual_name, requirement) {
                    parent
                        .dependencies
                        .insert(name.clone(), requirement.clone());
                } else if let Some(regular) = edges.regular.get(name) {
                    parent.dependencies.insert(name.clone(), regular.clone());
                } else {
                    // The last usable version may have been held back.
                    parent.dependencies.remove(name);
                }
            }
        }
    }
    Ok(())
}

/// Versions tagged `latest` that policy or their metadata makes unusable.
fn withheld_latest(
    records: &BTreeMap<PackageRecordKey, PackageRecord>,
    normalized: &NormalizedRecords,
) -> BTreeMap<(PackageSource, PackageName), PackageVersion> {
    records
        .iter()
        .filter(|(key, record)| {
            record.dist_tags.contains(tapid_resolver::LATEST_TAG)
                && normalized.get(*key).is_some_and(Result::is_err)
        })
        .map(|(_, record)| {
            (
                (record.registry.clone(), record.name.clone()),
                record.version.clone(),
            )
        })
        .collect()
}

/// Applies the overrides for every package to what one npm package requires. Applying them
/// again changes nothing.
pub(super) fn apply_overrides(
    package: &mut PackageRecord,
    overrides: &BTreeMap<PackageName, Requirement>,
) {
    if package.registry.to_string() != NPM {
        return;
    }
    for (name, requirement) in overrides {
        for requirements in [
            &mut package.dependencies,
            &mut package.optional_dependencies,
            // A missing peer is installed, so an override must decide its version.
            &mut package.peer_dependencies,
        ] {
            if let Some(dependency) = requirements.get_mut(name.as_str()) {
                *dependency = overridden_requirement(name, dependency, requirement);
            }
        }
    }
}

pub(super) fn overridden_requirement(
    name: &PackageName,
    previous: &str,
    replacement: &Requirement,
) -> String {
    if replacement.is_alias() {
        return replacement.raw.clone();
    }
    if previous.trim().starts_with("npm:") {
        return match previous.parse::<Requirement>() {
            Ok(alias) => format!("npm:{}@{}", alias.package_name(name), replacement.raw),
            // Keep malformed aliases invalid rather than changing their source.
            Err(_) => previous.to_owned(),
        };
    }
    replacement.raw.clone()
}

/// Locate effective ranges using the same override rules as metadata and workspace roots.
pub(super) fn locate_override_requirements(
    context: &mut crate::application::outcome::DiagnosticContext,
    declarations: &[RequirementDiagnostic],
    manifest: &PackageManifest,
    path: &Path,
    overrides: &BTreeMap<PackageName, Requirement>,
) {
    use crate::application::outcome::Declaration;
    let mut located = Vec::new();
    for requirement in &context.requirements {
        let mut origins = Vec::new();
        for selector in manifest.overrides().keys() {
            let Ok((_, name)) = dep_parts(selector) else {
                continue;
            };
            let Some(replacement) = overrides.get(&name) else {
                continue;
            };
            let metadata_override = requirement.package.as_ref().is_some_and(|package| {
                package.source == NPM
                    && requirement.local_name.as_deref() == Some(name.as_str())
                    && overridden_requirement(&name, &requirement.requirement, replacement)
                        == requirement.requirement
            });
            let workspace_override = requirement.package.is_none()
                && requirement.declaration.as_ref().is_none_or(|declaration| {
                    declaration.workspace.is_some() && declaration.selects_resolver_root()
                })
                && declarations.iter().any(|candidate| {
                    candidate.local_name == requirement.local_name
                        && candidate.declaration.as_ref().is_some_and(|declaration| {
                            declaration.workspace.is_some() && declaration.selects_resolver_root()
                        })
                        && candidate
                            .requirement
                            .parse::<Requirement>()
                            .is_ok_and(|original| {
                                candidate.local_name.as_deref().is_some_and(|local| {
                                    local
                                        .parse::<PackageName>()
                                        .is_ok_and(|local| original.package_name(&local) == &name)
                                })
                            })
                        && requirement.requirement == replacement.raw
                });
            if metadata_override || workspace_override {
                let mut effective = requirement.clone();
                effective.declaration = Some(Declaration::manifest(
                    path,
                    Declaration::pointer("overrides", selector),
                ));
                origins.push(effective);
            }
        }
        if origins.is_empty() {
            located.push(requirement.clone());
        } else {
            located.extend(origins);
        }
    }
    context.requirements = located;
}

pub(super) fn metadata_progress_checkpoint(fetches: usize) -> bool {
    fetches == 1 || fetches.is_multiple_of(50)
}

/// Resolves incrementally, fetching metadata only when the resolver reaches a
/// package on its currently selected graph.
#[cfg(test)]
pub(super) fn resolve_with_fetch<F>(
    roots: &[Dependency],
    mut fetch: F,
) -> Result<ResolvedRecords, String>
where
    F: FnMut(&PackageSource, &PackageName) -> Result<Vec<PackageRecord>, String>,
{
    resolve_with_fetch_routed_and_overrides(
        roots,
        |parent, _| Ok(parent.clone()),
        &BTreeMap::new(),
        |registry, name| {
            fetch(registry, name)
                .map_err(|error| OperationalError::new(ErrorKind::RegistryMetadata, error))
        },
        |_| {},
    )
    .map_err(|error| error.to_string())
}

#[cfg(test)]
pub(super) fn resolve_with_overrides<F>(
    roots: &[Dependency],
    overrides: &BTreeMap<PackageName, Requirement>,
    mut fetch: F,
) -> Result<ResolvedRecords, String>
where
    F: FnMut(&PackageSource, &PackageName) -> Result<Vec<PackageRecord>, String>,
{
    resolve_with_fetch_routed_and_overrides(
        roots,
        |parent, _| Ok(parent.clone()),
        overrides,
        |registry, name| {
            fetch(registry, name)
                .map_err(|error| OperationalError::new(ErrorKind::RegistryMetadata, error))
        },
        |_| {},
    )
    .map_err(|error| error.to_string())
}

#[cfg(test)]
pub(super) fn resolve_with_fetch_routed<R, F>(
    roots: &[Dependency],
    registry_for_dependency: R,
    mut fetch: F,
) -> Result<ResolvedRecords, String>
where
    R: FnMut(&PackageSource, &PackageName) -> Result<PackageSource, String>,
    F: FnMut(&PackageSource, &PackageName) -> Result<Vec<PackageRecord>, String>,
{
    resolve_with_fetch_routed_and_overrides(
        roots,
        registry_for_dependency,
        &BTreeMap::new(),
        |registry, name| {
            fetch(registry, name)
                .map_err(|error| OperationalError::new(ErrorKind::RegistryMetadata, error))
        },
        |_| {},
    )
    .map_err(|error| error.to_string())
}

#[cfg(test)]
pub(super) fn resolve_with_fetch_routed_and_overrides<R, F>(
    roots: &[Dependency],
    registry_for_dependency: R,
    overrides: &BTreeMap<PackageName, Requirement>,
    fetch: F,
    progress: impl FnMut(usize),
) -> Result<ResolvedRecords, OperationalError>
where
    R: FnMut(&PackageSource, &PackageName) -> Result<PackageSource, String>,
    F: FnMut(&PackageSource, &PackageName) -> Result<Vec<PackageRecord>, OperationalError>,
{
    resolve_with_preferences(
        roots,
        registry_for_dependency,
        overrides,
        fetch,
        &tapid_resolver::ResolutionPreferences::default(),
        Vec::new(),
        Default::default(),
        |_| Vec::new(),
        |_, _| Default::default(),
        progress,
        |_| Ok(BTreeSet::new()),
    )
}

pub(super) fn preserve_pinned_record(
    package: PackageRecord,
    pinned: &PackageRecord,
) -> PackageRecord {
    // Preserve exact edges, platform constraints, and artifact pins. Fresh metadata
    // may fill an absent registry URL and recover tags and original peer ranges.
    let mut preserved = pinned.clone();
    if preserved.artifact.is_empty() && !package.fixture {
        preserved.artifact = package.artifact;
    }
    preserved.dist_tags = package.dist_tags;
    // A new version is compared with the attestation of this one.
    preserved.published_at = package.published_at;
    preserved.has_attestation = package.has_attestation;
    preserved.attestation_url = package.attestation_url;
    preserved.peer_dependencies = package.peer_dependencies;
    preserved.optional_peer_dependencies = package.optional_peer_dependencies;
    preserved
}

#[allow(clippy::too_many_arguments)]
pub(super) fn resolve_with_preferences<R, F>(
    roots: &[Dependency],
    mut registry_for_dependency: R,
    overrides: &BTreeMap<PackageName, Requirement>,
    mut fetch: F,
    preferred: &tapid_resolver::ResolutionPreferences,
    seed: Vec<PackageRecord>,
    organization: crate::registry::OrganizationExceptions,
    mut release_fixes: impl FnMut(&source_review::Records) -> Vec<PackageRecord>,
    mut review: impl FnMut(&Resolution, &source_review::Records) -> source_review::HeldSources,
    mut progress: impl FnMut(usize),
    mut refuse_malware: impl FnMut(
        Vec<PackageRecordKey>,
    ) -> Result<BTreeSet<PackageRecordKey>, OperationalError>,
) -> Result<ResolvedRecords, OperationalError>
where
    R: FnMut(&PackageSource, &PackageName) -> Result<PackageSource, String>,
    F: FnMut(&PackageSource, &PackageName) -> Result<Vec<PackageRecord>, OperationalError>,
{
    let mut roots = roots.to_vec();
    let mut fetched = BTreeSet::<(String, String)>::new();
    let mut records = BTreeMap::<PackageRecordKey, PackageRecord>::new();
    let mut normalized = NormalizedRecords::new();
    // Versions refused as malware stay out even when their metadata arrives again.
    let mut malware = BTreeSet::<PackageRecordKey>::new();
    let mut metadata = Vec::<RegistryMetadata>::new();
    let mut preferred = preferred.clone();
    let pinned_records = seed
        .iter()
        .map(|record| {
            (
                (
                    record.registry.to_string(),
                    record.name.to_string(),
                    record.version.to_string(),
                ),
                record.clone(),
            )
        })
        .collect::<BTreeMap<_, _>>();
    let pinned_records = std::cell::RefCell::new(pinned_records);
    let mut release_fixes = |records: &source_review::Records| {
        let released = release_fixes(records);
        for record in &released {
            let key = (
                record.registry.to_string(),
                record.name.to_string(),
                record.version.to_string(),
            );
            // Its metadata may arrive again, and then takes the hold from here.
            if let Some(pinned) = pinned_records.borrow_mut().get_mut(&key) {
                pinned.release_age_hold = record.release_age_hold;
            }
        }
        released
    };
    let mut fetch = |registry: &PackageSource, name: &PackageName| {
        fetch(registry, name).map(|packages| {
            packages
                .into_iter()
                .map(|package| {
                    let key = (
                        package.registry.to_string(),
                        package.name.to_string(),
                        package.version.to_string(),
                    );
                    if let Some(pinned) = pinned_records.borrow().get(&key) {
                        preserve_pinned_record(package, pinned)
                    } else {
                        package
                    }
                })
                .collect()
        })
    };
    insert_records(
        &mut records,
        &mut normalized,
        &mut metadata,
        overrides,
        &malware,
        &preferred.versions,
        seed,
        &mut registry_for_dependency,
    )?;

    loop {
        #[cfg(test)]
        RESOLVER_METADATA_BUILD_COUNT.set(RESOLVER_METADATA_BUILD_COUNT.get() + 1);

        preferred.withheld_latest = withheld_latest(&records, &normalized);
        let attempt = tapid_resolver::resolve_graph_with_targets(
            &roots,
            &metadata,
            ResolutionOptions::default(),
            |parent, dependency| {
                routing::dependency_target(parent, dependency, &mut registry_for_dependency)
            },
            &preferred,
        );
        // A project may ask for exactly the fix that is held back.
        if matches!(&attempt, Err(error) if !matches!(error, ResolveError::MissingMetadata { .. }))
        {
            let released = release_fixes(&records);
            if !released.is_empty() {
                insert_records(
                    &mut records,
                    &mut normalized,
                    &mut metadata,
                    overrides,
                    &malware,
                    &preferred.versions,
                    released,
                    &mut registry_for_dependency,
                )?;
                continue;
            }
        }
        match attempt {
            Ok(resolution) => {
                let mut optional_frontier = BTreeSet::<(PackageSource, PackageName)>::new();
                for parent in &resolution.selected {
                    let key = (
                        parent.registry.to_string(),
                        parent.name.to_string(),
                        parent.version.to_string(),
                    );
                    if let Some(record) = records.get(&key) {
                        for (raw_name, raw_requirement) in &record.optional_dependencies {
                            let name: PackageName = raw_name
                                .parse()
                                .map_err(|error: tapid_core::DomainError| error.to_string())?;
                            let requirement = parse_registry_requirement(
                                &name.to_string(),
                                "optional dependency",
                                raw_requirement,
                            )?;
                            let name = requirement.package_name(&name).clone();
                            let (registry, name) = routing::dependency_target(
                                &parent.registry,
                                &name,
                                &mut registry_for_dependency,
                            )?;
                            if !fetched.contains(&(registry.to_string(), name.to_string())) {
                                optional_frontier.insert((registry, name));
                            }
                        }
                    }
                }
                if !optional_frontier.is_empty() {
                    let mut wave = Vec::new();
                    for (registry, name) in optional_frontier {
                        fetched.insert((registry.to_string(), name.to_string()));
                        if metadata_progress_checkpoint(fetched.len()) {
                            progress(fetched.len());
                        }
                        wave.extend(fetch(&registry, &name)?);
                    }
                    insert_records(
                        &mut records,
                        &mut normalized,
                        &mut metadata,
                        overrides,
                        &malware,
                        &preferred.versions,
                        wave,
                        &mut registry_for_dependency,
                    )?;
                    continue;
                }
                let released = release_fixes(&records);
                if !released.is_empty() {
                    insert_records(
                        &mut records,
                        &mut normalized,
                        &mut metadata,
                        overrides,
                        &malware,
                        &preferred.versions,
                        released,
                        &mut registry_for_dependency,
                    )?;
                    continue;
                }
                let selected = resolution
                    .selected
                    .iter()
                    .map(|id| {
                        (
                            id.registry.to_string(),
                            id.name.to_string(),
                            id.version.to_string(),
                        )
                    })
                    .collect();
                let mut refused = refuse_malware(selected)?;
                if !refused.is_empty() {
                    // Reports often cover many versions of a package. Asking about all of
                    // them now avoids resolving again for each one.
                    let siblings = records
                        .keys()
                        .filter(|key| {
                            refused
                                .iter()
                                .any(|hit| (&hit.0, &hit.1) == (&key.0, &key.1))
                        })
                        .cloned()
                        .collect();
                    refused.extend(refuse_malware(siblings)?);
                    let known = malware.len();
                    malware.extend(refused.iter().cloned());
                    if malware.len() == known {
                        return Err(OperationalError::new(
                            ErrorKind::KnownMalware,
                            "resolution keeps selecting a version reported as malware",
                        ));
                    }
                    // Start the candidate set over: an optional dependency that only a
                    // refused version satisfied must stop being an edge of its parent.
                    let known_records = std::mem::take(&mut records).into_values().collect();
                    normalized.clear();
                    metadata.clear();
                    insert_records(
                        &mut records,
                        &mut normalized,
                        &mut metadata,
                        overrides,
                        &malware,
                        &preferred.versions,
                        known_records,
                        &mut registry_for_dependency,
                    )?;
                    continue;
                }
                // Rules that need more than metadata judge what was selected. A held
                // version becomes unusable and resolution chooses again.
                let held = review(&resolution, &records)
                    .into_iter()
                    .filter_map(|(key, detail)| {
                        let mut record = records.get(&key)?.clone();
                        record.provenance_hold = super::ProvenanceHold::SourceChanged(detail);
                        Some(record)
                    })
                    .collect::<Vec<_>>();
                if !held.is_empty() {
                    insert_records(
                        &mut records,
                        &mut normalized,
                        &mut metadata,
                        overrides,
                        &malware,
                        &preferred.versions,
                        held,
                        &mut registry_for_dependency,
                    )?;
                    continue;
                }
                return Ok((resolution, records, candidate_exclusions(&normalized, None)));
            }
            Err(ResolveError::MissingMetadata { packages }) => {
                // Inserting revisits every record so far, so insert a wave at once.
                let mut wave = Vec::new();
                for (registry, name) in packages {
                    let key = (registry.clone(), name.clone());
                    if !fetched.insert(key) {
                        // The registry knows the package when versions of it were left out.
                        let error = if candidate_exclusions(&normalized, Some((&registry, &name)))
                            .is_empty()
                        {
                            OperationalError::from(ResolveError::MissingMetadata {
                                packages: vec![(registry.clone(), name.clone())],
                            })
                        } else {
                            OperationalError::new(
                                ErrorKind::Resolution,
                                format!("no version of {name} can be used"),
                            )
                        };
                        return Err(with_exclusions(
                            error,
                            &normalized,
                            &registry,
                            &name,
                            organization,
                        ));
                    }
                    if metadata_progress_checkpoint(fetched.len()) {
                        progress(fetched.len());
                    }
                    let registry: PackageSource = registry
                        .parse()
                        .map_err(|error: tapid_core::DomainError| error.to_string())?;
                    let name: PackageName = name
                        .parse()
                        .map_err(|error: tapid_core::DomainError| error.to_string())?;
                    wave.extend(fetch(&registry, &name)?);
                }
                insert_records(
                    &mut records,
                    &mut normalized,
                    &mut metadata,
                    overrides,
                    &malware,
                    &preferred.versions,
                    wave,
                    &mut registry_for_dependency,
                )?;
            }
            Err(error @ ResolveError::MissingCandidate { .. })
            | Err(error @ ResolveError::Conflict { .. }) => {
                let (registry, name) = match &error {
                    ResolveError::MissingCandidate { registry, name, .. }
                    | ResolveError::Conflict { registry, name, .. } => {
                        (registry.clone(), name.clone())
                    }
                    _ => unreachable!(),
                };
                let key = (registry.clone(), name.clone());
                if !fetched.insert(key) {
                    return Err(with_exclusions(
                        resolution_error(error, &roots, &records),
                        &normalized,
                        &registry,
                        &name,
                        organization,
                    ));
                }
                if metadata_progress_checkpoint(fetched.len()) {
                    progress(fetched.len());
                }
                let registry: PackageSource = registry
                    .parse()
                    .map_err(|error: tapid_core::DomainError| error.to_string())?;
                let name: PackageName = name
                    .parse()
                    .map_err(|error: tapid_core::DomainError| error.to_string())?;
                insert_records(
                    &mut records,
                    &mut normalized,
                    &mut metadata,
                    overrides,
                    &malware,
                    &preferred.versions,
                    fetch(&registry, &name)?,
                    &mut registry_for_dependency,
                )?;
            }
            Err(error @ ResolveError::PeerDependency { .. }) => {
                let ResolveError::PeerDependency {
                    package,
                    peer,
                    requirement,
                    provider,
                } = &error
                else {
                    unreachable!()
                };
                if requirement
                    .parse::<Requirement>()
                    .is_ok_and(|requirement| requirement.dist_tag().is_some())
                    && let Some(provider) = roots.iter().find(|root| root.name.as_str() == peer)
                {
                    let actual_name = provider.requirement.package_name(&provider.name);
                    if fetched.insert((provider.registry.to_string(), actual_name.to_string())) {
                        if metadata_progress_checkpoint(fetched.len()) {
                            progress(fetched.len());
                        }
                        insert_records(
                            &mut records,
                            &mut normalized,
                            &mut metadata,
                            overrides,
                            &malware,
                            &preferred.versions,
                            fetch(&provider.registry, actual_name)?,
                            &mut registry_for_dependency,
                        )?;
                        continue;
                    }
                }
                let candidate = records
                    .values()
                    .find(|record| {
                        tapid_registry_client::RegistryPackageId::from_source(
                            record.registry.clone(),
                            record.name.clone(),
                            record.version.clone(),
                        ) == **package
                    })
                    .map(|record| {
                        (
                            record.registry.clone(),
                            record.name.clone(),
                            record.version.clone(),
                        )
                    });
                let Some((registry, name, version)) = candidate else {
                    return Err(resolution_error(error, &roots, &records));
                };
                if fetched.insert((registry.to_string(), name.to_string())) {
                    if metadata_progress_checkpoint(fetched.len()) {
                        progress(fetched.len());
                    }
                    insert_records(
                        &mut records,
                        &mut normalized,
                        &mut metadata,
                        overrides,
                        &malware,
                        &preferred.versions,
                        fetch(&registry, &name)?,
                        &mut registry_for_dependency,
                    )?;
                } else {
                    let removed = preferred.versions.remove(&(
                        registry.clone(),
                        name.clone(),
                        version.clone(),
                    ));
                    preferred.roots.retain(|(origin, local, actual), selected| {
                        !(origin == &registry
                            && selected == &version
                            && actual == &name
                            && roots.iter().any(|dependency| {
                                dependency.registry == registry
                                    && &dependency.name == local
                                    && dependency.requirement.package_name(local) == actual
                            }))
                    });
                    if !removed {
                        let Some(root) = roots
                            .iter()
                            .find(|root| root.name.as_str() == peer)
                            .cloned()
                        else {
                            return Err(resolution_error(error, &roots, &records));
                        };
                        let actual = root.requirement.package_name(&root.name).clone();
                        let provider_version = provider.as_deref().map(|id| id.version.clone());
                        let released_version = provider_version.is_some_and(|version| {
                            preferred.versions.contains(&(
                                root.registry.clone(),
                                actual.clone(),
                                version,
                            ))
                        });
                        let released_root = preferred
                            .roots
                            .remove(&(root.registry.clone(), root.name.clone(), actual.clone()))
                            .is_some();
                        // Every scope that declares the provider has to move with it.
                        let mut refreshed = false;
                        for same in roots.iter().filter(|other| {
                            other.registry == root.registry
                                && other.name == root.name
                                && other.requirement.package_name(&other.name) == &actual
                        }) {
                            refreshed |= preferred.refresh_roots.insert((
                                same.scope.clone(),
                                root.registry.clone(),
                                root.name.clone(),
                                actual.clone(),
                            ));
                        }
                        if !(released_root || released_version && refreshed) {
                            return Err(resolution_error(error, &roots, &records));
                        }
                        // Keep the provider's declared range and intersect the new peer
                        // constraint. Releasing a preference never overrides a manifest pin.
                        let peer_requirement: Requirement =
                            requirement.parse().map_err(OperationalError::from)?;
                        let constraint = if peer_requirement.is_alias() || actual == root.name {
                            peer_requirement
                        } else {
                            format!("npm:{actual}@{requirement}")
                                .parse()
                                .map_err(OperationalError::from)?
                        };
                        roots.push(Dependency::new(root.registry, root.name, constraint));
                    }
                }
            }
            Err(error) => {
                return Err(resolution_error(error, &roots, &records));
            }
        }
    }
}

/// Parses the value of an override as a version requirement.
fn override_requirement(
    manifest: &PackageManifest,
    name: &str,
    value: &str,
) -> Result<Requirement, String> {
    let range = override_value(manifest, name, value)?;
    range
        .parse::<Requirement>()
        .map_err(|error| format!("invalid override '{name}' range '{range}': {error}"))
}

/// Expands `$name` to the range that the project itself declares for that dependency.
fn override_value<'a>(
    manifest: &'a PackageManifest,
    name: &str,
    value: &'a str,
) -> Result<&'a str, String> {
    Ok(match value.strip_prefix('$') {
        Some(reference) => [
            manifest.dependencies(),
            manifest.dev_dependencies(),
            manifest.optional_dependencies(),
            manifest.peer_dependencies(),
        ]
        .into_iter()
        .find_map(|dependencies| dependencies.get(reference))
        .ok_or_else(|| {
            format!(
                "override '{name}' refers to '{value}', but the project does not depend on '{reference}'"
            )
        })?,
        None => value,
    })
}

/// Packages that an override replaces with a folder of the project everywhere.
pub(super) fn folder_overrides(manifest: &PackageManifest) -> Result<Vec<&str>, String> {
    let mut names = Vec::new();
    for (name, value) in manifest.overrides() {
        let Ok(value) = override_value(manifest, name, value) else {
            // `manifest_overrides` reports the invalid entry.
            continue;
        };
        if tapid_manifest::dependency_folder(value).is_none() {
            continue;
        }
        // The folder is linked through the project's own dependency.
        let declared = manifest
            .dependency_sections()
            .filter(|(kind, _)| *kind != tapid_manifest::DependencyKind::PeerDependencies)
            .any(|(_, dependencies)| dependencies.get(name).is_some_and(|raw| raw == value));
        if !declared {
            return Err(format!(
                "override '{name}@{value}' needs the same folder dependency '{name}' in package.json"
            ));
        }
        names.push(name.as_str());
    }
    Ok(names)
}

/// Overrides that apply only below a named package.
pub(super) fn manifest_nested_overrides(
    manifest: &PackageManifest,
) -> Result<Vec<NestedOverride>, String> {
    let mut rules = Vec::new();
    let mut pending = manifest
        .nested_overrides()
        .iter()
        .map(|(selector, value)| (Vec::new(), selector, value))
        .collect::<Vec<_>>();
    while let Some((mut path, key, value)) = pending.pop() {
        if let Some(children) = value.as_object() {
            path.push(key);
            pending.extend(
                children
                    .iter()
                    .map(|(child, value)| (path.clone(), child, value)),
            );
            continue;
        }
        // `.` is the version of the package itself.
        let name = if key == "." {
            let package = path.pop().expect("a nested override has a parent");
            if path.is_empty() {
                // Applies everywhere, so `manifest_overrides` returns it.
                continue;
            }
            package
        } else {
            key
        };
        let target = name.parse::<OverrideSelector>()?;
        if target.versions.is_some() {
            return Err(format!(
                "unsupported override selector '{name}': version-qualified selectors are supported only for the package that contains the override"
            ));
        }
        rules.push(NestedOverride {
            path: path
                .iter()
                .map(|selector| selector.parse::<OverrideSelector>())
                .collect::<Result<_, _>>()?,
            name: target.name,
            requirement: override_requirement(
                manifest,
                name,
                value
                    .as_str()
                    .expect("the manifest parser checked this value"),
            )?,
        });
    }
    Ok(rules)
}

pub(crate) fn manifest_overrides(
    manifest: &PackageManifest,
) -> Result<BTreeMap<PackageName, Requirement>, String> {
    let mut overrides = BTreeMap::new();
    let folders = folder_overrides(manifest)?;
    let own_versions = manifest
        .nested_overrides()
        .iter()
        .filter_map(|(name, value)| Some((name, value.get(".")?.as_str()?)));
    for (name, range) in manifest
        .overrides()
        .iter()
        .map(|(name, range)| (name, range.as_str()))
        .filter(|(name, _)| !folders.contains(&name.as_str()))
        .chain(own_versions)
    {
        if name.starts_with("jsr:") {
            return Err(format!(
                "unsupported override target '{name}': npm registry package names only are supported"
            ));
        }
        let selector_name = name.strip_prefix("npm:").unwrap_or(name);
        let has_version_selector = if let Some(scoped) = selector_name.strip_prefix('@') {
            scoped.contains('@')
        } else {
            selector_name.contains('@')
        };
        if has_version_selector {
            return Err(format!(
                "unsupported override selector '{name}': version-qualified selectors are not supported"
            ));
        }
        let (registry, package) = dep_parts(name)?;
        if registry.to_string() != NPM {
            return Err(format!(
                "unsupported override target '{name}': npm registry package names only are supported"
            ));
        }
        let requirement = override_requirement(manifest, name, range)?;
        match overrides.insert(package.clone(), requirement.clone()) {
            Some(previous) if previous != requirement => {
                return Err(format!("conflicting override declarations for '{package}'"));
            }
            _ => {}
        }
    }
    manifest_nested_overrides(manifest)?;
    Ok(overrides)
}

pub(crate) fn manifest_roots(manifest: &PackageManifest) -> Result<Vec<Dependency>, String> {
    let overrides = manifest_overrides(manifest)?;
    let mut roots = Vec::new();
    for (kind, map) in [
        ("dependencies", manifest.dependencies()),
        ("devDependencies", manifest.dev_dependencies()),
        ("optionalDependencies", manifest.optional_dependencies()),
    ] {
        for (name, range) in map {
            if copied::declaration(range)
                .map_err(|reason| format!("dependency '{name}': {reason}"))?
                .is_some()
            {
                continue;
            }
            if is_local_declaration(range) {
                continue;
            }
            let (registry, package) = dep_parts(name)?;
            let requirement = range
                .parse::<Requirement>()
                .map_err(|error| format!("'{name}' in {kind}: {error}"))?;
            if registry.as_str() == JSR && requirement.is_alias() {
                return Err(format!(
                    "npm alias '{name}@{range}' cannot use a JSR dependency name"
                ));
            }
            if registry.as_str() == JSR && requirement.dist_tag().is_some() {
                return Err(format!(
                    "unsupported JSR dist-tag dependency '{name}@{range}': npm dist-tags only are supported"
                ));
            }
            roots.push(Dependency::new(registry.into(), package, requirement));
        }
    }
    for dependency in &roots {
        if dependency.registry.to_string() == NPM
            && overrides
                .get(&dependency.name)
                .is_some_and(|override_requirement| {
                    override_requirement.raw != dependency.requirement.raw
                })
        {
            return Err(format!(
                "unsupported direct dependency override for '{}': npm requires the override range to match the declared dependency range",
                dependency.name
            ));
        }
    }
    Ok(roots)
}
