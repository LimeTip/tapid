use super::resolution::{normalize_record, optional_preference, usable_somewhere};
use super::*;
use crate::application::lifecycle::UpdateRequest;
use crate::application::malware::{Candidate, Evidence};

pub(super) struct ResolvedGraph {
    pub candidate_exclusions: crate::application::outcome::CandidateExclusions,
    pub updated_manifest: Option<PackageManifest>,
    pub metadata_lookups: usize,
    pub resolution: Resolution,
    pub records: BTreeMap<PackageRecordKey, PackageRecord>,
    pub workspace_links: WorkspaceLinkPlan,
    pub workspace_locked: Vec<LockedWorkspacePackage>,
    pub workspace_registry_dependencies: Vec<WorkspaceRegistryDependency>,
    /// Directory of each workspace member, by its lockfile key.
    pub workspace_member_dirs: BTreeMap<String, std::path::PathBuf>,
    pub root_registry_identities: BTreeSet<(PackageSource, PackageName)>,
    pub workspace_root_keys: Vec<String>,
    pub direct_local_names: BTreeSet<PackageName>,
}

#[allow(clippy::too_many_arguments)]
pub(super) fn resolve_package_graph(
    project: &Path,
    manifest: &PackageManifest,
    workspace: WorkspaceMaterialization,
    fixture_path: Option<&Path>,
    allow_missing_integrity: bool,
    registry_config: &crate::registry::RegistryConfig,
    previous_lock: Option<&Lockfile>,
    update: Option<UpdateRequest<'_>>,
    mut progress: impl FnMut(crate::application::install::Progress),
) -> Result<ResolvedGraph, OperationalError> {
    let WorkspaceRootResolution {
        mut roots,
        direct_root_identities: mut root_registry_identities,
        workspace_root_keys,
        registry_dependencies: workspace_registry_dependencies,
        overrides,
    } = workspace_root_resolution(manifest, &workspace, registry_config)?;
    let nested = resolution::manifest_nested_overrides(manifest)?;
    if let Some(member) = nested
        .iter()
        .flat_map(|rule| &rule.path)
        .find(|selector| workspace.members.contains_key(selector.name.as_str()))
    {
        // The registry graph starts below the members, so the rule would have no effect.
        return Err(OperationalError::from(format!(
            "unsupported override selector '{}': overrides below a workspace package are not supported",
            member.name
        )));
    }
    let direct_local_names = manifest
        .dependencies()
        .keys()
        .chain(manifest.dev_dependencies().keys())
        .chain(manifest.optional_dependencies().keys())
        .map(|name| dep_parts(name).map(|(_, name)| name))
        .collect::<Result<BTreeSet<_>, _>>()?;
    let workspace_member_dirs = super::workspace_member_dirs(project, &workspace);
    let WorkspaceMaterialization {
        links: workspace_links,
        locked: workspace_locked,
        members: workspace_members,
        registry_dependencies: _,
        peer_dependencies: workspace_peer_dependencies,
        declarations,
    } = workspace;
    let declarations = crate::application::outcome::DiagnosticContext::manifest_requirements(
        manifest,
        &project.join("package.json"),
        None,
    )
    .into_iter()
    .chain(declarations)
    .collect::<Vec<_>>();
    let fixture = fixture_path.map(fixture).transpose()?;
    let mut fixture_records = BTreeMap::<(String, String, String), PackageRecord>::new();
    if let Some(f) = &fixture {
        for p in &f.packages {
            let registry: PackageSource =
                p.registry
                    .parse()
                    .map_err(|error: tapid_core::DomainError| {
                        OperationalError::from_source(ErrorKind::RegistryMetadata, error)
                            .context(format!("invalid fixture registry {}", p.registry))
                    })?;
            let name: PackageName = p.name.parse().map_err(|error: tapid_core::DomainError| {
                OperationalError::from_source(ErrorKind::RegistryMetadata, error)
                    .context(format!("invalid fixture package {}", p.name))
            })?;
            let version: PackageVersion =
                p.version
                    .parse()
                    .map_err(|error: tapid_core::DomainError| {
                        OperationalError::from_source(ErrorKind::RegistryMetadata, error)
                            .context(format!("invalid fixture version {}", p.version))
                    })?;
            let integrity = p
                .integrity
                .clone()
                .map(|v| {
                    v.parse().map_err(|error: tapid_core::DomainError| {
                        OperationalError::from_source(ErrorKind::RegistryMetadata, error)
                            .context(format!("invalid fixture integrity {v}"))
                    })
                })
                .transpose()?;
            if registry.to_string() == NPM && integrity.is_none() && !allow_missing_integrity {
                return Err(OperationalError::new(
                    ErrorKind::RegistryMetadata,
                    format!(
                        "fixture npm metadata for {name}@{version} is missing dist.integrity; pass --allow-unverified-registry-artifacts for an explicit compatibility exception"
                    ),
                ));
            }
            fixture_records.insert(
                (p.registry.clone(), p.name.clone(), p.version.clone()),
                PackageRecord {
                    git_reference: p.git_ref.clone(),
                    copied_archive: None,
                    dist_tags: p.dist_tags.clone(),
                    registry,
                    name,
                    version,
                    integrity,
                    artifact: p.artifact.clone(),
                    dependencies: p.dependencies.clone(),
                    peer_dependencies: p.peer_dependencies.clone(),
                    optional_peer_dependencies: p.optional_peer_dependencies.clone(),
                    optional_dependencies: BTreeMap::new(),
                    platform: PackagePlatform::unrestricted(),
                    fixture: true,
                    published_at: None,
                    release_age_hold: ReleaseAgeHold::None,
                    publication_times_unavailable: false,
                    has_attestation: false,
                    attestation_url: None,
                    provenance_hold: ProvenanceHold::None,
                },
            );
        }
    }
    let copied_roots = copied::prepare_roots(
        project,
        manifest,
        previous_lock,
        &fixture_records,
        fixture.is_some(),
        update,
    )?;
    let mut copied_records = BTreeMap::new();
    for (dependency, record) in copied_roots {
        root_registry_identities.insert((dependency.registry.clone(), record.name.clone()));
        roots.push(dependency);
        copied_records.insert(
            (
                record.registry.to_string(),
                record.name.to_string(),
                record.version.to_string(),
            ),
            record,
        );
    }
    let mut local_identities = BTreeMap::new();
    for root in &roots {
        register_local_root_identity(
            &mut local_identities,
            root.name.clone(),
            format!(
                "{}|{}",
                root.registry,
                root.requirement.package_name(&root.name)
            ),
        )?;
    }
    let configured_origins = registry_config.configured_origins();
    let mut metadata_transports = routing::TransportCache::new();
    let preferred = previous_lock
        .map(|lock| {
            locked::reusable_locked_packages(lock).map(|packages| {
                packages
                    .into_iter()
                    .filter_map(|(key, _)| {
                        key.source
                            .package_source()
                            .map(|registry| (registry, key.name, key.version))
                    })
                    .collect::<BTreeSet<_>>()
            })
        })
        .transpose()?
        .unwrap_or_default();
    let locked_versions = preferred.clone();
    let mut preferred = tapid_resolver::ResolutionPreferences {
        refresh_roots: BTreeSet::new(),
        versions: preferred,
        roots: BTreeMap::new(),
        withheld_latest: BTreeMap::new(),
    };
    if let Some(lock) = previous_lock {
        let bindings = if lock.root_bindings().is_empty() {
            lock.roots()
                .iter()
                .map(|key| {
                    let key: LockfilePackageKey = key.parse()?;
                    Ok((key.name.to_string(), key))
                })
                .collect::<Result<Vec<_>, OperationalError>>()?
        } else {
            lock.root_bindings()
                .iter()
                .map(|(name, key)| Ok((name.clone(), key.parse()?)))
                .collect::<Result<Vec<_>, OperationalError>>()?
        };
        let mut bindings = bindings;
        for member in lock.workspace_packages().values() {
            for (local, key) in member.dependencies() {
                bindings.push((local.clone(), key.parse()?));
            }
        }
        for (local, key) in bindings {
            if let Some(registry) = key.source.package_source()
                && preferred.versions.contains(&(
                    registry.clone(),
                    key.name.clone(),
                    key.version.clone(),
                ))
                && locked::locked_platform_matches(&key)?
            {
                preferred.roots.insert(
                    (
                        registry.clone(),
                        local
                            .parse()
                            .map_err(|error: tapid_core::DomainError| error.to_string())?,
                        key.name,
                    ),
                    key.version,
                );
            }
        }
    }
    let mut seed = previous_lock
        .map(|lock| locked::locked_records(lock, &fixture_records, fixture.is_some()))
        .transpose()?
        .unwrap_or_default();
    seed.retain(|record| {
        !copied_records.contains_key(&(
            record.registry.to_string(),
            record.name.to_string(),
            record.version.to_string(),
        ))
    });
    seed.extend(copied_records.values().cloned());
    let target_member = update.and_then(|request| {
        workspace_member_dirs
            .iter()
            .find(|(_, directory)| request.target.parent() == Some(directory.as_path()))
            .map(|(key, _)| key.as_str())
    });
    let mut metadata_lookups = 0;
    // Keep metadata shared by root refresh, tagged peers, and saved declarations.
    // Incremental resolution already deduplicates its own retrievals; retaining
    // all of its packuments too would duplicate the largest part of the graph.
    // Peer-only saves may need metadata fetched during resolution because they
    // have no installed root binding, so retain it for that later consumer.
    let resolving = std::cell::Cell::new(false);
    let save_peer_metadata =
        update.is_some_and(|request| {
            request.save.is_some()
                && request.plan.mutations.iter().any(|mutation| {
                    mutation.kind == tapid_manifest::DependencyKind::PeerDependencies
                })
        });
    let mut metadata = BTreeMap::<(PackageSource, PackageName), Vec<PackageRecord>>::new();
    // Registry documents are fetched concurrently ahead of resolution, which
    // still consumes them one package at a time, in its own order.
    let prefetcher = fixture.is_none().then(prefetch::Prefetcher::new);
    if let Some(prefetcher) = &prefetcher {
        // Roots the lock already satisfies need no document, and a named update
        // fetches the packages it refreshes itself.
        let named_update = update.is_some_and(|request| request.named && request.is_update());
        let needs_metadata = |root: &tapid_resolver::Dependency| {
            !named_update
                && !root.requirement.is_alias()
                && !seed.iter().any(|record| {
                    record.registry == root.registry
                        && record.name == root.name
                        && root
                            .requirement
                            .matches_tagged_version(&record.version, &record.dist_tags)
                })
        };
        for root in roots.iter().filter(|root| needs_metadata(root)) {
            request_prefetch(
                prefetcher,
                &mut metadata_transports,
                registry_config,
                &configured_origins,
                allow_missing_integrity,
                &root.registry,
                &root.name,
            );
        }
    }
    let mut fetch_records = |registry: &PackageSource, name: &PackageName| {
        let key = (registry.clone(), name.clone());
        if let Some(records) = metadata.get(&key) {
            return Ok(records.clone());
        }
        metadata_lookups += 1;
        #[cfg(test)]
        crate::application::dependency_edit_evaluation::observe(|counts| {
            counts.metadata_retrievals += 1
        });
        let records = if registry.registry().is_none() {
            copied_records
                .values()
                .filter(|record| &record.registry == registry && &record.name == name)
                .cloned()
                .collect()
        } else if fixture.is_some() {
            fixture_records
                .values()
                .filter(|package| &package.registry == registry && &package.name == name)
                .cloned()
                .collect()
        } else {
            let registry = registry
                .registry()
                .ok_or("copied artifact metadata is unavailable")?;
            let transport = metadata_transport_for_package(
                &mut metadata_transports,
                registry_config,
                registry,
                name,
                &configured_origins,
            )?;
            // A result that fell back because the document was too large depended
            // on the cutoff in force when it was queued; fetch it again now.
            let prefetched = prefetcher
                .as_ref()
                .and_then(|prefetcher| prefetcher.take(&key.0, &key.1))
                .filter(|fetched| {
                    fetched.as_ref().map_or(true, |artifacts| {
                        !artifacts
                            .iter()
                            .any(|artifact| artifact.publication_times_unavailable)
                    })
                });
            let records = remote_records(
                transport,
                registry_config,
                registry,
                name,
                allow_missing_integrity,
                &locked_versions,
                prefetched,
            )?;
            if let Some(prefetcher) = &prefetcher {
                for (source, dependency) in
                    predicted_dependencies(registry_config, &key.0, &records)
                {
                    if !metadata.contains_key(&(source.clone(), dependency.clone())) {
                        request_prefetch(
                            prefetcher,
                            &mut metadata_transports,
                            registry_config,
                            &configured_origins,
                            allow_missing_integrity,
                            &source,
                            &dependency,
                        );
                    }
                }
            }
            records
        };
        if !resolving.get() || save_peer_metadata || !nested.is_empty() {
            Ok(metadata.entry(key).or_insert(records).clone())
        } else {
            Ok(records)
        }
    };
    if let Some(request) = update.filter(|request| request.named) {
        update::refresh_selected(
            request,
            target_member,
            &roots,
            &mut preferred,
            &mut seed,
            &mut fetch_records,
        )?;
    }
    for root in optional_roots_for_other_platforms(manifest, &roots, &seed, &mut fetch_records)? {
        root_registry_identities.remove(&(
            root.registry.clone(),
            root.requirement.package_name(&root.name).clone(),
        ));
        roots.retain(|other| other.scope != root.scope || other.name != root.name);
    }
    let mut tagged_providers = BTreeSet::new();
    for peer in &workspace_peer_dependencies {
        if peer.requirement.dist_tag().is_some()
            && let WorkspacePeerProvider::Registry { registry, package } = &peer.provider
            && root_registry_identities.contains(&(registry.clone(), package.clone()))
            && tagged_providers.insert((registry.clone(), package.clone()))
        {
            let provider_records = fetch_records(registry, package)?;
            seed.retain(|record| record.registry != *registry || record.name != *package);
            seed.extend(provider_records);
        }
    }
    resolving.set(true);
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let mut fixes = security_fixes::SecurityFixReview::new(registry_config, now);
    let mut sources = source_review::SourceReview {
        config: registry_config,
        locked: &locked_versions,
        now,
        signer: source_review::registry_signer(registry_config, &configured_origins),
        answers: BTreeMap::new(),
    };
    let evidence = Evidence::of(false, fixture.is_some());
    let locked_names = locked_versions
        .iter()
        .map(|(source, name, version)| (source.to_string(), name.to_string(), version.to_string()))
        .collect::<BTreeSet<PackageRecordKey>>();
    let (shared_overrides, overrides_everywhere) =
        nested_overrides::split_shared(&nested, &overrides);
    let ignore_peers = super::npmrc::legacy_peer_deps(project);
    let local_peers = std::cell::RefCell::new(BTreeSet::new());
    let folder_overrides = resolution::folder_overrides(manifest)?;
    let prepare = |record: &mut PackageRecord, active: &nested_overrides::Active| {
        nested_overrides::apply(record, &shared_overrides, active);
        // Local packages are linked at the top of the project, where Node.js finds them,
        // so what they provide needs no edge in the registry graph.
        for name in &folder_overrides {
            record.dependencies.remove(*name);
            record.optional_dependencies.remove(*name);
            record.peer_dependencies.remove(*name);
        }
        if ignore_peers {
            record.peer_dependencies.clear();
        }
        record.peer_dependencies.retain(|name, range| {
            let local = workspace_members.get(name).is_some_and(|(_, version)| {
                range.parse::<Requirement>().is_ok_and(|requirement| {
                    !requirement.is_alias() && requirement.matches(version)
                })
            });
            if local {
                local_peers.borrow_mut().insert((
                    record.registry.clone(),
                    record.name.clone(),
                    record.version.clone(),
                    name.clone(),
                ));
            }
            !local
        });
        record
            .optional_peer_dependencies
            .retain(|name| record.peer_dependencies.contains_key(name));
    };
    let (resolution, (records, candidate_exclusions)) =
        nested_overrides::settle(&nested, |active| {
            fixes.start_round();
            resolution::resolve_with_preferences(
                &roots,
                |parent, dependency| registry_config.registry_for_dependency(parent, dependency),
                &overrides_everywhere,
                |registry, name| {
                    let mut records = fetch_records(registry, name)?;
                    for record in &mut records {
                        prepare(record, active);
                    }
                    Ok(records)
                },
                &preferred,
                seed.iter()
                    .cloned()
                    .map(|mut record| {
                        prepare(&mut record, active);
                        record
                    })
                    .collect(),
                registry_config.organization_exceptions(),
                |records| fixes.release(records),
                |resolution, records| sources.review(resolution, records),
                |fetched| progress(crate::application::install::Progress::Metadata(fetched)),
                |selected| {
                    let candidates = selected
                        .into_iter()
                        .map(|(source, name, version)| Candidate {
                            locked: locked_names.contains(&(
                                source.clone(),
                                name.clone(),
                                version.clone(),
                            )),
                            source,
                            name,
                            version,
                        })
                        .collect();
                    let refused = registry_config.malware_check().refused(
                        registry_config,
                        candidates,
                        evidence,
                    )?;
                    Ok(refused
                        .into_iter()
                        .map(|finding| (NPM.to_owned(), finding.package, finding.version))
                        .collect())
                },
            )
            .map(|(resolution, records, exclusions)| (resolution, (records, exclusions)))
        })
        .map_err(|mut error| {
            if let Some(context) = &mut error.diagnostic {
                context.locate_requirements(&declarations);
                resolution::locate_override_requirements(
                    context,
                    &declarations,
                    manifest,
                    &project.join("package.json"),
                    &overrides,
                );
            }
            error
        })?;
    resolving.set(false);
    validate_workspace_peer_providers(
        &workspace_peer_dependencies,
        &root_registry_identities,
        &resolution,
        &records,
    )?;
    // Never let a registry package stand in for a local one that nobody asked to replace.
    if let Some(peer) = resolution
        .automatic_peers
        .iter()
        .find(|peer| workspace_members.contains_key(peer.name.as_str()))
    {
        return Err(OperationalError::new(
            ErrorKind::PeerDependency,
            format!(
                "a package requires the peer dependency '{}', which is also the name of a local workspace package; the version of that package is outside the required range, and Tapid does not install a registry package of the same name instead",
                peer.name
            ),
        ));
    }

    if let Some((package, peer)) = shadowed_local_peer(&resolution, &local_peers.borrow()) {
        return Err(OperationalError::new(
            ErrorKind::PeerDependency,
            format!(
                "'{}@{}' requires the peer '{peer}' from the local workspace package, but it is installed below a package that uses '{peer}' from the registry",
                package.name, package.version
            ),
        ));
    }

    let updated_manifest = update
        .map(|request| {
            update::saved_manifest(
                project,
                request,
                target_member,
                registry_config,
                &resolution,
                &mut fetch_records,
            )
        })
        .transpose()?;
    Ok(ResolvedGraph {
        candidate_exclusions,
        updated_manifest,
        metadata_lookups,
        resolution,
        records,
        workspace_links,
        workspace_locked,
        workspace_registry_dependencies,
        workspace_member_dirs,
        root_registry_identities,
        workspace_root_keys,
        direct_local_names,
    })
}

/// Finds a package whose peer a local package should provide, although one of its parents
/// brings a registry package of that name. Node.js could then load the registry package.
fn shadowed_local_peer<'a>(
    resolution: &'a Resolution,
    local_peers: &'a BTreeSet<(PackageSource, PackageName, PackageVersion, String)>,
) -> Option<(&'a tapid_registry_client::RegistryPackageId, &'a str)> {
    let mut children = BTreeMap::<_, Vec<_>>::new();
    for edge in &resolution.dependencies {
        children.entry(&edge.parent).or_default().push(&edge.child);
    }
    let names = local_peers
        .iter()
        .map(|(.., peer)| peer.as_str())
        .collect::<BTreeSet<_>>();
    names.into_iter().find_map(|peer| {
        let mut pending = resolution
            .dependencies
            .iter()
            .filter(|edge| edge.dependency.as_str() == peer)
            .map(|edge| &edge.parent)
            .collect::<Vec<_>>();
        let mut below = BTreeSet::new();
        while let Some(id) = pending.pop() {
            if below.insert(id) {
                pending.extend(children.get(id).into_iter().flatten());
            }
        }
        below
            .into_iter()
            .find(|id| {
                local_peers.contains(&(
                    id.registry.clone(),
                    id.name.clone(),
                    id.version.clone(),
                    peer.to_owned(),
                ))
            })
            .map(|id| (id, peer))
    })
}

/// Optional dependencies of the project whose preferred version excludes this platform,
/// such as `fsevents` on Linux. npm leaves these out too.
fn optional_roots_for_other_platforms(
    manifest: &PackageManifest,
    roots: &[tapid_resolver::Dependency],
    locked: &[PackageRecord],
    mut fetch: impl FnMut(&PackageSource, &PackageName) -> Result<Vec<PackageRecord>, OperationalError>,
) -> Result<Vec<tapid_resolver::Dependency>, OperationalError> {
    let mut excluded = Vec::new();
    for name in manifest.optional_dependencies().keys() {
        if manifest.dependencies().contains_key(name)
            || manifest.dev_dependencies().contains_key(name)
        {
            continue;
        }
        let (registry, local) = dep_parts(name)?;
        let registry = PackageSource::from(registry);
        for root in roots
            .iter()
            .filter(|root| root.scope.is_none() && root.name == local && root.registry == registry)
        {
            let actual = root.requirement.package_name(&root.name);
            let matching = |records: &[PackageRecord]| {
                records
                    .iter()
                    .filter(|record| {
                        record.registry == root.registry
                            && &record.name == actual
                            && root
                                .requirement
                                .matches_tagged_version(&record.version, &record.dist_tags)
                            && usable_somewhere(&normalize_record(record))
                    })
                    .max_by_key(|record| optional_preference(record))
                    .map(|record| current_platform_matches(&record.platform))
            };
            if matching(locked) == Some(true) {
                continue;
            }
            if matching(&fetch(&root.registry, actual)?) == Some(false) {
                excluded.push(root.clone());
            }
        }
    }
    Ok(excluded)
}

pub(super) fn workspace_registry_target<'a>(
    dependency: &WorkspaceRegistryDependency,
    resolution: &'a Resolution,
    records: &BTreeMap<PackageRecordKey, PackageRecord>,
) -> Result<&'a tapid_registry_client::RegistryPackageId, OperationalError> {
    let (_, local) = dep_parts(&dependency.manifest_name)?;
    resolution.scoped_bindings.get(&(dependency.member_key.clone(), dependency.registry.clone(), local))
        .filter(|id| id.name == dependency.package && records.get(&(id.registry.to_string(), id.name.to_string(), id.version.to_string()))
            .is_some_and(|record| dependency.requirement.matches_tagged_version(&id.version, &record.dist_tags)))
        .ok_or_else(|| OperationalError::new(ErrorKind::Resolution, format!(
            "no selected registry package satisfies workspace member dependency '{}' ({:?})",
            dependency.manifest_name, dependency.requirement
        )))
}

/// Queues one package when its route and credentials are valid for it; any
/// problem is left for the ordinary fetch to report, if resolution needs it.
fn request_prefetch(
    prefetcher: &prefetch::Prefetcher,
    transports: &mut routing::TransportCache,
    registry_config: &crate::registry::RegistryConfig,
    allowed_origins: &[String],
    allow_missing_integrity: bool,
    registry: &PackageSource,
    name: &PackageName,
) {
    let Some(origin) = registry.registry() else {
        return;
    };
    if let Ok(transport) = routing::metadata_transport_handle_for_package(
        transports,
        registry_config,
        origin,
        name,
        allowed_origins,
    ) {
        prefetcher.request(
            registry,
            name,
            transport,
            allow_missing_integrity,
            quiet_before(registry_config),
        );
    }
}

/// Dependencies of the version tagged `latest`, or else the highest stable version,
/// which resolution most often selects. Aliases, URLs and JSR parents are left to the ordinary fetch.
pub(super) fn predicted_dependencies(
    registry_config: &crate::registry::RegistryConfig,
    parent: &PackageSource,
    records: &[PackageRecord],
) -> Vec<(PackageSource, PackageName)> {
    if parent
        .registry()
        .is_none_or(|origin| origin.to_string() == JSR)
    {
        return Vec::new();
    }
    let Some(latest) = records
        .iter()
        .filter(|record| record.version.prerelease().is_none())
        .filter(|record| current_platform_matches(&record.platform))
        .max_by_key(|record| {
            (
                record.dist_tags.contains(tapid_resolver::LATEST_TAG),
                &record.version,
            )
        })
    else {
        return Vec::new();
    };
    latest
        .dependencies
        .iter()
        .filter(|(_, requirement)| !requirement.contains(':'))
        .filter_map(|(name, _)| {
            let name: PackageName = name.parse().ok()?;
            let source = registry_config
                .registry_for_dependency(parent, &name)
                .ok()?;
            Some((source, name))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::application::lifecycle::{SavePolicy, plan_update};

    #[test]
    fn optional_roots_are_left_out_when_the_preferred_version_is_for_another_platform() {
        let manifest = PackageManifest::parse(
            r#"{"name":"app","version":"1.0.0","devDependencies":{"required":"^1"},"optionalDependencies":{"foreign":"^1","older":"^1","newest":"^1","absent":"^2","required":"^1"}}"#,
        )
        .unwrap();
        let roots = manifest_roots(&manifest).unwrap();
        let record = |name: &PackageName, version: &str, foreign: bool| {
            let mut record = crate::online::tests::named_record(name.as_str(), version, &[]);
            if foreign {
                record.platform.os = vec!["plan9".into()];
            }
            record
        };
        let excluded = optional_roots_for_other_platforms(&manifest, &roots, &[], |_, name| {
            Ok(vec![
                record(name, "1.0.0", name.as_str() != "older"),
                record(name, "1.1.0", name.as_str() != "newest"),
            ])
        })
        .unwrap();
        assert_eq!(
            excluded
                .iter()
                .map(|root| root.name.as_str())
                .collect::<Vec<_>>(),
            ["foreign", "older"]
        );
    }

    #[test]
    fn peer_only_save_reuses_metadata_retrieved_for_a_transitive_dependency() {
        let project = tapid_test_support::TempProject::new("graph-peer-save-metadata").unwrap();
        let text = r#"{"name":"app","version":"1.0.0","dependencies":{"parent":"^1"},"peerDependencies":{"child":"^1"}}"#;
        project.write("package.json", text.as_bytes()).unwrap();
        let fixture = serde_json::json!({"packages":[
            {"registry":NPM,"name":"parent","version":"1.0.0","dependencies":{"child":"^1"},"integrity":integrity(b"parent").to_string(),"artifact":"never-download"},
            {"registry":NPM,"name":"child","version":"1.1.0","integrity":integrity(b"child").to_string(),"artifact":"never-download"}
        ]});
        let fixture = project
            .write("registry.json", fixture.to_string().as_bytes())
            .unwrap();
        let manifest = PackageManifest::parse(text).unwrap();
        let plan = plan_update(&manifest, &["child".into()], false).unwrap();
        let config = crate::registry::RegistryConfig::default();
        let target = project.path().join("package.json");
        let resolved = resolve_package_graph(
            project.path(),
            &manifest,
            workspace_materialization(project.path(), &config).unwrap(),
            Some(&fixture),
            false,
            &config,
            None,
            Some(UpdateRequest {
                plan: &plan,
                target: &target,
                named: true,
                original_root_digest: None,
                save: Some(SavePolicy::Exact),
            }),
            |_| {},
        )
        .unwrap();
        assert_eq!(resolved.resolution.selected.len(), 2);
        assert_eq!(resolved.metadata_lookups, 2);
        let saved = resolved.updated_manifest.unwrap();
        assert_eq!(saved.dependencies()["parent"], "^1");
        assert_eq!(saved.peer_dependencies()["child"], "1.1.0");
    }

    #[test]
    fn named_update_keeps_metadata_from_distinct_sources_separate() {
        let project = tapid_test_support::TempProject::new("graph-metadata-sources").unwrap();
        let text = r#"{"name":"app","version":"1.0.0","dependencies":{"local":"npm:@s/foo@^1","jsr:@s/foo":"^1"}}"#;
        project.write("package.json", text.as_bytes()).unwrap();
        let fixture = serde_json::json!({"packages":[
            {"registry": NPM, "name":"@s/foo", "version":"1.1.0", "integrity":integrity(b"npm").to_string(), "artifact":"never-download"},
            {"registry": JSR, "name":"@s/foo", "version":"1.2.0", "integrity":integrity(b"jsr").to_string(), "artifact":"never-download"}
        ]});
        let fixture = project
            .write("registry.json", fixture.to_string().as_bytes())
            .unwrap();
        let manifest = PackageManifest::parse(text).unwrap();
        let plan = plan_update(&manifest, &["local".into(), "jsr:@s/foo".into()], false).unwrap();
        let config = crate::registry::RegistryConfig::default();
        let target = project.path().join("package.json");
        let resolved = resolve_package_graph(
            project.path(),
            &manifest,
            workspace_materialization(project.path(), &config).unwrap(),
            Some(&fixture),
            false,
            &config,
            None,
            Some(UpdateRequest {
                plan: &plan,
                target: &target,
                named: true,
                original_root_digest: None,
                save: Some(SavePolicy::Exact),
            }),
            |_| {},
        )
        .unwrap();
        assert_eq!(resolved.metadata_lookups, 2);
        assert_eq!(resolved.resolution.selected.len(), 2);
        for (source, version) in [(NPM, "1.1.0"), (JSR, "1.2.0")] {
            assert!(
                resolved
                    .resolution
                    .selected
                    .iter()
                    .any(|id| id.registry.to_string() == source
                        && id.name.as_str() == "@s/foo"
                        && id.version.to_string() == version)
            );
        }
        let saved = resolved.updated_manifest.unwrap();
        assert_eq!(saved.dependencies()["local"], "npm:@s/foo@1.1.0");
        assert_eq!(saved.dependencies()["jsr:@s/foo"], "1.2.0");
    }

    #[test]
    fn named_update_retrieves_tagged_workspace_peer_metadata_once() {
        let project = tapid_test_support::TempProject::new("graph-metadata-reuse").unwrap();
        let manifest_text = r#"{"name":"app","version":"1.0.0","workspaces":["packages/*"],"dependencies":{"host":"^1.0.0"},"peerDependencies":{"host":"latest"}}"#;
        project
            .write("package.json", manifest_text.as_bytes())
            .unwrap();
        project
            .write(
                "packages/plugin/package.json",
                br#"{"name":"plugin","version":"1.0.0","peerDependencies":{"host":"latest"}}"#,
            )
            .unwrap();
        let registry_fixture = serde_json::json!({"packages":[{
            "registry": NPM, "name": "host", "version": "1.1.0",
            "dist_tags": ["latest"], "integrity": integrity(b"fixture").to_string(),
            "artifact": "never-download"
        }]});
        project
            .write("registry.json", registry_fixture.to_string().as_bytes())
            .unwrap();
        let manifest = PackageManifest::parse(manifest_text).unwrap();
        let plan = plan_update(&manifest, &["host".into()], false).unwrap();
        let config = crate::registry::RegistryConfig::default();
        let target = project.path().join("package.json");
        let fixture_path = project.path().join("registry.json");
        let resolved = resolve_package_graph(
            project.path(),
            &plan.manifest,
            workspace_materialization(project.path(), &config).unwrap(),
            Some(&fixture_path),
            false,
            &config,
            None,
            Some(UpdateRequest {
                plan: &plan,
                target: &target,
                named: true,
                original_root_digest: None,
                save: Some(SavePolicy::Exact),
            }),
            |_| {},
        )
        .unwrap();

        assert_eq!(resolved.resolution.selected.len(), 1);
        let provider = &resolved.resolution.root_bindings[&(
            NPM.parse::<PackageSource>().unwrap(),
            "host".parse().unwrap(),
        )];
        assert_eq!(provider.name.as_str(), "host");
        assert_eq!(provider.version.to_string(), "1.1.0");
        let saved = resolved.updated_manifest.unwrap();
        assert_eq!(saved.dependencies()["host"], "1.1.0");
        assert_eq!(saved.peer_dependencies()["host"], "1.1.0");
        assert_eq!(
            resolved.metadata_lookups, 1,
            "one provider serves root update, workspace peer validation, and saved declarations"
        );
        for path in ["tapid.lock", "node_modules", ".tapid-activation.lock"] {
            assert!(!project.path().join(path).exists(), "{path}");
        }
    }
}
