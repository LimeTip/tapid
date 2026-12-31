//! Verification and hydration of the graph already selected by a lockfile.
use super::*;
use crate::application::outcome::DiagnosticContext;

/// Validate every registry identity and report whether the locked target can replay.
pub(crate) fn validate_locked_routes(
    lock: &Lockfile,
    config: &crate::registry::RegistryConfig,
) -> Result<bool, OperationalError> {
    let mut platforms_match = true;
    for (key, _) in lock.packages_typed()? {
        let Some(registry) = key.source.registry() else {
            platforms_match &= locked_platform_matches(&key)?;
            continue;
        };
        if registry.as_str() != JSR && config.origin_for_name(&key.name)? != *registry {
            return Err(OperationalError::new(
                ErrorKind::RegistryConfiguration,
                format!("registry identity mismatch for locked package {}", key.name),
            ));
        }
        platforms_match &= locked_platform_matches(&key)?;
    }
    Ok(platforms_match)
}

pub(super) fn locked_platform_matches(key: &LockfilePackageKey) -> Result<bool, OperationalError> {
    let context = key.platform_context()?;
    Ok(current_platform_matches(&PackagePlatform {
        os: context.os.into_iter().collect(),
        cpu: context.cpu.into_iter().collect(),
        libc: context.libc.into_iter().collect(),
    }))
}

pub(super) fn reusable_locked_packages(
    lock: &Lockfile,
) -> Result<Vec<(LockfilePackageKey, &LockedPackage)>, OperationalError> {
    let mut packages = Vec::new();
    for (key, package) in lock.packages_typed()? {
        if locked_platform_matches(&key)? && package.registry_integrity_declared() != Some(false) {
            packages.push((key, package));
        }
    }
    Ok(packages)
}

pub(crate) fn hydrate_locked(
    lock: &Lockfile,
    store: &Store,
    config: &crate::registry::RegistryConfig,
    fixture_path: Option<&Path>,
    project: &Path,
    frozen: bool,
) -> Result<Option<StoreTransaction>, OperationalError> {
    let transports = std::sync::Mutex::new(BTreeMap::new());
    let allowed_origins = config.configured_origins();
    // Load fixtures only if an archive is actually missing.
    let fixtures = std::sync::OnceLock::new();
    hydrate_with_fetch(lock, store, frozen, |key, url| {
        if let Some(source) = key.source.copied() {
            return copied::fetch_pinned(project, source, fixture_path);
        }
        let registry = key.source.registry().ok_or("expected registry identity")?;
        if let Some(path) = fixture_path {
            let record = fixtures
                .get_or_init(|| fixture(path))
                .as_ref()
                .map_err(Clone::clone)?
                .packages
                .iter()
                .find(|p| {
                    p.registry == registry.as_str()
                        && p.name == key.name.as_str()
                        && p.version == key.version.to_string()
                })
                .ok_or_else(|| {
                    OperationalError::new(
                        ErrorKind::RegistryMetadata,
                        "fixture has no exact locked artifact",
                    )
                })?;
            if let Some(encoded) = record.artifact.strip_prefix("base64:") {
                STANDARD.decode(encoded).map_err(|error| {
                    OperationalError::from_source(ErrorKind::RegistryMetadata, error)
                })
            } else {
                fs::read(&record.artifact).map_err(|error| {
                    OperationalError::from_source(ErrorKind::RegistryTransport, error)
                })
            }
        } else {
            let transport = artifact_transport_for_package(
                &mut transports.lock().unwrap_or_else(|e| e.into_inner()),
                config,
                registry,
                &key.name,
                &allowed_origins,
            )?;
            let response =
                tapid_registry_client::download_artifact(&*transport, url).map_err(|error| {
                    OperationalError::from_source(ErrorKind::RegistryTransport, error)
                })?;
            Ok(response.body)
        }
    })
}

fn hydrate_with_fetch(
    lock: &Lockfile,
    store: &Store,
    frozen: bool,
    fetch: impl Fn(&LockfilePackageKey, &str) -> Result<Vec<u8>, OperationalError> + Sync,
) -> Result<Option<StoreTransaction>, OperationalError> {
    if frozen && preflight_jsr_replay(lock, store)? {
        return Ok(None);
    }
    // One download serves every locked context that uses the same tree.
    let mut wanted = BTreeSet::new();
    let mut missing = Vec::new();
    // A bad package ends the scan, but is reported only after the packages before it, so
    // the first error in lockfile order wins.
    let mut invalid = None;
    for (key, package) in lock.packages_typed()? {
        let digest = match package.tree_digest().parse::<ArtifactDigest>() {
            Ok(digest) => digest,
            Err(error) => {
                invalid = Some(error.to_string().into());
                break;
            }
        };
        if wanted.contains(digest.as_str()) {
            continue;
        }
        match store.verified_tree_path(&digest) {
            Ok(_) => continue,
            Err(tapid_store::IngestError::TreeMissing(_)) => {}
            Err(error) => {
                invalid =
                    Some(OperationalError::from(error).context("locked store tree is invalid"));
                break;
            }
        }
        wanted.insert(digest.to_string());
        missing.push((key, package, digest));
    }
    if missing.is_empty() {
        return invalid.map_or(Ok(None), Err);
    }
    let obtain = |(key, package, digest): &(LockfilePackageKey, &LockedPackage, ArtifactDigest)|
     -> Result<artifact::ObtainedTree, OperationalError> {
        if key.source.registry().is_some() && package.registry_integrity_declared() != Some(true) {
            return Err(OperationalError::new(
                ErrorKind::Integrity,
                "locked artifact lacks registry-declared integrity provenance",
            )
            .with_diagnostic(DiagnosticContext::comparison(
                "integrity_provenance",
                None,
                "registry_declared",
                if package.registry_integrity_declared() == Some(false) {
                    "locally_computed"
                } else {
                    "missing"
                },
            ))
            .for_package(key.into()));
        }
        let url = package.artifact_url().or_else(|| key.source.copied().map(PackageSource::as_str)).ok_or_else(|| {
            OperationalError::new(
                ErrorKind::Lockfile,
                "locked artifact has no pinned archive URL; regenerate tapid.lock with tapid update and review the resulting changes",
            )
        })?;
        let bytes = fetch(key, url)?;
        let expected: PackageIntegrity = package
            .artifact_integrity()
            .parse()
            .map_err(|error: tapid_core::DomainError| error.to_string())?;
        if !integrity_matches(&expected, &integrity(&bytes)) {
            return Err(OperationalError::new(
                ErrorKind::Integrity,
                format!("integrity mismatch for locked package {}", key.name),
            )
            .with_diagnostic(DiagnosticContext::comparison(
                "artifact_integrity",
                Some("sha512"),
                &expected,
                integrity(&bytes),
            ))
            .for_package(key.into()));
        }
        fs::create_dir_all(store.root())
            .map_err(|error| OperationalError::from_source(ErrorKind::Store, error))?;
        let temp_id = NEXT_TEMP_TREE_ID.fetch_add(1, Ordering::Relaxed);
        let temp = store.root().join(format!(
            ".online-tree-{}-{temp_id}-locked",
            std::process::id()
        ));
        let tree = TemporaryTree(temp.clone());
        extract_to(
            &bytes,
            copied::archive_format(
                &key.source
                    .package_source()
                    .ok_or("expected artifact source")?,
                &bytes,
            ),
            &temp,
            ArchiveLimits::default(),
        )
        .map_err(|error| OperationalError::from_source(ErrorKind::Archive, error))?;
        let actual = canonical_tree_digest(&temp)
            .map_err(|error| OperationalError::from_source(ErrorKind::Archive, error))?;
        if actual != digest.as_str() {
            return Err(OperationalError::new(
                ErrorKind::Integrity,
                format!("locked tree digest mismatch for {}", key.name),
            )
            .with_diagnostic(DiagnosticContext::comparison(
                "tree_digest",
                Some("sha256"),
                digest,
                &actual,
            ))
            .for_package(key.into()));
        }
        Ok(artifact::ObtainedTree::Unpacked(tree))
    };
    let mut transaction = store.transaction();
    crate::parallel::in_order(&missing, obtain, |index, tree| {
        tree.stage(&missing[index].2, &mut transaction)?;
        Ok::<_, OperationalError>(())
    })?;
    invalid.map_or(Ok(Some(transaction)), Err)
}

// A mixed JSR graph replays as one local unit. Check all trees before a caller
// can fetch an npm dependency or publish any hydrated content.
fn preflight_jsr_replay(lock: &Lockfile, store: &Store) -> Result<bool, OperationalError> {
    let packages = lock.packages_typed()?;
    if !packages.iter().any(|(key, _)| {
        key.source
            .registry()
            .is_some_and(|origin| origin.as_str() == JSR)
    }) {
        return Ok(false);
    }
    for (key, package) in packages {
        let digest: ArtifactDigest =
            package
                .tree_digest()
                .parse()
                .map_err(|error: tapid_core::DomainError| {
                    OperationalError::from_source(ErrorKind::Lockfile, error)
                })?;
        store.verified_tree_path(&digest).map_err(|error| {
            OperationalError::from(error)
                .context("JSR locked replay requires every selected tree locally verified")
                .for_package((&key).into())
        })?;
    }
    Ok(true)
}

pub(super) fn locked_records(
    lock: &Lockfile,
    fixture_records: &BTreeMap<PackageRecordKey, PackageRecord>,
    using_fixture: bool,
) -> Result<Vec<PackageRecord>, OperationalError> {
    let mut identities = BTreeSet::new();
    reusable_locked_packages(lock)?
        .into_iter()
        .map(|(key, package)| {
            let registry = key
                .source
                .package_source()
                .ok_or("expected registry identity")?;
            if !identities.insert((registry.clone(), key.name.clone(), key.version.clone())) {
                return Err(OperationalError::new(ErrorKind::Lockfile, format!(
                    "multiple locked contexts for {}@{} cannot be reused during changed-graph resolution; request an explicit update",
                    key.name, key.version)));
            }
            let platform = key.platform_context()?;
            let dependencies = package
                .dependencies()
                .iter()
                .map(|(name, target)| {
                    let target: LockfilePackageKey = target.parse()?;
                    let requirement = if name == target.name.as_str()
                        || registry.as_str() == JSR
                            && target.source.registry().is_some_and(|origin| origin.as_str() == JSR)
                            && tapid_registry_client::jsr_dependency_name(name)?
                                .as_ref() == Some(&target.name)
                    {
                        target.version.to_string()
                    } else {
                        format!("npm:{}@{}", target.name, target.version)
                    };
                    Ok((name.clone(), requirement))
                })
                .collect::<Result<BTreeMap<_, _>, OperationalError>>()?;
            let peers = key.peer_context()?
                .entries()
                .iter()
                .map(|(name, version)| (name.to_string(), version.to_string()))
                .collect();
            let fixture_key = (
                registry.to_string(),
                key.name.to_string(),
                key.version.to_string(),
            );
            Ok(PackageRecord {
                git_reference: None,
                copied_archive: None,
        dist_tags: BTreeSet::new(),
                registry,
                name: key.name,
                version: key.version,
                integrity: Some(
                    package
                        .artifact_integrity()
                        .parse()
                        .map_err(|error: tapid_core::DomainError| error.to_string())?,
                ),
                artifact: if using_fixture {
                    fixture_records
                        .get(&fixture_key)
                        .map(|record| record.artifact.clone())
                        .unwrap_or_default()
                } else {
                    package.artifact_url().unwrap_or_default().to_owned()
                },
                dependencies,
                peer_dependencies: peers,
                optional_peer_dependencies: BTreeSet::new(),
                optional_dependencies: BTreeMap::new(),
                platform: PackagePlatform {
                    os: platform.os.into_iter().collect(),
                    cpu: platform.cpu.into_iter().collect(),
                    libc: platform.libc.into_iter().collect(),
                },
                fixture: using_fixture,
                published_at: None,
                release_age_hold: ReleaseAgeHold::None,
                publication_times_unavailable: false,
                has_attestation: false,
                attestation_url: None,
                provenance_hold: ProvenanceHold::None,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jsr_mixed_graph_replay_rejects_missing_trees_without_fetching() {
        let project = tapid_test_support::TempProject::new("jsr-local-replay").unwrap();
        let store = Store::new(project.path().join("store"));
        let digest = format!("sha256-{}", "0".repeat(64));
        let mut lock = Lockfile::new(&digest).unwrap();
        for (registry, name, url) in [
            (NPM, "aaa", "https://registry.npmjs.org/aaa/-/aaa-1.0.0.tgz"),
            (
                JSR,
                "@std/path",
                "https://npm.jsr.io/~/11/@jsr/std__path/1.0.0.tgz",
            ),
        ] {
            let mut package = LockedPackage::new_with_provenance(
                registry,
                name,
                "1.0.0",
                &integrity(b"archive").to_string(),
                &digest,
                RegistryIntegrityProvenance::RegistryDeclared,
            )
            .unwrap();
            package.set_artifact_url(url).unwrap();
            lock.insert_package(package).unwrap();
        }
        lock.set_roots(lock.packages().keys().cloned().collect::<Vec<_>>())
            .unwrap();
        let before = lock.to_json().unwrap();
        let fetches = AtomicU64::new(0);
        let result = hydrate_with_fetch(&lock, &store, true, |_, _| {
            fetches.fetch_add(1, Ordering::Relaxed);
            Err(OperationalError::new(
                ErrorKind::RegistryTransport,
                "network forbidden",
            ))
        });
        assert!(result.is_err());
        assert_eq!(
            fetches.load(Ordering::Relaxed),
            0,
            "mixed JSR replay must preflight before fetching npm"
        );
        assert_eq!(lock.to_json().unwrap(), before);
        // Ordinary online replay retains pinned hydration rather than adopting
        // the frozen-only local-content restriction.
        assert!(
            hydrate_with_fetch(&lock, &store, false, |_, _| {
                fetches.fetch_add(1, Ordering::Relaxed);
                Err(OperationalError::new(
                    ErrorKind::RegistryTransport,
                    "unavailable artifact",
                ))
            })
            .is_err()
        );
        assert!(fetches.load(Ordering::Relaxed) > 0);
    }

    #[test]
    fn jsr_warm_replay_and_corrupt_npm_transitive_never_fetch() {
        let project = tapid_test_support::TempProject::new("jsr-warm-replay").unwrap();
        let store = Store::new(project.path().join("store"));
        let mut lock = Lockfile::new(&format!("sha256-{}", "0".repeat(64))).unwrap();
        let mut npm_tree = None;
        for (registry, name, directory) in [(NPM, "aaa", "npm"), (JSR, "@std/path", "jsr")] {
            project
                .write(format!("{directory}/index.js"), directory.as_bytes())
                .unwrap();
            let source = project.path().join(directory);
            let digest: ArtifactDigest = canonical_tree_digest(&source).unwrap().parse().unwrap();
            let tree = store.activate_verified_tree(&digest, &source).unwrap();
            if registry == NPM {
                npm_tree = Some(tree);
            }
            let mut package = LockedPackage::new_with_provenance(
                registry,
                name,
                "1.0.0",
                &integrity(b"archive").to_string(),
                digest.as_str(),
                RegistryIntegrityProvenance::RegistryDeclared,
            )
            .unwrap();
            if registry == JSR {
                package
                    .add_dependency("aaa", lock.packages().keys().next().unwrap())
                    .unwrap();
            }
            let root = package.key();
            lock.insert_package(package).unwrap();
            if registry == JSR {
                lock.set_roots([root]).unwrap();
            }
        }
        let before = lock.to_json().unwrap();
        let fetches = AtomicU64::new(0);
        let fetch = |_: &LockfilePackageKey, _: &str| {
            fetches.fetch_add(1, Ordering::Relaxed);
            Err(OperationalError::new(
                ErrorKind::RegistryTransport,
                "network forbidden",
            ))
        };
        assert!(
            hydrate_with_fetch(&lock, &store, true, fetch)
                .unwrap()
                .is_none()
        );
        fs::write(npm_tree.unwrap().join("index.js"), b"tampered").unwrap();
        assert!(hydrate_with_fetch(&lock, &store, true, fetch).is_err());
        assert_eq!(fetches.into_inner(), 0);
        assert_eq!(lock.to_json().unwrap(), before);
    }

    #[test]
    fn an_earlier_failed_download_is_reported_before_a_later_corrupt_tree() {
        let project = tapid_test_support::TempProject::new("hydrate-error-order").unwrap();
        let store = Store::new(project.path().join("store"));
        project.write("tree/index.js", b"original").unwrap();
        let source = project.path().join("tree");
        let cached: ArtifactDigest = canonical_tree_digest(&source).unwrap().parse().unwrap();
        let tree = store.activate_verified_tree(&cached, &source).unwrap();
        fs::write(tree.join("index.js"), b"tampered").unwrap();
        let mut lock = Lockfile::new(cached.as_str()).unwrap();
        let missing = format!("sha256-{}", "1".repeat(64));
        for (name, digest) in [("aaa", missing.as_str()), ("bbb", cached.as_str())] {
            let mut package = LockedPackage::new_with_provenance(
                NPM,
                name,
                "1.0.0",
                &integrity(b"archive").to_string(),
                digest,
                RegistryIntegrityProvenance::RegistryDeclared,
            )
            .unwrap();
            package
                .set_artifact_url(&format!(
                    "https://registry.npmjs.org/{name}/-/{name}-1.0.0.tgz"
                ))
                .unwrap();
            lock.insert_package(package).unwrap();
        }
        let hydrate = |bytes: &'static [u8]| {
            hydrate_with_fetch(&lock, &store, true, move |_, _| Ok(bytes.to_vec()))
                .err()
                .unwrap()
        };

        let failure = hydrate(b"other bytes");

        assert_eq!(failure.kind, ErrorKind::Integrity);
        assert!(failure.to_string().contains("aaa"), "{failure}");
    }

    #[test]
    fn hydration_fetches_a_shared_tree_once_across_locked_contexts() {
        let project = tapid_test_support::TempProject::new("hydrate-shared-contexts").unwrap();
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../../tests/fixtures/npm-import/registry.json"
        ))
        .unwrap();
        let artifact = fixture["packages"][0]["artifact"].as_str().unwrap();
        let bytes = STANDARD
            .decode(artifact.strip_prefix("base64:").unwrap())
            .unwrap();
        let source = project.path().join("source");
        extract_to(
            &bytes,
            ArchiveFormat::TarGz,
            &source,
            ArchiveLimits::default(),
        )
        .unwrap();
        let digest: ArtifactDigest = canonical_tree_digest(&source).unwrap().parse().unwrap();
        let store = Store::new(project.path().join("store"));
        let mut lock = Lockfile::new(digest.as_str()).unwrap();
        let empty = tapid_core::PeerContext::default();
        let bound = empty
            .clone()
            .with("react".parse().unwrap(), "18.2.0".parse().unwrap());
        for peer in [&empty, &bound] {
            let mut package = LockedPackage::new_with_context_and_provenance(
                NPM,
                "parent",
                "1.0.0",
                &integrity(&bytes).to_string(),
                digest.as_str(),
                (
                    peer,
                    &tapid_core::PlatformContext::new(None, None, None).unwrap(),
                ),
                RegistryIntegrityProvenance::RegistryDeclared,
            )
            .unwrap();
            package
                .set_artifact_url("https://registry.npmjs.org/parent/-/parent-1.0.0.tgz")
                .unwrap();
            lock.insert_package(package).unwrap();
        }
        let fetches = AtomicU64::new(0);
        let transaction = hydrate_with_fetch(&lock, &store, true, |_, _| {
            if fetches.fetch_add(1, Ordering::Relaxed) > 0 {
                return Err(OperationalError::new(
                    ErrorKind::RegistryTransport,
                    "redundant request rate limited",
                ));
            }
            Ok(bytes.clone())
        })
        .unwrap()
        .expect("the missing tree must be staged");
        assert_eq!(fetches.into_inner(), 1);
        assert!(store.verified_tree_path(&digest).is_err());
        transaction.publish().unwrap().commit().unwrap();
        assert!(store.verified_tree_path(&digest).is_ok());
    }

    #[test]
    fn changed_graph_seeding_rejects_multiple_contexts_for_one_exact_version() {
        let digest = format!("sha256-{}", "0".repeat(64));
        let integrity = format!("sha512-{}", STANDARD.encode([0; 64]));
        let mut lock = Lockfile::new(&digest).unwrap();
        let empty = tapid_core::PeerContext::default();
        let bound = empty
            .clone()
            .with("react".parse().unwrap(), "18.2.0".parse().unwrap());
        for peer in [&empty, &bound] {
            lock.insert_package(
                LockedPackage::new_with_context_and_provenance(
                    NPM,
                    "plugin",
                    "1.0.0",
                    &integrity,
                    &digest,
                    (
                        peer,
                        &tapid_core::PlatformContext::new(None, None, None).unwrap(),
                    ),
                    RegistryIntegrityProvenance::RegistryDeclared,
                )
                .unwrap(),
            )
            .unwrap();
        }
        let failure = locked_records(&lock, &BTreeMap::new(), false)
            .err()
            .expect("ambiguous context reuse must fail");
        assert_eq!(failure.kind, ErrorKind::Lockfile);
    }
}

fn matches_locked_identity(record: &FixturePackage, key: &LockfilePackageKey) -> bool {
    key.source
        .registry()
        .is_some_and(|registry| record.registry == registry.as_str())
        && record.name == key.name.as_str()
        && record.version == key.version.to_string()
}

pub(crate) fn validate_locked_artifact_sources(
    lock: &Lockfile,
    registry_fixture: Option<&Path>,
) -> Result<(), OperationalError> {
    let packages = lock.packages_typed().map_err(OperationalError::from)?;
    let missing_urls = packages
        .iter()
        .filter(|(key, package)| {
            key.source.registry().is_some() && package.artifact_url().is_none()
        })
        .collect::<Vec<_>>();
    if missing_urls.is_empty() {
        return Ok(());
    }
    let path = registry_fixture.ok_or_else(|| OperationalError::new(
        ErrorKind::Lockfile,
        "ci requires download URLs for every locked registry package, including with --offline; regenerate tapid.lock with tapid update and review the resulting changes",
    ))?;
    let fixture =
        fixture(path).map_err(|error| OperationalError::new(ErrorKind::RegistryMetadata, error))?;
    for (key, _) in missing_urls {
        if !fixture
            .packages
            .iter()
            .any(|record| matches_locked_identity(record, key))
        {
            return Err(OperationalError::new(
                ErrorKind::RegistryMetadata,
                "fixture lacks exact locked artifact for a package without a download URL",
            ));
        }
    }
    Ok(())
}

type LockedInstallOutput = Result<PreparedLockedInstall, OperationalError>;
pub(crate) struct PreparedLockedInstall {
    pub layout: PreparedLayout,
    pub transaction: StoreTransaction,
    pub snapshots: Vec<tapid_store::VerifiedTreeSnapshot>,
    /// Registry dependencies of each workspace member, by member lock key.
    pub member_dependencies: BTreeMap<String, Vec<NamedDependency>>,
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn prepare_locked_install(
    lock: &Lockfile,
    manifest: &PackageManifest,
    store: &Store,
    registry_config: &crate::registry::RegistryConfig,
    registry_fixture: Option<&Path>,
    project: &Path,
    frozen: bool,
    report_progress: impl FnMut(usize, usize),
) -> LockedInstallOutput {
    // Only frozen replay is local-only; ordinary online installs reacquire pinned archives.
    let local_only = frozen && preflight_jsr_replay(lock, store)?;
    store.cleanup_stale_replay_snapshots().map_err(|error| {
        OperationalError::from(error).context("cannot recover stale replay snapshots")
    })?;
    let mut transaction = store.transaction();
    let mut snapshots = Vec::new();
    let fixtures = std::sync::OnceLock::new();
    let transports = std::sync::Mutex::new(BTreeMap::new());
    let allowed_origins = registry_config.configured_origins();
    let (input, trees, member_dependencies) =
        crate::application::replay::replay_input_with_tree_source(
            lock,
            manifest,
            registry_config,
            report_progress,
            |key, package| {
                let tree_digest: ArtifactDigest =
                    package
                        .tree_digest()
                        .parse()
                        .map_err(|error: tapid_core::DomainError| {
                            OperationalError::from_source(ErrorKind::Lockfile, error)
                        })?;
                match store.verified_tree_snapshot(&tree_digest) {
                    Ok(snapshot) => {
                        return Ok((tree_digest, artifact::ObtainedTree::Stored(snapshot)));
                    }
                    Err(error @ tapid_store::IngestError::TreeMissing(_)) if local_only => {
                        return Err(OperationalError::from(error).context(
                            "JSR locked replay requires every selected tree locally verified",
                        ));
                    }
                    Err(tapid_store::IngestError::TreeMissing(_)) => {}
                    Err(error) => return Err(OperationalError::from(error)),
                }
                let registry = key.source.registry();
                let copied_bytes = key
                    .source
                    .copied()
                    .map(|source| copied::fetch_pinned(project, source, registry_fixture))
                    .transpose()?;
                let bytes = if let Some(bytes) = copied_bytes {
                    bytes
                } else {
                    let registry = registry.ok_or_else(|| {
                        OperationalError::new(
                            ErrorKind::Lockfile,
                            "registry package has no registry origin",
                        )
                    })?;
                    // Identity checks do not retrieve credentials or perform network work.
                    if registry.as_str() != JSR
                        && registry_config
                            .origin_for_name(&key.name)
                            .map_err(|error| {
                                OperationalError::new(ErrorKind::RegistryConfiguration, error)
                            })?
                            != *registry
                    {
                        return Err(OperationalError::new(
                            ErrorKind::RegistryConfiguration,
                            "locked registry identity differs from configured route",
                        ));
                    }
                    if let Some(path) = registry_fixture {
                        let record = fixtures
                            .get_or_init(|| fixture(path))
                            .as_ref()
                            .map_err(|error| {
                                OperationalError::new(ErrorKind::RegistryMetadata, error.clone())
                            })?
                            .packages
                            .iter()
                            .find(|record| matches_locked_identity(record, key))
                            .ok_or_else(|| {
                                OperationalError::new(
                                    ErrorKind::RegistryMetadata,
                                    "fixture lacks exact locked artifact",
                                )
                            })?;
                        if let Some(encoded) = record.artifact.strip_prefix("base64:") {
                            STANDARD.decode(encoded).map_err(|error| {
                                OperationalError::from_source(ErrorKind::RegistryMetadata, error)
                            })?
                        } else {
                            fs::read(&record.artifact).map_err(|error| {
                                OperationalError::from_source(ErrorKind::RegistryTransport, error)
                            })?
                        }
                    } else {
                        let url = package.artifact_url().ok_or_else(|| OperationalError::new(ErrorKind::Lockfile, "locked artifact URL is missing; regenerate tapid.lock with tapid update before using an empty store"))?;
                        let transport = artifact_transport_for_package(
                            &mut transports.lock().unwrap_or_else(|e| e.into_inner()),
                            registry_config,
                            registry,
                            &key.name,
                            &allowed_origins,
                        )?;
                        let response = NpmRegistry::new(&*transport, registry.clone())
                            .download_artifact(url)
                            .map_err(|error| {
                                OperationalError::from_source(ErrorKind::RegistryTransport, error)
                            })?;
                        response.body
                    }
                };
                let expected: PackageIntegrity = package.artifact_integrity().parse().map_err(
                    |error: tapid_core::DomainError| {
                        OperationalError::from_source(ErrorKind::Lockfile, error)
                    },
                )?;
                if !integrity_matches(&expected, &integrity(&bytes)) {
                    return Err(OperationalError::new(
                        ErrorKind::Integrity,
                        "locked artifact integrity mismatch",
                    )
                    .with_diagnostic(DiagnosticContext::comparison(
                        "artifact_integrity",
                        Some("sha512"),
                        &expected,
                        integrity(&bytes),
                    ))
                    .for_package(key.into()));
                }
                let temp_id = NEXT_TEMP_TREE_ID.fetch_add(1, Ordering::Relaxed);
                let temporary = TemporaryTree(
                    store
                        .root()
                        .join(format!(".ci-tree-{}-{temp_id}", std::process::id())),
                );
                extract_to(
                    &bytes,
                    copied::archive_format(
                        &key.source
                            .package_source()
                            .ok_or("expected artifact source")?,
                        &bytes,
                    ),
                    &temporary.0,
                    ArchiveLimits::default(),
                )
                .map_err(|error| OperationalError::from_source(ErrorKind::Archive, error))?;
                Ok((tree_digest, artifact::ObtainedTree::Unpacked(temporary)))
            },
            |_, (digest, tree)| match tree {
                artifact::ObtainedTree::Stored(snapshot) => {
                    let path = snapshot.path().to_owned();
                    snapshots.push(snapshot);
                    Ok(path)
                }
                unpacked => unpacked
                    .stage(&digest, &mut transaction)
                    .map_err(OperationalError::from),
            },
        )?;
    Ok(PreparedLockedInstall {
        layout: PreparedLayout {
            input,
            trees,
            workspace: WorkspaceInstallPlan::default(),
        },
        transaction,
        snapshots,
        member_dependencies,
    })
}

#[cfg(test)]
mod ci_tests {
    use super::*;

    #[test]
    fn only_frozen_prepared_replay_requires_local_jsr_trees() {
        let project = tapid_test_support::TempProject::new("jsr-online-prepare").unwrap();
        let manifest = PackageManifest::parse(
            r#"{"name":"app","version":"1.0.0","dependencies":{"jsr:@std/path":"1.0.0"}}"#,
        )
        .unwrap();
        let store = Store::new(project.path().join("store"));
        let digest = format!("sha256-{}", "0".repeat(64));
        let mut lock = Lockfile::new(&digest).unwrap();
        let mut package = LockedPackage::new_with_provenance(
            JSR,
            "@std/path",
            "1.0.0",
            &integrity(b"archive").to_string(),
            &digest,
            RegistryIntegrityProvenance::RegistryDeclared,
        )
        .unwrap();
        package
            .set_artifact_url("https://npm.jsr.io/~/11/@jsr/std__path/1.0.0.tgz")
            .unwrap();
        let key = package.key();
        lock.insert_package(package).unwrap();
        lock.set_roots([key]).unwrap();
        // A missing fixture makes reacquisition fail without network access.
        let fixture = project.path().join("missing-fixture.json");
        let prepare = |frozen| {
            prepare_locked_install(
                &lock,
                &manifest,
                &store,
                &crate::registry::RegistryConfig::default(),
                Some(&fixture),
                project.path(),
                frozen,
                |_, _| {},
            )
            .err()
            .expect("missing tree cannot be prepared")
            .to_string()
        };
        assert!(prepare(true).contains("JSR locked replay requires every selected tree"));
        // Online replay skips the local-only preflight and reaches pinned acquisition,
        // which fails here only because the fixture is absent.
        let online = prepare(false);
        assert!(
            !online.contains("JSR locked replay requires every selected tree")
                && online.contains("tree unavailable"),
            "ordinary online replay must reacquire pinned archives: {online}"
        );
    }

    #[test]
    fn cached_locked_trees_retain_snapshots_without_transaction_copies() {
        for commit in [false, true] {
            let project = tapid_test_support::TempProject::new("ci-cached-snapshot").unwrap();
            let raw_manifest = r#"{"name":"app","version":"1.0.0","dependencies":{"foo":"1.0.0"}}"#;
            let manifest = PackageManifest::parse(raw_manifest).unwrap();
            project
                .write(
                    "source/package.json",
                    br#"{"name":"foo","version":"1.0.0"}"#,
                )
                .unwrap();
            let source = project.path().join("source");
            let tree_digest: ArtifactDigest =
                canonical_tree_digest(&source).unwrap().parse().unwrap();
            let store = Store::new(project.path().join("store"));
            store.activate_verified_tree(&tree_digest, &source).unwrap();
            let mut package = LockedPackage::new_with_provenance(
                NPM,
                "foo",
                "1.0.0",
                &integrity(b"archive").to_string(),
                tree_digest.as_str(),
                RegistryIntegrityProvenance::RegistryDeclared,
            )
            .unwrap();
            package
                .set_artifact_url("https://registry.npmjs.org/foo/-/foo-1.0.0.tgz")
                .unwrap();
            let mut lock = Lockfile::new(&digest(raw_manifest.as_bytes()).to_string()).unwrap();
            let package_key = package.key();
            lock.insert_package(package).unwrap();
            lock.set_roots([package_key]).unwrap();
            let PreparedLockedInstall {
                layout: PreparedLayout { input, trees, .. },
                transaction,
                snapshots,
                ..
            } = prepare_locked_install(
                &lock,
                &manifest,
                &store,
                &crate::registry::RegistryConfig::default(),
                None,
                store.root(),
                false,
                |_, _| {},
            )
            .unwrap();
            let snapshot = trees.values().next().unwrap().clone();
            assert!(
                snapshot
                    .parent()
                    .unwrap()
                    .file_name()
                    .unwrap()
                    .to_string_lossy()
                    .starts_with("replay-tree-"),
                "cached tree was recopied into a transaction: {}",
                snapshot.display()
            );
            assert_eq!(input.instances[0].tree.root, snapshot);
            assert!(
                fs::read_dir(store.root().join(".staging"))
                    .unwrap()
                    .all(|entry| !entry
                        .unwrap()
                        .file_name()
                        .to_string_lossy()
                        .starts_with("transaction-tree-"))
            );
            let publication = transaction.publish().unwrap();
            assert_eq!(publication.resolve_path(&snapshot), snapshot);
            assert!(snapshot.join("package.json").is_file());
            if commit {
                publication.commit().unwrap();
            } else {
                publication.rollback().unwrap();
            }
            assert!(snapshot.join("package.json").is_file());
            assert!(store.verified_tree_path(&tree_digest).is_ok());
            drop(snapshots);
            assert!(!snapshot.exists());
            // A later cache miss must also release snapshots already acquired.
            lock.insert_package(
                LockedPackage::new_with_provenance(
                    NPM,
                    "zzz",
                    "1.0.0",
                    &integrity(b"missing").to_string(),
                    &format!("sha256-{}", "0".repeat(64)),
                    RegistryIntegrityProvenance::RegistryDeclared,
                )
                .unwrap(),
            )
            .unwrap();
            assert!(
                prepare_locked_install(
                    &lock,
                    &manifest,
                    &store,
                    &crate::registry::RegistryConfig::default(),
                    None,
                    store.root(),
                    false,
                    |_, _| {}
                )
                .is_err()
            );
            assert!(
                fs::read_dir(store.root().join(".staging"))
                    .unwrap()
                    .all(|entry| !entry.unwrap().path().join("tree").exists())
            );
        }
    }
}
