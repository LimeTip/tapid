mod artifact;
mod copied;
mod graph;
mod preview;
pub(crate) use copied::{
    copied_root_names, declaration as copied_declaration, validate_copied_root_binding,
    validate_locked_files,
};
pub(crate) use preview::{GraphPackage, GraphSnapshot, resolve as resolve_preview_graph};
mod locked;
use crate::application::outcome::{ErrorKind, OperationalError};
pub(crate) use locked::{
    PreparedLockedInstall, hydrate_locked, prepare_locked_install,
    validate_locked_artifact_sources, validate_locked_routes,
};
mod locked_rules;
pub(crate) use locked_rules::{PublicNpmRules, check_public_npm};
mod npm_import;
pub(crate) use npm_import::{fetch_imported, imported_workspace_manifests};
mod nested_overrides;
mod resolution;
mod update;
#[cfg(test)]
use resolution::{
    RESOLVER_METADATA_BUILD_COUNT, RESOLVER_METADATA_PARENT_VISITS,
    RESOLVER_METADATA_VERSION_VISITS, metadata_progress_checkpoint, normalize_record,
    parse_registry_requirement, resolve_with_fetch, resolve_with_fetch_routed,
    resolve_with_overrides,
};
pub(crate) use resolution::{manifest_overrides, manifest_roots};

mod lookahead;
mod prefetch;
mod routing;
mod security_fixes;
mod source_review;
pub(crate) use routing::metadata_transport_for_package;
#[cfg(test)]
use routing::transport_for_route;
use routing::{artifact_transport_for_package, registry_for_requirement};

mod platform;
pub(crate) use platform::current_libc;
use platform::current_platform_matches;

use base64::{Engine, engine::general_purpose::STANDARD};
use serde::Deserialize;
use sha2::{Digest, Sha256, Sha512};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};
use tapid_archive::{ArchiveFormat, ArchiveLimits, canonical_tree_digest, extract_to};
use tapid_core::{
    ArtifactDigest, PackageIntegrity, PackageName, PackageSource, PackageVersion, RegistryOrigin,
};
use tapid_linker::{
    InstanceKey, NamedDependency, NamedDependencyEdge, NamedLayoutInput, PackageInstance,
    VerifiedTreeReference, WorkspaceLinkPlan, WorkspacePackage, plan_workspace_links,
};
use tapid_lockfile::{
    LocalWorkspaceSource, LockedPackage, LockedWorkspacePackage, Lockfile, LockfilePackageKey,
    RegistryIntegrityProvenance,
};
use tapid_manifest::{PackageManifest, Workspace};
use tapid_registry_client::{
    HttpsTransport, JsrRegistry, MetadataError, NpmRegistry, PackagePlatform, RegistryArtifact,
    RegistryClientError,
};
use tapid_resolver::{
    Dependency, OverrideSelector, PackageVersionMetadata, RegistryMetadata, Requirement,
    Resolution, ResolutionOptions, ResolveError,
};
use tapid_store::{Store, StoreTransaction};

type PackageRecordKey = (String, String, String);

const NPM: &str = "https://registry.npmjs.org";
pub(crate) const JSR: &str = "https://jsr.io";
static NEXT_TEMP_TREE_ID: AtomicU64 = AtomicU64::new(0);

type ResolveAndFetchOutput = Result<PreparedInstall, OperationalError>;

pub(crate) struct PreparedInstall {
    pub peer_conflicts: Vec<tapid_resolver::PeerConflict>,
    pub candidate_exclusions: crate::application::outcome::CandidateExclusions,
    pub lock: Lockfile,
    pub layout: PreparedLayout,
    pub transaction: StoreTransaction,
}

/// All paths that must move together when transaction trees are published.
pub(crate) struct PreparedLayout {
    pub input: NamedLayoutInput,
    pub trees: BTreeMap<String, PathBuf>,
    pub workspace: WorkspaceInstallPlan,
}
impl PreparedLayout {
    pub(crate) fn rebase(&mut self, publication: &tapid_store::StorePublication) {
        for path in self.trees.values_mut() {
            *path = publication.resolve_path(path);
        }
        for input in std::iter::once(&mut self.input).chain(
            self.workspace
                .members
                .values_mut()
                .map(|member| &mut member.input),
        ) {
            for instance in &mut input.instances {
                instance.tree.root = publication.resolve_path(&instance.tree.root);
            }
        }
    }
}

/// Layouts activated together under the root lifecycle journal.
#[derive(Default)]
pub(crate) struct WorkspaceInstallPlan {
    pub links: WorkspaceLinkPlan,
    pub members: BTreeMap<PathBuf, WorkspaceMemberInstall>,
}
pub(crate) struct WorkspaceMemberInstall {
    pub input: NamedLayoutInput,
    pub links: WorkspaceLinkPlan,
}
impl WorkspaceInstallPlan {
    /// Clear prior member layouts when converting an imported lock to native resolution.
    pub(crate) fn include_owned_members(&mut self) -> Result<(), String> {
        for link in &self.links.links {
            if fs::symlink_metadata(link.source.join(".tapid-managed")).is_ok() {
                crate::filesystem::activation::validate_managed_node_modules(&link.source)?;
                self.members
                    .entry(link.source.clone())
                    .or_insert_with(|| WorkspaceMemberInstall {
                        input: NamedLayoutInput {
                            instances: Vec::new(),
                            root_dependencies: Vec::new(),
                            dependency_edges: Vec::new(),
                        },
                        links: WorkspaceLinkPlan::default(),
                    });
            }
        }
        Ok(())
    }
}
/// Directory of each workspace member, by its lockfile key.
pub(crate) fn workspace_member_dirs(
    project: &Path,
    workspace: &WorkspaceMaterialization,
) -> BTreeMap<String, PathBuf> {
    workspace
        .members
        .values()
        .map(|(source, _)| {
            (
                LockfilePackageKey::workspace(source.clone()).to_string(),
                project.join(source.path()),
            )
        })
        .collect()
}

/// Member keys whose directory contains each member's directory.
fn member_ancestors(directories: &BTreeMap<String, PathBuf>) -> BTreeMap<String, Vec<String>> {
    directories
        .iter()
        .map(|(member, directory)| {
            let ancestors = directories
                .iter()
                .filter(|(other, path)| other != &member && directory.starts_with(path))
                .map(|(other, _)| other.clone())
                .collect();
            (member.clone(), ancestors)
        })
        .collect()
}

fn member_directory(
    directories: &BTreeMap<String, PathBuf>,
    member: &str,
) -> Result<PathBuf, String> {
    directories
        .get(member)
        .cloned()
        .ok_or_else(|| format!("workspace member {member} has no directory"))
}

/// Chooses where each registry binding is placed.
///
/// A name that every declaring scope binds to one target stays hoisted at the
/// root, as Node resolves it from any member. When scopes bind a name to different
/// targets, the root keeps only its own binding and each member whose binding
/// differs gets a member-local placement, which shadows the root for that member.
/// Returns the root bindings and the member-local bindings by member.
#[allow(clippy::type_complexity)]
fn split_member_dependencies<C: Clone + Ord>(
    root: Vec<(PackageName, C)>,
    members: &BTreeMap<String, Vec<(PackageName, C)>>,
    ancestors: &BTreeMap<String, Vec<String>>,
) -> (
    Vec<(PackageName, C)>,
    BTreeMap<String, Vec<(PackageName, C)>>,
) {
    let mut bindings = BTreeMap::<&PackageName, BTreeSet<&C>>::new();
    for (name, child) in root.iter().chain(members.values().flatten()) {
        bindings.entry(name).or_default().insert(child);
    }
    let contested = bindings
        .into_iter()
        .filter(|(_, children)| children.len() > 1)
        .map(|(name, _)| name.clone())
        .collect::<BTreeSet<_>>();
    let mut hoisted = root.clone();
    let mut local = BTreeMap::<String, Vec<(PackageName, C)>>::new();
    // Outer members first: a nested member resolves through its ancestors' own
    // node_modules before the root's, so sharing the root's binding is only safe
    // when no ancestor places a different one.
    let mut order = members.keys().collect::<Vec<_>>();
    order.sort_by_key(|member| ancestors.get(*member).map_or(0, Vec::len));
    for member in order {
        for dependency in &members[member] {
            if !contested.contains(&dependency.0) {
                hoisted.push(dependency.clone());
                continue;
            }
            let shadowed = ancestors.get(member).into_iter().flatten().any(|ancestor| {
                local.get(ancestor).is_some_and(|placed| {
                    placed
                        .iter()
                        .any(|(name, child)| name == &dependency.0 && child != &dependency.1)
                })
            });
            if shadowed || !root.contains(dependency) {
                local
                    .entry(member.clone())
                    .or_default()
                    .push(dependency.clone());
            }
        }
    }
    hoisted.sort();
    hoisted.dedup();
    (hoisted, local)
}

impl WorkspaceInstallPlan {
    /// Divides registry dependencies between the root layout and member layouts.
    /// `input` holds every instance; member layouts take the part each member reaches.
    pub(crate) fn place_member_dependencies(
        &mut self,
        input: &mut NamedLayoutInput,
        members: BTreeMap<String, Vec<NamedDependency>>,
        directories: &BTreeMap<String, PathBuf>,
    ) -> Result<(), String> {
        let pairs = |dependencies: &[NamedDependency]| {
            dependencies
                .iter()
                .map(|dependency| (dependency.name.clone(), dependency.child.clone()))
                .collect::<Vec<_>>()
        };
        let members = members
            .iter()
            .map(|(member, dependencies)| (member.clone(), pairs(dependencies)))
            .collect();
        let (hoisted, local) = split_member_dependencies(
            pairs(&input.root_dependencies),
            &members,
            &member_ancestors(directories),
        );
        let named = |pairs: Vec<(PackageName, InstanceKey)>| {
            pairs
                .into_iter()
                .map(|(name, child)| NamedDependency { name, child })
                .collect::<Vec<_>>()
        };
        input.root_dependencies = named(hoisted);
        for (member, dependencies) in local {
            self.members.insert(
                member_directory(directories, &member)?,
                WorkspaceMemberInstall {
                    input: npm_import::pinned_layout(
                        named(dependencies),
                        &input.instances,
                        &input.dependency_edges,
                    ),
                    links: WorkspaceLinkPlan::default(),
                },
            );
        }
        Ok(())
    }

    /// Reserve the members that a lock places dependencies in, before layouts exist,
    /// so activation journaling covers them. Uses the same split as placement.
    pub(crate) fn reserve_member_directories(
        &mut self,
        lock: &Lockfile,
        directories: &BTreeMap<String, PathBuf>,
    ) -> Result<(), String> {
        let root = lock
            .root_bindings()
            .iter()
            .map(|(name, key)| {
                Ok((
                    name.parse::<PackageName>().map_err(|e| e.to_string())?,
                    key.clone(),
                ))
            })
            .collect::<Result<Vec<_>, String>>()?;
        let mut members = BTreeMap::new();
        for (member, package) in lock.workspace_packages() {
            let mut dependencies = Vec::new();
            for (name, key) in package.dependencies() {
                let registry = key
                    .parse::<LockfilePackageKey>()
                    .map_err(|e| e.to_string())?
                    .source
                    .package_source()
                    .is_some();
                if registry {
                    dependencies.push((
                        name.parse::<PackageName>().map_err(|e| e.to_string())?,
                        key.clone(),
                    ));
                }
            }
            members.insert(member.clone(), dependencies);
        }
        for member in split_member_dependencies(root, &members, &member_ancestors(directories))
            .1
            .into_keys()
        {
            self.members
                .entry(member_directory(directories, &member)?)
                .or_insert_with(|| WorkspaceMemberInstall {
                    input: NamedLayoutInput {
                        instances: Vec::new(),
                        root_dependencies: Vec::new(),
                        dependency_edges: Vec::new(),
                    },
                    links: WorkspaceLinkPlan::default(),
                });
        }
        Ok(())
    }

    /// After lifecycle derivation: point member layouts at the root layout's current
    /// trees, then drop what only members use from the root layout, whose staging
    /// rejects edges from packages it cannot reach.
    pub(crate) fn sync_member_trees(&mut self, root: &mut NamedLayoutInput) {
        self.sync_trees(root);
        if self
            .members
            .values()
            .any(|member| !member.input.root_dependencies.is_empty())
        {
            *root = npm_import::pinned_layout(
                std::mem::take(&mut root.root_dependencies),
                &root.instances,
                &root.dependency_edges,
            );
        }
    }

    fn sync_trees(&mut self, root: &NamedLayoutInput) {
        let trees = root
            .instances
            .iter()
            .map(|instance| (InstanceKey::from(instance), &instance.tree))
            .collect::<BTreeMap<_, _>>();
        for member in self.members.values_mut() {
            for instance in &mut member.input.instances {
                if let Some(tree) = trees.get(&InstanceKey::from(&*instance)) {
                    instance.tree = (*tree).clone();
                }
            }
        }
    }
}

impl From<WorkspaceLinkPlan> for WorkspaceInstallPlan {
    fn from(links: WorkspaceLinkPlan) -> Self {
        Self {
            links,
            members: BTreeMap::new(),
        }
    }
}

struct TemporaryTree(PathBuf);

impl Drop for TemporaryTree {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[derive(Debug, Deserialize, Clone)]
struct FixturePackage {
    #[serde(default)]
    git_ref: Option<String>,
    #[serde(default)]
    dist_tags: BTreeSet<String>,
    registry: String,
    name: String,
    version: String,
    #[serde(default)]
    integrity: Option<String>,
    artifact: String,
    #[serde(default)]
    dependencies: BTreeMap<String, String>,
    #[serde(default, rename = "peerDependencies")]
    peer_dependencies: BTreeMap<String, String>,
    #[serde(default, rename = "optionalPeerDependencies")]
    optional_peer_dependencies: BTreeSet<String>,
}
#[derive(Debug, Deserialize)]
struct Fixture {
    packages: Vec<FixturePackage>,
}

#[derive(Clone)]
struct PackageRecord {
    git_reference: Option<String>,
    copied_archive: Option<std::sync::Arc<Vec<u8>>>,
    dist_tags: BTreeSet<String>,
    registry: PackageSource,
    name: PackageName,
    version: PackageVersion,
    integrity: Option<PackageIntegrity>,
    artifact: String,
    dependencies: BTreeMap<String, String>,
    peer_dependencies: BTreeMap<String, String>,
    optional_peer_dependencies: BTreeSet<String>,
    optional_dependencies: BTreeMap<String, String>,
    platform: PackagePlatform,
    fixture: bool,
    /// Registry-reported publication time (Unix seconds); unverified.
    published_at: Option<i64>,
    /// Set when the release-age rule holds this candidate back from resolution.
    release_age_hold: ReleaseAgeHold,
    /// Publication times exist but were not fetched; see `ReleaseAgeHold::TimesUnavailable`.
    publication_times_unavailable: bool,
    /// The registry reports SLSA provenance for this version; unverified.
    has_attestation: bool,
    /// Registry-reported address of the attestation document; unverified.
    attestation_url: Option<String>,
    /// Set when the provenance rule holds this candidate back from resolution.
    provenance_hold: ProvenanceHold,
}

/// Why the provenance rule kept a candidate out of resolution.
#[derive(Clone, Debug, Eq, PartialEq)]
enum ProvenanceHold {
    None,
    /// It has no provenance and an earlier version had it.
    Downgrade,
    /// It was built from a source unrelated to an earlier version's. Names both.
    SourceChanged(String),
}

fn digest(data: &[u8]) -> ArtifactDigest {
    let mut h = Sha256::new();
    h.update(data);
    format!("sha256-{}", hex::encode(h.finalize()))
        .parse()
        .expect("sha256 digest")
}
pub(crate) fn integrity(data: &[u8]) -> PackageIntegrity {
    let mut h = Sha512::new();
    h.update(data);
    format!("sha512-{}", STANDARD.encode(h.finalize()))
        .parse()
        .expect("sha512 integrity")
}

fn integrity_matches(expected: &PackageIntegrity, actual: &PackageIntegrity) -> bool {
    expected == actual
}
pub(crate) fn root_digest(project: &Path) -> Result<String, String> {
    let data = fs::read(project.join("package.json")).map_err(|e| e.to_string())?;
    Ok(digest(&data).to_string())
}

/// Whether a declaration names a package in the project itself: `workspace:*` or a folder.
pub(crate) fn is_local_declaration(raw: &str) -> bool {
    raw.starts_with("workspace:") || tapid_manifest::dependency_folder(raw).is_some()
}

pub(crate) fn workspace_requirement(
    dependency: &str,
    version: &PackageVersion,
) -> Result<Requirement, String> {
    let range = if let Some(protocol) = dependency.strip_prefix("workspace:") {
        match protocol {
            "*" => "*".to_owned(),
            "^" => format!("^{version}"),
            "~" => format!("~{version}"),
            _ => {
                return Err(format!(
                    "unsupported workspace protocol '{dependency}'; supported compatibility forms are workspace:*, workspace:^, and workspace:~"
                ));
            }
        }
    } else if tapid_manifest::dependency_folder(dependency).is_some() {
        // Discovery already checked that this folder holds the package of that name.
        version.to_string()
    } else {
        dependency.to_owned()
    };
    range
        .parse::<Requirement>()
        .map_err(|error| format!("invalid workspace dependency range '{dependency}': {error}"))
}

#[derive(Clone)]
pub(crate) struct WorkspaceRegistryDependency {
    pub member_key: String,
    pub manifest_name: String,
    pub registry: PackageSource,
    pub package: PackageName,
    pub requirement: Requirement,
}

#[derive(Clone)]
pub(crate) enum WorkspacePeerProvider {
    Workspace {
        key: String,
        version: PackageVersion,
    },
    Registry {
        registry: PackageSource,
        package: PackageName,
    },
}

#[derive(Clone)]
pub(crate) struct WorkspacePeerDependency {
    pub member_key: String,
    pub manifest_name: String,
    pub requirement: Requirement,
    pub provider: WorkspacePeerProvider,
}

pub(crate) struct WorkspaceMaterialization {
    pub links: WorkspaceLinkPlan,
    pub locked: Vec<LockedWorkspacePackage>,
    pub members: BTreeMap<String, (LocalWorkspaceSource, PackageVersion)>,
    /// Folders that are linked without joining the workspace, with their version if known.
    pub folders: BTreeMap<String, Option<PackageVersion>>,
    pub registry_dependencies: Vec<WorkspaceRegistryDependency>,
    pub peer_dependencies: Vec<WorkspacePeerDependency>,
    pub declarations: Vec<crate::application::outcome::RequirementDiagnostic>,
    /// Some range comes from a file whose digest the lockfile does not record.
    pub uses_catalogs: bool,
}

pub(crate) fn workspace_materialization(
    project: &Path,
    registry_config: &crate::registry::RegistryConfig,
) -> Result<WorkspaceMaterialization, OperationalError> {
    workspace_materialization_with_manifest(project, registry_config, None)
}

pub(super) fn workspace_materialization_with_manifest(
    project: &Path,
    registry_config: &crate::registry::RegistryConfig,
    replacement: Option<(&Path, &PackageManifest)>,
) -> Result<WorkspaceMaterialization, OperationalError> {
    let workspace = Workspace::discover_typed(project)
        .map_err(|error| OperationalError::from_source(ErrorKind::InvalidData, error))?;
    workspace_materialization_from_discovered(project, registry_config, replacement, &workspace)
}

/// Plan local links, lock receipts, and member declarations from an existing discovery.
/// `replacement` substitutes one selected manifest for lifecycle planning. This
/// checks root identity and reads bounded member bytes, but does not fetch packages,
/// write links, or repeat workspace enumeration.
pub(crate) fn workspace_materialization_from_discovered(
    project: &Path,
    registry_config: &crate::registry::RegistryConfig,
    replacement: Option<(&Path, &PackageManifest)>,
    workspace: &Workspace,
) -> Result<WorkspaceMaterialization, OperationalError> {
    let root = workspace
        .root_path()
        .parent()
        .ok_or("workspace root manifest has no parent")?;
    let canonical_project = fs::canonicalize(project)
        .map_err(|error| format!("cannot resolve install project root: {error}"))?;
    if root != canonical_project {
        return Err("resolved workspace root does not match install project root".into());
    }
    let mut packages = Vec::new();
    let mut locked = Vec::new();
    let mut members = BTreeMap::new();
    let mut locked_by_name = BTreeMap::new();
    let mut registry_dependencies = Vec::new();
    let mut peer_dependencies = Vec::new();
    let mut declarations = Vec::new();
    for member in workspace.members() {
        let manifest = replacement
            .filter(|(path, _)| *path == member.path())
            .map_or(member.manifest(), |(_, manifest)| manifest);
        declarations.extend(
            crate::application::outcome::DiagnosticContext::manifest_requirements(
                manifest,
                member.path(),
                Some(member.name()),
            ),
        );
        let member_root = member
            .path()
            .parent()
            .ok_or("workspace member manifest has no parent")?;
        let canonical = fs::canonicalize(member_root).map_err(|error| {
            format!(
                "cannot resolve workspace member {}: {error}",
                member_root.display()
            )
        })?;
        if !canonical.starts_with(root) || canonical == root {
            return Err(format!(
                "workspace member escapes workspace root: {}",
                member_root.display()
            )
            .into());
        }
        let relative = canonical
            .strip_prefix(root)
            .map_err(|_| "workspace member path is outside workspace root")?;
        let relative_posix = relative
            .components()
            .map(|component| {
                component
                    .as_os_str()
                    .to_str()
                    .ok_or_else(|| "workspace member path is not valid UTF-8".to_owned())
            })
            .collect::<Result<Vec<_>, _>>()?
            .join("/");
        let version = manifest.version().clone();
        let source =
            LocalWorkspaceSource::new(&relative_posix, member.name(), &version.to_string())
                .map_err(|error| error.to_string())?;
        let manifest_bytes = if replacement.is_some_and(|(path, _)| path == member.path()) {
            manifest.to_json().into_bytes()
        } else {
            crate::filesystem::read::read_bounded_file(
                member.path(),
                tapid_manifest::MAX_MANIFEST_BYTES,
            )
            .map_err(|_| {
                format!(
                    "workspace member manifest must be a regular file no larger than 32 MiB: {}",
                    member.path().display()
                )
            })?
        };
        locked_by_name.insert(member.name().to_owned(), locked.len());
        locked.push(
            LockedWorkspacePackage::new(source.clone(), &digest(&manifest_bytes).to_string())
                .map_err(|error| error.to_string())?,
        );
        packages.push(WorkspacePackage {
            root: relative.to_path_buf(),
            name: member
                .name()
                .parse()
                .map_err(|error: tapid_core::DomainError| error.to_string())?,
            version: version.clone(),
        });
        members.insert(member.name().to_owned(), (source, version));
    }
    let folders = workspace
        .linked_folders()
        .iter()
        .map(|folder| (folder.name().to_owned(), folder.version().cloned()))
        .collect::<BTreeMap<_, _>>();
    for member in workspace.members() {
        let manifest = replacement
            .filter(|(path, _)| *path == member.path())
            .map_or(member.manifest(), |(_, manifest)| manifest);
        let package_index = *locked_by_name
            .get(member.name())
            .ok_or("workspace member has no lockfile identity")?;
        for (name, range) in manifest.peer_dependencies() {
            if folder_provides(&folders, name, range)? {
                continue;
            }
            let (requirement, provider) = if let Some((source, version)) = members.get(name) {
                let requirement = workspace_requirement(range, version)?;
                if !requirement.matches(version) {
                    return Err(format!(
                        "workspace member peer dependency '{}@{}' in '{}' does not match local provider version {}",
                        name,
                        range,
                        member.name(),
                        version
                    ).into());
                }
                (
                    requirement,
                    WorkspacePeerProvider::Workspace {
                        key: LockfilePackageKey::workspace(source.clone()).to_string(),
                        version: version.clone(),
                    },
                )
            } else {
                if range.starts_with("workspace:") {
                    return Err(format!(
                        "workspace peer dependency '{}' in member '{}' has no local workspace provider; refusing registry fallback",
                        name,
                        member.name()
                    ).into());
                }
                let (registry, package) = dependency_identity(registry_config, name)?;
                if copied::declaration(range)
                    .map_err(|reason| format!("dependency '{name}': {reason}"))?
                    .is_some()
                {
                    return Err(format!(
                        "copied dependency '{name}' in a workspace member is unsupported; declare copied artifacts at the project root"
                    ).into());
                }
                let requirement = range.parse::<Requirement>().map_err(|error| {
                    format!(
                        "invalid workspace member peer dependency '{name}' range '{range}': {error}"
                    )
                })?;
                (
                    requirement,
                    WorkspacePeerProvider::Registry {
                        registry: registry.into(),
                        package,
                    },
                )
            };
            peer_dependencies.push(WorkspacePeerDependency {
                member_key: locked[package_index].key(),
                manifest_name: name.clone(),
                requirement,
                provider,
            });
        }
        for dependency_map in [
            manifest.dependencies(),
            manifest.dev_dependencies(),
            manifest.optional_dependencies(),
        ] {
            for (name, range) in dependency_map {
                let Some((source, version)) = members.get(name) else {
                    if folder_provides(&folders, name, range)? {
                        continue;
                    }
                    if range.starts_with("workspace:") {
                        return Err(format!(
                            "workspace dependency '{}' in member '{}' has no local workspace target; refusing registry fallback",
                            name,
                            member.name()
                        ).into());
                    }
                    if copied::declaration(range)
                        .map_err(|reason| format!("dependency '{name}': {reason}"))?
                        .is_some()
                    {
                        return Err(format!(
                            "copied workspace member dependency '{name}' is unsupported; declare copied artifacts at the project root"
                        ).into());
                    }
                    let requirement = range.parse::<Requirement>().map_err(|error| {
                        format!(
                            "invalid workspace member dependency '{name}' range '{range}': {error}"
                        )
                    })?;
                    let (manifest_registry, local_package) = dep_parts(name)?;
                    if manifest_registry.to_string() == JSR && requirement.is_alias() {
                        return Err(format!(
                            "npm alias '{name}@{range}' cannot use a JSR dependency name"
                        )
                        .into());
                    }
                    if manifest_registry.as_str() == JSR && requirement.dist_tag().is_some() {
                        return Err(format!(
                            "unsupported JSR dist-tag dependency '{name}@{range}': npm dist-tags only are supported"
                        ).into());
                    }
                    let package = requirement.package_name(&local_package).clone();
                    let registry = registry_for_requirement(registry_config, name, &requirement)?;
                    registry_dependencies.push(WorkspaceRegistryDependency {
                        member_key: locked[package_index].key(),
                        manifest_name: local_package.to_string(),
                        registry,
                        package,
                        requirement,
                    });
                    continue;
                };
                let requirement = workspace_requirement(range, version)?;
                if !requirement.matches(version) {
                    return Err(format!(
                        "workspace dependency '{}@{}' in member '{}' does not match local member version {}",
                        name,
                        range,
                        member.name(),
                        version
                    ).into());
                }
                let target = LockfilePackageKey::workspace(source.clone()).to_string();
                locked[package_index]
                    .add_dependency(name, &target)
                    .map_err(|error| error.to_string())?;
            }
        }
    }
    let linked = workspace
        .linked_folders()
        .iter()
        .map(|folder| Ok((folder.name().parse()?, folder.directory().to_path_buf())))
        .collect::<Result<Vec<_>, tapid_core::DomainError>>()
        .map_err(|error| error.to_string())?;
    let links = plan_workspace_links(root, packages)
        .and_then(|plan| plan.with_folders(root, linked))
        .map_err(|error| error.to_string())?;
    Ok(WorkspaceMaterialization {
        links,
        locked,
        members,
        folders,
        registry_dependencies,
        peer_dependencies,
        declarations,
        uses_catalogs: std::iter::once(workspace.root())
            .chain(workspace.members().iter().map(|member| member.manifest()))
            .any(PackageManifest::uses_catalogs),
    })
}

/// Whether a folder that is linked without joining the workspace provides this dependency.
/// The link is the only package of that name at the project root, so a range that it
/// does not satisfy is an error instead of a second, registry package.
fn folder_provides(
    folders: &BTreeMap<String, Option<PackageVersion>>,
    name: &str,
    range: &str,
) -> Result<bool, String> {
    let Some(version) = folders.get(name) else {
        return Ok(false);
    };
    if tapid_manifest::dependency_folder(range).is_some() {
        return Ok(true);
    }
    let Some(version) = version else {
        return Err(format!(
            "dependency '{name}@{range}' is linked to a folder without a package.json, so its version cannot be checked"
        ));
    };
    if range
        .parse::<Requirement>()
        .is_ok_and(|requirement| !requirement.is_alias() && requirement.matches(version))
    {
        return Ok(true);
    }
    Err(format!(
        "dependency '{name}@{range}' is linked to a folder with version {version}, which does not match"
    ))
}

fn validate_workspace_peer_providers(
    peers: &[WorkspacePeerDependency],
    direct_root_dependencies: &BTreeSet<(PackageSource, PackageName)>,
    resolution: &Resolution,
    records: &BTreeMap<PackageRecordKey, PackageRecord>,
) -> Result<(), String> {
    for peer in peers {
        let WorkspacePeerProvider::Registry { registry, package } = &peer.provider else {
            continue;
        };
        if !direct_root_dependencies.contains(&(registry.clone(), package.clone()))
            || !resolution.roots.iter().any(|root| {
                root.registry == *registry
                    && root.name == *package
                    && records
                        .get(&(
                            root.registry.to_string(),
                            root.name.to_string(),
                            root.version.to_string(),
                        ))
                        .is_some_and(|record| {
                            peer.requirement
                                .matches_tagged_version(&root.version, &record.dist_tags)
                        })
            })
        {
            return Err(format!(
                "workspace member peer dependency '{}' has no direct root provider satisfying {:?}",
                peer.manifest_name, peer.requirement
            ));
        }
    }
    Ok(())
}

pub(crate) fn dep_parts(name: &str) -> Result<(RegistryOrigin, PackageName), String> {
    let (origin, raw) = if let Some(v) = name.strip_prefix("jsr:") {
        (JSR, v)
    } else if let Some(v) = name.strip_prefix("npm:") {
        (NPM, v)
    } else {
        (NPM, name)
    };
    Ok((
        origin
            .parse()
            .map_err(|e: tapid_core::DomainError| e.to_string())?,
        raw.parse()
            .map_err(|e: tapid_core::DomainError| e.to_string())?,
    ))
}

fn dependency_identity(
    registry_config: &crate::registry::RegistryConfig,
    name: &str,
) -> Result<(RegistryOrigin, PackageName), String> {
    if name.starts_with("jsr:") {
        dep_parts(name)
    } else {
        registry_config.identity_for_spec(name)
    }
}
fn fixture(path: &Path) -> Result<Fixture, String> {
    let f: Fixture = serde_json::from_str(&fs::read_to_string(path).map_err(|e| e.to_string())?)
        .map_err(|e| format!("invalid registry fixture: {e}"))?;
    if f.packages.is_empty() {
        return Err("registry fixture contains no packages".into());
    }
    Ok(f)
}

/// Why the release-age rule kept a candidate out of resolution.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ReleaseAgeHold {
    None,
    /// Published inside the cooldown.
    Cooldown,
    /// Publication times could not be fetched, so age cannot be shown.
    TimesUnavailable,
}

/// Evaluates the release-age rule for one package's freshly fetched candidates and marks
/// held-back ones so resolution treats them as absent. Versions in the
/// existing lock are kept.
fn apply_release_age(
    records: &mut [PackageRecord],
    config: &crate::registry::RegistryConfig,
    locked: &BTreeSet<(PackageSource, PackageName, PackageVersion)>,
    now: i64,
) {
    let Some(policy) = config.release_age() else {
        return;
    };
    for record in records {
        if locked.contains(&(
            record.registry.clone(),
            record.name.clone(),
            record.version.clone(),
        )) {
            // The existing lock already chose it; an update must not drop to an older version.
            record.release_age_hold = ReleaseAgeHold::None;
            config.record_locked_release_age();
            continue;
        }
        let name = record.name.to_string();
        let version = record.version.to_string();
        let fixes = config.fixed_versions(&record.registry.to_string(), &name);
        let fixes: Vec<&str> = fixes.iter().map(String::as_str).collect();
        let candidate = tapid_policy::release_age::Candidate {
            package: &name,
            version: &version,
            published_at: record.published_at,
            lowest_fixed_versions: &fixes,
            // Read for the whole graph at once; see `security_fixes`.
            reviewed_fixes: &[],
            times_unavailable: record.publication_times_unavailable,
        };
        let verdict = policy.evaluate(&candidate, now);
        record.release_age_hold = match &verdict {
            tapid_policy::release_age::Verdict::Rejected { code }
                if *code == tapid_policy::release_age::REASON_TIMES_UNAVAILABLE =>
            {
                ReleaseAgeHold::TimesUnavailable
            }
            tapid_policy::release_age::Verdict::Rejected { .. } => ReleaseAgeHold::Cooldown,
            _ => ReleaseAgeHold::None,
        };
        config.record_release_age(&candidate, &verdict);
    }
}

/// The release line a version belongs to: its major version, or major and minor
/// below 1.0, where npm treats a minor bump as breaking.
fn release_line(version: &PackageVersion) -> (u64, u64) {
    if version.major() == 0 {
        (0, version.minor())
    } else {
        (version.major(), 0)
    }
}

/// Evaluates the provenance-downgrade rule over one package's fetched versions and
/// marks held-back candidates so resolution treats them as absent.
///
/// A version with no provenance is held back, while it is recent, in two cases:
/// - an earlier version in the same release line had provenance; or
/// - it is a new highest version, above everything published before it, and any
///   earlier version had provenance. That is what `latest` resolves to, so a stolen
///   token publishing a new major is caught.
///
/// After the policy window (30 days by default) the version is allowed and reported, so a
/// security fix that ships without provenance is not held back for good. A security
/// backport to an older line is neither case, so it passes unless that line had
/// provenance. "Earlier" is registry publication time, not semver. Locked selections
/// are never held back.
fn apply_provenance(
    records: &mut [PackageRecord],
    config: &crate::registry::RegistryConfig,
    locked: &BTreeSet<(PackageSource, PackageName, PackageVersion)>,
    now: i64,
) {
    let Some(policy) = config.provenance() else {
        return;
    };
    let mut history: Vec<History> = records
        .iter()
        .map(|record| History {
            version: record.version.clone(),
            line: release_line(&record.version),
            published_at: record.published_at,
            attested: record.has_attestation,
            held: false,
        })
        .collect();
    // Oldest first, so a version this rule holds back is known before any later
    // version is compared with it. Versions without a time go last.
    let mut order: Vec<usize> = (0..records.len()).collect();
    order.sort_by_key(|&index| {
        (
            records[index].published_at.is_none(),
            records[index].published_at,
        )
    });
    for index in order {
        let record = &mut records[index];
        if locked.contains(&(
            record.registry.clone(),
            record.name.clone(),
            record.version.clone(),
        )) {
            record.provenance_hold = ProvenanceHold::None;
            config.record_locked_provenance();
            continue;
        }
        let name = record.name.to_string();
        let version = record.version.to_string();
        let attested_before = attested_before(&history, record);
        let prior = match &attested_before {
            Some(version) => tapid_policy::provenance::Prior::Attested(version),
            // The registry has times but they could not be fetched, so nothing here can be
            // ordered or compared; report it as not checked.
            None if record.publication_times_unavailable => {
                tapid_policy::provenance::Prior::Unordered
            }
            None if record.published_at.is_none() && could_be_downgrade(&history, record) => {
                tapid_policy::provenance::Prior::Unordered
            }
            None => tapid_policy::provenance::Prior::None,
        };
        let candidate = tapid_policy::provenance::Candidate {
            package: &name,
            version: &version,
            published_at: record.published_at,
            attested: record.has_attestation,
            prior,
        };
        let verdict = policy.evaluate(&candidate, now);
        let held = matches!(verdict, tapid_policy::provenance::Verdict::Rejected);
        record.provenance_hold = if held {
            ProvenanceHold::Downgrade
        } else {
            ProvenanceHold::None
        };
        history[index].held = held;
        config.record_provenance(&candidate, &verdict);
    }
}

struct History {
    version: PackageVersion,
    line: (u64, u64),
    published_at: Option<i64>,
    attested: bool,
    /// This rule held the version back. It then no longer counts as published
    /// history, so a held-back release cannot stop a later one from being checked.
    held: bool,
}

/// The attested version that makes `record` a downgrade, if any: the latest earlier
/// attested version in its release line, else, for a new highest version, the latest
/// earlier attested version of any line. Held-back versions are not part of the
/// baseline for "new highest".
fn attested_before(history: &[History], record: &PackageRecord) -> Option<String> {
    let published = record.published_at?;
    let line = release_line(&record.version);
    let earlier = || {
        history
            .iter()
            .filter(|other| other.published_at.is_some_and(|time| time < published))
    };
    let latest_attested = |same_line: bool| {
        earlier()
            .filter(|other| other.attested && (!same_line || other.line == line))
            .max_by_key(|other| other.published_at)
            .map(|other| other.version.to_string())
    };
    latest_attested(true).or_else(|| {
        earlier()
            .filter(|other| !other.held)
            .all(|other| other.version < record.version)
            .then(|| latest_attested(false))
            .flatten()
    })
}

/// For a candidate with no publication time: whether it could be a downgrade, so the
/// report says its order was not checked. That is the case when its release line has
/// an attested version, or when it is above every other version and any version at
/// all has an attestation (it might be the new highest).
fn could_be_downgrade(history: &[History], record: &PackageRecord) -> bool {
    let line = release_line(&record.version);
    history
        .iter()
        .any(|other| other.attested && other.line == line)
        || (history.iter().any(|other| other.attested)
            && history
                .iter()
                .filter(|other| other.version != record.version)
                .all(|other| other.version < record.version))
}

/// Publication-time cut-off for abbreviated npm metadata, or `None` when no rule
/// needs per-version times. A package untouched for longer than every active
/// rule's horizon needs no times or attestation claims: nothing in it can be recent.
fn quiet_before(registry_config: &crate::registry::RegistryConfig) -> Option<i64> {
    if registry_config.release_age().is_none() && registry_config.provenance().is_none() {
        return None;
    }
    let horizon = [
        registry_config
            .release_age()
            .map(|policy| policy.cooldown_seconds()),
        registry_config
            .provenance()
            .map(|policy| policy.window().horizon_seconds()),
    ]
    .into_iter()
    .flatten()
    .max()
    .unwrap_or(0);
    Some(if horizon == u64::MAX {
        i64::MIN
    } else {
        time::OffsetDateTime::now_utc()
            .unix_timestamp()
            .saturating_sub(i64::try_from(horizon).unwrap_or(i64::MAX))
    })
}

/// Network and parsing only: it needs no configuration or shared state, so
/// background workers can run it. Policy is applied later, in resolution order.
pub(super) fn fetch_artifacts(
    transport: &HttpsTransport,
    registry: &RegistryOrigin,
    name: &PackageName,
    allow_missing_integrity: bool,
    quiet_before: Option<i64>,
) -> Result<Vec<RegistryArtifact>, tapid_registry_client::RegistryClientError> {
    if registry.to_string() == JSR {
        JsrRegistry::new(transport, registry.clone()).fetch(&name.to_string())
    } else if let Some(quiet_before) = quiet_before {
        NpmRegistry::new(transport, registry.clone()).fetch_with_publication_times(
            &name.to_string(),
            allow_missing_integrity,
            quiet_before,
        )
    } else {
        NpmRegistry::new(transport, registry.clone())
            .fetch_with_options(&name.to_string(), allow_missing_integrity)
    }
}

/// A fetched registry version before any install rule has been applied.
fn registry_record(a: RegistryArtifact) -> PackageRecord {
    PackageRecord {
        git_reference: None,
        copied_archive: None,
        dist_tags: a.dist_tags,
        registry: a.identity.registry,
        name: a.identity.name,
        version: a.identity.version,
        integrity: a.integrity,
        artifact: a.artifact_url,
        dependencies: a.dependencies,
        peer_dependencies: a.peer_dependencies,
        optional_peer_dependencies: a.optional_peer_dependencies,
        optional_dependencies: a.optional_dependencies,
        platform: a.platform,
        fixture: false,
        published_at: a.published_at,
        publication_times_unavailable: a.publication_times_unavailable,
        release_age_hold: ReleaseAgeHold::None,
        has_attestation: a.has_attestation,
        attestation_url: a.attestation_url,
        provenance_hold: ProvenanceHold::None,
    }
}

fn remote_records(
    registry_config: &crate::registry::RegistryConfig,
    registry: &RegistryOrigin,
    name: &PackageName,
    locked: &BTreeSet<(PackageSource, PackageName, PackageVersion)>,
    fetched: Result<Vec<RegistryArtifact>, tapid_registry_client::RegistryClientError>,
) -> Result<Vec<PackageRecord>, OperationalError> {
    let artifacts = fetched.map_err(|e| {
        OperationalError::from(e).context(format!("cannot fetch metadata for {registry}:{name}"))
    })?;
    let mut records: Vec<PackageRecord> = artifacts.into_iter().map(registry_record).collect();
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    apply_provenance(&mut records, registry_config, locked, now);
    apply_release_age(&mut records, registry_config, locked, now);
    Ok(records)
}

/// Converts only package versions whose dependency requirements Tapid can resolve.
///
/// Registry metadata contains obsolete versions and requirement syntaxes that are
/// irrelevant when a newer compatible version is selected. Keeping such versions
/// out of the candidate set prevents historical metadata from aborting resolution.
#[cfg(test)]
fn usable_versions(packages: Vec<PackageRecord>) -> Vec<PackageVersionMetadata> {
    let mut versions = Vec::new();
    for package in packages {
        if !current_platform_matches(&package.platform) {
            continue;
        }
        let dependencies = package
            .dependencies
            .iter()
            .map(|(name, requirement)| {
                let name = name
                    .parse::<PackageName>()
                    .map_err(|error: tapid_core::DomainError| error.to_string())?;
                let requirement =
                    parse_registry_requirement(name.as_str(), "dependency", requirement)?;
                Ok((name, requirement))
            })
            .collect::<Result<BTreeMap<PackageName, Requirement>, String>>();
        if let Ok(dependencies) = dependencies {
            versions.push(PackageVersionMetadata {
                dist_tags: package.dist_tags,
                name: package.name,
                version: package.version,
                dependencies,
                peer_dependencies: BTreeMap::new(),
                optional_peer_dependencies: BTreeSet::new(),
            });
        }
    }
    versions
}

fn artifact_progress_checkpoint(completed: usize, total: usize) -> bool {
    total > 0 && (completed == 1 || completed == total || completed.is_multiple_of(50))
}

pub(crate) fn validate_manifest_roots(
    project: &Path,
    manifest: &PackageManifest,
) -> Result<(), OperationalError> {
    let invalid = |error| OperationalError::new(ErrorKind::InvalidRequest, error);
    let registry_config = crate::registry::RegistryConfig::load(project).map_err(invalid)?;
    copied::validate_declarations(project, manifest).map_err(invalid)?;
    let workspace = workspace_materialization(project, &registry_config).map_err(|mut error| {
        // Preserve the request-validation category while retaining typed evidence.
        error.kind = ErrorKind::InvalidRequest;
        error
    })?;
    workspace_root_resolution(manifest, &workspace, &registry_config)
        .map(|_| ())
        .map_err(invalid)
}

pub(crate) fn resolved_workspace_registry_dependencies(
    manifest: &PackageManifest,
    workspace: &WorkspaceMaterialization,
    registry_config: &crate::registry::RegistryConfig,
) -> Result<Vec<WorkspaceRegistryDependency>, String> {
    Ok(workspace_root_resolution(manifest, workspace, registry_config)?.registry_dependencies)
}

struct WorkspaceRootResolution {
    roots: Vec<Dependency>,
    direct_root_identities: BTreeSet<(PackageSource, PackageName)>,
    workspace_root_keys: Vec<String>,
    registry_dependencies: Vec<WorkspaceRegistryDependency>,
    overrides: BTreeMap<PackageName, Requirement>,
}

fn register_local_root_identity(
    identities: &mut BTreeMap<PackageName, String>,
    local_name: PackageName,
    identity: String,
) -> Result<(), String> {
    if identities
        .get(&local_name)
        .is_some_and(|previous| previous != &identity)
    {
        return Err(format!(
            "conflicting package identities for local dependency '{local_name}'"
        ));
    }
    identities.insert(local_name, identity);
    Ok(())
}

fn workspace_root_resolution(
    manifest: &PackageManifest,
    workspace: &WorkspaceMaterialization,
    registry_config: &crate::registry::RegistryConfig,
) -> Result<WorkspaceRootResolution, String> {
    let overrides = manifest_overrides(manifest)?;
    let mut roots = Vec::new();
    let mut direct_root_identities = BTreeSet::new();
    let mut registry_dependencies = Vec::with_capacity(workspace.registry_dependencies.len());
    let mut local_root_identities = BTreeMap::new();
    for (name, (source, _)) in &workspace.members {
        let local_name = name
            .parse::<PackageName>()
            .map_err(|error| error.to_string())?;
        register_local_root_identity(
            &mut local_root_identities,
            local_name,
            format!("workspace:{}", source.path()),
        )?;
    }
    let mut workspace_root_keys = workspace
        .locked
        .iter()
        .map(LockedWorkspacePackage::key)
        .collect::<Vec<_>>();
    for (kind, map) in [
        ("dependencies", manifest.dependencies()),
        ("devDependencies", manifest.dev_dependencies()),
        ("optionalDependencies", manifest.optional_dependencies()),
    ] {
        for (name, range) in map {
            if let Some((source, version)) = workspace.members.get(name) {
                let requirement = workspace_requirement(range, version)?;
                if !requirement.matches(version) {
                    return Err(format!(
                        "workspace dependency '{name}@{range}' does not match local member version {version}"
                    ));
                }
                let (_, package) = dependency_identity(registry_config, name)?;
                if overrides
                    .get(&package)
                    .is_some_and(|override_requirement| override_requirement.raw != requirement.raw)
                {
                    return Err(format!(
                        "unsupported direct dependency override for '{package}': npm requires the override range to match the declared dependency range"
                    ));
                }
                let local_name = name
                    .parse::<PackageName>()
                    .map_err(|error| error.to_string())?;
                register_local_root_identity(
                    &mut local_root_identities,
                    local_name,
                    format!("workspace:{}", source.path()),
                )?;
                workspace_root_keys.push(LockfilePackageKey::workspace(source.clone()).to_string());
                continue;
            }
            if let Some(version) = workspace.folders.get(name) {
                if tapid_manifest::dependency_folder(range).is_none() {
                    return Err(format!(
                        "dependency '{name}' is declared both as a folder and as '{range}'"
                    ));
                }
                let local_name = name
                    .parse::<PackageName>()
                    .map_err(|error| error.to_string())?;
                register_local_root_identity(
                    &mut local_root_identities,
                    local_name,
                    format!("folder:{version:?}"),
                )?;
                continue;
            }
            if range.starts_with("workspace:") {
                return Err(format!(
                    "workspace dependency '{name}@{range}' has no matching local workspace member; refusing registry fallback"
                ));
            }
            if tapid_manifest::dependency_folder(range).is_some() {
                return Err(format!(
                    "folder dependency '{name}@{range}' is not linked yet; add it to package.json and run 'tapid install'"
                ));
            }
            if copied::declaration(range)
                .map_err(|reason| format!("dependency '{name}': {reason}"))?
                .is_some()
            {
                continue;
            }
            let requirement = range
                .parse::<Requirement>()
                .map_err(|error| format!("'{name}' in {kind}: {error}"))?;
            let (manifest_registry, local_package) = dep_parts(name)?;
            if manifest_registry.to_string() == JSR && requirement.is_alias() {
                return Err(format!(
                    "npm alias '{name}@{range}' cannot use a JSR dependency name"
                ));
            }
            let package = requirement.package_name(&local_package).clone();
            let registry = registry_for_requirement(registry_config, name, &requirement)?;
            register_local_root_identity(
                &mut local_root_identities,
                local_package.clone(),
                format!("registry:{registry}|{package}"),
            )?;
            // An alias can be overridden by either name.
            if let Some(name) = [&local_package, &package].into_iter().find(|name| {
                overrides
                    .get(name)
                    .is_some_and(|override_requirement| override_requirement.raw != requirement.raw)
            }) {
                return Err(format!(
                    "unsupported direct dependency override for '{name}': npm requires the override range to match the declared dependency range"
                ));
            }
            direct_root_identities.insert((registry.clone(), package.clone()));
            roots.push(Dependency::new(registry, local_package, requirement));
        }
    }
    for dependency in &workspace.registry_dependencies {
        let (_, local_name) = dep_parts(&dependency.manifest_name)?;
        register_local_root_identity(
            &mut local_root_identities,
            local_name,
            format!("registry:{}|{}", dependency.registry, dependency.package),
        )?;
        let requirement = overrides
            .get(&dependency.package)
            .cloned()
            .unwrap_or_else(|| dependency.requirement.clone());
        roots.push(
            Dependency::new(
                dependency.registry.clone(),
                dependency
                    .manifest_name
                    .parse()
                    .map_err(|error: tapid_core::DomainError| error.to_string())?,
                requirement.clone(),
            )
            .in_scope(dependency.member_key.clone()),
        );
        let mut resolved_dependency = dependency.clone();
        resolved_dependency.requirement = requirement;
        registry_dependencies.push(resolved_dependency);
    }
    workspace_root_keys.sort();
    workspace_root_keys.dedup();
    Ok(WorkspaceRootResolution {
        roots,
        direct_root_identities,
        workspace_root_keys,
        registry_dependencies,
        overrides,
    })
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn resolve_and_fetch_with_lock(
    project: &Path,
    manifest: &PackageManifest,
    store: &Store,
    fixture_path: Option<&Path>,
    allow_missing_integrity: bool,
    registry_config: &crate::registry::RegistryConfig,
    previous_lock: Option<&Lockfile>,
    update: Option<crate::application::lifecycle::UpdateRequest<'_>>,
    mut progress: impl FnMut(crate::application::install::Progress),
) -> ResolveAndFetchOutput {
    #[cfg(test)]
    crate::application::dependency_edit_evaluation::observe(|counts| counts.graph_operations += 1);
    let workspace = workspace_materialization(project, registry_config)?;
    let graph::ResolvedGraph {
        candidate_exclusions,
        metadata_lookups: _,
        resolution,
        records,
        workspace_links,
        mut workspace_locked,
        workspace_registry_dependencies,
        workspace_member_dirs,
        root_registry_identities,
        workspace_root_keys,
        direct_local_names,
        updated_manifest,
    } = graph::resolve_package_graph(
        project,
        manifest,
        workspace,
        fixture_path,
        allow_missing_integrity,
        registry_config,
        previous_lock,
        update,
        &mut progress,
    )?;
    let configured_origins = registry_config.configured_origins();
    if let Some(request) = update.filter(|request| request.save.is_some()) {
        let saved = updated_manifest.as_ref().expect("resolved update manifest");
        fs::write(request.target, saved.to_json()).map_err(|error| {
            OperationalError::from_source(ErrorKind::Transaction, error)
                .context("cannot save updated requirements")
        })?;
        workspace_locked = workspace_materialization(project, registry_config)?.locked;
    }
    store.recover_transactions().map_err(|error| {
        OperationalError::from(error).context("cannot prepare shared store for recovery")
    })?;
    fs::create_dir_all(store.root()).map_err(|e| {
        OperationalError::from_source(ErrorKind::Store, e).context("cannot create store")
    })?;
    let mut store_transaction = store.transaction();
    let mut lock = Lockfile::new(
        &root_digest(project).map_err(|error| OperationalError::new(ErrorKind::Manifest, error))?,
    )
    .map_err(OperationalError::from)?;
    let empty_peer = tapid_core::PeerContext::default();
    let mut platform_contexts = BTreeMap::new();
    let mut packages = BTreeMap::new();
    let mut trees = BTreeMap::new();
    let mut instances = Vec::new();
    let artifact_fetcher = artifact::ArtifactFetcher {
        store,
        config: registry_config,
        transports: Default::default(),
        allowed_origins: configured_origins,
    };
    let pinned_packages = previous_lock
        .map(locked::reusable_locked_packages)
        .transpose()?
        .unwrap_or_default()
        .into_iter()
        .map(|(key, package)| {
            Ok((
                (
                    key.source
                        .package_source()
                        .ok_or("expected registry identity")?,
                    key.name,
                    key.version,
                ),
                package,
            ))
        })
        .collect::<Result<BTreeMap<_, _>, OperationalError>>()?;
    let mut wanted = Vec::with_capacity(resolution.selected.len());
    for id in &resolution.selected {
        let key3 = (
            id.registry.to_string(),
            id.name.to_string(),
            id.version.to_string(),
        );
        let mut record = records.get(&key3).cloned().ok_or_else(|| {
            OperationalError::new(
                ErrorKind::RegistryMetadata,
                format!("missing selected artifact metadata: {id}"),
            )
        })?;
        let pinned = pinned_packages
            .get(&(id.registry.clone(), id.name.clone(), id.version.clone()))
            .copied();
        if let Some(package) = pinned {
            if id.registry.registry().is_some()
                && package.registry_integrity_declared() != Some(true)
            {
                return Err(OperationalError::new(
                    ErrorKind::Integrity,
                    "locked artifact lacks registry-declared integrity provenance",
                ));
            }
            record.integrity = Some(
                package
                    .artifact_integrity()
                    .parse()
                    .map_err(|error: tapid_core::DomainError| error.to_string())?,
            );
            if !record.fixture
                && let Some(url) = package.artifact_url()
            {
                record.artifact = url.to_owned();
            }
        }
        let platform_context = record
            .platform
            .selected_context(std::env::consts::OS, std::env::consts::ARCH, current_libc())
            .map_err(|error| OperationalError::new(ErrorKind::Resolution, error))?;
        platform_contexts.insert(id.clone(), platform_context);
        wanted.push(artifact::Wanted { id, record, pinned });
    }
    let artifact_total = wanted.len();
    crate::parallel::in_order(
        &wanted,
        |package| artifact_fetcher.obtain(package),
        |index, obtained| {
            let artifact::Wanted { id, record, pinned } = &wanted[index];
            let (id, pinned) = (*id, *pinned);
            let platform_context = platform_contexts[id].clone();
            let peer_context = resolution
                .peer_contexts
                .get(id)
                .cloned()
                .unwrap_or_default();
            let (actual, tree_digest, tree) = obtained
                .stage(&mut store_transaction)
                .map_err(|error| error.for_package(id.into()))?;
            let key = LockfilePackageKey::from_source(
                id.registry.clone(),
                id.name.clone(),
                id.version.clone(),
                &peer_context,
                &platform_context,
            )
            .to_string();
            let integrity_provenance =
                if id.registry.registry().is_some() && record.integrity.is_some() {
                    RegistryIntegrityProvenance::RegistryDeclared
                } else {
                    RegistryIntegrityProvenance::LocallyComputed
                };
            let mut locked = LockedPackage::new_with_context_and_provenance(
                &id.registry.to_string(),
                &id.name.to_string(),
                &id.version.to_string(),
                &actual.to_string(),
                &tree_digest.to_string(),
                (&peer_context, &platform_context),
                integrity_provenance,
            )
            .map_err(OperationalError::from)?;
            if let Some(url) = pinned.and_then(LockedPackage::artifact_url).or_else(|| {
                (!record.fixture && !record.artifact.is_empty()).then_some(record.artifact.as_str())
            }) {
                locked
                    .set_artifact_url(url)
                    .map_err(OperationalError::from)?;
            }
            packages.insert(key.clone(), (locked, id.clone()));
            trees.insert(key, tree.clone());
            instances.push(PackageInstance {
                id: tapid_core::PackageInstanceId::from_source(
                    id.registry.clone(),
                    id.name.clone(),
                    id.version.clone(),
                ),
                peer_context,
                platform_context,
                tree: VerifiedTreeReference::new(&tree_digest.to_string(), &tree).map_err(
                    |error| OperationalError::from_source(ErrorKind::Materialization, error),
                )?,
            });
            let completed = index + 1;
            if artifact_progress_checkpoint(completed, artifact_total) {
                progress(crate::application::install::Progress::Artifact(
                    completed,
                    artifact_total,
                ));
            }
            Ok(())
        },
    )?;
    let mut dependencies_by_parent = BTreeMap::new();
    for edge in &resolution.dependencies {
        dependencies_by_parent
            .entry(edge.parent.clone())
            .or_insert_with(Vec::new)
            .push(edge);
    }
    let locked_packages: Result<Vec<_>, OperationalError> = packages
        .values()
        .map(|(locked, id)| {
            let mut locked = locked.clone();
            for edge in dependencies_by_parent.get(id).into_iter().flatten() {
                let target = &edge.child;
                let target_platform = platform_contexts.get(target).ok_or_else(|| {
                    OperationalError::new(
                        ErrorKind::Resolution,
                        format!("missing platform context for {target}"),
                    )
                })?;
                let target_key = LockfilePackageKey::from_source(
                    target.registry.clone(),
                    target.name.clone(),
                    target.version.clone(),
                    resolution.peer_contexts.get(target).unwrap_or(&empty_peer),
                    target_platform,
                )
                .to_string();
                locked
                    .add_alias_dependency(&edge.dependency.to_string(), &target_key)
                    .map_err(OperationalError::from)?;
            }
            Ok(locked)
        })
        .collect();
    for dependency in &workspace_registry_dependencies {
        let id = graph::workspace_registry_target(dependency, &resolution, &records)?;
        let target_platform = platform_contexts
            .get(id)
            .ok_or_else(|| format!("missing platform context for {id}"))?;
        let target_key = LockfilePackageKey::from_source(
            id.registry.clone(),
            id.name.clone(),
            id.version.clone(),
            resolution.peer_contexts.get(id).unwrap_or(&empty_peer),
            target_platform,
        )
        .to_string();
        let member = workspace_locked
            .iter_mut()
            .find(|member| member.key() == dependency.member_key)
            .ok_or("workspace member dependency has no lockfile identity")?;
        let dependency_name = dependency.manifest_name.clone();
        if member
            .dependencies()
            .get(&dependency_name)
            .is_some_and(|existing| existing != &target_key)
        {
            return Err(OperationalError::new(
                ErrorKind::InvalidRequest,
                format!(
                    "workspace member '{}' declares ambiguous registry identities for dependency '{}'; refusing to overwrite a lockfile edge",
                    dependency.member_key, dependency_name
                ),
            ));
        }
        if dependency.requirement.is_alias() {
            member
                .add_alias_dependency(&dependency_name, &target_key)
                .map_err(OperationalError::from)?;
        } else {
            member
                .add_dependency(&dependency_name, &target_key)
                .map_err(OperationalError::from)?;
        }
    }
    lock.insert_graph(locked_packages?, workspace_locked)
        .map_err(OperationalError::from)?;
    let direct_bindings = resolution
        .root_bindings
        .iter()
        .filter(|((registry, name), id)| {
            direct_local_names.contains(name)
                && root_registry_identities.contains(&(registry.clone(), id.name.clone()))
        })
        .collect::<Vec<_>>();
    let mut root_keys = direct_bindings
        .iter()
        .map(|(_, id)| *id)
        .map(|id| {
            let platform = platform_contexts
                .get(id)
                .expect("selected root platform context");
            LockfilePackageKey::from_source(
                id.registry.clone(),
                id.name.clone(),
                id.version.clone(),
                resolution.peer_contexts.get(id).unwrap_or(&empty_peer),
                platform,
            )
            .to_string()
        })
        .collect::<Vec<_>>();
    root_keys.extend(workspace_root_keys);
    root_keys.sort();
    root_keys.dedup();
    lock.set_roots(root_keys).map_err(OperationalError::from)?;
    lock.set_root_bindings(
        direct_bindings
            .iter()
            .map(|((_, name), id)| {
                let platform = platform_contexts
                    .get(id)
                    .expect("selected root platform context");
                (
                    name.to_string(),
                    LockfilePackageKey::from_source(
                        id.registry.clone(),
                        id.name.clone(),
                        id.version.clone(),
                        resolution.peer_contexts.get(id).unwrap_or(&empty_peer),
                        platform,
                    )
                    .to_string(),
                )
            })
            .collect(),
    )
    .map_err(OperationalError::from)?;
    let instance_keys = instances
        .iter()
        .map(|instance| {
            (
                (
                    instance.id.registry.clone(),
                    instance.id.name.clone(),
                    instance.id.version.clone(),
                    instance.peer_context.clone(),
                ),
                InstanceKey::from(instance),
            )
        })
        .collect::<BTreeMap<_, _>>();
    let mut edge_list = Vec::new();
    let mut root_deps = Vec::new();
    for edge in &resolution.dependencies {
        let parent = instance_keys
            .get(&(
                edge.parent.registry.clone(),
                edge.parent.name.clone(),
                edge.parent.version.clone(),
                resolution
                    .peer_contexts
                    .get(&edge.parent)
                    .cloned()
                    .unwrap_or_default(),
            ))
            .ok_or_else(|| {
                OperationalError::new(
                    ErrorKind::Resolution,
                    format!("missing parent instance for {}", edge.parent),
                )
            })?;
        let child = instance_keys
            .get(&(
                edge.child.registry.clone(),
                edge.child.name.clone(),
                edge.child.version.clone(),
                resolution
                    .peer_contexts
                    .get(&edge.child)
                    .cloned()
                    .unwrap_or_default(),
            ))
            .ok_or_else(|| {
                OperationalError::new(
                    ErrorKind::Resolution,
                    format!("missing child instance for {}", edge.child),
                )
            })?;
        edge_list.push(NamedDependencyEdge {
            parent: parent.clone(),
            dependency: NamedDependency {
                name: edge.dependency.clone(),
                child: child.clone(),
            },
        });
    }
    for ((_, name), id) in direct_bindings {
        let instance = instance_keys
            .get(&(
                id.registry.clone(),
                id.name.clone(),
                id.version.clone(),
                resolution
                    .peer_contexts
                    .get(id)
                    .cloned()
                    .unwrap_or_default(),
            ))
            .ok_or_else(|| format!("missing root instance for {id}"))?;
        root_deps.push(NamedDependency {
            name: name.clone(),
            child: instance.clone(),
        });
    }
    let mut member_deps = BTreeMap::<String, Vec<NamedDependency>>::new();
    for dependency in &workspace_registry_dependencies {
        let id = graph::workspace_registry_target(dependency, &resolution, &records)?;
        let instance = instance_keys
            .get(&(
                id.registry.clone(),
                id.name.clone(),
                id.version.clone(),
                resolution
                    .peer_contexts
                    .get(id)
                    .cloned()
                    .unwrap_or_default(),
            ))
            .ok_or_else(|| format!("missing workspace dependency instance for {id}"))?;
        member_deps
            .entry(dependency.member_key.clone())
            .or_default()
            .push(NamedDependency {
                name: dependency
                    .manifest_name
                    .parse()
                    .map_err(|error: tapid_core::DomainError| error.to_string())?,
                child: instance.clone(),
            });
    }
    let mut root_input = NamedLayoutInput {
        instances,
        root_dependencies: root_deps,
        dependency_edges: edge_list,
    };
    let mut workspace_plan: WorkspaceInstallPlan = workspace_links.into();
    workspace_plan.place_member_dependencies(
        &mut root_input,
        member_deps,
        &workspace_member_dirs,
    )?;
    Ok(PreparedInstall {
        peer_conflicts: resolution.peer_conflicts,
        candidate_exclusions,
        lock,
        layout: PreparedLayout {
            input: root_input,
            trees,
            workspace: workspace_plan,
        },
        transaction: store_transaction,
    })
}

/// Membership and member manifest bytes both participate in replay identity.
pub(crate) fn workspace_matches_lock(
    workspace: &WorkspaceMaterialization,
    lock: &Lockfile,
) -> bool {
    let current = workspace
        .locked
        .iter()
        .map(|p| (p.key(), p.manifest_digest()))
        .collect::<BTreeMap<_, _>>();
    let locked = lock
        .workspace_packages()
        .iter()
        .map(|(k, p)| (k.clone(), p.manifest_digest()))
        .collect::<BTreeMap<_, _>>();
    current == locked
}

#[cfg(test)]
#[path = "online/tests.rs"]
mod tests;

#[cfg(test)]
mod member_placement_tests {
    use super::*;

    fn name(value: &str) -> PackageName {
        value.parse().unwrap()
    }

    #[test]
    fn nested_members_do_not_share_a_root_binding_through_a_shadowing_ancestor() {
        // root x@7, packages/a x@5, packages/a/b x@7: b would resolve a's x@5 first.
        let root = vec![(name("x"), "7".to_owned())];
        let members = BTreeMap::from([
            ("a".to_owned(), vec![(name("x"), "5".to_owned())]),
            ("b".to_owned(), vec![(name("x"), "7".to_owned())]),
        ]);
        let ancestors = BTreeMap::from([
            ("a".to_owned(), Vec::new()),
            ("b".to_owned(), vec!["a".to_owned()]),
        ]);

        let (hoisted, local) = split_member_dependencies(root.clone(), &members, &ancestors);
        assert_eq!(hoisted, root);
        assert_eq!(local["a"], vec![(name("x"), "5".to_owned())]);
        assert_eq!(local["b"], vec![(name("x"), "7".to_owned())]);

        let (_, unrelated) = split_member_dependencies(root, &members, &BTreeMap::new());
        assert!(
            !unrelated.contains_key("b"),
            "siblings still share the root"
        );
    }
}
