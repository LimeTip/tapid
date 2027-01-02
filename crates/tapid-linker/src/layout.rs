use sha2::{Digest, Sha256};
use std::{
    fmt,
    path::{Component, Path, PathBuf},
};

use tapid_core::{PackageInstanceId, PackageName, PeerContext, PlatformContext};

use crate::Platform;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedTreeReference {
    pub digest: String,
    pub root: PathBuf,
}

impl VerifiedTreeReference {
    pub fn new(digest: &str, root: impl Into<PathBuf>) -> Result<Self, PlanError> {
        if !digest.starts_with("sha256-")
            || digest.len() != 71
            || !digest[7..].chars().all(|c| c.is_ascii_hexdigit())
        {
            return Err(PlanError::InvalidTreeDigest(digest.to_owned()));
        }
        let root = root.into();
        if root.as_os_str().is_empty() || !root.is_absolute() {
            return Err(PlanError::TreeRootMustBeAbsolute(root));
        }
        Ok(Self {
            digest: digest.to_ascii_lowercase(),
            root,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ManagedRoot {
    pub path: PathBuf,
    pub ownership_marker: PathBuf,
}

impl ManagedRoot {
    pub fn new(path: impl Into<PathBuf>) -> Result<Self, PlanError> {
        let path = path.into();
        if !path.is_absolute() || path.components().any(|c| matches!(c, Component::ParentDir)) {
            return Err(PlanError::InvalidManagedRoot(path));
        }
        Ok(Self {
            ownership_marker: path.join(".tapid-managed"),
            path,
        })
    }

    pub fn contains(&self, candidate: &Path) -> bool {
        candidate.is_absolute()
            && !candidate
                .components()
                .any(|c| matches!(c, Component::ParentDir))
            && candidate.strip_prefix(&self.path).is_ok()
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PackageInstance {
    pub id: PackageInstanceId,
    pub peer_context: PeerContext,
    pub platform_context: PlatformContext,
    pub tree: VerifiedTreeReference,
}

#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct InstanceKey {
    pub id: PackageInstanceId,
    pub peer_context: PeerContext,
    pub platform_context: PlatformContext,
}

impl From<&PackageInstance> for InstanceKey {
    fn from(instance: &PackageInstance) -> Self {
        Self {
            id: instance.id.clone(),
            peer_context: instance.peer_context.clone(),
            platform_context: instance.platform_context.clone(),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DependencyEdge {
    pub parent: InstanceKey,
    pub child: InstanceKey,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LayoutInput {
    pub instances: Vec<PackageInstance>,
    pub root_dependencies: Vec<InstanceKey>,
    pub dependency_edges: Vec<DependencyEdge>,
}

/// An import name bound to an actual verified package instance.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct NamedDependency {
    pub name: PackageName,
    pub child: InstanceKey,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NamedDependencyEdge {
    pub parent: InstanceKey,
    pub dependency: NamedDependency,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NamedLayoutInput {
    pub instances: Vec<PackageInstance>,
    pub root_dependencies: Vec<NamedDependency>,
    pub dependency_edges: Vec<NamedDependencyEdge>,
}

impl From<LayoutInput> for NamedLayoutInput {
    fn from(input: LayoutInput) -> Self {
        Self {
            instances: input.instances,
            root_dependencies: input
                .root_dependencies
                .into_iter()
                .map(|child| NamedDependency {
                    name: child.id.name.clone(),
                    child,
                })
                .collect(),
            dependency_edges: input
                .dependency_edges
                .into_iter()
                .map(|edge| NamedDependencyEdge {
                    parent: edge.parent,
                    dependency: NamedDependency {
                        name: edge.child.id.name.clone(),
                        child: edge.child,
                    },
                })
                .collect(),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MaterializationInput {
    pub instances: Vec<PackageInstance>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MaterializationEntry {
    pub instance: PackageInstanceId,
    pub peer_context: String,
    pub platform_context: String,
    pub source: PathBuf,
    pub target: PathBuf,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum LinkKind {
    Symlink,
    Junction,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ActivationStep {
    pub kind: LinkKind,
    pub source: PathBuf,
    pub target: PathBuf,
    /// A root dependency of this layout, not one hoisted for another package.
    pub direct: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Default)]
pub struct StagedActivationPlan {
    pub steps: Vec<ActivationStep>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MaterializationPlan {
    pub managed_root: ManagedRoot,
    pub ownership_marker: PathBuf,
    pub entries: Vec<MaterializationEntry>,
    pub activation: StagedActivationPlan,
}

pub fn plan_materialization(
    root: ManagedRoot,
    input: MaterializationInput,
) -> Result<MaterializationPlan, PlanError> {
    let mut instances = input.instances;
    instances.sort_by(|a, b| {
        (
            &a.id,
            a.peer_context.to_string(),
            platform_sort_key(&a.platform_context),
        )
            .cmp(&(
                &b.id,
                b.peer_context.to_string(),
                platform_sort_key(&b.platform_context),
            ))
    });
    for pair in instances.windows(2) {
        if pair[0].id == pair[1].id
            && pair[0].peer_context == pair[1].peer_context
            && pair[0].platform_context == pair[1].platform_context
        {
            return Err(PlanError::DuplicateInstance(pair[0].id.clone()));
        }
    }
    let mut entries = Vec::with_capacity(instances.len());
    let mut activation = Vec::with_capacity(instances.len());
    for instance in instances {
        let suffix = context_suffix(&instance.peer_context, &instance.platform_context);
        let name = package_name_path(instance.id.name.as_str());
        let target = root
            .path
            .join(".tapid")
            .join("instances")
            .join(&name)
            .join(instance.id.version.to_string())
            .join(registry_component(&instance.id.registry))
            .join(suffix);
        if !root.contains(&target) {
            return Err(PlanError::PathOutsideManagedRoot(target));
        }
        entries.push(MaterializationEntry {
            instance: instance.id.clone(),
            peer_context: instance.peer_context.to_string(),
            platform_context: instance.platform_context.to_string(),
            source: instance.tree.root.clone(),
            target: target.clone(),
        });
        let activation_target = root.path.join("node_modules").join(name);
        if !root.contains(&activation_target) {
            return Err(PlanError::PathOutsideManagedRoot(activation_target));
        }
        if activation
            .iter()
            .any(|step: &ActivationStep| step.target == activation_target)
        {
            return Err(PlanError::ConflictingTarget(activation_target));
        }
        activation.push(ActivationStep {
            kind: LinkKind::Symlink,
            source: target.clone(),
            target: activation_target,
            direct: false,
        });
    }
    Ok(MaterializationPlan {
        ownership_marker: root.ownership_marker.clone(),
        managed_root: root,
        entries,
        activation: StagedActivationPlan { steps: activation },
    })
}

pub fn plan_layout(
    root: ManagedRoot,
    input: LayoutInput,
    platform: Platform,
) -> Result<MaterializationPlan, PlanError> {
    plan_named_layout(root, input.into(), platform)
}

pub fn plan_named_layout(
    root: ManagedRoot,
    input: NamedLayoutInput,
    platform: Platform,
) -> Result<MaterializationPlan, PlanError> {
    plan_named_layout_inner(root, input, platform, &std::collections::BTreeSet::new())
}

/// Preserve local workspace bindings while hoisting the selected registry graph.
pub fn plan_workspace_layout(
    root: ManagedRoot,
    input: NamedLayoutInput,
    links: &crate::WorkspaceLinkPlan,
    platform: Platform,
) -> Result<MaterializationPlan, PlanError> {
    let mut reserved = std::collections::BTreeSet::new();
    for (name, target) in links.named_targets() {
        let expected = root
            .path
            .join("node_modules")
            .join(package_name_path(name.as_str()));
        if *target != expected || !root.contains(target) {
            return Err(PlanError::PathOutsideManagedRoot(target.clone()));
        }
        if !reserved.insert(expected.clone()) {
            return Err(PlanError::ConflictingTarget(expected));
        }
    }
    plan_named_layout_inner(root, input, platform, &reserved)
}

fn plan_named_layout_inner(
    root: ManagedRoot,
    input: NamedLayoutInput,
    platform: Platform,
    reserved: &std::collections::BTreeSet<PathBuf>,
) -> Result<MaterializationPlan, PlanError> {
    let kind = match platform {
        Platform::Unix => LinkKind::Symlink,
        Platform::Windows => LinkKind::Junction,
        Platform::Other => return Err(PlanError::UnsupportedPlatform(platform)),
    };
    let mut instances = input.instances;
    instances.sort_by_key(|instance| InstanceKey::from(instance));
    let mut by_key = std::collections::BTreeMap::new();
    for instance in &instances {
        let key = InstanceKey::from(instance);
        if by_key.insert(key.clone(), instance).is_some() {
            return Err(PlanError::DuplicateInstance(key.id));
        }
    }
    let mut entries = Vec::with_capacity(instances.len());
    let mut storage = std::collections::BTreeMap::new();
    for instance in &instances {
        let key = InstanceKey::from(instance);
        let path = root
            .path
            .join(".tapid")
            .join("instances")
            .join(package_name_path(instance.id.name.as_str()))
            .join(instance.id.version.to_string())
            .join(registry_component(&instance.id.registry))
            .join(context_suffix(
                &instance.peer_context,
                &instance.platform_context,
            ));
        if !root.contains(&path) {
            return Err(PlanError::PathOutsideManagedRoot(path));
        }
        storage.insert(key.clone(), path.clone());
        entries.push(MaterializationEntry {
            instance: key.id,
            peer_context: key.peer_context.to_string(),
            platform_context: key.platform_context.to_string(),
            source: instance.tree.root.clone(),
            target: path,
        });
    }
    let mut children: std::collections::BTreeMap<InstanceKey, Vec<NamedDependency>> =
        std::collections::BTreeMap::new();
    let mut edges = input.dependency_edges;
    edges.sort_by(|a, b| (&a.parent, &a.dependency).cmp(&(&b.parent, &b.dependency)));
    for edge in edges {
        if !by_key.contains_key(&edge.parent) {
            return Err(PlanError::UnknownInstance(edge.parent.id));
        }
        if !by_key.contains_key(&edge.dependency.child) {
            return Err(PlanError::UnknownInstance(edge.dependency.child.id));
        }
        children
            .entry(edge.parent)
            .or_default()
            .push(edge.dependency);
    }
    for selected in children.values_mut() {
        selected.sort();
        selected.dedup();
    }

    // A cycle is only equivalent when every dependency name sees the same
    // identity. Aliases and hoisting can change lookup even for the same instance.
    let lookup_names: std::collections::BTreeSet<_> = children
        .values()
        .flatten()
        .map(|dependency| dependency.name.clone())
        .collect();
    let root_base = root.path.join("node_modules");
    let mut roots = input.root_dependencies;
    roots.sort();
    roots.dedup();
    let mut pending = std::collections::VecDeque::new();
    let mut activation = Vec::new();
    let mut placements = std::collections::BTreeMap::new();
    // Empty targets that a dependency lookup passed on its way to an outer placement.
    // Another instance placed there later would silently replace the one it found.
    let mut passed = std::collections::BTreeMap::<PathBuf, InstanceKey>::new();
    let mut reachable = std::collections::BTreeSet::new();
    for dependency in roots {
        let child = dependency.child;
        if !by_key.contains_key(&child) {
            return Err(PlanError::UnknownInstance(child.id));
        }
        let target = root_base.join(package_name_path(dependency.name.as_str()));
        if reserved.contains(&target) {
            return Err(PlanError::ConflictingTarget(target));
        }
        if let Some(existing) = placements.insert(target.clone(), child.clone()) {
            if existing != child {
                return Err(PlanError::ConflictingTarget(target));
            }
            continue;
        }
        activation.push(ActivationStep {
            kind: kind.clone(),
            source: storage[&child].clone(),
            target: target.clone(),
            direct: true,
        });
        reachable.insert(child.clone());
        let lineage = std::collections::BTreeSet::new();
        if let Some(selected) = children.get(&child) {
            for grandchild in selected {
                pending.push_back((
                    grandchild.clone(),
                    vec![root_base.clone(), target.join("node_modules")],
                    lineage.clone(),
                ));
            }
        }
    }

    while let Some((dependency, bases, lineage)) = pending.pop_front() {
        let child = dependency.child;
        let name = package_name_path(dependency.name.as_str());
        let mut resolved_at = None;
        let mut shadowed_at = None;
        for (index, base) in bases.iter().enumerate().rev() {
            let target = base.join(&name);
            if !root.contains(&target) {
                return Err(PlanError::PathOutsideManagedRoot(target));
            }
            if reserved.contains(&target) {
                shadowed_at = Some(index);
                break;
            }
            if let Some(existing) = placements.get(&target) {
                if existing == &child {
                    resolved_at = Some(index);
                } else {
                    shadowed_at = Some(index);
                }
                break;
            }
        }
        if let Some(index) = resolved_at {
            for base in &bases[index + 1..] {
                passed.insert(base.join(&name), child.clone());
            }
            reachable.insert(child);
            continue;
        }
        let first_candidate = shadowed_at.map_or(0, |index| index + 1);
        let mut selected = None;
        for (index, base) in bases.iter().enumerate().skip(first_candidate) {
            let target = base.join(&name);
            if !placements.contains_key(&target)
                && !reserved.contains(&target)
                && passed.get(&target).is_none_or(|found| found == &child)
            {
                selected = Some((index, target));
                break;
            }
        }
        let Some((index, target)) = selected else {
            return Err(PlanError::ConflictingTarget(
                bases
                    .last()
                    .expect("dependency search always has a direct parent base")
                    .join(&name),
            ));
        };
        placements.insert(target.clone(), child.clone());
        for base in &bases[index + 1..] {
            passed.insert(base.join(&name), child.clone());
        }
        activation.push(ActivationStep {
            kind: kind.clone(),
            source: storage[&child].clone(),
            target: target.clone(),
            direct: false,
        });
        reachable.insert(child.clone());
        let mut descendant_bases = bases[..=index].to_vec();
        descendant_bases.push(target.join("node_modules"));
        let lookup = |name: &PackageName| {
            descendant_bases.iter().rev().find_map(|base| {
                placements
                    .get(&base.join(package_name_path(name.as_str())))
                    .cloned()
            })
        };
        let state = (
            child.clone(),
            lookup_names.iter().map(lookup).collect::<Vec<_>>(),
        );
        let mut descendants = lineage;
        if !descendants.insert(state) {
            // Repeating an unresolved lookup state would require unbounded
            // nested copies. Never return an incomplete dependency layout.
            if children.get(&child).is_some_and(|selected| {
                selected
                    .iter()
                    .any(|dependency| lookup(&dependency.name).as_ref() != Some(&dependency.child))
            }) {
                return Err(PlanError::ConflictingTarget(target));
            }
            continue;
        }
        if let Some(selected) = children.get(&child) {
            for grandchild in selected {
                pending.push_back((
                    grandchild.clone(),
                    descendant_bases.clone(),
                    descendants.clone(),
                ));
            }
        }
    }
    if let Some(parent) = children.keys().find(|parent| !reachable.contains(*parent)) {
        return Err(PlanError::UnknownParent(parent.id.clone()));
    }
    activation.sort_by(|a, b| a.target.cmp(&b.target));
    Ok(MaterializationPlan {
        ownership_marker: root.ownership_marker.clone(),
        managed_root: root,
        entries,
        activation: StagedActivationPlan { steps: activation },
    })
}

// Hash the complete canonical origin so punctuation, paths, ports, and filesystem
// case folding cannot collapse distinct registry identities into one directory.
fn registry_component(registry: &tapid_core::PackageSource) -> String {
    format!(
        "registry-{:x}",
        Sha256::digest(registry.as_str().as_bytes())
    )
}

fn context_suffix(peer: &PeerContext, platform: &PlatformContext) -> String {
    let peer = if peer.to_string().is_empty() {
        "no-peer".to_owned()
    } else {
        safe_component(&peer.to_string())
    };
    let platform = if platform.to_string().is_empty() {
        "no-platform".to_owned()
    } else {
        platform_component_key(platform)
    };
    format!("peer={peer}__platform={platform}")
}

fn encode_path_component(value: &str) -> String {
    value
        .bytes()
        .flat_map(|byte| match byte {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'_' | b'.' | b'@' => {
                vec![byte as char]
            }
            _ => format!("%{byte:02X}").chars().collect(),
        })
        .collect()
}

fn platform_component_key(platform: &PlatformContext) -> String {
    format!(
        "os-{}--cpu-{}--libc-{}",
        encode_path_component(platform.os.as_deref().unwrap_or_default()),
        encode_path_component(platform.cpu.as_deref().unwrap_or_default()),
        encode_path_component(platform.libc.as_deref().unwrap_or_default()),
    )
}

fn platform_sort_key(platform: &PlatformContext) -> String {
    platform_component_key(platform)
}

fn package_name_path(value: &str) -> PathBuf {
    value.split('/').collect()
}
fn safe_component(value: &str) -> String {
    value
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '@') {
                c
            } else {
                '_'
            }
        })
        .collect()
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PlanError {
    InvalidTreeDigest(String),
    TreeRootMustBeAbsolute(PathBuf),
    InvalidManagedRoot(PathBuf),
    PathOutsideManagedRoot(PathBuf),
    DuplicateInstance(PackageInstanceId),
    UnknownInstance(PackageInstanceId),
    UnknownParent(PackageInstanceId),
    ConflictingTarget(PathBuf),
    UnsupportedPlatform(Platform),
    InvalidPackageMetadata(String),
    BinTargetMissing(PathBuf),
    BinTargetNotRegular(PathBuf),
    ShimCollision(PathBuf),
}
impl fmt::Display for PlanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidTreeDigest(v) => write!(f, "invalid verified tree digest: {v}"),
            Self::TreeRootMustBeAbsolute(v) => {
                write!(f, "verified tree root must be absolute: {}", v.display())
            }
            Self::InvalidManagedRoot(v) => write!(f, "invalid managed root: {}", v.display()),
            Self::PathOutsideManagedRoot(v) => {
                write!(f, "planned path escapes managed root: {}", v.display())
            }
            Self::DuplicateInstance(v) => write!(f, "duplicate package instance: {v:?}"),
            Self::UnknownInstance(v) => write!(f, "unknown package instance: {v:?}"),
            Self::UnknownParent(v) => write!(f, "dependency parent was not placed: {v:?}"),
            Self::ConflictingTarget(v) => {
                write!(f, "conflicting activation target: {}", v.display())
            }
            Self::UnsupportedPlatform(v) => write!(f, "unsupported linker platform: {v:?}"),
            Self::InvalidPackageMetadata(v) => write!(f, "invalid package metadata: {v}"),
            Self::BinTargetMissing(v) => {
                write!(f, "package bin target is missing: {}", v.display())
            }
            Self::BinTargetNotRegular(v) => write!(
                f,
                "package bin target is not a regular file: {}",
                v.display()
            ),
            Self::ShimCollision(v) => write!(f, "executable shim collision: {}", v.display()),
        }
    }
}
impl std::error::Error for PlanError {}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_project_root() -> PathBuf {
        std::env::temp_dir().join("tapid-linker-test-project")
    }

    fn test_tree_root() -> PathBuf {
        test_project_root().join("store").join("tree")
    }

    fn test_managed_root() -> ManagedRoot {
        ManagedRoot::new(test_project_root()).unwrap()
    }

    fn instance(name: &str, version: &str, peer: PeerContext) -> PackageInstance {
        PackageInstance {
            id: PackageInstanceId::new(
                "https://registry.example".parse().unwrap(),
                name.parse().unwrap(),
                version.parse().unwrap(),
            ),
            peer_context: peer,
            platform_context: PlatformContext::new(Some("linux"), Some("x86_64"), Some("gnu"))
                .unwrap(),
            tree: VerifiedTreeReference::new(
                &format!("sha256-{}", "a".repeat(64)),
                test_tree_root(),
            )
            .unwrap(),
        }
    }

    #[test]
    fn workspace_bindings_reserve_names_before_registry_hoisting() {
        let parent = instance("parent", "1.0.0", PeerContext::default());
        let shared = instance("shared", "2.0.0", PeerContext::default());
        let root = test_managed_root();
        let link = crate::WorkspaceLink {
            name: "shared".parse().unwrap(),
            version: "1.0.0".parse().unwrap(),
            source: root.path.join("packages/shared"),
            target: root.path.join("node_modules/shared"),
        };
        let links = crate::WorkspaceLinkPlan {
            links: vec![link],
            ..Default::default()
        };
        let mut input = NamedLayoutInput {
            instances: vec![parent.clone(), shared.clone()],
            root_dependencies: vec![NamedDependency {
                name: "parent".parse().unwrap(),
                child: InstanceKey::from(&parent),
            }],
            dependency_edges: vec![NamedDependencyEdge {
                parent: InstanceKey::from(&parent),
                dependency: NamedDependency {
                    name: "shared".parse().unwrap(),
                    child: InstanceKey::from(&shared),
                },
            }],
        };
        let plan =
            plan_workspace_layout(root.clone(), input.clone(), &links, Platform::Unix).unwrap();
        assert!(
            plan.activation.steps.iter().any(
                |step| step.target == root.path.join("node_modules/parent/node_modules/shared")
            )
        );
        assert!(
            !plan
                .activation
                .steps
                .iter()
                .any(|step| step.target == root.path.join("node_modules/shared"))
        );
        input.root_dependencies.push(NamedDependency {
            name: "shared".parse().unwrap(),
            child: InstanceKey::from(&shared),
        });
        assert!(matches!(
            plan_workspace_layout(root.clone(), input.clone(), &links, Platform::Unix),
            Err(PlanError::ConflictingTarget(_))
        ));
        let mut invalid = links.clone();
        invalid.links[0].target = root.path.join("../outside");
        assert!(matches!(
            plan_workspace_layout(root, input, &invalid, Platform::Unix),
            Err(PlanError::PathOutsideManagedRoot(_))
        ));
    }
    #[test]
    fn cross_registry_aliases_have_distinct_storage_and_activation_sources() {
        let mut npm = instance("@s/foo", "1.0.0", PeerContext::default());
        npm.id.registry = "https://registry.npmjs.org".parse().unwrap();
        let mut jsr = npm.clone();
        jsr.id.registry = "https://jsr.io".parse().unwrap();
        jsr.tree = VerifiedTreeReference::new(
            &format!("sha256-{}", "b".repeat(64)),
            test_tree_root().join("jsr"),
        )
        .unwrap();
        let input = NamedLayoutInput {
            instances: vec![npm.clone(), jsr.clone()],
            root_dependencies: vec![
                NamedDependency {
                    name: "local".parse().unwrap(),
                    child: InstanceKey::from(&npm),
                },
                NamedDependency {
                    name: "@s/foo".parse().unwrap(),
                    child: InstanceKey::from(&jsr),
                },
            ],
            dependency_edges: vec![],
        };
        for platform in [Platform::Unix, Platform::Windows] {
            let plan = plan_named_layout(test_managed_root(), input.clone(), platform).unwrap();
            assert_eq!(plan.entries.len(), 2);
            assert_ne!(plan.entries[0].target, plan.entries[1].target);
            for (name, instance) in [("local", &npm), ("@s/foo", &jsr)] {
                let entry = plan
                    .entries
                    .iter()
                    .find(|entry| entry.instance == instance.id)
                    .unwrap();
                let step = plan
                    .activation
                    .steps
                    .iter()
                    .find(|step| step.target == test_project_root().join("node_modules").join(name))
                    .unwrap();
                assert_eq!(step.source, entry.target);
                assert_eq!(entry.source, instance.tree.root);
                assert!(plan.managed_root.contains(&entry.target));
            }
            let mut reversed = input.clone();
            reversed.instances.reverse();
            reversed.root_dependencies.reverse();
            assert_eq!(
                plan,
                plan_named_layout(test_managed_root(), reversed, platform).unwrap()
            );
        }
    }

    #[test]
    fn alias_names_control_shadowing_and_reused_actual_instances() {
        let app = instance("app", "1.0.0", PeerContext::default());
        let outer = instance("actual", "1.0.0", PeerContext::default());
        let inner = instance("actual", "2.0.0", PeerContext::default());
        let binding = |name: &str, instance: &PackageInstance| NamedDependency {
            name: name.parse().unwrap(),
            child: InstanceKey::from(instance),
        };
        let input = NamedLayoutInput {
            instances: vec![app.clone(), outer.clone(), inner.clone()],
            root_dependencies: vec![
                binding("app", &app),
                binding("local", &outer),
                binding("other", &outer),
            ],
            dependency_edges: vec![NamedDependencyEdge {
                parent: InstanceKey::from(&app),
                dependency: binding("local", &inner),
            }],
        };
        for platform in [Platform::Unix, Platform::Windows] {
            let plan = plan_named_layout(test_managed_root(), input.clone(), platform).unwrap();
            assert_eq!(plan.entries.len(), 3);
            assert_eq!(plan.activation.steps.len(), 4);
            let base = test_project_root().join("node_modules");
            assert!(plan.activation.steps.iter().any(|step| {
                step.target == base.join("app/node_modules/local")
                    && step
                        .source
                        .starts_with(test_project_root().join(".tapid/instances/actual/2.0.0"))
            }));
            let local = plan
                .activation
                .steps
                .iter()
                .find(|step| step.target == base.join("local"))
                .unwrap();
            let other = plan
                .activation
                .steps
                .iter()
                .find(|step| step.target == base.join("other"))
                .unwrap();
            assert_eq!(local.source, other.source);
            assert!(
                !plan
                    .activation
                    .steps
                    .iter()
                    .any(|step| step.target == base.join("actual"))
            );
        }
    }
    #[test]
    fn duplicate_activation_targets_are_rejected() {
        let root = test_managed_root();
        let plan = plan_materialization(
            root,
            MaterializationInput {
                instances: vec![
                    instance("dep", "1.0.0", PeerContext::default()),
                    instance("dep", "2.0.0", PeerContext::default()),
                ],
            },
        );
        assert!(matches!(plan, Err(PlanError::ConflictingTarget(_))));
    }
    #[test]
    fn peer_context_is_part_of_instance_target() {
        let mut peer = PeerContext::default();
        peer = peer.with("react".parse().unwrap(), "18.2.0".parse().unwrap());
        let default_plan = plan_materialization(
            test_managed_root(),
            MaterializationInput {
                instances: vec![instance("plugin", "1.0.0", PeerContext::default())],
            },
        )
        .unwrap();
        let peer_plan = plan_materialization(
            test_managed_root(),
            MaterializationInput {
                instances: vec![instance("plugin", "1.0.0", peer)],
            },
        )
        .unwrap();
        assert_ne!(default_plan.entries[0].target, peer_plan.entries[0].target);
    }
    #[test]
    fn hyphenated_platform_contexts_have_distinct_targets_and_lossless_order_keys() {
        let first_platform =
            PlatformContext::new(Some("linux-x"), Some("x86_64"), Some("gnu")).unwrap();
        let second_platform =
            PlatformContext::new(Some("linux"), Some("x-x86_64"), Some("gnu")).unwrap();
        assert_ne!(
            platform_sort_key(&first_platform),
            platform_sort_key(&second_platform)
        );
        let delimiter_platform =
            PlatformContext::new(Some("a;cpu=b"), Some("c"), Some("d")).unwrap();
        let escaped_delimiter_platform =
            PlatformContext::new(Some("a"), Some("b"), Some("c;cpu=d")).unwrap();
        assert_ne!(
            platform_sort_key(&delimiter_platform),
            platform_sort_key(&escaped_delimiter_platform)
        );

        let mut contexts = [second_platform.clone(), first_platform.clone()];
        contexts.sort_by_key(platform_sort_key);
        assert_eq!(contexts[0], first_platform);
        assert_eq!(contexts[1], second_platform);

        let mut first = instance("plugin-a", "1.0.0", PeerContext::default());
        first.platform_context = first_platform;
        let mut second = instance("plugin-b", "1.0.0", PeerContext::default());
        second.platform_context = second_platform;
        let p1 = plan_materialization(
            test_managed_root(),
            MaterializationInput {
                instances: vec![first.clone(), second.clone()],
            },
        )
        .unwrap();
        let p2 = plan_materialization(
            test_managed_root(),
            MaterializationInput {
                instances: vec![second, first],
            },
        )
        .unwrap();
        assert_ne!(p1.entries[0].target, p1.entries[1].target);
        assert_eq!(p1.entries, p2.entries);
        assert_eq!(p1.activation, p2.activation);
    }

    #[test]
    fn platform_field_boundaries_are_unambiguous_for_storage_and_sorting() {
        let first_platform = PlatformContext::new(Some("a;cpu=b"), Some("c"), Some("d")).unwrap();
        let second_platform = PlatformContext::new(Some("a"), Some("b;cpu=c"), Some("d")).unwrap();
        assert_ne!(
            platform_sort_key(&first_platform),
            platform_sort_key(&second_platform)
        );

        let mut first = instance("plugin", "1.0.0", PeerContext::default());
        first.platform_context = first_platform;
        let mut second = instance("plugin", "1.0.0", PeerContext::default());
        second.platform_context = second_platform;
        let plan = plan_layout(
            test_managed_root(),
            LayoutInput {
                instances: vec![first, second],
                root_dependencies: vec![],
                dependency_edges: vec![],
            },
            Platform::Unix,
        )
        .unwrap();
        assert_ne!(plan.entries[0].target, plan.entries[1].target);
    }

    #[test]
    fn ordering_is_deterministic() {
        let a = instance("z", "1.0.0", PeerContext::default());
        let b = instance("a", "1.0.0", PeerContext::default());
        let p1 = plan_materialization(
            test_managed_root(),
            MaterializationInput {
                instances: vec![a.clone(), b.clone()],
            },
        )
        .unwrap();
        let p2 = plan_materialization(
            test_managed_root(),
            MaterializationInput {
                instances: vec![b, a],
            },
        )
        .unwrap();
        assert_eq!(p1, p2);
    }
    #[test]
    fn scoped_package_materialization_preserves_name_segments() {
        let first = instance("@a/b_c", "1.0.0", PeerContext::default());
        let second = instance("@a_b/c", "1.0.0", PeerContext::default());
        let plan = plan_materialization(
            test_managed_root(),
            MaterializationInput {
                instances: vec![first, second],
            },
        )
        .unwrap();

        assert_ne!(plan.entries[0].target, plan.entries[1].target);
        let targets: Vec<_> = plan
            .activation
            .steps
            .iter()
            .map(|step| step.target.clone())
            .collect();
        assert!(
            targets.contains(
                &test_project_root()
                    .join("node_modules")
                    .join("@a")
                    .join("b_c")
            )
        );
        assert!(
            targets.contains(
                &test_project_root()
                    .join("node_modules")
                    .join("@a_b")
                    .join("c")
            )
        );
    }

    #[test]
    fn managed_paths_cannot_escape_root() {
        assert!(ManagedRoot::new("relative").is_err());
        let root = test_managed_root();
        assert!(root.contains(&test_project_root().join(".tapid").join("instances")));
        assert!(!root.contains(&test_project_root().join("..").join("else")));
    }
    #[test]
    fn root_edges_and_nested_edges_get_distinct_node_modules_targets() {
        let app = instance("app", "1.0.0", PeerContext::default());
        let dep_v1 = instance("dep", "1.0.0", PeerContext::default());
        let dep_v2 = instance("dep", "2.0.0", PeerContext::default());
        let input = LayoutInput {
            instances: vec![app.clone(), dep_v1.clone(), dep_v2.clone()],
            root_dependencies: vec![key(&app), key(&dep_v1)],
            dependency_edges: vec![DependencyEdge {
                parent: key(&app),
                child: key(&dep_v2),
            }],
        };
        let plan = plan_layout(test_managed_root(), input, Platform::Unix).unwrap();
        let targets: Vec<_> = plan
            .activation
            .steps
            .iter()
            .map(|step| step.target.clone())
            .collect();
        assert!(targets.iter().any(|p| {
            p == test_project_root()
                .join("node_modules")
                .join("dep")
                .as_path()
        }));
        assert!(targets.iter().any(|p| {
            p == test_project_root()
                .join("node_modules")
                .join("app")
                .join("node_modules")
                .join("dep")
                .as_path()
        }));
    }

    #[test]
    fn transitive_dependency_hoists_to_outermost_unshadowed_node_modules() {
        let root_package = instance("app", "1.0.0", PeerContext::default());
        let parent = instance("engine", "1.0.0", PeerContext::default());
        let native = instance("engine-darwin-arm64", "1.0.0", PeerContext::default());
        let input = LayoutInput {
            instances: vec![root_package.clone(), parent.clone(), native.clone()],
            root_dependencies: vec![key(&root_package)],
            dependency_edges: vec![
                DependencyEdge {
                    parent: key(&root_package),
                    child: key(&parent),
                },
                DependencyEdge {
                    parent: key(&parent),
                    child: key(&native),
                },
            ],
        };

        let plan = plan_layout(test_managed_root(), input, Platform::Unix).unwrap();

        assert!(plan.activation.steps.iter().any(|step| {
            step.target
                == test_project_root()
                    .join("node_modules")
                    .join("engine-darwin-arm64")
        }));
    }

    #[test]
    fn multi_level_dependency_edges_are_processed_after_their_parents() {
        let root_package = instance("x", "1.0.0", PeerContext::default());
        let middle = instance("m", "1.0.0", PeerContext::default());
        let leaf = instance("n", "1.0.0", PeerContext::default());
        let input = LayoutInput {
            instances: vec![root_package.clone(), middle.clone(), leaf.clone()],
            root_dependencies: vec![key(&root_package)],
            dependency_edges: vec![
                DependencyEdge {
                    parent: key(&middle),
                    child: key(&leaf),
                },
                DependencyEdge {
                    parent: key(&root_package),
                    child: key(&middle),
                },
            ],
        };

        let plan = plan_layout(test_managed_root(), input, Platform::Unix).unwrap();

        assert!(
            plan.activation
                .steps
                .iter()
                .any(|step| { step.target == test_project_root().join("node_modules").join("n") })
        );
    }

    #[test]
    fn reused_instance_materializes_transitive_children_at_every_parent_location() {
        let first_parent = instance("first", "1.0.0", PeerContext::default());
        let second_parent = instance("second", "1.0.0", PeerContext::default());
        let shared = instance("debug", "4.4.3", PeerContext::default());
        let leaf = instance("ms", "2.1.3", PeerContext::default());
        let input = LayoutInput {
            instances: vec![
                first_parent.clone(),
                second_parent.clone(),
                shared.clone(),
                leaf.clone(),
            ],
            root_dependencies: vec![key(&first_parent), key(&second_parent)],
            dependency_edges: vec![
                DependencyEdge {
                    parent: key(&first_parent),
                    child: key(&shared),
                },
                DependencyEdge {
                    parent: key(&second_parent),
                    child: key(&shared),
                },
                DependencyEdge {
                    parent: key(&shared),
                    child: key(&leaf),
                },
            ],
        };

        let plan = plan_layout(test_managed_root(), input, Platform::Unix).unwrap();
        let targets: Vec<_> = plan
            .activation
            .steps
            .iter()
            .map(|step| step.target.clone())
            .collect();

        assert!(targets.contains(&test_project_root().join("node_modules").join("debug")));
        assert!(targets.contains(&test_project_root().join("node_modules").join("ms")));
    }

    #[test]
    fn nearest_same_name_shadow_blocks_outer_resolution() {
        let app = instance("app", "1.0.0", PeerContext::default());
        let bridge = instance("bridge", "1.0.0", PeerContext::default());
        let root_bridge = instance("bridge", "2.0.0", PeerContext::default());
        let outer_dep = instance("dep", "1.0.0", PeerContext::default());
        let shadowing_dep = instance("dep", "2.0.0", PeerContext::default());
        let input = LayoutInput {
            instances: vec![
                app.clone(),
                bridge.clone(),
                root_bridge.clone(),
                outer_dep.clone(),
                shadowing_dep.clone(),
            ],
            root_dependencies: vec![key(&app), key(&outer_dep), key(&root_bridge)],
            dependency_edges: vec![
                DependencyEdge {
                    parent: key(&app),
                    child: key(&bridge),
                },
                DependencyEdge {
                    parent: key(&app),
                    child: key(&shadowing_dep),
                },
                DependencyEdge {
                    parent: key(&bridge),
                    child: key(&outer_dep),
                },
            ],
        };

        let plan = plan_layout(test_managed_root(), input, Platform::Unix).unwrap();
        let nested_target = test_project_root()
            .join("node_modules")
            .join("app")
            .join("node_modules")
            .join("bridge")
            .join("node_modules")
            .join("dep");

        let outer_source = plan
            .entries
            .iter()
            .find(|entry| entry.instance == outer_dep.id)
            .expect("outer dependency storage")
            .target
            .clone();
        assert!(
            plan.activation
                .steps
                .iter()
                .any(|step| { step.target == nested_target && step.source == outer_source })
        );
    }

    /// Asserts that every placed package finds the exact instance of each dependency.
    fn assert_every_dependency_resolves(plan: &MaterializationPlan, edges: &[DependencyEdge]) {
        let storage = |id: &PackageInstanceId| {
            &plan
                .entries
                .iter()
                .find(|entry| &entry.instance == id)
                .unwrap()
                .target
        };
        let placed = plan
            .activation
            .steps
            .iter()
            .map(|step| (step.target.clone(), step.source.clone()))
            .collect::<std::collections::BTreeMap<_, _>>();
        for (target, source) in &placed {
            for edge in edges
                .iter()
                .filter(|edge| storage(&edge.parent.id) == source)
            {
                let name = edge.child.id.name.as_str();
                let found = target
                    .ancestors()
                    .find_map(|directory| placed.get(&directory.join("node_modules").join(name)));
                assert_eq!(
                    found,
                    Some(storage(&edge.child.id)),
                    "{} at {} needs {}",
                    edge.parent.id,
                    target.display(),
                    edge.child.id
                );
            }
        }
    }

    #[test]
    fn hoisting_does_not_shadow_a_version_that_a_package_already_uses() {
        // Seen with @fastify/ajv-compiler, which needs fast-uri 4 while its ajv needs 3.
        let compiler = instance("compiler", "4.0.0", PeerContext::default());
        let ajv = instance("ajv", "8.0.0", PeerContext::default());
        let old_ajv = instance("ajv", "6.0.0", PeerContext::default());
        let uri = instance("fast-uri", "4.0.0", PeerContext::default());
        let old_uri = instance("fast-uri", "3.0.0", PeerContext::default());
        let edges = [(&compiler, &ajv), (&compiler, &uri), (&ajv, &old_uri)]
            .map(|(parent, child)| DependencyEdge {
                parent: key(parent),
                child: key(child),
            })
            .to_vec();
        let input = LayoutInput {
            root_dependencies: vec![key(&compiler), key(&old_ajv), key(&uri)],
            instances: vec![compiler, ajv, old_ajv, uri, old_uri],
            dependency_edges: edges.clone(),
        };

        let plan = plan_layout(test_managed_root(), input, Platform::Unix).unwrap();
        assert_every_dependency_resolves(&plan, &edges);
    }

    proptest::proptest! {
        // Edges only lead to later packages, so every generated graph is acyclic.
        #[test]
        fn every_dependency_resolves_to_its_exact_instance(
            choices in proptest::collection::vec(0usize..4, 36),
            roots in proptest::collection::vec(0usize..4, 4),
        ) {
            let versions = ["1.0.0", "2.0.0", "3.0.0"];
            let names = ["a", "b", "c", "d"];
            let instances = (0..12)
                .map(|index| instance(names[index / 3], versions[index % 3], PeerContext::default()))
                .collect::<Vec<_>>();
            // Nine packages have later names; each picks at most one version per later name.
            let mut edges = Vec::new();
            for parent in 0..9 {
                for name in parent / 3 + 1..4 {
                    let choice = choices[parent * 4 + name];
                    if choice < 3 {
                        edges.push(DependencyEdge {
                            parent: key(&instances[parent]),
                            child: key(&instances[name * 3 + choice]),
                        });
                    }
                }
            }
            let mut root_dependencies = (0..4)
                .filter(|name| roots[*name] < 3)
                .map(|name| key(&instances[name * 3 + roots[name]]))
                .collect::<Vec<_>>();
            root_dependencies.sort();
            // Unreachable parents are rejected, so keep only edges below the roots.
            let mut reached = root_dependencies.clone();
            let mut index = 0;
            while index < reached.len() {
                let parent = reached[index].clone();
                for edge in edges.iter().filter(|edge| edge.parent == parent) {
                    if !reached.contains(&edge.child) {
                        reached.push(edge.child.clone());
                    }
                }
                index += 1;
            }
            edges.retain(|edge| reached.contains(&edge.parent));
            let plan = plan_layout(
                test_managed_root(),
                LayoutInput { instances, root_dependencies, dependency_edges: edges.clone() },
                Platform::Unix,
            )
            .unwrap();
            assert_every_dependency_resolves(&plan, &edges);
        }
    }

    #[test]
    fn aliased_root_cycle_preserves_dependencies_at_the_returning_placement() {
        let a = instance("a", "1.0.0", PeerContext::default());
        let b1 = instance("b", "1.0.0", PeerContext::default());
        let b2 = instance("b", "2.0.0", PeerContext::default());
        let binding = |name: &str, package: &PackageInstance| NamedDependency {
            name: name.parse().unwrap(),
            child: key(package),
        };
        let input = NamedLayoutInput {
            instances: vec![a.clone(), b1.clone(), b2.clone()],
            root_dependencies: vec![binding("app", &a), binding("b", &b2)],
            dependency_edges: vec![
                NamedDependencyEdge {
                    parent: key(&a),
                    dependency: binding("b", &b1),
                },
                NamedDependencyEdge {
                    parent: key(&b1),
                    dependency: binding("a", &a),
                },
            ],
        };
        for platform in [Platform::Unix, Platform::Windows] {
            let plan = plan_named_layout(test_managed_root(), input.clone(), platform).unwrap();
            let b_storage = &plan
                .entries
                .iter()
                .find(|entry| entry.instance == b1.id)
                .unwrap()
                .target;
            for path in ["app/node_modules/b", "a/node_modules/b"] {
                assert!(
                    plan.activation.steps.iter().any(|step| step.target
                        == test_project_root().join("node_modules").join(path)
                        && &step.source == b_storage),
                    "missing locked b@1 placement at {path}"
                );
            }
            assert_eq!(plan.activation.steps.len(), 5);
            let mut reversed = input.clone();
            reversed.instances.reverse();
            reversed.root_dependencies.reverse();
            reversed.dependency_edges.reverse();
            assert_eq!(
                plan,
                plan_named_layout(test_managed_root(), reversed, platform).unwrap()
            );
        }
    }

    #[test]
    fn same_name_version_cycle_rejects_unbounded_shadowing() {
        let first = instance("cycle", "1.0.0", PeerContext::default());
        let shadow = instance("cycle", "2.0.0", PeerContext::default());
        let input = LayoutInput {
            instances: vec![first.clone(), shadow.clone()],
            root_dependencies: vec![key(&first)],
            dependency_edges: vec![
                DependencyEdge {
                    parent: key(&first),
                    child: key(&shadow),
                },
                DependencyEdge {
                    parent: key(&shadow),
                    child: key(&first),
                },
            ],
        };

        assert!(matches!(
            plan_layout(test_managed_root(), input, Platform::Unix),
            Err(PlanError::ConflictingTarget(_))
        ));
    }

    #[test]
    fn permuted_layout_inputs_are_deterministic_under_same_name_shadowing() {
        let app = instance("app", "1.0.0", PeerContext::default());
        let bridge = instance("bridge", "1.0.0", PeerContext::default());
        let root_bridge = instance("bridge", "2.0.0", PeerContext::default());
        let outer_dep = instance("dep", "1.0.0", PeerContext::default());
        let shadowing_dep = instance("dep", "2.0.0", PeerContext::default());
        let instances = vec![
            app.clone(),
            bridge.clone(),
            root_bridge.clone(),
            outer_dep.clone(),
            shadowing_dep.clone(),
        ];
        let roots = vec![key(&app), key(&outer_dep), key(&root_bridge)];
        let edges = vec![
            DependencyEdge {
                parent: key(&app),
                child: key(&bridge),
            },
            DependencyEdge {
                parent: key(&app),
                child: key(&shadowing_dep),
            },
            DependencyEdge {
                parent: key(&bridge),
                child: key(&outer_dep),
            },
        ];
        let mut permuted_instances = instances.clone();
        permuted_instances.reverse();
        let mut permuted_roots = roots.clone();
        permuted_roots.reverse();
        let mut permuted_edges = edges.clone();
        permuted_edges.reverse();

        let expected = plan_layout(
            test_managed_root(),
            LayoutInput {
                instances,
                root_dependencies: roots,
                dependency_edges: edges,
            },
            Platform::Unix,
        )
        .unwrap();
        let actual = plan_layout(
            test_managed_root(),
            LayoutInput {
                instances: permuted_instances,
                root_dependencies: permuted_roots,
                dependency_edges: permuted_edges,
            },
            Platform::Unix,
        )
        .unwrap();
        let nested_target = test_project_root()
            .join("node_modules")
            .join("app")
            .join("node_modules")
            .join("bridge")
            .join("node_modules")
            .join("dep");

        assert_eq!(actual, expected);
        assert!(
            actual
                .activation
                .steps
                .iter()
                .any(|step| step.target == nested_target)
        );
    }

    #[test]
    fn unplaceable_dependency_cycle_uses_the_existing_unknown_parent_error() {
        let first = instance("x", "1.0.0", PeerContext::default());
        let second = instance("m", "1.0.0", PeerContext::default());
        let input = LayoutInput {
            instances: vec![first.clone(), second.clone()],
            root_dependencies: vec![],
            dependency_edges: vec![
                DependencyEdge {
                    parent: key(&first),
                    child: key(&second),
                },
                DependencyEdge {
                    parent: key(&second),
                    child: key(&first),
                },
            ],
        };

        assert!(matches!(
            plan_layout(test_managed_root(), input, Platform::Unix),
            Err(PlanError::UnknownParent(_))
        ));
    }

    #[test]
    fn conflicting_edges_are_rejected_instead_of_overwriting_a_target() {
        let app = instance("app", "1.0.0", PeerContext::default());
        let first = instance("dep", "1.0.0", PeerContext::default());
        let second = instance("dep", "2.0.0", PeerContext::default());
        let input = LayoutInput {
            instances: vec![app.clone(), first.clone(), second.clone()],
            root_dependencies: vec![key(&app), key(&first), key(&second)],
            dependency_edges: vec![],
        };
        assert!(matches!(
            plan_layout(test_managed_root(), input, Platform::Unix),
            Err(PlanError::ConflictingTarget(_))
        ));
    }

    #[test]
    fn platform_strategy_is_explicit_and_other_platforms_are_unsupported() {
        let app = instance("app", "1.0.0", PeerContext::default());
        let input = LayoutInput {
            instances: vec![app.clone()],
            root_dependencies: vec![key(&app)],
            dependency_edges: vec![],
        };
        let windows = plan_layout(test_managed_root(), input.clone(), Platform::Windows).unwrap();
        assert_eq!(windows.activation.steps[0].kind, LinkKind::Junction);
        assert!(matches!(
            plan_layout(test_managed_root(), input, Platform::Other),
            Err(PlanError::UnsupportedPlatform(Platform::Other))
        ));
    }

    fn key(package: &PackageInstance) -> InstanceKey {
        InstanceKey {
            id: package.id.clone(),
            peer_context: package.peer_context.clone(),
            platform_context: package.platform_context.clone(),
        }
    }
}
