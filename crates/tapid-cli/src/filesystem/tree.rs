use std::{
    collections::BTreeMap,
    fs, io,
    path::{Path, PathBuf},
};
use tapid_linker::{ManagedRoot, PackageInstance};

#[cfg(test)]
thread_local! {
    static BYTE_COPY_COUNT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static CLONE_CALL_COUNT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

fn materialization_progress_checkpoint(completed: usize, total: usize) -> bool {
    total > 0 && completed < total && (completed == 1 || completed.is_multiple_of(50))
}

fn complete_materialization_step<T, E>(
    completed: usize,
    total: usize,
    action: impl FnOnce() -> Result<T, E>,
    report: impl FnOnce(usize, usize),
) -> Result<T, E> {
    let value = action()?;
    if materialization_progress_checkpoint(completed, total) {
        report(completed, total);
    }
    Ok(value)
}

fn report_materialization_completion(total: usize, report: impl FnOnce(usize, usize)) {
    if total > 0 {
        report(total, total);
    }
}

#[cfg(test)]
pub(crate) fn materialize_stage(
    stage: &Path,
    plan: &tapid_linker::MaterializationPlan,
    instances: &[PackageInstance],
    trees: &BTreeMap<String, PathBuf>,
    sources_are_verified_snapshots: bool,
) -> Result<(), String> {
    materialize_stage_with_workspace_links(
        stage,
        plan,
        instances,
        trees,
        sources_are_verified_snapshots,
        &tapid_linker::WorkspaceLinkPlan::default(),
        stage.parent().unwrap(),
        |_, _| {},
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn materialize_stage_with_workspace_links(
    stage: &Path,
    plan: &tapid_linker::MaterializationPlan,
    instances: &[PackageInstance],
    trees: &BTreeMap<String, PathBuf>,
    sources_are_verified_snapshots: bool,
    workspace_links: &tapid_linker::WorkspaceLinkPlan,
    workspace_root: &Path,
    mut progress: impl FnMut(usize, usize),
) -> Result<(), String> {
    fs::create_dir_all(stage.join("node_modules")).map_err(|e| e.to_string())?;
    let mut by_source = BTreeMap::new();
    let sources = trees.values().collect::<std::collections::BTreeSet<_>>();
    let mut digests = BTreeMap::new();
    for instance in instances {
        if let Some(previous) = digests.insert(&instance.tree.root, instance.tree.digest.as_str())
            && previous != instance.tree.digest.as_str()
        {
            return Err("conflicting tree replay digest mapping".to_owned());
        }
    }
    let mut verified_sources = BTreeMap::new();
    for entry in &plan.entries {
        let tree = sources
            .get(&entry.source)
            .ok_or_else(|| "tree replay mapping lost".to_owned())?;
        let expected = *digests
            .get(tree)
            .ok_or_else(|| "tree replay digest mapping lost".to_owned())?;
        if verified_sources
            .insert((*tree).clone(), expected.to_owned())
            .is_none()
            && !sources_are_verified_snapshots
        {
            let actual = tapid_archive::canonical_tree_digest(tree).map_err(|e| e.to_string())?;
            if actual != expected {
                return Err(format!(
                    "tree changed during replay: expected {expected}, got {actual}"
                ));
            }
        }
        by_source.insert(entry.target.clone(), (*tree).clone());
    }
    let materialization_total = plan.activation.steps.len();
    for (index, step) in plan.activation.steps.iter().enumerate() {
        let source = by_source
            .get(&step.source)
            .ok_or_else(|| "activation source missing".to_owned())?;
        let target = stage.join(
            step.target
                .strip_prefix(&plan.managed_root.path)
                .map_err(|_| "invalid activation target")?,
        );
        complete_materialization_step(
            index + 1,
            materialization_total,
            || copy_tree(source, &target),
            &mut progress,
        )?;
    }
    for (tree, expected) in verified_sources {
        let after = tapid_archive::canonical_tree_digest(&tree).map_err(|e| e.to_string())?;
        if after != expected {
            return Err(format!(
                "tree changed while replaying: expected {expected}, got {after}"
            ));
        }
    }
    materialize_package_shims(stage, plan, workspace_links, workspace_root)?;
    materialize_workspace_links(stage, workspace_links, workspace_root)?;
    report_materialization_completion(materialization_total, progress);
    Ok(())
}

fn materialize_workspace_links(
    stage: &Path,
    links: &tapid_linker::WorkspaceLinkPlan,
    workspace_root: &Path,
) -> Result<(), String> {
    for link in &links.links {
        let source = fs::canonicalize(&link.source).map_err(|error| {
            format!(
                "cannot resolve workspace source {}: {error}",
                link.source.display()
            )
        })?;
        if !source.starts_with(workspace_root)
            || source == workspace_root
            || !source.join("package.json").is_file()
        {
            return Err(format!(
                "workspace source is not a contained package directory: {}",
                source.display()
            ));
        }
        create_folder_link(stage, &link.name, &source)?;
    }
    for link in &links.folders {
        create_folder_link(stage, &link.name, &unchanged_folder(link)?)?;
    }
    Ok(())
}

/// The declared folder, if it is still the one that was planned. It may not exist.
fn unchanged_folder(link: &tapid_linker::FolderLink) -> Result<PathBuf, String> {
    match fs::canonicalize(&link.source) {
        Ok(source) if source == link.source && source.is_dir() => Ok(source),
        Err(error)
            if error.kind() == std::io::ErrorKind::NotFound
                && fs::symlink_metadata(&link.source).is_err() =>
        {
            Ok(link.source.clone())
        }
        _ => Err(format!(
            "the folder of dependency '{}' changed during the install: {}",
            link.name,
            link.source.display()
        )),
    }
}

/// Where `node_modules` will be once the stage is activated, for relative link targets.
#[cfg(unix)]
fn final_link_parent(stage: &Path, name: &tapid_core::PackageName) -> Result<PathBuf, String> {
    Ok(stage
        .parent()
        .ok_or("stage has no project root")?
        .join("node_modules")
        .join(name.as_str().split('/').collect::<PathBuf>())
        .parent()
        .ok_or("workspace link target has no parent")?
        .to_path_buf())
}

fn create_folder_link(
    stage: &Path,
    name: &tapid_core::PackageName,
    source: &Path,
) -> Result<(), String> {
    let target = stage
        .join("node_modules")
        .join(name.as_str().split('/').collect::<PathBuf>());
    if !target.starts_with(stage) {
        return Err(format!(
            "workspace link target escapes stage: {}",
            target.display()
        ));
    }
    let parent = target
        .parent()
        .ok_or("workspace link target has no parent")?;
    fs::create_dir_all(parent).map_err(|error| error.to_string())?;
    #[cfg(unix)]
    return std::os::unix::fs::symlink(
        relative_path(&final_link_parent(stage, name)?, source),
        &target,
    )
    .map_err(|error| format!("cannot create workspace link: {error}"));
    #[cfg(windows)]
    return std::os::windows::fs::symlink_dir(source, &target)
        .map_err(|error| format!("cannot create workspace link: {error}"));
    #[cfg(not(any(unix, windows)))]
    Err("workspace package links are unsupported on this platform".to_owned())
}

/// Compares paths as written. Reading a link gives `C:\folder` for `\\?\C:\folder`, and
/// a folder that does not exist yet cannot be resolved to compare it.
#[cfg(windows)]
fn same_windows_path(left: &Path, right: &Path) -> bool {
    use std::path::{Component, Prefix};
    let split = |path: &Path| {
        let mut components = path.components();
        let Some(Component::Prefix(prefix)) = components.next() else {
            return None;
        };
        let volume = match prefix.kind() {
            Prefix::Disk(disk) | Prefix::VerbatimDisk(disk) => {
                (vec![disk.to_ascii_uppercase()], Default::default())
            }
            Prefix::UNC(server, share) | Prefix::VerbatimUNC(server, share) => {
                (server.as_encoded_bytes().to_vec(), share.to_owned())
            }
            _ => return None,
        };
        Some((volume, components.as_path().to_owned()))
    };
    left == right || split(left).is_some_and(|left| Some(left) == split(right))
}

/// Rejects a staged link that no longer points to `source`.
fn validate_folder_link(
    stage: &Path,
    name: &tapid_core::PackageName,
    source: &Path,
) -> Result<(), String> {
    let target = stage
        .join("node_modules")
        .join(name.as_str().split('/').collect::<PathBuf>());
    if !target.starts_with(stage) {
        return Err(format!(
            "workspace link target escapes staging: {}",
            target.display()
        ));
    }
    let target_meta = fs::symlink_metadata(&target)
        .map_err(|error| format!("cannot inspect staged workspace link: {error}"))?;
    if !target_meta.file_type().is_symlink() {
        return Err(format!(
            "staged workspace link was replaced before activation: {}",
            target.display()
        ));
    }
    let raw_target = fs::read_link(&target)
        .map_err(|error| format!("cannot read staged workspace link: {error}"))?;
    #[cfg(unix)]
    let resolves_to_source = raw_target == relative_path(&final_link_parent(stage, name)?, source);
    #[cfg(windows)]
    let resolves_to_source = same_windows_path(&raw_target, source)
        || fs::canonicalize(&raw_target).is_ok_and(|resolved_target| resolved_target == source);
    #[cfg(not(any(unix, windows)))]
    let resolves_to_source = false;
    if !resolves_to_source {
        return Err(format!(
            "workspace link target changed before activation: {}",
            target.display()
        ));
    }
    Ok(())
}

pub(crate) fn validate_workspace_links(
    project_root: &Path,
    stage: &Path,
    links: &tapid_linker::WorkspaceLinkPlan,
) -> Result<(), String> {
    let project_root = fs::canonicalize(project_root)
        .map_err(|error| format!("cannot resolve workspace project root: {error}"))?;
    #[cfg(unix)]
    let stage_root = fs::canonicalize(stage)
        .map_err(|error| format!("cannot resolve workspace staging root: {error}"))?;
    let mut workspace_roots = Vec::with_capacity(links.links.len());
    for link in &links.links {
        let source = fs::canonicalize(&link.source).map_err(|error| {
            format!(
                "cannot revalidate workspace source {}: {error}",
                link.source.display()
            )
        })?;
        if source == project_root || !source.starts_with(&project_root) {
            return Err(format!(
                "workspace source escaped the project before activation: {}",
                source.display()
            ));
        }
        let manifest = source.join("package.json");
        let metadata = fs::symlink_metadata(&manifest)
            .map_err(|error| format!("cannot inspect workspace manifest: {error}"))?;
        if !metadata.is_file() || metadata.file_type().is_symlink() {
            return Err(format!(
                "workspace manifest changed before activation: {}",
                manifest.display()
            ));
        }
        validate_folder_link(stage, &link.name, &source)?;
        workspace_roots.push((&link.name, source));
    }
    for link in &links.folders {
        let source = unchanged_folder(link)?;
        validate_folder_link(stage, &link.name, &source)?;
        workspace_roots.push((&link.name, source));
    }

    #[cfg(unix)]
    {
        let bin_dir = stage.join("node_modules/.bin");
        if let Ok(entries) = fs::read_dir(&bin_dir) {
            for entry in entries {
                let entry = entry.map_err(|error| error.to_string())?;
                let path = entry.path();
                let metadata = fs::symlink_metadata(&path).map_err(|error| error.to_string())?;
                if metadata.file_type().is_symlink() {
                    let raw_target = fs::read_link(&path).map_err(|error| {
                        format!(
                            "cannot inspect staged executable shim {}: {error}",
                            path.display()
                        )
                    })?;
                    let staged_bin_dir = stage_root.join("node_modules/.bin");
                    let staged_target = normalize_absolute_path(&staged_bin_dir.join(raw_target))?;
                    let workspace_target = workspace_roots.iter().find_map(|(name, source)| {
                        let package_root = stage_root
                            .join("node_modules")
                            .join(name.as_str().split('/').collect::<PathBuf>());
                        staged_target
                            .strip_prefix(&package_root)
                            .ok()
                            .map(|suffix| (source, suffix.to_path_buf()))
                    });
                    if let Some((source, suffix)) = workspace_target {
                        let source_target = source.join(suffix);
                        let source_target_meta =
                            fs::symlink_metadata(&source_target).map_err(|error| {
                                format!(
                                    "cannot inspect workspace executable target {}: {error}",
                                    source_target.display()
                                )
                            })?;
                        let resolved = fs::canonicalize(&source_target).map_err(|error| {
                            format!(
                                "cannot resolve workspace executable target {}: {error}",
                                source_target.display()
                            )
                        })?;
                        if !source_target_meta.is_file()
                            || source_target_meta.file_type().is_symlink()
                            || !resolved.starts_with(source)
                        {
                            return Err(format!(
                                "workspace executable shim escapes its member: {}",
                                path.display()
                            ));
                        }
                    } else if staged_target.starts_with(&stage_root) {
                        let resolved = fs::canonicalize(&staged_target).map_err(|error| {
                            format!(
                                "cannot resolve staged executable shim {}: {error}",
                                path.display()
                            )
                        })?;
                        if !resolved.starts_with(&stage_root) {
                            return Err(format!(
                                "staged executable shim escapes package roots: {}",
                                path.display()
                            ));
                        }
                    } else {
                        return Err(format!(
                            "staged executable shim escapes package roots: {}",
                            path.display()
                        ));
                    }
                }
            }
        }
    }
    Ok(())
}

#[cfg(unix)]
fn normalize_absolute_path(path: &Path) -> Result<PathBuf, String> {
    use std::path::Component;

    if !path.is_absolute() {
        return Err("workspace shim target is not absolute after joining".to_owned());
    }
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Prefix(prefix) => normalized.push(prefix.as_os_str()),
            Component::RootDir => normalized.push(component.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if !normalized.pop() {
                    return Err("workspace shim target escapes its filesystem root".to_owned());
                }
            }
            Component::Normal(part) => normalized.push(part),
        }
    }
    Ok(normalized)
}

fn package_root_for_shims(package_dir: &Path) -> PathBuf {
    let nested = package_dir.join("package");
    if !package_dir.join("package.json").is_file() && nested.join("package.json").is_file() {
        nested
    } else {
        package_dir.to_path_buf()
    }
}

pub(crate) fn powershell_single_quoted(value: &str) -> String {
    value.replace('\'', "\'\'")
}

pub(crate) fn cmd_batch_path(value: &str) -> String {
    value.replace('%', "%%")
}

pub(crate) fn cmd_shim_contents(
    parent: &Path,
    source: &Path,
    interpreter: tapid_linker::ShimInterpreter,
) -> String {
    let interpreter = if interpreter == tapid_linker::ShimInterpreter::Node {
        "node "
    } else {
        ""
    };
    format!(
        "@echo off\r\n@setlocal DisableDelayedExpansion\r\n{interpreter}\"%~dp0{}\" %*\r\n",
        cmd_batch_path(&relative_path(parent, source).display().to_string())
    )
}

pub(crate) fn powershell_shim_contents(
    parent: &Path,
    source: &Path,
    interpreter: tapid_linker::ShimInterpreter,
) -> String {
    let interpreter = if interpreter == tapid_linker::ShimInterpreter::Node {
        "node "
    } else {
        ""
    };
    format!(
        "& {interpreter}(Join-Path $PSScriptRoot '{}') $args\r\nexit $LASTEXITCODE\r\n",
        powershell_single_quoted(&relative_path(parent, source).display().to_string())
    )
}

fn materialize_package_shims(
    stage: &Path,
    plan: &tapid_linker::MaterializationPlan,
    workspace_links: &tapid_linker::WorkspaceLinkPlan,
    workspace_root: &Path,
) -> Result<(), String> {
    let managed = ManagedRoot::new(stage.join("node_modules")).map_err(|e| e.to_string())?;
    let mut packages = Vec::new();
    for step in &plan.activation.steps {
        let package_dir = stage.join("node_modules").join(
            step.target
                .strip_prefix(plan.managed_root.path.join("node_modules"))
                .map_err(|_| "invalid package activation target")?,
        );
        let package_root = package_root_for_shims(&package_dir);
        let package_json = fs::read_to_string(package_root.join("package.json"))
            .map_err(|e| format!("cannot read installed package manifest: {e}"))?;
        let parent = package_dir
            .parent()
            .ok_or_else(|| "installed package has no node_modules parent".to_owned())?;
        let bin_dir = if parent
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.starts_with('@'))
        {
            parent
                .parent()
                .ok_or_else(|| "scoped package has no node_modules parent".to_owned())?
        } else {
            parent
        };
        packages.push(tapid_linker::ShimPackage {
            tree_root: package_root,
            package_json,
            bin_dir: bin_dir.to_path_buf(),
            direct: step.direct,
        });
    }
    let mut workspace_packages = Vec::new();
    let mut workspace_link_roots = Vec::new();
    for link in &workspace_links.links {
        let source = fs::canonicalize(&link.source).map_err(|error| {
            format!(
                "cannot resolve workspace source {}: {error}",
                link.source.display()
            )
        })?;
        if !source.starts_with(workspace_root)
            || source == workspace_root
            || !source.join("package.json").is_file()
        {
            return Err(format!(
                "workspace source is not a contained package directory: {}",
                source.display()
            ));
        }
        let package_json = fs::read_to_string(source.join("package.json"))
            .map_err(|error| format!("cannot read workspace package manifest: {error}"))?;
        let link_root = stage
            .join("node_modules")
            .join(link.name.as_str().split('/').collect::<PathBuf>());
        workspace_link_roots.push(link_root.clone());
        workspace_packages.push(tapid_linker::WorkspaceShimPackage {
            tree_root: source,
            linked_folder: false,
            package_json,
            link_root,
            bin_dir: stage.join("node_modules"),
        });
    }
    for link in &workspace_links.folders {
        let source = unchanged_folder(link)?;
        let manifest = source.join("package.json");
        if !manifest.is_file() {
            continue;
        }
        let package_json = fs::read_to_string(&manifest)
            .map_err(|error| format!("cannot read {}: {error}", manifest.display()))?;
        let link_root = stage
            .join("node_modules")
            .join(link.name.as_str().split('/').collect::<PathBuf>());
        workspace_link_roots.push(link_root.clone());
        workspace_packages.push(tapid_linker::WorkspaceShimPackage {
            tree_root: source,
            linked_folder: true,
            package_json,
            link_root,
            bin_dir: stage.join("node_modules"),
        });
    }
    let shims = tapid_linker::plan_shims_with_workspace_packages(
        managed,
        packages,
        workspace_root,
        workspace_packages,
        crate::application::replay::current_platform(),
    )
    .map_err(|e| e.to_string())?;
    for entry in shims.entries {
        let parent = entry
            .target
            .parent()
            .ok_or_else(|| "shim target has no parent".to_owned())?;
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        match entry.strategy {
            tapid_linker::ShimStrategy::UnixSymlink => {
                #[cfg(unix)]
                {
                    let workspace_source = workspace_link_roots
                        .iter()
                        .any(|root| entry.source.starts_with(root));
                    if !workspace_source {
                        make_unix_bin_executable(&entry.source)?;
                    }
                    std::os::unix::fs::symlink(relative_path(parent, &entry.source), &entry.target)
                        .map_err(|e| format!("cannot materialize package bin shim: {e}"))?;
                }
                #[cfg(not(unix))]
                return Err("package bin shims are unsupported on this platform".into());
            }
            tapid_linker::ShimStrategy::WindowsCmdAndPowerShell => {
                let cmd = entry.target.with_extension("cmd");
                let ps1 = entry.target.with_extension("ps1");
                fs::write(
                    cmd,
                    cmd_shim_contents(parent, &entry.source, entry.interpreter),
                )
                .map_err(|e| e.to_string())?;
                fs::write(
                    ps1,
                    powershell_shim_contents(parent, &entry.source, entry.interpreter),
                )
                .map_err(|e| e.to_string())?;
            }
        }
    }
    Ok(())
}

#[cfg(unix)]
fn make_unix_bin_executable(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|error| format!("cannot open package bin target: {error}"))?;
    let metadata = file
        .metadata()
        .map_err(|error| format!("cannot inspect package bin target: {error}"))?;
    if !metadata.file_type().is_file() {
        return Err("package bin target must be a regular file".into());
    }
    let mode = metadata.permissions().mode();
    file.set_permissions(fs::Permissions::from_mode(mode | 0o111))
        .map_err(|error| format!("cannot make package bin target executable: {error}"))
}

fn relative_path(from: &Path, to: &Path) -> PathBuf {
    let from_components: Vec<_> = from.components().collect();
    let to_components: Vec<_> = to.components().collect();
    let common = from_components
        .iter()
        .zip(&to_components)
        .take_while(|(a, b)| a == b)
        .count();
    let mut result = PathBuf::new();
    for _ in common..from_components.len() {
        result.push("..");
    }
    for component in &to_components[common..] {
        result.push(component.as_os_str());
    }
    result
}

fn copy_tree(source: &Path, target: &Path) -> Result<(), String> {
    let source_meta = fs::symlink_metadata(source).map_err(|e| e.to_string())?;
    if !source_meta.is_dir() {
        return Err("store tree root is not a directory".into());
    }
    let root = package_content_root(source)?;
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    if clone_directory_tree(&root, target)? {
        let metadata = target.join(".tapid-executable-modes");
        match fs::symlink_metadata(&metadata) {
            Ok(file) if file.file_type().is_file() => {
                fs::remove_file(metadata).map_err(|error| error.to_string())?;
            }
            Ok(_) => return Err("internal executable metadata is not a regular file".into()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.to_string()),
        }
        return Ok(());
    }
    copy_tree_contents(&root, target)
}

/// Selects the package content root without trusting an npm wrapper name.
///
/// Direct manifests take precedence. Wrapped archives must expose exactly one
/// top-level directory with a regular `package.json`, keeping ambiguous layouts
/// fail-closed before project activation.
pub(crate) fn package_content_root(source: &Path) -> Result<PathBuf, String> {
    let direct_manifest = source.join("package.json");
    match fs::symlink_metadata(&direct_manifest) {
        Ok(meta) if meta.is_file() && !meta.file_type().is_symlink() => {
            return Ok(source.to_path_buf());
        }
        Ok(_) => {
            return Err(format!(
                "installed package manifest is not a regular file: {}",
                direct_manifest.display()
            ));
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.to_string()),
    }

    let mut candidates = Vec::new();
    let mut unexpected_top_level_entry = false;
    for item in fs::read_dir(source).map_err(|e| e.to_string())? {
        let item = item.map_err(|e| e.to_string())?;
        let path = item.path();
        let meta = fs::symlink_metadata(&path).map_err(|e| e.to_string())?;
        if matches!(
            item.file_name().to_str(),
            Some(".tapid-tree" | ".tapid-executable-modes")
        ) && meta.file_type().is_file()
        {
            continue;
        }
        if meta.file_type().is_symlink() || !meta.is_dir() {
            unexpected_top_level_entry = true;
            continue;
        }
        let manifest = path.join("package.json");
        match fs::symlink_metadata(&manifest) {
            Ok(manifest_meta)
                if manifest_meta.is_file() && !manifest_meta.file_type().is_symlink() =>
            {
                candidates.push(path);
            }
            Ok(_) => {
                return Err(format!(
                    "installed package manifest is not a regular file: {}",
                    manifest.display()
                ));
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                unexpected_top_level_entry = true;
            }
            Err(error) => return Err(error.to_string()),
        }
    }
    match candidates.as_slice() {
        [root] if !unexpected_top_level_entry => Ok(root.clone()),
        [_] => Err(format!(
            "installed package tree has package content outside its manifest root: {}",
            source.display()
        )),
        [] => Err(format!(
            "installed package manifest is missing from store tree: {}",
            source.display()
        )),
        _ => Err(format!(
            "installed package tree has multiple manifest roots: {}",
            source.display()
        )),
    }
}

pub(crate) fn copy_tree_contents(source: &Path, target: &Path) -> Result<(), String> {
    copy_tree_contents_inner(source, target, true, None)
}

/// Copy a tree view with one root entry omitted, without following that entry.
pub(crate) fn copy_tree_contents_without_root_entry(
    source: &Path,
    target: &Path,
    entry: &str,
) -> Result<(), String> {
    copy_tree_contents_inner(source, target, true, Some(entry))
}

fn copy_tree_contents_inner(
    source: &Path,
    target: &Path,
    skip_internal_metadata: bool,
    excluded: Option<&str>,
) -> Result<(), String> {
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    fs::create_dir(target).map_err(|e| e.to_string())?;
    for item in fs::read_dir(source).map_err(|e| e.to_string())? {
        let item = item.map_err(|e| e.to_string())?;
        if (skip_internal_metadata && item.file_name() == ".tapid-executable-modes")
            || excluded.is_some_and(|name| item.file_name() == name)
        {
            continue;
        }
        let src = item.path();
        let dst = target.join(item.file_name());
        let meta = fs::symlink_metadata(&src).map_err(|e| e.to_string())?;
        if meta.file_type().is_symlink() {
            return Err(format!(
                "symlink in store tree is not replayable: {}",
                src.display()
            ));
        }
        if meta.is_dir() {
            copy_tree_contents_inner(&src, &dst, false, None)?;
            fs::set_permissions(&dst, meta.permissions()).map_err(|e| e.to_string())?;
        } else if meta.is_file() {
            copy_regular_file(&src, &dst)?;
            fs::set_permissions(&dst, meta.permissions()).map_err(|e| e.to_string())?;
        } else {
            return Err(format!("unsupported store tree entry: {}", src.display()));
        }
    }
    Ok(())
}

fn copy_regular_file(source: &Path, target: &Path) -> Result<(), String> {
    copy_regular_file_with(source, target, clone_regular_file)
}

fn copy_regular_file_with(
    source: &Path,
    target: &Path,
    clone: impl FnOnce(&Path, &Path) -> Result<bool, String>,
) -> Result<(), String> {
    if clone(source, target)? {
        return Ok(());
    }
    let mut input = fs::File::open(source).map_err(|e| e.to_string())?;
    let mut output = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(target)
        .map_err(|e| e.to_string())?;
    #[cfg(test)]
    BYTE_COPY_COUNT.set(BYTE_COPY_COUNT.get() + 1);
    io::copy(&mut input, &mut output).map_err(|e| e.to_string())?;
    Ok(())
}

#[cfg(target_os = "macos")]
#[allow(
    unsafe_code,
    reason = "macOS directory cloning requires native no-follow clone flags"
)]
fn clone_directory_tree(source: &Path, target: &Path) -> Result<bool, String> {
    use std::{ffi::CString, os::unix::ffi::OsStrExt};

    const CLONE_NOOWNERCOPY: u32 = 0x0002;
    const CLONE_NOFOLLOW_ANY: u32 = 0x0008;
    let canonical_source = fs::canonicalize(source).map_err(|e| e.to_string())?;
    let target_parent = target
        .parent()
        .ok_or_else(|| "package clone target has no parent".to_owned())?;
    let canonical_target = fs::canonicalize(target_parent)
        .map_err(|e| e.to_string())?
        .join(
            target
                .file_name()
                .ok_or_else(|| "package clone target has no file name".to_owned())?,
        );
    let source_path = CString::new(canonical_source.as_os_str().as_bytes())
        .map_err(|_| "source path contains an interior NUL byte".to_owned())?;
    let target_path = CString::new(canonical_target.as_os_str().as_bytes())
        .map_err(|_| "target path contains an interior NUL byte".to_owned())?;
    #[cfg(test)]
    CLONE_CALL_COUNT.set(CLONE_CALL_COUNT.get() + 1);
    // SAFETY: Both pointers remain valid NUL-terminated path strings for the
    // call. NOFOLLOW_ANY rejects symlinks anywhere in source or target paths,
    // and private staging provides a fresh destination.
    if unsafe {
        libc::clonefile(
            source_path.as_ptr(),
            target_path.as_ptr(),
            CLONE_NOOWNERCOPY | CLONE_NOFOLLOW_ANY,
        )
    } == 0
    {
        return Ok(true);
    }
    let error = io::Error::last_os_error();
    let unsupported = error.raw_os_error().is_some_and(|code| {
        [libc::EXDEV, libc::ENOTSUP, libc::ENOSYS, libc::EINVAL].contains(&code)
    });
    if unsupported && !target.exists() {
        return Ok(false);
    }
    Err(format!("cannot clone package directory: {error}"))
}

#[cfg(not(target_os = "macos"))]
fn clone_directory_tree(_source: &Path, _target: &Path) -> Result<bool, String> {
    Ok(false)
}

#[cfg(target_os = "macos")]
#[allow(unsafe_code, reason = "macOS file cloning requires clonefile")]
fn clone_regular_file(source: &Path, target: &Path) -> Result<bool, String> {
    use std::{ffi::CString, os::unix::ffi::OsStrExt};

    let source_path = CString::new(source.as_os_str().as_bytes())
        .map_err(|_| "source path contains an interior NUL byte".to_owned())?;
    let target_path = CString::new(target.as_os_str().as_bytes())
        .map_err(|_| "target path contains an interior NUL byte".to_owned())?;
    #[cfg(test)]
    CLONE_CALL_COUNT.set(CLONE_CALL_COUNT.get() + 1);
    clone_regular_file_with(source, target, |_, _| {
        // SAFETY: Both pointers remain valid NUL-terminated path strings for the
        // duration of the call, and private staging provides a fresh destination.
        if unsafe { libc::clonefile(source_path.as_ptr(), target_path.as_ptr(), 0) } == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    })
}

#[cfg(target_os = "macos")]
fn clone_regular_file_with(
    source: &Path,
    target: &Path,
    clone: impl FnOnce(&Path, &Path) -> io::Result<()>,
) -> Result<bool, String> {
    let Err(error) = clone(source, target) else {
        return Ok(true);
    };
    let unsupported = error.raw_os_error().is_some_and(|code| {
        [libc::EXDEV, libc::ENOTSUP, libc::ENOSYS, libc::EINVAL].contains(&code)
    });
    if !unsupported {
        return Err(format!("cannot clone package file: {error}"));
    }
    match fs::symlink_metadata(target) {
        Ok(metadata) if metadata.file_type().is_file() => {
            fs::remove_file(target).map_err(|cleanup| {
                format!("cannot clean up failed package clone after {error}: {cleanup}")
            })?;
        }
        Ok(_) => {
            return Err(format!(
                "failed package clone left a non-regular destination: {}",
                target.display()
            ));
        }
        Err(inspect) if inspect.kind() == io::ErrorKind::NotFound => {}
        Err(inspect) => {
            return Err(format!(
                "cannot inspect failed package clone destination after {error}: {inspect}"
            ));
        }
    }
    Ok(false)
}

#[cfg(not(target_os = "macos"))]
fn clone_regular_file(_source: &Path, _target: &Path) -> Result<bool, String> {
    Ok(false)
}

#[cfg(all(test, unix))]
mod workspace_link_security_tests {
    use super::validate_workspace_links;
    use std::{fs, os::unix::fs::symlink};
    use tapid_linker::{WorkspaceLink, WorkspaceLinkPlan};

    #[test]
    fn rejects_workspace_link_retargeted_outside_project_before_activation() {
        let root = std::env::temp_dir().join(format!(
            "tapid-workspace-link-check-{}-{}",
            std::process::id(),
            crate::filesystem::atomic::unique_nonce()
        ));
        let project = root.join("project");
        let member = project.join("packages/member");
        let outside = root.join("outside");
        let stage = project.join(".tapid-stage");
        fs::create_dir_all(&member).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::create_dir_all(stage.join("node_modules")).unwrap();
        fs::write(
            member.join("package.json"),
            br#"{"name":"member","version":"1.0.0"}"#,
        )
        .unwrap();
        fs::write(
            outside.join("package.json"),
            br#"{"name":"outside","version":"1.0.0"}"#,
        )
        .unwrap();
        symlink(&outside, stage.join("node_modules/member")).unwrap();
        let links = WorkspaceLinkPlan {
            links: vec![WorkspaceLink {
                name: "member".parse().unwrap(),
                version: "1.0.0".parse().unwrap(),
                source: member,
                target: project.join("node_modules/member"),
            }],
            ..WorkspaceLinkPlan::default()
        };

        let error = validate_workspace_links(&project, &stage, &links).unwrap_err();

        assert!(error.contains("workspace link target changed"), "{error}");
        let _ = fs::remove_dir_all(root);
    }
}

#[cfg(test)]
mod copy_tests {
    #[cfg(unix)]
    #[test]
    fn unix_package_bin_target_becomes_executable() {
        use super::make_unix_bin_executable;
        use std::time::{SystemTime, UNIX_EPOCH};
        use std::{fs, os::unix::fs::PermissionsExt, process::Command};

        let root = std::env::temp_dir().join(format!(
            "tapid-bin-mode-test-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&root).unwrap();
        let target = root.join("tool");
        fs::write(&target, b"#!/bin/sh\nprintf executable").unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o644)).unwrap();

        make_unix_bin_executable(&target).unwrap();

        assert_ne!(
            fs::metadata(&target).unwrap().permissions().mode() & 0o111,
            0
        );
        let output = Command::new(&target).output().unwrap();
        assert!(output.status.success());
        assert_eq!(output.stdout, b"executable");
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn copy_tree_handles_nested_directories_and_preserves_executable_mode() {
        use super::copy_tree;
        use std::fs;
        use std::time::{SystemTime, UNIX_EPOCH};

        let root = std::env::temp_dir().join(format!(
            "tapid-copy-test-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let source = root.join("source");
        let target = root.join("target");
        fs::create_dir_all(source.join("nested")).unwrap();
        fs::write(source.join("package.json"), br#"{"name":"example"}"#).unwrap();
        fs::write(source.join("nested").join("data"), b"nested").unwrap();
        let bin = source.join("bin");
        fs::write(&bin, b"#!/bin/sh\n").unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(source.join("nested"), fs::Permissions::from_mode(0o750)).unwrap();
            fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();
        }

        copy_tree(&source, &target).unwrap();
        assert_eq!(
            fs::read(target.join("nested").join("data")).unwrap(),
            b"nested"
        );
        assert!(target.join("bin").is_file());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(target.join("nested"))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o750
            );
            assert_eq!(
                fs::metadata(target.join("bin"))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o755
            );
        }
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn copy_tree_normalizes_a_single_named_npm_wrapper() {
        use super::copy_tree;
        use std::fs;
        use std::time::{SystemTime, UNIX_EPOCH};

        let root = std::env::temp_dir().join(format!(
            "tapid-copy-wrapper-test-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let source = root.join("source");
        let target = root.join("target");
        fs::create_dir_all(source.join("mdx")).unwrap();
        fs::write(source.join("mdx/package.json"), br#"{"name":"@types/mdx"}"#).unwrap();
        fs::write(source.join("mdx/index.d.ts"), b"export {};\n").unwrap();

        copy_tree(&source, &target).unwrap();

        assert!(target.join("package.json").is_file());
        assert!(target.join("index.d.ts").is_file());
        assert!(!target.join("mdx").exists());
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn copy_tree_rejects_package_files_outside_a_single_wrapper() {
        use super::copy_tree;
        use std::fs;
        use std::time::{SystemTime, UNIX_EPOCH};

        let root = std::env::temp_dir().join(format!(
            "tapid-copy-wrapper-sibling-test-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let source = root.join("source");
        fs::create_dir_all(source.join("package")).unwrap();
        fs::write(
            source.join("package/package.json"),
            br#"{"name":"example"}"#,
        )
        .unwrap();
        fs::write(source.join("README.md"), b"must not be omitted").unwrap();

        let error = copy_tree(&source, &root.join("target")).unwrap_err();

        assert!(error.contains("outside its manifest root"), "{error}");
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn copy_tree_rejects_ambiguous_named_npm_wrappers() {
        use super::copy_tree;
        use std::fs;
        use std::time::{SystemTime, UNIX_EPOCH};

        let root = std::env::temp_dir().join(format!(
            "tapid-copy-ambiguous-wrapper-test-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let source = root.join("source");
        for wrapper in ["mdx", "other"] {
            fs::create_dir_all(source.join(wrapper)).unwrap();
            fs::write(
                source.join(wrapper).join("package.json"),
                br#"{"name":"ambiguous"}"#,
            )
            .unwrap();
        }

        let error = copy_tree(&source, &root.join("target")).unwrap_err();

        assert!(error.contains("multiple manifest roots"), "{error}");
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn copy_tree_rejects_a_store_tree_without_a_package_manifest() {
        use super::copy_tree;
        use std::fs;
        use std::time::{SystemTime, UNIX_EPOCH};

        let root = std::env::temp_dir().join(format!(
            "tapid-copy-missing-manifest-test-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let source = root.join("source");
        fs::create_dir_all(&source).unwrap();
        fs::write(source.join("README.md"), b"missing manifest\n").unwrap();

        let error = copy_tree(&source, &root.join("target")).unwrap_err();

        assert!(error.contains("manifest is missing"), "{error}");
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn materialization_progress_is_truthful_and_bounded() {
        use super::{complete_materialization_step, report_materialization_completion};

        let events = std::cell::RefCell::new(Vec::new());
        for completed in 1..=612 {
            complete_materialization_step(
                completed,
                612,
                || {
                    events.borrow_mut().push(("copy", completed));
                    Ok::<_, ()>(())
                },
                |completed, _| events.borrow_mut().push(("progress", completed)),
            )
            .unwrap();
        }
        events.borrow_mut().push(("finish", 612));
        report_materialization_completion(612, |completed, _| {
            events.borrow_mut().push(("progress", completed));
        });
        let events = events.into_inner();
        let reports = events
            .iter()
            .filter(|(event, _)| *event == "progress")
            .collect::<Vec<_>>();

        assert_eq!(events.first(), Some(&("copy", 1)));
        assert_eq!(events.get(1), Some(&("progress", 1)));
        assert_eq!(events.get(events.len() - 2), Some(&("finish", 612)));
        assert_eq!(events.last(), Some(&("progress", 612)));
        assert!(reports.len() <= 14);
    }

    #[test]
    fn materialize_stage_does_not_copy_instances_through_an_intermediate_tree() {
        use super::materialize_stage;
        use std::time::{SystemTime, UNIX_EPOCH};
        use std::{collections::BTreeMap, fs};
        use tapid_core::{PackageInstanceId, PeerContext, PlatformContext};
        use tapid_linker::{
            InstanceKey, LayoutInput, ManagedRoot, PackageInstance, Platform,
            VerifiedTreeReference, plan_layout,
        };

        let root = std::env::temp_dir().join(format!(
            "tapid-single-copy-stage-test-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let source = root.join("store-tree");
        let project = root.join("project");
        let stage = root.join("stage");
        fs::create_dir_all(&source).unwrap();
        fs::create_dir_all(&project).unwrap();
        fs::create_dir_all(&stage).unwrap();
        fs::write(
            source.join("package.json"),
            br#"{"name":"example","version":"1.0.0"}"#,
        )
        .unwrap();
        fs::write(source.join("index.js"), b"module.exports = 1;\n").unwrap();
        let digest = tapid_archive::canonical_tree_digest(&source).unwrap();
        let instance = PackageInstance {
            id: PackageInstanceId::new(
                "https://registry.example".parse().unwrap(),
                "example".parse().unwrap(),
                "1.0.0".parse().unwrap(),
            ),
            peer_context: PeerContext::default(),
            platform_context: PlatformContext::new(None, None, None).unwrap(),
            tree: VerifiedTreeReference::new(&digest, &source).unwrap(),
        };
        let input = LayoutInput {
            root_dependencies: vec![InstanceKey::from(&instance)],
            instances: vec![instance],
            dependency_edges: Vec::new(),
        };
        let plan = plan_layout(
            ManagedRoot::new(&project).unwrap(),
            input.clone(),
            Platform::Unix,
        )
        .unwrap();

        materialize_stage(
            &stage,
            &plan,
            &input.instances,
            &BTreeMap::from([("example".to_owned(), source)]),
            false,
        )
        .unwrap();

        assert!(stage.join("node_modules/example/package.json").is_file());
        assert!(stage.join("node_modules/example/index.js").is_file());
        assert!(
            !stage.join(".tapid/instances").exists(),
            "materialization must not duplicate package bytes through a discarded intermediate tree"
        );
        let _ = fs::remove_dir_all(root);
    }

    /// Exercise the native planner/materializer boundary, not just casing keys.
    /// The control proves both shim formats are written; rejected plans must
    /// leave existing outputs untouched and never write even a noncolliding bin.
    #[cfg(windows)]
    #[test]
    fn native_windows_shim_materialization_rejects_collisions_before_writes() {
        use super::materialize_stage;
        use std::{collections::BTreeMap, fs};
        use tapid_core::{PackageInstanceId, PeerContext, PlatformContext};
        use tapid_linker::{
            InstanceKey, LayoutInput, ManagedRoot, PackageInstance, Platform,
            VerifiedTreeReference, plan_layout,
        };

        for (first, second, collision) in [
            ("tool", "other", false),
            ("Tool", "tool", true),
            ("tool", "tool.cmd", true),
            ("tool.cmd", "tool.ps1", true),
            ("σ", "ς", true),
        ] {
            let fixture = tapid_test_support::TempProject::new("native-shim").unwrap();
            let root = fixture.path().join("shim project with spaces");
            fs::create_dir_all(&root).unwrap();
            let root = fs::canonicalize(root).unwrap();
            let source = root.join("store-tree");
            let project = root.join("project");
            let stage = root.join("stage");
            fs::create_dir_all(&source).unwrap();
            fs::create_dir_all(&project).unwrap();
            let manifest = serde_json::json!({
                "name": "example", "version": "1.0.0",
                "bin": {first: "first-bin", second: "second.exe", "aaa": "first-bin"}
            });
            fs::write(source.join("package.json"), manifest.to_string()).unwrap();
            fs::write(source.join("first-bin"), "#!/usr/bin/env node\nconsole.log(JSON.stringify(process.argv.slice(2)));process.exit(7);\n").unwrap();
            let system32 =
                std::path::PathBuf::from(std::env::var_os("SystemRoot").unwrap()).join("System32");
            fs::copy(system32.join("cmd.exe"), source.join("second.exe")).unwrap();
            let digest = tapid_archive::canonical_tree_digest(&source).unwrap();
            let instance = PackageInstance {
                id: PackageInstanceId::new(
                    "https://registry.example".parse().unwrap(),
                    "example".parse().unwrap(),
                    "1.0.0".parse().unwrap(),
                ),
                peer_context: PeerContext::default(),
                platform_context: PlatformContext::new(None, None, None).unwrap(),
                tree: VerifiedTreeReference::new(&digest, &source).unwrap(),
            };
            let input = LayoutInput {
                root_dependencies: vec![InstanceKey::from(&instance)],
                instances: vec![instance],
                dependency_edges: Vec::new(),
            };
            let plan = plan_layout(
                ManagedRoot::new(&project).unwrap(),
                input.clone(),
                Platform::Windows,
            )
            .unwrap();
            let bin = stage.join("node_modules/.bin");
            fs::create_dir_all(&bin).unwrap();
            for extension in ["cmd", "ps1"] {
                fs::write(bin.join(first).with_extension(extension), "sentinel").unwrap();
            }
            let result = materialize_stage(
                &stage,
                &plan,
                &input.instances,
                &BTreeMap::from([("example".to_owned(), source)]),
                false,
            );
            if collision {
                let error = result.expect_err("colliding outputs must be rejected");
                assert!(error.contains("collision"), "{error}");
                for extension in ["cmd", "ps1"] {
                    assert_eq!(
                        fs::read_to_string(bin.join(first).with_extension(extension)).unwrap(),
                        "sentinel"
                    );
                    assert!(!bin.join("aaa").with_extension(extension).exists());
                }
                assert_eq!(fs::read_dir(&bin).unwrap().count(), 2);
            } else {
                result.unwrap();
                for (command, source) in [
                    (first, "first-bin"),
                    (second, "second.exe"),
                    ("aaa", "first-bin"),
                ] {
                    for extension in ["cmd", "ps1"] {
                        let contents =
                            fs::read_to_string(bin.join(command).with_extension(extension))
                                .unwrap();
                        assert!(contents.contains(source), "{contents}");
                    }
                }
                assert_eq!(fs::read_dir(&bin).unwrap().count(), 6);
                let node = std::path::PathBuf::from(
                    std::env::var_os("TAPID_TEST_NODE")
                        .expect("native shim execution requires TAPID_TEST_NODE"),
                );
                let system32 = std::path::PathBuf::from(std::env::var_os("SystemRoot").unwrap())
                    .join("System32");
                let path =
                    std::env::join_paths([node.parent().unwrap(), system32.as_path()]).unwrap();
                let bin_text = bin.to_string_lossy();
                let bin =
                    std::path::PathBuf::from(bin_text.strip_prefix(r"\\?\").unwrap_or(&bin_text));
                use std::os::windows::process::CommandExt;
                let output = std::process::Command::new(system32.join("cmd.exe"))
                    .args(["/D", "/S", "/C"])
                    .raw_arg(format!(
                        "\"\"{}\" \"two words\" \"literal&value\"\"",
                        bin.join(first).with_extension("cmd").display()
                    ))
                    .env("PATH", &path)
                    .output()
                    .unwrap();
                assert_eq!(output.status.code(), Some(7), "{output:?}");
                assert_eq!(
                    String::from_utf8_lossy(&output.stdout).trim(),
                    r#"["two words","literal&value"]"#
                );
                let direct = std::process::Command::new(system32.join("cmd.exe"))
                    .args(["/D", "/S", "/C"])
                    .raw_arg(format!(
                        "\"\"{}\" /D /C exit 7\"",
                        bin.join(second).with_extension("cmd").display()
                    ))
                    .output()
                    .unwrap();
                assert_eq!(direct.status.code(), Some(7), "{direct:?}");
                let output = std::process::Command::new(
                    system32.join("WindowsPowerShell/v1.0/powershell.exe"),
                )
                .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-File"])
                .arg(bin.join(first).with_extension("ps1"))
                .args(["two words", "literal&value"])
                .env("PATH", &path)
                .output()
                .unwrap();
                assert_eq!(output.status.code(), Some(7), "{output:?}");
                assert_eq!(
                    String::from_utf8_lossy(&output.stdout).trim(),
                    r#"["two words","literal&value"]"#
                );
            }
            fs::remove_dir_all(root).unwrap();
        }
    }

    #[cfg(unix)]
    #[test]
    fn generated_unix_package_bin_executes_from_an_initially_non_executable_target() {
        use super::materialize_stage;
        use std::time::{SystemTime, UNIX_EPOCH};
        use std::{collections::BTreeMap, fs, os::unix::fs::PermissionsExt, process::Command};
        use tapid_core::{PackageInstanceId, PeerContext, PlatformContext};
        use tapid_linker::{
            InstanceKey, LayoutInput, ManagedRoot, PackageInstance, Platform,
            VerifiedTreeReference, plan_layout,
        };

        let root = std::env::temp_dir().join(format!(
            "tapid-generated-bin-test-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let source = root.join("store-tree");
        let project = root.join("project");
        let stage = root.join("stage");
        fs::create_dir_all(source.join("bin")).unwrap();
        fs::create_dir_all(&project).unwrap();
        fs::create_dir_all(&stage).unwrap();
        fs::write(
            source.join("package.json"),
            br#"{"name":"example","version":"1.0.0","bin":{"example-tool":"bin/tool"}}"#,
        )
        .unwrap();
        let bin = source.join("bin/tool");
        fs::write(&bin, b"#!/bin/sh\nprintf generated-bin").unwrap();
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(fs::metadata(&bin).unwrap().permissions().mode() & 0o111, 0);
        let digest = tapid_archive::canonical_tree_digest(&source).unwrap();
        let instance = PackageInstance {
            id: PackageInstanceId::new(
                "https://registry.example".parse().unwrap(),
                "example".parse().unwrap(),
                "1.0.0".parse().unwrap(),
            ),
            peer_context: PeerContext::default(),
            platform_context: PlatformContext::new(None, None, None).unwrap(),
            tree: VerifiedTreeReference::new(&digest, &source).unwrap(),
        };
        let input = LayoutInput {
            root_dependencies: vec![InstanceKey::from(&instance)],
            instances: vec![instance],
            dependency_edges: Vec::new(),
        };
        let plan = plan_layout(
            ManagedRoot::new(&project).unwrap(),
            input.clone(),
            Platform::Unix,
        )
        .unwrap();

        materialize_stage(
            &stage,
            &plan,
            &input.instances,
            &BTreeMap::from([("example".to_owned(), source)]),
            false,
        )
        .unwrap();

        let shim = stage.join("node_modules/.bin/example-tool");
        assert!(
            fs::symlink_metadata(&shim)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        let output = Command::new(&shim).output().unwrap();
        assert!(output.status.success());
        assert_eq!(output.stdout, b"generated-bin");
        let _ = fs::remove_dir_all(root);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn regular_file_clone_einval_falls_back_to_byte_copy() {
        use super::{clone_regular_file_with, copy_regular_file_with};
        use std::time::{SystemTime, UNIX_EPOCH};
        use std::{fs, io};

        let root = std::env::temp_dir().join(format!(
            "tapid-clonefile-einval-test-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&root).unwrap();
        let source = root.join("source");
        let target = root.join("target");
        fs::write(&source, b"clone fallback").unwrap();

        copy_regular_file_with(&source, &target, |source, target| {
            clone_regular_file_with(source, target, |_, _| {
                Err(io::Error::from_raw_os_error(libc::EINVAL))
            })
        })
        .unwrap();

        assert_eq!(fs::read(target).unwrap(), b"clone fallback");
        let _ = fs::remove_dir_all(root);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn copy_tree_uses_copy_on_write_clones_on_macos() {
        use super::{BYTE_COPY_COUNT, CLONE_CALL_COUNT, copy_tree};
        use std::fs;
        use std::time::{SystemTime, UNIX_EPOCH};

        let root = std::env::temp_dir().join(format!(
            "tapid-clonefile-test-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let source = root.join("source");
        let target = root.join("target");
        fs::create_dir_all(&source).unwrap();
        fs::write(source.join("package.json"), br#"{"name":"clone-test"}"#).unwrap();
        fs::write(source.join("data.bin"), vec![7_u8; 1024 * 1024]).unwrap();
        fs::write(source.join(".tapid-executable-modes"), b"data.bin\n").unwrap();
        BYTE_COPY_COUNT.set(0);
        CLONE_CALL_COUNT.set(0);

        copy_tree(&source, &target).unwrap();

        assert_eq!(
            BYTE_COPY_COUNT.get(),
            0,
            "APFS-capable materialization should not stream package bytes"
        );
        assert_eq!(
            CLONE_CALL_COUNT.get(),
            1,
            "the package hierarchy should be cloned atomically in one filesystem operation"
        );
        assert!(!target.join(".tapid-executable-modes").exists());
        fs::write(target.join("data.bin"), b"project mutation").unwrap();
        assert_eq!(
            fs::read(source.join("data.bin")).unwrap(),
            vec![7_u8; 1024 * 1024],
            "copy-on-write project mutation must not alter verified store bytes"
        );
        let _ = fs::remove_dir_all(root);
    }

    #[cfg(windows)]
    #[test]
    fn windows_paths_match_with_and_without_the_verbatim_prefix() {
        use super::same_windows_path;
        let same = |left: &str, right: &str| same_windows_path(left.as_ref(), right.as_ref());
        assert!(same(r"C:\a\b", r"\\?\C:\a\b"));
        assert!(same(r"\\server\share\a", r"\\?\UNC\server\share\a"));
        assert!(!same(r"D:\a\b", r"\\?\C:\a\b"));
        assert!(!same(r"C:\a", r"\\?\C:\a\b"));
        assert!(!same(r"a\b", r"\\?\C:\a\b"));
    }
}
