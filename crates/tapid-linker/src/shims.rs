use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Component, PathBuf},
};

#[cfg(windows)]
use std::os::windows::ffi::OsStrExt;

use crate::{ManagedRoot, PlanError, Platform};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ShimPackage {
    pub tree_root: PathBuf,
    pub package_json: String,
    pub bin_dir: PathBuf,
    /// The project or one of its workspace members declares this package.
    pub direct: bool,
}

/// A workspace package whose validated bin target is exposed through its staged local link.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WorkspaceShimPackage {
    /// Canonical package root: a directory beneath the workspace root, or with
    /// `linked_folder` exactly the folder that the project declares.
    pub tree_root: PathBuf,
    /// The project itself or a folder outside it, so only `tree_root` bounds its targets.
    pub linked_folder: bool,
    /// Manifest bytes parsed during planning.
    pub package_json: String,
    /// Staged `node_modules/<package>` path used as the shim's stable relative source.
    pub link_root: PathBuf,
    /// Managed `.bin` placement, normally the root `node_modules` directory.
    pub bin_dir: PathBuf,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ShimStrategy {
    UnixSymlink,
    WindowsCmdAndPowerShell,
}

impl ShimStrategy {
    /// Validate generated output identities without reading bin targets or
    /// selecting interpreters. Uses the same collision rules as shim planning.
    pub fn validate_targets<'a>(
        self,
        targets: impl IntoIterator<Item = &'a std::path::Path>,
    ) -> Result<(), PlanError> {
        let mut outputs = BTreeSet::new();
        for target in targets {
            reserve_shim_outputs(&mut outputs, target, self)?;
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ShimInterpreter {
    Direct,
    Node,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ShimEntry {
    pub command: String,
    pub source: PathBuf,
    pub target: PathBuf,
    pub strategy: ShimStrategy,
    pub interpreter: ShimInterpreter,
}

fn shim_interpreter(
    source: &std::path::Path,
    platform: Platform,
) -> Result<ShimInterpreter, PlanError> {
    use std::io::Read;
    if platform != Platform::Windows {
        return Ok(ShimInterpreter::Direct);
    }
    let mut prefix = Vec::new();
    std::fs::File::open(source)
        .and_then(|file| file.take(512).read_to_end(&mut prefix))
        .map_err(|_| PlanError::BinTargetMissing(source.to_owned()))?;
    if !prefix.starts_with(b"#!") {
        return Ok(ShimInterpreter::Direct);
    }
    if prefix.len() == 512 && !prefix.contains(&b'\n') {
        return Err(PlanError::InvalidPackageMetadata(format!(
            "Windows bin shebang exceeds the inspection limit: {}",
            source.display()
        )));
    }
    let line = prefix
        .split(|byte| *byte == b'\n')
        .next()
        .unwrap_or_default();
    let words = std::str::from_utf8(&line[2..])
        .unwrap_or_default()
        .split_ascii_whitespace()
        .collect::<Vec<_>>();
    match words.as_slice() {
        ["node" | "node.exe" | "/usr/bin/node" | "/usr/bin/node.exe"]
        | ["/usr/bin/env", "node" | "node.exe"] => Ok(ShimInterpreter::Node),
        _ => Err(PlanError::InvalidPackageMetadata(format!(
            "unsupported Windows bin interpreter: {}",
            source.display()
        ))),
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ShimPlan {
    pub managed_root: ManagedRoot,
    pub entries: Vec<ShimEntry>,
}

/// Plan all package-bin outputs before materialization writes any shim.
///
/// Windows identity uses the generated `.cmd`/`.ps1` paths, with non-expanding
/// BMP uppercase mapping over UTF-16 units. This is a deterministic collision
/// guard, not an exact model of every filesystem's case table or alias rules.
/// Unix targets retain exact `Path` equality, including non-UTF-8 names.
///
/// When several packages provide one command in the same directory, a directly
/// declared package wins, then the package named like the command: a dependency
/// of a dependency cannot take over a command the project asked for. Among equals,
/// a package installed under its own name precedes an alias, then the highest
/// version wins, then the first path. A `ShimCollision` remains when one package
/// provides a command twice, or when equals spell it differently but their outputs
/// share a path.
pub fn plan_shims(
    managed_root: ManagedRoot,
    packages: Vec<ShimPackage>,
    platform: Platform,
) -> Result<ShimPlan, PlanError> {
    let strategy = match platform {
        Platform::Unix => ShimStrategy::UnixSymlink,
        Platform::Windows => ShimStrategy::WindowsCmdAndPowerShell,
        Platform::Other => return Err(PlanError::UnsupportedPlatform(platform)),
    };
    let mut candidates = BTreeMap::<Vec<ShimKey>, Vec<(ShimPriority, ShimEntry)>>::new();
    for package in packages {
        if !package.tree_root.is_absolute()
            || package
                .tree_root
                .components()
                .any(|component| matches!(component, Component::ParentDir))
        {
            return Err(PlanError::PathOutsideManagedRoot(package.tree_root));
        }
        if !managed_root.contains(&package.bin_dir) {
            return Err(PlanError::PathOutsideManagedRoot(package.bin_dir));
        }
        let manifest = tapid_manifest::PackageManifest::parse_dependency(&package.package_json)
            .map_err(|error| {
                PlanError::InvalidPackageMetadata(format!(
                    "{}: {error}",
                    package.tree_root.display()
                ))
            })?;
        let Some(bin) = manifest.bin() else { continue };
        let bin_dir = package.bin_dir.join(".bin");
        for target in bin.targets() {
            let source = package.tree_root.join(&target.target);
            if !managed_root.contains(&source) {
                return Err(PlanError::PathOutsideManagedRoot(source));
            }
            let file_type = match std::fs::symlink_metadata(&source) {
                Ok(metadata) => metadata.file_type(),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(_) => return Err(PlanError::BinTargetMissing(source.clone())),
            };
            if file_type.is_symlink() || !file_type.is_file() {
                return Err(PlanError::BinTargetNotRegular(source));
            }
            let target_path = bin_dir.join(&target.command);
            if !managed_root.contains(&target_path) {
                return Err(PlanError::PathOutsideManagedRoot(target_path));
            }
            let priority = ShimPriority {
                direct: package.direct,
                named_like_command: manifest.name().as_str() == target.command,
                own_name: installed_under(&package.tree_root, manifest.name().as_str()),
                version: manifest.version(),
                first_path: std::cmp::Reverse(package.tree_root.clone()),
            };
            candidates
                .entry(shim_output_keys(&target_path, strategy))
                .or_default()
                .push((
                    priority,
                    ShimEntry {
                        interpreter: shim_interpreter(&source, platform)?,
                        command: target.command.clone(),
                        source,
                        target: target_path,
                        strategy,
                    },
                ));
        }
    }
    let mut entries = candidates
        .into_values()
        .map(select_shim)
        .collect::<Result<Vec<_>, _>>()?;
    entries.sort_by(|a, b| a.target.cmp(&b.target).then(a.source.cmp(&b.source)));
    Ok(ShimPlan {
        managed_root,
        entries,
    })
}

/// Ordered by field: a direct declaration outranks a matching package name, and so on.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct ShimPriority {
    direct: bool,
    named_like_command: bool,
    /// Not installed under an alias.
    own_name: bool,
    version: tapid_core::PackageVersion,
    first_path: std::cmp::Reverse<PathBuf>,
}

/// Whether a package directory carries exactly `name`, including any scope.
fn installed_under(directory: &std::path::Path, name: &str) -> bool {
    let in_scope = directory
        .parent()
        .and_then(std::path::Path::file_name)
        .is_some_and(|parent| parent.to_string_lossy().starts_with('@'));
    directory.ends_with(name) && in_scope == name.starts_with('@')
}

/// Picks the single highest-priority provider of one command.
fn select_shim(mut providers: Vec<(ShimPriority, ShimEntry)>) -> Result<ShimEntry, PlanError> {
    providers.sort_by(|(left, _), (right, _)| left.cmp(right));
    // Equal priorities include the path, so one package provides the command twice.
    let repeated = providers.windows(2).any(|pair| pair[0].0 == pair[1].0);
    let (priority, selected) = providers.pop().expect("a command has a provider");
    let ambiguous = providers.iter().any(|(next, entry)| {
        (next.direct, next.named_like_command) == (priority.direct, priority.named_like_command)
            && entry.command != selected.command
    });
    if repeated || ambiguous {
        return Err(PlanError::ShimCollision(selected.target));
    }
    Ok(selected)
}

/// Plans registry shims and workspace shims together so command collisions are
/// rejected before materialization. Workspace shim sources point through their
/// staged package links, so relative targets remain valid after activation.
pub fn plan_shims_with_workspace_packages(
    managed_root: ManagedRoot,
    packages: Vec<ShimPackage>,
    workspace_root: &std::path::Path,
    workspace_packages: Vec<WorkspaceShimPackage>,
    platform: Platform,
) -> Result<ShimPlan, PlanError> {
    let mut plan = plan_shims(managed_root, packages, platform)?;
    if !workspace_root.is_absolute()
        || workspace_root
            .components()
            .any(|component| matches!(component, Component::ParentDir))
    {
        return Err(PlanError::PathOutsideManagedRoot(
            workspace_root.to_path_buf(),
        ));
    }
    let strategy = match platform {
        Platform::Unix => ShimStrategy::UnixSymlink,
        Platform::Windows => ShimStrategy::WindowsCmdAndPowerShell,
        Platform::Other => return Err(PlanError::UnsupportedPlatform(platform)),
    };
    let mut outputs = plan
        .entries
        .iter()
        .flat_map(|entry| shim_output_keys(&entry.target, strategy))
        .collect::<BTreeSet<_>>();
    for package in workspace_packages {
        let boundary = if package.linked_folder {
            package.tree_root.as_path()
        } else {
            workspace_root
        };
        if !package.tree_root.is_absolute()
            || package
                .tree_root
                .components()
                .any(|component| matches!(component, Component::ParentDir))
            || (package.tree_root == workspace_root && !package.linked_folder)
            || !package.tree_root.starts_with(boundary)
        {
            return Err(PlanError::PathOutsideManagedRoot(package.tree_root));
        }
        if !plan.managed_root.contains(&package.link_root)
            || !plan.managed_root.contains(&package.bin_dir)
        {
            return Err(PlanError::PathOutsideManagedRoot(package.link_root));
        }
        let manifest =
            tapid_manifest::PackageManifest::parse(&package.package_json).map_err(|error| {
                PlanError::InvalidPackageMetadata(format!(
                    "{}: {error}",
                    package.tree_root.display()
                ))
            })?;
        let Some(bin) = manifest.bin() else { continue };
        for target in bin.targets() {
            let validated_source = package.tree_root.join(&target.target);
            if !validated_source.starts_with(&package.tree_root)
                || validated_source
                    .components()
                    .any(|component| matches!(component, Component::ParentDir))
                || !validated_source.starts_with(boundary)
            {
                return Err(PlanError::PathOutsideManagedRoot(validated_source));
            }
            let metadata = match std::fs::symlink_metadata(&validated_source) {
                Ok(metadata) => metadata,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(_) => return Err(PlanError::BinTargetMissing(validated_source.clone())),
            };
            if metadata.file_type().is_symlink() || !metadata.file_type().is_file() {
                return Err(PlanError::BinTargetNotRegular(validated_source));
            }
            let canonical_source = std::fs::canonicalize(&validated_source)
                .map_err(|_| PlanError::BinTargetMissing(validated_source.clone()))?;
            if !canonical_source.starts_with(&package.tree_root)
                || !canonical_source.starts_with(boundary)
            {
                return Err(PlanError::PathOutsideManagedRoot(canonical_source));
            }
            #[cfg(unix)]
            if platform == Platform::Unix {
                use std::os::unix::fs::PermissionsExt;
                if metadata.permissions().mode() & 0o111 == 0 {
                    return Err(PlanError::InvalidPackageMetadata(format!(
                        "workspace bin target must already be executable: {}",
                        validated_source.display()
                    )));
                }
            }
            let source = package.link_root.join(&target.target);
            let target_path = package.bin_dir.join(".bin").join(&target.command);
            if !plan.managed_root.contains(&source) || !plan.managed_root.contains(&target_path) {
                return Err(PlanError::PathOutsideManagedRoot(source));
            }
            reserve_shim_outputs(&mut outputs, &target_path, strategy)?;
            plan.entries.push(ShimEntry {
                interpreter: shim_interpreter(&validated_source, platform)?,
                command: target.command.clone(),
                source,
                target: target_path,
                strategy,
            });
        }
    }
    plan.entries
        .sort_by(|a, b| a.target.cmp(&b.target).then(a.source.cmp(&b.source)));
    Ok(plan)
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
enum ShimKey {
    Bytes(Vec<u8>),
    Utf16(Vec<u16>),
}

fn reserve_shim_outputs(
    outputs: &mut BTreeSet<ShimKey>,
    target: &std::path::Path,
    strategy: ShimStrategy,
) -> Result<(), PlanError> {
    if shim_output_keys(target, strategy)
        .into_iter()
        .any(|key| !outputs.insert(key))
    {
        return Err(PlanError::ShimCollision(target.to_owned()));
    }
    Ok(())
}

fn shim_output_keys(path: &std::path::Path, strategy: ShimStrategy) -> Vec<ShimKey> {
    match strategy {
        ShimStrategy::WindowsCmdAndPowerShell => ["cmd", "ps1"]
            .into_iter()
            .map(|extension| shim_target_key(&path.with_extension(extension), strategy))
            .collect(),
        ShimStrategy::UnixSymlink => vec![shim_target_key(path, strategy)],
    }
}

fn shim_target_key_from_utf16(units: Vec<u16>) -> ShimKey {
    ShimKey::Utf16(
        units
            .into_iter()
            .map(|unit| {
                let Some(character) = char::from_u32(unit as u32) else {
                    return unit;
                };
                // Preserve raw surrogate units; only one-to-one BMP uppercase
                // mappings participate. Rust's Unicode table is not a queried
                // Windows volume upcase table, so this is not universal NTFS identity.
                let mut uppercase = character.to_uppercase();
                match (uppercase.next(), uppercase.next()) {
                    (Some(mapped), None) if (mapped as u32) <= u16::MAX as u32 => mapped as u16,
                    _ => unit,
                }
            })
            .collect(),
    )
}

fn shim_target_key(path: &std::path::Path, strategy: ShimStrategy) -> ShimKey {
    match strategy {
        ShimStrategy::WindowsCmdAndPowerShell => {
            #[cfg(windows)]
            let units: Vec<u16> = path.as_os_str().encode_wide().collect();
            #[cfg(not(windows))]
            let units: Vec<u16> = path.to_string_lossy().encode_utf16().collect();

            shim_target_key_from_utf16(units)
        }
        ShimStrategy::UnixSymlink => {
            #[cfg(unix)]
            {
                use std::os::unix::ffi::OsStrExt;
                ShimKey::Bytes(path.as_os_str().as_bytes().to_vec())
            }
            #[cfg(not(unix))]
            {
                ShimKey::Bytes(path.to_string_lossy().as_bytes().to_vec())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_TEMP_ROOT: AtomicU64 = AtomicU64::new(0);

    fn test_root(label: &str) -> PathBuf {
        let sequence = NEXT_TEMP_ROOT.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "tapid-shims-{label}-{}-{sequence}",
            std::process::id()
        ))
    }

    fn shim_package(root: &Path, name: &str, bin: &str, dir: &str) -> ShimPackage {
        let tree = root.join(dir);
        std::fs::create_dir_all(&tree).unwrap();
        std::fs::write(tree.join("cli.js"), "#!/usr/bin/env node\n").unwrap();
        ShimPackage {
            tree_root: tree,
            package_json: format!(r#"{{"name":"{name}","version":"1.0.0","bin":{bin}}}"#),
            bin_dir: root.join("node_modules"),
            direct: false,
        }
    }

    #[test]
    fn a_shared_command_goes_to_the_declared_package_then_to_its_namesake() {
        let root = test_root("shared-command");
        let bin = r#"{"gulp":"cli.js"}"#;
        let cli = shim_package(&root, "gulp-cli", bin, "gulp-cli");
        let gulp = shim_package(&root, "gulp", bin, "gulp");
        let other = shim_package(&root, "other", bin, "other");
        let direct = |package: &ShimPackage| ShimPackage {
            direct: true,
            ..package.clone()
        };
        for platform in [Platform::Unix, Platform::Windows] {
            for (packages, winner) in [
                (vec![cli.clone(), gulp.clone()], Some(&gulp)),
                (vec![direct(&cli), direct(&gulp)], Some(&gulp)),
                // A transitive namesake cannot take a command from a declared package.
                (vec![direct(&cli), gulp.clone()], Some(&cli)),
                (vec![other.clone(), cli.clone(), gulp.clone()], Some(&gulp)),
                (vec![cli.clone(), other.clone()], Some(&cli)),
                (vec![direct(&cli), direct(&other), gulp.clone()], Some(&cli)),
                (vec![direct(&gulp), direct(&gulp)], None),
            ] {
                let reversed = packages.iter().rev().cloned().collect();
                for packages in [packages, reversed] {
                    let plan = plan_shims(ManagedRoot::new(&root).unwrap(), packages, platform);
                    match winner {
                        Some(winner) => {
                            let entries = plan.unwrap().entries;
                            assert_eq!(entries.len(), 1);
                            assert_eq!(entries[0].source, winner.tree_root.join("cli.js"));
                        }
                        None => assert!(matches!(plan, Err(PlanError::ShimCollision(_)))),
                    }
                }
            }
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_command_of_several_installed_versions_goes_to_the_unaliased_then_newest_one() {
        // moment installs TypeScript under its own name and under aliases.
        let root = test_root("aliased-command");
        let version = |directory: &str, version: &str| {
            let mut package = shim_package(
                &root,
                "typescript",
                r#"{"tsc":"cli.js"}"#,
                &format!("node_modules/{directory}"),
            );
            package.package_json = package.package_json.replace("1.0.0", version);
            package.direct = true;
            package
        };
        let own = version("typescript", "3.9.0");
        let older = version("typescript-old", "1.8.0");
        let newer = version("typescript-new", "5.9.0");
        let scoped = version("@alias/typescript", "5.9.0");
        for (packages, winner) in [
            (vec![older.clone(), own.clone(), newer.clone()], &own),
            (vec![own.clone(), scoped], &own),
            (vec![newer.clone(), older.clone()], &newer),
        ] {
            let plan =
                plan_shims(ManagedRoot::new(&root).unwrap(), packages, Platform::Unix).unwrap();
            assert_eq!(plan.entries.len(), 1);
            assert_eq!(plan.entries[0].source, winner.tree_root.join("cli.js"));
        }
        // A package given twice is an error, also when another one wins.
        assert!(matches!(
            plan_shims(
                ManagedRoot::new(&root).unwrap(),
                vec![older.clone(), older, newer],
                Platform::Unix
            ),
            Err(PlanError::ShimCollision(_))
        ));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn windows_bin_interpreters_are_bounded_and_do_not_execute_shebang_arguments() {
        let root = test_root("interpreters");
        std::fs::create_dir_all(&root).unwrap();
        let package = shim_package(&root, "tool", r#""cli.js""#, "package");
        for (prefix, expected) in [
            (
                b"#!/usr/bin/env node\n".as_slice(),
                Some(ShimInterpreter::Node),
            ),
            (
                b"#! /usr/bin/node\r\n".as_slice(),
                Some(ShimInterpreter::Node),
            ),
            (
                b"MZ native executable".as_slice(),
                Some(ShimInterpreter::Direct),
            ),
            (b"#!/usr/bin/env node --inspect\n".as_slice(), None),
            (b"#!/usr/bin/env node&evil\n".as_slice(), None),
            (b"#!/bin/sh\n".as_slice(), None),
        ] {
            std::fs::write(package.tree_root.join("cli.js"), prefix).unwrap();
            let result = plan_shims(
                ManagedRoot::new(&root).unwrap(),
                vec![package.clone()],
                Platform::Windows,
            );
            match expected {
                Some(interpreter) => {
                    assert_eq!(result.unwrap().entries[0].interpreter, interpreter)
                }
                None => assert!(matches!(result, Err(PlanError::InvalidPackageMetadata(_)))),
            }
            assert!(!package.bin_dir.join(".bin").exists());
        }
        std::fs::write(
            package.tree_root.join("cli.js"),
            [b"#!".as_slice(), &vec![b' '; 1024], b"node\n"].concat(),
        )
        .unwrap();
        assert!(
            plan_shims(
                ManagedRoot::new(&root).unwrap(),
                vec![package.clone()],
                Platform::Windows
            )
            .is_err()
        );
        std::fs::write(
            package.tree_root.join("cli.js"),
            [b"#!node".as_slice(), &vec![b' '; 1024], b"--inspect\n"].concat(),
        )
        .unwrap();
        assert!(
            plan_shims(
                ManagedRoot::new(&root).unwrap(),
                vec![package.clone()],
                Platform::Windows
            )
            .is_err(),
            "arguments beyond the bounded prefix must not be accepted"
        );
        assert_eq!(
            plan_shims(
                ManagedRoot::new(&root).unwrap(),
                vec![package],
                Platform::Unix
            )
            .unwrap()
            .entries[0]
                .interpreter,
            ShimInterpreter::Direct
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn invalid_package_metadata_error_identifies_package_directory() {
        let root = test_root("invalid-metadata");
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let invalid = ShimPackage {
            tree_root: root.join("bad-package"),
            package_json: r#"{"name":"typescript@*","version":"1.0.0"}"#.to_owned(),
            bin_dir: root.join("node_modules"),
            direct: false,
        };

        let error = plan_shims(
            ManagedRoot::new(&root).unwrap(),
            vec![invalid],
            Platform::Unix,
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("bad-package"), "{error}");
        assert!(error.contains("typescript@*"), "{error}");
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn shims_are_deterministic_and_platform_strategy_is_intent_only() {
        let root = test_root("basic");
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let a = shim_package(
            &root,
            "@scope/tool",
            r#"{"z":"./cli.js","tool":"cli.js"}"#,
            "a",
        );
        let b = shim_package(&root, "other", r#""./cli.js""#, "b");
        let p1 = plan_shims(
            ManagedRoot::new(&root).unwrap(),
            vec![b.clone(), a.clone()],
            Platform::Windows,
        )
        .unwrap();
        let p2 = plan_shims(
            ManagedRoot::new(&root).unwrap(),
            vec![a, b],
            Platform::Windows,
        )
        .unwrap();
        assert_eq!(p1, p2);
        assert_eq!(
            p1.entries[0].strategy,
            ShimStrategy::WindowsCmdAndPowerShell
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn installed_packages_with_nested_overrides_still_plan_shims() {
        let root = test_root("nested-overrides");
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let mut package = shim_package(&root, "rollup", r#""cli.js""#, "rollup");
        package.package_json = r#"{"name":"rollup","version":"4.0.0","bin":"cli.js","overrides":{"glob":{"path-scurry":"^1.10.1"}}}"#.to_owned();
        let plan = plan_shims(
            ManagedRoot::new(&root).unwrap(),
            vec![package],
            Platform::Unix,
        )
        .unwrap();
        assert_eq!(plan.entries.len(), 1);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn nested_package_bin_directories_are_distinct_and_collisions_rejected() {
        let root = test_root("nested");
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let mut a = shim_package(&root, "a", r#"{"cli":"cli.js"}"#, "a");
        let mut b = shim_package(&root, "b", r#"{"cli":"cli.js"}"#, "b");
        b.bin_dir = root.join("node_modules").join("a");
        let plan = plan_shims(
            ManagedRoot::new(&root).unwrap(),
            vec![a.clone(), b],
            Platform::Unix,
        )
        .unwrap();
        assert_eq!(plan.entries.len(), 2);
        a.bin_dir = root.join("node_modules");
        assert!(matches!(
            plan_shims(
                ManagedRoot::new(&root).unwrap(),
                vec![a.clone(), a],
                Platform::Unix
            ),
            Err(PlanError::ShimCollision(_))
        ));
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn windows_shims_reject_command_names_that_differ_only_by_case() {
        let root = test_root("case");
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let upper = shim_package(&root, "upper", r#"{"Tool":"cli.js"}"#, "upper");
        let lower = shim_package(&root, "lower", r#"{"tool":"cli.js"}"#, "lower");
        let managed_root = ManagedRoot::new(&root).unwrap();
        let windows = plan_shims(
            managed_root.clone(),
            vec![upper.clone(), lower.clone()],
            Platform::Windows,
        );
        println!("windows: {windows:?}");
        assert!(matches!(windows, Err(PlanError::ShimCollision(_))));
        assert_eq!(
            plan_shims(managed_root, vec![upper, lower], Platform::Unix)
                .unwrap()
                .entries
                .len(),
            2
        );
        assert_eq!(
            shim_target_key(Path::new("Tool"), ShimStrategy::WindowsCmdAndPowerShell),
            shim_target_key(Path::new("tool"), ShimStrategy::WindowsCmdAndPowerShell)
        );
        assert_eq!(
            shim_target_key(Path::new("Ä"), ShimStrategy::WindowsCmdAndPowerShell),
            shim_target_key(Path::new("ä"), ShimStrategy::WindowsCmdAndPowerShell)
        );
        assert_eq!(
            shim_target_key(Path::new("ΟΣ"), ShimStrategy::WindowsCmdAndPowerShell),
            shim_target_key(Path::new("οσ"), ShimStrategy::WindowsCmdAndPowerShell)
        );
        assert_eq!(
            shim_target_key(Path::new("ς"), ShimStrategy::WindowsCmdAndPowerShell),
            shim_target_key(Path::new("σ"), ShimStrategy::WindowsCmdAndPowerShell)
        );
        assert_ne!(
            shim_target_key(Path::new("𐐀"), ShimStrategy::WindowsCmdAndPowerShell),
            shim_target_key(Path::new("𐐨"), ShimStrategy::WindowsCmdAndPowerShell)
        );
        assert_ne!(
            shim_target_key(Path::new("ß"), ShimStrategy::WindowsCmdAndPowerShell),
            shim_target_key(Path::new("SS"), ShimStrategy::WindowsCmdAndPowerShell)
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn windows_shims_reject_names_that_replace_the_output_extension() {
        let root = test_root("extension");
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let plain = shim_package(&root, "plain", r#"{"tool":"cli.js"}"#, "plain");
        let suffixed = shim_package(&root, "suffixed", r#"{"tool.cmd":"cli.js"}"#, "suffixed");
        let managed_root = ManagedRoot::new(&root).unwrap();
        assert!(matches!(
            plan_shims(
                managed_root.clone(),
                vec![plain.clone(), suffixed.clone()],
                Platform::Windows,
            ),
            Err(PlanError::ShimCollision(_))
        ));
        assert_eq!(
            plan_shims(managed_root, vec![plain, suffixed], Platform::Unix)
                .unwrap()
                .entries
                .len(),
            2
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn missing_bin_targets_are_skipped_and_non_regular_targets_are_rejected() {
        let root = test_root("files");
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let missing = shim_package(&root, "missing", r#""missing.js""#, "missing");
        std::fs::remove_file(missing.tree_root.join("cli.js")).unwrap();
        let missing_plan = plan_shims(
            ManagedRoot::new(&root).unwrap(),
            vec![missing],
            Platform::Unix,
        )
        .unwrap();
        assert!(missing_plan.entries.is_empty());
        let directory = shim_package(&root, "directory", r#""cli.js""#, "directory");
        std::fs::remove_file(directory.tree_root.join("cli.js")).unwrap();
        std::fs::create_dir(directory.tree_root.join("cli.js")).unwrap();
        assert!(matches!(
            plan_shims(
                ManagedRoot::new(&root).unwrap(),
                vec![directory],
                Platform::Unix
            ),
            Err(PlanError::BinTargetNotRegular(_))
        ));
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn windows_shim_collisions_preserve_unpaired_utf16_units() {
        let first = shim_target_key_from_utf16(vec![110, 0xd800, 97]);
        let second = shim_target_key_from_utf16(vec![110, 0xd801, 97]);
        assert_ne!(first, second);
    }

    #[cfg(unix)]
    #[test]
    fn unix_shim_collisions_preserve_non_utf8_path_identity() {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt;

        let first = PathBuf::from(OsString::from_vec(b"node-\xff/.bin/tool".to_vec()));
        let second = PathBuf::from(OsString::from_vec(b"node-\xfe/.bin/tool".to_vec()));
        assert_ne!(
            shim_output_keys(&first, ShimStrategy::UnixSymlink),
            shim_output_keys(&second, ShimStrategy::UnixSymlink),
        );
    }

    #[cfg(unix)]
    #[test]
    fn symlink_bin_targets_are_rejected_without_following_them() {
        use std::os::unix::fs::symlink;
        let root = test_root("link");
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let package = shim_package(&root, "linked", r#""cli.js""#, "linked");
        std::fs::remove_file(package.tree_root.join("cli.js")).unwrap();
        symlink("/etc/passwd", package.tree_root.join("cli.js")).unwrap();
        assert!(matches!(
            plan_shims(
                ManagedRoot::new(&root).unwrap(),
                vec![package],
                Platform::Unix
            ),
            Err(PlanError::BinTargetNotRegular(_))
        ));
        let _ = std::fs::remove_dir_all(root);
    }
}
