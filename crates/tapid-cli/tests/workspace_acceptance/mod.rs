use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
};
use tapid_test_support::{TempHome, TempProject};

struct Fixture {
    project: TempProject,
    home: TempHome,
}

impl Fixture {
    fn new() -> Self {
        let project = TempProject::new("workspace-reference").unwrap();
        for (path, bytes) in [
            (
                "package.json",
                include_bytes!("../fixtures/workspace/package.json").as_slice(),
            ),
            (
                "probe.js",
                include_bytes!("../fixtures/workspace/probe.js").as_slice(),
            ),
            (
                "apps/news/package.json",
                include_bytes!("../fixtures/workspace/apps/news/package.json").as_slice(),
            ),
            (
                "apps/news/probe.js",
                include_bytes!("../fixtures/workspace/apps/news/probe.js").as_slice(),
            ),
            (
                "packages/ui/package.json",
                include_bytes!("../fixtures/workspace/packages/ui/package.json").as_slice(),
            ),
            (
                "packages/ui/index.js",
                include_bytes!("../fixtures/workspace/packages/ui/index.js").as_slice(),
            ),
            (
                "registry.json",
                include_bytes!("../fixtures/workspace/registry.json").as_slice(),
            ),
        ] {
            project.write(path, bytes).unwrap();
        }
        Self {
            project,
            home: TempHome::new("workspace-reference").unwrap(),
        }
    }

    fn command(&self, args: &[&str], online: bool) -> Output {
        let mut command = Command::new(env!("CARGO_BIN_EXE_tapid"));
        command
            .args(args)
            .arg("--store-dir")
            .arg(self.home.path().join("store"))
            .current_dir(self.project.path())
            .env_clear()
            .env("HOME", self.home.path())
            .env("USERPROFILE", self.home.path());
        for key in ["PATH", "SystemRoot", "LLVM_PROFILE_FILE"] {
            if let Some(value) = std::env::var_os(key) {
                command.env(key, value);
            }
        }
        if online {
            command
                .arg("--registry-fixture")
                .arg(self.project.path().join("registry.json"));
        }
        command.output().unwrap()
    }

    fn succeeds(&self, args: &[&str], online: bool) {
        let output = self.command(args, online);
        assert!(
            output.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    fn assert_imports(&self, phase: &str) {
        let root = self.project.path();
        assert_eq!(
            fs::canonicalize(root.join("node_modules/@example/ui")).unwrap(),
            fs::canonicalize(root.join("packages/ui")).unwrap()
        );
        assert!(!root.join("apps/news/tapid.lock").exists());
        assert!(!root.join("apps/news/node_modules").exists());
        for (cwd, marker) in [
            (root.to_path_buf(), "ROOT_WORKSPACE_OK"),
            (root.join("apps/news"), "NEWS_WORKSPACE_OK"),
        ] {
            if let Some(output) = super::node_assertion_output(
                Command::new("node").arg("probe.js").current_dir(cwd),
                std::env::var_os("TAPID_REQUIRE_NODE_ASSERTIONS").is_some(),
                "workspace-reference",
            ) {
                assert!(
                    output.status.success(),
                    "{phase}: {}",
                    String::from_utf8_lossy(&output.stderr)
                );
                assert_eq!(String::from_utf8_lossy(&output.stdout).trim(), marker);
                eprintln!(
                    "TAPID_NODE_ASSERTION_OK workspace-reference phase={phase} output={marker}"
                );
            }
        }
        let lock: serde_json::Value =
            serde_json::from_slice(&fs::read(root.join("tapid.lock")).unwrap()).unwrap();
        assert_eq!(lock["workspacePackages"].as_object().unwrap().len(), 2);
        assert_eq!(lock["packages"].as_object().unwrap().len(), 1);
        let news = lock["workspacePackages"]
            .as_object()
            .unwrap()
            .values()
            .find(|package| package["source"]["name"] == "news")
            .unwrap();
        let manifest: serde_json::Value =
            serde_json::from_slice(&fs::read(root.join("apps/news/package.json")).unwrap())
                .unwrap();
        if manifest["dependencies"].get("@example/ui").is_some() {
            assert!(
                news["dependencies"]["@example/ui"]
                    .as_str()
                    .unwrap()
                    .contains("workspace:packages/ui:@example/ui@1.2.0")
            );
        } else {
            assert!(news["dependencies"].get("@example/ui").is_none());
        }
        assert!(
            news["dependencies"]["external"]
                .as_str()
                .unwrap()
                .contains("external@1.0.0")
        );
    }
}

#[test]
fn workspace_reference_install_replay_and_lifecycle_keep_node_imports() {
    let fixture = Fixture::new();
    fixture.succeeds(&["install"], true);
    fixture.assert_imports("root-online");
    let root_manifest = fs::read(fixture.project.path().join("package.json")).unwrap();
    let lock = fs::read(fixture.project.path().join("tapid.lock")).unwrap();
    fixture.succeeds(&["install", "--workspace", "news"], true);
    assert_eq!(
        fs::read(fixture.project.path().join("tapid.lock")).unwrap(),
        lock
    );
    fixture.assert_imports("member-online");

    // Replay must rebuild the links and registry tree, without access to fixture metadata.
    fs::remove_file(fixture.project.path().join("registry.json")).unwrap();
    for selector in [vec![], vec!["--workspace", "news"]] {
        for flag in ["--offline", "--frozen"] {
            fs::remove_dir_all(fixture.project.path().join("node_modules")).unwrap();
            let mut args = vec!["install", flag];
            args.extend_from_slice(&selector);
            fixture.succeeds(&args, false);
            assert_eq!(
                fs::read(fixture.project.path().join("tapid.lock")).unwrap(),
                lock
            );
            fixture.assert_imports(flag);
        }
    }
    fixture
        .project
        .write(
            "registry.json",
            include_bytes!("../fixtures/workspace/registry.json"),
        )
        .unwrap();
    for selector in [vec![], vec!["--workspace", "news"]] {
        let unaffected = if selector.is_empty() {
            "apps/news/package.json"
        } else {
            "package.json"
        };
        let expected = fs::read(fixture.project.path().join(unaffected)).unwrap();
        for command in [
            vec!["add", "@example/ui@^1.0.0"],
            vec!["update", "@example/ui"],
            vec!["remove", "@example/ui"],
            vec!["add", "@example/ui@^1.0.0"],
            vec!["prune"],
        ] {
            let mut args = command;
            args.extend_from_slice(&selector);
            fixture.succeeds(&args, args[0] != "prune");
            // Removing the declaration does not remove a discovered workspace link.
            fixture.assert_imports(args[0]);
            assert_eq!(
                fs::read(fixture.project.path().join(unaffected)).unwrap(),
                expected
            );
        }
    }
    assert_ne!(
        fs::read(fixture.project.path().join("package.json")).unwrap(),
        root_manifest
    );
}

// Capture file bytes and link targets without traversing workspace symlinks.
fn snapshot(path: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    fn visit(base: &Path, path: &Path, result: &mut BTreeMap<PathBuf, Vec<u8>>) {
        let metadata = fs::symlink_metadata(path).unwrap();
        let relative = path.strip_prefix(base).unwrap().to_path_buf();
        if metadata.file_type().is_symlink() {
            result.insert(
                relative,
                format!("link:{}", fs::read_link(path).unwrap().display()).into_bytes(),
            );
        } else if metadata.is_dir() {
            result.insert(relative, b"directory".to_vec());
            for entry in fs::read_dir(path).unwrap() {
                visit(base, &entry.unwrap().path(), result);
            }
        } else {
            result.insert(relative, fs::read(path).unwrap());
        }
    }
    let mut result = BTreeMap::new();
    visit(path, path, &mut result);
    result
}

#[test]
fn unsupported_workspace_glob_preserves_manifests_lock_store_and_activation() {
    let fixture = Fixture::new();
    fixture.succeeds(&["install"], true);
    let root = fixture.project.path();
    let mut manifest: serde_json::Value =
        serde_json::from_slice(&fs::read(root.join("package.json")).unwrap()).unwrap();
    manifest["workspaces"] = serde_json::json!(["apps/*", "packages/[u]i"]);
    fixture
        .project
        .write("package.json", &serde_json::to_vec(&manifest).unwrap())
        .unwrap();
    let before = snapshot(root);
    let store_before = snapshot(&fixture.home.path().join("store"));
    for args in [
        vec!["install"],
        vec!["install", "--frozen"],
        vec!["install", "--offline"],
        vec!["add", "@example/ui@^1.0.0", "--workspace", "news"],
        vec!["remove", "@example/ui", "--workspace", "news"],
        vec!["update", "--workspace", "news"],
        vec!["prune", "--workspace", "news"],
    ] {
        let output = fixture.command(&args, false);
        assert!(!output.status.success(), "{args:?}");
        assert!(
            String::from_utf8_lossy(&output.stderr)
                .contains("unsupported workspace pattern 'packages/[u]i'"),
            "{args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(snapshot(root), before, "{args:?} changed project state");
        assert_eq!(
            snapshot(&fixture.home.path().join("store")),
            store_before,
            "{args:?} changed store state"
        );
    }
}

#[cfg(unix)]
#[test]
fn symlinked_workspace_manifest_preserves_existing_installation() {
    use std::os::unix::fs::symlink;
    for target in ["real.json", "directory", "missing.json"] {
        let fixture = Fixture::new();
        fixture.succeeds(&["install"], true);
        let root = fixture.project.path();
        fs::rename(
            root.join("packages/ui/package.json"),
            root.join("packages/ui/real.json"),
        )
        .unwrap();
        fs::create_dir(root.join("packages/ui/directory")).unwrap();
        symlink(target, root.join("packages/ui/package.json")).unwrap();
        let before = snapshot(root);
        let store_before = snapshot(&fixture.home.path().join("store"));
        for args in [
            vec!["install"],
            vec!["install", "--frozen"],
            vec!["install", "--offline"],
            vec!["add", "@example/ui@^1.0.0", "--workspace", "news"],
        ] {
            let output = fixture.command(&args, false);
            assert!(!output.status.success(), "{args:?}");
            assert!(
                String::from_utf8_lossy(&output.stderr)
                    .contains("workspace manifest must be a regular file, not a symlink"),
                "{args:?}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert_eq!(snapshot(root), before, "{args:?} changed project state");
            assert_eq!(
                snapshot(&fixture.home.path().join("store")),
                store_before,
                "{args:?} changed store state"
            );
        }
    }
}

#[cfg(unix)]
#[test]
fn root_run_rejects_symlinked_manifest_before_script_or_policy_loading() {
    use std::os::unix::fs::symlink;
    for target in ["real.json", "directory", "missing.json"] {
        let project = TempProject::new("root-run-manifest-symlink").unwrap();
        let home = TempHome::new("root-run-manifest-symlink").unwrap();
        project
            .write(
                "real.json",
                br#"{"name":"root","version":"1.0.0","scripts":{"probe":"exit 0"}}"#,
            )
            .unwrap();
        project
            .write("tapid.toml", b"invalid policy must not be parsed")
            .unwrap();
        fs::create_dir(project.path().join("directory")).unwrap();
        symlink(target, project.path().join("package.json")).unwrap();
        let before = snapshot(project.path());
        let mut command = Command::new(env!("CARGO_BIN_EXE_tapid"));
        command
            .args(["run", "probe"])
            .current_dir(project.path())
            .env_clear()
            .env("HOME", home.path());
        // Coverage profiles belong outside the project whose state is asserted below.
        if let Some(profile_file) = std::env::var_os("LLVM_PROFILE_FILE") {
            command.env("LLVM_PROFILE_FILE", profile_file);
        }
        let output = command.output().unwrap();
        assert_eq!(output.status.code(), Some(1));
        assert!(
            String::from_utf8_lossy(&output.stderr)
                .contains("manifest must be a regular file, not a symlink"),
            "{target}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(output.stdout.is_empty());
        assert_eq!(snapshot(project.path()), before);
    }
}

struct MemberVersions {
    project: TempProject,
    home: TempHome,
}

impl MemberVersions {
    fn new() -> Self {
        let project = TempProject::new("workspace-member-versions").unwrap();
        project
            .write(
                "package.json",
                br#"{"name":"root","version":"1.0.0","private":true,"workspaces":["packages/*"],"dependencies":{"h3":"2.0.0"}}"#,
            )
            .unwrap();
        for (member, range) in [("a", "^1"), ("b", "^2"), ("c", "1.0.0")] {
            project
                .write(
                    format!("packages/{member}/package.json"),
                    serde_json::json!({"name":member,"version":"1.0.0","private":true,"dependencies":{"h3":range}}).to_string().as_bytes(),
                )
                .unwrap();
        }
        // The member-only h3@1 has a transitive dependency, which the root layout
        // must not try to stage.
        let mut registry: serde_json::Value =
            serde_json::from_slice(include_bytes!("../fixtures/npm-aliases.json")).unwrap();
        for package in registry["packages"].as_array_mut().unwrap() {
            if package["name"] == "h3" && package["version"] == "1.0.0" {
                package["dependencies"] = serde_json::json!({"@actual/scoped": "^1"});
            }
        }
        project
            .write("registry.json", registry.to_string().as_bytes())
            .unwrap();
        Self {
            project,
            home: TempHome::new("workspace-member-versions").unwrap(),
        }
    }

    fn run(&self, args: &[&str]) -> Output {
        self.command(args, true)
    }

    fn run_without_registry(&self, args: &[&str]) -> Output {
        self.command(args, false)
    }

    fn command(&self, args: &[&str], registry: bool) -> Output {
        let mut command = Command::new(env!("CARGO_BIN_EXE_tapid"));
        command
            .args(args)
            .arg("--store-dir")
            .arg(self.home.path().join("store"))
            .current_dir(self.project.path())
            .env_clear()
            .env("HOME", self.home.path())
            .env("USERPROFILE", self.home.path());
        for key in ["PATH", "SystemRoot", "LLVM_PROFILE_FILE"] {
            if let Some(value) = std::env::var_os(key) {
                command.env(key, value);
            }
        }
        if registry {
            command
                .arg("--registry-fixture")
                .arg(self.project.path().join("registry.json"));
        }
        command.output().unwrap()
    }

    fn succeeds(&self, args: &[&str]) {
        let output = self.run(args);
        assert!(
            output.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    /// The h3 version Node would load from each directory, or None when nothing is placed there.
    fn placed(&self, directory: &str) -> Option<String> {
        let path = self
            .project
            .path()
            .join(directory)
            .join("node_modules/h3/package.json");
        let manifest: serde_json::Value = serde_json::from_slice(&fs::read(path).ok()?).ok()?;
        Some(manifest["version"].as_str()?.to_owned())
    }

    fn assert_placements(&self, phase: &str) {
        assert_eq!(self.placed("").as_deref(), Some("2.0.0"), "{phase}: root");
        assert_eq!(
            self.placed("packages/a").as_deref(),
            Some("1.0.0"),
            "{phase}: a"
        );
        assert_eq!(
            self.placed("packages/c").as_deref(),
            Some("1.0.0"),
            "{phase}: c"
        );
        assert_eq!(
            self.placed("packages/b"),
            None,
            "{phase}: b shares the root's version and resolves upward"
        );
    }
}

#[test]
fn members_with_incompatible_ranges_install_replay_and_survive_edits() {
    let fixture = MemberVersions::new();
    fixture.succeeds(&["install"]);
    fixture.assert_placements("install");

    let lock: serde_json::Value =
        serde_json::from_slice(&fs::read(fixture.project.path().join("tapid.lock")).unwrap())
            .unwrap();
    let member_targets: std::collections::BTreeSet<_> = lock["workspacePackages"]
        .as_object()
        .unwrap()
        .values()
        .filter_map(|member| member["dependencies"]["h3"].as_str())
        .collect();
    assert_eq!(member_targets.len(), 2, "members bind two h3 versions");
    let lock_bytes = fs::read(fixture.project.path().join("tapid.lock")).unwrap();

    for flag in ["--frozen", "--offline"] {
        for directory in [
            "node_modules",
            "packages/a/node_modules",
            "packages/c/node_modules",
        ] {
            let _ = fs::remove_dir_all(fixture.project.path().join(directory));
        }
        fixture.succeeds(&["install", flag]);
        fixture.assert_placements(flag);
        assert_eq!(
            fs::read(fixture.project.path().join("tapid.lock")).unwrap(),
            lock_bytes,
            "{flag} replay leaves the lock unchanged"
        );
    }

    // Edits re-resolve every scope and keep unrelated members' bindings.
    fixture.succeeds(&["update"]);
    fixture.assert_placements("update");
    let pruned = fixture.run_without_registry(&["prune"]);
    assert!(
        pruned.status.success(),
        "{}",
        String::from_utf8_lossy(&pruned.stderr)
    );
    fixture.assert_placements("prune");
}

#[test]
fn incompatible_requirements_inside_one_member_still_fail_without_changes() {
    let fixture = MemberVersions::new();
    fixture
        .project
        .write(
            "packages/a/package.json",
            br#"{"name":"a","version":"1.0.0","private":true,"dependencies":{"h3":"^1"},"devDependencies":{"h3":"^2"}}"#,
        )
        .unwrap();
    let output = fixture.run(&["install"]);
    assert!(!output.status.success());
    assert!(!fixture.project.path().join("tapid.lock").exists());
    assert!(!fixture.project.path().join("node_modules").exists());
}
