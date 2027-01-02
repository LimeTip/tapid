//! Dependencies on the project's own folder and on folders outside the project.
use super::command_support::CliFixture;
use std::{fs, path::PathBuf, process::Output};
use tapid_test_support::TempProject;

/// `outside` holds folders next to nothing else, reached through `../` paths.
struct Linked {
    fixture: CliFixture,
    outside: TempProject,
}

impl Linked {
    fn new(name: &str) -> Self {
        Self {
            fixture: CliFixture::new(name),
            outside: TempProject::new(&format!("{name}-outside")).unwrap(),
        }
    }

    /// A relative declaration, as a project has to write it.
    fn outside(&self, folder: &str) -> String {
        let project = fs::canonicalize(self.fixture.project.path()).unwrap();
        let outside = fs::canonicalize(self.outside.path()).unwrap();
        let common = project
            .components()
            .zip(outside.components())
            .take_while(|(a, b)| a == b)
            .count();
        let up = project.components().skip(common).map(|_| "..");
        let down = outside.components().skip(common);
        let path = up
            .map(PathBuf::from)
            .chain(down.map(|part| PathBuf::from(part.as_os_str())))
            .collect::<PathBuf>();
        format!(
            "file:{}/{folder}",
            path.to_str().unwrap().replace('\\', "/")
        )
    }

    fn manifest(&self, text: &serde_json::Value) {
        let text = text.to_string();
        self.fixture
            .project
            .write("package.json", text.as_bytes())
            .unwrap();
    }

    fn run(&self, args: &[&str]) -> Output {
        self.fixture.command(args).output().unwrap()
    }

    fn succeed(&self, args: &[&str]) -> String {
        let output = self.run(args);
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        assert!(output.status.success(), "{args:?}: {stderr}");
        stderr
    }

    fn installed(&self, name: &str) -> PathBuf {
        self.fixture.project.path().join("node_modules").join(name)
    }
}

/// `plugin` has `tool` as its peer, and `user` depends on it.
fn registry(peer: &str) -> String {
    let mut registry: serde_json::Value =
        serde_json::from_str(include_str!("../fixtures/npm-aliases.json")).unwrap();
    let mut package = registry["packages"][0].clone();
    package["name"] = "plugin".into();
    package["version"] = "1.0.0".into();
    crate::named_archives::set_named_archive(&mut package);
    package["dependencies"] = serde_json::json!({});
    package["peerDependencies"] = serde_json::json!({"tool": peer});
    registry["packages"] = serde_json::json!([package]);
    registry.to_string()
}

fn make_executable(path: &std::path::Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }
    #[cfg(not(unix))]
    let _ = path;
}

#[test]
fn a_project_can_depend_on_itself_and_provide_a_peer() {
    let linked = Linked::new("self-dependency");
    let manifest = |version: &str| {
        serde_json::json!({
            "name": "tool", "version": version, "bin": {"tool": "cli.js"},
            "dependencies": {"plugin": "1.0.0"}, "devDependencies": {"tool": "file:."}
        })
    };
    linked.manifest(&manifest("2.0.0"));
    let project = &linked.fixture.project;
    project.write("cli.js", b"#!/usr/bin/env node\n").unwrap();
    make_executable(&project.path().join("cli.js"));
    project
        .write("registry.json", registry("^2").as_bytes())
        .unwrap();
    linked.succeed(&["install", "--registry-fixture", "registry.json"]);

    let root = fs::canonicalize(project.path()).unwrap();
    assert_eq!(fs::canonicalize(linked.installed("tool")).unwrap(), root);
    assert!(linked.installed("plugin/package.json").is_file());
    let command = linked.installed(".bin/tool");
    #[cfg(unix)]
    assert_eq!(fs::canonicalize(command).unwrap(), root.join("cli.js"));
    #[cfg(windows)]
    assert!(command.with_extension("cmd").is_file());

    // Replacing the tree removes the link, never the project behind it.
    for args in [
        &["install", "--frozen", "--offline"][..],
        &["install", "--registry-fixture", "registry.json"],
    ] {
        linked.succeed(args);
        assert!(project.path().join("cli.js").is_file(), "{args:?}");
        assert!(linked.installed("tool/cli.js").is_file(), "{args:?}");
    }

    // The registry must not stand in for the linked folder when its version is wrong.
    linked.manifest(&manifest("3.0.0"));
    fs::remove_file(project.path().join("tapid.lock")).unwrap();
    let output = linked.run(&["install", "--registry-fixture", "registry.json"]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success());
    assert!(stderr.contains("tool"), "{stderr}");
}

#[test]
fn a_folder_outside_the_project_is_linked_without_being_changed() {
    let linked = Linked::new("outside-folder");
    let write = |path: &str, text: &str| linked.outside.write(path, text.as_bytes()).unwrap();
    // npm does not install what a linked folder needs, so an unknown package is no problem.
    write(
        "pkg/package.json",
        r#"{"name":"other-name","version":"1.0.0","bin":{"helper":"helper.js"},"dependencies":{"not-published":"^1"}}"#,
    );
    write("pkg/helper.js", "#!/usr/bin/env node\n");
    make_executable(&linked.outside.path().join("pkg/helper.js"));
    linked.manifest(&serde_json::json!({
        "name": "app", "version": "1.0.0",
        "dependencies": {"helper": linked.outside("pkg")}
    }));
    for args in [
        &["install"][..],
        &["install", "--frozen", "--offline"],
        &["install", "--frozen"],
        &["ci"],
    ] {
        linked.succeed(args);
        assert_eq!(
            fs::canonicalize(linked.installed("helper")).unwrap(),
            fs::canonicalize(linked.outside.path().join("pkg")).unwrap(),
            "{args:?}"
        );
    }
    let status = linked.run(&["status", "--json"]);
    let status: serde_json::Value = serde_json::from_slice(&status.stdout).unwrap();
    assert_eq!(
        status["data"]["blockers"],
        serde_json::json!([]),
        "{status}"
    );

    linked.succeed(&["remove", "helper"]);
    assert!(fs::symlink_metadata(linked.installed("helper")).is_err());
    let mut left = fs::read_dir(linked.outside.path().join("pkg"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect::<Vec<_>>();
    left.sort();
    assert_eq!(left, ["helper.js", "package.json"]);
}

#[test]
fn a_missing_outside_folder_is_linked_with_a_warning() {
    let linked = Linked::new("missing-folder");
    linked.manifest(&serde_json::json!({
        "name": "app", "version": "1.0.0",
        "dependencies": {"built": linked.outside("dist/pkg")}
    }));
    for args in [&["install"][..], &["install", "--frozen", "--offline"]] {
        let stderr = linked.succeed(args);
        assert!(stderr.contains("does not exist"), "{args:?}: {stderr}");
    }
    linked.outside.write("dist/pkg/index.js", b"").unwrap();
    assert!(linked.installed("built/index.js").is_file());
    assert!(!linked.succeed(&["install"]).contains("does not exist"));
}

#[test]
fn a_workspace_member_can_link_the_project_and_outside_folders() {
    let linked = Linked::new("member-folders");
    linked
        .outside
        .write("lib/package.json", br#"{"name":"lib","version":"1.2.0"}"#)
        .unwrap();
    linked.manifest(
        &serde_json::json!({"name": "app", "version": "1.0.0", "workspaces": ["packages/*"]}),
    );
    let member = |range: &str| {
        // The member is two folders further down than the project.
        let lib = linked.outside("lib").replacen("file:", "file:../../", 1);
        let text = serde_json::json!({
            "name": "web", "version": "1.0.0",
            "dependencies": {"app": "file:../..", "lib": lib},
            "peerDependencies": {"lib": range}
        });
        linked
            .fixture
            .project
            .write("packages/web/package.json", text.to_string().as_bytes())
            .unwrap();
    };
    member("^1.0.0");
    for args in [&["install"][..], &["install", "--frozen", "--offline"]] {
        linked.succeed(args);
        for name in ["app", "lib", "web"] {
            assert!(
                linked.installed(name).join("package.json").is_file(),
                "{args:?} {name}"
            );
        }
    }
    member("^2.0.0");
    let output = linked.run(&["install"]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success());
    assert!(stderr.contains("version 1.2.0"), "{stderr}");
}
