//! What a person reads when a command fails: the problem, then the next step.
use super::command_support::CliFixture;

const NPM: &str = "https://registry.npmjs.org";

fn project(manifest: Option<&str>) -> CliFixture {
    let fixture = CliFixture::new("error-messages");
    if let Some(manifest) = manifest {
        fixture
            .project
            .write("package.json", manifest.as_bytes())
            .unwrap();
    }
    let package = |name: &str, version: &str| {
        serde_json::json!({"registry": NPM, "name": name, "version": version, "artifact": "unused",
            "integrity": format!("sha512-{}==", "A".repeat(86))})
    };
    let mut parent = package("parent", "1.0.0");
    parent["dependencies"] = serde_json::json!({"shared": "5.0.0"});
    let mut plugin = package("plugin", "1.0.0");
    plugin["peerDependencies"] = serde_json::json!({"shared": "^1.0.0"});
    let registry = serde_json::json!({"packages": [
        package("shared", "1.0.0"), package("shared", "2.0.0"), parent, plugin
    ]});
    fixture
        .project
        .write("registry.json", registry.to_string().as_bytes())
        .unwrap();
    fixture
}

fn failure(fixture: &CliFixture, args: &[&str]) -> String {
    let output = fixture.command(args).output().unwrap();
    assert_eq!(output.status.code(), Some(1), "{args:?}: {output:?}");
    let root = fixture.project.path().canonicalize().unwrap();
    String::from_utf8(output.stderr)
        .unwrap()
        .split_inclusive('\n')
        .filter(|line| !line.contains(" progress: "))
        .collect::<String>()
        .replace(&root.display().to_string(), "<project>")
}

const APP: &str = r#"{"name":"app","version":"1.0.0","dependencies":{"shared":"2.0.0"}}"#;

#[test]
fn a_package_that_cannot_be_selected_names_the_problem_and_a_next_step() {
    for (package, expected) in [
        (
            "shared@9",
            "error: no version of shared matches 9 (newest: 2.0.0, 1.0.0)\n\
             next: Use an available version, such as shared@^2.0.0.\n\
             diagnostic: RESOLUTION_FAILED\n",
        ),
        (
            "shared@nosuchtag",
            "error: shared has no version tagged nosuchtag (newest: 2.0.0, 1.0.0)\n\
             next: Use an available version, such as shared@^2.0.0.\n\
             diagnostic: RESOLUTION_FAILED\n",
        ),
        (
            "missing-package",
            "error: package missing-package was not found on https://registry.npmjs.org\n\
             next: Check the name. If the package is private, configure its registry in tapid.toml.\n\
             diagnostic: RESOLUTION_FAILED\n",
        ),
        (
            "parent",
            "error: no version of shared matches 5.0.0 (newest: 2.0.0, 1.0.0); parent@1.0.0 needs it\n\
             next: Use another version of parent, or set a version of shared in \"overrides\" in package.json.\n\
             diagnostic: RESOLUTION_FAILED\n",
        ),
        (
            "plugin",
            "error: plugin@1.0.0 needs shared ^1.0.0 as a peer dependency, but the project has shared 2.0.0\n\
             next: Change shared to ^1.0.0, or use a version of plugin that works with shared 2.0.0.\n\
             diagnostic: PEER_DEPENDENCY_UNSATISFIED\n",
        ),
        (
            "shared@not a range!",
            "error: 'shared' in dependencies: \"not a range!\" is not a supported version, range or tag, such as 1.2.3, ^1.2.0 or latest\n\
             diagnostic: INVALID_REQUEST\n",
        ),
    ] {
        let fixture = project(Some(APP));
        assert_eq!(
            failure(
                &fixture,
                &["add", package, "--registry-fixture", "registry.json"]
            ),
            expected
        );
        assert_eq!(
            std::fs::read_to_string(fixture.project.path().join("package.json")).unwrap(),
            APP
        );
    }
}

#[test]
fn a_failed_install_starts_with_the_error() {
    let fixture = project(Some(
        r#"{"name":"app","version":"1.0.0","dependencies":{"shared":"9"}}"#,
    ));
    assert_eq!(
        failure(
            &fixture,
            &["install", "--registry-fixture", "registry.json"]
        ),
        "error: no version of shared matches 9 (newest: 2.0.0, 1.0.0)\n\
         next: Use an available version, such as shared@^2.0.0.\n\
         diagnostic: RESOLUTION_FAILED\n\
         Project files unchanged.\n"
    );
}

#[test]
fn a_missing_manifest_or_lockfile_says_how_to_create_it() {
    let empty = project(None);
    for (args, code, state) in [
        (
            vec!["install"],
            "MANIFEST_INVALID",
            "Project files unchanged.\n",
        ),
        (vec!["add", "shared"], "PROJECT_UNAVAILABLE", ""),
        (vec!["why", "shared"], "PROJECT_UNAVAILABLE", ""),
        (vec!["outdated"], "PROJECT_UNAVAILABLE", ""),
    ] {
        assert_eq!(
            failure(&empty, &args),
            format!(
                "error: there is no package.json in <project>\n\
                 next: Run 'tapid init' to create one, or pass the project's folder with --project-dir.\n\
                 diagnostic: {code}\n{state}"
            ),
            "{args:?}"
        );
    }
    assert_eq!(
        failure(&empty, &["run", "test"]),
        "error: there is no package.json in <project>\n\
         next: Run 'tapid init' to create one, or pass the project's folder with --project-dir.\n"
    );

    let unlocked = project(Some(APP));
    for args in [vec!["why", "shared"], vec!["outdated"]] {
        assert_eq!(
            failure(&unlocked, &args),
            "error: there is no tapid.lock in <project>\n\
             next: Run 'tapid install' online to create tapid.lock.\n\
             diagnostic: LOCKFILE_MISSING\n",
            "{args:?}"
        );
    }
}

#[test]
fn a_missing_script_lists_the_ones_that_exist() {
    let fixture = project(Some(
        "{\"name\":\"app\",\"version\":\"1.0.0\",\"scripts\":{\"test\":\"x\",\"build\\u001b\":\"x\"}}",
    ));
    assert_eq!(
        failure(&fixture, &["run", "tset"]),
        "error: package.json has no script named tset\n\
         next: Run one of its scripts: build, test.\n"
    );
}
