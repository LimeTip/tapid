//! What `add` and its equivalents save when no version is asked for.
use super::command_support::CliFixture;
use std::{fs, process::Output};

/// The fixture registry has shared 1.0.0 and 2.0.0, and parent 1.0.0, which
/// needs shared 2.0.0.
fn project(manifest: &str) -> CliFixture {
    let fixture = CliFixture::new("added-requirements");
    fixture
        .project
        .write("package.json", manifest.as_bytes())
        .unwrap();
    fixture
        .project
        .write(
            "registry.json",
            include_bytes!("../fixtures/npm-import/registry.json"),
        )
        .unwrap();
    fixture
}

fn run(fixture: &CliFixture, args: &[&str]) -> Output {
    let output = fixture
        .command(&[args, &["--registry-fixture", "registry.json"]].concat())
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{args:?}: {}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

fn read(fixture: &CliFixture, path: &str) -> serde_json::Value {
    serde_json::from_slice(&fs::read(fixture.project.path().join(path)).unwrap()).unwrap()
}

const EMPTY: &str = r#"{"name":"app","version":"1.0.0"}"#;

#[test]
fn a_package_without_a_version_is_saved_with_a_caret_range() {
    for (args, section, name, saved) in [
        (vec!["add", "shared"], "dependencies", "shared", "^2.0.0"),
        (
            vec!["add", "shared@latest"],
            "dependencies",
            "shared",
            "^2.0.0",
        ),
        (
            vec!["add", "--dev", "shared"],
            "devDependencies",
            "shared",
            "^2.0.0",
        ),
        (
            vec!["add", "--peer", "shared"],
            "peerDependencies",
            "shared",
            "^2.0.0",
        ),
        (
            vec!["add", "local@npm:shared"],
            "dependencies",
            "local",
            "npm:shared@^2.0.0",
        ),
        (
            vec!["add", "local@npm:shared@latest"],
            "dependencies",
            "local",
            "npm:shared@^2.0.0",
        ),
        (
            vec!["install", "shared"],
            "dependencies",
            "shared",
            "^2.0.0",
        ),
        (
            vec!["install", "shared@latest"],
            "dependencies",
            "shared",
            "^2.0.0",
        ),
        (
            vec!["edit-dependencies", "--file", "request.json"],
            "devDependencies",
            "shared",
            "^2.0.0",
        ),
    ] {
        let fixture = project(EMPTY);
        fixture
            .project
            .write(
                "request.json",
                br#"{"version":1,"edits":[{"op":"add","section":"devDependencies","spec":"shared"}]}"#,
            )
            .unwrap();
        run(&fixture, &args);
        assert_eq!(
            read(&fixture, "package.json")[section][name],
            saved,
            "{args:?}"
        );
        // The lock was written for the saved manifest.
        run(&fixture, &["install", "--frozen"]);
    }
}

#[test]
fn a_requested_version_range_or_tag_is_saved_as_typed() {
    for requirement in ["1.0.0", "^1.0.0", "1.x", "*", "next"] {
        let fixture = project(EMPTY);
        let mut registry = read(&fixture, "registry.json");
        registry["packages"][1]["dist_tags"] = serde_json::json!(["next"]);
        fixture
            .project
            .write("registry.json", registry.to_string().as_bytes())
            .unwrap();
        run(&fixture, &["add", &format!("shared@{requirement}")]);
        assert_eq!(
            read(&fixture, "package.json")["dependencies"]["shared"],
            requirement
        );
    }
}

#[test]
fn the_saved_range_follows_the_latest_tag_and_not_the_highest_version() {
    for spec in ["shared", "shared@latest"] {
        let fixture = project(EMPTY);
        let mut registry = read(&fixture, "registry.json");
        registry["packages"][1]["dist_tags"] = serde_json::json!(["latest"]);
        fixture
            .project
            .write("registry.json", registry.to_string().as_bytes())
            .unwrap();
        run(&fixture, &["add", spec]);
        assert_eq!(
            read(&fixture, "package.json")["dependencies"]["shared"],
            "^1.0.0"
        );
    }
}

#[test]
fn adding_a_declared_package_again_moves_it_to_the_current_version() {
    let fixture = project(
        r#"{"name":"app","version":"1.0.0","dependencies":{"shared":"^1.0.0","local":"npm:shared@^1.0.0"}}"#,
    );
    run(&fixture, &["install"]);
    let output = run(&fixture, &["--json", "add", "shared"]);
    let manifest = read(&fixture, "package.json");
    assert_eq!(manifest["dependencies"]["shared"], "^2.0.0");
    assert_eq!(manifest["dependencies"]["local"], "npm:shared@^1.0.0");
    assert_eq!(
        read(&fixture, "node_modules/shared/package.json")["version"],
        "2.0.0"
    );
    assert_eq!(
        read(&fixture, "node_modules/local/package.json")["version"],
        "1.0.0"
    );
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["warnings"], serde_json::json!([]));

    let again = run(&fixture, &["install", "shared"]);
    let text = String::from_utf8_lossy(&again.stdout);
    assert!(!text.contains("package.json"), "{text}");
}

#[test]
fn new_transitive_packages_are_not_reported_as_update_side_effects() {
    let fixture = project(r#"{"name":"app","version":"1.0.0","dependencies":{"native":"1.0.0"}}"#);
    run(&fixture, &["install"]);
    let output = run(&fixture, &["--json", "add", "parent"]);
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(
        !result["warnings"]
            .to_string()
            .contains("UPDATE_GRAPH_CHANGE"),
        "{result}"
    );
}

#[test]
fn a_dry_run_reports_the_range_that_add_saves() {
    for args in [
        vec!["--json", "add", "shared", "--dry-run"],
        vec!["--json", "install", "shared", "--dry-run"],
    ] {
        let fixture = project(EMPTY);
        let output = run(&fixture, &args);
        let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(result["data"]["declarations"][0]["after"], "^2.0.0");
        let operation = &result["data"]["starting_state"]["operation"];
        assert_eq!(operation["mode"], "online", "{result}");
        assert_eq!(operation["update"], serde_json::Value::Null);
        assert_eq!(read(&fixture, "package.json").to_string(), EMPTY);
    }
}

#[test]
fn a_member_saves_its_own_version_and_keeps_local_packages_unpinned() {
    let fixture = project(
        r#"{"name":"root","version":"1.0.0","workspaces":["packages/*"],"dependencies":{"shared":"1.0.0"}}"#,
    );
    for name in ["web", "ui"] {
        fixture
            .project
            .write(
                format!("packages/{name}/package.json"),
                format!(r#"{{"name":"{name}","version":"1.0.0"}}"#).as_bytes(),
            )
            .unwrap();
    }
    run(&fixture, &["add", "shared", "ui", "--workspace", "web"]);
    let member = read(&fixture, "packages/web/package.json");
    assert_eq!(member["dependencies"]["shared"], "^2.0.0");
    assert_eq!(member["dependencies"]["ui"], "*");
    assert_eq!(
        read(&fixture, "package.json")["dependencies"]["shared"],
        "1.0.0"
    );
    run(&fixture, &["install", "--frozen"]);
}

#[test]
fn an_addition_leaves_the_same_package_alone_in_the_rest_of_the_workspace() {
    let root = |range: &str| {
        format!(
            r#"{{"name":"root","version":"1.0.0","workspaces":["packages/*"],"dependencies":{{"shared":"{range}"}}}}"#
        )
    };
    let web = |range: &str| {
        format!(r#"{{"name":"web","version":"1.0.0","dependencies":{{"shared":"{range}"}}}}"#)
    };
    // One of the two adds the package; the other accepts any version and has 1.0.0 locked.
    for (args, added, other) in [
        (
            vec!["add", "shared", "--workspace", "web"],
            "packages/web/node_modules/shared/package.json",
            "node_modules/shared/package.json",
        ),
        (
            vec!["add", "shared"],
            "node_modules/shared/package.json",
            "packages/web/node_modules/shared/package.json",
        ),
    ] {
        let fixture = project(&root("1.0.0"));
        let member = "packages/web/package.json";
        fixture
            .project
            .write(member, web("1.0.0").as_bytes())
            .unwrap();
        run(&fixture, &["install"]);
        fixture
            .project
            .write("package.json", root("*").as_bytes())
            .unwrap();
        fixture.project.write(member, web("*").as_bytes()).unwrap();
        run(&fixture, &["install"]);
        run(&fixture, &args);
        assert_eq!(read(&fixture, added)["version"], "2.0.0", "{args:?}");
        assert_eq!(read(&fixture, other)["version"], "1.0.0", "{args:?}");
    }
}
