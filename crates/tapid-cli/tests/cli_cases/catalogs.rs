//! `catalog:` ranges through install, replay and the commands that edit `package.json`.
use super::command_support::CliFixture;
use std::{fs, process::Output};

const PNPM: &str = "pnpm-workspace.yaml";
/// The root and its member both take `shared` from the catalog.
const ROOT: &str = r#"{"name":"root","private":true,"dependencies":{"shared":"catalog:"}}"#;
const MEMBER: &str = r#"{"name":"web","version":"1.0.0","dependencies":{"shared":"catalog:"}}"#;

/// The fixture registry has shared 1.0.0 and 2.0.0, and parent 1.0.0, which
/// needs shared 2.0.0.
fn project(range: &str) -> CliFixture {
    let fixture = CliFixture::new("catalogs");
    let registry = include_str!("../fixtures/npm-import/registry.json");
    for (path, text) in [
        ("package.json", ROOT),
        ("apps/web/package.json", MEMBER),
        ("registry.json", registry),
        (PNPM, &catalog(range)),
    ] {
        fixture.project.write(path, text.as_bytes()).unwrap();
    }
    fixture
}

fn catalog(range: &str) -> String {
    format!("packages:\n  - 'apps/*'\ncatalog:\n  shared: {range:?}\n")
}

fn run(fixture: &CliFixture, args: &[&str]) -> Output {
    fixture
        .command(&[args, &["--registry-fixture", "registry.json"]].concat())
        .output()
        .unwrap()
}

fn succeed(fixture: &CliFixture, args: &[&str]) -> String {
    let output = run(fixture, args);
    let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
    assert!(
        output.status.success(),
        "{args:?}: {}{}",
        text(&output.stdout),
        text(&output.stderr)
    );
    text(&output.stdout)
}

fn read(fixture: &CliFixture, path: &str) -> serde_json::Value {
    serde_json::from_slice(&fs::read(fixture.project.path().join(path)).unwrap()).unwrap()
}

fn installed(fixture: &CliFixture) -> String {
    read(fixture, "node_modules/shared/package.json")["version"]
        .as_str()
        .unwrap()
        .to_owned()
}

#[test]
fn a_catalog_range_installs_and_replays_for_the_root_and_its_members() {
    let fixture = project("^1.0.0");
    succeed(&fixture, &["install"]);
    assert_eq!(installed(&fixture), "1.0.0");
    assert!(fixture.project.path().join("node_modules/web").exists());
    for args in [
        &["install"][..],
        &["install", "--frozen"],
        &["install", "--offline"],
    ] {
        succeed(&fixture, args);
    }
    let status = fixture.command(&["status", "--json"]).output().unwrap();
    let status: serde_json::Value = serde_json::from_slice(&status.stdout).unwrap();
    assert_eq!(
        status["data"]["manifest_lock_agreement"], "match",
        "{status}"
    );
    // Nothing above rewrites what the project declares.
    for (path, text) in [("package.json", ROOT), ("apps/web/package.json", MEMBER)] {
        assert_eq!(
            fs::read_to_string(fixture.project.path().join(path)).unwrap(),
            text
        );
    }
}

#[test]
fn a_changed_catalog_makes_the_lock_stale_although_no_package_json_changed() {
    for root in [ROOT, r#"{"name":"root","private":true}"#] {
        let fixture = project("^1.0.0");
        fixture
            .project
            .write("package.json", root.as_bytes())
            .unwrap();
        succeed(&fixture, &["install"]);
        fixture
            .project
            .write(PNPM, catalog("^2.0.0").as_bytes())
            .unwrap();
        let frozen = run(&fixture, &["install", "--frozen"]);
        assert!(!frozen.status.success(), "{root}");
        let preview = succeed(&fixture, &["install", "--dry-run"]);
        assert!(preview.contains("2.0.0"), "{root}: {preview}");
        succeed(&fixture, &["install"]);
        assert_eq!(installed(&fixture), "2.0.0", "{root}");
        succeed(&fixture, &["install", "--frozen"]);
    }
}

#[test]
fn edits_keep_catalog_references_and_updates_stay_in_their_range() {
    let fixture = project("^1.0.0");
    succeed(&fixture, &["install"]);
    succeed(&fixture, &["add", "parent"]);
    let dependencies = &read(&fixture, "package.json")["dependencies"];
    assert_eq!(dependencies["shared"], "catalog:");
    assert_eq!(dependencies["parent"], "^1.0.0");

    for args in [&["update"][..], &["update", "--latest"]] {
        succeed(&fixture, args);
        assert_eq!(
            read(&fixture, "package.json")["dependencies"]["shared"],
            "catalog:",
            "{args:?}"
        );
        assert_eq!(installed(&fixture), "1.0.0", "{args:?}");
    }
    let named = run(&fixture, &["update", "--latest", "shared"]);
    assert!(!named.status.success());
    let error = String::from_utf8(named.stderr).unwrap();
    assert!(error.contains("change the range in the catalog"), "{error}");

    succeed(&fixture, &["add", "shared@2.0.0"]);
    assert_eq!(
        read(&fixture, "package.json")["dependencies"]["shared"],
        "2.0.0"
    );
}

#[test]
fn a_reference_without_an_entry_names_the_dependency_and_changes_nothing() {
    let fixture = project("^1.0.0");
    fixture
        .project
        .write(PNPM, b"packages: ['apps/*']\n")
        .unwrap();
    let output = run(&fixture, &["install"]);
    assert!(!output.status.success());
    let error = String::from_utf8(output.stderr).unwrap();
    assert!(
        error.contains("'shared'") && error.contains("default catalog"),
        "{error}"
    );
    assert!(!fixture.project.path().join("tapid.lock").exists());
    assert!(!fixture.project.path().join("node_modules").exists());
}
