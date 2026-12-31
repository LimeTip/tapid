use super::*;
use serde_json::{Value, json};
use tapid_lockfile::{LockedPackage, RegistryIntegrityProvenance};

const INTEGRITY_BYTES: &str = "A";

/// Project with `@scope/app` -> `nested`, plus an unreachable `orphan` record.
fn project() -> tapid_test_support::TempProject {
    let project = tapid_test_support::TempProject::new("sbom").unwrap();
    let manifest = r#"{"name":"demo","version":"1.2.3","dependencies":{"@scope/app":"1.0.0"}}"#;
    project.write("package.json", manifest.as_bytes()).unwrap();
    let mut lock = lock_for_manifest(manifest);
    let package = |name: &str, tree: char| {
        LockedPackage::new_with_provenance(
            "https://registry.npmjs.org",
            name,
            "1.0.0",
            &format!("sha512-{}==", INTEGRITY_BYTES.repeat(86)),
            &format!("sha256-{}", tree.to_string().repeat(64)),
            RegistryIntegrityProvenance::RegistryDeclared,
        )
        .unwrap()
    };
    let mut app = package("@scope/app", 'a');
    app.set_artifact_url("https://registry.npmjs.org/@scope/app/-/app-1.0.0.tgz")
        .unwrap();
    let nested = package("nested", 'b');
    let orphan = package("orphan", 'c');
    app.add_dependency("nested", &nested.key()).unwrap();
    let app_key = app.key();
    lock.insert_packages([app, nested, orphan]).unwrap();
    lock.set_roots([app_key.clone()]).unwrap();
    lock.set_root_bindings(std::collections::BTreeMap::from([(
        "@scope/app".to_owned(),
        app_key,
    )]))
    .unwrap();
    project
        .write("tapid.lock", lock.to_json().unwrap().as_bytes())
        .unwrap();
    project
}

fn sbom(project: &tapid_test_support::TempProject, args: &[&str]) -> (std::process::Output, Value) {
    let mut full = vec!["sbom"];
    full.extend_from_slice(args);
    let output = run(project.path(), &full);
    let value = serde_json::from_slice(&output.stdout).expect("one JSON document on stdout");
    (output, value)
}

#[test]
fn cyclonedx_lists_reachable_locked_packages_with_hashes_and_dependencies() {
    let project = project();
    let (output, bom) = sbom(&project, &["--format", "cyclonedx"]);
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty());
    assert_eq!(bom["bomFormat"], "CycloneDX");
    assert_eq!(bom["specVersion"], "1.6");
    assert_eq!(bom["metadata"]["component"]["name"], "demo");
    assert_eq!(bom["metadata"]["component"]["version"], "1.2.3");
    let components = bom["components"].as_array().unwrap();
    let names = components
        .iter()
        .map(|c| (c["group"].as_str(), c["name"].as_str().unwrap()))
        .collect::<Vec<_>>();
    assert_eq!(names, [(Some("@scope"), "app"), (None, "nested")]);
    let app = &components[0];
    assert_eq!(app["purl"], "pkg:npm/%40scope/app@1.0.0");
    assert_eq!(app["hashes"][0]["alg"], "SHA-512");
    assert_eq!(app["hashes"][0]["content"].as_str().unwrap().len(), 128);
    let reference = |component: &Value| component["bom-ref"].as_str().unwrap().to_owned();
    let root = bom["metadata"]["component"]["bom-ref"].as_str().unwrap();
    let depends = |of: &str| {
        bom["dependencies"]
            .as_array()
            .unwrap()
            .iter()
            .find(|d| d["ref"] == of)
            .unwrap()["dependsOn"]
            .clone()
    };
    assert_eq!(depends(root), json!([reference(app)]));
    assert_eq!(depends(&reference(app)), json!([reference(&components[1])]));
}

#[test]
fn spdx_lists_the_same_packages_with_describes_and_depends_on_relationships() {
    let project = project();
    let (output, doc) = sbom(&project, &["--format", "spdx"]);
    assert!(output.status.success(), "{output:?}");
    assert_eq!(doc["spdxVersion"], "SPDX-2.3");
    assert_eq!(doc["dataLicense"], "CC0-1.0");
    assert_eq!(doc["SPDXID"], "SPDXRef-DOCUMENT");
    let packages = doc["packages"].as_array().unwrap();
    let names = packages
        .iter()
        .map(|p| p["name"].as_str().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(names, ["demo", "@scope/app", "nested"]);
    let app = &packages[1];
    assert_eq!(app["checksums"][0]["algorithm"], "SHA512");
    assert_eq!(app["licenseConcluded"], "NOASSERTION");
    assert_eq!(
        app["downloadLocation"],
        "https://registry.npmjs.org/@scope/app/-/app-1.0.0.tgz"
    );
    assert_eq!(app["externalRefs"][0]["referenceType"], "purl");
    for package in packages {
        let id = package["SPDXID"].as_str().unwrap();
        assert!(
            id.strip_prefix("SPDXRef-")
                .unwrap()
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-'),
            "{id}"
        );
    }
    let relationships = doc["relationships"].as_array().unwrap();
    let has = |from: &Value, kind: &str, to: &Value| {
        relationships.iter().any(|r| {
            r["spdxElementId"] == *from
                && r["relationshipType"] == kind
                && r["relatedSpdxElement"] == *to
        })
    };
    assert!(has(&doc["SPDXID"], "DESCRIBES", &packages[0]["SPDXID"]));
    assert!(has(&packages[0]["SPDXID"], "DEPENDS_ON", &app["SPDXID"]));
    assert!(has(&app["SPDXID"], "DEPENDS_ON", &packages[2]["SPDXID"]));
}

#[test]
fn output_is_deterministic_and_leaves_project_files_untouched() {
    let project = project();
    let before = (
        fs::read(project.path().join("package.json")).unwrap(),
        fs::read(project.path().join("tapid.lock")).unwrap(),
    );
    for format in ["cyclonedx", "spdx"] {
        let first = run(project.path(), &["sbom", "--format", format]);
        let second = run(project.path(), &["sbom", "--format", format]);
        assert!(first.status.success());
        assert_eq!(first.stdout, second.stdout, "{format}");
    }
    assert_eq!(
        before,
        (
            fs::read(project.path().join("package.json")).unwrap(),
            fs::read(project.path().join("tapid.lock")).unwrap()
        )
    );
    assert!(!project.path().join("node_modules").exists());
}

#[test]
fn json_mode_wraps_the_document_in_the_version_1_envelope() {
    let project = project();
    let (output, result) = sbom(&project, &["--json", "--format", "spdx"]);
    assert!(output.status.success(), "{output:?}");
    assert_eq!(result["schema_version"], 1);
    assert_eq!(result["operation"], "sbom");
    assert_eq!(result["outcome"], "success");
    assert_eq!(result["changes"]["state"], "unchanged");
    assert_eq!(result["data"]["format"], "spdx");
    assert_eq!(result["data"]["component_count"], 2);
    assert_eq!(result["data"]["document"]["spdxVersion"], "SPDX-2.3");
    let (_, raw) = sbom(&project, &["--format", "spdx"]);
    assert_eq!(result["data"]["document"], raw);
}

#[test]
fn missing_lockfile_fails_without_a_document() {
    let project = tapid_test_support::TempProject::new("sbom-no-lock").unwrap();
    project
        .write("package.json", br#"{"name":"demo","version":"1.0.0"}"#)
        .unwrap();
    let output = run(project.path(), &["sbom"]);
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    let json = run(project.path(), &["--json", "sbom"]);
    let result: Value = serde_json::from_slice(&json.stdout).unwrap();
    assert_eq!(result["outcome"], "failure");
    assert_eq!(result["operation"], "sbom");
    assert!(result["data"].is_null());
}

#[test]
fn ambiguous_peer_providers_are_reported_not_asserted_as_dependencies() {
    use tapid_core::{PeerContext, PlatformContext};
    let project = tapid_test_support::TempProject::new("sbom-peers").unwrap();
    let manifest = r#"{"name":"demo","version":"1.0.0","dependencies":{"consumer":"1.0.0"}}"#;
    project.write("package.json", manifest.as_bytes()).unwrap();
    let mut lock = lock_for_manifest(manifest);
    let peers = PeerContext::default().with("provider".parse().unwrap(), "1.0.0".parse().unwrap());
    let empty = PeerContext::default();
    let generic = PlatformContext::new(None, None, None).unwrap();
    let linux = PlatformContext::new(Some("linux"), None, None).unwrap();
    let mut consumer_key = String::new();
    for (name, peer, platform, tree) in [
        ("provider", &empty, &generic, 'a'),
        ("provider", &empty, &linux, 'b'),
        ("consumer", &peers, &generic, 'c'),
    ] {
        let package = LockedPackage::new_with_context_and_provenance(
            "https://registry.npmjs.org",
            name,
            "1.0.0",
            &format!("sha512-{}==", "A".repeat(86)),
            &format!("sha256-{}", tree.to_string().repeat(64)),
            (peer, platform),
            RegistryIntegrityProvenance::RegistryDeclared,
        )
        .unwrap();
        if name == "consumer" {
            consumer_key = package.key();
        }
        lock.insert_package(package).unwrap();
    }
    lock.set_roots([consumer_key.clone()]).unwrap();
    lock.set_root_bindings(std::collections::BTreeMap::from([(
        "consumer".to_owned(),
        consumer_key,
    )]))
    .unwrap();
    project
        .write("tapid.lock", lock.to_json().unwrap().as_bytes())
        .unwrap();

    let (output, bom) = sbom(&project, &[]);
    assert!(output.status.success(), "{output:?}");
    let components = bom["components"].as_array().unwrap();
    assert_eq!(components.len(), 3, "both provider variants stay listed");
    let consumer = components.iter().find(|c| c["name"] == "consumer").unwrap();
    let edges = bom["dependencies"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["ref"] == consumer["bom-ref"])
        .unwrap();
    assert_eq!(edges["dependsOn"], json!([]));
    assert!(
        consumer["properties"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["name"] == "tapid:unresolved-peers" && p["value"] == "provider")
    );
    let (_, spdx) = sbom(&project, &["--format", "spdx"]);
    let depends = spdx["relationships"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| r["relationshipType"] == "DEPENDS_ON")
        .count();
    assert_eq!(depends, 1, "only the project's own root edge: {spdx}");
}
