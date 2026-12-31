use super::*;

#[test]
fn audit_result_file_uses_the_json_protocol_and_preserves_human_output() {
    let project = tapid_test_support::TempProject::new("audit-result-project").unwrap();
    let results = tapid_test_support::TempProject::new("audit-result-owner").unwrap();
    let manifest = br#"{"name":"audit","version":"1.0.0"}"#;
    project.write("package.json", manifest).unwrap();
    let lock = Lockfile::new(&format!("sha256-{:x}", Sha256::digest(manifest))).unwrap();
    let bytes = lock.to_json().unwrap();
    project.write("tapid.lock", bytes.as_bytes()).unwrap();
    let path = results.path().join("result.json");
    let output = run(
        project.path(),
        &["audit", "--result-file", path.to_str().unwrap()],
    );
    assert_eq!(output.status.code(), Some(3));
    assert!(
        output.stderr.is_empty(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("Audit: not checked"));
    let result = fs::read(&path).unwrap();
    assert!(result.ends_with(b"\n"));
    let value: serde_json::Value = serde_json::from_slice(&result).unwrap();
    let json = run(project.path(), &["audit", "--json"]);
    assert_eq!(
        value,
        serde_json::from_slice::<serde_json::Value>(&json.stdout).unwrap()
    );
    assert_eq!(value["schema_version"], 1);
    assert_eq!(value["operation"], "audit");
    assert_eq!(value["data"]["assessment"], "not_checked");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    let existing = run(
        project.path(),
        &["audit", "--result-file", path.to_str().unwrap()],
    );
    assert_eq!(existing.status.code(), Some(3));
    assert!(existing.stdout.is_empty());
    assert_eq!(fs::read(&path).unwrap(), result);

    let inside = project.path().join("audit-result.json");
    let denied = run(
        project.path(),
        &["audit", "--result-file", inside.to_str().unwrap()],
    );
    assert_eq!(denied.status.code(), Some(3));
    assert!(!inside.exists());
    assert_eq!(
        fs::read(project.path().join("tapid.lock")).unwrap(),
        bytes.as_bytes()
    );
    assert_eq!(
        fs::read(project.path().join("package.json")).unwrap(),
        manifest
    );
}

#[test]
fn audit_result_file_records_input_failures_and_rejects_conflicting_channels() {
    let project = tapid_test_support::TempProject::new("audit-result-failure").unwrap();
    let results = tapid_test_support::TempProject::new("audit-result-failure-owner").unwrap();
    let path = results.path().join("failure.json");
    let output = run(
        project.path(),
        &["audit", "--result-file", path.to_str().unwrap()],
    );
    assert_eq!(output.status.code(), Some(3));
    assert!(output.stdout.is_empty());
    let value: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    assert_eq!(value["outcome"], "failure");
    assert_eq!(value["errors"][0]["code"], "AUDIT_MANIFEST_UNREADABLE");
    let conflict_path = results.path().join("conflict.json");
    let conflict = run(
        project.path(),
        &[
            "audit",
            "--json",
            "--result-file",
            conflict_path.to_str().unwrap(),
        ],
    );
    assert_eq!(conflict.status.code(), Some(2));
    assert!(!conflict_path.exists());
    #[cfg(unix)]
    {
        let link = results.path().join("linked.json");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        let denied = run(
            project.path(),
            &["audit", "--result-file", link.to_str().unwrap()],
        );
        assert_eq!(denied.status.code(), Some(3));
        assert!(denied.stdout.is_empty());
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&fs::read(&path).unwrap()).unwrap(),
            value
        );
    }
}

#[test]
fn audit_without_provider_is_incomplete_and_does_not_recover_or_modify_state() {
    let project = tapid_test_support::TempProject::new("audit-unconfigured").unwrap();
    let manifest = br#"{"name":"audit","version":"1.0.0"}"#;
    project.write("package.json", manifest).unwrap();
    let lock = Lockfile::new(&format!("sha256-{:x}", Sha256::digest(manifest))).unwrap();
    let lock_bytes = lock.to_json().unwrap();
    project.write("tapid.lock", lock_bytes.as_bytes()).unwrap();
    project
        .write("node_modules/sentinel", b"installed")
        .unwrap();
    project
        .write(
            ".tapid-lifecycle-journal.json",
            b"pending recovery sentinel",
        )
        .unwrap();
    let home = tapid_test_support::TempHome::new("audit-home").unwrap();
    home.write("tapid/store/sentinel", b"store").unwrap();
    let output =
        command_support::command_in_home(project.path(), home.path(), &["audit", "--json"], true)
            .output()
            .unwrap();
    assert_eq!(
        output.status.code(),
        Some(3),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    assert!(
        output.stderr.is_empty(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(value["operation"], "audit");
    assert_eq!(value["outcome"], "partial");
    assert_eq!(value["data"]["assessment"], "not_checked");
    assert_eq!(value["data"]["provider"], "unavailable");
    assert_eq!(value["data"]["live_requests"], 0);
    assert_eq!(
        fs::read(project.path().join("package.json")).unwrap(),
        manifest
    );
    assert_eq!(
        fs::read(project.path().join("tapid.lock")).unwrap(),
        lock_bytes.as_bytes()
    );
    assert_eq!(
        fs::read(project.path().join("node_modules/sentinel")).unwrap(),
        b"installed"
    );
    assert_eq!(
        fs::read(project.path().join(".tapid-lifecycle-journal.json")).unwrap(),
        b"pending recovery sentinel"
    );
    assert_eq!(
        fs::read(home.path().join("tapid/store/sentinel")).unwrap(),
        b"store"
    );
}

#[test]
fn audit_rejects_malformed_and_mismatched_locks_without_repair() {
    for bytes in ["malformed", &prior_empty_lock()] {
        let project = tapid_test_support::TempProject::new("audit-invalid-lock").unwrap();
        project
            .write("package.json", br#"{"name":"audit","version":"1.0.0"}"#)
            .unwrap();
        project.write("tapid.lock", bytes.as_bytes()).unwrap();
        let output = run(project.path(), &["--json", "audit"]);
        assert_eq!(output.status.code(), Some(3));
        assert!(output.stderr.is_empty());
        let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(value["outcome"], "failure");
        assert_eq!(value["data"]["assessment"], "not_checked");
        assert_eq!(
            fs::read(project.path().join("tapid.lock")).unwrap(),
            bytes.as_bytes()
        );
    }
}

#[test]
fn audit_validates_imported_graph_without_migrating_it_or_claiming_clean_coverage() {
    let project = tapid_test_support::TempProject::new("audit-imported").unwrap();
    let manifest = r#"{"name":"audit","version":"1.0.0"}"#;
    let digest = format!("sha256-{:x}", Sha256::digest(manifest));
    let npm = r#"{"name":"audit","version":"1.0.0","lockfileVersion":3,"packages":{"":{"name":"audit","version":"1.0.0"}}}"#;
    let lock = tapid_lockfile::ImportedNpmLockfile::import(npm, manifest, &digest).unwrap();
    let bytes = lock.to_json().unwrap();
    project.write("package.json", manifest.as_bytes()).unwrap();
    project.write("tapid.lock", bytes.as_bytes()).unwrap();
    let output = run(project.path(), &["audit", "--json"]);
    assert_eq!(output.status.code(), Some(3));
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(value["data"]["lock_format"], "imported_npm");
    assert_eq!(value["data"]["reachable_subjects"], 0);
    assert_eq!(
        value["data"]["graph_coverage"]["requestable_occurrences"],
        0
    );
    assert_eq!(value["data"]["coverage"]["complete"], false);
    assert_eq!(
        fs::read(project.path().join("tapid.lock")).unwrap(),
        bytes.as_bytes()
    );
    let human = run(project.path(), &["audit"]);
    assert_eq!(human.status.code(), Some(3));
    assert!(
        String::from_utf8(human.stdout)
            .unwrap()
            .contains("not checked")
    );
}

#[test]
fn audit_distinguishes_reachable_native_subjects_from_orphan_records() {
    let project = tapid_test_support::TempProject::new("audit-reachable").unwrap();
    let manifest = br#"{"name":"audit","version":"1.0.0","dependencies":{"root":"1.0.0"}}"#;
    project.write("package.json", manifest).unwrap();
    let mut lock = Lockfile::new(&format!("sha256-{:x}", Sha256::digest(manifest))).unwrap();
    let packages = ["root", "orphan"].map(|name| {
        tapid_lockfile::LockedPackage::new_with_provenance(
            "https://registry.npmjs.org",
            name,
            "1.0.0",
            &format!("sha512-{}==", "A".repeat(86)),
            &format!("sha256-{}", "a".repeat(64)),
            tapid_lockfile::RegistryIntegrityProvenance::RegistryDeclared,
        )
        .unwrap()
    });
    let root = packages[0].key();
    lock.insert_packages(packages).unwrap();
    lock.set_roots([root]).unwrap();
    let bytes = lock.to_json().unwrap();
    project.write("tapid.lock", bytes.as_bytes()).unwrap();
    let output = run(project.path(), &["audit", "--json"]);
    assert_eq!(output.status.code(), Some(3));
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(value["data"]["recorded_subjects"], 2);
    assert_eq!(value["data"]["reachable_subjects"], 1);
    assert_eq!(value["data"]["graph_coverage"]["roots_recorded"], true);
    assert_eq!(
        value["data"]["graph_coverage"]["requestable_occurrences"],
        1
    );
    assert_eq!(value["data"]["graph_coverage"]["excluded_occurrences"], 0);
    assert_eq!(
        fs::read(project.path().join("tapid.lock")).unwrap(),
        bytes.as_bytes()
    );
}

#[test]
fn audit_thresholds_never_turn_unchecked_coverage_into_success() {
    let project = tapid_test_support::TempProject::new("audit-threshold").unwrap();
    let manifest = br#"{"name":"audit","version":"1.0.0"}"#;
    project.write("package.json", manifest).unwrap();
    let lock = Lockfile::new(&format!("sha256-{:x}", Sha256::digest(manifest))).unwrap();
    let bytes = lock.to_json().unwrap();
    project.write("tapid.lock", bytes.as_bytes()).unwrap();
    for threshold in ["any", "low", "moderate", "high", "critical"] {
        let output = run(
            project.path(),
            &["audit", "--threshold", threshold, "--json"],
        );
        assert_eq!(
            output.status.code(),
            Some(3),
            "{threshold}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(value["data"]["assessment"], "not_checked");
        assert_eq!(value["data"]["live_requests"], 0);
        assert_eq!(value["data"]["threshold"], threshold);
    }
    let results = tapid_test_support::TempProject::new("audit-threshold-results").unwrap();
    let path = results.path().join("critical.json");
    let output = run(
        project.path(),
        &[
            "audit",
            "--threshold",
            "critical",
            "--result-file",
            path.to_str().unwrap(),
        ],
    );
    assert_eq!(output.status.code(), Some(3));
    let file: serde_json::Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
    assert_eq!(file["data"]["threshold"], "critical");
    let output = run(project.path(), &["audit", "--threshold", "none"]);
    assert_eq!(output.status.code(), Some(2));
    assert_eq!(
        fs::read(project.path().join("tapid.lock")).unwrap(),
        bytes.as_bytes()
    );
}

#[test]
fn audit_explicit_provider_inputs_fail_closed_without_project_mutation() {
    let project = tapid_test_support::TempProject::new("audit-explicit-provider").unwrap();
    let inputs = tapid_test_support::TempProject::new("audit-provider-inputs").unwrap();
    let manifest = br#"{"name":"audit","version":"1.0.0"}"#;
    project.write("package.json", manifest).unwrap();
    let lock = Lockfile::new(&format!("sha256-{:x}", Sha256::digest(manifest)))
        .unwrap()
        .to_json()
        .unwrap();
    project.write("tapid.lock", lock.as_bytes()).unwrap();
    inputs
        .write(
            "provider.json",
            br#"{"version":1,"origin":"https://cloud.example","cache":"disabled"}"#,
        )
        .unwrap();
    inputs
        .write(
            "consent.json",
            br#"{"version":1,"origin":"https://other.example","requests":[]}"#,
        )
        .unwrap();
    inputs.write("trust.json", b"{}").unwrap();
    let config = inputs.path().join("provider.json");
    let consent = inputs.path().join("consent.json");
    let trust = inputs.path().join("trust.json");
    let state = inputs.path().join("replay");
    let output = run(
        project.path(),
        &[
            "audit",
            "--json",
            "--provider-config",
            config.to_str().unwrap(),
            "--inventory-consent",
            consent.to_str().unwrap(),
            "--provider-trust",
            trust.to_str().unwrap(),
            "--replay-state",
            state.to_str().unwrap(),
            "--credential-mode",
            "headless",
        ],
    );
    assert_eq!(
        output.status.code(),
        Some(3),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(value["errors"][0]["code"], "AUDIT_CONSENT_INVALID");
    assert!(!state.exists());
    assert_eq!(
        fs::read(project.path().join("package.json")).unwrap(),
        manifest
    );
    assert_eq!(
        fs::read(project.path().join("tapid.lock")).unwrap(),
        lock.as_bytes()
    );
    let missing = run(
        project.path(),
        &["audit", "--provider-config", config.to_str().unwrap()],
    );
    assert_eq!(missing.status.code(), Some(2));
}

#[test]
fn audit_configured_empty_consent_never_contacts_provider_and_rejects_project_inputs() {
    use base64::Engine;
    let project = tapid_test_support::TempProject::new("audit-configured-denial").unwrap();
    let inputs = tapid_test_support::TempProject::new("audit-configured-owner").unwrap();
    let manifest = br#"{"name":"audit","version":"1.0.0"}"#;
    project.write("package.json", manifest).unwrap();
    let mut lock = Lockfile::new(&format!("sha256-{:x}", Sha256::digest(manifest))).unwrap();
    let package = tapid_lockfile::LockedPackage::new_with_provenance(
        "https://registry.npmjs.org",
        "dependency",
        "1.0.0",
        &format!("sha512-{}==", "A".repeat(86)),
        &format!("sha256-{}", "a".repeat(64)),
        tapid_lockfile::RegistryIntegrityProvenance::RegistryDeclared,
    )
    .unwrap();
    let key = package.key();
    lock.insert_package(package).unwrap();
    lock.set_roots([key]).unwrap();
    let bytes = lock.to_json().unwrap();
    project.write("tapid.lock", bytes.as_bytes()).unwrap();
    let config = br#"{"version":1,"origin":"https://cloud.invalid","headlessCredentialEnv":"TAPID_FIXTURE_MISSING_TOKEN","cache":"disabled"}"#;
    inputs.write("provider.json", config).unwrap();
    inputs
        .write(
            "consent.json",
            br#"{"version":1,"origin":"https://cloud.invalid","requests":[]}"#,
        )
        .unwrap();
    let public =
        hex::decode("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a").unwrap();
    let trust = serde_json::json!({"version":1,"issuer":"fixture.example","validUntil":4102444800u64,"maxAge":300,"keyring":{"version":"tapid-release-keyring-v1","keys":[{"key_id":"fixture","algorithm":"ed25519","public_key":base64::engine::general_purpose::STANDARD.encode(&public),"fingerprint":format!("sha256-{:x}",Sha256::digest(&public))}]}});
    inputs
        .write("trust.json", &serde_json::to_vec(&trust).unwrap())
        .unwrap();
    let config_path = inputs.path().join("provider.json");
    let consent = inputs.path().join("consent.json");
    let trust_path = inputs.path().join("trust.json");
    let state = inputs.path().join("replay");
    let invoke = |config_path: &std::path::Path| {
        run(
            project.path(),
            &[
                "audit",
                "--json",
                "--provider-config",
                config_path.to_str().unwrap(),
                "--inventory-consent",
                consent.to_str().unwrap(),
                "--provider-trust",
                trust_path.to_str().unwrap(),
                "--replay-state",
                state.to_str().unwrap(),
                "--credential-mode",
                "headless",
            ],
        )
    };
    let output = invoke(&config_path);
    assert_eq!(output.status.code(), Some(3));
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    #[cfg(any(unix, windows))]
    {
        assert!(value["errors"].as_array().unwrap().is_empty(), "{value}");
        assert_eq!(value["data"]["failures"][0]["code"], "not_authorized");
        assert!(state.is_dir());
    }
    #[cfg(not(any(unix, windows)))]
    assert_eq!(
        value["errors"][0]["code"],
        "AUDIT_REPLAY_PLATFORM_UNSUPPORTED"
    );
    let inside = project.write("provider.json", config).unwrap();
    let output = invoke(&inside);
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        value["errors"][0]["code"],
        "AUDIT_PROVIDER_INPUT_IN_PROJECT"
    );
    assert_eq!(
        fs::read(project.path().join("tapid.lock")).unwrap(),
        bytes.as_bytes()
    );
    assert_eq!(
        fs::read(project.path().join("package.json")).unwrap(),
        manifest
    );
}

const OSV_LODASH: &str = r#"{"id":"GHSA-35jh-r3h4-6jhm","modified":"2026-10-17T02:55:38Z","summary":"Command Injection in lodash",
"affected":[{"package":{"name":"lodash","ecosystem":"npm"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"4.17.21"}]}]}],
"database_specific":{"severity":"HIGH"}}"#;
const OSV_MALWARE: &str = r#"{"id":"MAL-2025-1","modified":"2025-02-03T18:56:55Z","summary":"Malicious code in evil (npm)",
"affected":[{"package":{"name":"evil","ecosystem":"npm"},"versions":["1.0.0"]}]}"#;

/// A native lock whose roots are the given `(registry, name, version)` packages.
fn osv_project(
    label: &str,
    packages: &[(&str, &str, &str)],
) -> (tapid_test_support::TempProject, Vec<u8>) {
    let project = tapid_test_support::TempProject::new(label).unwrap();
    let manifest = br#"{"name":"audit","version":"1.0.0"}"#;
    project.write("package.json", manifest).unwrap();
    let mut lock = Lockfile::new(&format!("sha256-{:x}", Sha256::digest(manifest))).unwrap();
    let locked = packages
        .iter()
        .map(|(registry, name, version)| {
            tapid_lockfile::LockedPackage::new_with_provenance(
                registry,
                name,
                version,
                &format!("sha512-{}==", "A".repeat(86)),
                &format!("sha256-{}", "a".repeat(64)),
                tapid_lockfile::RegistryIntegrityProvenance::RegistryDeclared,
            )
            .unwrap()
        })
        .collect::<Vec<_>>();
    let roots = locked.iter().map(|p| p.key()).collect::<Vec<_>>();
    lock.insert_packages(locked).unwrap();
    lock.set_roots(roots).unwrap();
    let bytes = lock.to_json().unwrap().into_bytes();
    project.write("tapid.lock", &bytes).unwrap();
    (project, bytes)
}

fn osv_db(records: &[(&str, &str)]) -> tapid_test_support::TempProject {
    let db = tapid_test_support::TempProject::new("osv-db").unwrap();
    for (name, body) in records {
        db.write(name, body.as_bytes()).unwrap();
    }
    db
}

fn audit_json(project: &Path, args: &[&str]) -> (Option<i32>, serde_json::Value) {
    let mut all = vec!["audit", "--json"];
    all.extend_from_slice(args);
    let output = run(project, &all);
    assert!(
        output.stderr.is_empty(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    (
        output.status.code(),
        serde_json::from_slice(&output.stdout).unwrap(),
    )
}

const NPM: &str = "https://registry.npmjs.org";

#[test]
fn osv_snapshot_findings_fail_audit_with_typed_unauthenticated_reports() {
    let (project, lock) = osv_project("osv-findings", &[(NPM, "lodash", "4.17.20")]);
    let db = osv_db(&[("GHSA-35jh-r3h4-6jhm.json", OSV_LODASH)]);
    let db_path = db.path().to_str().unwrap();
    let (code, value) = audit_json(project.path(), &["--advisory-db", db_path]);
    assert_eq!(code, Some(1), "{value}");
    let data = &value["data"];
    assert_eq!(data["assessment"], "findings");
    assert_eq!(data["provider"], "osv_snapshot");
    assert_eq!(data["authenticated"], false);
    assert_eq!(data["live_requests"], 0);
    assert_eq!(data["coverage"]["complete"], true);
    assert_eq!(data["coverage"]["artifact"], "not_checked");
    assert!(
        data["advisory_source"]["digest"]
            .as_str()
            .unwrap()
            .starts_with("sha256-")
    );
    let finding = &data["findings"][0];
    assert_eq!(finding["source"], "osv_snapshot");
    assert_eq!(finding["subject"]["package"]["name"], "lodash");
    assert_eq!(finding["subject"]["package"]["version"], "4.17.20");
    assert_eq!(finding["report"]["id"], "GHSA-35jh-r3h4-6jhm");
    assert_eq!(finding["report"]["classification"], "advisory");
    assert_eq!(finding["report"]["severity"], "high");
    assert_eq!(finding["report"]["fixes"][0]["version"], "4.17.21");
    // Read-only: no project state is created or changed.
    assert_eq!(fs::read(project.path().join("tapid.lock")).unwrap(), lock);
    assert!(!project.path().join("node_modules").exists());

    let (code, value) = audit_json(
        project.path(),
        &["--advisory-db", db_path, "--threshold", "critical"],
    );
    assert_eq!(code, Some(0), "{value}");
    assert_eq!(value["data"]["assessment"], "below_threshold");

    let human = run(project.path(), &["audit", "--advisory-db", db_path]);
    assert_eq!(human.status.code(), Some(1));
    let text = String::from_utf8_lossy(&human.stdout);
    assert!(text.contains("GHSA-35jh-r3h4-6jhm"), "{text}");
    assert!(text.contains("unauthenticated"), "{text}");
}

#[test]
fn osv_snapshot_clean_graph_passes_and_malware_always_fails() {
    let db = osv_db(&[("a.json", OSV_LODASH), ("b.json", OSV_MALWARE)]);
    let db_path = db.path().to_str().unwrap();
    let (clean, _) = osv_project("osv-clean", &[(NPM, "lodash", "4.17.21")]);
    let (code, value) = audit_json(clean.path(), &["--advisory-db", db_path]);
    assert_eq!(code, Some(0), "{value}");
    assert_eq!(value["data"]["assessment"], "no_known_findings");
    assert_eq!(value["data"]["coverage"]["checked_packages"], 1);

    let (bad, _) = osv_project("osv-malware", &[(NPM, "evil", "1.0.0")]);
    let (code, value) = audit_json(
        bad.path(),
        &["--advisory-db", db_path, "--threshold", "critical"],
    );
    assert_eq!(code, Some(1), "{value}");
    assert_eq!(
        value["data"]["findings"][0]["report"]["classification"],
        "reported_malware"
    );
}

#[test]
fn osv_snapshot_never_covers_other_origins() {
    // A private package sharing a public name is not matched, and is not clean.
    let db = osv_db(&[("a.json", OSV_LODASH)]);
    let (project, _) = osv_project(
        "osv-private",
        &[("https://registry.example", "lodash", "4.17.20")],
    );
    let (code, value) = audit_json(
        project.path(),
        &["--advisory-db", db.path().to_str().unwrap()],
    );
    assert_eq!(code, Some(3), "{value}");
    assert_eq!(value["data"]["assessment"], "incomplete");
    assert_eq!(value["data"]["findings"], serde_json::json!([]));
    assert_eq!(
        value["data"]["coverage"]["unsupported"][0]["reason"],
        "origin_not_covered"
    );
}

#[test]
fn osv_snapshot_inputs_must_be_external_valid_and_fresh() {
    let (project, _) = osv_project("osv-inputs", &[(NPM, "lodash", "4.17.21")]);
    project
        .write("advisories/a.json", OSV_LODASH.as_bytes())
        .unwrap();
    let inside = project.path().join("advisories");
    let (code, value) = audit_json(project.path(), &["--advisory-db", inside.to_str().unwrap()]);
    assert_eq!(code, Some(3));
    assert_eq!(
        value["errors"][0]["code"],
        "AUDIT_PROVIDER_INPUT_IN_PROJECT"
    );

    let broken = osv_db(&[("bad.json", "{")]);
    let (code, value) = audit_json(
        project.path(),
        &["--advisory-db", broken.path().to_str().unwrap()],
    );
    assert_eq!(code, Some(3));
    assert_eq!(value["errors"][0]["code"], "AUDIT_ADVISORY_DB_INVALID");

    let old = osv_db(&[("b.json", OSV_MALWARE)]);
    let (code, value) = audit_json(
        project.path(),
        &[
            "--advisory-db",
            old.path().to_str().unwrap(),
            "--max-advisory-age",
            "1",
        ],
    );
    assert_eq!(code, Some(3), "{value}");
    assert_eq!(value["data"]["freshness"], "stale");

    let conflict = run(
        project.path(),
        &[
            "audit",
            "--advisory-db",
            old.path().to_str().unwrap(),
            "--provider-config",
            "x",
        ],
    );
    assert_eq!(conflict.status.code(), Some(2));
}

#[test]
fn osv_snapshot_checks_imported_npm_locks() {
    let project = tapid_test_support::TempProject::new("osv-imported").unwrap();
    let manifest = r#"{"name":"audit","version":"1.0.0","dependencies":{"lodash":"4.17.20"}}"#;
    project.write("package.json", manifest.as_bytes()).unwrap();
    let npm = serde_json::json!({"lockfileVersion":3,"packages":{
        "":serde_json::from_str::<serde_json::Value>(manifest).unwrap(),
        "node_modules/lodash":{
            "version":"4.17.20", "resolved":"https://registry.npmjs.org/lodash/-/lodash-4.17.20.tgz",
            "integrity":format!("sha512-{}==", "A".repeat(86))
        }
    }});
    let imported = tapid_lockfile::ImportedNpmLockfile::import(
        &npm.to_string(),
        manifest,
        &format!("sha256-{:x}", Sha256::digest(manifest.as_bytes())),
    )
    .unwrap()
    .to_json()
    .unwrap();
    project.write("tapid.lock", imported.as_bytes()).unwrap();
    let db = osv_db(&[("a.json", OSV_LODASH)]);
    let (code, value) = audit_json(
        project.path(),
        &["--advisory-db", db.path().to_str().unwrap()],
    );
    assert_eq!(code, Some(1), "{value}");
    assert_eq!(value["data"]["lock_format"], "imported_npm");
    assert_eq!(
        value["data"]["findings"][0]["report"]["id"],
        "GHSA-35jh-r3h4-6jhm"
    );
}

#[test]
fn osv_snapshot_keeps_missing_peer_providers_incomplete() {
    let project = tapid_test_support::TempProject::new("osv-peer").unwrap();
    let manifest = br#"{"name":"audit","version":"1.0.0"}"#;
    project.write("package.json", manifest).unwrap();
    let peer = tapid_core::PeerContext::default()
        .with("provider".parse().unwrap(), "1.0.0".parse().unwrap());
    let platform = tapid_core::PlatformContext::new(None, None, None).unwrap();
    let consumer = tapid_lockfile::LockedPackage::new_with_context_and_provenance(
        NPM,
        "consumer",
        "1.0.0",
        &format!("sha512-{}==", "A".repeat(86)),
        &format!("sha256-{}", "a".repeat(64)),
        (&peer, &platform),
        tapid_lockfile::RegistryIntegrityProvenance::RegistryDeclared,
    )
    .unwrap();
    let key = consumer.key();
    let mut lock = Lockfile::new(&format!("sha256-{:x}", Sha256::digest(manifest))).unwrap();
    lock.insert_package(consumer).unwrap();
    lock.set_roots([key]).unwrap();
    project
        .write("tapid.lock", lock.to_json().unwrap().as_bytes())
        .unwrap();
    let db = osv_db(&[("a.json", OSV_LODASH)]);
    let (code, value) = audit_json(
        project.path(),
        &["--advisory-db", db.path().to_str().unwrap()],
    );
    assert_eq!(code, Some(3), "{value}");
    assert_eq!(value["data"]["graph_coverage"]["unresolved_peers"], 1);
}

#[test]
fn osv_online_is_explicit_and_exclusive() {
    let (project, _) = osv_project("osv-online-flags", &[(NPM, "lodash", "4.17.21")]);
    let db = osv_db(&[("a.json", OSV_LODASH)]);
    let conflict = run(
        project.path(),
        &[
            "audit",
            "--advisory-online",
            "--advisory-db",
            db.path().to_str().unwrap(),
        ],
    );
    assert_eq!(conflict.status.code(), Some(2));
    let help = run(project.path(), &["audit", "--help"]);
    assert!(String::from_utf8_lossy(&help.stdout).contains("--advisory-online"));
}

#[test]
fn incomplete_coverage_never_exits_zero_in_any_output_mode() {
    let db = osv_db(&[("a.json", OSV_LODASH)]);
    let db_path = db.path().to_str().unwrap();
    // One npm package is checked; the other origin has no advisory source.
    let (project, _) = osv_project(
        "osv-incomplete",
        &[
            (NPM, "lodash", "4.17.21"),
            ("https://registry.example", "private", "1.0.0"),
        ],
    );
    let human = run(project.path(), &["audit", "--advisory-db", db_path]);
    assert_eq!(human.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&human.stdout).contains("Coverage complete: false"));
    let (code, value) = audit_json(project.path(), &["--advisory-db", db_path]);
    assert_eq!(code, Some(3), "{value}");
    assert_eq!(value["outcome"], "partial");
    assert_eq!(value["data"]["coverage"]["complete"], false);
    // Only the package without an advisory source is unchecked.
    assert_eq!(value["data"]["not_checked"], 1);
    // Class mode must not remap audit statuses (ADR 0015).
    let classes = run_with_env(
        project.path(),
        &["audit", "--json", "--advisory-db", db_path],
        "TAPID_EXIT_CODES",
        "classes",
    );
    assert_eq!(classes.status.code(), Some(3));
    // No advisory source at all is also incomplete, never a clean pass.
    let none = run(project.path(), &["audit"]);
    assert_eq!(none.status.code(), Some(3));
    // Operational audit failures carry a fixed message for the typed code.
    let empty = tapid_test_support::TempProject::new("audit-no-lock").unwrap();
    empty
        .write("package.json", br#"{"name":"audit","version":"1.0.0"}"#)
        .unwrap();
    let (code, value) = audit_json(empty.path(), &[]);
    assert_eq!(code, Some(3));
    assert_eq!(value["errors"][0]["code"], "AUDIT_LOCK_UNREADABLE");
    assert!(
        value["errors"][0]["message"]
            .as_str()
            .unwrap()
            .contains("Nothing was audited")
    );
    // The result-file channel delivers the same message.
    let results = tapid_test_support::TempProject::new("audit-no-lock-result").unwrap();
    let path = results.path().join("result.json");
    run(
        empty.path(),
        &["audit", "--result-file", path.to_str().unwrap()],
    );
    let delivered: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    assert_eq!(delivered["errors"], value["errors"]);
}

#[test]
fn osv_clean_audit_reports_no_unchecked_occurrences() {
    let db = osv_db(&[("a.json", OSV_LODASH)]);
    let db_path = db.path().to_str().unwrap();
    let (project, _) = osv_project("osv-clean-counts", &[(NPM, "lodash", "4.17.21")]);
    let (code, value) = audit_json(project.path(), &["--advisory-db", db_path]);
    assert_eq!(code, Some(0), "{value}");
    assert_eq!(value["data"]["coverage"]["complete"], true);
    assert_eq!(value["data"]["not_checked"], 0);
    let human = run(project.path(), &["audit", "--advisory-db", db_path]);
    assert_eq!(human.status.code(), Some(0));
    let text = String::from_utf8_lossy(&human.stdout);
    assert!(text.contains("Unchecked occurrences: 0"), "{text}");
    assert!(!text.contains("(not checked)"), "{text}");
}

fn osv_record(id: &str, name: &str, severity: &str, fixed: &str) -> String {
    format!(
        r#"{{"id":"{id}","modified":"2026-01-01T00:00:00Z","summary":"Problem {id}","affected":[{{"package":{{"name":"{name}","ecosystem":"npm"}},"ranges":[{{"type":"SEMVER","events":[{{"introduced":"0"}},{{"fixed":"{fixed}"}}]}}]}}],"database_specific":{{"severity":"{severity}"}}}}"#
    )
}

fn locked(name: &str) -> tapid_lockfile::LockedPackage {
    tapid_lockfile::LockedPackage::new_with_provenance(
        NPM,
        name,
        "1.0.0",
        &format!("sha512-{}==", "A".repeat(86)),
        &format!("sha256-{}", "a".repeat(64)),
        tapid_lockfile::RegistryIntegrityProvenance::RegistryDeclared,
    )
    .unwrap()
}

/// `server` (a dependency) and `tool` (a development dependency) both use `both`;
/// only `tool` uses `dev-lib` and only `server` uses `app-lib`.
fn dev_project(manifest: &str) -> tapid_test_support::TempProject {
    let project = tapid_test_support::TempProject::new("audit-dev").unwrap();
    project.write("package.json", manifest.as_bytes()).unwrap();
    let (both, app_lib, dev_lib) = (locked("both"), locked("app-lib"), locked("dev-lib"));
    let mut server = locked("server");
    server.add_dependency("both", &both.key()).unwrap();
    server.add_dependency("app-lib", &app_lib.key()).unwrap();
    let mut tool = locked("tool");
    tool.add_dependency("both", &both.key()).unwrap();
    tool.add_dependency("dev-lib", &dev_lib.key()).unwrap();
    let mut lock =
        Lockfile::new(&format!("sha256-{:x}", Sha256::digest(manifest.as_bytes()))).unwrap();
    let bindings = std::collections::BTreeMap::from([
        ("server".to_owned(), server.key()),
        ("tool".to_owned(), tool.key()),
    ]);
    lock.insert_packages([both, app_lib, dev_lib, server, tool])
        .unwrap();
    lock.set_roots(bindings.values().cloned().collect::<Vec<_>>())
        .unwrap();
    lock.set_root_bindings(bindings).unwrap();
    project
        .write("tapid.lock", lock.to_json().unwrap().as_bytes())
        .unwrap();
    project
}

const DEV_MANIFEST: &str = r#"{"name":"audit","version":"1.0.0","dependencies":{"server":"1.0.0"},"devDependencies":{"tool":"1.0.0"}}"#;

#[test]
fn human_audit_prints_one_entry_per_package_with_the_app_first() {
    let project = dev_project(DEV_MANIFEST);
    let db = osv_db(&[
        (
            "1.json",
            &osv_record("GHSA-1", "dev-lib", "CRITICAL", "1.2.0"),
        ),
        ("2.json", &osv_record("GHSA-2", "app-lib", "LOW", "1.9.0")),
        ("3.json", &osv_record("GHSA-3", "app-lib", "HIGH", "1.10.0")),
        ("4.json", &osv_record("GHSA-4", "both", "MODERATE", "2.0.0")),
    ]);
    let db_path = db.path().to_str().unwrap();
    let output = run(project.path(), &["audit", "--advisory-db", db_path]);
    assert_eq!(output.status.code(), Some(1));
    let text = String::from_utf8_lossy(&output.stdout);
    let expected = "\
high: app-lib@1.0.0, 2 advisories, used by the app. Fixed in 1.10.0
  Path: server -> app-lib
  GHSA-3 (high), GHSA-2 (low)
moderate: both@1.0.0, 1 advisory, used by the app. Fixed in 2.0.0
  Path: server -> both
  GHSA-4 (moderate)
critical: dev-lib@1.0.0, 1 advisory, development only. Fixed in 1.2.0
  Path: tool -> dev-lib
  GHSA-1 (critical)
";
    assert!(text.contains(expected), "{text}");

    // Packages below the threshold are counted, not listed.
    let output = run(
        project.path(),
        &["audit", "--advisory-db", db_path, "--threshold", "high"],
    );
    assert_eq!(output.status.code(), Some(1));
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(!text.contains("GHSA-4"), "{text}");
    assert!(text.contains("Below the threshold: 2 advisories"), "{text}");
}

#[test]
fn ignored_development_advisories_do_not_fail_but_malware_still_does() {
    let project = dev_project(DEV_MANIFEST);
    let dev_only = osv_db(&[(
        "1.json",
        &osv_record("GHSA-1", "dev-lib", "CRITICAL", "1.2.0"),
    )]);
    let db_path = dev_only.path().to_str().unwrap();
    let (code, value) = audit_json(project.path(), &["--advisory-db", db_path]);
    assert_eq!(code, Some(1), "{value}");
    assert_eq!(value["data"]["findings"][0]["development_only"], true);
    assert_eq!(value["data"]["ignored_development_findings"], 0);

    let (code, value) = audit_json(project.path(), &["--advisory-db", db_path, "--ignore-dev"]);
    assert_eq!(code, Some(0), "{value}");
    assert_eq!(value["data"]["assessment"], "below_threshold");
    assert_eq!(value["data"]["ignored_development_findings"], 1);
    assert_eq!(value["data"]["findings"].as_array().unwrap().len(), 1);
    let output = run(
        project.path(),
        &["audit", "--advisory-db", db_path, "--ignore-dev"],
    );
    assert_eq!(output.status.code(), Some(0));
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(
        text.contains("Ignored in development-only packages: 1 advisory"),
        "{text}"
    );

    // A package that the app uses too is never ignored.
    let shared = osv_db(&[("1.json", &osv_record("GHSA-4", "both", "LOW", "2.0.0"))]);
    let (code, value) = audit_json(
        project.path(),
        &[
            "--advisory-db",
            shared.path().to_str().unwrap(),
            "--ignore-dev",
        ],
    );
    assert_eq!(code, Some(1), "{value}");
    assert_eq!(value["data"]["findings"][0]["development_only"], false);

    // Reported malware runs on the developer's machine, so it always fails.
    let malware = osv_db(&[(
        "1.json",
        &osv_record("MAL-2026-1", "dev-lib", "LOW", "2.0.0"),
    )]);
    let malware_path = malware.path().to_str().unwrap();
    let (code, value) = audit_json(
        project.path(),
        &["--advisory-db", malware_path, "--ignore-dev"],
    );
    assert_eq!(code, Some(1), "{value}");
    let output = run(
        project.path(),
        &["audit", "--advisory-db", malware_path, "--ignore-dev"],
    );
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(
        text.contains("MALWARE: dev-lib@1.0.0, 1 report, development only"),
        "{text}"
    );
}

#[test]
fn an_undecidable_development_split_ignores_nothing() {
    let db = osv_db(&[("1.json", &osv_record("GHSA-1", "dev-lib", "HIGH", "1.2.0"))]);
    let db_path = db.path().to_str().unwrap();
    // The lock has no root for `renamed`, so its target cannot be told apart.
    let manifest = r#"{"name":"audit","version":"1.0.0","dependencies":{"server":"1.0.0","renamed":"npm:tool@1.0.0"},"devDependencies":{"tool":"1.0.0"}}"#;
    let project = dev_project(manifest);
    let (code, value) = audit_json(project.path(), &["--advisory-db", db_path, "--ignore-dev"]);
    assert_eq!(code, Some(1), "{value}");
    assert!(value["data"]["findings"][0]["development_only"].is_null());
    assert_eq!(value["data"]["ignored_development_findings"], 0);
    let output = run(
        project.path(),
        &["audit", "--advisory-db", db_path, "--ignore-dev"],
    );
    assert_eq!(output.status.code(), Some(1));
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(text.contains("--ignore-dev had no effect"), "{text}");
    // Listed in both sections: the app uses it.
    let both = r#"{"name":"audit","version":"1.0.0","dependencies":{"server":"1.0.0","tool":"1.0.0"},"devDependencies":{"tool":"1.0.0"}}"#;
    let project = dev_project(both);
    let (code, value) = audit_json(project.path(), &["--advisory-db", db_path, "--ignore-dev"]);
    assert_eq!(code, Some(1), "{value}");
    assert_eq!(value["data"]["findings"][0]["development_only"], false);
}

#[test]
fn a_workspace_member_is_project_source_and_not_an_uncovered_package() {
    let project = tapid_test_support::TempProject::new("audit-workspace").unwrap();
    let manifest =
        br#"{"name":"audit","version":"1.0.0","private":true,"workspaces":["packages/*"]}"#;
    project.write("package.json", manifest).unwrap();
    project
        .write(
            "packages/member/package.json",
            br#"{"name":"member","version":"1.0.0"}"#,
        )
        .unwrap();
    let installed = run(project.path(), &["install"]);
    assert!(
        installed.status.success(),
        "{}",
        String::from_utf8_lossy(&installed.stderr)
    );
    let db = osv_db(&[("1.json", &osv_record("GHSA-1", "member", "HIGH", "2.0.0"))]);
    let (code, value) = audit_json(
        project.path(),
        &["--advisory-db", db.path().to_str().unwrap()],
    );
    assert_eq!(code, Some(0), "{value}");
    assert_eq!(value["data"]["reachable_subjects"], 1);
    assert_eq!(value["data"]["findings"], serde_json::json!([]));
}

#[test]
fn truncated_example_paths_do_not_make_a_complete_audit_incomplete() {
    let project = tapid_test_support::TempProject::new("audit-dense").unwrap();
    let manifest = br#"{"name":"audit","version":"1.0.0"}"#;
    project.write("package.json", manifest).unwrap();
    // Three full layers give 512 paths to `lodash-like`.
    let mut next = vec![locked("lodash-like")];
    let mut packages = next.clone();
    for layer in 0..3 {
        let members = (0..8)
            .map(|index| {
                let mut member = locked(&format!("l{layer}-{index}"));
                for target in &next {
                    member.add_dependency(target.name(), &target.key()).unwrap();
                }
                member
            })
            .collect::<Vec<_>>();
        packages.extend(members.iter().cloned());
        next = members;
    }
    let mut lock = Lockfile::new(&format!("sha256-{:x}", Sha256::digest(manifest))).unwrap();
    let roots = next.iter().map(|p| p.key()).collect::<Vec<_>>();
    lock.insert_packages(packages).unwrap();
    lock.set_roots(roots).unwrap();
    project
        .write("tapid.lock", lock.to_json().unwrap().as_bytes())
        .unwrap();
    let db = osv_db(&[(
        "1.json",
        &osv_record("GHSA-1", "lodash-like", "LOW", "2.0.0"),
    )]);
    let db_path = db.path().to_str().unwrap();
    let (code, value) = audit_json(project.path(), &["--advisory-db", db_path]);
    assert_eq!(code, Some(1), "{}", value["truncated_fields"]);
    assert_eq!(value["data"]["coverage"]["complete"], true);
    assert_eq!(value["data"]["findings"][0]["paths_truncated"], true);
    assert_eq!(
        value["truncated_fields"],
        serde_json::json!(["/data/findings/paths"])
    );
    let (code, _) = audit_json(
        project.path(),
        &["--advisory-db", db_path, "--threshold", "high"],
    );
    assert_eq!(code, Some(0));
}

#[test]
fn a_shortened_path_line_does_not_make_a_human_audit_incomplete() {
    let project = tapid_test_support::TempProject::new("audit-long-path").unwrap();
    let manifest = br#"{"name":"audit","version":"1.0.0"}"#;
    project.write("package.json", manifest).unwrap();
    let mut packages = vec![locked("lodash-like")];
    for index in 0..30 {
        let mut parent = locked(&format!("p{index}-{}", "x".repeat(190)));
        let target = packages.last().unwrap();
        parent.add_dependency(target.name(), &target.key()).unwrap();
        packages.push(parent);
    }
    let mut lock = Lockfile::new(&format!("sha256-{:x}", Sha256::digest(manifest))).unwrap();
    let root = packages.last().unwrap().key();
    lock.insert_packages(packages).unwrap();
    lock.set_roots(vec![root]).unwrap();
    project
        .write("tapid.lock", lock.to_json().unwrap().as_bytes())
        .unwrap();
    let db = osv_db(&[(
        "1.json",
        &osv_record("GHSA-1", "lodash-like", "LOW", "2.0.0"),
    )]);
    let output = run(
        project.path(),
        &["audit", "--advisory-db", db.path().to_str().unwrap()],
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("GHSA-1 (low)"), "{stdout}");
    let path = stdout.lines().find(|line| line.starts_with("  Path: "));
    assert_eq!(path.unwrap().len(), 4096);
    assert_eq!(output.status.code(), Some(1), "{stdout}");
}
