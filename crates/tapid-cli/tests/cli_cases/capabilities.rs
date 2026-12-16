use super::*;

fn capabilities(fixture: &command_support::CliFixture, env: &[(&str, &str)]) -> serde_json::Value {
    let mut command = fixture.command(&["--json", "capabilities"]);
    // Coverage builds otherwise write their profile into the project directory.
    if let Some(profile) = std::env::var_os("LLVM_PROFILE_FILE") {
        command.env("LLVM_PROFILE_FILE", profile);
    }
    for (key, value) in env {
        command.env(key, value);
    }
    let output = command.output().unwrap();
    assert!(
        output.stderr.is_empty(),
        "JSON mode must leave stderr empty"
    );
    assert_eq!(output.status.code(), Some(0));
    serde_json::from_slice(&output.stdout).expect("capabilities JSON result")
}

#[test]
fn capabilities_reports_machine_facts_in_the_v1_envelope() {
    let fixture = command_support::CliFixture::new("capabilities-envelope");
    let result = capabilities(&fixture, &[]);
    assert_eq!(result["schema_version"], 1);
    assert_eq!(result["operation"], "capabilities");
    assert_eq!(result["outcome"], "success");
    assert_eq!(result["changes"]["state"], "unchanged");
    assert_eq!(result["errors"], serde_json::json!([]));
    let data = &result["data"];
    assert_eq!(data["tapid"]["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(data["platform"]["os"], std::env::consts::OS);
    assert_eq!(data["platform"]["arch"], std::env::consts::ARCH);
    assert!(
        data["process"]["effective_root"].is_boolean()
            || data["process"]["effective_root"].is_null()
    );
    let containment = &data["containment"];
    assert_eq!(containment["basis"], "read_only_prerequisite_probe");
    assert_eq!(containment["enforcement_established"], false);
    let levels = containment["levels"].as_array().unwrap();
    assert_eq!(levels.len(), 2);
    assert_eq!(levels[0]["level"], "restricted");
    assert_eq!(levels[1]["level"], "managed-tree");
    for level in levels {
        let status = level["status"].as_str().unwrap();
        assert!(matches!(
            status,
            "prerequisites_present" | "unavailable" | "unchecked"
        ));
        if status == "unavailable" {
            assert!(
                level["reason"]
                    .as_str()
                    .unwrap()
                    .chars()
                    .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
            );
            assert!(!level["remediation"].as_str().unwrap().is_empty());
        } else {
            assert!(level["reason"].is_null());
        }
    }
    assert_eq!(
        data["dependency_lifecycle_scripts"]["requires"],
        "managed-tree"
    );
    assert_eq!(data["network"]["tls_trust"], "bundled_public_roots");
    assert_eq!(data["network"]["custom_ca_certificates"], "supported");
    assert_eq!(data["network"]["tls_verification_can_be_disabled"], false);
    assert_eq!(
        data["network"]["ca_bundle_variables"],
        serde_json::json!(["TAPID_CA_BUNDLE", "SSL_CERT_FILE", "NODE_EXTRA_CA_CERTS"])
    );
    assert!(!fixture.project.path().join("node_modules").exists());
    assert_eq!(fs::read_dir(fixture.project.path()).unwrap().count(), 0);
}

#[test]
fn capabilities_reports_proxy_variable_names_without_values() {
    let fixture = command_support::CliFixture::new("capabilities-proxy");
    let secret = "http://user:secret-token@proxy.invalid:3128";
    let result = capabilities(
        &fixture,
        &[("HTTPS_PROXY", secret), ("no_proxy", "localhost")],
    );
    assert_eq!(
        result["data"]["network"]["proxy_variables"],
        serde_json::json!(["HTTPS_PROXY", "no_proxy"])
    );
    assert!(!result.to_string().contains("secret-token"));
}

#[test]
fn capabilities_reports_store_location_and_missing_home_without_creating_it() {
    let fixture = command_support::CliFixture::new("capabilities-store");
    let result = capabilities(&fixture, &[]);
    let store = &result["data"]["store"];
    assert_eq!(store["status"], "resolved");
    assert_eq!(store["exists"], false);
    let path = store["path"].as_str().unwrap();
    assert!(path.ends_with("store"), "{path}");
    assert!(!std::path::Path::new(path).exists());

    let output = Command::new(env!("CARGO_BIN_EXE_tapid"))
        .args(["--json", "capabilities"])
        .current_dir(fixture.project.path())
        .env_clear()
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0));
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let store = &result["data"]["store"];
    assert_eq!(store["status"], "unresolved");
    assert!(store["path"].is_null());
    assert_eq!(
        store["remediation"],
        "Pass --store-dir PATH, or set HOME (XDG_CACHE_HOME on Linux, LOCALAPPDATA on Windows) to an absolute path."
    );
}

#[test]
fn capabilities_human_output_names_each_section() {
    let fixture = command_support::CliFixture::new("capabilities-human");
    let output = fixture.command(&["capabilities"]).output().unwrap();
    assert_eq!(output.status.code(), Some(0));
    let text = String::from_utf8(output.stdout).unwrap();
    for label in [
        "Platform:",
        "Store:",
        "Network:",
        "Containment (restricted):",
        "Containment (managed-tree):",
    ] {
        assert!(text.contains(label), "missing {label}: {text}");
    }
}

#[test]
fn capabilities_reports_ca_bundle_variable_name_without_path() {
    let fixture = command_support::CliFixture::new("capabilities-ca");
    let result = capabilities(
        &fixture,
        &[
            ("NODE_EXTRA_CA_CERTS", "/private/corp-ca.pem"),
            ("SSL_CERT_FILE", "/private/other.pem"),
        ],
    );
    let network = &result["data"]["network"];
    assert_eq!(network["tls_trust"], "bundled_public_roots_plus_ca_bundle");
    assert_eq!(network["ca_bundle_variable_in_use"], "SSL_CERT_FILE");
    assert!(!result.to_string().contains("/private/"));
}
