//! Read-only npm lockfile check: discovery, blocked install scripts, and exit statuses.
use super::*;

fn lock(version: u32, packages: serde_json::Value) -> Vec<u8> {
    serde_json::json!({"name":"app","lockfileVersion":version,"packages":packages})
        .to_string()
        .into_bytes()
}

fn clean_lock() -> Vec<u8> {
    lock(
        3,
        serde_json::json!({"":{"name":"app"},"node_modules/ms":{"version":"2.1.3"}}),
    )
}

fn scripted_lock() -> Vec<u8> {
    lock(
        3,
        serde_json::json!({
            "":{"name":"app"},
            "node_modules/ms":{"version":"2.1.3"},
            "node_modules/esbuild":{"version":"0.27.2","hasInstallScript":true}
        }),
    )
}

fn error_codes(result: &serde_json::Value) -> Vec<&str> {
    result["errors"]
        .as_array()
        .unwrap()
        .iter()
        .map(|error| error["code"].as_str().unwrap())
        .collect()
}

#[test]
fn check_finds_lockfiles_in_every_folder_and_lists_blocked_packages() {
    let project = TempProject::new("check-nested").unwrap();
    project.write("package-lock.json", &clean_lock()).unwrap();
    project
        .write("apps/web/package-lock.json", &scripted_lock())
        .unwrap();
    // Dependencies and Git internals are not the project's own lockfiles.
    for ignored in ["node_modules/x", ".git", "apps/web/node_modules/y"] {
        project
            .write(format!("{ignored}/package-lock.json"), b"not JSON")
            .unwrap();
    }

    let (output, result) = invoke(&project, &["check", "--json"]);

    assert_eq!(output.status.code(), Some(0), "{result}");
    assert_eq!(result["operation"], "check");
    assert_eq!(result["outcome"], "success");
    assert_eq!(result["changes"]["state"], "unchanged");
    assert_eq!(
        result["data"],
        serde_json::json!({
            "lockfiles":[
                {"path":"apps/web/package-lock.json","status":"checked","packages":2,
                 "blocked":[{"package":"esbuild","version":"0.27.2","reasons":["INSTALL_SCRIPT"],"excepted":[]}],
                 "vulnerable":null,"not_checked":null},
                {"path":"package-lock.json","status":"checked","packages":1,"blocked":[],
                 "vulnerable":null,"not_checked":null}
            ],
            "blocked":1,
            "vulnerable":null,
            "excepted":0,
            "rules":{
                "install_scripts":"evaluated",
                "release_age":"not_evaluated",
                "provenance":"not_evaluated",
                "advisories":"not_evaluated"
            }
        })
    );
    assert!(!project.path().join("tapid.lock").exists());
}

#[test]
fn check_fails_on_blocked_packages_only_when_asked() {
    let project = TempProject::new("check-gate").unwrap();
    project.write("package-lock.json", &clean_lock()).unwrap();
    let (output, _) = invoke(&project, &["check", "--fail-on-findings", "--json"]);
    assert_eq!(output.status.code(), Some(0));

    project
        .write("package-lock.json", &scripted_lock())
        .unwrap();
    let (output, result) = invoke(&project, &["check", "--fail-on-findings", "--json"]);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(result["outcome"], "success");
    assert_eq!(result["data"]["blocked"], 1);

    let home = TempHome::new("check-gate-classes").unwrap();
    let classed = command(&project, &home, &["check", "--fail-on-findings", "--json"])
        .env("TAPID_EXIT_CODES", "classes")
        .output()
        .unwrap();
    assert_eq!(classed.status.code(), Some(8));
}

#[test]
fn check_never_passes_when_a_lockfile_was_not_checked() {
    for (name, contents, code) in [
        ("invalid", b"{".to_vec(), "NPM_LOCKFILE_INVALID"),
        (
            "version-1",
            br#"{"lockfileVersion":1,"dependencies":{}}"#.to_vec(),
            "NPM_LOCKFILE_UNSUPPORTED",
        ),
    ] {
        let project = TempProject::new("check-unchecked").unwrap();
        project
            .write("a/package-lock.json", &scripted_lock())
            .unwrap();
        project.write("b/package-lock.json", &contents).unwrap();

        let (output, result) = invoke(&project, &["check", "--json"]);

        assert_eq!(output.status.code(), Some(1), "{name}");
        assert_eq!(result["outcome"], "failure", "{name}");
        assert_eq!(result["retry"], "after_correction", "{name}");
        assert_eq!(error_codes(&result), [code], "{name}");
        // Findings from readable lockfiles survive a failure elsewhere.
        assert_eq!(result["data"]["blocked"], 1, "{name}");
        assert_eq!(
            result["data"]["lockfiles"][1],
            serde_json::json!({"path":"b/package-lock.json","status":"failed","error":code}),
            "{name}"
        );
    }
}

#[test]
fn check_fails_when_there_is_nothing_to_check() {
    let project = TempProject::new("check-empty").unwrap();
    let (output, result) = invoke(&project, &["check", "--json"]);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(error_codes(&result), ["NPM_LOCKFILE_MISSING"]);

    let (output, result) = invoke(&project, &["check", "absent", "--json"]);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(error_codes(&result), ["PROJECT_UNAVAILABLE"]);
}

#[test]
fn check_uses_the_shrinkwrap_npm_would_use() {
    let project = TempProject::new("check-shrinkwrap").unwrap();
    project
        .write("npm-shrinkwrap.json", &scripted_lock())
        .unwrap();
    project.write("package-lock.json", &clean_lock()).unwrap();
    let (_, result) = invoke(&project, &["check", "--json"]);
    let lockfiles = result["data"]["lockfiles"].as_array().unwrap();
    assert_eq!(lockfiles.len(), 1, "{result}");
    assert_eq!(lockfiles[0]["path"], "npm-shrinkwrap.json");
}

#[cfg(unix)]
#[test]
fn check_reports_a_linked_lockfile_and_does_not_leave_the_folder() {
    let outside = TempProject::new("check-link-target").unwrap();
    outside
        .write("package-lock.json", &scripted_lock())
        .unwrap();
    let project = TempProject::new("check-link").unwrap();
    project.write("package-lock.json", &clean_lock()).unwrap();
    std::os::unix::fs::symlink(outside.path(), project.path().join("linked")).unwrap();
    let (output, result) = invoke(&project, &["check", "--json"]);
    assert_eq!(output.status.code(), Some(0), "{result}");
    assert_eq!(result["data"]["lockfiles"].as_array().unwrap().len(), 1);

    fs::create_dir(project.path().join("app")).unwrap();
    std::os::unix::fs::symlink(
        outside.path().join("package-lock.json"),
        project.path().join("app/package-lock.json"),
    )
    .unwrap();
    let (output, result) = invoke(&project, &["check", "--json"]);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(error_codes(&result), ["NPM_LOCKFILE_UNREADABLE"]);
    assert_eq!(result["data"]["blocked"], 0);
}

#[test]
fn check_prints_a_readable_summary() {
    let project = TempProject::new("check-human").unwrap();
    project
        .write("apps/web/package-lock.json", &scripted_lock())
        .unwrap();
    let home = TempHome::new("check-human").unwrap();
    let output = command(&project, &home, &["check"]).output().unwrap();
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(
        text.contains("apps/web/package-lock.json: 2 packages, 1 blocked"),
        "{text}"
    );
    assert!(text.contains("- esbuild@0.27.2: install script"), "{text}");
    assert!(
        text.contains("Not checked: release age, lost provenance, known vulnerabilities. Add --online to check them. Zero blocked does not mean safe."),
        "{text}"
    );
}

#[test]
fn check_online_reports_packages_it_may_not_look_up() {
    let project = TempProject::new("check-online-private").unwrap();
    project
        .write(
            "package-lock.json",
            &lock(
                3,
                serde_json::json!({"node_modules/secret":{
                    "version":"1.0.0","resolved":"https://npm.example/secret/-/secret-1.0.0.tgz"}}),
            ),
        )
        .unwrap();

    let (output, result) = invoke(&project, &["check", "--online", "--json"]);

    assert_eq!(output.status.code(), Some(0), "{result}");
    assert_eq!(
        result["data"]["lockfiles"][0]["not_checked"],
        serde_json::json!([{"package":"secret","version":"1.0.0","reason":"OTHER_SOURCE"}])
    );
    assert_eq!(result["data"]["rules"]["advisories"], "incomplete");
    assert_eq!(result["data"]["rules"]["release_age"], "incomplete");
}

#[test]
fn check_online_fails_when_a_lookup_fails() {
    let project = TempProject::new("check-online-failed").unwrap();
    project
        .write(
            "package-lock.json",
            &lock(
                3,
                serde_json::json!({"node_modules/ms":{
                    "version":"2.1.3","resolved":"https://registry.npmjs.org/ms/-/ms-2.1.3.tgz"}}),
            ),
        )
        .unwrap();
    // A closed local port as proxy: no request can leave the machine.
    let closed = std::net::TcpListener::bind(("127.0.0.1", 0))
        .unwrap()
        .local_addr()
        .unwrap();
    let home = TempHome::new("check-online-failed").unwrap();
    let mut command = command(&project, &home, &["check", "--online", "--json"]);
    for name in ["NO_PROXY", "no_proxy"] {
        command.env_remove(name);
    }
    for name in ["HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"] {
        command.env(name, format!("http://{closed}"));
    }
    let output = command.output().unwrap();
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();

    assert_eq!(output.status.code(), Some(1), "{result}");
    assert_eq!(result["outcome"], "failure");
    assert_eq!(
        error_codes(&result),
        ["REGISTRY_TRANSPORT_FAILED", "AUDIT_ADVISORY_UNAVAILABLE"]
    );
    // Null rather than empty: nobody looked.
    assert_eq!(result["data"]["vulnerable"], serde_json::Value::Null);
    assert_eq!(
        result["data"]["lockfiles"][0]["vulnerable"],
        serde_json::Value::Null
    );
    assert_eq!(result["data"]["rules"]["provenance"], "not_evaluated");
}

fn exceptions(entries: &[(&str, &str, &str, &str)]) -> Vec<u8> {
    entries
        .iter()
        .map(|(package, version, finding, expires)| {
            format!(
                "[[check.exceptions]]\npackage = {package:?}\nversion = {version:?}\nfinding = {finding:?}\nany-source = true\nreason = \"Reviewed\"\nexpires = {expires:?}\n"
            )
        })
        .collect::<String>()
        .into_bytes()
}

const FUTURE: &str = "2999-01-01T00:00:00Z";

#[test]
fn an_exact_unexpired_exception_lets_the_gate_pass_and_stays_visible() {
    let project = TempProject::new("check-exception").unwrap();
    project
        .write("apps/web/package-lock.json", &scripted_lock())
        .unwrap();
    project
        .write(
            "tapid.toml",
            &exceptions(&[("esbuild", "0.27.2", "INSTALL_SCRIPT", FUTURE)]),
        )
        .unwrap();

    let (output, result) = invoke(&project, &["check", "--fail-on-findings", "--json"]);

    assert_eq!(output.status.code(), Some(0), "{result}");
    assert_eq!(result["data"]["blocked"], 1);
    assert_eq!(result["data"]["excepted"], 1);
    assert_eq!(
        result["data"]["lockfiles"][0]["blocked"],
        serde_json::json!([{"package":"esbuild","version":"0.27.2",
            "reasons":["INSTALL_SCRIPT"],"excepted":["INSTALL_SCRIPT"]}])
    );
    let home = TempHome::new("check-exception").unwrap();
    let output = command(&project, &home, &["check"]).output().unwrap();
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(
        text.contains("- esbuild@0.27.2: install script (excepted: Reviewed)"),
        "{text}"
    );
}

#[test]
fn an_exception_for_something_else_or_past_its_date_does_not_count() {
    for (name, entry) in [
        ("version", ("esbuild", "0.27.1", "INSTALL_SCRIPT", FUTURE)),
        (
            "package",
            ("esbuild-wasm", "0.27.2", "INSTALL_SCRIPT", FUTURE),
        ),
        (
            "finding",
            ("esbuild", "0.27.2", "PROVENANCE_DOWNGRADE", FUTURE),
        ),
        (
            "expired",
            (
                "esbuild",
                "0.27.2",
                "INSTALL_SCRIPT",
                "2020-01-01T00:00:00Z",
            ),
        ),
    ] {
        let project = TempProject::new("check-exception-miss").unwrap();
        project
            .write("package-lock.json", &scripted_lock())
            .unwrap();
        project.write("tapid.toml", &exceptions(&[entry])).unwrap();
        let (output, result) = invoke(&project, &["check", "--fail-on-findings", "--json"]);
        assert_eq!(output.status.code(), Some(1), "{name}: {result}");
        assert_eq!(result["data"]["excepted"], 0, "{name}");
    }
}

#[test]
fn an_exception_needs_any_source_for_a_package_not_recorded_from_public_npm() {
    let project = TempProject::new("check-exception-source").unwrap();
    project
        .write(
            "package-lock.json",
            &lock(
                3,
                serde_json::json!({"node_modules/esbuild":{"version":"0.27.2","hasInstallScript":true,
                    "resolved":"https://npm.example/esbuild/-/esbuild-0.27.2.tgz"}}),
            ),
        )
        .unwrap();
    let any = exceptions(&[("esbuild", "0.27.2", "INSTALL_SCRIPT", FUTURE)]);
    let public = String::from_utf8(any.clone())
        .unwrap()
        .replace("any-source = true\n", "");
    for (config, code) in [(public.into_bytes(), 1), (any, 0)] {
        project.write("tapid.toml", &config).unwrap();
        let (output, result) = invoke(&project, &["check", "--fail-on-findings", "--json"]);
        assert_eq!(output.status.code(), Some(code), "{result}");
    }
}

#[test]
fn check_fails_when_its_exceptions_cannot_be_used() {
    let malformed = [
        b"[[check.exceptions]]\npackage = \"esbuild\"\n".to_vec(),
        exceptions(&[("esbuild", "^0.27.2", "INSTALL_SCRIPT", FUTURE)]),
        exceptions(&[("esbuild", "0.27.2", "INSTALL_SCRIPTS", FUTURE)]),
        exceptions(&[("esbuild", "0.27.2", "MAL-2025-1", FUTURE)]),
        exceptions(&[("esbuild", "0.27.2", "INSTALL_SCRIPT", FUTURE); 2]),
    ];
    for config in malformed {
        let project = TempProject::new("check-exception-invalid").unwrap();
        project.write("package-lock.json", &clean_lock()).unwrap();
        project.write("tapid.toml", &config).unwrap();
        let (output, result) = invoke(&project, &["check", "--json"]);
        assert_eq!(output.status.code(), Some(1), "{result}");
        assert_eq!(error_codes(&result), ["CHECK_EXCEPTIONS_INVALID"]);
    }
}
