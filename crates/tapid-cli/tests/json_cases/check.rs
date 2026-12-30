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
                 "blocked":[{"package":"esbuild","version":"0.27.2","reasons":["INSTALL_SCRIPT"]}]},
                {"path":"package-lock.json","status":"checked","packages":1,"blocked":[]}
            ],
            "blocked":1,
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
    let (output, _) = invoke(&project, &["check", "--fail-on-blocked", "--json"]);
    assert_eq!(output.status.code(), Some(0));

    project
        .write("package-lock.json", &scripted_lock())
        .unwrap();
    let (output, result) = invoke(&project, &["check", "--fail-on-blocked", "--json"]);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(result["outcome"], "success");
    assert_eq!(result["data"]["blocked"], 1);

    let home = TempHome::new("check-gate-classes").unwrap();
    let classed = command(&project, &home, &["check", "--fail-on-blocked", "--json"])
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
        text.contains("Not checked: release age, lost provenance, known vulnerabilities. Zero blocked does not mean safe."),
        "{text}"
    );
}
