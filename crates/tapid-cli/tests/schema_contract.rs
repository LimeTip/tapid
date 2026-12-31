//! Published JSON schemas must describe what `tapid --json` actually prints.
//!
//! Tapid has no JSON Schema dependency, so this file carries a validator for the keyword
//! subset the schemas use. A schema using any other keyword fails the test rather than
//! passing silently.
use serde_json::Value;
use std::{fs, path::PathBuf, process::Command};
use tapid_test_support::{TempHome, TempProject};

fn schema_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../schemas/cli")
}

fn load(name: &str) -> Value {
    let path = schema_dir().join(name);
    serde_json::from_slice(&fs::read(&path).unwrap_or_else(|e| panic!("{path:?}: {e}")))
        .unwrap_or_else(|e| panic!("{name} is not JSON: {e}"))
}

const KEYWORDS: &[&str] = &[
    "$schema",
    "$id",
    "title",
    "description",
    "type",
    "required",
    "properties",
    "items",
    "enum",
    "const",
    "oneOf",
    "minimum",
    "minLength",
    "pattern",
    "$ref",
    "$defs",
];
/// The only `pattern` the schemas use: a stable upper-case code such as `CGROUP_V2_UNAVAILABLE`.
const CODE_PATTERN: &str = "^[A-Z][A-Z0-9_]*$";

fn is_code(text: &str) -> bool {
    let mut chars = text.chars();
    chars.next().is_some_and(|c| c.is_ascii_uppercase())
        && chars.all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
}

fn type_matches(name: &str, value: &Value) -> bool {
    match name {
        "object" => value.is_object(),
        "array" => value.is_array(),
        "string" => value.is_string(),
        "boolean" => value.is_boolean(),
        "null" => value.is_null(),
        "integer" => value.is_i64() || value.is_u64(),
        "number" => value.is_number(),
        other => panic!("unsupported type {other}"),
    }
}

/// Collect every violation of `schema` by `value`, with a JSON-pointer-like location.
fn validate(root: &Value, schema: &Value, value: &Value, at: &str, errors: &mut Vec<String>) {
    let Some(schema) = schema.as_object() else {
        panic!("schema node at {at} is not an object: {schema}");
    };
    for key in schema.keys() {
        assert!(
            KEYWORDS.contains(&key.as_str()),
            "unsupported keyword {key}"
        );
    }
    if let Some(reference) = schema.get("$ref") {
        let path = reference
            .as_str()
            .unwrap()
            .strip_prefix("#/")
            .expect("local $ref");
        let target = path.split('/').fold(root, |node, key| &node[key]);
        assert!(!target.is_null(), "dangling $ref {reference}");
        validate(root, target, value, at, errors);
    }
    if let Some(expected) = schema.get("const")
        && expected != value
    {
        errors.push(format!("{at}: expected {expected}, found {value}"));
    }
    if let Some(allowed) = schema.get("enum")
        && !allowed.as_array().unwrap().contains(value)
    {
        errors.push(format!("{at}: {value} is not one of {allowed}"));
    }
    if let Some(types) = schema.get("type") {
        let names = match types {
            Value::Array(names) => names.iter().map(|n| n.as_str().unwrap()).collect(),
            name => vec![name.as_str().unwrap()],
        };
        if !names.iter().any(|name| type_matches(name, value)) {
            errors.push(format!("{at}: expected {names:?}, found {value}"));
            return;
        }
    }
    if let Some(options) = schema.get("oneOf") {
        let matching = options
            .as_array()
            .unwrap()
            .iter()
            .filter(|option| {
                let mut nested = Vec::new();
                validate(root, option, value, at, &mut nested);
                nested.is_empty()
            })
            .count();
        if matching != 1 {
            errors.push(format!("{at}: matched {matching} oneOf options"));
        }
    }
    if let Some(minimum) = schema.get("minimum")
        && value
            .as_f64()
            .is_some_and(|v| v < minimum.as_f64().unwrap())
    {
        errors.push(format!("{at}: {value} is below {minimum}"));
    }
    if let (Some(min), Some(text)) = (schema.get("minLength"), value.as_str())
        && (text.chars().count() as u64) < min.as_u64().unwrap()
    {
        errors.push(format!("{at}: shorter than {min}"));
    }
    if let (Some(pattern), Some(text)) = (schema.get("pattern"), value.as_str()) {
        assert_eq!(pattern, CODE_PATTERN, "unsupported pattern");
        if !is_code(text) {
            errors.push(format!("{at}: {text:?} is not a stable code"));
        }
    }
    if let Some(object) = value.as_object() {
        for name in schema
            .get("required")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            if !object.contains_key(name.as_str().unwrap()) {
                errors.push(format!("{at}: missing required field {name}"));
            }
        }
        for (name, property) in schema
            .get("properties")
            .and_then(Value::as_object)
            .into_iter()
            .flatten()
        {
            if let Some(child) = object.get(name) {
                validate(root, property, child, &format!("{at}/{name}"), errors);
            }
        }
    }
    if let (Some(items), Some(array)) = (schema.get("items"), value.as_array()) {
        for (index, item) in array.iter().enumerate() {
            validate(root, items, item, &format!("{at}/{index}"), errors);
        }
    }
}

fn check(schema_name: &str, value: &Value) -> Vec<String> {
    let schema = load(schema_name);
    let mut errors = Vec::new();
    validate(&schema, &schema, value, "", &mut errors);
    errors
}

fn run(project: &TempProject, home: &TempHome, args: &[&str]) -> (i32, Value) {
    let output = Command::new(env!("CARGO_BIN_EXE_tapid"))
        .env("HOME", home.path())
        .env("USERPROFILE", home.path())
        .env("XDG_CACHE_HOME", home.path())
        .env("LOCALAPPDATA", home.path())
        .env_remove("TAPID_NPM_TOKEN")
        .env_remove("TAPID_EXIT_CODES")
        .current_dir(project.path())
        .args(args)
        .output()
        .unwrap();
    assert!(output.stderr.is_empty(), "{args:?}: {output:?}");
    let value = serde_json::from_slice(&output.stdout).unwrap_or_else(|e| panic!("{args:?}: {e}"));
    (output.status.code().unwrap(), value)
}

/// Reject keywords the test validator would otherwise ignore, in every subschema.
fn assert_known_keywords(schema: &Value, name: &str) {
    let Some(object) = schema.as_object() else {
        return;
    };
    for (key, child) in object {
        assert!(
            KEYWORDS.contains(&key.as_str()),
            "{name}: unsupported keyword {key}"
        );
        match key.as_str() {
            "items" => assert_known_keywords(child, name),
            "oneOf" => child
                .as_array()
                .unwrap()
                .iter()
                .for_each(|c| assert_known_keywords(c, name)),
            "properties" | "$defs" => child
                .as_object()
                .unwrap()
                .values()
                .for_each(|c| assert_known_keywords(c, name)),
            _ => {}
        }
    }
}

#[test]
fn every_schema_file_is_cataloged_and_well_formed() {
    let index = load("index.v1.json");
    assert_eq!(index["schema_version"], 1);
    let mut cataloged = vec![
        "index.v1.json".to_owned(),
        index["envelope"].as_str().unwrap().to_owned(),
    ];
    cataloged.extend(
        index["results"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["data"].as_str().unwrap().to_owned()),
    );
    let mut on_disk = fs::read_dir(schema_dir())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect::<Vec<_>>();
    on_disk.sort();
    cataloged.sort();
    assert_eq!(
        on_disk, cataloged,
        "schemas and index.v1.json must list the same files"
    );
    for name in on_disk.iter().filter(|n| n.ends_with(".schema.json")) {
        let schema = load(name);
        assert_eq!(
            schema["$schema"], "https://json-schema.org/draft/2020-12/schema",
            "{name}"
        );
        assert_eq!(
            schema["$id"],
            format!("https://tapid.dev/schemas/cli/{name}"),
            "{name}"
        );
        assert_known_keywords(&schema, name);
    }
}

#[test]
fn the_validator_rejects_a_malformed_envelope() {
    let (_, mut result) = run(
        &TempProject::new("schema-neg").unwrap(),
        &TempHome::new("schema-neg").unwrap(),
        &["--json", "--version"],
    );
    assert!(check("envelope.v1.schema.json", &result).is_empty());
    result["outcome"] = "done".into();
    result["errors"] = serde_json::json!([{"code": "lower"}]);
    result.as_object_mut().unwrap().remove("retry");
    assert_eq!(check("envelope.v1.schema.json", &result).len(), 3);
}

/// Run each command, require the envelope schema, and require the cataloged data schema.
#[test]
fn real_results_conform_to_the_published_schemas() {
    let index = load("index.v1.json");
    let project = TempProject::new("schema-contract").unwrap();
    project
        .write("package.json", br#"{"name":"app","version":"1.0.0","dependencies":{"h3":"^1.0.0","alias-parent":"1.0.0"}}"#)
        .unwrap();
    project
        .write("registry.json", include_bytes!("fixtures/npm-aliases.json"))
        .unwrap();
    project
        .write(
            "edits.json",
            br#"{"version":1,"edits":[{"op":"add","section":"dependencies","spec":"h3@^1.0.0"}]}"#,
        )
        .unwrap();
    project
        .write(
            "npm/package-lock.json",
            br#"{"lockfileVersion":3,"packages":{"":{},"node_modules/native":{"version":"1.0.0","hasInstallScript":true}}}"#,
        )
        .unwrap();
    project.write("npm-broken/package-lock.json", b"{").unwrap();
    let home = TempHome::new("schema-contract").unwrap();
    let store = project.path().join("store");
    let store = store.to_str().unwrap();
    let fixture = ["--registry-fixture", "registry.json", "--store-dir", store];
    let with = |head: &[&str], tail: &[&str]| {
        head.iter()
            .copied()
            .chain(tail.iter().copied())
            .map(str::to_owned)
            .collect::<Vec<_>>()
    };

    // (result id, arguments). Order matters: the install creates the lock the later reads use.
    let cases: Vec<(&str, Vec<String>)> = vec![
        ("version", with(&["--json", "--version"], &[])),
        ("help", with(&["--json", "--help"], &[])),
        ("capabilities", with(&["--json", "capabilities"], &[])),
        ("status", with(&["--json", "status"], &[])),
        ("validation", with(&["--json", "manifest", "validate"], &[])),
        (
            "preview",
            with(&["--json", "install", "--dry-run"], &fixture),
        ),
        ("install", with(&["--json", "install"], &fixture)),
        ("install", with(&["--json", "ci"], &fixture)),
        ("validation", with(&["--json", "lock", "verify"], &[])),
        ("status", with(&["--json", "status"], &[])),
        ("why", with(&["--json", "why", "h3"], &[])),
        ("why", with(&["--json", "why", "absent-package"], &[])),
        ("sbom", with(&["--json", "sbom"], &[])),
        ("sbom", with(&["--json", "sbom", "--format", "spdx"], &[])),
        ("audit", with(&["--json", "audit"], &[])),
        ("check", with(&["--json", "check", "npm"], &[])),
        ("check", with(&["--json", "check", "npm-broken"], &[])),
        (
            "cache",
            with(&["--json", "cache", "info", "--store-dir", store], &[]),
        ),
        ("tool", with(&["--json", "tool", "list"], &[])),
        ("outdated", with(&["--json", "outdated"], &fixture)),
        (
            "outdated",
            with(&["--json", "outdated", "--offline"], &fixture),
        ),
        (
            "edit-dependencies",
            with(
                &["--json", "edit-dependencies", "--file", "edits.json"],
                &fixture,
            ),
        ),
        ("install", with(&["--json", "prune"], &fixture)),
    ];
    let mut seen = std::collections::BTreeSet::new();
    for (id, args) in cases {
        let args = args.iter().map(String::as_str).collect::<Vec<_>>();
        let (status, result) = run(&project, &home, &args);
        let errors = check("envelope.v1.schema.json", &result);
        assert!(errors.is_empty(), "{args:?} envelope: {errors:?}\n{result}");
        let entry = index["results"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["id"] == id)
            .expect("cataloged id");
        assert!(
            entry["operations"]
                .as_array()
                .unwrap()
                .contains(&result["operation"]),
            "{args:?}: operation {} not cataloged for {id}",
            result["operation"]
        );
        assert!(
            !result["data"].is_null(),
            "{args:?} (exit {status}) returned no data: {result}"
        );
        let errors = check(entry["data"].as_str().unwrap(), &result["data"]);
        assert!(
            errors.is_empty(),
            "{args:?} data ({id}, exit {status}): {errors:?}\n{}",
            result["data"]
        );
        seen.insert(id);
    }
    for needed in [
        "version",
        "help",
        "capabilities",
        "status",
        "validation",
        "preview",
        "install",
        "why",
        "sbom",
        "audit",
        "check",
        "cache",
        "tool",
        "outdated",
        "edit-dependencies",
    ] {
        assert!(seen.contains(needed), "no real {needed} data was validated");
    }
}

#[test]
fn init_and_unsupported_commands_conform() {
    let index = load("index.v1.json");
    let home = TempHome::new("schema-contract-more").unwrap();
    let empty = TempProject::new("schema-init").unwrap();
    let (status, result) = run(&empty, &home, &["--json", "init"]);
    assert_eq!(status, 0, "{result}");
    assert!(check("envelope.v1.schema.json", &result).is_empty());
    assert!(
        check("init.data.v1.schema.json", &result["data"]).is_empty(),
        "{result}"
    );

    // Failures also use the envelope with `data: null`, including unsupported commands.
    for command in index["unsupported_json"].as_array().unwrap() {
        let mut args = vec!["--json", command.as_str().unwrap()];
        match command.as_str().unwrap() {
            "run" => args.push("build"),
            "sandbox" => args.push("install"),
            _ => {}
        }
        let (status, result) = run(&empty, &home, &args);
        assert_eq!(status, 1, "{args:?}: {result}");
        assert_eq!(result["errors"][0]["code"], "JSON_UNSUPPORTED_COMMAND");
        assert!(
            check("envelope.v1.schema.json", &result).is_empty(),
            "{result}"
        );
        assert!(result["data"].is_null());
    }
}

#[test]
fn status_with_unreadable_registry_configuration_conforms() {
    let project = TempProject::new("schema-status-registry").unwrap();
    project
        .write("package.json", br#"{"name":"app","version":"1.0.0"}"#)
        .unwrap();
    project.write("tapid.toml", b"[registries\n").unwrap();
    let home = TempHome::new("schema-status-registry").unwrap();
    let (status, result) = run(&project, &home, &["--json", "status"]);
    assert_eq!(status, 1, "{result}");
    assert!(result["data"]["registries"].is_null(), "{result}");
    assert!(check("envelope.v1.schema.json", &result).is_empty());
    let errors = check("status.data.v1.schema.json", &result["data"]);
    assert!(errors.is_empty(), "{errors:?}");
}
