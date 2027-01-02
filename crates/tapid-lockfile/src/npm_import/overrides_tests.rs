//! npm writes what an override selected, but not the override itself.
use super::*;
use serde_json::json;

const DIGEST: &str = "sha256-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

/// A placement, its package name and version, and its dependencies.
type Entry<'a> = (&'a str, &'a str, &'a str, Value);

fn project(overrides: &Value, entries: &[Entry<'_>]) -> (Value, Value) {
    let root = json!({"name":"root","version":"1.0.0","dependencies":{"parent":"^1.0.0"}});
    let mut packages = Map::from_iter([(String::new(), root.clone())]);
    for (path, name, version, dependencies) in entries {
        let mut entry = json!({
            "version": version,
            "resolved": format!("https://registry.npmjs.org/{name}/-/{name}-{version}.tgz"),
            "integrity": format!("sha512-{}==", "A".repeat(86)),
            "dependencies": dependencies,
        });
        if path.rsplit('/').next() != Some(name) {
            entry["name"] = json!(name);
        }
        packages.insert((*path).into(), entry);
    }
    let mut manifest = root;
    manifest["overrides"] = overrides.clone();
    (json!({"lockfileVersion":3,"packages":packages}), manifest)
}

fn import(overrides: Value, entries: &[Entry<'_>]) -> Result<ImportedNpmLockfile, NpmImportError> {
    let (input, manifest) = project(&overrides, entries);
    ImportedNpmLockfile::import(&input.to_string(), &manifest.to_string(), DIGEST)
}

/// `parent` declares exactly `child@1.0.0`, and npm selected `version`.
fn exact_child(version: &str) -> Vec<Entry<'_>> {
    vec![
        (
            "node_modules/parent",
            "parent",
            "1.0.0",
            json!({"child":"1.0.0"}),
        ),
        ("node_modules/child", "child", version, json!({})),
    ]
}

#[test]
fn an_override_replaces_an_exact_version_and_survives_replay() {
    for overrides in [
        json!({"child":"2.0.0"}),
        json!({"child":"^2.0.0"}),
        json!({"child":{".":"2.0.0"}}),
        json!({"parent":{"child":"2.0.0"}}),
        json!({"parent@^1":{"child":"2.0.0"}}),
        json!({"child":"1.0.0","parent":{"child":"2.0.0"}}),
    ] {
        let lock = import(overrides.clone(), &exact_child("2.0.0"))
            .unwrap_or_else(|error| panic!("{overrides}: {error}"));
        let restored = ImportedNpmLockfile::from_json(&lock.to_json().unwrap()).unwrap();
        assert_eq!(
            restored.graph().unwrap().packages["node_modules/parent"].dependencies["child"],
            "node_modules/child"
        );
        let (_, manifest) = project(&overrides, &[]);
        restored
            .validate_replay(&manifest.to_string(), DIGEST)
            .unwrap();
    }
}

#[test]
fn a_selection_that_no_override_explains_is_refused() {
    for overrides in [
        json!({}),
        json!({"other":"2.0.0"}),
        json!({"child":"3.0.0"}),
        json!({"child":"*"}),
        json!({"child":"$missing"}),
        json!({"other":{"child":"2.0.0"}}),
        json!({"parent@^2":{"child":"2.0.0"}}),
        // The entry for the named package wins over the general one.
        json!({"child":"2.0.0","parent":{"child":"1.0.0"}}),
        // Another package would be installed under the name.
        json!({"child":"npm:fork@2.0.0"}),
        // Not supported for the package that is replaced.
        json!({"child@1":"2.0.0"}),
    ] {
        let error = import(overrides.clone(), &exact_child("2.0.0"))
            .expect_err(&overrides.to_string())
            .to_string();
        assert!(error.contains("does not satisfy"), "{overrides}: {error}");
        assert!(
            error.contains("/packages/node_modules~1parent/dependencies/child"),
            "{error}"
        );
    }
}

#[test]
fn a_lock_older_than_the_override_is_refused() {
    let error = import(json!({"child":"2.0.0"}), &exact_child("1.0.0"))
        .unwrap_err()
        .to_string();
    assert!(error.contains("override"), "{error}");
    assert!(error.contains("regenerate package-lock.json"), "{error}");
}

#[test]
fn a_nested_override_applies_at_every_depth_but_only_below_its_package() {
    let entries = |outside: &'static str| {
        vec![
            (
                "node_modules/parent",
                "parent",
                "1.0.0",
                json!({"middle":"1.0.0","outer":"1.0.0"}),
            ),
            (
                "node_modules/middle",
                "middle",
                "1.0.0",
                json!({"deep":"1.0.0"}),
            ),
            (
                "node_modules/deep",
                "deep",
                "1.0.0",
                json!({"child":"1.0.0"}),
            ),
            ("node_modules/child", "child", "2.0.0", json!({})),
            (
                "node_modules/outer",
                "outer",
                "1.0.0",
                json!({"child":"1.0.0"}),
            ),
            (
                "node_modules/outer/node_modules/child",
                "child",
                outside,
                json!({}),
            ),
        ]
    };
    let overrides = json!({"middle":{"child":"2.0.0"}});
    import(overrides.clone(), &entries("1.0.0")).unwrap();
    let error = import(overrides, &entries("2.0.0"))
        .unwrap_err()
        .to_string();
    assert!(error.contains("node_modules~1outer"), "{error}");
}

#[test]
fn an_override_can_name_an_alias_or_a_project_dependency() {
    import(
        json!({"child":"npm:fork@2.0.0"}),
        &[
            (
                "node_modules/parent",
                "parent",
                "1.0.0",
                json!({"child":"1.0.0"}),
            ),
            ("node_modules/child", "fork", "2.0.0", json!({})),
        ],
    )
    .unwrap();
    import(
        json!({"child":"$parent"}),
        &[
            (
                "node_modules/parent",
                "parent",
                "1.0.0",
                json!({"child":"3.0.0"}),
            ),
            ("node_modules/child", "child", "1.2.0", json!({})),
        ],
    )
    .unwrap();
}

#[test]
fn an_override_does_not_replace_the_projects_own_requirement() {
    let error = import(
        json!({"parent":"2.0.0"}),
        &[("node_modules/parent", "parent", "2.0.0", json!({}))],
    )
    .unwrap_err()
    .to_string();
    assert!(error.contains("declared requirement"), "{error}");
}

#[test]
fn overrides_apply_to_the_dependencies_of_workspace_members() {
    let member = json!({"name":"member","version":"1.0.0","dependencies":{"child":"1.0.0"}});
    let mut root = json!({"name":"root","version":"1.0.0","workspaces":["packages/*"]});
    let input = json!({"lockfileVersion":3,"packages":{
        "": root,
        "packages/member": member,
        "node_modules/member": {"resolved":"packages/member","link":true},
        "node_modules/child": {
            "version":"2.0.0",
            "resolved":"https://registry.npmjs.org/child/-/child-2.0.0.tgz",
            "integrity":format!("sha512-{}==", "A".repeat(86)),
        },
    }})
    .to_string();
    assert!(ImportedNpmLockfile::import(&input, &root.to_string(), DIGEST).is_err());
    root["overrides"] = json!({"child":"2.0.0"});
    ImportedNpmLockfile::import(&input, &root.to_string(), DIGEST).unwrap();
}

#[test]
fn recorded_overrides_must_match_the_project() {
    let overrides = json!({"child":"2.0.0"});
    let lock = import(overrides.clone(), &exact_child("2.0.0")).unwrap();
    let mut recorded: Value = serde_json::from_str(&lock.to_json().unwrap()).unwrap();
    assert_eq!(recorded["overrides"], overrides);

    recorded["overrides"] = json!({"child":"3.0.0"});
    assert!(ImportedNpmLockfile::from_json(&recorded.to_string()).is_err());
    recorded.as_object_mut().unwrap().remove("overrides");
    assert!(ImportedNpmLockfile::from_json(&recorded.to_string()).is_err());

    // A wider override would explain other versions than the project allows.
    recorded["overrides"] = json!({"child":">=2.0.0"});
    let widened = ImportedNpmLockfile::from_json(&recorded.to_string()).unwrap();
    let (_, manifest) = project(&overrides, &[]);
    let error = widened
        .validate_replay(&manifest.to_string(), DIGEST)
        .unwrap_err()
        .to_string();
    assert!(error.contains("/overrides"), "{error}");
}

#[test]
fn a_lock_without_overrides_keeps_its_format() {
    let lock = import(json!({}), &exact_child("1.0.0")).unwrap();
    assert!(!lock.to_json().unwrap().contains("overrides"));
}

#[test]
fn a_matched_override_ends_the_scope_of_an_unrelated_one() {
    let entries = [
        (
            "node_modules/parent",
            "parent",
            "1.0.0",
            json!({"middle":"1.0.0"}),
        ),
        (
            "node_modules/middle",
            "middle",
            "2.0.0",
            json!({"child":"1.0.0"}),
        ),
        ("node_modules/child", "child", "1.0.0", json!({})),
    ];
    // As in npm, `middle` is reached through its own entry, so `parent.child` is not used.
    for middle in [json!("2.0.0"), json!({".":"2.0.0"})] {
        import(
            json!({"parent":{"child":"2.0.0"},"middle":middle}),
            &entries,
        )
        .unwrap();
    }
}

#[test]
fn a_reference_to_any_version_replaces_the_declared_range() {
    let (mut input, mut manifest) = project(&json!({"child":"$parent"}), &exact_child("2.0.0"));
    input["packages"][""]["dependencies"]["parent"] = json!("*");
    manifest["dependencies"]["parent"] = json!("*");
    ImportedNpmLockfile::import(&input.to_string(), &manifest.to_string(), DIGEST).unwrap();
}

/// npm uses the first entry in the written order, which a parsed manifest does not keep.
#[test]
fn two_entries_for_the_same_version_are_refused() {
    let second = |range: &str| {
        let mut overrides = json!({"parent@^1":{"child":"2.0.0"}});
        overrides[format!("parent{range}")] = json!({"child":"3.0.0"});
        import(overrides, &exact_child("2.0.0"))
    };
    second("@^2").unwrap();
    let error = second("").unwrap_err().to_string();
    assert!(error.contains("more than one entry"), "{error}");
}
