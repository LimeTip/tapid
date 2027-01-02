use super::*;

#[test]
fn workspace_materialization_compares_canonical_project_roots() {
    let project = tapid_test_support::TempProject::new("workspace-root-identity").unwrap();
    project
        .write(
            "package.json",
            br#"{"name":"root","version":"1.0.0","workspaces":["packages/*"]}"#,
        )
        .unwrap();
    project
        .write(
            "packages/member/package.json",
            br#"{"name":"member","version":"1.0.0"}"#,
        )
        .unwrap();
    std::fs::create_dir(project.path().join("child")).unwrap();
    let config = crate::registry::RegistryConfig::from_toml("").unwrap();
    let noncanonical = project.path().join("child/..");
    for path in [noncanonical.as_path(), project.path()] {
        let workspace = workspace_materialization(path, &config).unwrap();
        let manifests = imported_workspace_manifests(path, &workspace).unwrap();
        assert!(manifests.contains_key("packages/member"));
    }
}

#[test]
fn fetched_locked_versions_fill_missing_registry_urls_without_changing_pins() {
    for fixture in [false, true] {
        let mut pinned = named_record("plugin", "1.0.0", &[("dep", "1.0.0")]);
        pinned.artifact.clear();
        pinned.fixture = fixture;
        pinned.integrity = Some(
            format!("sha512-{}", STANDARD.encode([1; 64]))
                .parse()
                .unwrap(),
        );
        let mut fetched = named_record("plugin", "1.0.0", &[("unexpected", "2.0.0")]);
        fetched.integrity = Some(
            format!("sha512-{}", STANDARD.encode([2; 64]))
                .parse()
                .unwrap(),
        );
        fetched.fixture = fixture;
        let roots = [("plugin", "1.0.0"), ("plugin-next", "npm:plugin@2.0.0")]
            .into_iter()
            .map(|(name, range)| {
                Dependency::new(
                    NPM.parse().unwrap(),
                    name.parse().unwrap(),
                    range.parse().unwrap(),
                )
            })
            .collect::<Vec<_>>();
        let (_, records, _) = resolution::resolve_with_preferences(
            &roots,
            |parent, _| Ok(parent.clone()),
            &BTreeMap::new(),
            |_, _| Ok(vec![fetched.clone(), named_record("plugin", "2.0.0", &[])]),
            &tapid_resolver::ResolutionPreferences::default(),
            vec![pinned.clone(), named_record("dep", "1.0.0", &[])],
            Default::default(),
            |_| Vec::new(),
            |_, _| Default::default(),
            |_| {},
            |_| Ok(BTreeSet::new()),
        )
        .unwrap();
        let preserved = &records[&(NPM.into(), "plugin".into(), "1.0.0".into())];
        assert_eq!(
            preserved.artifact,
            if fixture { "" } else { &fetched.artifact }
        );
        assert_eq!(preserved.integrity, pinned.integrity);
        assert_eq!(preserved.dependencies, pinned.dependencies);
        assert_eq!(preserved.platform, pinned.platform);
    }
}

#[test]
fn fetched_locked_versions_refresh_only_peer_metadata() {
    let mut pinned = named_record("plugin", "1.0.0", &[("dep", "1.0.0")]);
    pinned
        .peer_dependencies
        .insert("react".into(), "18.2.0".into());
    let mut mutable = named_record("plugin", "1.0.0", &[("unexpected", "2.0.0")]);
    mutable.artifact = "https://registry.npmjs.org/plugin/-/replacement.tgz".into();
    mutable.platform.os = vec!["unsupported-test-os".into()];
    mutable
        .optional_dependencies
        .insert("unexpected-optional".into(), "1".into());
    mutable
        .peer_dependencies
        .insert("react".into(), "^18".into());
    mutable.optional_peer_dependencies.insert("react".into());
    let registry: PackageSource = NPM.parse().unwrap();
    let roots = [
        ("plugin", "1.0.0"),
        ("plugin-next", "npm:plugin@2.0.0"),
        ("react", "18.3.0"),
    ]
    .into_iter()
    .map(|(name, range)| {
        Dependency::new(
            registry.clone(),
            name.parse().unwrap(),
            range.parse().unwrap(),
        )
    })
    .collect::<Vec<_>>();
    let (resolution, records, _) = resolution::resolve_with_preferences(
        &roots,
        |parent, _| Ok(parent.clone()),
        &BTreeMap::new(),
        |_, name| {
            assert_eq!(name.as_str(), "plugin");
            Ok(vec![mutable.clone(), named_record("plugin", "2.0.0", &[])])
        },
        &tapid_resolver::ResolutionPreferences::default(),
        vec![
            pinned.clone(),
            named_record("dep", "1.0.0", &[]),
            named_record("react", "18.3.0", &[]),
        ],
        Default::default(),
        |_| Vec::new(),
        |_, _| Default::default(),
        |_| {},
        |_| Ok(BTreeSet::new()),
    )
    .unwrap();
    let preserved = &records[&(NPM.into(), "plugin".into(), "1.0.0".into())];
    assert_eq!(preserved.dependencies, pinned.dependencies);
    assert_eq!(
        preserved.optional_dependencies,
        pinned.optional_dependencies
    );
    assert_eq!(preserved.platform, pinned.platform);
    assert_eq!(preserved.artifact, pinned.artifact);
    assert_eq!(preserved.integrity, pinned.integrity);
    assert_eq!(preserved.peer_dependencies, mutable.peer_dependencies);
    assert_eq!(
        preserved.optional_peer_dependencies,
        mutable.optional_peer_dependencies
    );
    assert!(
        resolution
            .selected
            .iter()
            .any(|package| package.name.as_str() == "plugin"
                && package.version.to_string() == "2.0.0")
    );
}

#[test]
fn optional_alias_fetches_the_actual_package_and_retains_the_local_edge() {
    let mut parent = named_record("parent", "1.0.0", &[]);
    parent
        .optional_dependencies
        .insert("h3-v2".into(), "npm:h3@2.0.1-rc.20".into());
    let roots = vec![Dependency::new(
        NPM.parse().unwrap(),
        "parent".parse().unwrap(),
        "1".parse().unwrap(),
    )];
    let mut fetched = Vec::new();
    let (resolution, _, _) = resolve_with_fetch(&roots, |_, name| {
        fetched.push(name.to_string());
        match name.as_str() {
            "parent" => Ok(vec![parent.clone()]),
            "h3" => Ok(vec![named_record("h3", "2.0.1-rc.20", &[])]),
            _ => panic!("must fetch actual alias identity: {name}"),
        }
    })
    .unwrap();
    assert_eq!(fetched, ["parent", "h3"]);
    assert_eq!(resolution.dependencies[0].dependency.as_str(), "h3-v2");
    assert_eq!(resolution.dependencies[0].child.name.as_str(), "h3");
}

#[test]
fn jsr_alias_metadata_never_falls_back_to_a_jsr_package_of_the_same_name() {
    let mut package = named_record("@scope/parent", "1.0.0", &[("local", "npm:@actual/pkg@1")]);
    package.registry = JSR.parse().unwrap();
    let error = normalize_record(&package)
        .err()
        .expect("npm source cannot be interpreted as JSR");
    assert_eq!(
        error.reason,
        crate::application::outcome::ExclusionReason::UnsupportedJsrAlias
    );
}

#[test]
fn overriding_an_alias_range_preserves_its_actual_identity() {
    let roots = vec![Dependency::new(
        NPM.parse().unwrap(),
        "parent".parse().unwrap(),
        "1".parse().unwrap(),
    )];
    let overrides = BTreeMap::from([("local".parse().unwrap(), "2".parse().unwrap())]);
    let (resolution, _, _) =
        resolve_with_overrides(&roots, &overrides, |_, name| match name.as_str() {
            "parent" => Ok(vec![named_record(
                "parent",
                "1.0.0",
                &[("local", "npm:actual@1")],
            )]),
            "actual" => Ok(vec![
                named_record("actual", "1.0.0", &[]),
                named_record("actual", "2.0.0", &[]),
            ]),
            _ => panic!("unexpected alias target {name}"),
        })
        .unwrap();
    assert_eq!(resolution.dependencies[0].dependency.as_str(), "local");
    assert_eq!(resolution.dependencies[0].child.name.as_str(), "actual");
    assert_eq!(
        resolution.dependencies[0].child.version.to_string(),
        "2.0.0"
    );
}
#[test]
fn registries_on_one_host_keep_their_own_transports_and_tokens() {
    let allowed = ["https://gitlab.example".to_owned()];
    let mut cache = BTreeMap::new();
    for (path, token) in [("a", "one"), ("b", "two")] {
        let route = crate::registry::RegistryRoute {
            origin: format!("https://gitlab.example/{path}").parse().unwrap(),
            token: Some(token.to_owned()),
            policy: "bearer".to_owned(),
        };
        routing::transport_for_route(&mut cache, route, &allowed, false).unwrap();
    }
    assert_eq!(cache.len(), 2);
}
#[test]
fn custom_private_origins_use_the_npm_metadata_protocol() {
    let registry: PackageSource = "https://127.0.0.1:9".parse().unwrap();
    let transport =
        HttpsTransport::authenticated_metadata([registry.to_string()], std::iter::empty()).unwrap();
    let config = crate::registry::RegistryConfig::from_toml(
        "[registries.default]\nurl='https://127.0.0.1:9'\n",
    )
    .unwrap();
    let registry = registry.registry().unwrap();
    let name = "private-package".parse().unwrap();
    let error = remote_records(
        &config,
        registry,
        &name,
        &std::collections::BTreeSet::new(),
        fetch_artifacts(&transport, registry, &name, false, quiet_before(&config)),
    )
    .err()
    .unwrap();
    assert!(
        error.to_string().contains("cannot fetch metadata"),
        "{error}"
    );
    assert!(
        !error.to_string().contains("unsupported registry origin"),
        "{error}"
    );
}

#[test]
fn private_package_resolves_unscoped_transitive_dependency_from_public_npm() {
    let config = crate::registry::RegistryConfig::from_toml(
        r#"[registries.'@acme']
url='https://packages.acme.example'
"#,
    )
    .unwrap();
    let (private_origin, package_name) = config.identity_for_spec("@acme/widget").unwrap();
    let root = Dependency::new(
        private_origin.clone().into(),
        package_name,
        "*".parse().unwrap(),
    );
    let mut private_package = named_record("@acme/widget", "1.0.0", &[("left-pad", "^1")]);
    private_package.registry = private_origin.clone().into();
    let public_origin: RegistryOrigin = NPM.parse().unwrap();
    let mut requests = Vec::new();

    let result = resolve_with_fetch_routed(
        &[root],
        |parent, dependency| config.registry_for_dependency(parent, dependency),
        |registry, name| {
            requests.push((registry.to_string(), name.to_string()));
            match name.to_string().as_str() {
                "@acme/widget" => Ok(vec![private_package.clone()]),
                "left-pad" => Ok(vec![named_record("left-pad", "1.3.0", &[])]),
                other => panic!("unexpected metadata request for {other}"),
            }
        },
    );

    let (resolution, _, _) = match result {
        Ok(resolution) => resolution,
        Err(error) => panic!("mixed-origin resolution failed: {error}"),
    };
    let child = resolution
        .selected
        .iter()
        .find(|package| package.name.to_string() == "left-pad")
        .expect("public transitive dependency must be selected");
    assert_eq!(child.registry, public_origin);
    assert!(requests.contains(&(NPM.to_owned(), "left-pad".to_owned())));
}

#[test]
fn public_package_resolves_scoped_transitive_dependency_from_private_registry() {
    let config = crate::registry::RegistryConfig::from_toml(
        r#"[registries.'@acme']
url='https://packages.acme.example'
"#,
    )
    .unwrap();
    let private_origin = config.origin_for("@acme/helper").unwrap();
    let root = Dependency::new(
        NPM.parse().unwrap(),
        "public-app".parse().unwrap(),
        "*".parse().unwrap(),
    );
    let public_package = named_record("public-app", "1.0.0", &[("@acme/helper", "^1")]);
    let mut private_package = named_record("@acme/helper", "1.2.0", &[]);
    private_package.registry = private_origin.clone().into();
    let mut requests = Vec::new();

    let result = resolve_with_fetch_routed(
        &[root],
        |parent, dependency| config.registry_for_dependency(parent, dependency),
        |registry, name| {
            requests.push((registry.to_string(), name.to_string()));
            match name.to_string().as_str() {
                "public-app" => Ok(vec![public_package.clone()]),
                "@acme/helper" => Ok(vec![private_package.clone()]),
                other => panic!("unexpected metadata request for {other}"),
            }
        },
    );

    let (resolution, _, _) = match result {
        Ok(resolution) => resolution,
        Err(error) => panic!("mixed-origin resolution failed: {error}"),
    };
    let child = resolution
        .selected
        .iter()
        .find(|package| package.name.to_string() == "@acme/helper")
        .expect("private scoped dependency must be selected");
    assert_eq!(child.registry, private_origin);
    assert!(requests.contains(&(private_origin.to_string(), "@acme/helper".to_owned())));
}

#[test]
fn optional_dependency_uses_its_configured_registry_route() {
    let config = crate::registry::RegistryConfig::from_toml(
        r#"[registries.'@acme']
url='https://packages.acme.example'
"#,
    )
    .unwrap();
    let private_origin = config.origin_for("@acme/feature").unwrap();
    let root = Dependency::new(
        NPM.parse().unwrap(),
        "public-app".parse().unwrap(),
        "*".parse().unwrap(),
    );
    let mut public_package = named_record("public-app", "1.0.0", &[]);
    public_package
        .optional_dependencies
        .insert("@acme/feature".into(), "^1".into());
    let mut private_feature = named_record("@acme/feature", "1.1.0", &[]);
    private_feature.registry = private_origin.clone().into();

    let result = resolve_with_fetch_routed(
        &[root],
        |parent, dependency| config.registry_for_dependency(parent, dependency),
        |_, name| match name.to_string().as_str() {
            "public-app" => Ok(vec![public_package.clone()]),
            "@acme/feature" => Ok(vec![private_feature.clone()]),
            other => panic!("unexpected metadata request for {other}"),
        },
    );
    let (resolution, _, _) = match result {
        Ok(resolution) => resolution,
        Err(error) => panic!("optional dependency resolution failed: {error}"),
    };

    assert!(resolution.selected.iter().any(|package| {
        package.name.to_string() == "@acme/feature" && package.registry == private_origin
    }));
}

#[test]
fn peer_provider_uses_the_configured_registry_route() {
    let config = crate::registry::RegistryConfig::from_toml(
        r#"[registries.'@acme']
url='https://packages.acme.example'
"#,
    )
    .unwrap();
    let private_origin = config.origin_for("@acme/host").unwrap();
    let roots = vec![
        Dependency::new(
            NPM.parse().unwrap(),
            "plugin".parse().unwrap(),
            "*".parse().unwrap(),
        ),
        Dependency::new(
            private_origin.clone().into(),
            "@acme/host".parse().unwrap(),
            "*".parse().unwrap(),
        ),
    ];
    let mut plugin = named_record("plugin", "1.0.0", &[]);
    plugin
        .peer_dependencies
        .insert("@acme/host".into(), "^1".into());
    let mut host = named_record("@acme/host", "1.2.0", &[]);
    host.registry = private_origin.clone().into();

    let result = resolve_with_fetch_routed(
        &roots,
        |parent, dependency| config.registry_for_dependency(parent, dependency),
        |_, name| match name.to_string().as_str() {
            "plugin" => Ok(vec![plugin.clone()]),
            "@acme/host" => Ok(vec![host.clone()]),
            other => panic!("unexpected metadata request for {other}"),
        },
    );

    let (resolution, _, _) = match result {
        Ok(resolution) => resolution,
        Err(error) => panic!("cross-origin peer resolution failed: {error}"),
    };
    assert!(resolution.selected.iter().any(|package| {
        package.name.to_string() == "@acme/host" && package.registry == private_origin
    }));
}

#[test]
fn same_origin_authenticated_and_public_routes_use_separate_transports() {
    let config = crate::registry::RegistryConfig::from_toml(
        "[registries.'@acme']\nurl='https://registry.npmjs.org'\ntoken-env='ACME_TOKEN'\n",
    )
    .unwrap();
    let authenticated = config
        .route_with_env("@acme/private", |_| Some("fixture-only-token".into()))
        .unwrap();
    let public = config.route("left-pad").unwrap();
    assert_eq!(authenticated.origin, public.origin);
    assert!(authenticated.token.is_some());
    assert!(public.token.is_none());
    assert_ne!(authenticated.policy, public.policy);

    for artifact in [false, true] {
        let mut cache = BTreeMap::new();
        let authenticated_transport = transport_for_route(
            &mut cache,
            authenticated.clone(),
            &[NPM.to_owned()],
            artifact,
        )
        .unwrap() as *const HttpsTransport;
        let public_transport =
            transport_for_route(&mut cache, public.clone(), &[NPM.to_owned()], artifact).unwrap()
                as *const HttpsTransport;

        assert_ne!(authenticated_transport, public_transport);
        assert_eq!(cache.len(), 2);
    }
}

#[test]
fn artifact_progress_is_emitted_at_bounded_completion_checkpoints() {
    let checkpoints = (1..=625)
        .filter(|completed| artifact_progress_checkpoint(*completed, 625))
        .collect::<Vec<_>>();

    assert_eq!(checkpoints.first(), Some(&1));
    assert_eq!(checkpoints.last(), Some(&625));
    assert!(checkpoints.len() <= 14);
}

#[test]
fn manifest_overrides_rejects_version_qualified_selectors() {
    let manifest = PackageManifest::parse(
        r#"{"name":"root","version":"1.0.0","overrides":{"typescript@*":"$typescript"}}"#,
    )
    .unwrap();

    let error = manifest_overrides(&manifest).unwrap_err();
    assert!(error.contains("unsupported override selector"));
    assert!(error.contains("typescript@*"));
}

#[test]
fn manifest_roots_rejects_conflicting_direct_dependency_override() {
    let manifest = PackageManifest::parse(
            r#"{"name":"root","version":"1.0.0","dependencies":{"postcss":"8.4.31"},"overrides":{"postcss":"8.5.28"}}"#,
        )
        .unwrap();

    let error = manifest_roots(&manifest).unwrap_err();
    assert!(error.contains("unsupported direct dependency override"));
    assert!(error.contains("postcss"));
}

#[test]
fn override_diagnostics_preserve_non_npm_metadata_origins() {
    use crate::application::outcome::{
        Declaration, DiagnosticContext, DiagnosticPackage, RequirementDiagnostic,
    };
    let manifest =
        PackageManifest::parse(r#"{"name":"app","version":"1.0.0","overrides":{"h3":"^3"}}"#)
            .unwrap();
    let overrides = manifest_overrides(&manifest).unwrap();
    for source in ["https://registry.example.test", "https://jsr.io"] {
        let original = RequirementDiagnostic {
            local_name: Some("h3".into()),
            requirement: "^3".into(),
            package: Some(DiagnosticPackage {
                source: source.into(),
                name: "parent".into(),
                version: Some("1.0.0".into()),
            }),
            declaration: Some(Declaration::metadata("dependencies", "h3")),
        };
        let mut context = DiagnosticContext {
            requirements: vec![original.clone()],
            ..DiagnosticContext::default()
        };
        resolution::locate_override_requirements(
            &mut context,
            &[],
            &manifest,
            Path::new("package.json"),
            &overrides,
        );
        assert_eq!(context.requirements, vec![original]);
    }
}

#[test]
fn root_override_replaces_a_transitive_dependency_requirement() {
    let root = Dependency::new(
        NPM.parse().unwrap(),
        "next".parse().unwrap(),
        "1.0.0".parse().unwrap(),
    );
    let overrides = BTreeMap::from([("postcss".parse().unwrap(), "8.5.28".parse().unwrap())]);
    let (resolution, records, _) =
        resolve_with_overrides(&[root], &overrides, |_, name| {
            match name.to_string().as_str() {
                "next" => Ok(vec![named_record(
                    "next",
                    "1.0.0",
                    &[("postcss", "8.4.31")],
                )]),
                "postcss" => Ok(vec![
                    named_record("postcss", "8.4.31", &[]),
                    named_record("postcss", "8.5.28", &[]),
                ]),
                _ => panic!("unexpected metadata request for {name}"),
            }
        })
        .unwrap();

    assert!(resolution.selected.iter().any(|package| {
        package.name.to_string() == "postcss" && package.version.to_string() == "8.5.28"
    }));
    assert!(!resolution.selected.iter().any(|package| {
        package.name.to_string() == "postcss" && package.version.to_string() == "8.4.31"
    }));
    assert_eq!(
        records[&(NPM.into(), "next".into(), "1.0.0".into())].dependencies["postcss"],
        "8.5.28"
    );
}

#[test]
fn wide_required_frontier_rebuilds_metadata_only_once_per_wave() {
    RESOLVER_METADATA_BUILD_COUNT.set(0);
    RESOLVER_METADATA_PARENT_VISITS.set(0);
    let registry: PackageSource = NPM.parse().unwrap();
    let roots = (0..64)
        .map(|index| {
            Dependency::new(
                registry.clone(),
                format!("pkg-{index}").parse().unwrap(),
                "1.0.0".parse().unwrap(),
            )
        })
        .collect::<Vec<_>>();
    let mut fetched = Vec::new();

    let (resolution, _, _) = resolve_with_fetch(&roots, |_, name| {
        fetched.push(name.to_string());
        Ok(vec![named_record(&name.to_string(), "1.0.0", &[])])
    })
    .unwrap();

    assert_eq!(resolution.selected.len(), 64);
    assert_eq!(fetched.len(), 64);
    assert_eq!(RESOLVER_METADATA_BUILD_COUNT.get(), 2);
    assert_eq!(RESOLVER_METADATA_PARENT_VISITS.get(), 64);
}

#[test]
fn a_version_with_an_unusable_dependency_name_does_not_block_the_package() {
    let registry: PackageSource = NPM.parse().unwrap();
    let root = |range: &str| {
        Dependency::new(
            registry.clone(),
            "@types/cors".parse().unwrap(),
            range.parse().unwrap(),
        )
    };
    let fetch = |_: &PackageSource, _: &PackageName| {
        Ok(vec![
            named_record("@types/cors", "0.0.17-alpha", &[("equire('express'", "*")]),
            named_record("@types/cors", "2.8.19", &[]),
        ])
    };

    let (resolution, _, _) = resolve_with_fetch(&[root("*")], fetch).unwrap();
    assert_eq!(resolution.selected[0].version.to_string(), "2.8.19");

    let error = match resolve_with_fetch(&[root("0.0.17-alpha")], fetch) {
        Ok(_) => panic!("the malformed version was selected"),
        Err(error) => error,
    };
    assert!(
        error.contains("0.0.17-alpha (unsupported_dependency_name)"),
        "{error}"
    );
}

#[test]
fn deep_required_frontier_normalizes_each_version_once() {
    RESOLVER_METADATA_VERSION_VISITS.set(0);
    let registry: PackageSource = NPM.parse().unwrap();
    let root = Dependency::new(registry, "pkg-0".parse().unwrap(), "1.0.0".parse().unwrap());

    let (resolution, _, _) = resolve_with_fetch(&[root], |_, name| {
        let index = name.to_string()[4..].parse::<usize>().unwrap();
        let mut package = named_record(&name.to_string(), "1.0.0", &[]);
        if index < 31 {
            package
                .dependencies
                .insert(format!("pkg-{}", index + 1), "1.0.0".into());
        }
        Ok(vec![package])
    })
    .unwrap();

    assert_eq!(resolution.selected.len(), 32);
    assert_eq!(RESOLVER_METADATA_VERSION_VISITS.get(), 32);
}

#[test]
fn one_packument_updates_parent_metadata_once_per_version() {
    RESOLVER_METADATA_PARENT_VISITS.set(0);
    let registry: PackageSource = NPM.parse().unwrap();
    let root = Dependency::new(registry, "large".parse().unwrap(), "*".parse().unwrap());
    let version_count = 256;

    let (resolution, _, _) = resolve_with_fetch(&[root], |_, name| {
        assert_eq!(name.to_string(), "large");
        Ok((0..version_count)
            .map(|patch| named_record("large", &format!("1.0.{patch}"), &[]))
            .collect())
    })
    .unwrap();

    assert_eq!(resolution.selected[0].version.to_string(), "1.0.255");
    assert!(
        RESOLVER_METADATA_PARENT_VISITS.get() <= version_count * 2,
        "one packument caused {} parent metadata visits",
        RESOLVER_METADATA_PARENT_VISITS.get()
    );
}

#[test]
fn metadata_progress_is_emitted_at_bounded_checkpoints() {
    let checkpoints = (1..=612)
        .filter(|fetches| metadata_progress_checkpoint(*fetches))
        .collect::<Vec<_>>();

    assert_eq!(checkpoints.first(), Some(&1));
    assert_eq!(checkpoints.last(), Some(&600));
    assert!(checkpoints.len() <= 13);
}

#[test]
fn padded_and_unpadded_sha512_inputs_canonicalize_and_verify() {
    let bytes = b"archive bytes";
    let padded = integrity(bytes);
    let unpadded_text = padded.to_string().trim_end_matches('=').to_owned();
    let unpadded: PackageIntegrity = unpadded_text.parse().unwrap();

    assert_ne!(unpadded_text, padded.to_string());
    assert_eq!(unpadded.to_string(), padded.to_string());
    let different = integrity(b"different bytes");
    assert!(integrity_matches(&padded, &integrity(bytes)));
    assert!(integrity_matches(&unpadded, &integrity(bytes)));
    assert!(!integrity_matches(&padded, &different));
    assert!(!integrity_matches(&unpadded, &different));
}

#[test]
fn explicit_registry_prefixes_are_mapped_safely() {
    let (r, n) = dep_parts("jsr:@std/path").unwrap();
    assert_eq!(r.to_string(), JSR);
    assert_eq!(n.to_string(), "@std/path");
    let (r, n) = dep_parts("npm:foo").unwrap();
    assert_eq!(r.to_string(), NPM);
    assert_eq!(n.to_string(), "foo");
}

fn record(version: &str, dependency_requirement: Option<&str>) -> PackageRecord {
    named_record(
        "framer-motion",
        version,
        &dependency_requirement
            .map(|requirement| vec![("popmotion", requirement)])
            .unwrap_or_default(),
    )
}

pub(super) fn named_record(
    name: &str,
    version: &str,
    dependencies: &[(&str, &str)],
) -> PackageRecord {
    PackageRecord {
        git_reference: None,
        copied_archive: None,
        dist_tags: BTreeSet::new(),
        registry: NPM.parse().unwrap(),
        name: name.parse().unwrap(),
        version: version.parse().unwrap(),
        integrity: None,
        artifact: format!("https://registry.npmjs.org/{name}/-/{version}.tgz"),
        dependencies: dependencies
            .iter()
            .map(|(name, requirement)| ((*name).into(), (*requirement).into()))
            .collect(),
        peer_dependencies: BTreeMap::new(),
        optional_peer_dependencies: BTreeSet::new(),
        optional_dependencies: BTreeMap::new(),
        platform: PackagePlatform::unrestricted(),
        fixture: false,
        published_at: None,
        release_age_hold: ReleaseAgeHold::None,
        publication_times_unavailable: false,
        has_attestation: false,
        attestation_url: None,
        provenance_hold: ProvenanceHold::None,
    }
}

#[test]
fn fixture_metadata_preserves_peer_dependencies_separately() {
    let fixture: Fixture = serde_json::from_str(
            r#"{"packages":[{"registry":"https://registry.npmjs.org","name":"plugin","version":"1.0.0","artifact":"base64:AA==","dependencies":{"runtime":"^1.0.0"},"peerDependencies":{"host":"^2.0.0"},"optionalPeerDependencies":["host"]}]}"#,
        )
        .unwrap();

    assert_eq!(fixture.packages[0].dependencies["runtime"], "^1.0.0");
    assert_eq!(fixture.packages[0].peer_dependencies["host"], "^2.0.0");
    assert!(
        fixture.packages[0]
            .optional_peer_dependencies
            .contains("host")
    );
    assert!(!fixture.packages[0].dependencies.contains_key("host"));
}

#[test]
fn peer_metadata_is_preserved_separately_for_peer_context_resolution() {
    let mut record = named_record("plugin", "1.0.0", &[("runtime", "^1.0.0")]);
    record
        .peer_dependencies
        .insert("host".into(), "^1.0.0".into());

    let normalized = normalize_record(&record).unwrap();
    assert_eq!(normalized.metadata.dependencies.len(), 1);
    assert_eq!(
        normalized.metadata.peer_dependencies[&"host".parse().unwrap()].raw,
        "^1.0.0"
    );
}

#[test]
fn normalization_preserves_optional_peer_markers() {
    let mut record = named_record("plugin", "1.0.0", &[]);
    record
        .peer_dependencies
        .insert("host".into(), "^2.0.0".into());
    record.optional_peer_dependencies.insert("host".into());

    let normalized = normalize_record(&record).unwrap();
    assert!(
        normalized
            .metadata
            .optional_peer_dependencies
            .contains(&"host".parse().unwrap())
    );
}

#[test]
fn normalization_rejects_optional_marker_for_undeclared_peer() {
    let mut record = named_record("plugin", "1.0.0", &[]);
    record.optional_peer_dependencies.insert("host".into());

    let error = match normalize_record(&record) {
        Err(error) => error,
        Ok(_) => panic!("optional marker for an undeclared peer was accepted"),
    };
    assert_eq!(
        error.reason,
        crate::application::outcome::ExclusionReason::UndeclaredOptionalPeer
    );
}

#[test]
fn malformed_peer_requirement_fails_without_flattening() {
    let mut record = named_record("plugin", "1.0.0", &[("runtime", "^1.0.0")]);
    record
        .peer_dependencies
        .insert("host".into(), "not a range".into());

    let error = match normalize_record(&record) {
        Ok(_) => panic!("malformed peer metadata was accepted"),
        Err(error) => error,
    };
    assert_eq!(
        error.reason,
        crate::application::outcome::ExclusionReason::UnsupportedDependencyRequirement
    );
    assert_eq!(
        error.category,
        Some(crate::application::outcome::DependencyCategory::PeerDependency)
    );
}

#[test]
fn malformed_peer_name_fails_closed() {
    let mut record = named_record("plugin", "1.0.0", &[]);
    record
        .peer_dependencies
        .insert("../host".into(), "^1.0.0".into());

    let error = match normalize_record(&record) {
        Ok(_) => panic!("malformed peer metadata was accepted"),
        Err(error) => error,
    };
    assert_eq!(
        error.reason,
        crate::application::outcome::ExclusionReason::UnsupportedDependencyName
    );
}

#[test]
fn incompatible_package_versions_are_not_usable() {
    let mut package = named_record("native", "1.0.0", &[]);
    package.platform.os = vec!["definitely-not-this-platform".into()];

    assert!(usable_versions(vec![package]).is_empty());
}

#[test]
fn unsupported_historical_dependencies_do_not_hide_usable_versions() {
    let versions = usable_versions(vec![
        record("2.9.5", Some("git+https://example.test/popmotion.git")),
        record("11.18.2", None),
    ]);

    assert_eq!(versions.len(), 1);
    assert_eq!(versions[0].version.to_string(), "11.18.2");
}

#[test]
fn empty_dependency_ranges_exclude_only_affected_versions() {
    let versions = usable_versions(vec![record("3.0.1", Some("")), record("4.0.5", None)]);

    assert_eq!(versions.len(), 1);
    assert_eq!(versions[0].version.to_string(), "4.0.5");
}

#[test]
fn production_normalization_rejects_empty_registry_dependency_ranges() {
    let package = record("3.0.1", Some(""));
    let error = match normalize_record(&package) {
        Ok(_) => panic!("empty registry dependency ranges must be rejected"),
        Err(error) => error,
    };
    assert_eq!(
        error.reason,
        crate::application::outcome::ExclusionReason::EmptyDependencyRequirement
    );
}

#[test]
fn all_unsupported_versions_remain_unavailable_to_the_resolver() {
    let versions = usable_versions(vec![record(
        "2.9.5",
        Some("git+https://example.test/popmotion.git"),
    )]);

    assert!(versions.is_empty());
}

#[test]
fn resolution_error_reports_safe_excluded_version_and_reason() {
    let roots = vec![Dependency::new(
        NPM.parse().unwrap(),
        "framer-motion".parse().unwrap(),
        "*".parse().unwrap(),
    )];
    let result = resolve_with_fetch(&roots, |_, _| {
        Ok(vec![record(
            "2.9.5",
            Some("git+https://example.test/popmotion.git"),
        )])
    });
    let error = match result {
        Ok(_) => panic!("unsupported versions must not resolve"),
        Err(error) => error,
    };

    assert!(
        error.contains("2.9.5 (unsupported_dependency_requirement)"),
        "{error}"
    );
    assert!(
        !error.contains("git+https://example.test/popmotion.git"),
        "{error}"
    );
}

#[test]
fn selected_bare_major_dependency_range_remains_usable() {
    let roots = vec![Dependency::new(
        NPM.parse().unwrap(),
        "app".parse().unwrap(),
        "*".parse().unwrap(),
    )];

    let (resolution, _, _) = resolve_with_fetch(&roots, |_, name| {
        Ok(match name.to_string().as_str() {
            "app" => vec![named_record("app", "1.0.0", &[("inherits", "2")])],
            "inherits" => vec![
                named_record("inherits", "1.0.0", &[]),
                named_record("inherits", "2.0.0", &[]),
                named_record("inherits", "2.0.4", &[]),
                named_record("inherits", "3.0.0", &[]),
            ],
            other => panic!("unexpected metadata fetch for {other}"),
        })
    })
    .unwrap();

    let inherits = resolution
        .selected
        .iter()
        .find(|package| package.name.to_string() == "inherits")
        .expect("inherits must be selected");
    assert_eq!(inherits.version.to_string(), "2.0.4");
}

#[test]
fn selected_npm_or_and_prerelease_ranges_remain_usable() {
    let versions = usable_versions(vec![named_record(
        "eslint-plugin-react",
        "7.37.5",
        &[
            ("jsx-ast-utils", "^2.4.1 || ^3.0.0"),
            ("resolve", "^2.0.0-next.5"),
        ],
    )]);

    assert_eq!(versions.len(), 1);
    assert_eq!(versions[0].version.to_string(), "7.37.5");
}

#[test]
fn unavailable_optional_requirement_does_not_fail_resolution() {
    let roots = vec![Dependency::new(
        NPM.parse().unwrap(),
        "app".parse().unwrap(),
        "*".parse().unwrap(),
    )];

    let (resolution, _, _) = resolve_with_fetch(&roots, |_, name| {
        Ok(match name.to_string().as_str() {
            "app" => {
                let mut package = named_record("app", "1.0.0", &[]);
                package
                    .optional_dependencies
                    .insert("native".into(), "2.0.0".into());
                vec![package]
            }
            "native" => vec![named_record("native", "1.0.0", &[])],
            other => panic!("unexpected metadata fetch for {other}"),
        })
    })
    .unwrap();

    assert_eq!(resolution.selected.len(), 1);
    assert_eq!(resolution.selected[0].name.to_string(), "app");
}

#[test]
fn unusable_optional_candidate_does_not_become_a_required_edge() {
    let roots = vec![Dependency::new(
        NPM.parse().unwrap(),
        "app".parse().unwrap(),
        "*".parse().unwrap(),
    )];

    let (resolution, _, _) = resolve_with_fetch(&roots, |_, name| {
        Ok(match name.to_string().as_str() {
            "app" => {
                let mut package = named_record("app", "1.0.0", &[]);
                package
                    .optional_dependencies
                    .insert("native".into(), "1.0.0".into());
                vec![package]
            }
            "native" => vec![named_record(
                "native",
                "1.0.0",
                &[("historical", "git+https://example.test/repo.git")],
            )],
            other => panic!("unexpected metadata fetch for {other}"),
        })
    })
    .unwrap();

    assert_eq!(resolution.selected.len(), 1);
    assert_eq!(resolution.selected[0].name.to_string(), "app");
}

#[test]
fn optional_dependency_for_another_platform_is_not_replaced_by_an_older_version() {
    let roots = vec![Dependency::new(
        NPM.parse().unwrap(),
        "app".parse().unwrap(),
        "*".parse().unwrap(),
    )];
    for (foreign, latest, installed) in [
        ("1.1.0", None, None),
        ("1.0.0", None, Some("1.1.0")),
        // The chosen version is the one tagged `latest`, not the highest.
        ("1.1.0", Some("1.0.0"), Some("1.0.0")),
    ] {
        let (resolution, _, _) = resolve_with_fetch(&roots, |_, name| {
            Ok(match name.as_str() {
                "app" => {
                    let mut package = named_record("app", "1.0.0", &[]);
                    package
                        .optional_dependencies
                        .insert("native".into(), "*".into());
                    vec![package]
                }
                "native" => ["1.0.0", "1.1.0"]
                    .into_iter()
                    .map(|version| {
                        let mut package = named_record("native", version, &[]);
                        if version == foreign {
                            package.platform.os = vec!["plan9".into()];
                        }
                        if latest == Some(version) {
                            package.dist_tags.insert("latest".into());
                        }
                        package
                    })
                    .collect(),
                other => panic!("unexpected metadata fetch for {other}"),
            })
        })
        .unwrap();
        let selected = resolution
            .selected
            .iter()
            .find(|id| id.name.as_str() == "native")
            .map(|id| id.version.to_string());
        assert_eq!(selected.as_deref(), installed, "{foreign} {latest:?}");
    }
}

#[test]
fn a_locked_optional_dependency_stays_when_a_newer_version_is_for_another_platform() {
    let id = |name: &str| (NPM.parse().unwrap(), name.parse().unwrap());
    let (registry, app) = id("app");
    let roots = [Dependency::new(registry, app, "*".parse().unwrap())];
    let native = |version: &str, os: &[&str]| {
        let mut package = named_record("native", version, &[]);
        package.platform.os = os.iter().map(ToString::to_string).collect();
        package
    };
    for (locked, installed) in [(true, Some("1.0.0")), (false, None)] {
        let (registry, name) = id("native");
        let mut preferred = tapid_resolver::ResolutionPreferences::default();
        if locked {
            preferred
                .versions
                .insert((registry, name, "1.0.0".parse().unwrap()));
        }
        let (resolution, _, _) = super::resolution::resolve_with_preferences(
            &roots,
            |parent, _| Ok(parent.clone()),
            &BTreeMap::new(),
            |_, name| {
                if name.as_str() == "native" {
                    return Ok(vec![native("1.0.0", &[]), native("1.1.0", &["plan9"])]);
                }
                let mut package = named_record("app", "1.0.0", &[]);
                package
                    .optional_dependencies
                    .insert("native".into(), "^1".into());
                Ok(vec![package])
            },
            &preferred,
            Vec::new(),
            Default::default(),
            |_| Vec::new(),
            |_, _| Default::default(),
            |_| {},
            |_| Ok(BTreeSet::new()),
        )
        .unwrap();
        let selected = resolution
            .selected
            .iter()
            .find(|id| id.name.as_str() == "native")
            .map(|id| id.version.to_string());
        assert_eq!(selected.as_deref(), installed);
    }
}

#[test]
fn incremental_resolution_fetches_and_selects_compatible_optional_dependencies() {
    let roots = vec![Dependency::new(
        NPM.parse().unwrap(),
        "app".parse().unwrap(),
        "*".parse().unwrap(),
    )];
    let mut fetched = Vec::new();

    let (resolution, _, _) = resolve_with_fetch(&roots, |_, name| {
        fetched.push(name.to_string());
        Ok(match name.to_string().as_str() {
            "app" => {
                let mut package = named_record("app", "1.0.0", &[]);
                package
                    .optional_dependencies
                    .insert("native".into(), "1.0.0".into());
                vec![package]
            }
            "native" => vec![named_record("native", "1.0.0", &[])],
            other => panic!("unexpected metadata fetch for {other}"),
        })
    })
    .unwrap();

    assert_eq!(fetched, vec!["app", "native"]);
    assert!(
        resolution
            .selected
            .iter()
            .any(|id| id.name.to_string() == "native")
    );
    assert!(
        resolution
            .dependencies
            .iter()
            .any(|edge| edge.dependency.to_string() == "native")
    );
}

#[test]
fn incremental_resolution_fetches_only_the_selected_versions_dependencies() {
    let roots = vec![Dependency::new(
        NPM.parse().unwrap(),
        "app".parse().unwrap(),
        "^2.0.0".parse().unwrap(),
    )];
    let mut fetched = Vec::new();

    let (resolution, _, _) = resolve_with_fetch(&roots, |_, name| {
        fetched.push(name.to_string());
        Ok(match name.to_string().as_str() {
            "app" => vec![
                named_record("app", "1.0.0", &[("historical", "*")]),
                named_record("app", "2.0.0", &[("selected", "*")]),
            ],
            "selected" => vec![named_record("selected", "1.0.0", &[])],
            other => panic!("unexpected metadata fetch for {other}"),
        })
    })
    .unwrap();

    assert_eq!(fetched, vec!["app", "selected"]);
    assert_eq!(
        resolution
            .selected
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        vec![
            "https://registry.npmjs.org:app@2.0.0",
            "https://registry.npmjs.org:selected@1.0.0",
        ]
    );
}

#[test]
fn incremental_resolution_fetches_metadata_before_reporting_constraint_conflicts() {
    let roots = vec![
        Dependency::new(
            NPM.parse().unwrap(),
            "shared".parse().unwrap(),
            "^0.4.0".parse().unwrap(),
        ),
        Dependency::new(
            NPM.parse().unwrap(),
            "shared".parse().unwrap(),
            "^0.4.2".parse().unwrap(),
        ),
    ];
    let mut fetches = 0;

    let (resolution, _, _) = resolve_with_fetch(&roots, |_, name| {
        fetches += 1;
        assert_eq!(name.to_string(), "shared");
        Ok(vec![
            named_record("shared", "0.4.0", &[]),
            named_record("shared", "0.4.3", &[]),
        ])
    })
    .unwrap();

    assert_eq!(fetches, 1);
    assert_eq!(
        resolution.selected[0].to_string(),
        "https://registry.npmjs.org:shared@0.4.3"
    );
}

#[test]
fn incremental_resolution_fetches_one_packument_for_multiple_selected_versions() {
    let roots = vec![
        Dependency::new(
            NPM.parse().unwrap(),
            "a".parse().unwrap(),
            "*".parse().unwrap(),
        ),
        Dependency::new(
            NPM.parse().unwrap(),
            "b".parse().unwrap(),
            "*".parse().unwrap(),
        ),
    ];
    let mut fetched = Vec::new();

    let (resolution, _, _) = resolve_with_fetch(&roots, |_, name| {
        fetched.push(name.to_string());
        Ok(match name.to_string().as_str() {
            "a" => vec![named_record("a", "1.0.0", &[("debug", "^3.0.0")])],
            "b" => vec![named_record("b", "1.0.0", &[("debug", "^4.0.0")])],
            "debug" => vec![
                named_record("debug", "3.2.7", &[]),
                named_record("debug", "4.3.7", &[]),
            ],
            other => panic!("unexpected metadata fetch for {other}"),
        })
    })
    .unwrap();

    assert_eq!(fetched, vec!["a", "b", "debug"]);
    assert_eq!(
        resolution
            .selected
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        vec![
            "https://registry.npmjs.org:a@1.0.0",
            "https://registry.npmjs.org:b@1.0.0",
            "https://registry.npmjs.org:debug@3.2.7",
            "https://registry.npmjs.org:debug@4.3.7",
        ]
    );
}

#[test]
fn dist_tags_resolve_transitive_alias_and_optional_edges() {
    let roots = vec![Dependency::new(
        NPM.parse().unwrap(),
        "parent".parse().unwrap(),
        "1".parse().unwrap(),
    )];
    let mut parent = named_record("parent", "1.0.0", &[("local", "npm:child@next")]);
    parent
        .optional_dependencies
        .insert("optional".into(), "npm:child@next".into());
    let mut tagged = named_record("child", "2.0.0-beta.1", &[]);
    tagged.dist_tags.insert("next".into());
    let (resolution, _, _) = resolve_with_fetch(&roots, |_, name| {
        Ok(if name.as_str() == "parent" {
            vec![parent.clone()]
        } else {
            vec![tagged.clone(), named_record("child", "3.0.0", &[])]
        })
    })
    .unwrap();
    assert_eq!(resolution.dependencies.len(), 2);
    for edge in resolution.dependencies {
        assert_eq!(edge.child.version.to_string(), "2.0.0-beta.1");
    }
}

#[test]
fn dist_tag_peers_fetch_metadata_for_locked_root_providers() {
    let roots = vec![
        Dependency::new(
            NPM.parse().unwrap(),
            "host".parse().unwrap(),
            "1".parse().unwrap(),
        ),
        Dependency::new(
            NPM.parse().unwrap(),
            "plugin".parse().unwrap(),
            "1".parse().unwrap(),
        ),
    ];
    let seed = vec![named_record("host", "1.0.0", &[])];
    let mut fetched_host = false;
    let (resolution, _, _) = resolution::resolve_with_preferences(
        &roots,
        |parent, _| Ok(parent.clone()),
        &BTreeMap::new(),
        |_, name| {
            if name.as_str() == "host" {
                fetched_host = true;
                let mut host = named_record("host", "1.0.0", &[]);
                host.dist_tags.insert("latest".into());
                Ok(vec![host])
            } else {
                let mut plugin = named_record("plugin", "1.0.0", &[]);
                plugin
                    .peer_dependencies
                    .insert("host".into(), "latest".into());
                Ok(vec![plugin])
            }
        },
        &tapid_resolver::ResolutionPreferences::default(),
        seed,
        Default::default(),
        |_| Vec::new(),
        |_, _| Default::default(),
        |_| {},
        |_| Ok(BTreeSet::new()),
    )
    .unwrap();
    assert!(fetched_host);
    assert_eq!(resolution.selected.len(), 2);
}

/// Concurrent member edits must keep their mismatch code; layout refusals keep INVALID_DATA.
#[test]
fn imported_workspace_manifest_failure_kinds() {
    for changed in [true, false] {
        let project = tapid_test_support::TempProject::new("import-workspace-error-kind").unwrap();
        project
            .write(
                "package.json",
                br#"{"name":"root","version":"1.0.0","workspaces":["packages/*"]}"#,
            )
            .unwrap();
        project
            .write(
                "packages/member/package.json",
                br#"{"name":"member","version":"1.0.0"}"#,
            )
            .unwrap();
        project
            .write("tapid.lock", b"preserve existing lock")
            .unwrap();
        let config = crate::registry::RegistryConfig::from_toml("").unwrap();
        let workspace = workspace_materialization(project.path(), &config).unwrap();
        let manifest = if changed {
            let updated = br#"{"name":"member","version":"2.0.0"}"#;
            project
                .write("packages/member/package.json", updated)
                .unwrap();
            updated.as_slice()
        } else {
            project
                .write("packages/member/node_modules/KEEP", b"unmanaged")
                .unwrap();
            br#"{"name":"member","version":"1.0.0"}"#.as_slice()
        };
        let error = imported_workspace_manifests(project.path(), &workspace).unwrap_err();
        assert_eq!(
            error.kind,
            if changed {
                ErrorKind::LockManifestMismatch
            } else {
                ErrorKind::InvalidData
            }
        );
        assert_eq!(
            fs::read(project.path().join("packages/member/package.json")).unwrap(),
            manifest
        );
        assert_eq!(
            fs::read(project.path().join("tapid.lock")).unwrap(),
            b"preserve existing lock"
        );
        if !changed {
            assert_eq!(
                fs::read(project.path().join("packages/member/node_modules/KEEP")).unwrap(),
                b"unmanaged"
            );
        }
    }
}

#[test]
fn jsr_valid_integrity_cannot_authenticate_an_unrelated_archive_identity() {
    let project = tapid_test_support::TempProject::new("jsr-artifact-identity").unwrap();
    let fixture: serde_json::Value = serde_json::from_str(include_str!(
        "../../tests/fixtures/npm-import/registry.json"
    ))
    .unwrap();
    let bytes = STANDARD
        .decode(
            fixture["packages"][0]["artifact"]
                .as_str()
                .unwrap()
                .strip_prefix("base64:")
                .unwrap(),
        )
        .unwrap();
    let mut record = named_record("@std/path", "1.0.0", &[]);
    record.registry = JSR.parse().unwrap();
    record.artifact = "https://npm.jsr.io/~/11/@jsr/std__path/1.0.0.tgz".into();
    record.integrity = Some(integrity(&bytes));
    record.copied_archive = Some(bytes.into());
    let id = tapid_registry_client::RegistryPackageId::from_source(
        record.registry.clone(),
        record.name.clone(),
        record.version.clone(),
    );
    let store = Store::new(project.path().join("store"));
    fs::create_dir_all(store.root()).unwrap();
    let config = crate::registry::RegistryConfig::from_toml("").unwrap();
    let mut transaction = store.transaction();
    let fetcher = artifact::ArtifactFetcher {
        store: &store,
        config: &config,
        transports: Default::default(),
        allowed_origins: config.configured_origins(),
    };
    let generated: serde_json::Value = serde_json::from_str(include_str!(
        "../../tests/fixtures/jsr-generated-manifest.json"
    ))
    .unwrap();
    let valid_bytes = STANDARD
        .decode(generated["artifact"].as_str().unwrap())
        .unwrap();
    let mut valid = record.clone();
    valid.integrity = Some(integrity(&valid_bytes));
    valid.copied_archive = Some(valid_bytes.into());
    let (_, staged_digest, _) = fetcher
        .obtain(&artifact::Wanted {
            id: &id,
            record: valid.clone(),
            pinned: None,
        })
        .unwrap()
        .stage(&mut transaction)
        .unwrap();
    assert!(store.verified_tree_path(&staged_digest).is_err());
    let error = fetcher
        .obtain(&artifact::Wanted {
            id: &id,
            record: record.clone(),
            pinned: None,
        })
        .map(|_| ())
        .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("JSR archive does not match selected artifact"),
        "{error}"
    );
    drop(transaction);
    assert!(!store.root().join("trees").exists());
}

#[test]
fn jsr_generated_archive_is_verified_before_store_publication() {
    let project = tapid_test_support::TempProject::new("jsr-valid-artifact").unwrap();
    let fixture: serde_json::Value = serde_json::from_str(include_str!(
        "../../tests/fixtures/jsr-generated-manifest.json"
    ))
    .unwrap();
    let bytes = STANDARD
        .decode(fixture["artifact"].as_str().unwrap())
        .unwrap();
    let mut record = named_record("@std/path", "1.0.0", &[]);
    record.registry = JSR.parse().unwrap();
    record.artifact = "https://npm.jsr.io/~/11/@jsr/std__path/1.0.0.tgz".into();
    record.integrity = Some(integrity(&bytes));
    record.copied_archive = Some(bytes.into());
    let id = tapid_registry_client::RegistryPackageId::from_source(
        record.registry.clone(),
        record.name.clone(),
        record.version.clone(),
    );
    let store = Store::new(project.path().join("store"));
    fs::create_dir_all(store.root()).unwrap();
    let config = crate::registry::RegistryConfig::from_toml("").unwrap();
    let mut transaction = store.transaction();
    let fetcher = artifact::ArtifactFetcher {
        store: &store,
        config: &config,
        transports: Default::default(),
        allowed_origins: config.configured_origins(),
    };
    let (_, digest, tree) = fetcher
        .obtain(&artifact::Wanted {
            id: &id,
            record: record.clone(),
            pinned: None,
        })
        .unwrap()
        .stage(&mut transaction)
        .unwrap();
    assert!(tree.join("package/package.json").is_file());
    assert!(store.verified_tree_path(&digest).is_err());
    transaction.publish().unwrap().commit().unwrap();
    let stored = store.verified_tree_path(&digest).unwrap();
    let manifest: serde_json::Value =
        serde_json::from_slice(&fs::read(stored.join("package/package.json")).unwrap()).unwrap();
    assert_eq!(manifest["name"], "@jsr/std__path");
    assert_eq!(manifest["_jsr_revision"], 11);
}
#[test]
fn jsr_generated_edges_preserve_bindings_and_route_logical_targets() {
    let config = crate::registry::RegistryConfig::from_toml("").unwrap();
    let roots = vec![Dependency::new(
        JSR.parse().unwrap(),
        "@std/path".parse().unwrap(),
        "1".parse().unwrap(),
    )];
    let mut fetched = Vec::new();
    let (resolution, _, _) = resolve_with_fetch_routed(
        &roots,
        |parent, name| config.registry_for_dependency(parent, name),
        |source, name| {
            fetched.push((source.to_string(), name.to_string()));
            let mut record = match (source.as_str(), name.as_str()) {
                (JSR, "@std/path") => {
                    named_record("@std/path", "1.0.0", &[("@jsr/std__internal", "1")])
                }
                (JSR, "@std/internal") => {
                    named_record("@std/internal", "1.0.0", &[("ordinary", "1")])
                }
                (NPM, "ordinary") => named_record("ordinary", "1.0.0", &[]),
                _ => return Err(format!("unexpected target {source}:{name}")),
            };
            record.registry = source.clone();
            Ok(vec![record])
        },
    )
    .unwrap();
    assert!(fetched.contains(&(JSR.into(), "@std/internal".into())));
    assert!(fetched.contains(&(NPM.into(), "ordinary".into())));
    let edge = resolution
        .dependencies
        .iter()
        .find(|edge| edge.dependency.as_str() == "@jsr/std__internal")
        .unwrap();
    assert_eq!(edge.child.name.as_str(), "@std/internal");
    assert_eq!(edge.child.registry.as_str(), JSR);
}

#[test]
fn jsr_optional_generated_targets_and_ordinary_npm_targets_keep_their_sources() {
    let roots = vec![Dependency::new(
        JSR.parse().unwrap(),
        "@std/path".parse().unwrap(),
        "1".parse().unwrap(),
    )];
    let config = crate::registry::RegistryConfig::from_toml("").unwrap();
    let (resolution, _, _) = resolve_with_fetch_routed(
        &roots,
        |parent, name| config.registry_for_dependency(parent, name),
        |source, name| {
            let mut record = named_record(name.as_str(), "1.0.0", &[]);
            record.registry = source.clone();
            if name.as_str() == "@std/path" {
                record.optional_dependencies = BTreeMap::from([
                    ("@jsr/std__internal".into(), "1".into()),
                    ("ordinary".into(), "1".into()),
                ]);
            } else if name.as_str() == "@std/internal" {
                assert_eq!(source.as_str(), JSR);
            } else {
                assert_eq!(name.as_str(), "ordinary");
                assert_eq!(source.as_str(), NPM);
            }
            Ok(vec![record])
        },
    )
    .unwrap();
    assert_eq!(resolution.selected.len(), 3);
    assert_eq!(resolution.dependencies.len(), 2);
}

#[test]
fn optional_alias_peer_rejects_a_present_provider_with_the_wrong_identity() {
    let roots = vec![
        Dependency::new(
            NPM.parse().unwrap(),
            "parent".parse().unwrap(),
            "1".parse().unwrap(),
        ),
        Dependency::new(
            NPM.parse().unwrap(),
            "local".parse().unwrap(),
            "npm:wrong@1".parse().unwrap(),
        ),
    ];
    let result = resolve_with_fetch(&roots, |_, name| {
        let mut record = named_record(name.as_str(), "1.0.0", &[]);
        if name.as_str() == "parent" {
            record
                .peer_dependencies
                .insert("local".into(), "npm:right@1".into());
            record.optional_peer_dependencies.insert("local".into());
        }
        Ok(vec![record])
    });
    assert!(
        result.is_err(),
        "optional peers may be absent, but installed providers must match"
    );
}

#[test]
fn terminal_candidate_exclusions_are_bounded_and_safe() {
    let roots = vec![Dependency::new(
        NPM.parse().unwrap(),
        "framer-motion".parse().unwrap(),
        "^9.0.0".parse().unwrap(),
    )];
    let error = resolution::resolve_with_fetch_routed_and_overrides(
        &roots,
        |parent, _| Ok(parent.clone()),
        &BTreeMap::new(),
        |_, _| {
            Ok((0..12)
                .map(|n| {
                    record(
                        &format!("1.0.{n}"),
                        Some("git+https://secret@example.test/private"),
                    )
                })
                .chain([record("2.0.0", None)])
                .collect())
        },
        |_| {},
    )
    .err()
    .expect("no matching candidate");
    let value = serde_json::to_value(error.diagnostic.as_ref().unwrap()).unwrap();
    let evidence = &value["candidate_exclusions"];
    assert_eq!(evidence["total_candidates"], 12);
    assert_eq!(evidence["omitted_candidates"], 4);
    assert_eq!(
        evidence["packages"][0]["candidates"]
            .as_array()
            .unwrap()
            .len(),
        8
    );
    assert_eq!(
        evidence["packages"][0]["candidates"][0]["reason_code"],
        "unsupported_dependency_requirement"
    );
    assert_eq!(value["available"], serde_json::json!(["2.0.0"]));
    assert!(!error.to_string().contains("example.test"));
    assert!(error.to_string().contains("and 9 more"));
}

#[test]
fn candidate_exclusions_count_without_retaining_unbounded_history() {
    for history in [1, 12] {
        let packages = (0..20)
            .flat_map(|p| {
                (0..history).map(move |v| {
                    named_record(
                        &format!("pkg-{p:02}"),
                        &format!("1.0.{v}"),
                        &[("bad", "git+https://secret@example.test/private")],
                    )
                })
            })
            .collect::<Vec<_>>();
        let observe = |seed| {
            let (_, _, evidence) = resolution::resolve_with_preferences(
                &[],
                |parent, _| Ok(parent.clone()),
                &BTreeMap::new(),
                |_, _| panic!("seeded observation needs no fetch"),
                &Default::default(),
                seed,
                Default::default(),
                |_| Vec::new(),
                |_, _| Default::default(),
                |_| {},
                |_| Ok(BTreeSet::new()),
            )
            .unwrap();
            serde_json::to_value(evidence).unwrap()
        };
        let forward = observe(packages.clone());
        let mut repeated = packages.clone();
        repeated.extend(packages.into_iter().rev());
        let reverse = observe(repeated.into_iter().rev().collect());
        assert_eq!(forward, reverse);
        assert_eq!(forward["total_packages"], 20);
        assert_eq!(forward["total_candidates"], 20 * history);
        assert_eq!(
            forward["packages"].as_array().unwrap().len(),
            if history == 1 { 16 } else { 13 }
        );
        assert_eq!(
            forward["omitted_candidates"],
            if history == 1 { 4 } else { 140 }
        );
        assert_eq!(
            forward["omitted_packages"],
            if history == 1 { 4 } else { 7 }
        );
        assert_eq!(forward["truncated"], true);
        assert_eq!(forward["packages"][0]["name"], "pkg-00");
        assert_eq!(forward["packages"][0]["candidates"][0]["version"], "1.0.0");
        if history == 12 {
            assert_eq!(forward["packages"][0]["candidates"][2]["version"], "1.0.10");
            assert_eq!(forward["packages"][0]["omitted_candidates"], 4);
            assert_eq!(forward["packages"][12]["omitted_candidates"], 8);
        }
    }
}

#[test]
fn terminal_conflict_exclusions_ignore_unrelated_history_and_other_origins() {
    let roots = ["^2", "^3"].map(|requirement| {
        Dependency::new(
            NPM.parse().unwrap(),
            "zz-target".parse().unwrap(),
            requirement.parse().unwrap(),
        )
    });
    let mut seed = (0..20)
        .map(|n| named_record(&format!("aaa-{n:02}"), "1.0.0", &[("bad", "")]))
        .collect::<Vec<_>>();
    let mut other_origin = named_record("zz-target", "99.0.0", &[("../invalid", "*")]);
    other_origin.registry = "https://other.example.test".parse().unwrap();
    seed.push(other_origin);
    let run = |reverse| {
        let mut candidates = (0..12)
            .map(|n| {
                named_record(
                    "zz-target",
                    &format!("1.0.{n}"),
                    &[("bad", "git+https://user:password@example.test/private")],
                )
            })
            .collect::<Vec<_>>();
        candidates.extend([
            named_record("zz-target", "2.0.0", &[]),
            named_record("zz-target", "3.0.0", &[]),
        ]);
        if reverse {
            candidates.reverse();
        }
        resolution::resolve_with_preferences(
            &roots,
            |parent, _| Ok(parent.clone()),
            &BTreeMap::new(),
            |_, _| Ok(candidates.clone()),
            &Default::default(),
            seed.clone(),
            Default::default(),
            |_| Vec::new(),
            |_, _| Default::default(),
            |_| {},
            |_| Ok(BTreeSet::new()),
        )
        .err()
        .expect("conflict")
    };
    let error = run(false);
    let context = serde_json::to_value(error.diagnostic.as_ref().unwrap()).unwrap();
    assert_eq!(
        context,
        serde_json::to_value(run(true).diagnostic.as_ref().unwrap()).unwrap()
    );
    assert_eq!(context["requirements"].as_array().unwrap().len(), 2);
    assert_eq!(context["available"], serde_json::json!(["2.0.0", "3.0.0"]));
    let evidence = &context["candidate_exclusions"];
    assert_eq!(evidence["total_packages"], 1);
    assert_eq!(evidence["total_candidates"], 12);
    assert_eq!(evidence["omitted_candidates"], 4);
    assert_eq!(evidence["packages"][0]["source"], NPM);
    assert_eq!(evidence["packages"][0]["name"], "zz-target");
    let rendered = error.to_string();
    assert!(!rendered.contains("password"));
    assert!(!rendered.contains("aaa-"));
    assert!(!rendered.contains("99.0.0"));
    assert!(rendered.contains("and 9 more"));
}

#[test]
fn candidate_exclusions_keep_primary_reason_and_dependency_category() {
    let mut bad_name = named_record("sample", "1.0.0", &[("../invalid", "")]);
    bad_name
        .peer_dependencies
        .insert("also-invalid".into(), "".into());
    let empty = named_record("sample", "2.0.0", &[("dep", " \t")]);
    let unsupported = named_record(
        "sample",
        "3.0.0",
        &[("dep", "git+https://password@example.test")],
    );
    let mut platform = named_record("sample", "4.0.0", &[("../bad", "")]);
    platform.platform.os = vec!["never-this-platform".into()];
    let mut optional_peer = named_record("sample", "5.0.0", &[]);
    optional_peer
        .optional_peer_dependencies
        .insert("undeclared".into());
    let mut alias = named_record("@scope/sample", "6.0.0", &[("alias", "npm:target@1")]);
    alias.registry = JSR.parse().unwrap();
    let mut optional = named_record("sample", "7.0.0", &[]);
    optional
        .optional_dependencies
        .insert("dep".into(), "".into());
    let mut peer = named_record("sample", "8.0.0", &[]);
    peer.peer_dependencies.insert("dep".into(), "".into());
    let (_, _, evidence) = resolution::resolve_with_preferences(
        &[],
        |parent, _| Ok(parent.clone()),
        &BTreeMap::new(),
        |_, _| panic!("no fetch"),
        &Default::default(),
        vec![
            bad_name,
            empty,
            unsupported,
            platform,
            optional_peer,
            alias,
            optional,
            peer,
        ],
        Default::default(),
        |_| Vec::new(),
        |_, _| Default::default(),
        |_| {},
        |_| Ok(BTreeSet::new()),
    )
    .unwrap();
    let value = serde_json::to_value(evidence).unwrap();
    let npm = value["packages"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["source"] == NPM)
        .unwrap();
    let reasons = npm["candidates"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| {
            (
                c["reason_code"].as_str().unwrap(),
                c["dependency_category"].as_str(),
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(
        reasons,
        vec![
            ("unsupported_dependency_name", Some("dependency")),
            ("empty_dependency_requirement", Some("dependency")),
            ("unsupported_dependency_requirement", Some("dependency")),
            ("platform_mismatch", None),
            ("undeclared_optional_peer", Some("optional_peer")),
            ("empty_dependency_requirement", Some("optional_dependency")),
            ("empty_dependency_requirement", Some("peer_dependency")),
        ]
    );
    let jsr = value["packages"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["source"] == JSR)
        .unwrap();
    assert_eq!(jsr["candidates"][0]["reason_code"], "unsupported_jsr_alias");
    assert!(!value.to_string().contains("password"));
}

#[test]
fn all_excluded_long_versions_have_bounded_human_summary() {
    let roots = [Dependency::new(
        NPM.parse().unwrap(),
        "sample".parse().unwrap(),
        "*".parse().unwrap(),
    )];
    let error = resolution::resolve_with_fetch_routed_and_overrides(
        &roots,
        |parent, _| Ok(parent.clone()),
        &BTreeMap::new(),
        |_, _| {
            Ok((0..12)
                .map(|n| {
                    named_record(
                        "sample",
                        &format!("1.0.0-{}.v{n:02}", "a".repeat(1024)),
                        &[(
                            "bad",
                            "git+https://user:password@example.test/private?token=secret\u{001b}",
                        )],
                    )
                })
                .collect())
        },
        |_| {},
    )
    .err()
    .expect("all rejected");
    let message = error.to_string();
    assert!(message.len() <= 1024, "{}", message.len());
    assert!(message.contains("and 9 more"), "{message}");
    assert!(!message.contains("password"));
    let context = serde_json::to_value(error.diagnostic.as_ref().unwrap()).unwrap();
    assert_eq!(context["package"]["name"], "sample");
    let evidence = &context["candidate_exclusions"];
    assert_eq!(evidence["total_candidates"], 12);
    assert_eq!(evidence["omitted_candidates"], 4);
    for candidate in evidence["packages"][0]["candidates"].as_array().unwrap() {
        assert!(candidate["version"].as_str().unwrap().len() <= 256);
        assert_eq!(
            candidate["truncated_fields"],
            serde_json::json!(["version"])
        );
    }
}

#[test]
fn metadata_route_mismatch_fails_before_transport_creation() {
    let config = crate::registry::RegistryConfig::from_toml(
        "[registries.'@acme']\nurl='https://private.example'\n",
    )
    .unwrap();
    let mut transports = BTreeMap::new();
    let error = metadata_transport_for_package(
        &mut transports,
        &config,
        &NPM.parse().unwrap(),
        &"@acme/target".parse().unwrap(),
        &config.configured_origins(),
    )
    .err()
    .unwrap();
    assert_eq!(error.kind, ErrorKind::RegistryConfiguration);
    assert!(error.to_string().contains("registry identity mismatch"));
    assert!(transports.is_empty());
}

fn release_age_config(toml: &str) -> crate::registry::RegistryConfig {
    crate::registry::RegistryConfig::from_toml(toml).unwrap()
}

pub(super) fn release_age_record(name: &str, version: &str, published_at: i64) -> PackageRecord {
    timed(name, version, Some(published_at))
}

fn timed(name: &str, version: &str, published_at: Option<i64>) -> PackageRecord {
    let mut record = named_record(name, version, &[]);
    record.published_at = published_at;
    record
}

const NOW: i64 = 1_800_000_000;

#[test]
fn release_age_holds_young_candidates_out_of_resolution() {
    let config = release_age_config(
        "[policy.release-age]\nmode='enforce'\nunknown-publication-time='deny'\n",
    );
    let mut records = vec![
        timed("pkg", "1.0.0", Some(NOW - 10 * 86_400)),
        timed("pkg", "1.1.0", Some(NOW - 3_600)),
        timed("pkg", "1.2.0", None),
    ];
    apply_release_age(&mut records, &config, &BTreeSet::new(), NOW);
    let reasons: Vec<_> = records
        .iter()
        .map(|record| normalize_record(record).err().map(|e| e.reason))
        .collect();
    assert_eq!(
        reasons,
        [
            None,
            Some(crate::application::outcome::ExclusionReason::ReleaseAgeCooldown),
            Some(crate::application::outcome::ExclusionReason::ReleaseAgeCooldown),
        ]
    );
    let roots = vec![Dependency::new(
        NPM.parse().unwrap(),
        "pkg".parse().unwrap(),
        "*".parse().unwrap(),
    )];
    let (resolution, _, exclusions) =
        resolve_with_fetch(&roots, |_, _| Ok(records.clone())).unwrap();
    assert_eq!(resolution.selected[0].version.to_string(), "1.0.0");
    assert!(!exclusions.is_empty());
    let report = serde_json::to_value(config.release_age_report().unwrap()).unwrap();
    assert_eq!(report["held_back"], 2);
}

fn fix_result(name: &str, fixes: &[&str]) -> tapid_protocol::SecurityResultV2 {
    serde_json::from_value(serde_json::json!({
        "version":"2",
        "request":{"version":"2","subject":{"package":{"registry":NPM,"name":name,"version":"1.0.0"},
            "requestedName":name,"placement":"node_modules/x","peers":{},
            "platform":{"os":"linux","cpu":"x64","libc":null}},
            "check":{"kind":"advisory"},"coverage":["advisory"],"audience":{"visibility":"public"}},
        "issuer":"issuer","sequence":1,"status":"findings","scanner":"s","scannerVersion":"1",
        "ruleVersion":"1","scope":"package_version","coverage":["advisory"],"sourceRevision":"r",
        "checkedAt":1,"issuedAt":1,"expiresAt":2,
        "findings":[{"id":"ADV-1","revision":"1","classification":"advisory","state":"active",
            "summary":"s","severity":"high","fixes":fixes.iter().map(|v| serde_json::json!({"version":v})).collect::<Vec<_>>()}],
        "limitations":[]
    }))
    .unwrap()
}

#[test]
fn a_project_without_policy_gets_the_built_in_cooldown() {
    let config = crate::registry::RegistryConfig::from_toml("").unwrap();
    assert!(config.release_age().is_some());
    let mut records = vec![
        timed("pkg", "1.0.0", Some(NOW - 10 * 86_400)),
        timed("pkg", "1.1.0", Some(NOW - 3_600)),
        timed("pkg", "1.2.0", None),
    ];
    apply_release_age(&mut records, &config, &BTreeSet::new(), NOW);
    assert!(normalize_record(&records[0]).is_ok());
    assert!(normalize_record(&records[1]).is_err());
    // No publication time: allowed, and reported as unchecked rather than passed silently.
    assert!(normalize_record(&records[2]).is_ok());
    let report = serde_json::to_value(config.release_age_report().unwrap()).unwrap();
    assert_eq!(report["source"], "default");
    assert_eq!(report["unchecked_count"], 1);
    assert_eq!(report["held_back"], 1);

    let off = release_age_config("[policy.release-age]\nmode='off'\n");
    assert!(off.release_age().is_none());
}

#[test]
fn an_agent_sees_why_every_candidate_was_held_back_and_how_to_proceed() {
    let config = crate::registry::RegistryConfig::from_toml("").unwrap();
    let mut records = vec![timed("pkg", "1.0.0", Some(NOW - 60))];
    apply_release_age(&mut records, &config, &BTreeSet::new(), NOW);
    let roots = vec![Dependency::new(
        NPM.parse().unwrap(),
        "pkg".parse().unwrap(),
        "*".parse().unwrap(),
    )];
    let error = resolution::resolve_with_fetch_routed_and_overrides(
        &roots,
        |parent, _| Ok(parent.clone()),
        &BTreeMap::new(),
        |_, _| Ok(records.clone()),
        |_| {},
    )
    .err()
    .expect("every candidate is held back");
    let message = error.to_string();
    assert_eq!(
        message,
        "no version of pkg can be used; 1 version was left out: 1.0.0 (release_age_cooldown). \
         Versions newer than the cooldown are held back"
    );
    assert_eq!(
        error.next_step(),
        Some("Wait, or add an expiring exception to [policy.release-age] in tapid.toml.")
    );
    let context = serde_json::to_value(error.diagnostic.as_ref().unwrap()).unwrap();
    let reasons =
        context["candidate_exclusions"]["packages"][0]["candidates"][0]["reason_code"].clone();
    assert_eq!(reasons, "release_age_cooldown");
}

#[test]
fn advisory_hints_are_off_by_default_and_never_change_the_hold() {
    let config = crate::registry::RegistryConfig::from_toml("").unwrap();
    assert_eq!(
        config.release_age().unwrap().advisory_hints(),
        tapid_policy::release_age::AdvisoryHints::Off
    );
    let hinted = release_age_config("[policy.release-age]\nmode='enforce'\nadvisory-hints='osv'\n");
    assert_eq!(
        hinted.release_age().unwrap().advisory_hints(),
        tapid_policy::release_age::AdvisoryHints::Osv
    );
    // The hint setting does not touch the verdict: a young version is still held back.
    let mut records = vec![timed("pkg", "1.1.0", Some(NOW - 60))];
    apply_release_age(&mut records, &hinted, &BTreeSet::new(), NOW);
    assert!(normalize_record(&records[0]).is_err());
    assert!(
        crate::registry::RegistryConfig::from_toml(
            "[policy.release-age]\nmode='enforce'\nadvisory-hints='unsigned-release'\n"
        )
        .is_err()
    );
}

#[test]
fn versions_whose_times_could_not_be_fetched_are_held_back_and_named() {
    let config = crate::registry::RegistryConfig::from_toml("").unwrap();
    let mut records = vec![timed("pkg", "1.0.0", None), timed("pkg", "1.1.0", None)];
    for record in &mut records {
        record.publication_times_unavailable = true;
    }
    let locked: BTreeSet<_> = [(
        records[0].registry.clone(),
        records[0].name.clone(),
        records[0].version.clone(),
    )]
    .into();
    apply_release_age(&mut records, &config, &locked, NOW);
    // The locked version stays; the new one is held back, not passed as unchecked.
    assert!(normalize_record(&records[0]).is_ok());
    let rejection = normalize_record(&records[1]).err().unwrap();
    assert_eq!(
        rejection.reason,
        crate::application::outcome::ExclusionReason::ReleaseAgeTimesUnavailable
    );
    let report = serde_json::to_value(config.release_age_report().unwrap()).unwrap();
    assert_eq!(report["times_unavailable_count"], 1);
    assert_eq!(report["unchecked_count"], 0);
    assert_eq!(
        report["rejected"][0]["code"],
        "POLICY_RELEASE_AGE_TIMES_UNAVAILABLE"
    );

    let roots = vec![Dependency::new(
        NPM.parse().unwrap(),
        "pkg".parse().unwrap(),
        "1.1.0".parse().unwrap(),
    )];
    let error = resolution::resolve_with_fetch_routed_and_overrides(
        &roots,
        |parent, _| Ok(parent.clone()),
        &BTreeMap::new(),
        |_, _| Ok(records.clone()),
        |_| {},
    )
    .err()
    .expect("the only candidate is held back");
    let message = error.to_string();
    assert!(
        message.contains("publication times could not be fetched"),
        "{message}"
    );
    assert!(error.next_step().unwrap().contains("tapid.toml"));
}

#[test]
fn versions_in_the_existing_lock_are_never_held_back() {
    let config = crate::registry::RegistryConfig::from_toml("").unwrap();
    let mut records = vec![timed("pkg", "1.1.0", Some(NOW - 60))];
    let locked: BTreeSet<_> = [(
        records[0].registry.clone(),
        records[0].name.clone(),
        records[0].version.clone(),
    )]
    .into();
    apply_release_age(&mut records, &config, &locked, NOW);
    assert!(normalize_record(&records[0]).is_ok());
    let report = serde_json::to_value(config.release_age_report().unwrap()).unwrap();
    assert_eq!(report["kept_locked"], 1);
    assert_eq!(report["held_back"], 0);
}

#[test]
fn authenticated_fix_evidence_releases_only_the_lowest_fixed_version() {
    let mut index = tapid_policy::release_age::FixIndex::default();
    index.add_result(&fix_result("pkg", &["1.0.1"]));
    let config = crate::registry::RegistryConfig::from_toml("")
        .unwrap()
        .with_fix_index(index);
    let mut records = vec![
        timed("pkg", "1.0.1", Some(NOW - 60)),
        // A later version inside the fix range still waits out the cooldown.
        timed("pkg", "1.0.2", Some(NOW - 60)),
    ];
    apply_release_age(&mut records, &config, &BTreeSet::new(), NOW);
    assert!(normalize_record(&records[0]).is_ok());
    assert!(normalize_record(&records[1]).is_err());
    let report = serde_json::to_value(config.release_age_report().unwrap()).unwrap();
    assert_eq!(report["fast_path"][0]["version"], "1.0.1");
}

#[test]
fn release_age_warn_mode_keeps_candidates_and_off_runs_nothing() {
    let warn = release_age_config("[policy.release-age]\nmode='warn'\n");
    let mut records = vec![timed("pkg", "1.1.0", Some(NOW))];
    apply_release_age(&mut records, &warn, &BTreeSet::new(), NOW);
    assert!(normalize_record(&records[0]).is_ok());
    let report = serde_json::to_value(warn.release_age_report().unwrap()).unwrap();
    assert_eq!(report["warned"][0]["version"], "1.1.0");

    let off = release_age_config("[policy.release-age]\nmode='off'\n");
    assert!(off.release_age().is_none());
    assert!(off.release_age_report().is_none());
}

#[test]
fn release_age_flag_layer_cannot_weaken_committed_policy_when_unattended() {
    use tapid_policy::release_age::{Invocation, Overlay};
    let mut config = release_age_config("[policy.release-age]\nmode='enforce'\n");
    let weaken = Overlay {
        bypasses: vec![("pkg".into(), "1.1.0".into(), "because".into())],
        ..Overlay::default()
    };
    assert!(
        config
            .layer_release_age(&weaken, Invocation::Unattended)
            .is_err()
    );
    assert!(
        config
            .layer_release_age(&weaken, Invocation::Interactive)
            .is_ok()
    );
    let mut records = vec![timed("pkg", "1.1.0", Some(NOW))];
    apply_release_age(&mut records, &config, &BTreeSet::new(), NOW);
    assert!(normalize_record(&records[0]).is_ok());
    let report = serde_json::to_value(config.release_age_report().unwrap()).unwrap();
    assert_eq!(report["bypasses"][0]["source"], "flag");
    assert_eq!(report["bypasses"][0]["reason"], "because");
}

#[test]
fn release_age_configuration_rejects_unknown_fields_and_bad_values() {
    for bad in [
        "[policy.release-age]\nmode='enforce'\nextra=1\n",
        "[policy.release-age]\nmode='maybe'\n",
        "[policy.release-age]\nmode='enforce'\ncooldown-seconds=0\n",
        "[policy.release-age]\nmode='enforce'\n[[policy.release-age.exceptions]]\npackage='a'\nversion='^1'\nreason='r'\nexpires='2030-01-01T00:00:00Z'\n",
        "[policy.unknown]\nmode='enforce'\n",
    ] {
        assert!(
            crate::registry::RegistryConfig::from_toml(bad).is_err(),
            "{bad}"
        );
    }
}

pub(super) fn provenance_record(
    version: &str,
    published_at: Option<i64>,
    attested: bool,
) -> PackageRecord {
    let mut record = timed("pkg", version, published_at);
    record.has_attestation = attested;
    record
}

fn provenance_exclusion(
    record: &PackageRecord,
) -> Option<crate::application::outcome::ExclusionReason> {
    normalize_record(record).err().map(|e| e.reason)
}

const DAY: i64 = 86_400;

#[test]
fn a_version_that_lost_provenance_is_held_back_and_resolution_falls_back() {
    let config = crate::registry::RegistryConfig::from_toml("").unwrap();
    let mut records = vec![
        provenance_record("1.0.0", Some(NOW - 30 * DAY), true),
        provenance_record("1.1.0", Some(NOW - 20 * DAY), true),
        // Published later with no attestation: the takeover pattern.
        provenance_record("1.1.1", Some(NOW - 10 * DAY), false),
    ];
    apply_provenance(&mut records, &config, &BTreeSet::new(), NOW);
    assert_eq!(
        provenance_exclusion(&records[2]),
        Some(crate::application::outcome::ExclusionReason::ProvenanceDowngrade)
    );
    assert!(provenance_exclusion(&records[1]).is_none());
    let roots = vec![Dependency::new(
        NPM.parse().unwrap(),
        "pkg".parse().unwrap(),
        "*".parse().unwrap(),
    )];
    let (resolution, _, exclusions) =
        resolve_with_fetch(&roots, |_, _| Ok(records.clone())).unwrap();
    assert_eq!(resolution.selected[0].version.to_string(), "1.1.0");
    assert!(!exclusions.is_empty());
    let report = serde_json::to_value(config.provenance_report().unwrap()).unwrap();
    assert_eq!(report["source"], "default");
    assert_eq!(report["held_back"], 1);
    assert_eq!(report["rejected"][0]["version"], "1.1.1");
    assert_eq!(report["rejected"][0]["attested_before"], "1.1.0");
}

#[test]
fn packages_that_never_had_provenance_are_not_affected() {
    let config = crate::registry::RegistryConfig::from_toml("").unwrap();
    let mut records = vec![
        provenance_record("1.0.0", Some(NOW - 30 * DAY), false),
        provenance_record("1.1.0", Some(NOW - 10 * DAY), false),
    ];
    apply_provenance(&mut records, &config, &BTreeSet::new(), NOW);
    assert!(records.iter().all(|r| provenance_exclusion(r).is_none()));
    let report = serde_json::to_value(config.provenance_report().unwrap()).unwrap();
    assert_eq!(report["held_back"], 0);
    assert_eq!(report["unchecked_count"], 0);
}

#[test]
fn order_is_registry_time_not_semver_so_a_late_patch_in_the_line_is_judged() {
    let config = crate::registry::RegistryConfig::from_toml("").unwrap();
    let mut records = vec![
        provenance_record("2.1.0", Some(NOW - 30 * DAY), true),
        // A lower patch in the same line, published after the attested release.
        provenance_record("2.0.9", Some(NOW - 5 * DAY), false),
        // Published before any attested release in its line stays allowed.
        provenance_record("2.0.0", Some(NOW - 90 * DAY), false),
    ];
    apply_provenance(&mut records, &config, &BTreeSet::new(), NOW);
    assert!(provenance_exclusion(&records[0]).is_none());
    assert!(provenance_exclusion(&records[1]).is_some());
    assert!(provenance_exclusion(&records[2]).is_none());
}

#[test]
fn a_security_backport_to_an_older_major_is_not_a_downgrade() {
    let config = crate::registry::RegistryConfig::from_toml("").unwrap();
    let mut records = vec![
        provenance_record("7.5.4", Some(NOW - 60 * DAY), true),
        // semver 5.7.2 and 6.3.1 were published after attested 7.x releases, without provenance.
        provenance_record("6.3.1", Some(NOW - 5 * DAY), false),
        provenance_record("5.7.2", Some(NOW - 4 * DAY), false),
        // The same line as the attested release still counts, including a 0.x minor.
        provenance_record("7.5.5", Some(NOW - 3 * DAY), false),
    ];
    apply_provenance(&mut records, &config, &BTreeSet::new(), NOW);
    assert!(provenance_exclusion(&records[1]).is_none());
    assert!(provenance_exclusion(&records[2]).is_none());
    assert!(provenance_exclusion(&records[3]).is_some());

    let mut zero = vec![
        provenance_record("0.4.0", Some(NOW - 30 * DAY), true),
        provenance_record("0.4.1", Some(NOW - 10 * DAY), false),
        provenance_record("0.3.9", Some(NOW - 5 * DAY), false),
    ];
    apply_provenance(&mut zero, &config, &BTreeSet::new(), NOW);
    assert!(provenance_exclusion(&zero[1]).is_some());
    assert!(provenance_exclusion(&zero[2]).is_none());
}

#[test]
fn a_new_highest_version_without_provenance_is_held_back_across_lines() {
    let config = crate::registry::RegistryConfig::from_toml("").unwrap();
    let mut records = vec![
        provenance_record("1.4.0", Some(NOW - 60 * DAY), true),
        // A stolen token publishes a new major, which `latest` would pick up.
        provenance_record("2.0.0", Some(NOW - 2 * DAY), false),
        // A later patch in the attested line is judged against 1.4.0 as well.
        provenance_record("1.4.1", Some(NOW - DAY), false),
    ];
    apply_provenance(&mut records, &config, &BTreeSet::new(), NOW);
    assert!(provenance_exclusion(&records[1]).is_some());
    assert!(provenance_exclusion(&records[2]).is_some());
    let report = serde_json::to_value(config.provenance_report().unwrap()).unwrap();
    assert_eq!(report["rejected"][0]["attested_before"], "1.4.0");

    // A backport to an older major is not the highest version and its line never had
    // provenance, so it passes.
    let mut backport = vec![
        provenance_record("7.5.4", Some(NOW - 60 * DAY), true),
        provenance_record("6.3.1", Some(NOW - 5 * DAY), false),
    ];
    apply_provenance(&mut backport, &config, &BTreeSet::new(), NOW);
    assert!(provenance_exclusion(&backport[1]).is_none());
}

#[test]
fn a_candidate_with_no_publication_time_is_reported_unchecked_not_held_back() {
    let config = crate::registry::RegistryConfig::from_toml("").unwrap();
    let mut records = vec![
        provenance_record("1.0.0", Some(NOW - 30 * DAY), true),
        provenance_record("1.1.0", None, false),
    ];
    apply_provenance(&mut records, &config, &BTreeSet::new(), NOW);
    assert!(provenance_exclusion(&records[1]).is_none());
    let report = serde_json::to_value(config.provenance_report().unwrap()).unwrap();
    assert_eq!(report["unchecked_count"], 1);
    assert_eq!(report["unchecked"][0]["version"], "1.1.0");
}

#[test]
fn versions_in_the_existing_lock_are_never_held_back_by_provenance() {
    let config = crate::registry::RegistryConfig::from_toml("").unwrap();
    let mut records = vec![
        provenance_record("1.0.0", Some(NOW - 30 * DAY), true),
        provenance_record("1.0.1", Some(NOW - 20 * DAY), false),
    ];
    let locked: BTreeSet<_> = [(
        records[1].registry.clone(),
        records[1].name.clone(),
        records[1].version.clone(),
    )]
    .into();
    apply_provenance(&mut records, &config, &locked, NOW);
    assert!(provenance_exclusion(&records[1]).is_none());
    let report = serde_json::to_value(config.provenance_report().unwrap()).unwrap();
    assert_eq!(report["kept_locked"], 1);
    assert_eq!(report["held_back"], 0);
}

#[test]
fn nothing_but_the_project_file_or_an_interactive_flag_can_allow_a_downgrade() {
    use tapid_policy::{RuleMode, provenance::Overlay, release_age::Invocation};
    let downgrade = || {
        vec![
            provenance_record("1.0.0", Some(NOW - 30 * DAY), true),
            provenance_record("1.0.1", Some(NOW - 20 * DAY), false),
        ]
    };
    // A reviewed, expiring exception for one exact version.
    let excepted = crate::registry::RegistryConfig::from_toml(
        "[policy.provenance]\nmode='enforce'\n[[policy.provenance.exceptions]]\npackage='pkg'\nversion='1.0.1'\nreason='manual hotfix'\nexpires=4102444800\n",
    )
    .unwrap();
    let mut records = downgrade();
    apply_provenance(&mut records, &excepted, &BTreeSet::new(), NOW);
    assert!(provenance_exclusion(&records[1]).is_none());
    let report = serde_json::to_value(excepted.provenance_report().unwrap()).unwrap();
    assert_eq!(report["source"], "project_file");
    assert_eq!(report["bypasses"][0]["source"], "policy_file");

    // Unattended runs cannot turn the rule off or bypass it; interactive runs can.
    let mut config = crate::registry::RegistryConfig::from_toml("").unwrap();
    let off = Overlay {
        mode: Some(RuleMode::Off),
        ..Overlay::default()
    };
    assert!(
        config
            .layer_provenance(&off, Invocation::Unattended)
            .is_err()
    );
    let bypass = Overlay {
        bypasses: vec![("pkg".into(), "1.0.1".into(), "urgent".into())],
        ..Overlay::default()
    };
    assert!(
        config
            .layer_provenance(&bypass, Invocation::Unattended)
            .is_err()
    );
    config
        .layer_provenance(&bypass, Invocation::Interactive)
        .unwrap();
    let mut records = downgrade();
    apply_provenance(&mut records, &config, &BTreeSet::new(), NOW);
    assert!(provenance_exclusion(&records[1]).is_none());
}

#[test]
fn warn_keeps_the_candidate_and_off_or_project_opt_out_runs_nothing() {
    let warn =
        crate::registry::RegistryConfig::from_toml("[policy.provenance]\nmode='warn'\n").unwrap();
    let mut records = vec![
        provenance_record("1.0.0", Some(NOW - 30 * DAY), true),
        provenance_record("1.0.1", Some(NOW - 20 * DAY), false),
    ];
    apply_provenance(&mut records, &warn, &BTreeSet::new(), NOW);
    assert!(provenance_exclusion(&records[1]).is_none());
    let report = serde_json::to_value(warn.provenance_report().unwrap()).unwrap();
    assert_eq!(report["warned"][0]["version"], "1.0.1");

    let off =
        crate::registry::RegistryConfig::from_toml("[policy.provenance]\nmode='off'\n").unwrap();
    assert!(off.provenance().is_none());
    let mut records = vec![
        provenance_record("1.0.0", Some(NOW - 30 * DAY), true),
        provenance_record("1.0.1", Some(NOW - 20 * DAY), false),
    ];
    apply_provenance(&mut records, &off, &BTreeSet::new(), NOW);
    assert!(provenance_exclusion(&records[1]).is_none());
}

#[test]
fn registries_that_report_no_attestations_are_not_applicable() {
    // JSR and mirrors report none: every candidate is a "never attested" package.
    let config = crate::registry::RegistryConfig::from_toml("").unwrap();
    let mut records = vec![
        provenance_record("1.0.0", None, false),
        provenance_record("1.1.0", None, false),
    ];
    apply_provenance(&mut records, &config, &BTreeSet::new(), NOW);
    assert!(records.iter().all(|r| provenance_exclusion(r).is_none()));
}

#[test]
fn an_all_held_back_package_explains_the_downgrade_and_how_to_proceed() {
    let config = crate::registry::RegistryConfig::from_toml("").unwrap();
    // The attested version is incompatible with the request, so only the downgrade remains.
    let mut records = vec![provenance_record("1.0.1", Some(NOW - DAY), false)];
    records.push(provenance_record("1.0.0", Some(NOW - 30 * DAY), true));
    records[1].dependencies.insert("missing".into(), "*".into());
    apply_provenance(&mut records, &config, &BTreeSet::new(), NOW);
    let roots = vec![Dependency::new(
        NPM.parse().unwrap(),
        "pkg".parse().unwrap(),
        "1.0.1".parse().unwrap(),
    )];
    let error = resolution::resolve_with_fetch_routed_and_overrides(
        &roots,
        |parent, _| Ok(parent.clone()),
        &BTreeMap::new(),
        |_, _| Ok(records.clone()),
        |_| {},
    )
    .err()
    .expect("the requested exact version is held back");
    let message = error.to_string();
    assert!(message.contains("PROVENANCE_DOWNGRADE"), "{message}");
    assert!(error.next_step().unwrap().contains("[policy.provenance]"));
}

#[test]
fn an_old_unattested_fix_is_allowed_with_a_report_and_a_fresh_one_is_still_held() {
    let config = crate::registry::RegistryConfig::from_toml("").unwrap();
    let mut records = vec![
        provenance_record("6.19.2", Some(NOW - 600 * DAY), true),
        // Like undici 6.21.1: a security fix shipped without provenance, public for a long time.
        provenance_record("6.21.1", Some(NOW - 400 * DAY), false),
        // Published yesterday without provenance: still held back.
        provenance_record("6.22.0", Some(NOW - DAY), false),
    ];
    apply_provenance(&mut records, &config, &BTreeSet::new(), NOW);
    assert!(provenance_exclusion(&records[1]).is_none());
    assert!(provenance_exclusion(&records[2]).is_some());
    let report = serde_json::to_value(config.provenance_report().unwrap()).unwrap();
    assert_eq!(report["held_back"], 1);
    assert_eq!(report["aged_count"], 1);
    assert_eq!(report["aged"][0]["version"], "6.21.1");
    assert_eq!(report["window"], 30 * 86_400);
    assert!(
        report["consequence"]
            .as_str()
            .unwrap()
            .contains("possibly an older one")
    );
}

#[test]
fn window_always_restores_the_strict_rule_and_a_shorter_window_needs_a_person() {
    let strict = crate::registry::RegistryConfig::from_toml(
        "[policy.provenance]\nmode='enforce'\nwindow='always'\n",
    )
    .unwrap();
    let mut records = vec![
        provenance_record("6.19.2", Some(NOW - 600 * DAY), true),
        provenance_record("6.21.1", Some(NOW - 400 * DAY), false),
    ];
    apply_provenance(&mut records, &strict, &BTreeSet::new(), NOW);
    assert!(provenance_exclusion(&records[1]).is_some());

    use tapid_policy::{
        provenance::{Overlay, Window},
        release_age::Invocation,
    };
    let mut config = crate::registry::RegistryConfig::from_toml("").unwrap();
    let shorter = Overlay {
        window: Some(Window::Seconds(86_400)),
        ..Overlay::default()
    };
    assert!(
        config
            .layer_provenance(&shorter, Invocation::Unattended)
            .is_err()
    );
    config
        .layer_provenance(&shorter, Invocation::Interactive)
        .unwrap();
}

#[test]
fn a_held_back_release_cannot_shield_a_later_new_major() {
    let config = crate::registry::RegistryConfig::from_toml("").unwrap();
    let mut records = vec![
        provenance_record("1.0.0", Some(NOW - 60 * DAY), true),
        // A stolen token publishes an absurdly high version first, then a plain new major.
        provenance_record("99.0.0", Some(NOW - 3 * DAY), false),
        provenance_record("2.0.0", Some(NOW - 2 * DAY), false),
    ];
    apply_provenance(&mut records, &config, &BTreeSet::new(), NOW);
    assert!(provenance_exclusion(&records[1]).is_some(), "99.0.0");
    assert!(provenance_exclusion(&records[2]).is_some(), "2.0.0");

    // An older-line backport is still allowed even though a higher version exists.
    let mut backport = vec![
        provenance_record("7.5.4", Some(NOW - 60 * DAY), true),
        provenance_record("99.0.0", Some(NOW - 3 * DAY), false),
        provenance_record("6.3.1", Some(NOW - 2 * DAY), false),
    ];
    apply_provenance(&mut backport, &config, &BTreeSet::new(), NOW);
    assert!(provenance_exclusion(&backport[2]).is_none(), "6.3.1");
}

#[test]
fn a_possible_new_highest_without_a_publication_time_is_reported_unchecked() {
    let config = crate::registry::RegistryConfig::from_toml("").unwrap();
    let mut records = vec![
        provenance_record("1.0.0", Some(NOW - 30 * DAY), true),
        provenance_record("2.0.0", None, false),
    ];
    apply_provenance(&mut records, &config, &BTreeSet::new(), NOW);
    assert!(provenance_exclusion(&records[1]).is_none());
    let report = serde_json::to_value(config.provenance_report().unwrap()).unwrap();
    assert_eq!(report["unchecked_count"], 1);
    assert_eq!(report["unchecked"][0]["version"], "2.0.0");
}

#[test]
fn a_version_held_by_both_rules_still_reports_the_provenance_hold() {
    let mut record = provenance_record("2.0.0", Some(NOW - 3600), false);
    record.release_age_hold = ReleaseAgeHold::Cooldown;
    record.provenance_hold = ProvenanceHold::Downgrade;
    let rejection = normalize_record(&record).err().unwrap();
    assert_eq!(
        rejection.reason,
        crate::application::outcome::ExclusionReason::ReleaseAgeCooldown
    );
    assert!(rejection.also_provenance);
    record.provenance_hold = ProvenanceHold::None;
    assert!(!normalize_record(&record).err().unwrap().also_provenance);
}

#[test]
fn a_failed_resolution_names_who_can_allow_a_held_back_version() {
    let rules: tapid_policy::OrganizationRules = serde_json::from_str(
        r#"{"version":1,"release-age":{"mode":"enforce","overrules-repositories":true,"repository-exceptions":false,"cooldown-seconds":86400,"unknown-publication-time":"report","exceptions":[]}}"#,
    )
    .unwrap();
    let project = crate::registry::RegistryConfig::from_toml("").unwrap();
    let organization = project.clone().under_organization(&rules);
    let error = |config: &crate::registry::RegistryConfig| {
        let mut record = provenance_record("2.0.0", Some(NOW - 3600), false);
        record.release_age_hold = ReleaseAgeHold::Cooldown;
        record.provenance_hold = ProvenanceHold::Downgrade;
        let root = Dependency::new(
            NPM.parse().unwrap(),
            "pkg".parse().unwrap(),
            "^2".parse().unwrap(),
        );
        resolution::resolve_with_preferences(
            &[root],
            |parent, _| Ok(parent.clone()),
            &BTreeMap::new(),
            |_, _| Ok(vec![record.clone()]),
            &Default::default(),
            Vec::new(),
            config.organization_exceptions(),
            |_| Vec::new(),
            |_, _| Default::default(),
            |_| {},
            |_| Ok(BTreeSet::new()),
        )
        .err()
        .expect("held back")
        .next_step()
        .unwrap()
        .to_owned()
    };
    let admin = "ask an organization admin";
    let own = error(&project);
    assert!(own.contains("[policy.release-age]"), "{own}");
    assert!(!own.contains(admin), "{own}");
    // Only the rule the organization overrules changes its advice.
    let overruled = error(&organization);
    assert!(!overruled.contains("[policy.release-age]"), "{overruled}");
    assert!(overruled.contains(admin), "{overruled}");
    assert!(overruled.contains("[policy.provenance]"), "{overruled}");
}

#[test]
fn automatic_peers_pass_the_same_policy_checks_as_other_packages() {
    let config = release_age_config("[policy.release-age]\nmode='enforce'\n");
    let peer = |range: &str| {
        let mut plugin = timed("plugin", "1.0.0", Some(NOW - 10 * 86_400));
        plugin.peer_dependencies.insert("host".into(), range.into());
        plugin
    };
    let mut hosts = vec![
        timed("host", "1.0.0", Some(NOW - 30 * 86_400)),
        timed("host", "1.1.0", Some(NOW - 20 * 86_400)),
        timed("host", "1.2.0", Some(NOW - 3_600)),
        timed("host", "9.0.0", Some(NOW - 20 * 86_400)),
    ];
    // The new default is too young, and 9.0.0 was never made the default.
    hosts[2].dist_tags.insert("latest".into());
    apply_release_age(&mut hosts, &config, &BTreeSet::new(), NOW);
    let mut reviewed = Vec::new();
    let mut checked = BTreeSet::new();
    let mut resolve = |range: &str, overrides: BTreeMap<PackageName, Requirement>| {
        resolution::resolve_with_preferences(
            &[Dependency::new(
                NPM.parse().unwrap(),
                "plugin".parse().unwrap(),
                "1.0.0".parse().unwrap(),
            )],
            |parent, _| Ok(parent.clone()),
            &overrides,
            |_, name| {
                Ok(match name.as_str() {
                    "plugin" => vec![peer(range)],
                    _ => hosts.clone(),
                })
            },
            &tapid_resolver::ResolutionPreferences::default(),
            Vec::new(),
            Default::default(),
            |_| Vec::new(),
            |resolution, _| {
                reviewed.extend(resolution.selected.iter().map(ToString::to_string));
                Default::default()
            },
            |_| {},
            |keys| {
                checked.extend(keys.iter().map(|key| format!("{}@{}", key.1, key.2)));
                // 1.1.0 is reported as malware.
                Ok(keys
                    .into_iter()
                    .filter(|key| key.1 == "host" && key.2 == "1.1.0")
                    .collect())
            },
        )
        .map(|(resolution, _, _)| {
            resolution
                .automatic_peers
                .iter()
                .map(|id| id.version.to_string())
                .collect::<Vec<_>>()
        })
    };

    assert_eq!(resolve("*", BTreeMap::new()).unwrap(), ["1.0.0"]);
    // A root override decides the version of a peer that has to be added.
    let overrides = BTreeMap::from([("host".parse().unwrap(), "9.0.0".parse().unwrap())]);
    assert_eq!(resolve("^1", overrides).unwrap(), ["9.0.0"]);
    let error = resolve("^1.2.0", BTreeMap::new()).unwrap_err();
    assert_eq!(error.kind, ErrorKind::Resolution, "{error}");
    assert!(error.to_string().contains("host"), "{error}");
    assert!(checked.contains("host@1.1.0") && checked.contains("host@1.0.0"));
    assert!(
        reviewed.iter().any(|id| id.contains("host@1.0.0")),
        "{reviewed:?}"
    );
}

#[test]
fn a_refused_version_is_replaced_and_its_siblings_are_asked_about_together() {
    let root = |name: &str, range: &str| {
        Dependency::new(
            NPM.parse().unwrap(),
            name.parse().unwrap(),
            range.parse().unwrap(),
        )
    };
    let mut asked = Vec::new();
    let mut fetched = Vec::new();
    // evil 1.0.3, 1.0.2 and 1.0.1 are reported; the locked record is evil 1.0.3.
    let (resolution, _, exclusions) = resolution::resolve_with_preferences(
        &[root("app-dep", "^1")],
        |parent, _| Ok(parent.clone()),
        &BTreeMap::new(),
        |_, name| {
            fetched.push(name.to_string());
            Ok(match name.as_str() {
                "app-dep" => vec![named_record("app-dep", "1.0.0", &[("evil", "^1.0.0")])],
                _ => ["1.0.0", "1.0.1", "1.0.2", "1.0.3"]
                    .map(|version| named_record("evil", version, &[]))
                    .to_vec(),
            })
        },
        &tapid_resolver::ResolutionPreferences::default(),
        vec![named_record("evil", "1.0.3", &[])],
        Default::default(),
        |_| Vec::new(),
        |_, _| Default::default(),
        |_| {},
        |keys| {
            let versions = keys
                .into_iter()
                .filter(|key| key.1 == "evil")
                .collect::<Vec<_>>();
            asked.push(versions.iter().map(|key| key.2.clone()).collect::<Vec<_>>());
            Ok(versions
                .into_iter()
                .filter(|key| key.2 != "1.0.0")
                .collect())
        },
    )
    .unwrap();
    let selected = resolution
        .selected
        .iter()
        .map(|id| format!("{}@{}", id.name, id.version))
        .collect::<Vec<_>>();
    assert_eq!(selected, ["app-dep@1.0.0", "evil@1.0.0"]);
    // The locked record is refused, then stays refused once the full list arrives.
    assert_eq!(fetched, ["app-dep", "evil"]);
    assert_eq!(asked[0], ["1.0.3"]);
    assert_eq!(asked.last().unwrap(), &["1.0.0"]);
    assert!(asked.len() <= 5, "{asked:?}");
    assert_eq!(exclusions.total_candidates, 3);
    assert!(
        exclusions.packages[0]
            .candidates
            .iter()
            .all(|c| c.reason_code == crate::application::outcome::ExclusionReason::KnownMalware)
    );
}

#[test]
fn a_saved_peer_range_skips_versions_that_policy_holds_back() {
    let config = release_age_config("[policy.release-age]\nmode='enforce'\n");
    let old = Some(NOW - 10 * 86_400);
    let mut records = vec![
        timed("pkg", "1.0.0", old),
        timed("pkg", "1.1.0", Some(NOW - 3_600)),
        timed("pkg", "2.0.0-beta.1", old),
        timed("pkg", "2.0.0", old),
    ];
    records[1].dist_tags.insert("latest".into());
    apply_release_age(&mut records, &config, &BTreeSet::new(), NOW);
    let best = |requirement: &str, records: &[PackageRecord]| {
        update::best_usable(&requirement.parse().unwrap(), records).map(ToString::to_string)
    };
    // 2.0.0 was never the default, so it does not stand in for the held-back 1.1.0.
    assert_eq!(best("*", &records).as_deref(), Some("1.0.0"));
    assert_eq!(best("^2", &records).as_deref(), Some("2.0.0"));
    assert_eq!(best("1.1.0", &records), None);
    records.remove(1);
    records[0].dist_tags.insert("latest".into());
    assert_eq!(best("*", &records).as_deref(), Some("1.0.0"));
}
