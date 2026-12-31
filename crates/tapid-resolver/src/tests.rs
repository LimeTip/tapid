use super::*;
use proptest::prelude::*;
fn req(s: &str) -> Requirement {
    s.parse().unwrap()
}

#[test]
fn npm_aliases_validate_actual_names_and_ranges() {
    let local: PackageName = "local".parse().unwrap();
    for (spec, target) in [
        ("npm:h3@2.0.1-rc.20", "h3"),
        ("npm:@scope/pkg@^1", "@scope/pkg"),
        ("npm:@scope/pkg", "@scope/pkg"),
    ] {
        let requirement = req(spec);
        assert_eq!(requirement.raw, spec);
        assert_eq!(requirement.package_name(&local).as_str(), target);
        assert!(requirement.is_alias());
    }
    assert!(req("npm:h3@2.0.1-rc.20").matches(&"2.0.1-rc.20".parse().unwrap()));
    assert!(!req("npm:h3@2.0.1-rc.20").matches(&"2.0.1".parse().unwrap()));
    for spec in [
        "npm:",
        "npm:pkg@",
        "npm:../pkg@1",
        "npm:@scope@1",
        "npm:pkg@npm:other@1",
        "npm:https://example.test/pkg@1",
        "npm:pkg@workspace:*",
    ] {
        assert!(spec.parse::<Requirement>().is_err(), "{spec}");
    }
}

#[test]
fn npm_aliases_reject_whitespace_prefixed_nested_aliases_and_blank_ranges() {
    for spec in [
        "npm:pkg@ npm:other",
        "npm:pkg@\tnpm:other",
        "npm:pkg@\nnpm:@scope/other",
        "npm:pkg@\u{00a0}npm:other",
        "npm:pkg@ ",
    ] {
        assert_eq!(
            spec.parse::<Requirement>(),
            Err(ResolveError::UnsupportedRange(spec.trim().to_owned())),
            "{spec:?}",
        );
    }
    let requirement = req("npm:pkg@ ^1 ");
    assert_eq!(
        requirement.package_name(&"local".parse().unwrap()).as_str(),
        "pkg"
    );
    assert!(requirement.matches(&"1.2.3".parse().unwrap()));
    assert!(!requirement.matches(&"2.0.0".parse().unwrap()));
}

#[test]
fn aliases_select_distinct_root_versions_and_route_transitives_by_actual_name() {
    let public = "https://registry.npmjs.org";
    let private = "https://packages.example";
    let metadata = vec![
        registry(
            public,
            vec![
                package("h3", "1.0.0", &[]),
                package("h3", "2.0.0", &[]),
                package("parent", "1.0.0", &[("local", "npm:@actual/pkg@^1")]),
            ],
        ),
        registry(private, vec![package("@actual/pkg", "1.2.0", &[])]),
    ];
    let resolution = resolve_graph_with_routing(
        &[
            dep(public, "first", "npm:h3@1"),
            dep(public, "second", "npm:h3@2"),
            dep(public, "parent", "1"),
        ],
        &metadata,
        Default::default(),
        |parent, name| {
            Ok(if name.as_str() == "@actual/pkg" {
                private.parse().unwrap()
            } else {
                parent.clone()
            })
        },
    )
    .unwrap();
    assert_eq!(resolution.selected.len(), 4);
    let bindings = resolution
        .root_bindings
        .iter()
        .map(|((_, name), id)| (name.as_str(), id.version.to_string()))
        .collect::<BTreeMap<_, _>>();
    assert_eq!(bindings["first"], "1.0.0");
    assert_eq!(bindings["second"], "2.0.0");
    let edge = &resolution.dependencies[0];
    assert_eq!(edge.dependency.as_str(), "local");
    assert_eq!(edge.child.name.as_str(), "@actual/pkg");
    assert_eq!(edge.child.registry.as_str(), private);
}

#[test]
fn validated_requirement_reuses_its_parsed_form_when_matching_candidates() {
    reset_requirement_base_parse_count();
    let requirement = req("^1.2.3");
    let parses_after_validation = requirement_base_parse_count();
    assert!(parses_after_validation > 0);

    for version in ["1.2.3", "1.9.0", "2.0.0"] {
        assert_eq!(
            requirement.matches(&version.parse().unwrap()),
            version != "2.0.0"
        );
    }

    assert_eq!(
        requirement_base_parse_count(),
        parses_after_validation,
        "candidate matching must not repeatedly parse the validated requirement"
    );
}

proptest! {
    #[test]
    fn generated_exact_requirements_trim_and_match_their_version(
        major in 0u64..1000, minor in 0u64..1000, patch in 0u64..1000,
    ) {
        let version_text = format!("{major}.{minor}.{patch}");
        let version: PackageVersion = version_text.parse().unwrap();
        let requirement: Requirement = format!("  ={version_text}  ").parse().unwrap();
        prop_assert_eq!(&requirement.raw, &format!("={version_text}"));
        prop_assert!(requirement.matches(&version));
    }
}

fn dep(registry: &str, name: &str, range: &str) -> Dependency {
    Dependency::new(registry.parse().unwrap(), name.parse().unwrap(), req(range))
}
fn package(name: &str, version: &str, dependencies: &[(&str, &str)]) -> PackageVersionMetadata {
    PackageVersionMetadata {
        dist_tags: BTreeSet::new(),
        name: name.parse().unwrap(),
        version: version.parse().unwrap(),
        dependencies: dependencies
            .iter()
            .map(|(n, r)| (n.parse().unwrap(), req(r)))
            .collect(),
        peer_dependencies: BTreeMap::new(),
        optional_peer_dependencies: BTreeSet::new(),
    }
}
fn registry(url: &str, packages: Vec<PackageVersionMetadata>) -> RegistryMetadata {
    RegistryMetadata::normalize(url.parse().unwrap(), packages).unwrap()
}

#[test]
fn excessive_metadata_is_rejected_before_normalization_or_resolution() {
    let origin: PackageSource = "https://registry.npmjs.org".parse().unwrap();
    let packages = (0..100_001)
        .map(|index| {
            let mut value = package("pkg", "1.0.0", &[]);
            value.version = PackageVersion::stable(1, 0, index);
            value
        })
        .collect::<Vec<_>>();
    assert_eq!(
        RegistryMetadata::normalize(origin.clone(), packages.clone()),
        Err(ResolveError::MetadataLimitExceeded)
    );
    let split = packages
        .chunks(50_001)
        .map(|chunk| registry("https://registry.npmjs.org", chunk.to_vec()))
        .collect::<Vec<_>>();
    assert_eq!(
        resolve_graph(&[], &split, ResolutionOptions::default()),
        Err(ResolveError::MetadataLimitExceeded)
    );
    // Public metadata fields must not bypass bounds by skipping normalize.
    let result = resolve_graph(
        &[],
        &[RegistryMetadata {
            registry: origin,
            packages,
        }],
        ResolutionOptions::default(),
    );
    assert_eq!(result, Err(ResolveError::MetadataLimitExceeded));
}

#[test]
fn oversized_metadata_text_is_rejected_without_building_an_index() {
    let mut value = package("pkg", "1.0.0", &[]);
    value.dist_tags.insert("x".repeat(64 * 1024 * 1024 + 1));
    let origin = "https://registry.npmjs.org".parse().unwrap();
    let metadata = RegistryMetadata {
        registry: origin,
        packages: vec![value],
    };
    assert_eq!(
        resolve_graph(&[], &[metadata], ResolutionOptions::default()),
        Err(ResolveError::MetadataLimitExceeded)
    );
}

#[test]
fn roots_and_registry_records_share_the_resolution_payload_budget() {
    let origin = "https://registry.npmjs.org";
    let mut root = dep(origin, "pkg", "*");
    root.requirement.raw = "x".repeat(32 * 1024 * 1024);
    let mut value = package("pkg", "1.0.0", &[]);
    value.dist_tags.insert("y".repeat(32 * 1024 * 1024));
    let metadata = registry(origin, vec![value]);
    assert!(matches!(
        resolve_graph(&[root], &[metadata], Default::default()),
        Err(ResolveError::MetadataLimitExceeded)
    ));
}

#[test]
fn root_requirement_payloads_are_bounded_before_resolution() {
    for parsed_tag in [false, true] {
        let large = "x".repeat(64 * 1024 * 1024 + 1);
        let mut requirement = if parsed_tag { req(&large) } else { req("*") };
        requirement.raw = if parsed_tag { "*".into() } else { large };
        let root = Dependency::new(
            "https://registry.npmjs.org".parse().unwrap(),
            "pkg".parse().unwrap(),
            requirement,
        );
        assert!(
            matches!(
                resolve_graph(&[root], &[], Default::default()),
                Err(ResolveError::MetadataLimitExceeded)
            ),
            "root payloads must be checked before cloning, parsed tag: {parsed_tag}"
        );
    }
}

#[test]
fn metadata_budget_counts_parsed_tags_after_diagnostic_changes() {
    let mut requirement = req(&"x".repeat(64 * 1024 * 1024 + 1));
    requirement.raw = "*".into();
    let mut value = package("pkg", "1.0.0", &[]);
    value
        .dependencies
        .insert("dep".parse().unwrap(), requirement);
    let metadata = RegistryMetadata {
        registry: "https://registry.npmjs.org".parse().unwrap(),
        packages: vec![value],
    };
    let resolved = resolve_graph(&[], std::slice::from_ref(&metadata), Default::default());
    let normalized = RegistryMetadata::normalize(metadata.registry, metadata.packages);
    assert!(
        matches!(resolved, Err(ResolveError::MetadataLimitExceeded)),
        "resolution must count retained parsed tags"
    );
    assert!(
        matches!(normalized, Err(ResolveError::MetadataLimitExceeded)),
        "normalization must count retained parsed tags"
    );
}

#[test]
fn metadata_budget_counts_parsed_ranges_after_diagnostic_changes() {
    for (spec, count) in [
        (format!("1.0.0-{}", "a".repeat(128 * 1024)), 513),
        (">=1.0.0 ".repeat(2048), 1024),
    ] {
        let mut requirement = req(&spec);
        requirement.raw = "*".into();
        let mut value = package("pkg", "1.0.0", &[]);
        for index in 0..count {
            value.peer_dependencies.insert(
                format!("peer-{index}").parse().unwrap(),
                requirement.clone(),
            );
        }
        let metadata = RegistryMetadata {
            registry: "https://registry.npmjs.org".parse().unwrap(),
            packages: vec![value],
        };
        let resolved = resolve_graph(&[], std::slice::from_ref(&metadata), Default::default());
        let normalized = RegistryMetadata::normalize(metadata.registry, metadata.packages);
        assert!(
            matches!(resolved, Err(ResolveError::MetadataLimitExceeded)),
            "resolution must count retained parsed ranges"
        );
        assert!(
            matches!(normalized, Err(ResolveError::MetadataLimitExceeded)),
            "normalization must count retained parsed ranges"
        );
    }
}

#[test]
fn exact_prerelease_selects_only_the_matching_candidate() {
    let m = registry(
        "https://registry.npmjs.org",
        vec![
            package("foo", "2.0.0-rc.23", &[]),
            package("foo", "2.0.0-rc.24", &[]),
            package("foo", "2.0.0", &[]),
        ],
    );
    let r = resolve_graph(
        &[dep("https://registry.npmjs.org", "foo", "2.0.0-rc.24")],
        &[m],
        Default::default(),
    )
    .unwrap();
    assert_eq!(
        r.selected[0].to_string(),
        "https://registry.npmjs.org:foo@2.0.0-rc.24"
    );
}

#[test]
fn prerelease_caret_selects_matching_prereleases_and_stable_release() {
    let prerelease_only = registry(
        "https://registry.npmjs.org",
        vec![
            package("foo", "2.0.0-next.4", &[]),
            package("foo", "2.0.0-next.6", &[]),
            package("foo", "2.1.0-next.1", &[]),
        ],
    );
    let selected = resolve_graph(
        &[dep("https://registry.npmjs.org", "foo", "^2.0.0-next.5")],
        &[prerelease_only],
        Default::default(),
    )
    .unwrap();
    assert_eq!(
        selected.selected[0].to_string(),
        "https://registry.npmjs.org:foo@2.0.0-next.6"
    );

    let with_stable = registry(
        "https://registry.npmjs.org",
        vec![
            package("foo", "2.0.0-next.6", &[]),
            package("foo", "2.0.0", &[]),
        ],
    );
    let selected = resolve_graph(
        &[dep("https://registry.npmjs.org", "foo", "^2.0.0-next.5")],
        &[with_stable],
        Default::default(),
    )
    .unwrap();
    assert_eq!(
        selected.selected[0].to_string(),
        "https://registry.npmjs.org:foo@2.0.0"
    );
}

#[test]
fn stable_ranges_do_not_select_prerelease_candidates() {
    let m = registry(
        "https://registry.npmjs.org",
        vec![package("foo", "2.0.0-rc.24", &[])],
    );
    let error = resolve_graph(
        &[dep("https://registry.npmjs.org", "foo", "*")],
        &[m],
        Default::default(),
    )
    .unwrap_err();
    assert!(matches!(error, ResolveError::MissingCandidate { .. }));
}

#[test]
fn npm_or_ranges_select_the_highest_matching_alternative() {
    let m = registry(
        "https://registry.npmjs.org",
        vec![
            package("foo", "2.4.1", &[]),
            package("foo", "2.9.0", &[]),
            package("foo", "3.1.0", &[]),
            package("foo", "4.0.0", &[]),
        ],
    );
    let selected = resolve_graph(
        &[dep("https://registry.npmjs.org", "foo", "^2.4.1 || ^3.0.0")],
        &[m],
        Default::default(),
    )
    .unwrap();
    assert_eq!(
        selected.selected[0].to_string(),
        "https://registry.npmjs.org:foo@3.1.0"
    );
}

#[test]
fn malformed_or_ranges_are_rejected() {
    for requirement in ["|| ^1.0.0", "^1.0.0 ||", "^1.0.0 || || ^2.0.0"] {
        assert!(matches!(
            requirement.parse::<Requirement>(),
            Err(ResolveError::UnsupportedRange(_))
        ));
    }
}

#[test]
fn a_clause_that_is_not_a_range_is_ignored_when_another_clause_is_one() {
    // @tailwindcss/typography and eslint-plugin-import publish these.
    let requirement = req(">=3.0.0 || insiders || >=4.0.0-alpha.20");
    assert!(requirement.matches(&"3.4.0".parse().unwrap()));
    assert!(!requirement.matches(&"2.9.0".parse().unwrap()));
    assert!(requirement.dist_tag().is_none());
    assert!("insiders || nightly".parse::<Requirement>().is_err());

    for range in ["~> 1.4.0", "~>1.4.0"] {
        assert!(req(range).matches(&"1.4.9".parse().unwrap()));
        assert!(!req(range).matches(&"1.5.0".parse().unwrap()));
    }
    assert!(req("^ 12.6.1").matches(&"12.9.0".parse().unwrap()));

    let hyphen = req("2.x - 4.x");
    for (version, expected) in [
        ("1.9.9", false),
        ("2.0.0", true),
        ("4.19.1", true),
        ("5.0.0", false),
    ] {
        assert_eq!(hyphen.matches(&version.parse().unwrap()), expected);
    }
}

#[test]
fn npm_wildcard_and_hyphen_ranges_match_bounds() {
    let any: Requirement = "x".parse().unwrap();
    assert!(any.matches(&"1.2.3".parse().unwrap()));
    assert!(!any.matches(&"1.2.3-beta.1".parse().unwrap()));

    let hyphen: Requirement = "1.2.0 - 2.0.0".parse().unwrap();
    assert!(!hyphen.matches(&"1.1.9".parse().unwrap()));
    assert!(hyphen.matches(&"1.2.0".parse().unwrap()));
    assert!(hyphen.matches(&"2.0.0".parse().unwrap()));
    assert!(!hyphen.matches(&"2.0.1".parse().unwrap()));
}

#[test]
fn npm_x_ranges_match_major_minor_and_all_wildcards() {
    for (range, yes, no) in [
        ("1.x", "1.9.0", "2.0.0"),
        ("1.2.*", "1.2.9", "1.3.0"),
        ("*.*", "9.0.0", "1.0.0-beta.1"),
    ] {
        let requirement: Requirement = range.parse().unwrap();
        assert!(requirement.matches(&yes.parse().unwrap()), "{range}");
        assert!(!requirement.matches(&no.parse().unwrap()), "{range}");
    }
}

#[test]
fn exact_and_caret_are_deterministic() {
    let m = registry(
        "https://registry.npmjs.org",
        vec![
            package("foo", "1.1.0", &[]),
            package("foo", "1.9.0", &[]),
            package("foo", "2.0.0", &[]),
        ],
    );
    let r = resolve_graph(
        &[dep("https://registry.npmjs.org", "foo", "^1.0.0")],
        &[m],
        Default::default(),
    )
    .unwrap();
    assert_eq!(
        r.selected[0].to_string(),
        "https://registry.npmjs.org:foo@1.9.0"
    );
}

#[test]
fn npm_comparison_intersections_support_spaced_and_compact_operators() {
    for text in [">= 2.1.2 < 3", ">=2.1.2 <3"] {
        let requirement: Requirement = text.parse().unwrap();
        assert!(!requirement.matches(&"2.1.1".parse().unwrap()), "{text}");
        assert!(requirement.matches(&"2.1.2".parse().unwrap()), "{text}");
        assert!(requirement.matches(&"2.9.9".parse().unwrap()), "{text}");
        assert!(!requirement.matches(&"3.0.0".parse().unwrap()), "{text}");
        assert!(
            !requirement.matches(&"2.2.0-beta.1".parse().unwrap()),
            "{text}"
        );
    }
}

#[test]
fn partial_comparison_bounds_follow_npm_x_range_semantics() {
    for (text, matching, rejected) in [
        (">2", "3.0.0", "2.9.9"),
        ("<=2", "2.9.9", "3.0.0"),
        (">2.1", "2.2.0", "2.1.99"),
        ("<=2.1", "2.1.99", "2.2.0"),
    ] {
        let requirement: Requirement = text.parse().unwrap();
        assert!(requirement.matches(&matching.parse().unwrap()), "{text}");
        assert!(!requirement.matches(&rejected.parse().unwrap()), "{text}");
    }

    for text in ["<3 3.0.0-beta.1", "<=2 3.0.0-beta.1"] {
        let requirement: Requirement = text.parse().unwrap();
        assert!(
            !requirement.matches(&"3.0.0-beta.1".parse().unwrap()),
            "{text} must preserve npm's -0 partial upper bound"
        );
    }
}

#[test]
fn partial_range_intersection_allows_explicit_matching_prerelease() {
    let below_major_floor: Requirement = "2 2.0.0-beta.1".parse().unwrap();
    assert!(!below_major_floor.matches(&"2.0.0-beta.1".parse().unwrap()));

    let major: Requirement = "2 2.1.0-beta.1".parse().unwrap();
    assert!(major.matches(&"2.1.0-beta.1".parse().unwrap()));
    assert!(!major.matches(&"2.1.0-beta.2".parse().unwrap()));

    let below_minor_floor: Requirement = "2.1 2.1.0-beta.1".parse().unwrap();
    assert!(!below_minor_floor.matches(&"2.1.0-beta.1".parse().unwrap()));

    let minor: Requirement = "2.1 2.1.1-beta.1".parse().unwrap();
    assert!(minor.matches(&"2.1.1-beta.1".parse().unwrap()));
    assert!(!minor.matches(&"2.1.2-beta.1".parse().unwrap()));
}

#[test]
fn bare_major_range_selects_highest_matching_major() {
    let requirement = req("2");
    assert!(!requirement.matches(&"2.0.0-beta.1".parse().unwrap()));
    assert!(requirement.matches(&"2.0.0".parse().unwrap()));
    assert!(requirement.matches(&"2.9.9".parse().unwrap()));
    assert!(!requirement.matches(&"3.0.0".parse().unwrap()));
}

#[test]
fn bare_minor_range_selects_highest_matching_minor() {
    let requirement = req("2.1");
    assert!(!requirement.matches(&"2.1.0-beta.1".parse().unwrap()));
    assert!(requirement.matches(&"2.1.0".parse().unwrap()));
    assert!(requirement.matches(&"2.1.9".parse().unwrap()));
    assert!(!requirement.matches(&"2.2.0".parse().unwrap()));
}

#[test]
fn partial_tilde_ranges_follow_npm_semantics() {
    for text in ["~2", "~ 2"] {
        let requirement: Requirement = text.parse().unwrap();
        assert!(
            !requirement.matches(&"2.0.0-beta.1".parse().unwrap()),
            "{text}"
        );
        assert!(requirement.matches(&"2.0.0".parse().unwrap()), "{text}");
        assert!(requirement.matches(&"2.9.9".parse().unwrap()), "{text}");
        assert!(!requirement.matches(&"3.0.0".parse().unwrap()), "{text}");
    }

    for text in ["~2.1", "~ 2.1"] {
        let requirement: Requirement = text.parse().unwrap();
        assert!(
            !requirement.matches(&"2.1.0-beta.1".parse().unwrap()),
            "{text}"
        );
        assert!(requirement.matches(&"2.1.0".parse().unwrap()), "{text}");
        assert!(requirement.matches(&"2.1.99".parse().unwrap()), "{text}");
        assert!(!requirement.matches(&"2.2.0".parse().unwrap()), "{text}");
    }

    let explicit_prerelease: Requirement = "~2 2.1.0-beta.1".parse().unwrap();
    assert!(explicit_prerelease.matches(&"2.1.0-beta.1".parse().unwrap()));
    assert!(!explicit_prerelease.matches(&"2.1.0-beta.2".parse().unwrap()));
}

#[test]
fn partial_ranges_reject_noncanonical_components() {
    for requirement in ["02", "2.01", "2.", ".2", "2.1.0.0"] {
        assert!(matches!(
            requirement.parse::<Requirement>(),
            Err(ResolveError::UnsupportedRange(_))
        ));
    }
}

#[test]
fn major_only_caret_range_selects_highest_matching_major() {
    let m = registry(
        "https://registry.npmjs.org",
        vec![
            package("foo", "3.0.0", &[]),
            package("foo", "3.9.0", &[]),
            package("foo", "4.0.0", &[]),
        ],
    );

    let r = resolve_graph(
        &[dep("https://registry.npmjs.org", "foo", "^3")],
        &[m],
        Default::default(),
    )
    .unwrap();

    assert_eq!(
        r.selected[0].to_string(),
        "https://registry.npmjs.org:foo@3.9.0"
    );
}

#[test]
fn zero_major_only_caret_range_uses_next_major_as_upper_bound() {
    let m = registry(
        "https://registry.npmjs.org",
        vec![
            package("foo", "0.0.1", &[]),
            package("foo", "0.9.0", &[]),
            package("foo", "1.0.0", &[]),
        ],
    );

    let r = resolve_graph(
        &[dep("https://registry.npmjs.org", "foo", "^0")],
        &[m],
        Default::default(),
    )
    .unwrap();

    assert_eq!(
        r.selected[0].to_string(),
        "https://registry.npmjs.org:foo@0.9.0"
    );
}

#[test]
fn resolves_peer_requirements_from_root_providers_without_installing_peer_as_root() {
    let mut plugin = package("plugin", "1.0.0", &[]);
    plugin.peer_dependencies = BTreeMap::from([("react".parse().unwrap(), req("^18.0.0"))]);
    let metadata = registry(
        "https://registry.npmjs.org",
        vec![plugin, package("react", "18.2.0", &[])],
    );
    let result = resolve_graph(
        &[
            dep("https://registry.npmjs.org", "plugin", "1.0.0"),
            dep("https://registry.npmjs.org", "react", "^18.0.0"),
        ],
        &[metadata],
        Default::default(),
    )
    .unwrap();
    assert_eq!(result.roots.len(), 2);
    assert_eq!(result.selected.len(), 2);
    let plugin_id = RegistryPackageId::new(
        "https://registry.npmjs.org".parse().unwrap(),
        "plugin".parse().unwrap(),
        "1.0.0".parse().unwrap(),
    );
    let expected_context = tapid_core::PeerContext::default()
        .with("react".parse().unwrap(), "18.2.0".parse().unwrap());
    assert_eq!(
        result.peer_contexts.get(&plugin_id),
        Some(&expected_context)
    );

    assert!(result.automatic_peers.is_empty());
}

#[test]
fn local_alias_peers_use_the_actual_targets_private_registry() {
    let public = "https://registry.npmjs.org";
    let private = "https://packages.example";
    for optional in [false, true] {
        for requirement in ["^1", "npm:@actual/host@^1", "npm:@actual/other@^1", "^2"] {
            let mut plugin = package("plugin", "1.0.0", &[]);
            let peer: PackageName = "host".parse().unwrap();
            plugin
                .peer_dependencies
                .insert(peer.clone(), req(requirement));
            if optional {
                plugin.optional_peer_dependencies.insert(peer.clone());
            }
            let result = resolve_graph_with_routing(
                &[
                    dep(public, "plugin", "1"),
                    dep(private, "host", "npm:@actual/host@^1"),
                ],
                &[
                    registry(public, vec![plugin]),
                    registry(private, vec![package("@actual/host", "1.2.0", &[])]),
                ],
                Default::default(),
                |_, name| {
                    Ok(if name.as_str().starts_with("@actual/") {
                        private
                    } else {
                        public
                    }
                    .parse()
                    .unwrap())
                },
            );
            if requirement == "^2" || requirement.contains("other") {
                assert!(
                    matches!(result, Err(ResolveError::PeerDependency { .. })),
                    "{optional}: {requirement}"
                );
            } else {
                let result = result.unwrap();
                let plugin_id = RegistryPackageId::new(
                    public.parse().unwrap(),
                    "plugin".parse().unwrap(),
                    "1.0.0".parse().unwrap(),
                );
                assert_eq!(
                    result.peer_contexts[&plugin_id],
                    PeerContext::default().with(peer, "1.2.0".parse().unwrap())
                );
            }
        }
    }
}

#[test]
fn alias_peer_lookup_preserves_npm_jsr_isolation() {
    let public = "https://registry.npmjs.org";
    let private = "https://packages.example";
    let jsr = "https://jsr.io";
    for (plugin_origin, host_origin, host_name, host_requirement) in [
        (jsr, private, "@actual/host", "npm:@actual/host@^1"),
        (public, jsr, "@s/host", "^1"),
    ] {
        for optional in [false, true] {
            let mut plugin = package("@s/plugin", "1.0.0", &[]);
            let peer: PackageName = "@s/host".parse().unwrap();
            plugin.peer_dependencies.insert(peer.clone(), req("^1"));
            if optional {
                plugin.optional_peer_dependencies.insert(peer);
            }
            let result = resolve_graph_with_routing(
                &[
                    dep(plugin_origin, "@s/plugin", "1"),
                    dep(host_origin, "@s/host", host_requirement),
                ],
                &[
                    registry(plugin_origin, vec![plugin]),
                    registry(host_origin, vec![package(host_name, "1.2.0", &[])]),
                ],
                Default::default(),
                |parent, name| {
                    Ok(if parent.as_str() == jsr {
                        jsr
                    } else if name.as_str().starts_with("@actual/") {
                        private
                    } else {
                        public
                    }
                    .parse()
                    .unwrap())
                },
            );
            if optional {
                let result = result.unwrap();
                let plugin_id = RegistryPackageId::new(
                    plugin_origin.parse().unwrap(),
                    "@s/plugin".parse().unwrap(),
                    "1.0.0".parse().unwrap(),
                );
                assert_eq!(result.peer_contexts[&plugin_id], PeerContext::default());
            } else {
                assert!(matches!(result, Err(ResolveError::PeerDependency { .. })));
            }
        }
    }
}

#[test]
fn optional_peer_dependency_allows_missing_direct_provider() {
    let mut plugin = package("plugin", "1.0.0", &[]);
    let peer: PackageName = "host".parse().unwrap();
    plugin.peer_dependencies = BTreeMap::from([(peer.clone(), req("^2.0.0"))]);
    plugin.optional_peer_dependencies = BTreeSet::from([peer]);
    let metadata = registry("https://registry.npmjs.org", vec![plugin]);
    let result = resolve_graph(
        &[dep("https://registry.npmjs.org", "plugin", "1.0.0")],
        &[metadata],
        Default::default(),
    )
    .unwrap();
    let plugin_id = RegistryPackageId::new(
        "https://registry.npmjs.org".parse().unwrap(),
        "plugin".parse().unwrap(),
        "1.0.0".parse().unwrap(),
    );
    assert_eq!(
        result.peer_contexts.get(&plugin_id),
        Some(&PeerContext::default())
    );
}

#[test]
fn optional_peer_dependency_binds_a_compatible_direct_provider() {
    let mut plugin = package("plugin", "1.0.0", &[]);
    let peer: PackageName = "host".parse().unwrap();
    plugin.peer_dependencies = BTreeMap::from([(peer.clone(), req("^2.0.0"))]);
    plugin.optional_peer_dependencies = BTreeSet::from([peer]);
    let metadata = registry(
        "https://registry.npmjs.org",
        vec![plugin, package("host", "2.4.0", &[])],
    );
    let result = resolve_graph(
        &[
            dep("https://registry.npmjs.org", "plugin", "1.0.0"),
            dep("https://registry.npmjs.org", "host", "^2.0.0"),
        ],
        &[metadata],
        Default::default(),
    )
    .unwrap();
    let plugin_id = RegistryPackageId::new(
        "https://registry.npmjs.org".parse().unwrap(),
        "plugin".parse().unwrap(),
        "1.0.0".parse().unwrap(),
    );
    let expected_context =
        PeerContext::default().with("host".parse().unwrap(), "2.4.0".parse().unwrap());
    assert_eq!(
        result.peer_contexts.get(&plugin_id),
        Some(&expected_context)
    );
}

#[test]
fn optional_peer_dependency_rejects_an_incompatible_direct_provider() {
    let mut plugin = package("plugin", "1.0.0", &[]);
    let peer: PackageName = "host".parse().unwrap();
    plugin.peer_dependencies = BTreeMap::from([(peer.clone(), req("^2.0.0"))]);
    plugin.optional_peer_dependencies = BTreeSet::from([peer]);
    let metadata = registry(
        "https://registry.npmjs.org",
        vec![plugin, package("host", "3.0.0", &[])],
    );
    let error = resolve_graph(
        &[
            dep("https://registry.npmjs.org", "plugin", "1.0.0"),
            dep("https://registry.npmjs.org", "host", "3.0.0"),
        ],
        &[metadata],
        Default::default(),
    )
    .unwrap_err();
    assert!(matches!(error, ResolveError::PeerDependency { .. }));
}

#[test]
fn preserves_peer_requirements_separately_from_ordinary_dependencies() {
    let peer: PackageVersionMetadata = PackageVersionMetadata {
        dist_tags: BTreeSet::new(),
        name: "plugin".parse().unwrap(),
        version: "1.0.0".parse().unwrap(),
        dependencies: BTreeMap::from([("runtime".parse().unwrap(), req("^1.0.0"))]),
        peer_dependencies: BTreeMap::from([("react".parse().unwrap(), req("^18.0.0"))]),
        optional_peer_dependencies: BTreeSet::new(),
    };

    assert!(peer.dependencies.contains_key(&"runtime".parse().unwrap()));
    assert!(!peer.dependencies.contains_key(&"react".parse().unwrap()));
    assert_eq!(
        peer.peer_dependencies[&"react".parse().unwrap()].raw,
        "^18.0.0"
    );
}

#[test]
fn available_versions_use_semver_order_before_rendering() {
    let first = PackageVersionMetadata {
        dist_tags: BTreeSet::new(),
        name: "pkg".parse().unwrap(),
        version: "10.0.0".parse().unwrap(),
        dependencies: BTreeMap::new(),
        peer_dependencies: BTreeMap::new(),
        optional_peer_dependencies: BTreeSet::new(),
    };
    let second = PackageVersionMetadata {
        dist_tags: BTreeSet::new(),
        name: "pkg".parse().unwrap(),
        version: "2.0.0".parse().unwrap(),
        dependencies: BTreeMap::new(),
        peer_dependencies: BTreeMap::new(),
        optional_peer_dependencies: BTreeSet::new(),
    };

    assert_eq!(available(&[&first, &second]), vec!["2.0.0", "10.0.0"]);
}

#[test]
fn missing_metadata_is_reported_as_a_sorted_frontier() {
    let registry: PackageSource = "https://registry.npmjs.org".parse().unwrap();
    let app: PackageName = "app".parse().unwrap();
    let metadata = RegistryMetadata::normalize(
        registry.clone(),
        vec![PackageVersionMetadata {
            dist_tags: BTreeSet::new(),
            name: app.clone(),
            version: "1.0.0".parse().unwrap(),
            dependencies: BTreeMap::from([
                ("z-child".parse().unwrap(), req("1.0.0")),
                ("a-child".parse().unwrap(), req("1.0.0")),
            ]),
            peer_dependencies: BTreeMap::new(),
            optional_peer_dependencies: BTreeSet::new(),
        }],
    )
    .unwrap();

    let error = resolve_graph(
        &[Dependency::new(registry, app, req("1.0.0"))],
        &[metadata],
        ResolutionOptions::default(),
    )
    .unwrap_err();

    assert_eq!(
        error,
        ResolveError::MissingMetadata {
            packages: vec![
                (
                    "https://registry.npmjs.org".to_owned(),
                    "a-child".to_owned()
                ),
                (
                    "https://registry.npmjs.org".to_owned(),
                    "z-child".to_owned()
                ),
            ],
        }
    );
}

#[test]
fn major_only_caret_range_rejects_leading_zeroes() {
    assert!(matches!(
        "^03".parse::<Requirement>(),
        Err(ResolveError::UnsupportedRange(_))
    ));
}

#[test]
fn npm_and_jsr_registries_remain_distinct() {
    let npm = registry(
        "https://registry.npmjs.org",
        vec![package("foo", "1.0.0", &[])],
    );
    let jsr = registry("https://jsr.io", vec![package("foo", "1.0.0", &[])]);
    let result = resolve_graph(
        &[
            dep("https://registry.npmjs.org", "foo", "1.0.0"),
            dep("https://jsr.io", "foo", "1.0.0"),
        ],
        &[npm, jsr],
        Default::default(),
    )
    .unwrap();
    assert_eq!(result.selected[0].registry.to_string(), "https://jsr.io");
    assert_eq!(
        result.selected[1].registry.to_string(),
        "https://registry.npmjs.org"
    );
}

#[test]
fn shuffled_metadata_normalizes_and_tilde_is_supported() {
    let m = registry(
        "https://registry.npmjs.org",
        vec![
            package("foo", "1.2.1", &[]),
            package("foo", "1.2.9", &[]),
            package("foo", "1.3.0", &[]),
        ],
    );
    let result = resolve_graph(
        &[dep("https://registry.npmjs.org", "foo", "~1.2.0")],
        &[m],
        Default::default(),
    )
    .unwrap();
    assert_eq!(result.selected[0].version.to_string(), "1.2.9");
}

#[test]
fn transitive_dependencies_and_cycles_are_finite_and_sorted() {
    let m = registry(
        "https://jsr.io",
        vec![
            package("a", "1.0.0", &[("b", "1.0.0")]),
            package("b", "1.0.0", &[("a", "1.0.0")]),
        ],
    );
    let result = resolve_graph(
        &[dep("https://jsr.io", "a", "1.0.0")],
        &[m],
        Default::default(),
    )
    .unwrap();
    assert_eq!(
        result
            .selected
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        vec!["https://jsr.io:a@1.0.0", "https://jsr.io:b@1.0.0"]
    );
}

#[test]
fn different_parents_can_select_different_versions_of_one_dependency() {
    let m = registry(
        "https://registry.npmjs.org",
        vec![
            package("a", "1.0.0", &[("debug", "^3.0.0")]),
            package("b", "1.0.0", &[("debug", "^4.0.0")]),
            package("debug", "3.2.7", &[]),
            package("debug", "4.3.7", &[]),
        ],
    );

    let result = resolve_graph(
        &[
            dep("https://registry.npmjs.org", "a", "*"),
            dep("https://registry.npmjs.org", "b", "*"),
        ],
        &[m],
        Default::default(),
    )
    .unwrap();

    assert_eq!(
        result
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
fn incompatible_constraints_are_structured_and_deterministic() {
    let m = registry(
        "https://registry.npmjs.org",
        vec![package("foo", "1.0.0", &[]), package("foo", "2.0.0", &[])],
    );
    let result = resolve_graph(
        &[
            dep("https://registry.npmjs.org", "foo", "^1.0.0"),
            dep("https://registry.npmjs.org", "foo", "^2.0.0"),
        ],
        &[m],
        Default::default(),
    );
    let Err(ResolveError::Conflict {
        requirements,
        origin,
        ..
    }) = result
    else {
        panic!("expected root conflict")
    };
    assert_eq!(requirements, vec!["^1.0.0", "^2.0.0"]);
    assert_eq!(origin.name.as_str(), "foo");
    assert!(origin.package.is_none());
}

#[test]
fn npm_zero_major_caret_bounds_are_respected() {
    let m = registry(
        "https://registry.npmjs.org",
        vec![
            package("foo", "0.2.3", &[]),
            package("foo", "0.2.9", &[]),
            package("foo", "0.3.0", &[]),
        ],
    );
    let result = resolve_graph(
        &[dep("https://registry.npmjs.org", "foo", "^0.2.3")],
        &[m],
        Default::default(),
    )
    .unwrap();
    assert_eq!(result.selected[0].version.to_string(), "0.2.9");
}

#[test]
fn caret_ranges_at_integer_bounds_fail_closed_without_panicking() {
    let max = u64::MAX;
    let m = registry(
        "https://registry.npmjs.org",
        vec![package("foo", &format!("{max}.0.0"), &[])],
    );
    let result = resolve_graph(
        &[dep(
            "https://registry.npmjs.org",
            "foo",
            &format!("^{max}.0.0"),
        )],
        &[m],
        Default::default(),
    )
    .unwrap();
    assert_eq!(result.selected[0].version.to_string(), format!("{max}.0.0"));
}

#[test]
fn zero_major_caret_ranges_at_integer_bounds_fail_closed_without_panicking() {
    let max = u64::MAX;
    for (version, requirement) in [
        (format!("0.{max}.0"), format!("^0.{max}.0")),
        (format!("0.0.{max}"), format!("^0.0.{max}")),
    ] {
        let m = registry(
            "https://registry.npmjs.org",
            vec![
                package("foo", &version, &[]),
                package(
                    "foo",
                    if requirement.starts_with("^0.") && requirement.contains(&format!(".{max}.")) {
                        "1.0.0"
                    } else {
                        "0.1.0"
                    },
                    &[],
                ),
            ],
        );
        let result = resolve_graph(
            &[dep("https://registry.npmjs.org", "foo", &requirement)],
            &[m],
            Default::default(),
        )
        .unwrap();
        assert_eq!(result.selected[0].version.to_string(), version);
    }
}

#[test]
fn unsupported_ranges_and_modes_fail_closed() {
    assert!(matches!(
        "!=1.0.0".parse::<Requirement>(),
        Err(ResolveError::UnsupportedRange(_))
    ));
    assert!(matches!(
        resolve_graph(
            &[],
            &[],
            ResolutionOptions {
                offline: true,
                frozen: false
            }
        ),
        Err(ResolveError::UnsupportedMode(_))
    ));
    assert!(matches!(
        resolve_graph(
            &[],
            &[],
            ResolutionOptions {
                offline: false,
                frozen: true
            }
        ),
        Err(ResolveError::UnsupportedMode(_))
    ));
}

#[test]
fn locked_preferences_preserve_transitives_but_never_override_ranges_or_origins() {
    let registry: PackageSource = "https://registry.npmjs.org".parse().unwrap();
    let other: PackageSource = "https://other.example".parse().unwrap();
    let package = |name: &str, version: &str, dependencies| PackageVersionMetadata {
        dist_tags: BTreeSet::new(),
        name: name.parse().unwrap(),
        version: version.parse().unwrap(),
        dependencies,
        peer_dependencies: BTreeMap::new(),
        optional_peer_dependencies: BTreeSet::new(),
    };
    let metadata = RegistryMetadata::normalize(
        registry.clone(),
        vec![
            package(
                "root",
                "1.0.0",
                BTreeMap::from([("child".parse().unwrap(), req("*"))]),
            ),
            package(
                "root",
                "2.0.0",
                BTreeMap::from([("child".parse().unwrap(), req("^2"))]),
            ),
            package("child", "1.0.0", BTreeMap::new()),
            package("child", "2.0.0", BTreeMap::new()),
        ],
    )
    .unwrap();
    let preferred = ResolutionPreferences {
        refresh_roots: BTreeSet::new(),
        versions: BTreeSet::from([
            (
                registry.clone(),
                "root".parse().unwrap(),
                "1.0.0".parse().unwrap(),
            ),
            (
                registry.clone(),
                "child".parse().unwrap(),
                "1.0.0".parse().unwrap(),
            ),
            (other, "child".parse().unwrap(), "2.0.0".parse().unwrap()),
        ]),
        roots: BTreeMap::new(),
        ..ResolutionPreferences::default()
    };
    for (range, expected) in [("*", "1.0.0"), ("^2", "2.0.0")] {
        let resolution = resolve_graph_with_preferences(
            &[Dependency::new(
                registry.clone(),
                "root".parse().unwrap(),
                req(range),
            )],
            std::slice::from_ref(&metadata),
            ResolutionOptions::default(),
            |parent, _| Ok(parent.clone()),
            &preferred,
        )
        .unwrap();
        assert_eq!(resolution.selected.len(), 2);
        assert!(
            resolution
                .selected
                .iter()
                .all(|id| id.version.to_string() == expected)
        );
    }
}

#[test]
fn root_preferences_do_not_cross_alias_target_changes() {
    let origin: PackageSource = "https://registry.npmjs.org".parse().unwrap();
    let metadata = registry(
        origin.as_str(),
        vec![package("bar", "1.0.0", &[]), package("bar", "2.0.0", &[])],
    );
    let preferred = ResolutionPreferences {
        refresh_roots: BTreeSet::new(),
        versions: BTreeSet::new(),
        roots: BTreeMap::from([(
            (
                origin.clone(),
                "foo".parse().unwrap(),
                "foo".parse().unwrap(),
            ),
            "1.0.0".parse().unwrap(),
        )]),
        ..ResolutionPreferences::default()
    };

    let resolution = resolve_graph_with_preferences(
        &[Dependency::new(
            origin.clone(),
            "foo".parse().unwrap(),
            req("npm:bar@*"),
        )],
        &[metadata],
        ResolutionOptions::default(),
        |parent, _| Ok(parent.clone()),
        &preferred,
    )
    .unwrap();

    assert_eq!(resolution.roots[0].name.as_str(), "bar");
    assert_eq!(resolution.roots[0].version.to_string(), "2.0.0");
}

#[test]
fn dist_tags_parse_without_matching_unrelated_versions() {
    for spec in ["latest", "next", "beta-2", "npm:pkg@next"] {
        let requirement = req(spec);
        assert!(!requirement.matches(&"1.0.0".parse().unwrap()), "{spec}");
    }
}

#[test]
fn dist_tags_select_exact_targets_and_fail_when_missing() {
    let origin = "https://registry.npmjs.org";
    let mut stable = package("pkg", "1.0.0", &[]);
    stable.dist_tags.insert("latest".into());
    let mut next = package("pkg", "2.0.0-beta.1", &[]);
    next.dist_tags.insert("next".into());
    let metadata = registry(origin, vec![stable, next, package("pkg", "9.0.0", &[])]);
    for (spec, expected) in [("latest", "1.0.0"), ("npm:pkg@next", "2.0.0-beta.1")] {
        let result = resolve_graph(
            &[dep(origin, "pkg", spec)],
            std::slice::from_ref(&metadata),
            Default::default(),
        )
        .unwrap();
        assert_eq!(result.roots[0].version.to_string(), expected);
    }
    assert!(matches!(
        resolve_graph(
            &[dep(origin, "pkg", "missing")],
            &[metadata],
            Default::default()
        ),
        Err(ResolveError::MissingCandidate { .. })
    ));
}

#[test]
fn dist_tags_reject_ambiguous_targets_in_normalized_metadata() {
    let mut first = package("pkg", "1.0.0", &[]);
    first.dist_tags.insert("latest".into());
    let mut second = package("pkg", "2.0.0", &[]);
    second.dist_tags.insert("latest".into());
    assert!(matches!(
        RegistryMetadata::normalize(
            "https://registry.npmjs.org".parse().unwrap(),
            vec![first, second]
        ),
        Err(ResolveError::DuplicateMetadata { .. })
    ));
}

#[test]
fn refreshed_alias_roots_keep_same_package_transitive_preferences() {
    let origin: PackageSource = "https://registry.npmjs.org".parse().unwrap();
    let metadata = registry(
        origin.as_str(),
        vec![
            package("foo", "1.0.0", &[]),
            package("foo", "2.0.0", &[]),
            package("parent", "1.0.0", &[("child", "npm:foo@*")]),
        ],
    );
    let preferred = ResolutionPreferences {
        versions: BTreeSet::from([(
            origin.clone(),
            "foo".parse().unwrap(),
            "1.0.0".parse().unwrap(),
        )]),
        roots: BTreeMap::from([(
            (
                origin.clone(),
                "untouched".parse().unwrap(),
                "foo".parse().unwrap(),
            ),
            "1.0.0".parse().unwrap(),
        )]),
        refresh_roots: BTreeSet::from([(
            None,
            origin.clone(),
            "selected".parse().unwrap(),
            "foo".parse().unwrap(),
        )]),
        ..ResolutionPreferences::default()
    };
    for (range, expected) in [("npm:foo@*", "2.0.0"), ("npm:foo@1", "1.0.0")] {
        let resolution = resolve_graph_with_preferences(
            &[
                Dependency::new(origin.clone(), "selected".parse().unwrap(), req(range)),
                Dependency::new(
                    origin.clone(),
                    "untouched".parse().unwrap(),
                    req("npm:foo@*"),
                ),
                Dependency::new(origin.clone(), "parent".parse().unwrap(), req("1")),
            ],
            std::slice::from_ref(&metadata),
            ResolutionOptions::default(),
            |parent, _| Ok(parent.clone()),
            &preferred,
        )
        .unwrap();
        assert_eq!(
            resolution.root_bindings[&(origin.clone(), "selected".parse().unwrap())]
                .version
                .to_string(),
            expected
        );
        assert_eq!(
            resolution.root_bindings[&(origin.clone(), "untouched".parse().unwrap())]
                .version
                .to_string(),
            "1.0.0"
        );
        assert_eq!(
            resolution
                .dependencies
                .iter()
                .find(|edge| edge.dependency.as_str() == "child")
                .unwrap()
                .child
                .version
                .to_string(),
            "1.0.0"
        );
    }
}

fn npm_id(name: &str, version: &str) -> RegistryPackageId {
    RegistryPackageId::new(
        "https://registry.npmjs.org".parse().unwrap(),
        name.parse().unwrap(),
        version.parse().unwrap(),
    )
}

fn with_peers(mut value: PackageVersionMetadata, peers: &[(&str, &str)]) -> PackageVersionMetadata {
    value.peer_dependencies = peers
        .iter()
        .map(|(name, range)| (name.parse().unwrap(), req(range)))
        .collect();
    value
}

fn resolve_npm(
    roots: &[(&str, &str)],
    packages: Vec<PackageVersionMetadata>,
) -> Result<Resolution, ResolveError> {
    let roots: Vec<_> = roots
        .iter()
        .map(|(name, range)| dep("https://registry.npmjs.org", name, range))
        .collect();
    resolve_graph(
        &roots,
        &[registry("https://registry.npmjs.org", packages)],
        Default::default(),
    )
}

fn has_edge(result: &Resolution, parent: &RegistryPackageId, child: &RegistryPackageId) -> bool {
    result
        .dependencies
        .iter()
        .any(|edge| &edge.parent == parent && &edge.child == child)
}

#[test]
fn peers_bind_to_the_sibling_provider_the_parent_depends_on() {
    // framework depends on both react and plugin; plugin peers on react.
    let result = resolve_npm(
        &[("framework", "1.0.0")],
        vec![
            package(
                "framework",
                "1.0.0",
                &[("react", "^18"), ("plugin", "1.0.0")],
            ),
            with_peers(package("plugin", "1.0.0", &[]), &[("react", "^18.0.0")]),
            package("react", "18.2.0", &[]),
        ],
    )
    .unwrap();

    let (plugin, react) = (npm_id("plugin", "1.0.0"), npm_id("react", "18.2.0"));
    assert_eq!(
        result.peer_contexts[&plugin],
        PeerContext::default().with("react".parse().unwrap(), "18.2.0".parse().unwrap())
    );
    assert!(
        has_edge(&result, &plugin, &react),
        "peer provider is linked"
    );
    assert_eq!(result.roots.len(), 1, "the peer does not become a root");
}

#[test]
fn peers_bind_to_the_requiring_packages_own_ancestor() {
    // core depends on helper, and helper peers on core (@babel/core shape).
    let result = resolve_npm(
        &[("app", "1.0.0")],
        vec![
            package("app", "1.0.0", &[("core", "^7")]),
            package("core", "7.1.0", &[("helper", "^7")]),
            with_peers(package("helper", "7.2.0", &[]), &[("core", "^7.0.0")]),
        ],
    )
    .unwrap();

    let (core, helper) = (npm_id("core", "7.1.0"), npm_id("helper", "7.2.0"));
    assert_eq!(
        result.peer_contexts[&helper],
        PeerContext::default().with("core".parse().unwrap(), "7.1.0".parse().unwrap())
    );
    assert!(has_edge(&result, &helper, &core));
}

#[test]
fn root_providers_keep_precedence_over_nearby_providers() {
    let result = resolve_npm(
        &[("framework", "1.0.0"), ("react", "18.3.0")],
        vec![
            package(
                "framework",
                "1.0.0",
                &[("react", "^18.0.0"), ("plugin", "1.0.0")],
            ),
            with_peers(package("plugin", "1.0.0", &[]), &[("react", "^18.0.0")]),
            package("react", "18.2.0", &[]),
            package("react", "18.3.0", &[]),
        ],
    )
    .unwrap();

    assert_eq!(
        result.peer_contexts[&npm_id("plugin", "1.0.0")],
        PeerContext::default().with("react".parse().unwrap(), "18.3.0".parse().unwrap())
    );
}

#[test]
fn a_nearby_peer_provider_outside_the_declared_range_is_used_and_reported() {
    // `framework` ships both, so npm warns and installs what its author chose.
    let result = resolve_npm(
        &[("framework", "1.0.0")],
        vec![
            package(
                "framework",
                "1.0.0",
                &[("react", "^17"), ("plugin", "1.0.0")],
            ),
            with_peers(package("plugin", "1.0.0", &[]), &[("react", "^18.0.0")]),
            package("react", "17.0.2", &[]),
        ],
    )
    .unwrap();

    assert_eq!(
        result.peer_conflicts,
        [PeerConflict {
            package: npm_id("plugin", "1.0.0"),
            peer: "react".parse().unwrap(),
            requirement: "^18.0.0".into(),
            provider: npm_id("react", "17.0.2"),
        }]
    );
    assert!(has_edge(
        &result,
        &npm_id("plugin", "1.0.0"),
        &npm_id("react", "17.0.2")
    ));
}

#[test]
fn a_direct_dependency_moves_within_its_range_to_satisfy_a_peer() {
    let result = resolve_npm(
        &[("react", "^18 || ^19"), ("wrapper", "1.0.0")],
        vec![
            package("wrapper", "1.0.0", &[("plugin", "1.0.0")]),
            with_peers(package("plugin", "1.0.0", &[]), &[("react", "^18.0.0")]),
            package("react", "18.2.0", &[]),
            package("react", "19.0.0", &[]),
        ],
    )
    .unwrap();
    assert!(result.selected.contains(&npm_id("react", "18.2.0")));
    assert!(!result.selected.contains(&npm_id("react", "19.0.0")));
    assert!(result.peer_conflicts.is_empty());
}

#[test]
fn an_indirect_dependency_gets_its_own_peer_version_when_the_project_uses_another() {
    let result = resolve_npm(
        &[("zod", "^4"), ("tool", "1.0.0")],
        vec![
            package("tool", "1.0.0", &[("schema", "1.0.0")]),
            with_peers(package("schema", "1.0.0", &[]), &[("zod", "^3")]),
            package("zod", "3.25.0", &[]),
            package("zod", "4.0.0", &[]),
        ],
    )
    .unwrap();
    assert!(result.peer_conflicts.is_empty());
    assert!(has_edge(
        &result,
        &npm_id("schema", "1.0.0"),
        &npm_id("zod", "3.25.0")
    ));
    assert!(result.selected.contains(&npm_id("zod", "4.0.0")));
}

#[test]
fn a_direct_dependency_that_rejects_the_projects_own_peer_version_is_an_error() {
    let error = resolve_npm(
        &[("react", "^19"), ("plugin", "1.0.0")],
        vec![
            with_peers(package("plugin", "1.0.0", &[]), &[("react", "^18.0.0")]),
            package("react", "18.2.0", &[]),
            package("react", "19.0.0", &[]),
        ],
    )
    .unwrap_err();
    assert!(
        matches!(error, ResolveError::PeerDependency { .. }),
        "{error}"
    );
}

#[test]
fn an_unmatched_optional_peer_of_an_indirect_dependency_is_reported_and_left_unbound() {
    let mut lint = with_peers(package("lint", "1.0.0", &[]), &[("typescript", "^5")]);
    lint.optional_peer_dependencies = BTreeSet::from(["typescript".parse().unwrap()]);
    let result = resolve_npm(
        &[("typescript", "^7"), ("tool", "1.0.0")],
        vec![
            package("tool", "1.0.0", &[("lint", "1.0.0")]),
            lint,
            package("typescript", "5.9.0", &[]),
            package("typescript", "7.0.0", &[]),
        ],
    )
    .unwrap();
    assert_eq!(result.peer_conflicts.len(), 1);
    assert!(!result.selected.contains(&npm_id("typescript", "5.9.0")));
    assert!(!has_edge(
        &result,
        &npm_id("lint", "1.0.0"),
        &npm_id("typescript", "7.0.0")
    ));
}

#[test]
fn one_package_reached_through_parents_with_different_peer_providers_is_rejected() {
    let error = resolve_npm(
        &[("left", "1.0.0"), ("right", "1.0.0")],
        vec![
            package("left", "1.0.0", &[("react", "18.2.0"), ("plugin", "1.0.0")]),
            package(
                "right",
                "1.0.0",
                &[("react", "18.3.0"), ("plugin", "1.0.0")],
            ),
            with_peers(package("plugin", "1.0.0", &[]), &[("react", "^18.0.0")]),
            package("react", "18.2.0", &[]),
            package("react", "18.3.0", &[]),
        ],
    )
    .unwrap_err();

    assert!(
        error.to_string().contains("ambiguous peer provider"),
        "{error}"
    );
}

#[test]
fn different_peer_providers_outside_the_range_are_rejected_too() {
    let graph = |right: &str| {
        vec![
            package("left", "1.0.0", &[("react", "17.0.0"), ("plugin", "1.0.0")]),
            package("right", "1.0.0", &[("react", right), ("plugin", "1.0.0")]),
            with_peers(package("plugin", "1.0.0", &[]), &[("react", "^18.0.0")]),
            package("react", "17.0.0", &[]),
            package("react", "19.0.0", &[]),
        ]
    };
    let roots = [("left", "1.0.0"), ("right", "1.0.0")];
    let error = resolve_npm(&roots, graph("19.0.0")).unwrap_err();
    assert!(
        error.to_string().contains("ambiguous peer provider"),
        "{error}"
    );
    // One provider for both is shared, with a warning.
    let shared = resolve_npm(&roots, graph("17.0.0")).unwrap();
    assert_eq!(shared.peer_conflicts.len(), 1);
}

#[test]
fn a_peer_mapped_to_another_package_name_does_not_retry_forever() {
    let source = "https://registry.npmjs.org";
    let result = resolve_graph_with_targets(
        &[dep(source, "plugin", "1.0.0"), dep(source, "host", "1.0.0")],
        &[registry(
            source,
            vec![
                with_peers(package("plugin", "1.0.0", &[]), &[("host", "*")]),
                package("host", "1.0.0", &[]),
                package("other-host", "1.0.0", &[]),
            ],
        )],
        Default::default(),
        |registry, name| {
            let name = match name.as_str() {
                "host" => "other-host".parse().unwrap(),
                _ => name.clone(),
            };
            Ok((registry.clone(), name))
        },
        &ResolutionPreferences::default(),
    );
    assert!(
        matches!(result, Err(ResolveError::PeerDependency { .. })),
        "{result:?}"
    );
}

#[test]
fn an_optional_peer_with_different_providers_uses_the_newest_that_suits_it() {
    // Two versions of jest share jest-pnp-resolver, whose peer jest-resolve is optional.
    let mut resolver = with_peers(package("pnp", "1.0.0", &[]), &[("resolve", "<31")]);
    resolver
        .optional_peer_dependencies
        .insert("resolve".parse().unwrap());
    let result = resolve_npm(
        &[("left", "1.0.0"), ("right", "1.0.0"), ("next", "1.0.0")],
        vec![
            package("left", "1.0.0", &[("resolve", "29.0.0"), ("pnp", "1.0.0")]),
            package("right", "1.0.0", &[("resolve", "30.0.0"), ("pnp", "1.0.0")]),
            package("next", "1.0.0", &[("resolve", "31.0.0"), ("pnp", "1.0.0")]),
            resolver,
            package("resolve", "29.0.0", &[]),
            package("resolve", "30.0.0", &[]),
            package("resolve", "31.0.0", &[]),
        ],
    )
    .unwrap();
    assert!(has_edge(
        &result,
        &npm_id("pnp", "1.0.0"),
        &npm_id("resolve", "30.0.0")
    ));
    assert!(result.peer_conflicts.is_empty());
}

#[test]
fn a_required_peer_looks_past_parents_that_have_no_provider() {
    // The shape of firebase: `compat` depends on `feature` without declaring its
    // peer `app`, which only the shared parent of both provides.
    let graph = |app_in_middle: Option<&str>| {
        let mut compat = vec![("feature", "1.0.0")];
        compat.extend(app_in_middle.map(|version| ("app", version)));
        vec![
            package(
                "suite",
                "1.0.0",
                &[("app", "1.0.0"), ("compat", "1.0.0"), ("feature", "1.0.0")],
            ),
            package("compat", "1.0.0", &compat),
            with_peers(package("feature", "1.0.0", &[]), &[("app", "*")]),
            package("app", "1.0.0", &[]),
            package("app", "2.0.0", &[]),
        ]
    };
    let result = resolve_npm(&[("suite", "1.0.0")], graph(None)).unwrap();
    let id = |name: &str| {
        result
            .selected
            .iter()
            .find(|package| package.name.as_str() == name)
            .unwrap()
    };
    assert!(has_edge(&result, id("feature"), id("app")));
    assert_eq!(id("app").version.to_string(), "1.0.0");

    let conflict = resolve_npm(&[("suite", "1.0.0")], graph(Some("2.0.0"))).unwrap_err();
    assert!(
        conflict.to_string().contains("ambiguous peer provider"),
        "{conflict}"
    );
    // `compat` installed directly has no `app` above it, so `suite` supplies the only one.
    let root = resolve_npm(&[("compat", "1.0.0"), ("suite", "1.0.0")], graph(None)).unwrap();
    assert!(has_edge(
        &root,
        &npm_id("feature", "1.0.0"),
        &npm_id("app", "1.0.0")
    ));
    assert!(root.automatic_peers.is_empty());
}

#[test]
fn an_optional_peer_stays_unbound_when_only_a_distant_ancestor_provides_it() {
    let peer = "app".parse().unwrap();
    let mut feature = with_peers(package("feature", "1.0.0", &[]), &[("app", "^2")]);
    feature.optional_peer_dependencies.insert(peer);
    let result = resolve_npm(
        &[("suite", "1.0.0")],
        vec![
            package("suite", "1.0.0", &[("app", "1.0.0"), ("middle", "1.0.0")]),
            package("middle", "1.0.0", &[("feature", "1.0.0")]),
            feature,
            package("app", "1.0.0", &[]),
        ],
    )
    .unwrap();
    assert_eq!(result.selected.len(), 4);
}

#[test]
fn a_missing_peer_below_a_dependency_cycle_is_added() {
    let result = resolve_npm(
        &[("a", "1.0.0")],
        vec![
            package("a", "1.0.0", &[("b", "1.0.0")]),
            package("b", "1.0.0", &[("a", "1.0.0"), ("plugin", "1.0.0")]),
            with_peers(package("plugin", "1.0.0", &[]), &[("react", "*")]),
            package("react", "18.2.0", &[]),
        ],
    )
    .unwrap();
    assert_eq!(
        result.automatic_peers,
        BTreeSet::from([npm_id("react", "18.2.0")])
    );
}

#[test]
fn a_required_peer_with_no_provider_is_added_with_its_dependencies() {
    let mut graph = vec![
        package("framework", "1.0.0", &[("plugin", "1.0.0")]),
        with_peers(package("plugin", "1.0.0", &[]), &[("react", "^18.0.0")]),
    ];
    // Without its metadata the caller must fetch it, never guess.
    let missing = resolve_npm(&[("framework", "1.0.0")], graph.clone()).unwrap_err();
    assert!(
        matches!(&missing, ResolveError::MissingMetadata { packages }
            if packages == &[("https://registry.npmjs.org".into(), "react".into())]),
        "{missing:?}"
    );

    graph.extend([
        package("react", "18.2.0", &[("scheduler", "1.0.0")]),
        package("react", "19.0.0", &[]),
        with_peers(package("scheduler", "1.0.0", &[]), &[("clock", "*")]),
        package("clock", "1.0.0", &[]),
    ]);
    let result = resolve_npm(&[("framework", "1.0.0")], graph).unwrap();
    let react = npm_id("react", "18.2.0");
    assert_eq!(
        result.automatic_peers,
        BTreeSet::from([react.clone(), npm_id("clock", "1.0.0")])
    );
    assert_eq!(result.roots, [npm_id("framework", "1.0.0")]);
    assert_eq!(result.selected.len(), 5);
    assert!(has_edge(&result, &npm_id("plugin", "1.0.0"), &react));
    assert!(has_edge(
        &result,
        &npm_id("scheduler", "1.0.0"),
        &npm_id("clock", "1.0.0")
    ));
    assert_eq!(
        result.peer_contexts[&npm_id("plugin", "1.0.0")],
        tapid_core::PeerContext::default()
            .with("react".parse().unwrap(), "18.2.0".parse().unwrap())
    );
}

#[test]
fn one_added_peer_satisfies_every_package_that_requires_it() {
    let graph = |right: &str| {
        vec![
            with_peers(package("left", "1.0.0", &[]), &[("vite", "^6 || ^7")]),
            with_peers(package("right", "1.0.0", &[]), &[("vite", right)]),
            package("vite", "6.0.0", &[]),
            package("vite", "7.0.0", &[]),
        ]
    };
    let roots = [("left", "1.0.0"), ("right", "1.0.0")];
    let result = resolve_npm(&roots, graph("^6")).unwrap();
    assert_eq!(
        result.automatic_peers,
        BTreeSet::from([npm_id("vite", "6.0.0")])
    );

    // Without a version for both, each gets one that it accepts.
    let split = resolve_npm(&roots, graph("^5"));
    let mut candidates = graph("^5");
    candidates.push(package("vite", "5.0.0", &[]));
    assert!(
        matches!(&split, Err(ResolveError::MissingCandidate { name, .. }) if name == "vite"),
        "{split:?}"
    );
    let split = resolve_npm(&roots, candidates).unwrap();
    assert_eq!(
        split.automatic_peers,
        BTreeSet::from([npm_id("vite", "5.0.0"), npm_id("vite", "7.0.0")])
    );
}

#[test]
fn a_missing_peer_reuses_a_version_that_is_already_selected() {
    // `runner` depends on vite, so `plugin` must not bring a second, newer copy.
    let result = resolve_npm(
        &[("plugin", "1.0.0"), ("runner", "1.0.0")],
        vec![
            with_peers(package("plugin", "1.0.0", &[]), &[("vite", "*")]),
            package("runner", "1.0.0", &[("vite", "^6")]),
            package("vite", "6.0.0", &[]),
            package("vite", "7.0.0", &[]),
        ],
    )
    .unwrap();
    assert!(result.automatic_peers.is_empty());
    assert!(has_edge(
        &result,
        &npm_id("plugin", "1.0.0"),
        &npm_id("vite", "6.0.0")
    ));
}

#[test]
fn an_added_peer_that_is_replaced_leaves_nothing_behind() {
    // react 19 is tried first and needs `clock`; the peer of `dom` then rules it out.
    let result = resolve_npm(
        &[("plugin", "1.0.0")],
        vec![
            with_peers(
                package("plugin", "1.0.0", &[]),
                &[("react", "*"), ("dom", "*")],
            ),
            with_peers(package("dom", "1.0.0", &[]), &[("react", "^18.0.0")]),
            package("react", "18.2.0", &[]),
            with_peers(package("react", "19.0.0", &[]), &[("clock", "*")]),
            package("clock", "1.0.0", &[]),
        ],
    )
    .unwrap();
    assert_eq!(
        result.selected,
        [
            npm_id("dom", "1.0.0"),
            npm_id("plugin", "1.0.0"),
            npm_id("react", "18.2.0"),
        ]
    );
    assert_eq!(result.automatic_peers.len(), 2);
    assert_eq!(result.peer_contexts.len(), 3);
}

#[test]
fn requirements_of_a_replaced_peer_do_not_block_the_install() {
    let graph = |clock: &str, helper: &[(&str, &str)]| {
        vec![
            with_peers(
                package("plugin", "1.0.0", &[]),
                &[("react", "*"), ("dom", "*")],
            ),
            with_peers(package("dom", "1.0.0", &[]), &[("react", "^18.0.0")]),
            with_peers(package("react", "18.2.0", &[]), helper),
            with_peers(package("react", "19.0.0", &[]), &[("clock", clock)]),
            package("clock", "1.0.0", &[]),
        ]
    };
    // No version of `clock` suits react 19, which `dom` rules out anyway.
    let result = resolve_npm(&[("plugin", "1.0.0")], graph("^9.0.0", &[])).unwrap();
    assert_eq!(result.selected.len(), 3);
    assert!(result.selected.contains(&npm_id("react", "18.2.0")));

    // Nor may it narrow the range that react 18 has for the same peer.
    let result = resolve_npm(
        &[("plugin", "1.0.0")],
        graph("^9.0.0", &[("clock", "^1.0.0")]),
    )
    .unwrap();
    assert!(has_edge(
        &result,
        &npm_id("react", "18.2.0"),
        &npm_id("clock", "1.0.0")
    ));

    // An unmet peer of the version that stays is still an error.
    let error =
        resolve_npm(&[("plugin", "1.0.0")], graph("*", &[("clock", "^9.0.0")])).unwrap_err();
    assert!(
        matches!(&error, ResolveError::MissingCandidate { name, .. } if name == "clock"),
        "{error:?}"
    );
}

#[test]
fn dependencies_of_a_replaced_peer_do_not_block_the_install() {
    // The first choice, react 19, depends on something without a matching version, or
    // on something whose metadata is unknown. `dom` rules react 19 out in both cases.
    for broken in ["scheduler", "unpublished"] {
        let mut graph = vec![
            with_peers(
                package("plugin", "1.0.0", &[]),
                &[("react", "*"), ("dom", "*")],
            ),
            with_peers(package("dom", "1.0.0", &[]), &[("react", "^18.0.0")]),
            package("react", "18.2.0", &[]),
            package("react", "19.0.0", &[(broken, "^9.0.0")]),
            package("scheduler", "1.0.0", &[]),
        ];
        let result = resolve_npm(&[("plugin", "1.0.0")], graph.clone()).unwrap();
        assert_eq!(result.selected.len(), 3);
        assert!(result.selected.contains(&npm_id("react", "18.2.0")));

        // The version that stays needs its dependencies.
        graph.retain(|package| package.name.as_str() != "dom");
        graph[0] = with_peers(package("plugin", "1.0.0", &[]), &[("react", "*")]);
        assert!(resolve_npm(&[("plugin", "1.0.0")], graph).is_err());
    }
}

#[test]
fn packages_that_require_each_other_as_peers_resolve_together() {
    let result = resolve_npm(
        &[("native", "1.0.0")],
        vec![
            with_peers(
                package("native", "1.0.0", &[("lists", "1.0.0")]),
                &[("react", "*")],
            ),
            with_peers(
                package("lists", "1.0.0", &[]),
                &[("native", "1.0.0"), ("react", "*")],
            ),
            with_peers(package("react", "19.0.0", &[]), &[("native", "*")]),
        ],
    )
    .unwrap();
    assert_eq!(result.selected.len(), 3);
    assert_eq!(
        result.automatic_peers,
        BTreeSet::from([npm_id("react", "19.0.0")])
    );
}

#[test]
fn optional_and_incompatible_peers_are_not_replaced() {
    let mut optional = with_peers(package("plugin", "1.0.0", &[]), &[("react", "^18.0.0")]);
    optional.optional_peer_dependencies = BTreeSet::from(["react".parse().unwrap()]);
    let result = resolve_npm(
        &[("plugin", "1.0.0")],
        vec![optional, package("react", "18.2.0", &[])],
    )
    .unwrap();
    assert_eq!(result.selected.len(), 1);

    // The project chose react 19. Adding 18 beside it would hide the conflict.
    let error = resolve_npm(
        &[("plugin", "1.0.0"), ("react", "19.0.0")],
        vec![
            with_peers(package("plugin", "1.0.0", &[]), &[("react", "^18.0.0")]),
            package("react", "18.2.0", &[]),
            package("react", "19.0.0", &[]),
        ],
    )
    .unwrap_err();
    assert!(
        matches!(error, ResolveError::PeerDependency { .. }),
        "{error:?}"
    );
}

#[test]
fn the_latest_tag_precedes_higher_versions() {
    let tagged = |version: &str| {
        let mut value = package("native", version, &[]);
        value.dist_tags = BTreeSet::from([LATEST_TAG.into()]);
        value
    };
    let packages = || {
        vec![
            package("native", "0.88.0", &[]),
            tagged("0.89.0"),
            package("native", "0.90.0", &[]),
            package("native", "1000.0.0", &[]),
        ]
    };
    let selected = |range: &str, packages, preferred: &ResolutionPreferences| {
        resolve_graph_with_preferences(
            &[dep("https://registry.npmjs.org", "native", range)],
            &[registry("https://registry.npmjs.org", packages)],
            Default::default(),
            |registry, _| Ok(registry.clone()),
            preferred,
        )
        .unwrap()
        .roots[0]
            .version
            .to_string()
    };
    let none = ResolutionPreferences::default();
    assert_eq!(selected("*", packages(), &none), "0.89.0");
    assert_eq!(selected(">=0.88.0", packages(), &none), "0.89.0");
    // The tag never overrides the declared range or an existing selection.
    assert_eq!(selected(">=0.90.0", packages(), &none), "1000.0.0");
    let locked = ResolutionPreferences {
        versions: BTreeSet::from([(
            "https://registry.npmjs.org".parse().unwrap(),
            "native".parse().unwrap(),
            "0.90.0".parse().unwrap(),
        )]),
        ..ResolutionPreferences::default()
    };
    assert_eq!(selected("*", packages(), &locked), "0.90.0");

    // While policy holds the tagged version back, an earlier one is chosen instead of
    // one that the publisher has not made the default.
    let mut held = packages();
    held.remove(1);
    let withheld = ResolutionPreferences {
        withheld_latest: BTreeMap::from([(
            (
                "https://registry.npmjs.org".parse().unwrap(),
                "native".parse().unwrap(),
            ),
            "0.89.0".parse().unwrap(),
        )]),
        ..ResolutionPreferences::default()
    };
    assert_eq!(selected("*", held, &withheld), "0.88.0");
}

#[test]
fn a_peer_supplied_under_only_one_parent_is_used_under_both() {
    let result = resolve_npm(
        &[("left", "1.0.0"), ("right", "1.0.0")],
        vec![
            package("left", "1.0.0", &[("react", "18.2.0"), ("plugin", "1.0.0")]),
            package("right", "1.0.0", &[("plugin", "1.0.0")]),
            with_peers(package("plugin", "1.0.0", &[]), &[("react", "^18.0.0")]),
            package("react", "18.2.0", &[]),
            package("react", "18.3.0", &[]),
        ],
    )
    .unwrap();
    assert!(result.automatic_peers.is_empty());
    assert!(has_edge(
        &result,
        &npm_id("plugin", "1.0.0"),
        &npm_id("react", "18.2.0")
    ));
}

#[test]
fn the_nearest_provider_in_a_parent_wins_over_the_parent_itself() {
    // host@2 depends on host@1 and on plugin, which peers on host ^1.
    let result = resolve_npm(
        &[("app", "1.0.0")],
        vec![
            package("app", "1.0.0", &[("host", "2.0.0")]),
            package("host", "2.0.0", &[("host", "1.0.0"), ("plugin", "1.0.0")]),
            package("host", "1.0.0", &[]),
            with_peers(package("plugin", "1.0.0", &[]), &[("host", "^1.0.0")]),
        ],
    )
    .unwrap();

    assert_eq!(
        result.peer_contexts[&npm_id("plugin", "1.0.0")],
        PeerContext::default().with("host".parse().unwrap(), "1.0.0".parse().unwrap())
    );
}

fn scoped(scope: &str, name: &str, range: &str) -> Dependency {
    dep("https://registry.npmjs.org", name, range).in_scope(scope)
}

fn resolve_scoped(roots: Vec<Dependency>) -> Result<Resolution, ResolveError> {
    resolve_graph(
        &roots,
        &[registry(
            "https://registry.npmjs.org",
            vec![
                package("semver", "5.7.2", &[]),
                package("semver", "6.3.1", &[]),
                package("semver", "7.6.3", &[]),
                package("other", "1.0.0", &[]),
            ],
        )],
        Default::default(),
    )
}

fn local_binding(name: &str) -> (PackageSource, PackageName) {
    (
        "https://registry.npmjs.org".parse().unwrap(),
        name.parse().unwrap(),
    )
}

#[test]
fn scopes_select_different_versions_of_one_package() {
    let result = resolve_scoped(vec![
        dep("https://registry.npmjs.org", "semver", "7.6.3"),
        scoped("api", "semver", "5.7.2"),
        scoped("web", "semver", "6.3.1"),
    ])
    .unwrap();

    let semver = |scope: &str| {
        let (registry, name) = local_binding("semver");
        result.scoped_bindings[&(scope.to_owned(), registry, name)].clone()
    };
    assert_eq!(semver("api"), npm_id("semver", "5.7.2"));
    assert_eq!(semver("web"), npm_id("semver", "6.3.1"));
    assert_eq!(
        result.root_bindings[&local_binding("semver")],
        npm_id("semver", "7.6.3"),
        "the unscoped root binding is not displaced"
    );
    assert_eq!(result.selected.len(), 3);
}

#[test]
fn conflicting_scopes_without_a_root_declaration_leave_no_root_binding() {
    let result = resolve_scoped(vec![
        scoped("api", "semver", "5.7.2"),
        scoped("web", "semver", "6.3.1"),
        scoped("web", "other", "1.0.0"),
        scoped("api", "other", "1.0.0"),
    ])
    .unwrap();

    assert!(!result.root_bindings.contains_key(&local_binding("semver")));
    assert_eq!(
        result.root_bindings[&local_binding("other")],
        npm_id("other", "1.0.0"),
        "agreeing scopes keep today's single binding"
    );
}

#[test]
fn one_scope_still_rejects_incompatible_requirements() {
    let error = resolve_scoped(vec![
        scoped("api", "semver", "5.7.2"),
        scoped("api", "semver", "6.3.1"),
    ])
    .unwrap_err();

    assert!(matches!(error, ResolveError::Conflict { .. }), "{error}");
}

#[test]
fn an_aliased_peer_is_never_served_by_another_package_of_the_same_local_name() {
    let result = resolve_npm(
        &[("host", "npm:actual-host@1"), ("tool", "1.0.0")],
        vec![
            package(
                "tool",
                "1.0.0",
                &[("host", "npm:actual-host@1"), ("plugin", "1.0.0")],
            ),
            with_peers(
                package("plugin", "1.0.0", &[]),
                &[("host", "npm:other-host@1")],
            ),
            package("actual-host", "1.0.0", &[]),
            package("other-host", "1.0.0", &[]),
        ],
    )
    .unwrap();
    let plugin = npm_id("plugin", "1.0.0");
    assert!(has_edge(&result, &plugin, &npm_id("other-host", "1.0.0")));
    assert!(!has_edge(&result, &plugin, &npm_id("actual-host", "1.0.0")));
}

#[test]
fn errors_say_what_failed_in_one_short_sentence() {
    let id = |source: &str, name: &str, version: &str| {
        Box::new(RegistryPackageId::from_source(
            source.parse().unwrap(),
            name.parse().unwrap(),
            version.parse().unwrap(),
        ))
    };
    let npm = "https://registry.npmjs.org";
    let missing = |registry: &str, requirement: &str, available: &[&str], package| {
        ResolveError::MissingCandidate {
            origin: Box::new(RequirementOrigin {
                name: "local".parse().unwrap(),
                package,
            }),
            registry: registry.into(),
            name: "foo".into(),
            requirement: requirement.into(),
            available: available.iter().map(ToString::to_string).collect(),
        }
        .to_string()
    };
    let many = ["1.0.0", "2.0.0", "3.0.0", "4.0.0", "5.0.0-beta.1"];
    assert_eq!(
        missing(npm, "^9", &many, None),
        "no version of foo matches ^9 (newest: 4.0.0, 3.0.0, 2.0.0)"
    );
    assert_eq!(
        missing(npm, "npm:foo@>=9\n  <10", &["5.0.0-beta.1"], None),
        "no version of foo matches >=9 <10 (newest: 5.0.0-beta.1)"
    );
    assert_eq!(
        missing(npm, "next", &["1.0.0"], None),
        "foo has no version tagged next (newest: 1.0.0)"
    );
    assert_eq!(
        missing(
            "https://packages.example",
            "^9",
            &[],
            Some(id(npm, "@acme/bar", "1.2.3"))
        ),
        "no version of foo from https://packages.example matches ^9; @acme/bar@1.2.3 needs it"
    );
    assert_eq!(
        ResolveError::Conflict {
            origin: Box::new(RequirementOrigin {
                name: "foo".parse().unwrap(),
                package: None
            }),
            registry: npm.into(),
            name: "foo".into(),
            requirements: vec!["^1".into(), "npm:foo@^2".into()],
            available: vec!["1.0.0".into(), "2.0.0".into()],
        }
        .to_string(),
        "no single version of foo matches all of: ^1, ^2 (newest: 2.0.0, 1.0.0)"
    );
    let peer = |provider| {
        ResolveError::PeerDependency {
            package: id(npm, "react-dom", "19.0.0"),
            peer: "react".into(),
            requirement: "^19.0.0".into(),
            provider,
        }
        .to_string()
    };
    assert_eq!(
        peer(Some(id(npm, "react", "18.2.0"))),
        "react-dom@19.0.0 needs react ^19.0.0 as a peer dependency, but the project has react 18.2.0"
    );
    assert_eq!(
        peer(None),
        "react-dom@19.0.0 needs react ^19.0.0 as a peer dependency, but the project does not have react"
    );
    assert_eq!(
        ResolveError::MissingMetadata {
            packages: vec![(npm.into(), "foo".into())]
        }
        .to_string(),
        "package foo was not found on https://registry.npmjs.org"
    );
    // Quoted and escaped, because the text can hold anything.
    assert_eq!(
        "a\u{1b} b".parse::<Requirement>().unwrap_err().to_string(),
        r#""a\u{1b} b" is not a supported version, range or tag, such as 1.2.3, ^1.2.0 or latest"#
    );
}
