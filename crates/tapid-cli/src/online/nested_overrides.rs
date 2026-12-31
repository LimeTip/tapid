//! Overrides that the root manifest limits to the dependencies of a named package.
//!
//! npm can install a package twice, with and without the override. A Tapid graph holds
//! each version once, so a version that is used both below the named package and
//! elsewhere follows the override everywhere. The limit then still applies to other
//! versions, and the override is never left out where the project asked for it.

use super::resolution::overridden_requirement;
use super::*;

/// One override with the packages, outermost first, below which it applies.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct NestedOverride {
    pub(super) path: Vec<Selector>,
    pub(super) name: PackageName,
    pub(super) requirement: Requirement,
}

/// A package name, optionally with a version range.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Selector {
    pub(super) name: PackageName,
    pub(super) versions: Option<Requirement>,
}

impl Selector {
    pub(super) fn parse(selector: &str) -> Result<Self, String> {
        let unprefixed = selector.strip_prefix("npm:").unwrap_or(selector);
        let (name, versions) = match unprefixed.rfind('@').filter(|index| *index > 0) {
            Some(index) => (&unprefixed[..index], Some(&unprefixed[index + 1..])),
            None => (unprefixed, None),
        };
        let invalid = |error: &dyn std::fmt::Display| {
            format!("invalid override selector '{selector}': {error}")
        };
        let versions = versions
            .map(|versions| versions.parse::<Requirement>())
            .transpose()
            .map_err(|error| invalid(&error))?;
        if versions
            .as_ref()
            .is_some_and(|versions| versions.is_alias() || versions.dist_tag().is_some())
        {
            return Err(invalid(&"only a version range can follow the name"));
        }
        Ok(Self {
            name: name.parse().map_err(|error| invalid(&error))?,
            versions,
        })
    }

    fn matches(
        &self,
        local_name: &PackageName,
        id: &tapid_registry_client::RegistryPackageId,
    ) -> bool {
        id.registry.as_str() == NPM
            && &self.name == local_name
            && self
                .versions
                .as_ref()
                .is_none_or(|versions| versions.matches(&id.version))
    }
}

/// The overrides that apply to the dependencies of each selected package.
#[derive(Default, PartialEq)]
pub(super) struct Active {
    packages: BTreeMap<PackageRecordKey, BTreeMap<PackageName, Requirement>>,
    /// Applies to every package without an entry; used only to find a first graph.
    others: BTreeMap<PackageName, Requirement>,
}

/// Resolutions after which a changing set of affected packages may only grow, so that
/// two graphs which select each other cannot alternate forever.
const SETTLING_ROUNDS: usize = 8;

/// Resolves until the graph and the overrides that follow from it agree.
pub(super) fn settle<T>(
    rules: &[NestedOverride],
    mut resolve: impl FnMut(&Active) -> Result<(Resolution, T), OperationalError>,
) -> Result<(Resolution, T), OperationalError> {
    let mut active = Active::default();
    let mut unresolved = None;
    for round in 0.. {
        let (resolution, rest) = match resolve(&active) {
            Ok(resolved) => resolved,
            Err(error) if rules.is_empty() => return Err(error),
            Err(error) if unresolved.is_none() => {
                // An override may replace a range that has no usable version. Without a
                // graph its place is unknown, so find one with the overrides everywhere.
                unresolved = Some(error);
                active = Active {
                    packages: BTreeMap::new(),
                    others: by_path_length(rules)
                        .map(|rule| (rule.name.clone(), rule.requirement.clone()))
                        .collect(),
                };
                continue;
            }
            Err(_) => return Err(unresolved.expect("the first failure was kept")),
        };
        let mut next = active_overrides(rules, &resolution);
        if round >= SETTLING_ROUNDS {
            for (key, overrides) in &active.packages {
                let entry = next.packages.entry(key.clone()).or_default();
                for (name, requirement) in overrides {
                    let kept = entry
                        .entry(name.clone())
                        .or_insert_with(|| requirement.clone());
                    if kept != requirement {
                        // Each version selects the graph in which the other one applies.
                        return Err(OperationalError::from(format!(
                            "overrides for '{name}' contradict each other below '{}@{}': '{}' and '{}'",
                            key.1, key.2, kept.raw, requirement.raw
                        )));
                    }
                }
            }
        }
        if next == active {
            return Ok((resolution, rest));
        }
        active = next;
    }
    unreachable!("the set of affected packages is finite")
}

/// A longer path is more specific, so its override comes last and replaces the others.
fn by_path_length(rules: &[NestedOverride]) -> impl Iterator<Item = &NestedOverride> {
    let mut rules = rules.iter().collect::<Vec<_>>();
    rules.sort_by_key(|rule| rule.path.len());
    rules.into_iter()
}

fn active_overrides(rules: &[NestedOverride], resolution: &Resolution) -> Active {
    let mut children = BTreeMap::<_, Vec<_>>::new();
    for edge in &resolution.dependencies {
        children
            .entry(&edge.parent)
            .or_default()
            .push((&edge.dependency, &edge.child));
    }
    let roots = resolution
        .root_bindings
        .iter()
        .map(|((_, name), id)| (name, id))
        .chain(
            resolution
                .scoped_bindings
                .iter()
                .map(|((_, _, name), id)| (name, id)),
        )
        .collect::<Vec<_>>();
    let mut active = Active::default();
    for rule in by_path_length(rules) {
        let mut visited = BTreeSet::new();
        let mut pending = roots
            .iter()
            .map(|(name, id)| (*name, *id, 0))
            .collect::<Vec<_>>();
        while let Some((name, id, matched)) = pending.pop() {
            let matched = matched
                + usize::from(
                    rule.path
                        .get(matched)
                        .is_some_and(|selector| selector.matches(name, id)),
                );
            if !visited.insert((id, matched)) {
                continue;
            }
            if matched == rule.path.len() {
                active
                    .packages
                    .entry((
                        id.registry.to_string(),
                        id.name.to_string(),
                        id.version.to_string(),
                    ))
                    .or_default()
                    .insert(rule.name.clone(), rule.requirement.clone());
            }
            pending.extend(
                children
                    .get(id)
                    .into_iter()
                    .flatten()
                    .map(|(name, child)| (*name, *child, matched)),
            );
        }
    }
    active
}

/// Splits off the overrides that a nested one can replace for some packages. `apply`
/// must handle them, because the resolver applies the others after it.
pub(super) fn split_shared(
    rules: &[NestedOverride],
    everywhere: &BTreeMap<PackageName, Requirement>,
) -> (
    BTreeMap<PackageName, Requirement>,
    BTreeMap<PackageName, Requirement>,
) {
    everywhere
        .iter()
        .map(|(name, requirement)| (name.clone(), requirement.clone()))
        .partition(|(name, _)| rules.iter().any(|rule| &rule.name == name))
}

/// Replaces the declared ranges of one package.
pub(super) fn apply(
    record: &mut PackageRecord,
    everywhere: &BTreeMap<PackageName, Requirement>,
    active: &Active,
) {
    if record.registry.as_str() != NPM {
        return;
    }
    let nested = active
        .packages
        .get(&(
            record.registry.to_string(),
            record.name.to_string(),
            record.version.to_string(),
        ))
        .unwrap_or(&active.others);
    let mut overrides = everywhere.iter().collect::<BTreeMap<_, _>>();
    overrides.extend(nested);
    for (name, requirement) in overrides {
        for dependencies in [
            &mut record.dependencies,
            &mut record.optional_dependencies,
            &mut record.peer_dependencies,
        ] {
            if let Some(range) = dependencies.get_mut(name.as_str()) {
                *range = overridden_requirement(name, range, requirement);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::resolution::{
        manifest_nested_overrides, manifest_overrides, manifest_roots, resolve_with_overrides,
    };
    use super::super::tests::named_record;
    use super::*;

    /// A name, a version and its dependencies.
    type Package = (
        &'static str,
        &'static str,
        &'static [(&'static str, &'static str)],
    );

    /// Returns the selected version of each `parent>dependency` edge.
    fn edges(manifest: &str, packages: &[Package]) -> Vec<String> {
        try_edges(manifest, packages).unwrap()
    }

    fn try_edges(manifest: &str, packages: &[Package]) -> Result<Vec<String>, OperationalError> {
        let manifest = PackageManifest::parse(manifest).unwrap();
        let rules = manifest_nested_overrides(&manifest).unwrap();
        let everywhere = manifest_overrides(&manifest).unwrap();
        let (shared, everywhere) = split_shared(&rules, &everywhere);
        let roots = manifest_roots(&manifest).unwrap();
        let (resolution, ()) = settle(&rules, |active| {
            resolve_with_overrides(&roots, &everywhere, |_, name| {
                Ok(packages
                    .iter()
                    .filter(|(package, ..)| *package == name.as_str())
                    .map(|(package, version, dependencies)| {
                        let mut record = named_record(package, version, dependencies);
                        apply(&mut record, &shared, active);
                        record
                    })
                    .collect())
            })
            .map(|(resolution, ..)| (resolution, ()))
            .map_err(OperationalError::from)
        })?;
        let mut edges = resolution
            .dependencies
            .iter()
            .map(|edge| {
                format!(
                    "{}@{}>{}@{}",
                    edge.parent.name, edge.parent.version, edge.child.name, edge.child.version
                )
            })
            .collect::<Vec<_>>();
        edges.sort();
        Ok(edges)
    }

    const GLOB: [Package; 7] = [
        ("mocha", "10.0.0", &[("glob", "^8")]),
        ("mocha", "11.0.0", &[("glob", "^8")]),
        ("other", "1.0.0", &[("glob", "^7")]),
        ("glob", "7.0.0", &[("minimatch", "^3")]),
        ("glob", "8.0.0", &[("minimatch", "^3")]),
        ("minimatch", "3.0.0", &[]),
        ("minimatch", "9.0.0", &[]),
    ];

    fn project(overrides: &str) -> String {
        format!(
            r#"{{"dependencies":{{"mocha":"^11","other":"^1"}},"devDependencies":{{"minimatch":"^9"}},"overrides":{overrides}}}"#
        )
    }

    #[test]
    fn a_nested_override_applies_at_every_depth_below_its_package_only() {
        let below_mocha = [
            "glob@7.0.0>minimatch@3.0.0",
            "glob@8.0.0>minimatch@9.0.0",
            "mocha@11.0.0>glob@8.0.0",
            "other@1.0.0>glob@7.0.0",
        ];
        for overrides in [
            r#"{"mocha":{"minimatch":"^9"}}"#,
            r#"{"mocha":{"minimatch":"$minimatch"}}"#,
            r#"{"mocha@^11":{"minimatch":"^9"}}"#,
            r#"{"mocha":{"glob":{"minimatch":"^9"}}}"#,
            // The longer path is more specific than both others.
            r#"{"minimatch":"^9","glob@7":{"minimatch":"^3"},"mocha":{"glob":{"minimatch":"^9"}}}"#,
        ] {
            assert_eq!(
                edges(&project(overrides), &GLOB),
                below_mocha,
                "{overrides}"
            );
        }
        for overrides in [
            r#"{"mocha@^10":{"minimatch":"^9"}}"#,
            r#"{"glob":{"mocha":{"minimatch":"^9"}}}"#,
        ] {
            assert_eq!(
                edges(&project(overrides), &GLOB)[1],
                "glob@8.0.0>minimatch@3.0.0",
                "{overrides}"
            );
        }
    }

    #[test]
    fn a_dot_sets_the_version_of_the_package_itself() {
        let result = edges(
            &project(r#"{"mocha":{"glob":{".":"^7","minimatch":"^9"}}}"#),
            &GLOB,
        );
        // `other` uses the same glob 7, which therefore follows the override too.
        assert_eq!(
            result,
            [
                "glob@7.0.0>minimatch@9.0.0",
                "mocha@11.0.0>glob@7.0.0",
                "other@1.0.0>glob@7.0.0",
            ]
        );
        assert_eq!(
            edges(&project(r#"{"glob":{".":"^7"}}"#), &GLOB)[1],
            "mocha@11.0.0>glob@7.0.0"
        );
    }

    #[test]
    fn an_alias_replaces_the_package() {
        let mut packages = GLOB.to_vec();
        packages.push(("@safe/glob", "1.0.0", &[]));
        assert_eq!(
            edges(
                &project(r#"{"mocha":{"glob":"npm:@safe/glob@1"}}"#),
                &packages
            ),
            [
                "glob@7.0.0>minimatch@3.0.0",
                "mocha@11.0.0>@safe/glob@1.0.0",
                "other@1.0.0>glob@7.0.0",
            ]
        );
    }

    #[test]
    fn graphs_that_select_each_other_still_settle() {
        // The override selects a glob without `inner`, which carries the overridden edge.
        let packages: [Package; 5] = [
            ("mocha", "11.0.0", &[("inner", "*"), ("other", "*")]),
            ("other", "1.0.0", &[]),
            ("inner", "1.0.0", &[("glob", "^8")]),
            ("glob", "7.0.0", &[]),
            ("glob", "8.0.0", &[("inner", "*")]),
        ];
        let manifest = r#"{"dependencies":{"mocha":"^11"},"overrides":{"mocha":{"glob":{"inner":"1.0.0"},"inner":{"glob":"^7"}}}}"#;
        assert!(edges(manifest, &packages).contains(&"inner@1.0.0>glob@7.0.0".to_owned()));
    }

    #[test]
    fn an_override_replaces_a_range_without_a_usable_version() {
        let packages: [Package; 5] = [
            ("mocha", "11.0.0", &[("glob", "^8")]),
            ("other", "1.0.0", &[("glob", "^7")]),
            ("glob", "7.0.0", &[]),
            ("glob", "9.0.0", &[]),
            ("minimatch", "9.0.0", &[]),
        ];
        assert_eq!(
            edges(&project(r#"{"mocha":{"glob":"^9"}}"#), &packages),
            ["mocha@11.0.0>glob@9.0.0", "other@1.0.0>glob@7.0.0"]
        );
    }

    #[test]
    fn overrides_that_undo_each_other_are_an_error() {
        let packages: [Package; 5] = [
            ("p", "1.0.0", &[("dep", "1")]),
            ("dep", "1.0.0", &[("b", "*")]),
            ("dep", "2.0.0", &[("c", "*")]),
            ("b", "1.0.0", &[("p", "*")]),
            ("c", "1.0.0", &[("p", "*")]),
        ];
        let manifest =
            r#"{"dependencies":{"p":"1"},"overrides":{"b":{"dep":"2"},"c":{"dep":"1"}}}"#;
        let error = try_edges(manifest, &packages).unwrap_err().to_string();
        assert!(error.contains("contradict each other"), "{error}");
    }

    #[test]
    fn invalid_nested_overrides_name_the_entry() {
        for (overrides, reason) in [
            (r#"{"mocha":{"glob@7":"^8"}}"#, "'glob@7'"),
            (r#"{"mocha@next":{"glob":"^8"}}"#, "'mocha@next'"),
            (r#"{"mocha":{"glob":"$glob"}}"#, "'$glob'"),
            (
                r#"{"mocha":{"glob":"git+https://example.test/a.git"}}"#,
                "'glob'",
            ),
            (r#"{"jsr:@std/path":{"glob":"^8"}}"#, "'jsr:@std/path'"),
            (r#"{"mocha":{".":"^10"}}"#, "'mocha'"),
            (r#"{"glob@^7":{".":"^8"}}"#, "'glob@^7'"),
        ] {
            let manifest = PackageManifest::parse(&project(overrides)).unwrap();
            let error = manifest_roots(&manifest).unwrap_err();
            assert!(error.contains(reason), "{overrides}: {error}");
        }
    }
}
