//! Checks npm's selections against the requirements that `overrides` put in their place.
//!
//! npm does not write overrides to its lock, so an import records those of `package.json`.
//! As in npm, an entry applies to the dependencies of the package that contains it at
//! every depth, and the innermost entry for a name wins.
use super::parse::{error, pointer};
use super::*;
use tapid_resolver::{OverrideSelector, Requirement};

/// A dependency with the placement that npm selected for it.
pub(super) struct Selection {
    pub(super) parent: String,
    pub(super) name: PackageName,
    pub(super) requirement: Requirement,
    pub(super) target: String,
    pub(super) at: String,
}

struct Rule {
    selector: OverrideSelector,
    /// `None` leaves the declared requirement in force.
    replacement: Option<Requirement>,
    parent: Option<usize>,
}

/// Entries of `overrides`, each after the entry that contains it.
pub(super) struct Overrides(Vec<Rule>);

impl Overrides {
    /// Skips entries that Tapid does not support. They then explain no selection, so a
    /// lock that depends on one is refused.
    pub(super) fn parse(
        overrides: &Map<String, Value>,
        root: &Value,
        at: &str,
    ) -> Result<Self, NpmImportError> {
        let mut rules = Vec::<Rule>::new();
        let mut pending = vec![(None, overrides, at.to_owned())];
        while let Some((parent, entries, at)) = pending.pop() {
            for (key, value) in entries {
                // `.` is the version of the package that contains it.
                if parent.is_some() && key == "." {
                    continue;
                }
                let at = pointer(&at, key);
                let children = value.as_object();
                let own = children.map_or(Some(value), |children| children.get("."));
                let own = own
                    .map(|own| {
                        own.as_str().ok_or_else(|| {
                            error(&at, "root", "overrides", "expected a version or an object")
                        })
                    })
                    .transpose()?;
                let Ok(selector) = key.parse::<OverrideSelector>() else {
                    continue;
                };
                if own.is_some() && selector.versions.is_some() {
                    continue;
                }
                rules.push(Rule {
                    selector,
                    replacement: own.and_then(|own| replacement(own, root)),
                    parent,
                });
                if let Some(children) = children {
                    pending.push((Some(rules.len() - 1), children, at));
                }
            }
        }
        Ok(Self(rules))
    }

    /// The entry for a dependency of a package that was reached through `scope`. npm uses
    /// the first of several entries in the order of `package.json`, which the parsed
    /// manifest does not keep, so an error stands for more than one.
    fn rule(
        &self,
        mut scope: Option<usize>,
        name: &PackageName,
        version: &PackageVersion,
    ) -> Result<Option<usize>, &'static str> {
        let matching: Vec<_> = (0..self.0.len())
            .filter(|index| self.0[*index].selector.selects(name, version))
            .collect();
        loop {
            let mut inner = matching
                .iter()
                .copied()
                .filter(|index| self.0[*index].parent == scope);
            if let Some(rule) = inner.next() {
                return match inner.next() {
                    Some(_) => Err("more than one entry in overrides matches the selected version"),
                    None => Ok(Some(rule)),
                };
            }
            let Some(outer) = scope else {
                return Ok(None);
            };
            // A package can depend on another copy of itself.
            if matching.contains(&outer) {
                return Ok(scope);
            }
            scope = self.0[outer].parent;
        }
    }

    /// Requires every selection to satisfy its requirement in at least one place where
    /// the package is used. npm can share one placement between several such places.
    pub(super) fn validate(
        &self,
        packages: &BTreeMap<String, ImportedNpmPackage>,
        selections: &[Selection],
    ) -> Result<(), NpmImportError> {
        let mut outgoing = BTreeMap::<&str, Vec<usize>>::new();
        for (index, selection) in selections.iter().enumerate() {
            outgoing.entry(&selection.parent).or_default().push(index);
        }
        // The project and its workspace members are the parents without a placement.
        let mut pending: Vec<_> = outgoing
            .keys()
            .filter(|parent| !packages.contains_key(**parent))
            .map(|parent| (*parent, None))
            .collect();
        let mut visited = BTreeSet::new();
        // Whether the last failed check of a selection was against an override.
        let mut failed = BTreeMap::new();
        let mut satisfied = BTreeSet::new();
        while let Some((parent, scope)) = pending.pop() {
            if !visited.insert((parent, scope)) {
                continue;
            }
            for &index in outgoing.get(parent).into_iter().flatten() {
                let selection = &selections[index];
                let selected = &packages[&selection.target];
                let rule = self
                    .rule(scope, &selection.name, &selected.version)
                    .map_err(|reason| {
                        error(
                            &selection.at,
                            &selection.parent,
                            selection.name.as_str(),
                            reason,
                        )
                    })?;
                // npm refuses an override that differs from the project's own dependency.
                let replacement = rule
                    .filter(|_| !parent.is_empty())
                    .and_then(|rule| self.0[rule].replacement.as_ref());
                let requirement = replacement.unwrap_or(&selection.requirement);
                if requirement.matches(&selected.version)
                    && requirement.package_name(&selection.name) == &selected.name
                {
                    satisfied.insert(index);
                } else {
                    failed.insert(index, replacement.is_some());
                }
                pending.push((&selection.target, rule.or(scope)));
            }
        }
        for (index, overridden) in failed {
            if !satisfied.contains(&index) {
                let selection = &selections[index];
                return Err(error(
                    &selection.at,
                    &selection.parent,
                    selection.name.as_str(),
                    if overridden {
                        "selected package identity/version does not satisfy its override in package.json; regenerate package-lock.json with npm before importing"
                    } else {
                        "selected package identity/version does not satisfy its declared requirement"
                    },
                ));
            }
        }
        Ok(())
    }
}

/// Expands `$name` to the project's own range for that dependency, in npm's order.
/// npm keeps the declared requirement for a literal `*`, but not for a reference to one.
fn replacement(value: &str, root: &Value) -> Option<Requirement> {
    if matches!(value, "" | "*") {
        return None;
    }
    let value = match value.strip_prefix('$') {
        Some(reference) => [
            "devDependencies",
            "optionalDependencies",
            "dependencies",
            "peerDependencies",
        ]
        .into_iter()
        .find_map(|field| root.get(field)?.get(reference)?.as_str())?,
        None => value,
    };
    value.parse().ok()
}
