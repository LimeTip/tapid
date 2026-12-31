//! What an npm lock says about its dependencies, without importing it.
//!
//! Import must reproduce npm's exact graph, so it rejects anything it cannot model.
//! Inspection only needs names, versions, and the install-script flag, so it accepts
//! copied, Git, and workspace-linked sources and lockfileVersion 2.
use super::parse::{NpmImportError, error, flag, json, object, pointer, text};
use serde_json::Value;
use std::{collections::BTreeMap, fmt};
use tapid_core::PackageName;

const PLACEMENT: &str = "node_modules/";
const PUBLIC_NPM: &str = "https://registry.npmjs.org";

/// One dependency recorded in an npm lock, however often npm placed it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NpmLockedPackage {
    pub name: PackageName,
    /// npm omits the version for some copied sources.
    pub version: Option<String>,
    /// npm recorded a `preinstall`, `install`, or `postinstall` hook. This is the lock's
    /// claim; it is not verified against the package archive.
    pub has_install_script: bool,
    /// npm recorded this exact name and version's tarball on the public npm registry.
    /// False for every other source, and when the recorded URL is missing or names
    /// another package, so public data about this name never describes other bytes.
    pub from_public_npm: bool,
}

/// Dependencies recorded in an npm lock, sorted by name and version. A name and version
/// recorded from both the public npm registry and elsewhere is listed once for each.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NpmLockInventory {
    pub packages: Vec<NpmLockedPackage>,
}

#[derive(Debug)]
pub enum NpmInventoryError {
    /// Only lockfileVersion 2 and 3 record install scripts.
    UnsupportedVersion,
    Invalid(NpmImportError),
}

impl fmt::Display for NpmInventoryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedVersion => f.write_str(
                "only npm lockfileVersion 2 and 3 are supported; regenerate with npm install --package-lock-only --lockfile-version=3 and review version changes",
            ),
            Self::Invalid(error) => error.fmt(f),
        }
    }
}
impl std::error::Error for NpmInventoryError {}
impl From<NpmImportError> for NpmInventoryError {
    fn from(error: NpmImportError) -> Self {
        Self::Invalid(error)
    }
}

impl NpmLockInventory {
    /// Read an npm lock offline. The project's own root and workspace members are not
    /// dependencies and are left out. A linked folder outside the recorded workspace
    /// patterns is a dependency.
    pub fn parse(input: &str) -> Result<Self, NpmInventoryError> {
        let document = json(input)?;
        let top = object(&document, "/", "root")?;
        match top.get("lockfileVersion").and_then(|value| value.as_u64()) {
            Some(2 | 3) => {}
            Some(_) => return Err(NpmInventoryError::UnsupportedVersion),
            None => {
                return Err(error(
                    "/lockfileVersion",
                    "root",
                    "lockfileVersion",
                    "expected a version number",
                )
                .into());
            }
        }
        let entries = object(
            top.get("packages").ok_or_else(|| {
                error(
                    "/packages",
                    "root",
                    "packages",
                    "missing package placements",
                )
            })?,
            "/packages",
            "root",
        )?;
        let workspaces = workspace_patterns(entries.get(""));
        let mut packages = BTreeMap::<(String, Option<String>, bool), NpmLockedPackage>::new();
        for (path, value) in entries {
            let mut at = pointer("/packages", path);
            let mut entry = object(value, &at, path)?;
            let Some(placed_name) = placed_name(path) else {
                continue;
            };
            if flag(entry, "link", &at, path)? {
                let target = text(entry, "resolved", &at, path)?;
                if is_workspace(&workspaces, target) {
                    continue;
                }
                // npm records a linked folder's version and scripts under its own path.
                let folder = entries
                    .get(target)
                    .ok_or_else(|| error(&at, path, "resolved", "missing local target"))?;
                at = pointer("/packages", target);
                entry = object(folder, &at, target)?;
            }
            // An alias is placed under its local name and records the real one.
            let name = match entry.get("name") {
                Some(value) => value.as_str().ok_or_else(|| {
                    error(&pointer(&at, "name"), path, "name", "expected a string")
                })?,
                None => placed_name,
            };
            let name = name
                .parse::<PackageName>()
                .map_err(|e| error(&at, path, "name", &e.to_string()))?;
            let version = entry
                .get("version")
                .map(|value| {
                    value
                        .as_str()
                        .filter(|version| is_version_text(version))
                        .map(str::to_owned)
                        .ok_or_else(|| {
                            error(
                                &pointer(&at, "version"),
                                path,
                                "version",
                                "expected a version",
                            )
                        })
                })
                .transpose()?;
            let has_install_script = flag(entry, "hasInstallScript", &at, path)?;
            let resolved = entry
                .get("resolved")
                .map(|value| {
                    value.as_str().ok_or_else(|| {
                        error(
                            &pointer(&at, "resolved"),
                            path,
                            "resolved",
                            "expected a string",
                        )
                    })
                })
                .transpose()?;
            let from_public_npm = version.as_deref().is_some_and(|version| {
                resolved == Some(public_npm_tarball(&name, version).as_str())
            });
            packages
                .entry((name.to_string(), version.clone(), from_public_npm))
                .or_insert(NpmLockedPackage {
                    name,
                    version,
                    has_install_script: false,
                    from_public_npm,
                })
                .has_install_script |= has_install_script;
        }
        Ok(Self {
            packages: packages.into_values().collect(),
        })
    }
}

/// The name after the last `node_modules` folder. A scope may contain that text too.
fn placed_name(path: &str) -> Option<&str> {
    path.rmatch_indices(PLACEMENT)
        .find(|(start, _)| *start == 0 || path.as_bytes()[start - 1] == b'/')
        .map(|(start, _)| &path[start + PLACEMENT.len()..])
}

fn workspace_patterns(root: Option<&Value>) -> Vec<&str> {
    let workspaces = root.and_then(|root| root.get("workspaces"));
    workspaces
        .and_then(|value| value.get("packages").or(Some(value)))
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect()
}

/// Whether the lock's own workspace patterns name this folder. A pattern this does not
/// understand matches nothing, so the folder is listed as a dependency, never hidden.
fn is_workspace(patterns: &[&str], folder: &str) -> bool {
    let matches = |pattern: &str| {
        let pattern = pattern.trim_start_matches("./").trim_end_matches('/');
        matches_segments(
            &pattern.split('/').collect::<Vec<_>>(),
            &folder.split('/').collect::<Vec<_>>(),
        )
    };
    let excluded = patterns
        .iter()
        .filter_map(|pattern| pattern.strip_prefix('!'))
        .any(matches);
    !excluded && patterns.iter().any(|pattern| matches(pattern))
}

/// `**` stands for any number of segments. Backtracks to the last `**` only, so a
/// hostile pattern cannot make this slow.
fn matches_segments(pattern: &[&str], folder: &[&str]) -> bool {
    let (mut at, mut segment) = (0, 0);
    let mut last_wildcard = None;
    while segment < folder.len() {
        if pattern.get(at) == Some(&"**") {
            last_wildcard = Some((at, segment));
            at += 1;
        } else if pattern
            .get(at)
            .is_some_and(|pattern| matches_segment(pattern, folder[segment]))
        {
            at += 1;
            segment += 1;
        } else if let Some((wildcard, start)) = last_wildcard {
            last_wildcard = Some((wildcard, start + 1));
            at = wildcard + 1;
            segment = start + 1;
        } else {
            return false;
        }
    }
    pattern[at..].iter().all(|rest| *rest == "**")
}

/// `*` stands for any text within one path segment.
fn matches_segment(pattern: &str, name: &str) -> bool {
    let Some((start, rest)) = pattern.split_once('*') else {
        return pattern == name;
    };
    let Some(mut name) = name.strip_prefix(start) else {
        return false;
    };
    let mut parts = rest.split('*').collect::<Vec<_>>();
    let end = parts.pop().unwrap_or_default();
    for part in parts {
        let Some(at) = name.find(part) else {
            return false;
        };
        name = &name[at + part.len()..];
    }
    name.ends_with(end)
}

fn public_npm_tarball(name: &PackageName, version: &str) -> String {
    let name = name.as_str();
    let basename = name.rsplit('/').next().expect("package name");
    format!("{PUBLIC_NPM}/{name}/-/{basename}-{version}.tgz")
}

fn is_version_text(version: &str) -> bool {
    !version.is_empty()
        && version
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'+'))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn parse(version: u32, packages: Value) -> Result<NpmLockInventory, NpmInventoryError> {
        NpmLockInventory::parse(&json!({"lockfileVersion":version,"packages":packages}).to_string())
    }

    fn summary(inventory: &NpmLockInventory) -> Vec<(String, Option<&str>, bool)> {
        inventory
            .packages
            .iter()
            .map(|p| {
                (
                    p.name.to_string(),
                    p.version.as_deref(),
                    p.has_install_script,
                )
            })
            .collect()
    }

    #[test]
    fn lists_each_dependency_once_and_keeps_any_script_claim() {
        for version in [2, 3] {
            let inventory = parse(
                version,
                json!({
                    "":{"name":"app","workspaces":["packages/*"],"hasInstallScript":true},
                    "packages/web":{"name":"web","version":"1.0.0","hasInstallScript":true},
                    "node_modules/web":{"resolved":"packages/web","link":true},
                    "node_modules/a":{"version":"1.0.0"},
                    "node_modules/b/node_modules/a":{"version":"1.0.0","hasInstallScript":true},
                    "node_modules/b":{"version":"2.0.0-rc.1"},
                    "packages/web/node_modules/@s/c":{"version":"3.0.0"},
                    "node_modules/alias":{"name":"real","version":"4.0.0+build"},
                    "node_modules/git":{"resolved":"git+ssh://git@example.test/a.git#0"}
                }),
            )
            .unwrap();
            assert_eq!(
                summary(&inventory),
                [
                    ("@s/c".into(), Some("3.0.0"), false),
                    ("a".into(), Some("1.0.0"), true),
                    ("b".into(), Some("2.0.0-rc.1"), false),
                    ("git".into(), None, false),
                    ("real".into(), Some("4.0.0+build"), false),
                ]
            );
        }
    }

    #[test]
    fn a_scope_named_like_the_folder_keeps_its_package_name() {
        let inventory = parse(
            3,
            json!({
                "node_modules/@node_modules/pkg":{"version":"1.0.0","hasInstallScript":true},
                "node_modules/pkg":{"version":"1.0.0"}
            }),
        )
        .unwrap();
        assert_eq!(
            summary(&inventory),
            [
                ("@node_modules/pkg".into(), Some("1.0.0"), true),
                ("pkg".into(), Some("1.0.0"), false),
            ]
        );
    }

    #[test]
    fn only_an_exact_public_npm_tarball_counts_as_public_npm() {
        let npm = "https://registry.npmjs.org";
        let inventory = parse(
            3,
            json!({
                "node_modules/a":{"version":"1.0.0","resolved":format!("{npm}/a/-/a-1.0.0.tgz")},
                "node_modules/@s/b":{"version":"1.0.0","resolved":format!("{npm}/@s/b/-/b-1.0.0.tgz")},
                "node_modules/alias":{"name":"c","version":"1.0.0","resolved":format!("{npm}/c/-/c-1.0.0.tgz")},
                "node_modules/other-name":{"version":"1.0.0","resolved":format!("{npm}/evil/-/evil-1.0.0.tgz")},
                "node_modules/other-version":{"version":"1.0.0","resolved":format!("{npm}/other-version/-/other-version-1.0.1.tgz")},
                "node_modules/private":{"version":"1.0.0","resolved":"https://npm.example/private/-/private-1.0.0.tgz"},
                "node_modules/lookalike":{"version":"1.0.0","resolved":"https://registry.npmjs.org.example/lookalike/-/lookalike-1.0.0.tgz"},
                "node_modules/unrecorded":{"version":"1.0.0"},
                // The same name and version from two sources stays two dependencies.
                "node_modules/x/node_modules/a":{"version":"1.0.0","resolved":"https://npm.example/a/-/a-1.0.0.tgz"}
            }),
        )
        .unwrap();
        let sources = inventory
            .packages
            .iter()
            .map(|p| (p.name.as_str(), p.from_public_npm))
            .collect::<Vec<_>>();
        assert_eq!(
            sources,
            [
                ("@s/b", true),
                ("a", false),
                ("a", true),
                ("c", true),
                ("lookalike", false),
                ("other-name", false),
                ("other-version", false),
                ("private", false),
                ("unrecorded", false),
            ]
        );
    }

    #[test]
    fn a_linked_folder_is_a_dependency_unless_it_is_a_workspace_member() {
        let packages = |workspaces: Value| {
            json!({
                "":{"name":"app","workspaces":workspaces},
                "packages/web":{"version":"1.0.0","hasInstallScript":true},
                "node_modules/web":{"resolved":"packages/web","link":true},
                "vendor/local":{"version":"2.0.0","hasInstallScript":true},
                "node_modules/local":{"resolved":"vendor/local","link":true},
                "../outside":{"name":"real-name","version":"3.0.0"},
                "node_modules/outside":{"resolved":"../outside","link":true}
            })
        };
        let local = [
            ("local".into(), Some("2.0.0"), true),
            ("real-name".into(), Some("3.0.0"), false),
        ];
        for workspaces in [
            json!(["packages/*"]),
            json!(["./packages/web/"]),
            json!(["pack*/w*b"]),
            json!(["**/web"]),
            json!(["**/packages/**/web/**"]),
            json!({"packages":["packages/**"]}),
        ] {
            assert_eq!(
                summary(&parse(3, packages(workspaces.clone())).unwrap()),
                local,
                "{workspaces}"
            );
        }
        // When membership is unclear, listing a member is safer than hiding a dependency.
        for workspaces in [
            json!(null),
            json!([]),
            json!(["packages/web/*"]),
            json!(["packages/*", "!packages/web"]),
            json!(["packages/{web,api}"]),
        ] {
            assert_eq!(
                parse(3, packages(workspaces.clone()))
                    .unwrap()
                    .packages
                    .len(),
                3,
                "{workspaces}"
            );
        }
    }

    #[test]
    fn rejects_versions_without_script_records() {
        for version in [1, 4] {
            assert!(matches!(
                parse(version, json!({})),
                Err(NpmInventoryError::UnsupportedVersion)
            ));
        }
    }

    #[test]
    fn rejects_locks_it_cannot_read_completely() {
        for packages in [
            json!([]),
            json!({"node_modules/a":null}),
            json!({"node_modules/a":{"version":1}}),
            json!({"node_modules/a":{"version":"1.0.0\n::error::x"}}),
            json!({"node_modules/a":{"version":"1.0.0","hasInstallScript":"true"}}),
            json!({"node_modules/a":{"version":"1.0.0","link":"true"}}),
            json!({"node_modules/a":{"name":7,"version":"1.0.0"}}),
            json!({"node_modules/a":{"version":"1.0.0","resolved":7}}),
            json!({"node_modules/../a":{"version":"1.0.0"}}),
            json!({"node_modules/a":{"link":true}}),
            json!({"node_modules/a":{"resolved":"vendor/a","link":true}}),
        ] {
            assert!(
                matches!(
                    parse(3, packages.clone()),
                    Err(NpmInventoryError::Invalid(_))
                ),
                "{packages}"
            );
        }
        for input in [
            "",
            "{}",
            r#"{"lockfileVersion":3}"#,
            r#"{"lockfileVersion":3,"packages":{"node_modules/a":{"version":"1.0.0","hasInstallScript":true,"hasInstallScript":false}}}"#,
        ] {
            assert!(
                matches!(
                    NpmLockInventory::parse(input),
                    Err(NpmInventoryError::Invalid(_))
                ),
                "{input}"
            );
        }
    }
}
