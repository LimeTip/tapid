//! What an npm lock says about its dependencies, without importing it.
//!
//! Import must reproduce npm's exact graph, so it rejects anything it cannot model.
//! Inspection only needs names, versions, and the install-script flag, so it accepts
//! copied, Git, and workspace-linked sources and lockfileVersion 2.
use super::parse::{NpmImportError, error, flag, json, object, pointer};
use std::{collections::BTreeMap, fmt};
use tapid_core::PackageName;

const PLACEMENT: &str = "node_modules/";

/// One dependency recorded in an npm lock, however often npm placed it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NpmLockedPackage {
    pub name: PackageName,
    /// npm omits the version for some copied sources.
    pub version: Option<String>,
    /// npm recorded a `preinstall`, `install`, or `postinstall` hook. This is the lock's
    /// claim; it is not verified against the package archive.
    pub has_install_script: bool,
}

/// Dependencies recorded in an npm lock, sorted by name and version.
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
    /// dependencies and are left out.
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
        let mut packages = BTreeMap::<(String, Option<String>), NpmLockedPackage>::new();
        for (path, value) in entries {
            let at = pointer("/packages", path);
            let entry = object(value, &at, path)?;
            let Some(start) = path.rfind(PLACEMENT) else {
                continue;
            };
            if flag(entry, "link", &at, path)? {
                continue;
            }
            // An alias is placed under its local name and records the real one.
            let name = match entry.get("name") {
                Some(value) => value.as_str().ok_or_else(|| {
                    error(&pointer(&at, "name"), path, "name", "expected a string")
                })?,
                None => &path[start + PLACEMENT.len()..],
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
            packages
                .entry((name.to_string(), version.clone()))
                .or_insert(NpmLockedPackage {
                    name,
                    version,
                    has_install_script: false,
                })
                .has_install_script |= has_install_script;
        }
        Ok(Self {
            packages: packages.into_values().collect(),
        })
    }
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
    use serde_json::{Value, json};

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
                    "":{"name":"app","hasInstallScript":true},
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
            json!({"node_modules/../a":{"version":"1.0.0"}}),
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
