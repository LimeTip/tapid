//! Optional notice that a version held back by the release-age rule is said to fix
//! an advisory in the version the project uses.
//!
//! The data comes from OSV, which is unsigned, so this module can only inform. It
//! never changes which version is selected, never adds an exception and never feeds
//! the security fast path. Only exact public npm name and version pairs are sent,
//! and only for packages that had a version held back.
use std::path::Path;
use tapid_advisories::OsvSnapshot;
use tapid_lockfile::Lockfile;
use tapid_policy::release_age::{AdvisoryHint, Finding, REASON_COOLDOWN};

/// The most package versions one install sends to OSV.
const MAX_QUERIES: usize = 100;
const NPM: &str = "https://registry.npmjs.org";

pub(crate) type Query<'a> =
    dyn FnMut(&[(String, String)]) -> Result<OsvSnapshot, &'static str> + 'a;

/// Live OSV query for [`collect`]. Opt-in by `advisory-hints = "osv"` in `tapid.toml`.
pub(crate) fn osv_online(packages: &[(String, String)]) -> Result<OsvSnapshot, &'static str> {
    let mut transport = tapid_advisories::https_transport(
        tapid_advisories::OSV_API,
        std::time::Duration::from_secs(15),
        std::time::Duration::from_secs(45),
    )
    .map_err(|_| "ADVISORY_HINT_UNAVAILABLE")?;
    tapid_advisories::query_npm(packages, &mut transport).map_err(|error| match error {
        tapid_advisories::OnlineError::Unavailable => "ADVISORY_HINT_UNAVAILABLE",
        _ => "ADVISORY_HINT_RESPONSE_INVALID",
    })
}

/// Builds hints for the cooldown-held versions in `held`. Sends nothing when no held
/// package has a version in the project's lockfile.
pub(crate) fn collect(
    project: &Path,
    held: &[Finding],
    query: &mut Query<'_>,
) -> Result<Vec<AdvisoryHint>, &'static str> {
    let held: Vec<&Finding> = held.iter().filter(|f| f.code == REASON_COOLDOWN).collect();
    if held.is_empty() {
        return Ok(Vec::new());
    }
    let text = std::fs::read_to_string(project.join("tapid.lock"))
        .map_err(|_| "ADVISORY_HINT_LOCK_UNREADABLE")?;
    let lock = Lockfile::from_json(&text).map_err(|_| "ADVISORY_HINT_LOCK_UNREADABLE")?;
    let keys = lock
        .packages_typed()
        .map_err(|_| "ADVISORY_HINT_LOCK_UNREADABLE")?;
    // Only the public npm registry is described by OSV's npm ecosystem.
    let mut pairs: Vec<(String, String)> = Vec::new();
    for (key, _) in keys {
        let from_npm = key
            .source
            .package_source()
            .is_some_and(|source| source.to_string() == NPM);
        let name = key.name.to_string();
        if from_npm
            && held.iter().any(|f| f.package == name)
            && !pairs.iter().any(|(n, _)| *n == name)
            && pairs.len() < MAX_QUERIES
        {
            pairs.push((name, key.version.to_string()));
        }
    }
    if pairs.is_empty() {
        return Ok(Vec::new());
    }
    let snapshot = query(&pairs)?;
    let mut hints = Vec::new();
    for (name, locked) in &pairs {
        let check = snapshot.check(name, locked);
        for finding in held.iter().filter(|f| &f.package == name) {
            let advisories: Vec<String> = check
                .findings
                .iter()
                .filter(|advisory| {
                    advisory
                        .fixes
                        .iter()
                        .any(|fix| fix.version == finding.version)
                })
                .map(|advisory| advisory.id.clone())
                .collect();
            if !advisories.is_empty() {
                hints.push(AdvisoryHint {
                    package: name.clone(),
                    held_back_version: finding.version.clone(),
                    locked_version: locked.clone(),
                    advisories,
                });
            }
        }
    }
    Ok(hints)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tapid_policy::release_age::Finding;

    const LOCK: &str = r#"{"lockfileVersion":7,"rootManifestDigest":"sha256-fb9cf6ffed9ca20bd097f46fae63599fd359b97e35c5a3d957b0beaa9de2b90c","resolverVersion":"0","linkerVersion":"0","roots":["https://registry.npmjs.org|left-pad@1.3.0|peer=-|platform=os=;cpu=;libc="],"rootBindings":{"left-pad":"https://registry.npmjs.org|left-pad@1.3.0|peer=-|platform=os=;cpu=;libc="},"packages":{"https://registry.npmjs.org|left-pad@1.3.0|peer=-|platform=os=;cpu=;libc=":{"registry":"https://registry.npmjs.org","name":"left-pad","version":"1.3.0","artifactIntegrity":"sha512-XI5MPzVNApjAyhQzphX8BkmKsKUxD4LdyK24iZeQGinBN9yTQT3bFlCBy/aVx2HrNcqQGsdot8ghrjyrvMCoEA==","registryIntegrityDeclared":true,"unpackedDigest":"sha256-abf34b5499217ffd4bc17bc16e6423615b7a2842f9b1f4b35a4a7ba935b6845c","treeDigest":"sha256-abf34b5499217ffd4bc17bc16e6423615b7a2842f9b1f4b35a4a7ba935b6845c","artifactUrl":"https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz","platformContext":"os=;cpu=;libc=","dependencies":{}}}}"#;
    const RECORD: &str = r#"{"id":"GHSA-xxxx-yyyy-zzzz","modified":"2026-10-17T02:55:38Z","summary":"Example",
"affected":[{"package":{"name":"left-pad","ecosystem":"npm"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.3.1"}]}]}],
"database_specific":{"severity":"HIGH"}}"#;

    fn held(version: &str) -> Finding {
        Finding {
            package: "left-pad".into(),
            version: version.into(),
            code: REASON_COOLDOWN,
        }
    }

    fn project() -> tapid_test_support::TempProject {
        let project = tapid_test_support::TempProject::new("advisory-hints").unwrap();
        project.write("tapid.lock", LOCK.as_bytes()).unwrap();
        project
    }

    fn snapshot() -> Result<OsvSnapshot, &'static str> {
        let dir = tapid_test_support::TempProject::new("osv-records").unwrap();
        dir.write("GHSA-xxxx-yyyy-zzzz.json", RECORD.as_bytes())
            .unwrap();
        OsvSnapshot::from_dir(dir.path()).map_err(|_| "snapshot")
    }

    #[test]
    fn a_held_back_version_that_fixes_the_locked_one_is_named_and_only_named() {
        let project = project();
        let mut sent = Vec::new();
        let hints = collect(
            project.path(),
            &[held("1.3.1"), held("1.3.2")],
            &mut |packages| {
                sent = packages.to_vec();
                snapshot()
            },
        )
        .unwrap();
        // Only the exact name and locked version of the held-back package leave the machine.
        assert_eq!(sent, [("left-pad".to_owned(), "1.3.0".to_owned())]);
        // The exact fixed version is named; a later one in the range is not.
        assert_eq!(hints.len(), 1);
        assert_eq!(hints[0].held_back_version, "1.3.1");
        assert_eq!(hints[0].locked_version, "1.3.0");
        assert_eq!(hints[0].advisories, ["GHSA-xxxx-yyyy-zzzz"]);
    }

    #[test]
    fn nothing_is_sent_without_a_held_back_package_in_the_lock() {
        let project = project();
        let mut calls = 0;
        let other = Finding {
            package: "unrelated".into(),
            version: "1.0.0".into(),
            code: REASON_COOLDOWN,
        };
        let hints = collect(project.path(), &[other], &mut |_| {
            calls += 1;
            snapshot()
        })
        .unwrap();
        assert!(hints.is_empty());
        assert_eq!(calls, 0);
        let unrelated_code = Finding {
            code: "POLICY_RELEASE_AGE_UNKNOWN",
            ..held("1.3.1")
        };
        assert!(
            collect(project.path(), &[unrelated_code], &mut |_| {
                calls += 1;
                snapshot()
            })
            .unwrap()
            .is_empty()
        );
        assert_eq!(calls, 0);
    }

    #[test]
    fn an_unreachable_feed_reports_why_and_changes_nothing_else() {
        let project = project();
        let error = collect(project.path(), &[held("1.3.1")], &mut |_| {
            Err("ADVISORY_HINT_UNAVAILABLE")
        })
        .unwrap_err();
        assert_eq!(error, "ADVISORY_HINT_UNAVAILABLE");
    }
}
