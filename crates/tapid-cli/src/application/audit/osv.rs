//! OSV advisory source (ADR 0014). Unsigned public data: results are
//! labelled unauthenticated and never stored as security state or replay floors.
use tapid_advisories::OsvSnapshot;
use tapid_lockfile::LockedGraphPath;
use tapid_protocol::SecurityFindingV2;

/// The only origin whose identities the OSV `npm` ecosystem describes.
const NPM_REGISTRY: &str = "https://registry.npmjs.org";

/// A reachable locked package. `registry` is absent for copied or Git sources.
pub(super) struct Subject<'a> {
    pub(super) key: &'a str,
    pub(super) registry: Option<String>,
    pub(super) name: String,
    pub(super) version: String,
    pub(super) requested_names: Vec<String>,
}

pub(crate) struct OsvFinding {
    pub(crate) key: String,
    pub(crate) registry: String,
    pub(crate) name: String,
    pub(crate) version: String,
    pub(crate) requested_names: Vec<String>,
    pub(crate) report: SecurityFindingV2,
    /// The lowest listed version that none of this package's reports cover.
    pub(crate) shared_fix: Option<String>,
    pub(crate) paths: Vec<LockedGraphPath>,
    pub(crate) paths_truncated: bool,
}

#[derive(serde::Serialize)]
pub(crate) struct OsvGap {
    pub(crate) key: String,
    pub(crate) reason: String,
}

/// Where OSV records come from. Online queries happen only after the caller's
/// explicit opt-in and receive exact public npm name/version pairs only.
pub(crate) enum OsvSource<'a> {
    Snapshot(&'a OsvSnapshot),
    Online(&'a mut OnlineQuery<'a>),
}

/// Fetch records for exact public npm `(name, version)` pairs.
pub(crate) type OnlineQuery<'a> =
    dyn FnMut(&[(String, String)]) -> Result<OsvSnapshot, &'static str> + 'a;

/// The live [`OnlineQuery`]. Callers must require an explicit opt-in and pass only
/// packages from the public npm registry.
pub(crate) fn query_live(packages: &[(String, String)]) -> Result<OsvSnapshot, &'static str> {
    let mut transport = tapid_advisories::https_transport(
        tapid_advisories::OSV_API,
        std::time::Duration::from_secs(30),
        std::time::Duration::from_secs(120),
    )
    .map_err(|_| "AUDIT_ADVISORY_UNAVAILABLE")?;
    tapid_advisories::query_npm(packages, &mut transport).map_err(|error| match error {
        tapid_advisories::OnlineError::Unavailable => "AUDIT_ADVISORY_UNAVAILABLE",
        _ => "AUDIT_ADVISORY_RESPONSE_INVALID",
    })
}

pub(crate) struct OsvAudit {
    /// True when records were fetched live for this audit.
    pub(crate) online: bool,
    pub(crate) digest: String,
    pub(crate) records: usize,
    pub(crate) newest_modified: Option<u64>,
    pub(crate) checked_at: u64,
    /// True when the newest record is older than the caller's maximum age.
    pub(crate) stale: bool,
    pub(crate) checked: usize,
    pub(crate) findings: Vec<OsvFinding>,
    /// Packages from other origins or sources, which this source cannot cover.
    pub(crate) unsupported: Vec<OsvGap>,
    /// Packages whose advisories could not be fully evaluated.
    pub(crate) limitations: Vec<OsvGap>,
}

impl OsvAudit {
    pub(crate) fn complete(&self) -> bool {
        !self.stale && self.unsupported.is_empty() && self.limitations.is_empty()
    }
}

/// Freshness inputs: the caller's clock and optional maximum snapshot age.
#[derive(Clone, Copy)]
pub(crate) struct OsvFreshness {
    pub(crate) now: u64,
    pub(crate) max_age: Option<u64>,
}

pub(super) fn check<'a>(
    source: &mut OsvSource<'_>,
    freshness: OsvFreshness,
    subjects: impl IntoIterator<Item = Subject<'a>>,
    paths: impl FnMut(&str) -> tapid_lockfile::LockedGraphPaths,
) -> Result<OsvAudit, &'static str> {
    let subjects = subjects.into_iter().collect::<Vec<_>>();
    Ok(match source {
        OsvSource::Snapshot(snapshot) => evaluate(snapshot, false, freshness, subjects, paths),
        OsvSource::Online(query) => {
            let mut packages = subjects
                .iter()
                .filter(|s| s.registry.as_deref() == Some(NPM_REGISTRY))
                .map(|s| (s.name.clone(), s.version.clone()))
                .collect::<Vec<_>>();
            packages.sort_unstable();
            packages.dedup();
            let snapshot = query(&packages)?;
            evaluate(&snapshot, true, freshness, subjects, paths)
        }
    })
}

fn evaluate(
    snapshot: &OsvSnapshot,
    online: bool,
    freshness: OsvFreshness,
    subjects: Vec<Subject<'_>>,
    mut paths: impl FnMut(&str) -> tapid_lockfile::LockedGraphPaths,
) -> OsvAudit {
    // Live answers are current as of the query; snapshot age only bounds files.
    let stale = !online
        && freshness.max_age.is_some_and(|max_age| {
            snapshot
                .newest_modified()
                .is_none_or(|newest| freshness.now.saturating_sub(newest) > max_age)
        });
    let mut audit = OsvAudit {
        online,
        digest: snapshot.digest().to_owned(),
        records: snapshot.records(),
        newest_modified: snapshot.newest_modified(),
        checked_at: freshness.now,
        stale,
        checked: 0,
        findings: Vec::new(),
        unsupported: Vec::new(),
        limitations: Vec::new(),
    };
    for subject in subjects {
        let Some(registry) = subject.registry.filter(|r| r == NPM_REGISTRY) else {
            audit.unsupported.push(OsvGap {
                key: subject.key.to_owned(),
                reason: "origin_not_covered".into(),
            });
            continue;
        };
        audit.checked += 1;
        let result = snapshot.check(&subject.name, &subject.version);
        audit
            .limitations
            .extend(result.limitations.into_iter().map(|reason| OsvGap {
                key: subject.key.to_owned(),
                reason,
            }));
        if result.findings.is_empty() {
            continue;
        }
        let found = paths(subject.key);
        let shared_fix = snapshot.shared_fix(&subject.name, &subject.version);
        for report in result.findings {
            audit.findings.push(OsvFinding {
                key: subject.key.to_owned(),
                registry: registry.clone(),
                name: subject.name.clone(),
                version: subject.version.clone(),
                requested_names: subject.requested_names.clone(),
                report,
                shared_fix: shared_fix.clone(),
                paths: found.paths.clone(),
                paths_truncated: found.truncated,
            });
        }
    }
    audit
}

#[cfg(test)]
mod tests {
    use super::super::inspect_with_osv_online;
    use super::OsvFreshness;
    use tapid_lockfile::{LockedPackage, Lockfile, RegistryIntegrityProvenance};

    fn project() -> tapid_test_support::TempProject {
        let project = tapid_test_support::TempProject::new("osv-online").unwrap();
        let manifest = br#"{"name":"audit","version":"1.0.0"}"#;
        project.write("package.json", manifest).unwrap();
        let mut lock = Lockfile::new(&crate::filesystem::atomic::digest_bytes(manifest)).unwrap();
        let packages = [
            ("https://registry.npmjs.org", "lodash"),
            ("https://registry.example", "private-thing"),
        ]
        .map(|(registry, name)| {
            LockedPackage::new_with_provenance(
                registry,
                name,
                "1.0.0",
                &format!("sha512-{}==", "A".repeat(86)),
                &format!("sha256-{}", "a".repeat(64)),
                RegistryIntegrityProvenance::RegistryDeclared,
            )
            .unwrap()
        });
        let roots = packages.iter().map(LockedPackage::key).collect::<Vec<_>>();
        lock.insert_packages(packages).unwrap();
        lock.set_roots(roots).unwrap();
        project
            .write("tapid.lock", lock.to_json().unwrap().as_bytes())
            .unwrap();
        project
    }

    const FRESH: OsvFreshness = OsvFreshness {
        now: 2_000_000_000,
        max_age: None,
    };

    #[test]
    fn online_queries_send_only_public_npm_identities() {
        let project = project();
        let mut sent = Vec::new();
        let report = inspect_with_osv_online(project.path(), FRESH, &mut |packages| {
            sent = packages.to_vec();
            tapid_advisories::query_npm(&[], &mut |_| unreachable!()).map_err(|_| "unexpected")
        })
        .unwrap();
        assert_eq!(sent, [("lodash".to_owned(), "1.0.0".to_owned())]);
        let osv = report.osv.unwrap();
        assert!(osv.online);
        assert_eq!(osv.checked, 1);
        // The private package is never sent and keeps coverage incomplete.
        assert_eq!(osv.unsupported.len(), 1);
        assert_eq!(report.outcome, tapid_policy::AuditOutcome::Incomplete);
    }

    #[test]
    fn online_query_failures_fail_the_audit() {
        let project = project();
        let result = inspect_with_osv_online(project.path(), FRESH, &mut |_| {
            Err("AUDIT_ADVISORY_UNAVAILABLE")
        });
        assert!(matches!(result, Err("AUDIT_ADVISORY_UNAVAILABLE")));
    }
}
