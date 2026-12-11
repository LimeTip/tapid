//! Offline OSV snapshot source (ADR 0013). Unsigned public data: results are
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
    pub(crate) paths: Vec<LockedGraphPath>,
    pub(crate) paths_truncated: bool,
}

#[derive(serde::Serialize)]
pub(crate) struct OsvGap {
    pub(crate) key: String,
    pub(crate) reason: String,
}

pub(crate) struct OsvAudit {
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
    snapshot: &OsvSnapshot,
    freshness: OsvFreshness,
    subjects: impl IntoIterator<Item = Subject<'a>>,
    mut paths: impl FnMut(&str) -> tapid_lockfile::LockedGraphPaths,
) -> OsvAudit {
    let stale = freshness.max_age.is_some_and(|max_age| {
        snapshot
            .newest_modified()
            .is_none_or(|newest| freshness.now.saturating_sub(newest) > max_age)
    });
    let mut audit = OsvAudit {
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
        for report in result.findings {
            audit.findings.push(OsvFinding {
                key: subject.key.to_owned(),
                registry: registry.clone(),
                name: subject.name.clone(),
                version: subject.version.clone(),
                requested_names: subject.requested_names.clone(),
                report,
                paths: found.paths.clone(),
                paths_truncated: found.truncated,
            });
        }
    }
    audit
}
