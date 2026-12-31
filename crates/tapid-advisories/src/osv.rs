use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    fs,
    io::Read,
    path::Path,
};
use tapid_protocol::{ReportClassification, ReportState, SecurityFindingV2, SecurityFix};

const MAX_RECORD_BYTES: u64 = 4 * 1024 * 1024;
const MAX_RECORDS: usize = 2_000_000;
const MAX_TEXT_BYTES: usize = 4096;
const NPM: &str = "npm";

#[derive(Debug, Eq, PartialEq)]
pub enum SnapshotError {
    /// The directory or one of its entries could not be read.
    Unreadable,
    /// The directory holds no OSV JSON records.
    Empty,
    /// A record is malformed, oversized, or not a regular file.
    InvalidRecord(String),
    /// The directory holds more records than one snapshot may contain.
    TooManyRecords,
}

/// The advisories that list one exact package version, plus anything that
/// prevented a complete decision. A nonempty `limitations` means the empty or
/// partial `findings` list must not be read as a clean result.
#[derive(Debug, Default)]
pub struct PackageCheck {
    pub findings: Vec<SecurityFindingV2>,
    pub limitations: Vec<String>,
}

/// A fix named by an advisory that GitHub's security team reviewed.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReviewedFix {
    pub advisory: String,
    /// `low`, `moderate`, `high` or `critical`, when the record says so.
    pub severity: Option<String>,
    /// The lowest version the advisory no longer covers.
    pub version: String,
    /// When GitHub reviewed the advisory, in Unix seconds.
    pub reviewed_at: i64,
}

/// An immutable, in-memory index of the npm entries of an OSV snapshot.
pub struct OsvSnapshot {
    by_name: HashMap<String, Vec<Entry>>,
    digest: String,
    records: usize,
    newest_modified: Option<u64>,
}

struct Entry {
    finding: SecurityFindingV2,
    /// Set only for advisories GitHub reviewed.
    reviewed_at: Option<i64>,
    ranges: Vec<Range>,
    versions: Vec<String>,
}

impl Entry {
    /// `None` when a range cannot be evaluated.
    fn covers(&self, version: &semver::Version) -> Option<bool> {
        let mut covered = self.versions.iter().any(|listed| {
            semver::Version::parse(listed)
                .is_ok_and(|listed| listed.cmp_precedence(version).is_eq())
        });
        for range in &self.ranges {
            if range.kind != "SEMVER" {
                return None;
            }
            covered |= evaluate(&range.events, version).ok()?;
        }
        Some(covered)
    }
}

#[derive(Deserialize)]
struct Record {
    id: String,
    modified: String,
    withdrawn: Option<String>,
    summary: Option<String>,
    #[serde(default)]
    aliases: Vec<String>,
    #[serde(default)]
    affected: Vec<Affected>,
    database_specific: Option<DatabaseSpecific>,
}

#[derive(Deserialize)]
struct Affected {
    package: Option<Package>,
    #[serde(default)]
    ranges: Vec<Range>,
    #[serde(default)]
    versions: Vec<String>,
}

#[derive(Deserialize)]
struct Package {
    ecosystem: String,
    name: String,
}

#[derive(Clone, Deserialize)]
struct Range {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    events: Vec<BTreeMap<String, String>>,
}

#[derive(Deserialize)]
struct DatabaseSpecific {
    severity: Option<serde_json::Value>,
    #[serde(default)]
    cwe_ids: Vec<serde_json::Value>,
    // Untyped, so that an unexpected value never makes a whole record unusable.
    github_reviewed: Option<serde_json::Value>,
    github_reviewed_at: Option<serde_json::Value>,
}

/// Accumulates records in a caller-chosen order; the digest covers names and bytes.
pub(crate) struct SnapshotBuilder {
    snapshot: OsvSnapshot,
    hasher: Sha256,
}

impl Default for SnapshotBuilder {
    fn default() -> Self {
        Self {
            snapshot: OsvSnapshot {
                by_name: HashMap::new(),
                digest: String::new(),
                records: 0,
                newest_modified: None,
            },
            hasher: Sha256::new(),
        }
    }
}

impl SnapshotBuilder {
    pub(crate) fn add(&mut self, name: &str, bytes: &[u8]) -> Result<(), SnapshotError> {
        let invalid = || SnapshotError::InvalidRecord(name.to_owned());
        if bytes.len() as u64 > MAX_RECORD_BYTES {
            return Err(invalid());
        }
        if self.snapshot.records >= MAX_RECORDS {
            return Err(SnapshotError::TooManyRecords);
        }
        // Length-prefix both parts so that distinct snapshots cannot collide
        // by moving bytes between a file name and its contents.
        for part in [name.as_bytes(), bytes] {
            self.hasher.update((part.len() as u64).to_be_bytes());
            self.hasher.update(part);
        }
        let record: Record = serde_json::from_slice(bytes).map_err(|_| invalid())?;
        self.snapshot.insert(record).map_err(|()| invalid())
    }

    pub(crate) fn finish(mut self) -> OsvSnapshot {
        self.snapshot.digest = format!("sha256-{:x}", self.hasher.finalize());
        self.snapshot
    }
}

impl OsvSnapshot {
    /// Load every `*.json` record directly inside `dir`, as extracted from the
    /// OSV per-ecosystem archive. Any malformed record fails the whole load so
    /// that an unreadable advisory cannot become a silent clean result.
    pub fn from_dir(dir: &Path) -> Result<Self, SnapshotError> {
        let mut names = Vec::new();
        for entry in fs::read_dir(dir).map_err(|_| SnapshotError::Unreadable)? {
            let entry = entry.map_err(|_| SnapshotError::Unreadable)?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                return Err(SnapshotError::Unreadable);
            };
            if name.ends_with(".json") {
                names.push(name.to_owned());
                if names.len() > MAX_RECORDS {
                    return Err(SnapshotError::TooManyRecords);
                }
            }
        }
        if names.is_empty() {
            return Err(SnapshotError::Empty);
        }
        names.sort_unstable();
        let mut builder = SnapshotBuilder::default();
        for name in names {
            let path = dir.join(&name);
            let metadata = fs::symlink_metadata(&path).map_err(|_| SnapshotError::Unreadable)?;
            if !metadata.is_file() || metadata.len() > MAX_RECORD_BYTES {
                return Err(SnapshotError::InvalidRecord(name));
            }
            let mut bytes = Vec::with_capacity(metadata.len() as usize);
            fs::File::open(&path)
                .and_then(|file| file.take(MAX_RECORD_BYTES + 1).read_to_end(&mut bytes))
                .map_err(|_| SnapshotError::Unreadable)?;
            builder.add(&name, &bytes)?;
        }
        Ok(builder.finish())
    }

    fn insert(&mut self, record: Record) -> Result<(), ()> {
        if record.id.is_empty() || record.id.len() > MAX_TEXT_BYTES {
            return Err(());
        }
        let modified = crate::time::rfc3339_utc_seconds(&record.modified).ok_or(())?;
        self.newest_modified = self.newest_modified.max(Some(modified));
        self.records += 1;
        // OpenSSF reports use MAL- identifiers. GitHub reviews some malware
        // under GHSA identifiers, marked with CWE-506 or a MAL- alias.
        let malware = record.id.starts_with("MAL-")
            || record.aliases.iter().any(|alias| alias.starts_with("MAL-"))
            || record.database_specific.as_ref().is_some_and(|specific| {
                specific
                    .cwe_ids
                    .iter()
                    .any(|cwe| cwe.as_str() == Some("CWE-506"))
            });
        // Only GitHub's own database assigns GHSA- identifiers and says it reviewed them.
        let reviewed_at = record
            .database_specific
            .as_ref()
            .filter(|specific| {
                record.id.starts_with("GHSA-")
                    && specific.github_reviewed == Some(serde_json::Value::Bool(true))
            })
            .and_then(|specific| specific.github_reviewed_at.as_ref()?.as_str())
            .and_then(crate::time::rfc3339_utc_seconds)
            .and_then(|seconds| i64::try_from(seconds).ok());
        let severity = record
            .database_specific
            .and_then(|specific| specific.severity)
            .and_then(|value| value.as_str().map(str::to_ascii_lowercase))
            .filter(|value| ["low", "moderate", "high", "critical"].contains(&value.as_str()));
        let finding = SecurityFindingV2 {
            classification: if malware {
                ReportClassification::ReportedMalware
            } else {
                ReportClassification::Advisory
            },
            state: if record.withdrawn.is_some() {
                ReportState::Withdrawn
            } else {
                ReportState::Active
            },
            summary: sanitize(record.summary.as_deref().unwrap_or("No summary provided")),
            revision: sanitize(&record.modified),
            id: sanitize(&record.id),
            severity,
            fixes: Vec::new(),
        };
        for affected in record.affected {
            let Some(package) = affected.package else {
                continue;
            };
            if package.ecosystem != NPM {
                continue;
            }
            self.by_name.entry(package.name).or_default().push(Entry {
                finding: finding.clone(),
                reviewed_at,
                ranges: affected.ranges,
                versions: affected.versions,
            });
        }
        Ok(())
    }

    /// Check one exact npm-registry version. The caller owns origin applicability.
    pub fn check(&self, name: &str, version: &str) -> PackageCheck {
        let mut check = PackageCheck::default();
        let Some(entries) = self.by_name.get(name) else {
            return check;
        };
        let Ok(parsed) = semver::Version::parse(version) else {
            check
                .limitations
                .push(format!("version {version:?} is not SemVer"));
            return check;
        };
        for entry in entries {
            let mut affected = entry.versions.iter().any(|listed| listed == version);
            let mut fixes = Vec::new();
            for range in &entry.ranges {
                if range.kind != "SEMVER" {
                    // npm advisories in OSV use SEMVER ranges; anything else
                    // cannot be evaluated here and must not read as clean.
                    if !affected {
                        check.limitations.push(format!(
                            "{} uses unsupported {} range",
                            entry.finding.id,
                            sanitize(&range.kind)
                        ));
                    }
                    continue;
                }
                match evaluate(&range.events, &parsed) {
                    Ok(hit) => {
                        if hit {
                            affected = true;
                            fixes.extend(range.events.iter().filter_map(|event| {
                                let fixed = event.get("fixed")?;
                                let version = semver::Version::parse(fixed).ok()?;
                                (version.cmp_precedence(&parsed).is_gt()).then(|| SecurityFix {
                                    version: fixed.clone(),
                                })
                            }));
                        }
                    }
                    Err(reason) => check
                        .limitations
                        .push(format!("{}: {reason}", entry.finding.id)),
                }
            }
            if affected {
                let mut finding = entry.finding.clone();
                sort_versions(&mut fixes);
                fixes.dedup();
                finding.fixes = fixes;
                if !check.findings.iter().any(|f| f.id == finding.id) {
                    check.findings.push(finding);
                }
            }
        }
        check
    }

    /// For each active advisory that GitHub reviewed and that covers `name@version`, the
    /// lowest version it lists as fixed and no longer covers. Reports of malware are left
    /// out: the account that published the malware may still be in the wrong hands. An
    /// advisory that cannot be evaluated completely is left out too.
    pub fn reviewed_fixes(&self, name: &str, version: &str) -> Vec<ReviewedFix> {
        let (Some(entries), Ok(version)) =
            (self.by_name.get(name), semver::Version::parse(version))
        else {
            return Vec::new();
        };
        // One advisory can describe a package in several entries, one per release line.
        let mut advisories = BTreeMap::<&str, Vec<&Entry>>::new();
        for entry in entries {
            advisories.entry(&entry.finding.id).or_default().push(entry);
        }
        let covers = |entries: &[&Entry], version: &semver::Version| {
            entries.iter().try_fold(false, |covered, entry| {
                Some(entry.covers(version)? || covered)
            })
        };
        advisories
            .into_values()
            .filter_map(|entries| {
                let first = entries[0];
                let reviewed_at = first.reviewed_at?;
                if first.finding.state != ReportState::Active
                    || first.finding.classification != ReportClassification::Advisory
                    || covers(&entries, &version) != Some(true)
                {
                    return None;
                }
                let mut fixes = entries
                    .iter()
                    .flat_map(|entry| &entry.ranges)
                    .flat_map(|range| &range.events)
                    .filter_map(|event| {
                        let fixed = event.get("fixed")?;
                        Some((semver::Version::parse(fixed).ok()?, fixed))
                    })
                    .filter(|(fixed, _)| fixed.cmp_precedence(&version).is_gt())
                    .collect::<Vec<_>>();
                fixes.sort();
                let (_, fixed) = fixes
                    .into_iter()
                    .find(|(fixed, _)| covers(&entries, fixed) == Some(false))?;
                Some(ReviewedFix {
                    advisory: first.finding.id.clone(),
                    severity: first.finding.severity.clone(),
                    version: fixed.clone(),
                    reviewed_at,
                })
            })
            .collect()
    }

    /// The lowest listed fix of `name@version` that no active report in this
    /// snapshot covers. `None` when there is no such version. A live snapshot
    /// holds only the reports of the queried version, so this is a suggestion.
    pub fn shared_fix(&self, name: &str, version: &str) -> Option<String> {
        let active_fixes = |check: PackageCheck| {
            check
                .findings
                .into_iter()
                .filter(|finding| finding.state == ReportState::Active)
                .flat_map(|finding| finding.fixes)
                .filter_map(|fix| Some((semver::Version::parse(&fix.version).ok()?, fix.version)))
        };
        let mut candidates = active_fixes(self.check(name, version)).collect::<BTreeSet<_>>();
        while let Some((_, candidate)) = candidates.pop_first() {
            let check = self.check(name, &candidate);
            let covered = |finding: &SecurityFindingV2| finding.state == ReportState::Active;
            if check.limitations.is_empty() && !check.findings.iter().any(covered) {
                return Some(candidate);
            }
            // Another report can start at the candidate. Its fixes are always later
            // versions, so this ends.
            candidates.extend(active_fixes(check));
        }
        None
    }

    /// Content digest over every record file name and its bytes.
    pub fn digest(&self) -> &str {
        &self.digest
    }

    /// Number of records loaded, across all ecosystems.
    pub fn records(&self) -> usize {
        self.records
    }

    /// Newest record `modified` time, in Unix seconds: the snapshot's age floor.
    pub fn newest_modified(&self) -> Option<u64> {
        self.newest_modified
    }
}

fn sort_versions(fixes: &mut [SecurityFix]) {
    fixes.sort_by_cached_key(|fix| {
        (
            semver::Version::parse(&fix.version).ok(),
            fix.version.clone(),
        )
    });
}

/// Apply the OSV range algorithm: walk events in version order, entering the
/// affected state at `introduced` and leaving it after `fixed` or past
/// `last_affected`.
fn evaluate(
    events: &[BTreeMap<String, String>],
    version: &semver::Version,
) -> Result<bool, String> {
    let lowest = semver::Version::parse("0.0.0-0").expect("valid");
    let mut ordered = Vec::with_capacity(events.len());
    for event in events {
        let [(kind, value)] = event.iter().collect::<Vec<_>>()[..] else {
            return Err("event must hold exactly one field".into());
        };
        let rank = match kind.as_str() {
            "introduced" => 0,
            "fixed" => 1,
            "last_affected" => 2,
            other => return Err(format!("unsupported {} event", sanitize(other))),
        };
        let bound = if kind == "introduced" && value == "0" {
            lowest.clone()
        } else {
            semver::Version::parse(value)
                .map_err(|_| format!("event version {:?} is not SemVer", sanitize(value)))?
        };
        ordered.push((bound, rank));
    }
    // SemVer precedence ignores build metadata: `1.0.0+vendor` equals `1.0.0`.
    ordered.sort_by(|(a, x), (b, y)| a.cmp_precedence(b).then(x.cmp(y)));
    let mut affected = false;
    for (bound, rank) in ordered {
        let order = version.cmp_precedence(&bound);
        match rank {
            0 if order.is_ge() => affected = true,
            1 if order.is_ge() => affected = false,
            2 if order.is_gt() => affected = false,
            _ => {}
        }
    }
    Ok(affected)
}

/// Untrusted advisory text: drop control characters and bound the length.
fn sanitize(value: &str) -> String {
    let mut text: String = value
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    if text.len() > MAX_TEXT_BYTES {
        let mut end = MAX_TEXT_BYTES;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
    }
    let trimmed = text.trim();
    if trimmed.is_empty() {
        "-".into()
    } else {
        trimmed.to_owned()
    }
}
