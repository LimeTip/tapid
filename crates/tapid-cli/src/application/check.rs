//! Read-only npm lockfile check for repositories that may not use Tapid yet.
//!
//! Without [`Lookups`] it is offline. With them, only packages recorded from the public
//! npm registry are looked up; every other package is reported as not checked.
use crate::filesystem::read::{ReadError, read_bounded_file};
use crate::online::PublicNpmRules;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs, io,
    path::{Path, PathBuf},
};
use tapid_advisories::OsvSnapshot;
use tapid_lockfile::{NpmInventoryError, NpmLockInventory, NpmLockedPackage};
use tapid_policy::check::{CheckPolicy, REASON_INSTALL_SCRIPT};
use tapid_protocol::{ReportClassification, ReportState, SecurityFindingV2};

/// Exceptions live in the checked folder's own configuration.
const EXCEPTIONS_FILE: &str = "tapid.toml";

/// In npm's order of precedence within one folder.
const LOCKFILE_NAMES: [&str; 2] = ["npm-shrinkwrap.json", "package-lock.json"];
const SKIPPED_DIRECTORIES: [&str; 2] = ["node_modules", ".git"];
const MAX_LOCKFILE_BYTES: usize = 64 * 1024 * 1024;

#[derive(Debug)]
pub(crate) struct CheckReport {
    /// Sorted by path.
    pub(crate) lockfiles: Vec<CheckedLockfile>,
    /// Absent when only the offline check was asked for.
    pub(crate) online: Option<OnlineStatus>,
}

/// Exact public npm `(name, version)` pairs, sorted and distinct.
type Packages = [(String, String)];
type RegistryRules = BTreeMap<(String, String), PublicNpmRules>;

/// Live lookups for the rules a lockfile cannot answer. Each fails as a whole, so a
/// partial answer is never reported.
pub(crate) struct Lookups<'a> {
    pub(crate) registry: &'a mut dyn FnMut(&Packages) -> Result<RegistryRules, &'static str>,
    pub(crate) advisories: &'a mut dyn FnMut(&Packages) -> Result<OsvSnapshot, &'static str>,
}

#[derive(Debug)]
pub(crate) struct OnlineStatus {
    /// Error code when the registry lookup failed; release age and provenance are then
    /// not evaluated for any package.
    pub(crate) registry_error: Option<&'static str>,
    pub(crate) advisory_error: Option<&'static str>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RuleStatus {
    Evaluated,
    /// Evaluated, except for packages listed as not checked.
    Incomplete,
    NotEvaluated,
}

/// Why an online rule could not decide about a package.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum NotChecked {
    /// Not recorded from the public npm registry; nothing about it was sent.
    OtherSource,
    VersionNotFound,
    PublicationTimeUnknown,
    /// Blocked by the cooldown, which a security fix may skip.
    SecurityFixUnknown,
    AdvisoryUnsupported,
}

impl NotChecked {
    pub(crate) fn code(self) -> &'static str {
        match self {
            Self::OtherSource => "OTHER_SOURCE",
            Self::VersionNotFound => "VERSION_NOT_FOUND",
            Self::PublicationTimeUnknown => "PUBLICATION_TIME_UNKNOWN",
            Self::SecurityFixUnknown => "SECURITY_FIX_UNKNOWN",
            Self::AdvisoryUnsupported => "ADVISORY_UNSUPPORTED",
        }
    }
}

#[derive(Debug)]
pub(crate) struct CheckedLockfile {
    /// Relative to the checked folder.
    pub(crate) path: PathBuf,
    pub(crate) result: Result<LockfileFindings, CheckError>,
}

impl CheckedLockfile {
    /// One separator on every platform, so CI rules match everywhere.
    pub(crate) fn display_path(&self) -> String {
        self.path
            .iter()
            .map(|part| part.to_string_lossy())
            .collect::<Vec<_>>()
            .join("/")
    }
}

#[derive(Debug)]
pub(crate) struct LockfileFindings {
    pub(crate) packages: usize,
    pub(crate) blocked: Vec<BlockedPackage>,
    /// Packages with active advisories. Tapid reports these; it does not block them.
    pub(crate) vulnerable: Vec<VulnerablePackage>,
    pub(crate) not_checked: Vec<(NpmLockedPackage, NotChecked)>,
}

#[derive(Debug)]
pub(crate) struct BlockedPackage {
    pub(crate) package: NpmLockedPackage,
    /// Codes of the default rules that block it, with the exception written for each.
    pub(crate) reasons: Vec<(&'static str, Excuse)>,
}

/// Whether the project excuses a finding. An excused finding is still reported.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum Excuse {
    None,
    Excepted(String),
    Expired,
}

impl Excuse {
    pub(crate) fn excepted(&self) -> bool {
        matches!(self, Self::Excepted(_))
    }
}

#[derive(Debug)]
pub(crate) struct VulnerablePackage {
    pub(crate) package: NpmLockedPackage,
    pub(crate) advisories: Vec<(SecurityFindingV2, Excuse)>,
}

#[derive(Debug)]
pub(crate) enum CheckError {
    /// A folder could not be listed, so lockfiles below it may be missing.
    Folder(PathBuf, io::Error),
    Exceptions(String),
    Missing,
    Unreadable(String),
    Unsupported(NpmInventoryError),
    Invalid(NpmInventoryError),
}

impl CheckError {
    pub(crate) fn code(&self) -> &'static str {
        match self {
            Self::Folder(..) => "PROJECT_UNAVAILABLE",
            Self::Exceptions(_) => "CHECK_EXCEPTIONS_INVALID",
            Self::Missing => "NPM_LOCKFILE_MISSING",
            Self::Unreadable(_) => "NPM_LOCKFILE_UNREADABLE",
            Self::Unsupported(_) => "NPM_LOCKFILE_UNSUPPORTED",
            Self::Invalid(_) => "NPM_LOCKFILE_INVALID",
        }
    }
}

impl std::fmt::Display for CheckError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Folder(path, error) => write!(f, "cannot list {}: {error}", path.display()),
            Self::Exceptions(reason) => {
                write!(
                    f,
                    "cannot use the exceptions in {EXCEPTIONS_FILE}: {reason}"
                )
            }
            Self::Missing => {
                f.write_str("no package-lock.json or npm-shrinkwrap.json found; nothing checked")
            }
            Self::Unreadable(reason) => f.write_str(reason),
            Self::Unsupported(error) | Self::Invalid(error) => error.fmt(f),
        }
    }
}

impl CheckReport {
    fn findings(&self) -> impl Iterator<Item = &LockfileFindings> {
        self.lockfiles
            .iter()
            .filter_map(|lockfile| lockfile.result.as_ref().ok())
    }

    pub(crate) fn blocked(&self) -> usize {
        self.findings().map(|findings| findings.blocked.len()).sum()
    }

    pub(crate) fn vulnerable(&self) -> usize {
        self.findings()
            .map(|findings| findings.vulnerable.len())
            .sum()
    }

    fn excuses(&self) -> impl Iterator<Item = &Excuse> {
        self.findings().flat_map(|findings| {
            let blocked = findings.blocked.iter().flat_map(|blocked| &blocked.reasons);
            let vulnerable = findings
                .vulnerable
                .iter()
                .flat_map(|vulnerable| &vulnerable.advisories);
            blocked
                .map(|(_, excuse)| excuse)
                .chain(vulnerable.map(|(_, excuse)| excuse))
        })
    }

    /// Findings that an exception in the project excuses.
    pub(crate) fn excepted(&self) -> usize {
        self.excuses().filter(|excuse| excuse.excepted()).count()
    }

    /// Whether a CI gate should stop: something was found that no exception excuses, or a
    /// public npm package that should have had an answer got none. Packages from other
    /// sources never have one, so they are reported without stopping the job.
    pub(crate) fn needs_attention(&self) -> bool {
        self.excuses().any(|excuse| !excuse.excepted())
            || self
                .not_checked()
                .any(|reason| reason != NotChecked::OtherSource)
    }

    pub(crate) fn error_codes(&self) -> Vec<&'static str> {
        let online = self.online.as_ref();
        self.lockfiles
            .iter()
            .filter_map(|lockfile| Some(lockfile.result.as_ref().err()?.code()))
            .chain(online.and_then(|online| online.registry_error))
            .chain(online.and_then(|online| online.advisory_error))
            .collect()
    }

    /// Release age and provenance, which share one lookup.
    pub(crate) fn registry_rules(&self) -> RuleStatus {
        self.status(
            |online| online.registry_error,
            |reason| reason != NotChecked::AdvisoryUnsupported,
        )
    }

    pub(crate) fn advisories(&self) -> RuleStatus {
        self.status(
            |online| online.advisory_error,
            |reason| {
                matches!(
                    reason,
                    NotChecked::OtherSource | NotChecked::AdvisoryUnsupported
                )
            },
        )
    }

    fn status(
        &self,
        error: impl Fn(&OnlineStatus) -> Option<&'static str>,
        affects: impl Fn(NotChecked) -> bool,
    ) -> RuleStatus {
        match &self.online {
            Some(online) if error(online).is_none() => {
                if self.not_checked().any(affects) {
                    RuleStatus::Incomplete
                } else {
                    RuleStatus::Evaluated
                }
            }
            _ => RuleStatus::NotEvaluated,
        }
    }

    fn not_checked(&self) -> impl Iterator<Item = NotChecked> {
        self.findings()
            .flat_map(|findings| findings.not_checked.iter().map(|(_, reason)| *reason))
    }
}

/// Check every npm lockfile below `root`. A lockfile that cannot be checked is reported
/// beside the others; a folder that cannot be listed fails the whole check.
pub(crate) fn inspect(
    root: &Path,
    lookups: Option<Lookups<'_>>,
) -> Result<CheckReport, CheckError> {
    let paths = find_lockfiles(root)?;
    if paths.is_empty() {
        return Err(CheckError::Missing);
    }
    let config = crate::registry::RegistryConfig::load(root).map_err(CheckError::Exceptions)?;
    let exceptions = Exceptions {
        policy: config.check_policy(),
        now: time::OffsetDateTime::now_utc().unix_timestamp(),
    };
    let inventories = paths
        .into_iter()
        .map(|path| (read_inventory(&root.join(&path)), path))
        .collect::<Vec<_>>();
    let answers = lookups.map(|lookups| {
        look_up(
            lookups,
            inventories
                .iter()
                .filter_map(|(inventory, _)| inventory.as_ref().ok())
                .flat_map(|inventory| &inventory.packages),
        )
    });
    Ok(CheckReport {
        lockfiles: inventories
            .into_iter()
            .map(|(inventory, path)| CheckedLockfile {
                path,
                result: inventory
                    .map(|inventory| evaluate(inventory, answers.as_ref(), &exceptions)),
            })
            .collect(),
        online: answers.map(|answers| OnlineStatus {
            registry_error: answers.registry.err(),
            advisory_error: answers.advisories.err(),
        }),
    })
}

struct Exceptions<'a> {
    policy: &'a CheckPolicy,
    now: i64,
}

impl Exceptions<'_> {
    fn excuse(&self, package: &NpmLockedPackage, finding: &str) -> Excuse {
        let exception = package.version.as_deref().and_then(|version| {
            self.policy.exception(
                package.name.as_str(),
                version,
                finding,
                package.from_public_npm,
            )
        });
        match exception {
            None => Excuse::None,
            Some(exception) if exception.expired(self.now) => Excuse::Expired,
            Some(exception) => Excuse::Excepted(exception.reason().to_owned()),
        }
    }

    /// Reported malware is never excused, whatever id the report has.
    fn excuse_advisory(&self, package: &NpmLockedPackage, advisory: &SecurityFindingV2) -> Excuse {
        match advisory.classification {
            ReportClassification::ReportedMalware => Excuse::None,
            ReportClassification::Advisory => self.excuse(package, &advisory.id),
        }
    }
}

struct Answers {
    registry: Result<RegistryRules, &'static str>,
    /// `None` when no package could be looked up.
    advisories: Result<Option<OsvSnapshot>, &'static str>,
}

fn look_up<'a>(
    lookups: Lookups<'_>,
    packages: impl Iterator<Item = &'a NpmLockedPackage>,
) -> Answers {
    let packages = packages
        .filter_map(public_npm_identity)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();
    if packages.is_empty() {
        return Answers {
            registry: Ok(BTreeMap::new()),
            advisories: Ok(None),
        };
    }
    Answers {
        registry: (lookups.registry)(&packages),
        advisories: (lookups.advisories)(&packages).map(Some),
    }
}

/// The only identity that may leave the machine.
fn public_npm_identity(package: &NpmLockedPackage) -> Option<(String, String)> {
    let version = package
        .version
        .clone()
        .filter(|_| package.from_public_npm)?;
    Some((package.name.to_string(), version))
}

fn evaluate(
    inventory: NpmLockInventory,
    answers: Option<&Answers>,
    exceptions: &Exceptions<'_>,
) -> LockfileFindings {
    let mut findings = LockfileFindings {
        packages: inventory.packages.len(),
        blocked: Vec::new(),
        vulnerable: Vec::new(),
        not_checked: Vec::new(),
    };
    for package in inventory.packages {
        let mut reasons = Vec::new();
        if package.has_install_script {
            reasons.push(REASON_INSTALL_SCRIPT);
        }
        let mut not_checked = |reason| findings.not_checked.push((package.clone(), reason));
        if let Some(answers) = answers {
            if let Some(identity) = public_npm_identity(&package) {
                if let Ok(rules) = &answers.registry {
                    match rules.get(&identity) {
                        Some(rules) => {
                            reasons.extend(&rules.blocked);
                            if rules.time_unknown {
                                not_checked(NotChecked::PublicationTimeUnknown);
                            }
                            if rules.fix_unknown {
                                not_checked(NotChecked::SecurityFixUnknown);
                            }
                        }
                        None => not_checked(NotChecked::VersionNotFound),
                    }
                }
                if let Ok(Some(snapshot)) = &answers.advisories {
                    let check = snapshot.check(&identity.0, &identity.1);
                    if !check.limitations.is_empty() {
                        not_checked(NotChecked::AdvisoryUnsupported);
                    }
                    let advisories = check
                        .findings
                        .into_iter()
                        .filter(|finding| finding.state == ReportState::Active)
                        .map(|finding| {
                            let excuse = exceptions.excuse_advisory(&package, &finding);
                            (finding, excuse)
                        })
                        .collect::<Vec<_>>();
                    if !advisories.is_empty() {
                        findings.vulnerable.push(VulnerablePackage {
                            package: package.clone(),
                            advisories,
                        });
                    }
                }
            } else {
                not_checked(NotChecked::OtherSource);
            }
        }
        if !reasons.is_empty() {
            let reasons = reasons
                .into_iter()
                .map(|reason| (reason, exceptions.excuse(&package, reason)))
                .collect();
            findings.blocked.push(BlockedPackage { package, reasons });
        }
    }
    findings
}

fn find_lockfiles(root: &Path) -> Result<BTreeSet<PathBuf>, CheckError> {
    let mut found = BTreeSet::new();
    let mut pending = vec![PathBuf::new()];
    while let Some(folder) = pending.pop() {
        let absolute = root.join(&folder);
        let failed = |error| CheckError::Folder(absolute.clone(), error);
        let mut names = BTreeSet::new();
        for entry in fs::read_dir(&absolute).map_err(failed)? {
            let entry = entry.map_err(failed)?;
            let name = entry.file_name();
            // The entry's own type: a linked directory is never followed.
            if entry.file_type().map_err(failed)?.is_dir() {
                if !SKIPPED_DIRECTORIES.iter().any(|skipped| name == *skipped) {
                    pending.push(folder.join(name));
                }
            } else {
                names.insert(name);
            }
        }
        if let Some(name) = LOCKFILE_NAMES
            .iter()
            .find(|name| names.contains(std::ffi::OsStr::new(name)))
        {
            found.insert(folder.join(name));
        }
    }
    Ok(found)
}

fn read_inventory(path: &Path) -> Result<NpmLockInventory, CheckError> {
    NpmLockInventory::parse(&read_lockfile(path)?).map_err(|error| match error {
        NpmInventoryError::UnsupportedVersion => CheckError::Unsupported(error),
        NpmInventoryError::Invalid(_) => CheckError::Invalid(error),
    })
}

fn read_lockfile(path: &Path) -> Result<String, CheckError> {
    // Never follows a link out of the folder or waits on a pipe.
    let bytes = read_bounded_file(path, MAX_LOCKFILE_BYTES).map_err(|error| match error {
        ReadError::CapacityExceeded => CheckError::Unreadable("it is larger than 64 MiB".into()),
        ReadError::Io(error) => CheckError::Unreadable(format!("cannot read it: {error}")),
    })?;
    String::from_utf8(bytes).map_err(|_| CheckError::Unreadable("it is not valid UTF-8".into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tapid_policy::release_age::REASON_COOLDOWN;
    use tapid_test_support::TempProject;

    fn project() -> TempProject {
        let npm = |name: &str| json!({"version":"1.0.0","resolved":format!("https://registry.npmjs.org/{name}/-/{name}-1.0.0.tgz")});
        let mut young = npm("young");
        young["hasInstallScript"] = json!(true);
        let lock = json!({"lockfileVersion":3,"packages":{
            "node_modules/clean":npm("clean"),
            "node_modules/gone":npm("gone"),
            "node_modules/young":young,
            "node_modules/left-pad":npm("left-pad"),
            "node_modules/secret":{"version":"1.0.0","resolved":"https://npm.example/secret/-/secret-1.0.0.tgz"}
        }});
        let project = TempProject::new("check-online").unwrap();
        for path in ["package-lock.json", "app/package-lock.json"] {
            project.write(path, lock.to_string().as_bytes()).unwrap();
        }
        project
    }

    fn rules(packages: &Packages) -> Result<RegistryRules, &'static str> {
        Ok(packages
            .iter()
            .filter(|(name, _)| name != "gone")
            .map(|identity| {
                let blocked = if identity.0 == "young" {
                    vec![REASON_COOLDOWN]
                } else {
                    Vec::new()
                };
                let rules = PublicNpmRules {
                    blocked,
                    time_unknown: false,
                    fix_unknown: false,
                };
                (identity.clone(), rules)
            })
            .collect())
    }

    fn snapshot(_: &Packages) -> Result<OsvSnapshot, &'static str> {
        let record = |id: &str, extra: &str| {
            format!(
                r#"{{"id":"{id}","modified":"2026-10-17T02:55:38Z","summary":"Example",{extra}
"affected":[{{"package":{{"name":"left-pad","ecosystem":"npm"}},"ranges":[{{"type":"SEMVER","events":[{{"introduced":"0"}},{{"fixed":"1.3.1"}}]}}]}}],
"database_specific":{{"severity":"HIGH"}}}}"#
            )
        };
        let records = TempProject::new("check-osv").unwrap();
        for (id, extra) in [
            ("GHSA-aaaa-bbbb-cccc", ""),
            (
                "GHSA-dddd-eeee-ffff",
                r#""withdrawn":"2026-10-18T00:00:00Z","#,
            ),
        ] {
            records
                .write(format!("{id}.json"), record(id, extra).as_bytes())
                .unwrap();
        }
        OsvSnapshot::from_dir(records.path()).map_err(|_| "snapshot")
    }

    /// A malware report that carries the same id as a reviewed advisory.
    fn malware_snapshot() -> Result<OsvSnapshot, &'static str> {
        let records = TempProject::new("check-osv-malware").unwrap();
        let record = r#"{"id":"GHSA-aaaa-bbbb-cccc","modified":"2026-10-17T02:55:38Z",
"summary":"Malware in left-pad","database_specific":{"cwe_ids":["CWE-506"],"severity":"CRITICAL"},
"affected":[{"package":{"name":"left-pad","ecosystem":"npm"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"}]}]}]}"#;
        records
            .write("GHSA-aaaa-bbbb-cccc.json", record.as_bytes())
            .unwrap();
        OsvSnapshot::from_dir(records.path()).map_err(|_| "snapshot")
    }

    fn names<'a>(packages: impl Iterator<Item = &'a NpmLockedPackage>) -> Vec<&'a str> {
        packages.map(|package| package.name.as_str()).collect()
    }

    #[test]
    fn online_rules_add_findings_and_send_each_public_package_once() {
        let project = project();
        let (mut to_registry, mut to_advisories) = (Vec::new(), Vec::new());
        let report = inspect(
            project.path(),
            Some(Lookups {
                registry: &mut |packages| {
                    to_registry.push(packages.to_vec());
                    rules(packages)
                },
                advisories: &mut |packages| {
                    to_advisories.push(packages.to_vec());
                    snapshot(packages)
                },
            }),
        )
        .unwrap();

        // The private package's name never leaves the machine.
        let expected = ["clean", "gone", "left-pad", "young"]
            .map(|name| (name.to_owned(), "1.0.0".to_owned()))
            .to_vec();
        assert_eq!(to_registry, to_advisories);
        assert_eq!(to_registry, [expected]);

        let findings = report.lockfiles[0].result.as_ref().unwrap();
        assert_eq!(
            names(findings.blocked.iter().map(|b| &b.package)),
            ["young"]
        );
        assert_eq!(
            findings.blocked[0].reasons,
            [
                (REASON_INSTALL_SCRIPT, Excuse::None),
                (REASON_COOLDOWN, Excuse::None)
            ]
        );
        // The withdrawn advisory is not reported.
        assert_eq!(
            names(findings.vulnerable.iter().map(|v| &v.package)),
            ["left-pad"]
        );
        assert_eq!(findings.vulnerable[0].advisories.len(), 1);
        assert_eq!(
            findings
                .not_checked
                .iter()
                .map(|(package, reason)| (package.name.as_str(), *reason))
                .collect::<Vec<_>>(),
            [
                ("gone", NotChecked::VersionNotFound),
                ("secret", NotChecked::OtherSource)
            ]
        );
        assert_eq!(report.registry_rules(), RuleStatus::Incomplete);
        assert_eq!(report.advisories(), RuleStatus::Incomplete);
        assert!(report.error_codes().is_empty());
    }

    #[test]
    fn an_exception_excuses_an_advisory_but_never_reported_malware() {
        let project = TempProject::new("check-advisory-exception").unwrap();
        let lock = json!({"lockfileVersion":3,"packages":{"node_modules/left-pad":{
            "version":"1.0.0","resolved":"https://registry.npmjs.org/left-pad/-/left-pad-1.0.0.tgz"}}});
        project
            .write("package-lock.json", lock.to_string().as_bytes())
            .unwrap();
        project
            .write(
                "tapid.toml",
                br#"[[check.exceptions]]
package = "left-pad"
version = "1.0.0"
finding = "GHSA-aaaa-bbbb-cccc"
reason = "Not reachable"
expires = "2999-01-01T00:00:00Z"
"#,
            )
            .unwrap();
        for (malware, excepted) in [(false, 1), (true, 0)] {
            let report = inspect(
                project.path(),
                Some(Lookups {
                    registry: &mut rules,
                    advisories: &mut |packages| {
                        if malware {
                            malware_snapshot()
                        } else {
                            snapshot(packages)
                        }
                    },
                }),
            )
            .unwrap();
            assert_eq!(report.vulnerable(), 1, "{malware}");
            assert_eq!(report.excepted(), excepted, "{malware}");
            assert_eq!(report.needs_attention(), malware);
        }
    }

    #[test]
    fn a_failed_lookup_is_an_error_and_keeps_the_other_findings() {
        let project = project();
        let report = inspect(
            project.path(),
            Some(Lookups {
                registry: &mut |_| Err("REGISTRY_TRANSPORT_FAILED"),
                advisories: &mut snapshot,
            }),
        )
        .unwrap();
        assert_eq!(report.error_codes(), ["REGISTRY_TRANSPORT_FAILED"]);
        assert_eq!(report.registry_rules(), RuleStatus::NotEvaluated);
        assert_eq!(report.advisories(), RuleStatus::Incomplete);
        assert_eq!((report.blocked(), report.vulnerable()), (2, 2));

        let report = inspect(
            project.path(),
            Some(Lookups {
                registry: &mut rules,
                advisories: &mut |_| Err("AUDIT_ADVISORY_UNAVAILABLE"),
            }),
        )
        .unwrap();
        assert_eq!(report.error_codes(), ["AUDIT_ADVISORY_UNAVAILABLE"]);
        assert_eq!(report.advisories(), RuleStatus::NotEvaluated);
    }

    #[test]
    fn a_gate_stops_for_an_unanswered_public_package_but_not_for_another_source() {
        for (name, resolved, stops) in [
            (
                "gone",
                "https://registry.npmjs.org/gone/-/gone-1.0.0.tgz",
                true,
            ),
            (
                "secret",
                "https://npm.example/secret/-/secret-1.0.0.tgz",
                false,
            ),
        ] {
            let project = TempProject::new("check-gate").unwrap();
            let lock = json!({"lockfileVersion":3,"packages":{
                format!("node_modules/{name}"):{"version":"1.0.0","resolved":resolved}
            }});
            project
                .write("package-lock.json", lock.to_string().as_bytes())
                .unwrap();
            let report = inspect(
                project.path(),
                Some(Lookups {
                    registry: &mut rules,
                    advisories: &mut snapshot,
                }),
            )
            .unwrap();
            assert_eq!(report.needs_attention(), stops, "{name}");
        }
    }
}
