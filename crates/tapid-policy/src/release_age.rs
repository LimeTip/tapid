//! Release-age cooldown: hold back versions that were published too recently.
//!
//! The rule is pure. It decides from a candidate's registry-reported publication
//! time and the caller's clock; it performs no I/O and holds no advisory data.
//! Registry timestamps are unverified claims, so an unknown time never passes an
//! enforced rule and a future time counts as zero age.

use crate::RuleMode;
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::BTreeSet;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

/// One day. The default cooldown, as one configurable value.
pub const DEFAULT_COOLDOWN_SECONDS: u64 = 86_400;
/// Upper bound for a configured cooldown (one year).
pub const MAX_COOLDOWN_SECONDS: u64 = 365 * 86_400;
pub(crate) const MAX_EXCEPTIONS: usize = 256;
const MAX_REASON_BYTES: usize = 256;

pub const REASON_COOLDOWN: &str = "POLICY_RELEASE_AGE_COOLDOWN";
pub const REASON_UNKNOWN: &str = "POLICY_RELEASE_AGE_UNKNOWN";
/// Publication times exist but could not be fetched, for example because the
/// registry's full document exceeded the response bound. Unlike an absent time this
/// can be provoked by a publisher, so it is never allowed silently.
pub const REASON_TIMES_UNAVAILABLE: &str = "POLICY_RELEASE_AGE_TIMES_UNAVAILABLE";

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseAgeException {
    package: String,
    version: String,
    reason: String,
    #[serde(deserialize_with = "deserialize_instant")]
    expires: i64,
}

pub(crate) fn deserialize_instant<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<i64, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Instant {
        Unix(i64),
        Text(String),
    }
    match Instant::deserialize(deserializer)? {
        Instant::Unix(value) => Ok(value),
        Instant::Text(text) => OffsetDateTime::parse(&text, &Rfc3339)
            .map(OffsetDateTime::unix_timestamp)
            .map_err(|_| serde::de::Error::custom("expires must be an RFC 3339 timestamp")),
    }
}

/// What to do when the registry gives no publication time for a candidate.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum UnknownTime {
    /// Allow the candidate and report it as unchecked. A registry that never
    /// reports times, such as JSR, would otherwise be blocked wholesale.
    #[default]
    Report,
    /// Treat an unknown time like a candidate inside the cooldown.
    Deny,
}

/// Where the active rule came from. Reports always say which.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicySource {
    /// No `[policy.release-age]` section: Tapid's built-in default applies.
    Default,
    ProjectFile,
    /// The organization's rule applies, alone or as the minimum for the project's.
    Organization,
}

/// Checked-in release-age rule.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct ReleaseAgePolicy {
    mode: RuleMode,
    #[serde(default = "default_cooldown")]
    cooldown_seconds: u64,
    #[serde(default)]
    unknown_publication_time: UnknownTime,
    #[serde(default)]
    exceptions: Vec<ReleaseAgeException>,
    #[serde(default)]
    advisory_hints: AdvisoryHints,
    #[serde(default)]
    security_fixes: SecurityFixes,
    #[serde(skip)]
    organization_exceptions: Vec<ReleaseAgeException>,
    /// The organization overrules this project, so no flag may relax the rule.
    #[serde(skip)]
    overruled: bool,
    #[serde(skip)]
    project_exceptions_ignored: bool,
    #[serde(skip)]
    flag_bypasses: Vec<Bypass>,
    #[serde(skip, default = "project_file")]
    source: PolicySource,
}

fn project_file() -> PolicySource {
    PolicySource::ProjectFile
}

fn default_cooldown() -> u64 {
    DEFAULT_COOLDOWN_SECONDS
}

/// The organization's release-age rule. See [`crate::OrganizationRules`].
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct OrganizationReleaseAge {
    mode: RuleMode,
    overrules_repositories: bool,
    /// Whether the project's own exceptions count while this rule overrules it.
    repository_exceptions: bool,
    cooldown_seconds: u64,
    unknown_publication_time: UnknownTime,
    exceptions: Vec<ReleaseAgeException>,
}

impl OrganizationReleaseAge {
    fn policy(&self) -> ReleaseAgePolicy {
        ReleaseAgePolicy {
            mode: self.mode,
            cooldown_seconds: self.cooldown_seconds,
            unknown_publication_time: self.unknown_publication_time,
            exceptions: self.exceptions.clone(),
            source: PolicySource::Organization,
            ..ReleaseAgePolicy::built_in()
        }
    }

    pub(crate) fn validate(&self) -> Result<(), &'static str> {
        self.policy().validate()
    }
}

/// Whether a public security advisory can end the cooldown of the version that fixes it.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum SecurityFixes {
    /// Ask OSV about packages with a version inside the cooldown, and release the exact
    /// version that a GitHub-reviewed advisory names as the fix. See [`ReviewedFix`].
    #[default]
    Release,
    /// Ask nothing. A fix waits like any other version, unless authenticated evidence
    /// names it.
    Wait,
}

/// A fix that a GitHub-reviewed advisory names for the newest older version outside the
/// cooldown, which is the version a project would get instead.
///
/// The advisory is not signed, so a claim alone releases nothing: [`ReleaseAgePolicy`]
/// also checks its severity and that the review came after the publication.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReviewedFix {
    pub advisory: String,
    pub severity: Option<String>,
    /// The version that the advisory covers.
    pub affected_version: String,
    /// The lowest version that fixes it.
    pub version: String,
    /// When GitHub reviewed the advisory, Unix seconds.
    pub reviewed_at: i64,
}

/// A version used before its cooldown ended, and the advisories that allowed it.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ReleasedFix {
    pub package: String,
    pub version: String,
    pub affected_version: String,
    pub advisories: Vec<String>,
}

/// Optional notice that a held-back version is said to fix an advisory in the
/// version the project uses. It never releases anything: the data is unsigned and
/// only a person or a reviewed exception allows a version.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum AdvisoryHints {
    #[default]
    Off,
    /// Ask OSV about the locked versions of packages that had a version held back.
    Osv,
}

/// A held-back version that an unauthenticated feed says fixes advisories in the
/// version the project currently uses.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AdvisoryHint {
    pub package: String,
    pub held_back_version: String,
    pub locked_version: String,
    pub advisories: Vec<String>,
}

/// Where a bypass came from. Reports always say which.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BypassSource {
    PolicyFile,
    Organization,
    Flag,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Bypass {
    pub package: String,
    pub version: String,
    pub reason: String,
    pub source: BypassSource,
}

/// Values from the layer above the committed file: CLI flags and environment.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Overlay {
    pub mode: Option<RuleMode>,
    pub cooldown_seconds: Option<u64>,
    /// Exact `(package, version, reason)` bypasses for this invocation only.
    pub bypasses: Vec<(String, String, String)>,
}

/// Who is running. Only a person at a terminal may weaken the committed policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Invocation {
    Interactive,
    /// Agents, CI and any non-terminal invocation.
    Unattended,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Candidate<'a> {
    pub package: &'a str,
    pub version: &'a str,
    /// Registry-reported publication time, Unix seconds. `None` when absent or unparsable.
    pub published_at: Option<i64>,
    /// For each advisory that affects the currently selected version, the lowest
    /// version that fixes it, taken from authenticated advisory evidence. Only a
    /// candidate equal to one of these skips the cooldown. A later version inside a
    /// "fixed in X and later" range does not: a malicious release published after
    /// the fix would otherwise ride the fast path.
    pub lowest_fixed_versions: &'a [&'a str],
    /// What GitHub-reviewed advisories say about the version this one would replace.
    /// Unsigned, so stricter conditions apply than to `lowest_fixed_versions`.
    pub reviewed_fixes: &'a [ReviewedFix],
    /// The registry has times for this package but they could not be fetched. Such a
    /// candidate is held back under `enforce` whatever `unknown-publication-time` says.
    pub times_unavailable: bool,
}

impl Candidate<'_> {
    /// The reviewed advisories that end this candidate's cooldown.
    ///
    /// Low and moderate severity can wait a day. An advisory reviewed before the version
    /// existed proves nothing about it: anyone who can publish the package could take a
    /// version number that was announced in advance.
    fn released_by(&self) -> impl Iterator<Item = &ReviewedFix> {
        self.reviewed_fixes.iter().filter(|fix| {
            fix.version == self.version
                && matches!(fix.severity.as_deref(), Some("high" | "critical"))
                && self
                    .published_at
                    .is_some_and(|published| fix.reviewed_at >= published)
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Verdict {
    /// Rule is off; nothing was evaluated.
    Skipped,
    Allowed {
        /// Age was below the cooldown but the security fast path applied.
        fast_path: bool,
        bypass: Option<Bypass>,
    },
    /// Publication time unknown; allowed and reported so nobody mistakes it for checked.
    Unchecked,
    Warned {
        code: &'static str,
    },
    Rejected {
        code: &'static str,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LayerError(pub &'static str);

impl ReleaseAgePolicy {
    /// The rule Tapid applies when a project commits none: enforce a 24 hour
    /// cooldown, and report candidates whose publication time is unknown.
    pub fn built_in() -> Self {
        Self {
            mode: RuleMode::Enforce,
            cooldown_seconds: DEFAULT_COOLDOWN_SECONDS,
            unknown_publication_time: UnknownTime::Report,
            exceptions: Vec::new(),
            advisory_hints: AdvisoryHints::Off,
            security_fixes: SecurityFixes::Release,
            organization_exceptions: Vec::new(),
            overruled: false,
            project_exceptions_ignored: false,
            flag_bypasses: Vec::new(),
            source: PolicySource::Default,
        }
    }

    /// Combines the committed rule with the organization's. Apply before flags.
    pub fn under_organization(&self, organization: &OrganizationReleaseAge) -> Self {
        let mut combined = self.clone();
        combined.organization_exceptions = organization.exceptions.clone();
        let committed = self.source == PolicySource::ProjectFile;
        if !organization.overrules_repositories {
            if !committed {
                combined.mode = organization.mode;
                combined.cooldown_seconds = organization.cooldown_seconds;
                combined.unknown_publication_time = organization.unknown_publication_time;
                combined.source = PolicySource::Organization;
            }
            return combined;
        }
        // Settings of a rule that is off say nothing, so they do not take part.
        if !committed || !self.runs() {
            combined.cooldown_seconds = organization.cooldown_seconds;
            combined.unknown_publication_time = organization.unknown_publication_time;
        } else if organization.mode != RuleMode::Off {
            combined.cooldown_seconds = self.cooldown_seconds.max(organization.cooldown_seconds);
            if organization.unknown_publication_time == UnknownTime::Deny {
                combined.unknown_publication_time = UnknownTime::Deny;
            }
        }
        combined.mode = if committed {
            self.mode.stricter(organization.mode)
        } else {
            organization.mode
        };
        // A rule the organization turned off demands nothing, so nothing can fall below it.
        combined.overruled = organization.mode != RuleMode::Off;
        combined.project_exceptions_ignored =
            combined.overruled && !organization.repository_exceptions;
        if combined.project_exceptions_ignored {
            combined.exceptions.clear();
        }
        combined.source = PolicySource::Organization;
        combined
    }

    pub fn advisory_hints(&self) -> AdvisoryHints {
        self.advisory_hints
    }

    pub fn security_fixes(&self) -> SecurityFixes {
        self.security_fixes
    }

    pub fn source(&self) -> PolicySource {
        self.source
    }

    /// An exception in the project's file does not count, because the organization overrules it.
    pub fn project_exceptions_ignored(&self) -> bool {
        self.project_exceptions_ignored
    }

    pub fn unknown_publication_time(&self) -> UnknownTime {
        self.unknown_publication_time
    }

    pub fn validate(&self) -> Result<(), &'static str> {
        if self.cooldown_seconds == 0 || self.cooldown_seconds > MAX_COOLDOWN_SECONDS {
            return Err("release-age cooldown-seconds out of range");
        }
        if self.exceptions.len() > MAX_EXCEPTIONS {
            return Err("too many release-age exceptions");
        }
        let mut seen = BTreeSet::new();
        for exception in &self.exceptions {
            check_exact(&exception.package, &exception.version, &exception.reason)?;
            if !seen.insert((&exception.package, &exception.version)) {
                return Err("duplicate release-age exception");
            }
        }
        Ok(())
    }

    pub fn mode(&self) -> RuleMode {
        self.mode
    }

    pub fn cooldown_seconds(&self) -> u64 {
        self.cooldown_seconds
    }

    /// Whether the rule evaluates anything.
    pub fn runs(&self) -> bool {
        self.mode != RuleMode::Off
    }

    pub fn exceptions(&self) -> &[ReleaseAgeException] {
        &self.exceptions
    }

    /// Applies flags and environment over the committed file. Unattended runs
    /// may only tighten; weakening there must come through a reviewed file change.
    pub fn layered(&self, overlay: &Overlay, invocation: Invocation) -> Result<Self, LayerError> {
        let mut layered = self.clone();
        let relaxes = overlay
            .mode
            .is_some_and(|mode| mode.stricter(self.mode) != mode)
            || (self.runs()
                && overlay
                    .cooldown_seconds
                    .is_some_and(|seconds| seconds < self.cooldown_seconds))
            || !overlay.bypasses.is_empty();
        if relaxes && self.overruled {
            return Err(LayerError(
                "your organization's release-age rule overrules this project; flags can only make it stricter",
            ));
        }
        if relaxes && invocation == Invocation::Unattended {
            return Err(LayerError(
                "unattended runs cannot weaken release-age policy; change the committed policy instead",
            ));
        }
        if let Some(mode) = overlay.mode {
            layered.mode = mode;
        }
        if let Some(seconds) = overlay.cooldown_seconds {
            layered.cooldown_seconds = seconds;
        }
        for (package, version, reason) in &overlay.bypasses {
            check_exact(package, version, reason).map_err(LayerError)?;
            layered.flag_bypasses.push(Bypass {
                package: package.clone(),
                version: version.clone(),
                reason: reason.trim().to_owned(),
                source: BypassSource::Flag,
            });
        }
        layered.validate().map_err(LayerError)?;
        Ok(layered)
    }

    pub fn evaluate(&self, candidate: &Candidate<'_>, now: i64) -> Verdict {
        if !self.runs() {
            return Verdict::Skipped;
        }
        if let Some(published) = candidate.published_at {
            let age = (i128::from(now) - i128::from(published)).max(0);
            if age >= i128::from(self.cooldown_seconds) {
                return Verdict::Allowed {
                    fast_path: false,
                    bypass: None,
                };
            }
        }
        // The candidate is young or its age is unknown. Specific, reviewable
        // grants come first so reports name the strongest justification.
        if let Some(bypass) = self.bypass_for(candidate, now) {
            return Verdict::Allowed {
                fast_path: false,
                bypass: Some(bypass),
            };
        }
        if candidate.lowest_fixed_versions.contains(&candidate.version)
            || (self.security_fixes == SecurityFixes::Release
                && candidate.released_by().next().is_some())
        {
            return Verdict::Allowed {
                fast_path: true,
                bypass: None,
            };
        }
        if candidate.published_at.is_none()
            && !candidate.times_unavailable
            && self.unknown_publication_time == UnknownTime::Report
        {
            return Verdict::Unchecked;
        }
        let code = if candidate.published_at.is_some() {
            REASON_COOLDOWN
        } else if candidate.times_unavailable {
            REASON_TIMES_UNAVAILABLE
        } else {
            REASON_UNKNOWN
        };
        match self.mode {
            RuleMode::Enforce => Verdict::Rejected { code },
            _ => Verdict::Warned { code },
        }
    }

    fn bypass_for(&self, candidate: &Candidate<'_>, now: i64) -> Option<Bypass> {
        let committed = |exceptions: &[ReleaseAgeException], source| {
            exceptions
                .iter()
                .find(|e| {
                    e.package == candidate.package
                        && e.version == candidate.version
                        && now < e.expires
                })
                .map(|e| Bypass {
                    package: e.package.clone(),
                    version: e.version.clone(),
                    reason: e.reason.clone(),
                    source,
                })
        };
        let file = committed(&self.organization_exceptions, BypassSource::Organization)
            .or_else(|| committed(&self.exceptions, BypassSource::PolicyFile));
        file.or_else(|| {
            self.flag_bypasses
                .iter()
                .find(|b| b.package == candidate.package && b.version == candidate.version)
                .cloned()
        })
    }
}

pub(crate) fn check_exact(package: &str, version: &str, reason: &str) -> Result<(), &'static str> {
    if package.is_empty() || package.len() > 214 || package.chars().any(char::is_whitespace) {
        return Err("invalid package name in policy bypass");
    }
    if !is_exact_version(version) {
        return Err("policy bypass must name one exact version");
    }
    if reason.trim().is_empty() || reason.len() > MAX_REASON_BYTES {
        return Err("policy bypass needs a reason of at most 256 bytes");
    }
    Ok(())
}

fn is_exact_version(version: &str) -> bool {
    let (core, rest) = match version.find(['-', '+']) {
        Some(index) => version.split_at(index),
        None => (version, ""),
    };
    let numeric: Vec<&str> = core.split('.').collect();
    numeric.len() == 3
        && numeric
            .iter()
            .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
        && rest
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'+' | b'.'))
}

pub(crate) const MAX_LISTED: usize = 100;

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Finding {
    pub package: String,
    pub version: String,
    pub code: &'static str,
}

/// Accumulates verdicts so one install can report what the rule did.
#[derive(Clone, Debug, Default)]
pub struct Tally {
    evaluated: u64,
    held_back: u64,
    omitted: u64,
    rejected: Vec<Finding>,
    warned: Vec<Finding>,
    fast_path: Vec<Finding>,
    released_fixes: Vec<ReleasedFix>,
    fixes_unavailable: Option<&'static str>,
    unchecked: Vec<Finding>,
    unchecked_count: u64,
    times_unavailable_count: u64,
    kept_locked: u64,
    bypasses: Vec<Bypass>,
}

impl Tally {
    /// A candidate that the existing lockfile already selects. It is never held
    /// back, so a lock written before the rule existed keeps working.
    pub fn record_locked(&mut self) {
        self.kept_locked += 1;
    }

    /// Advisories could not be read, so a security fix may have been held back.
    pub fn record_fixes_unavailable(&mut self, code: &'static str) {
        self.fixes_unavailable = Some(code);
    }

    /// Replaces the rejection recorded for `candidate` with `verdict`, once advisories
    /// have been read.
    pub fn revise_rejected(&mut self, candidate: &Candidate<'_>, verdict: &Verdict) {
        let listed = self.rejected.iter().position(|finding| {
            finding.package == candidate.package && finding.version == candidate.version
        });
        match listed {
            Some(index) => {
                self.rejected.remove(index);
            }
            None => self.omitted = self.omitted.saturating_sub(1),
        }
        self.held_back = self.held_back.saturating_sub(1);
        self.evaluated = self.evaluated.saturating_sub(1);
        self.record(candidate, verdict);
    }

    pub fn record(&mut self, candidate: &Candidate<'_>, verdict: &Verdict) {
        let finding = |code| Finding {
            package: candidate.package.to_owned(),
            version: candidate.version.to_owned(),
            code,
        };
        let list = |target: &mut Vec<Finding>, omitted: &mut u64, code| {
            if target.len() < MAX_LISTED {
                target.push(finding(code));
            } else {
                *omitted += 1;
            }
        };
        match verdict {
            Verdict::Skipped => return,
            Verdict::Unchecked => {
                self.unchecked_count += 1;
                list(&mut self.unchecked, &mut self.omitted, REASON_UNKNOWN);
            }
            Verdict::Allowed { fast_path, bypass } => {
                if *fast_path {
                    let known = self.fast_path.len();
                    list(&mut self.fast_path, &mut self.omitted, REASON_COOLDOWN);
                    let mut fixes = candidate.released_by().peekable();
                    if self.fast_path.len() > known
                        && let Some(first) = fixes.peek()
                    {
                        self.released_fixes.push(ReleasedFix {
                            package: candidate.package.to_owned(),
                            version: candidate.version.to_owned(),
                            affected_version: first.affected_version.clone(),
                            advisories: fixes.map(|fix| fix.advisory.clone()).collect(),
                        });
                    }
                }
                if let Some(bypass) = bypass {
                    if self.bypasses.len() < MAX_LISTED {
                        self.bypasses.push(bypass.clone());
                    } else {
                        self.omitted += 1;
                    }
                }
            }
            Verdict::Warned { code } => {
                if *code == REASON_TIMES_UNAVAILABLE {
                    self.times_unavailable_count += 1;
                }
                list(&mut self.warned, &mut self.omitted, code);
            }
            Verdict::Rejected { code } => {
                if *code == REASON_TIMES_UNAVAILABLE {
                    self.times_unavailable_count += 1;
                }
                self.held_back += 1;
                list(&mut self.rejected, &mut self.omitted, code);
            }
        }
        self.evaluated += 1;
    }

    pub fn evaluated(&self) -> u64 {
        self.evaluated
    }
}

/// Stable JSON for one install: the rule that ran, what it held back or warned
/// about, and every bypass with its reason and source.
#[derive(Clone, Debug, Serialize)]
pub struct ReleaseAgeReport {
    /// An exception in the project's file would not count, because the organization overrules it.
    #[serde(skip)]
    pub project_exceptions_ignored: bool,
    pub rule: &'static str,
    pub mode: RuleMode,
    pub source: PolicySource,
    pub cooldown_seconds: u64,
    pub unknown_publication_time: UnknownTime,
    pub evaluated: u64,
    pub held_back: u64,
    /// Candidates the existing lockfile already selects; never held back.
    pub kept_locked: u64,
    /// Candidates allowed because the registry gave no publication time.
    pub unchecked_count: u64,
    pub unchecked: Vec<Finding>,
    /// Candidates whose publication times exist but could not be fetched. Exact even
    /// when the listings below are truncated.
    pub times_unavailable_count: u64,
    /// Why a security fix could not skip the cooldown, or `None` when advisories were
    /// read or none were needed.
    pub fast_path_unavailable: Option<String>,
    pub advisory_hints: AdvisoryHints,
    /// Unsigned notices; none of these versions was released. Empty unless `osv` hints are on.
    pub hints: Vec<AdvisoryHint>,
    /// Why hints could not be produced, when they were requested.
    pub hints_unavailable: Option<String>,
    pub rejected: Vec<Finding>,
    pub warned: Vec<Finding>,
    pub fast_path: Vec<Finding>,
    pub security_fixes: SecurityFixes,
    /// The entries of `fast_path` that a GitHub-reviewed advisory allowed.
    pub released_fixes: Vec<ReleasedFix>,
    pub bypasses: Vec<Bypass>,
    /// Findings beyond the listing bound; counts above remain exact for held back.
    pub omitted: u64,
}

impl ReleaseAgePolicy {
    pub fn report(&self, tally: &Tally) -> ReleaseAgeReport {
        ReleaseAgeReport {
            project_exceptions_ignored: self.project_exceptions_ignored,
            rule: "release-age",
            mode: self.mode,
            source: self.source,
            cooldown_seconds: self.cooldown_seconds,
            unknown_publication_time: self.unknown_publication_time,
            evaluated: tally.evaluated,
            held_back: tally.held_back,
            kept_locked: tally.kept_locked,
            unchecked_count: tally.unchecked_count,
            unchecked: tally.unchecked.clone(),
            times_unavailable_count: tally.times_unavailable_count,
            fast_path_unavailable: tally.fixes_unavailable.map(str::to_owned),
            advisory_hints: self.advisory_hints,
            hints: Vec::new(),
            hints_unavailable: None,
            rejected: tally.rejected.clone(),
            warned: tally.warned.clone(),
            fast_path: tally.fast_path.clone(),
            security_fixes: self.security_fixes,
            released_fixes: tally.released_fixes.clone(),
            bypasses: tally.bypasses.clone(),
            omitted: tally.omitted,
        }
    }
}

/// Exact replacement versions named by authenticated, active advisory findings,
/// keyed by registry origin and package name. Callers build it only from results
/// whose signature, freshness and replay checks already passed; this type
/// authenticates nothing. A candidate takes the security fast path only when it
/// equals one of these versions, never because it is newer than one.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct FixIndex {
    fixes: std::collections::BTreeMap<(String, String), BTreeSet<String>>,
}

impl FixIndex {
    pub fn add_result(&mut self, result: &tapid_protocol::SecurityResultV2) {
        let package = &result.request.subject.package;
        for finding in &result.findings {
            if finding.state != tapid_protocol::ReportState::Active {
                continue;
            }
            for fix in &finding.fixes {
                self.fixes
                    .entry((package.registry.clone(), package.name.clone()))
                    .or_default()
                    .insert(fix.version.clone());
            }
        }
    }

    pub fn versions(&self, registry: &str, name: &str) -> Vec<&str> {
        self.fixes
            .get(&(registry.to_owned(), name.to_owned()))
            .map(|versions| versions.iter().map(String::as_str).collect())
            .unwrap_or_default()
    }

    pub fn is_empty(&self) -> bool {
        self.fixes.is_empty()
    }
}
