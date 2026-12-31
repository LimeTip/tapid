//! Provenance rule: hold back a version that has no attestation when an earlier
//! version of the same package had one, or whose attestation names a source that is
//! unrelated to the one an earlier version was built from.
//!
//! The rule is pure. The first case decides from registry metadata the caller already
//! holds: which versions report an attestation and when each was published. It verifies
//! nothing. The second takes the caller's comparison of two attestations that
//! `tapid-provenance` verified. A registry that claims an attestation it cannot back is
//! out of scope for the first case, as it is for integrity values.

use crate::{
    RuleMode,
    release_age::{
        Bypass, BypassSource, Invocation, LayerError, MAX_EXCEPTIONS, MAX_LISTED, PolicySource,
        check_exact, deserialize_instant,
    },
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub const REASON_DOWNGRADE: &str = "PROVENANCE_DOWNGRADE";
pub const REASON_SOURCE_CHANGED: &str = "PROVENANCE_SOURCE_CHANGED";
pub const REASON_SOURCE_UNCHECKED: &str = "PROVENANCE_SOURCE_UNCHECKED";

/// How long before a candidate an attested version must have been published to be the
/// preferred one to compare its source with. A takeover that publishes twice would
/// otherwise vouch for itself.
pub const SETTLED_SECONDS: u64 = 30 * 86_400;

/// Thirty days. A malicious release is usually found and removed within hours or
/// days, so an unattested version still unremarked after this long is allowed.
pub const DEFAULT_WINDOW_SECONDS: u64 = 30 * 86_400;
/// Upper bound for a configured window (one year).
pub const MAX_WINDOW_SECONDS: u64 = 365 * 86_400;

/// How long after publication a version without provenance stays held back.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Window {
    Seconds(u64),
    /// Hold back for as long as the downgrade stands. The strict rule.
    Always,
}

impl<'de> Deserialize<'de> for Window {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Raw {
            Seconds(u64),
            Text(String),
        }
        match Raw::deserialize(deserializer)? {
            Raw::Seconds(seconds) => Ok(Self::Seconds(seconds)),
            Raw::Text(text) if text == "always" => Ok(Self::Always),
            Raw::Text(_) => Err(serde::de::Error::custom(
                "window must be a number of seconds or \"always\"",
            )),
        }
    }
}

impl Serialize for Window {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Seconds(seconds) => serializer.serialize_u64(*seconds),
            Self::Always => serializer.serialize_str("always"),
        }
    }
}

fn default_window() -> Window {
    Window::Seconds(DEFAULT_WINDOW_SECONDS)
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProvenanceException {
    package: String,
    version: String,
    reason: String,
    #[serde(deserialize_with = "deserialize_instant")]
    expires: i64,
}

/// Checked-in provenance-downgrade rule.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct ProvenancePolicy {
    mode: RuleMode,
    #[serde(default = "default_window")]
    window: Window,
    #[serde(default)]
    exceptions: Vec<ProvenanceException>,
    #[serde(skip)]
    organization_exceptions: Vec<ProvenanceException>,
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

/// The organization's provenance rule. See [`crate::OrganizationRules`].
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct OrganizationProvenance {
    mode: RuleMode,
    overrules_repositories: bool,
    /// Whether the project's own exceptions count while this rule overrules it.
    repository_exceptions: bool,
    window: Window,
    exceptions: Vec<ProvenanceException>,
}

impl OrganizationProvenance {
    pub(crate) fn validate(&self) -> Result<(), &'static str> {
        ProvenancePolicy {
            mode: self.mode,
            window: self.window,
            exceptions: self.exceptions.clone(),
            ..ProvenancePolicy::built_in()
        }
        .validate()
    }
}

fn project_file() -> PolicySource {
    PolicySource::ProjectFile
}

/// Values from the layer above the committed file: CLI flags.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Overlay {
    pub mode: Option<RuleMode>,
    /// A shorter window or `always`. Longer windows tighten; shorter ones relax.
    pub window: Option<Window>,
    /// Exact `(package, version, reason)` bypasses for this invocation only.
    pub bypasses: Vec<(String, String, String)>,
}

/// What the registry's metadata says about earlier versions of a package.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Prior<'a> {
    /// No earlier version reports an attestation.
    None,
    /// The most recent earlier version that reports an attestation.
    Attested(&'a str),
    /// Some version reports an attestation but this candidate has no publication
    /// time, so "earlier" cannot be decided.
    Unordered,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Candidate<'a> {
    pub package: &'a str,
    pub version: &'a str,
    /// Registry-reported publication time, Unix seconds.
    pub published_at: Option<i64>,
    /// The registry reports an attestation for this version.
    pub attested: bool,
    pub prior: Prior<'a>,
}

/// Where a candidate and the earlier attested version in [`Prior::Attested`] were
/// built, according to attestations the caller verified.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SourceCheck<'a> {
    /// The same repository, or another repository of the same owner.
    Related,
    Unrelated {
        source: &'a str,
        source_before: &'a str,
    },
    /// An attestation could not be fetched, verified or compared.
    Unavailable(&'a str),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Verdict {
    /// Rule is off; nothing was evaluated.
    Skipped,
    Allowed {
        bypass: Option<Bypass>,
    },
    /// Order could not be decided; allowed and reported so nobody mistakes it for checked.
    Unchecked,
    Warned,
    Rejected,
    /// A downgrade older than the window: allowed and reported, not silent.
    Aged,
}

impl ProvenancePolicy {
    /// The rule Tapid applies when a project commits none.
    pub fn built_in() -> Self {
        Self {
            mode: RuleMode::Enforce,
            window: default_window(),
            exceptions: Vec::new(),
            organization_exceptions: Vec::new(),
            overruled: false,
            project_exceptions_ignored: false,
            flag_bypasses: Vec::new(),
            source: PolicySource::Default,
        }
    }

    /// Combines the committed rule with the organization's. Apply before flags.
    pub fn under_organization(&self, organization: &OrganizationProvenance) -> Self {
        let mut combined = self.clone();
        combined.organization_exceptions = organization.exceptions.clone();
        let committed = self.source == PolicySource::ProjectFile;
        if !organization.overrules_repositories {
            if !committed {
                combined.mode = organization.mode;
                combined.window = organization.window;
                combined.source = PolicySource::Organization;
            }
            return combined;
        }
        // The window of a rule that is off says nothing, so it does not take part.
        let longer = organization.window.horizon_seconds() > self.window.horizon_seconds();
        if !committed || !self.runs() || (organization.mode != RuleMode::Off && longer) {
            combined.window = organization.window;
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

    pub fn source(&self) -> PolicySource {
        self.source
    }

    /// An exception in the project's file does not count, because the organization overrules it.
    pub fn project_exceptions_ignored(&self) -> bool {
        self.project_exceptions_ignored
    }

    pub fn mode(&self) -> RuleMode {
        self.mode
    }

    /// Whether the rule evaluates anything.
    pub fn runs(&self) -> bool {
        self.mode != RuleMode::Off
    }

    pub fn exceptions(&self) -> &[ProvenanceException] {
        &self.exceptions
    }

    pub fn window(&self) -> Window {
        self.window
    }

    pub fn validate(&self) -> Result<(), &'static str> {
        if let Window::Seconds(seconds) = self.window
            && (seconds == 0 || seconds > MAX_WINDOW_SECONDS)
        {
            return Err("provenance window out of range");
        }
        if self.exceptions.len() > MAX_EXCEPTIONS {
            return Err("too many provenance exceptions");
        }
        let mut seen = BTreeSet::new();
        for exception in &self.exceptions {
            check_exact(&exception.package, &exception.version, &exception.reason)?;
            if !seen.insert((&exception.package, &exception.version)) {
                return Err("duplicate provenance exception");
            }
        }
        Ok(())
    }

    /// Applies flags over the committed file. Unattended runs may only tighten;
    /// weakening there must come through a reviewed file change.
    pub fn layered(&self, overlay: &Overlay, invocation: Invocation) -> Result<Self, LayerError> {
        let relaxes = overlay
            .mode
            .is_some_and(|mode| mode.stricter(self.mode) != mode)
            || (self.runs()
                && overlay.window.is_some_and(|window| {
                    window.horizon_seconds() < self.window.horizon_seconds()
                }))
            || !overlay.bypasses.is_empty();
        if relaxes && self.overruled {
            return Err(LayerError(
                "your organization's provenance rule overrules this project; flags can only make it stricter",
            ));
        }
        if relaxes && invocation == Invocation::Unattended {
            return Err(LayerError(
                "unattended runs cannot weaken provenance policy; change the committed policy instead",
            ));
        }
        let mut layered = self.clone();
        if let Some(mode) = overlay.mode {
            layered.mode = mode;
        }
        if let Some(window) = overlay.window {
            layered.window = window;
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
        if candidate.attested {
            return Verdict::Allowed { bypass: None };
        }
        match candidate.prior {
            Prior::None => Verdict::Allowed { bypass: None },
            Prior::Unordered => Verdict::Unchecked,
            Prior::Attested(_) if !self.within_window(candidate, now) => Verdict::Aged,
            Prior::Attested(_) => self.hold(candidate, now),
        }
    }

    /// Whether the source of an attested candidate is worth fetching attestations for.
    pub fn compares_source(&self, candidate: &Candidate<'_>, now: i64) -> bool {
        self.runs()
            && candidate.attested
            && candidate.published_at.is_some()
            && matches!(candidate.prior, Prior::Attested(_))
            && self.within_window(candidate, now)
    }

    /// Judges a candidate that [`Self::compares_source`] accepted. An unavailable
    /// comparison is allowed and reported, so an outage does not stop an install.
    pub fn evaluate_source(
        &self,
        candidate: &Candidate<'_>,
        check: SourceCheck<'_>,
        now: i64,
    ) -> Verdict {
        match check {
            _ if !self.compares_source(candidate, now) => Verdict::Skipped,
            SourceCheck::Related => Verdict::Allowed { bypass: None },
            SourceCheck::Unavailable(_) => Verdict::Unchecked,
            SourceCheck::Unrelated { .. } => self.hold(candidate, now),
        }
    }

    fn hold(&self, candidate: &Candidate<'_>, now: i64) -> Verdict {
        match self.bypass_for(candidate, now) {
            Some(bypass) => Verdict::Allowed {
                bypass: Some(bypass),
            },
            None if self.mode == RuleMode::Enforce => Verdict::Rejected,
            None => Verdict::Warned,
        }
    }

    /// Whether the candidate was published recently enough to stay held back. An
    /// unknown time never ages out, and a future time counts as just published.
    fn within_window(&self, candidate: &Candidate<'_>, now: i64) -> bool {
        match (self.window, candidate.published_at) {
            (Window::Always, _) | (_, None) => true,
            (Window::Seconds(window), Some(published)) => {
                i128::from(now) - i128::from(published) < i128::from(window)
            }
        }
    }

    fn bypass_for(&self, candidate: &Candidate<'_>, now: i64) -> Option<Bypass> {
        let committed = |exceptions: &[ProvenanceException], source| {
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

pub const CONSEQUENCE: &str = "A held-back version is left out of resolution, so the install uses another compatible version, possibly an older one, or stops. An older version may lack recent fixes, including security fixes.";

impl Window {
    /// The window as a length in seconds; `always` is the largest value.
    pub fn horizon_seconds(self) -> u64 {
        match self {
            Self::Seconds(seconds) => seconds,
            Self::Always => u64::MAX,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Finding {
    pub package: String,
    pub version: String,
    pub code: &'static str,
    /// The latest earlier version that reported an attestation.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attested_before: Option<String>,
    /// The source repository in the verified attestation of this version.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// The source repository in the verified attestation of `attested_before`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_before: Option<String>,
    /// Why the source could not be compared.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

impl Finding {
    fn new(candidate: &Candidate<'_>, code: &'static str) -> Self {
        Self {
            package: candidate.package.to_owned(),
            version: candidate.version.to_owned(),
            code,
            attested_before: match candidate.prior {
                Prior::Attested(version) => Some(version.to_owned()),
                _ => None,
            },
            source: None,
            source_before: None,
            detail: None,
        }
    }
}

/// Accumulates verdicts so one install can report what the rule did.
#[derive(Clone, Debug, Default)]
pub struct Tally {
    evaluated: u64,
    held_back: u64,
    source_held_back: u64,
    omitted: u64,
    unchecked_count: u64,
    source_unchecked_count: u64,
    rejected: Vec<Finding>,
    warned: Vec<Finding>,
    unchecked: Vec<Finding>,
    aged: Vec<Finding>,
    aged_count: u64,
    kept_locked: u64,
    bypasses: Vec<Bypass>,
}

impl Tally {
    /// A version the existing lockfile already selects. It is never held back.
    pub fn record_locked(&mut self) {
        self.kept_locked += 1;
    }

    pub fn record(&mut self, candidate: &Candidate<'_>, verdict: &Verdict) {
        self.add(Finding::new(candidate, REASON_DOWNGRADE), verdict);
        if *verdict != Verdict::Skipped {
            self.evaluated += 1;
        }
    }

    /// The candidate was counted as evaluated when its metadata was.
    pub fn record_source(
        &mut self,
        candidate: &Candidate<'_>,
        check: SourceCheck<'_>,
        verdict: &Verdict,
    ) {
        let mut finding = Finding::new(candidate, REASON_SOURCE_CHANGED);
        match check {
            SourceCheck::Related => {}
            SourceCheck::Unrelated {
                source,
                source_before,
            } => {
                finding.source = Some(source.to_owned());
                finding.source_before = Some(source_before.to_owned());
            }
            SourceCheck::Unavailable(why) => {
                finding.code = REASON_SOURCE_UNCHECKED;
                finding.detail = Some(why.to_owned());
            }
        }
        match verdict {
            Verdict::Rejected => self.source_held_back += 1,
            Verdict::Unchecked => self.source_unchecked_count += 1,
            _ => {}
        }
        self.add(finding, verdict);
    }

    fn add(&mut self, finding: Finding, verdict: &Verdict) {
        let list = |target: &mut Vec<Finding>, omitted: &mut u64| {
            if target.len() < MAX_LISTED {
                target.push(finding.clone());
            } else {
                *omitted += 1;
            }
        };
        match verdict {
            Verdict::Skipped => {}
            Verdict::Allowed { bypass } => {
                if let Some(bypass) = bypass {
                    if self.bypasses.len() < MAX_LISTED {
                        self.bypasses.push(bypass.clone());
                    } else {
                        self.omitted += 1;
                    }
                }
            }
            Verdict::Unchecked => {
                self.unchecked_count += 1;
                list(&mut self.unchecked, &mut self.omitted);
            }
            Verdict::Aged => {
                self.aged_count += 1;
                list(&mut self.aged, &mut self.omitted);
            }
            Verdict::Warned => list(&mut self.warned, &mut self.omitted),
            Verdict::Rejected => {
                self.held_back += 1;
                list(&mut self.rejected, &mut self.omitted);
            }
        }
    }
}

/// Stable JSON for one install: the rule that ran, what it held back or warned
/// about, and every bypass with its reason and source.
#[derive(Clone, Debug, Serialize)]
pub struct ProvenanceReport {
    /// An exception in the project's file would not count, because the organization overrules it.
    #[serde(skip)]
    pub project_exceptions_ignored: bool,
    pub rule: &'static str,
    pub mode: RuleMode,
    pub source: PolicySource,
    /// Seconds a version without provenance stays held back, or `"always"`.
    pub window: Window,
    pub evaluated: u64,
    pub held_back: u64,
    /// How many of `held_back` were built from another owner's repository.
    #[serde(skip)]
    pub source_held_back: u64,
    /// Versions the existing lockfile already selects; never held back.
    pub kept_locked: u64,
    /// Candidates whose publication order could not be decided or whose source
    /// could not be compared; each finding's code says which.
    pub unchecked_count: u64,
    /// How many of `unchecked_count` could not have their source compared.
    #[serde(skip)]
    pub source_unchecked_count: u64,
    pub unchecked: Vec<Finding>,
    pub rejected: Vec<Finding>,
    pub warned: Vec<Finding>,
    /// Versions that lost provenance but are older than the window, so were allowed.
    pub aged_count: u64,
    pub aged: Vec<Finding>,
    /// What a held-back version means for the install, stated plainly.
    pub consequence: Option<&'static str>,
    pub bypasses: Vec<Bypass>,
    /// Findings beyond the listing bound; counts above remain exact for held back.
    pub omitted: u64,
}

impl ProvenancePolicy {
    pub fn report(&self, tally: &Tally) -> ProvenanceReport {
        ProvenanceReport {
            project_exceptions_ignored: self.project_exceptions_ignored,
            rule: "provenance",
            mode: self.mode,
            source: self.source,
            window: self.window,
            evaluated: tally.evaluated,
            held_back: tally.held_back,
            source_held_back: tally.source_held_back,
            kept_locked: tally.kept_locked,
            unchecked_count: tally.unchecked_count,
            source_unchecked_count: tally.source_unchecked_count,
            unchecked: tally.unchecked.clone(),
            rejected: tally.rejected.clone(),
            warned: tally.warned.clone(),
            aged_count: tally.aged_count,
            aged: tally.aged.clone(),
            consequence: (tally.held_back > 0).then_some(CONSEQUENCE),
            bypasses: tally.bypasses.clone(),
            omitted: tally.omitted,
        }
    }
}
