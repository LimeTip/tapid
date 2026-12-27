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
const MAX_EXCEPTIONS: usize = 256;
const MAX_REASON_BYTES: usize = 256;

pub const REASON_COOLDOWN: &str = "POLICY_RELEASE_AGE_COOLDOWN";
pub const REASON_UNKNOWN: &str = "POLICY_RELEASE_AGE_UNKNOWN";

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseAgeException {
    package: String,
    version: String,
    reason: String,
    #[serde(deserialize_with = "deserialize_instant")]
    expires: i64,
}

fn deserialize_instant<'de, D: Deserializer<'de>>(deserializer: D) -> Result<i64, D::Error> {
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

/// Checked-in release-age rule.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct ReleaseAgePolicy {
    mode: RuleMode,
    #[serde(default = "default_cooldown")]
    cooldown_seconds: u64,
    #[serde(default)]
    exceptions: Vec<ReleaseAgeException>,
    #[serde(skip)]
    flag_bypasses: Vec<Bypass>,
}

fn default_cooldown() -> u64 {
    DEFAULT_COOLDOWN_SECONDS
}

/// Where a bypass came from. Reports always say which.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BypassSource {
    PolicyFile,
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
    /// The rule as it stands when a project commits none: off, with the default cooldown.
    pub fn disabled() -> Self {
        Self {
            mode: RuleMode::Off,
            cooldown_seconds: DEFAULT_COOLDOWN_SECONDS,
            exceptions: Vec::new(),
            flag_bypasses: Vec::new(),
        }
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
        if candidate.lowest_fixed_versions.contains(&candidate.version) {
            return Verdict::Allowed {
                fast_path: true,
                bypass: None,
            };
        }
        let code = if candidate.published_at.is_some() {
            REASON_COOLDOWN
        } else {
            REASON_UNKNOWN
        };
        match self.mode {
            RuleMode::Enforce => Verdict::Rejected { code },
            _ => Verdict::Warned { code },
        }
    }

    fn bypass_for(&self, candidate: &Candidate<'_>, now: i64) -> Option<Bypass> {
        let file = self
            .exceptions
            .iter()
            .find(|e| {
                e.package == candidate.package && e.version == candidate.version && now < e.expires
            })
            .map(|e| Bypass {
                package: e.package.clone(),
                version: e.version.clone(),
                reason: e.reason.clone(),
                source: BypassSource::PolicyFile,
            });
        file.or_else(|| {
            self.flag_bypasses
                .iter()
                .find(|b| b.package == candidate.package && b.version == candidate.version)
                .cloned()
        })
    }
}

fn check_exact(package: &str, version: &str, reason: &str) -> Result<(), &'static str> {
    if package.is_empty() || package.len() > 214 || package.chars().any(char::is_whitespace) {
        return Err("invalid package name in release-age bypass");
    }
    if !is_exact_version(version) {
        return Err("release-age bypass must name one exact version");
    }
    if reason.trim().is_empty() || reason.len() > MAX_REASON_BYTES {
        return Err("release-age bypass needs a reason of at most 256 bytes");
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

const MAX_LISTED: usize = 100;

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
    bypasses: Vec<Bypass>,
}

impl Tally {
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
            Verdict::Allowed { fast_path, bypass } => {
                if *fast_path {
                    list(&mut self.fast_path, &mut self.omitted, REASON_COOLDOWN);
                }
                if let Some(bypass) = bypass {
                    if self.bypasses.len() < MAX_LISTED {
                        self.bypasses.push(bypass.clone());
                    } else {
                        self.omitted += 1;
                    }
                }
            }
            Verdict::Warned { code } => list(&mut self.warned, &mut self.omitted, code),
            Verdict::Rejected { code } => {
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
    pub rule: &'static str,
    pub mode: RuleMode,
    pub cooldown_seconds: u64,
    pub evaluated: u64,
    pub held_back: u64,
    pub rejected: Vec<Finding>,
    pub warned: Vec<Finding>,
    pub fast_path: Vec<Finding>,
    pub bypasses: Vec<Bypass>,
    /// Findings beyond the listing bound; counts above remain exact for held back.
    pub omitted: u64,
}

impl ReleaseAgePolicy {
    pub fn report(&self, tally: &Tally) -> ReleaseAgeReport {
        ReleaseAgeReport {
            rule: "release-age",
            mode: self.mode,
            cooldown_seconds: self.cooldown_seconds,
            evaluated: tally.evaluated,
            held_back: tally.held_back,
            rejected: tally.rejected.clone(),
            warned: tally.warned.clone(),
            fast_path: tally.fast_path.clone(),
            bypasses: tally.bypasses.clone(),
            omitted: tally.omitted,
        }
    }
}
