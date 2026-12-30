//! Provenance-downgrade rule: hold back a version that has no attestation when an
//! earlier version of the same package had one.
//!
//! The rule is pure. It decides from registry metadata the caller already holds:
//! which versions report an attestation and when each was published. It verifies
//! nothing; `tapid-provenance` verifies attestations. A registry that claims an
//! attestation it cannot back is out of scope here, as it is for integrity values.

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
    #[serde(default)]
    exceptions: Vec<ProvenanceException>,
    #[serde(skip)]
    flag_bypasses: Vec<Bypass>,
    #[serde(skip, default = "project_file")]
    source: PolicySource,
}

fn project_file() -> PolicySource {
    PolicySource::ProjectFile
}

/// Values from the layer above the committed file: CLI flags.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Overlay {
    pub mode: Option<RuleMode>,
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
    /// The registry reports an attestation for this version.
    pub attested: bool,
    pub prior: Prior<'a>,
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
}

impl ProvenancePolicy {
    /// The rule Tapid applies when a project commits none.
    pub fn built_in() -> Self {
        Self {
            mode: RuleMode::Enforce,
            exceptions: Vec::new(),
            flag_bypasses: Vec::new(),
            source: PolicySource::Default,
        }
    }

    pub fn source(&self) -> PolicySource {
        self.source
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

    pub fn validate(&self) -> Result<(), &'static str> {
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
            || !overlay.bypasses.is_empty();
        if relaxes && invocation == Invocation::Unattended {
            return Err(LayerError(
                "unattended runs cannot weaken provenance policy; change the committed policy instead",
            ));
        }
        let mut layered = self.clone();
        if let Some(mode) = overlay.mode {
            layered.mode = mode;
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
            Prior::Attested(_) => match self.bypass_for(candidate, now) {
                Some(bypass) => Verdict::Allowed {
                    bypass: Some(bypass),
                },
                None if self.mode == RuleMode::Enforce => Verdict::Rejected,
                None => Verdict::Warned,
            },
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

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Finding {
    pub package: String,
    pub version: String,
    pub code: &'static str,
    /// The latest earlier version that reported an attestation.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attested_before: Option<String>,
}

/// Accumulates verdicts so one install can report what the rule did.
#[derive(Clone, Debug, Default)]
pub struct Tally {
    evaluated: u64,
    held_back: u64,
    omitted: u64,
    unchecked_count: u64,
    rejected: Vec<Finding>,
    warned: Vec<Finding>,
    unchecked: Vec<Finding>,
    kept_locked: u64,
    bypasses: Vec<Bypass>,
}

impl Tally {
    /// A version the existing lockfile already selects. It is never held back.
    pub fn record_locked(&mut self) {
        self.kept_locked += 1;
    }

    pub fn record(&mut self, candidate: &Candidate<'_>, verdict: &Verdict) {
        let finding = || Finding {
            package: candidate.package.to_owned(),
            version: candidate.version.to_owned(),
            code: REASON_DOWNGRADE,
            attested_before: match candidate.prior {
                Prior::Attested(version) => Some(version.to_owned()),
                _ => None,
            },
        };
        let list = |target: &mut Vec<Finding>, omitted: &mut u64| {
            if target.len() < MAX_LISTED {
                target.push(finding());
            } else {
                *omitted += 1;
            }
        };
        match verdict {
            Verdict::Skipped => return,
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
            Verdict::Warned => list(&mut self.warned, &mut self.omitted),
            Verdict::Rejected => {
                self.held_back += 1;
                list(&mut self.rejected, &mut self.omitted);
            }
        }
        self.evaluated += 1;
    }
}

/// Stable JSON for one install: the rule that ran, what it held back or warned
/// about, and every bypass with its reason and source.
#[derive(Clone, Debug, Serialize)]
pub struct ProvenanceReport {
    pub rule: &'static str,
    pub mode: RuleMode,
    pub source: PolicySource,
    pub evaluated: u64,
    pub held_back: u64,
    /// Versions the existing lockfile already selects; never held back.
    pub kept_locked: u64,
    /// Candidates whose publication order could not be decided.
    pub unchecked_count: u64,
    pub unchecked: Vec<Finding>,
    pub rejected: Vec<Finding>,
    pub warned: Vec<Finding>,
    pub bypasses: Vec<Bypass>,
    /// Findings beyond the listing bound; counts above remain exact for held back.
    pub omitted: u64,
}

impl ProvenancePolicy {
    pub fn report(&self, tally: &Tally) -> ProvenanceReport {
        ProvenanceReport {
            rule: "provenance",
            mode: self.mode,
            source: self.source,
            evaluated: tally.evaluated,
            held_back: tally.held_back,
            kept_locked: tally.kept_locked,
            unchecked_count: tally.unchecked_count,
            unchecked: tally.unchecked.clone(),
            rejected: tally.rejected.clone(),
            warned: tally.warned.clone(),
            bypasses: tally.bypasses.clone(),
            omitted: tally.omitted,
        }
    }
}
