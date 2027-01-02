//! Reviewed exceptions for `tapid check --fail-on-findings`.
//!
//! An exception excuses one finding about one exact version until a date. It never hides
//! the finding, and it never changes what an install does.

use crate::{
    provenance,
    release_age::{self, MAX_EXCEPTIONS, check_exact, deserialize_instant},
};
use serde::Deserialize;
use std::collections::BTreeSet;

pub const REASON_INSTALL_SCRIPT: &str = "INSTALL_SCRIPT";

/// Rules that can block a package in an npm lockfile.
const RULE_FINDINGS: [&str; 4] = [
    REASON_INSTALL_SCRIPT,
    release_age::REASON_COOLDOWN,
    release_age::REASON_TIMES_UNAVAILABLE,
    provenance::REASON_DOWNGRADE,
];

#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct CheckException {
    package: String,
    version: String,
    /// A rule's code or an advisory id, as the check reports it.
    finding: String,
    /// Also excuse a package that the lockfile does not record from the public npm registry.
    #[serde(default)]
    any_source: bool,
    reason: String,
    #[serde(deserialize_with = "deserialize_instant")]
    expires: i64,
}

impl CheckException {
    pub fn reason(&self) -> &str {
        &self.reason
    }

    pub fn expired(&self, now: i64) -> bool {
        now >= self.expires
    }
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct CheckPolicy {
    #[serde(default)]
    exceptions: Vec<CheckException>,
}

impl CheckPolicy {
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.exceptions.len() > MAX_EXCEPTIONS {
            return Err("too many check exceptions");
        }
        let mut seen = BTreeSet::new();
        for exception in &self.exceptions {
            check_exact(&exception.package, &exception.version, &exception.reason)?;
            if exception.finding.starts_with("MAL-") {
                return Err("a check exception cannot excuse reported malware");
            }
            if !RULE_FINDINGS.contains(&exception.finding.as_str())
                && !is_advisory_id(&exception.finding)
            {
                return Err("check exception must name a rule code or an advisory id");
            }
            if !seen.insert((&exception.package, &exception.version, &exception.finding)) {
                return Err("duplicate check exception");
            }
        }
        Ok(())
    }

    /// The exception written for this finding, which may have expired.
    pub fn exception(
        &self,
        package: &str,
        version: &str,
        finding: &str,
        from_public_npm: bool,
    ) -> Option<&CheckException> {
        self.exceptions.iter().find(|exception| {
            exception.package == package
                && exception.version == version
                && exception.finding == finding
                && (from_public_npm || exception.any_source)
        })
    }
}

/// Advisory ids are a source prefix and a number, such as `GHSA-aaaa-bbbb-cccc`.
fn is_advisory_id(id: &str) -> bool {
    id.len() <= 128
        && id
            .split_once('-')
            .is_some_and(|(prefix, rest)| !prefix.is_empty() && !rest.is_empty())
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn exception(finding: &str) -> CheckException {
        CheckException {
            package: "esbuild".into(),
            version: "0.27.2".into(),
            finding: finding.into(),
            any_source: false,
            reason: "Reviewed".into(),
            expires: 100,
        }
    }

    fn policy(exceptions: Vec<CheckException>) -> CheckPolicy {
        CheckPolicy { exceptions }
    }

    #[test]
    fn findings_are_rule_codes_or_advisory_ids_but_never_malware() {
        for (finding, valid) in [
            (REASON_INSTALL_SCRIPT, true),
            (release_age::REASON_COOLDOWN, true),
            ("GHSA-aaaa-bbbb-cccc", true),
            ("CVE-2026-1", true),
            ("MAL-2026-1", false),
            ("INSTALL_SCRIPTS", false),
            ("", false),
            ("GHSA-", false),
            ("GHSA-a b", false),
        ] {
            let result = policy(vec![exception(finding)]).validate();
            assert_eq!(result.is_ok(), valid, "{finding:?}");
        }
    }

    #[test]
    fn an_exception_is_exact_about_every_part() {
        let policy = policy(vec![exception(REASON_INSTALL_SCRIPT)]);
        let find = |package, version, finding, public| {
            policy
                .exception(package, version, finding, public)
                .is_some()
        };
        assert!(find("esbuild", "0.27.2", REASON_INSTALL_SCRIPT, true));
        assert!(!find("esbuild", "0.27.2", REASON_INSTALL_SCRIPT, false));
        assert!(!find("esbuild", "0.27.3", REASON_INSTALL_SCRIPT, true));
        assert!(!find("other", "0.27.2", REASON_INSTALL_SCRIPT, true));
        assert!(!find(
            "esbuild",
            "0.27.2",
            release_age::REASON_COOLDOWN,
            true
        ));
        let exception = exception(REASON_INSTALL_SCRIPT);
        assert!(!exception.expired(99));
        assert!(exception.expired(100));
    }
}
