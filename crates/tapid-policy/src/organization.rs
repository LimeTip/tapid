//! Rules an organization sets for all its repositories.
//!
//! Each rule either gives repositories a default they can replace, or overrules
//! them: then the committed file can make the rule stricter, never looser. This
//! module holds the format. Each rule's own module combines it with the project's.

use crate::{provenance::OrganizationProvenance, release_age::OrganizationReleaseAge};
use serde::Deserialize;

/// Unknown fields are refused, because ignoring one could drop a requirement.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct OrganizationRules {
    version: u32,
    /// Absent means the organization has no opinion on the rule.
    pub release_age: Option<OrganizationReleaseAge>,
    pub provenance: Option<OrganizationProvenance>,
}

impl OrganizationRules {
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.version != 1 {
            return Err("unsupported organization rules version");
        }
        if let Some(rule) = &self.release_age {
            rule.validate()?;
        }
        if let Some(rule) = &self.provenance {
            rule.validate()?;
        }
        Ok(())
    }
}
