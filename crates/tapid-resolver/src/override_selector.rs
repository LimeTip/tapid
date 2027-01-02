use crate::Requirement;
use tapid_core::{PackageName, PackageVersion};

/// A key of `overrides`: a package name, optionally with a version range.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OverrideSelector {
    pub name: PackageName,
    pub versions: Option<Requirement>,
}

impl OverrideSelector {
    /// Returns whether the selector names this installed package. `name` is the name that
    /// the dependent package uses, which differs from the package's own name for an alias.
    pub fn selects(&self, name: &PackageName, version: &PackageVersion) -> bool {
        &self.name == name
            && self
                .versions
                .as_ref()
                .is_none_or(|versions| versions.matches(version))
    }
}

impl std::str::FromStr for OverrideSelector {
    type Err = String;

    fn from_str(selector: &str) -> Result<Self, String> {
        let unprefixed = selector.strip_prefix("npm:").unwrap_or(selector);
        let (name, versions) = match unprefixed.rfind('@').filter(|index| *index > 0) {
            Some(index) => (&unprefixed[..index], Some(&unprefixed[index + 1..])),
            None => (unprefixed, None),
        };
        let invalid = |error: &dyn std::fmt::Display| {
            format!("invalid override selector '{selector}': {error}")
        };
        let versions = versions
            .map(|versions| versions.parse::<Requirement>())
            .transpose()
            .map_err(|error| invalid(&error))?;
        if versions
            .as_ref()
            .is_some_and(|versions| versions.is_alias() || versions.dist_tag().is_some())
        {
            return Err(invalid(&"only a version range can follow the name"));
        }
        Ok(Self {
            name: name.parse().map_err(|error| invalid(&error))?,
            versions,
        })
    }
}
