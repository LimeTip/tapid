use crate::LockfileError;
use std::str::FromStr;
use tapid_core::{PackageName, RegistryOrigin};

pub(crate) fn validate_registry_url(value: &str) -> Result<(), LockfileError> {
    if value.contains('?') || value.contains('#') || value.contains('@') {
        return Err(LockfileError::InvalidUrl(value.to_owned()));
    }
    RegistryOrigin::from_str(value)
        .map(|_| ())
        .map_err(|_| LockfileError::InvalidUrl(value.to_owned()))
}

pub(crate) fn validate_artifact_url(value: &str) -> Result<(), LockfileError> {
    value
        .parse::<tapid_core::ArtifactUrl>()
        .map(|_| ())
        .map_err(|_| LockfileError::InvalidUrl(value.to_owned()))
}

/// Binds a selected download to the package it is locked for.
///
/// The npm registry always serves `/{name}/-/{file}`. Other registries that use the
/// same `/-/` separator name the package in front of it, possibly below a base path.
/// Registries with other layouts do not name the package in a checkable place.
pub(crate) fn validate_artifact_package(
    name: &PackageName,
    value: &str,
) -> Result<(), LockfileError> {
    validate_artifact_url(value)?;
    let url = url::Url::parse(value).map_err(|_| LockfileError::InvalidUrl(value.to_owned()))?;
    let path = url.path().replace("%2F", "/").replace("%40", "@");
    let expected = format!("/{name}");
    let names_package = if url.host_str() == Some("registry.npmjs.org") {
        path.strip_prefix(&expected)
            .is_some_and(|rest| rest.starts_with("/-/"))
    } else {
        path.rfind("/-/").is_none_or(|separator| {
            path[..separator]
                .strip_suffix(&expected)
                .is_some_and(|base| {
                    name.as_str().starts_with('@')
                        || !base.rsplit('/').next().unwrap_or_default().starts_with('@')
                })
        })
    };
    if names_package {
        Ok(())
    } else {
        Err(LockfileError::ArtifactUrlPackageMismatch {
            package: name.to_string(),
            url: value.to_owned(),
        })
    }
}
