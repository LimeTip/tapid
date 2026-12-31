//! Route selection and origin-scoped metadata/artifact transport caches.
use crate::application::outcome::{ErrorKind, OperationalError};

use std::sync::Arc;

use super::{
    BTreeMap, HttpsTransport, JSR, PackageName, PackageSource, RegistryOrigin, Requirement,
};

/// Alias requirements follow their actual target's route; ordinary declarations
/// retain their explicitly selected registry identity, including JSR.
pub(super) fn registry_for_requirement(
    config: &crate::registry::RegistryConfig,
    name: &str,
    requirement: &Requirement,
) -> Result<PackageSource, String> {
    if requirement.is_alias() {
        let (_, local) = super::dep_parts(name)?;
        config
            .origin_for_name(requirement.package_name(&local))
            .map(Into::into)
    } else {
        super::dependency_identity(config, name).map(|(registry, _)| registry.into())
    }
}

fn package_registry_route(
    registry_config: &crate::registry::RegistryConfig,
    registry: &RegistryOrigin,
    name: &PackageName,
) -> Result<crate::registry::RegistryRoute, OperationalError> {
    if registry.to_string() == JSR {
        return Ok(crate::registry::RegistryRoute {
            origin: registry.clone(),
            token: None,
            policy: "jsr".to_owned(),
        });
    }
    let route = registry_config.route(name.as_str())?;
    if route.origin != *registry {
        return Err(OperationalError::new(
            ErrorKind::RegistryConfiguration,
            format!(
                "registry identity mismatch for package {name}: selected {}, requested {registry}",
                route.origin
            ),
        ));
    }
    Ok(route)
}

/// Transports are shared so background metadata workers use the same
/// origin-scoped credentials as the consumer, never a wider set.
pub(super) type TransportCache = BTreeMap<(String, String), Arc<HttpsTransport>>;

pub(super) fn transport_for_route<'a>(
    cache: &'a mut TransportCache,
    route: crate::registry::RegistryRoute,
    allowed_origins: &[String],
    artifact: bool,
) -> Result<&'a HttpsTransport, OperationalError> {
    shared_transport_for_route(cache, route, allowed_origins, artifact).map(|shared| &**shared)
}

fn shared_transport_for_route<'a>(
    cache: &'a mut TransportCache,
    route: crate::registry::RegistryRoute,
    allowed_origins: &[String],
    artifact: bool,
) -> Result<&'a Arc<HttpsTransport>, OperationalError> {
    let origin = route.origin.to_string();
    let key = (origin.clone(), route.policy);
    if !cache.contains_key(&key) {
        let credentials = route
            .token
            .map(|token| vec![(origin.clone(), token)])
            .unwrap_or_default();
        let transport = if artifact {
            HttpsTransport::authenticated_artifact(allowed_origins.to_vec(), credentials)
        } else {
            HttpsTransport::authenticated_metadata(allowed_origins.to_vec(), credentials)
        }
        .map_err(|error| {
            OperationalError::from_source(ErrorKind::RegistryTransport, error)
                .context("cannot create registry transport")
        })?;
        cache.insert(key.clone(), Arc::new(transport));
    }
    Ok(cache
        .get(&key)
        .expect("transport cache entry was just found or inserted"))
}

pub(super) fn metadata_transport_handle_for_package(
    cache: &mut TransportCache,
    registry_config: &crate::registry::RegistryConfig,
    registry: &RegistryOrigin,
    name: &PackageName,
    allowed_origins: &[String],
) -> Result<Arc<HttpsTransport>, OperationalError> {
    let route = package_registry_route(registry_config, registry, name)?;
    shared_transport_for_route(cache, route, allowed_origins, false).map(Arc::clone)
}

pub(crate) fn metadata_transport_for_package<'a>(
    cache: &'a mut TransportCache,
    registry_config: &crate::registry::RegistryConfig,
    registry: &RegistryOrigin,
    name: &PackageName,
    allowed_origins: &[String],
) -> Result<&'a HttpsTransport, OperationalError> {
    let route = package_registry_route(registry_config, registry, name)?;
    transport_for_route(cache, route, allowed_origins, false)
}

pub(super) fn artifact_transport_for_package(
    cache: &mut TransportCache,
    registry_config: &crate::registry::RegistryConfig,
    registry: &RegistryOrigin,
    name: &PackageName,
    allowed_origins: &[String],
) -> Result<Arc<HttpsTransport>, OperationalError> {
    let route = package_registry_route(registry_config, registry, name)?;
    shared_transport_for_route(cache, route, allowed_origins, true).map(Arc::clone)
}

/// Resolve generated JSR bindings without changing the binding used by Node.
pub(super) fn dependency_target<F>(
    parent: &PackageSource,
    name: &PackageName,
    route: &mut F,
) -> Result<(PackageSource, PackageName), String>
where
    F: FnMut(&PackageSource, &PackageName) -> Result<PackageSource, String>,
{
    if parent.as_str() == JSR {
        if let Some(logical) = tapid_registry_client::jsr_dependency_name(name.as_str())
            .map_err(|error| error.to_string())?
        {
            return Ok((parent.clone(), logical));
        }
        // Ordinary dependencies in compatibility metadata are npm dependencies.
        let npm = super::NPM.parse().expect("constant npm source");
        return route(&npm, name).map(|source| (source, name.clone()));
    }
    route(parent, name).map(|source| (source, name.clone()))
}
