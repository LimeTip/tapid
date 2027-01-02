use crate::{
    HttpResponse, HttpTransport, MetadataError, PackagePlatform, RegistryArtifact,
    RegistryClientError, RegistryKind, RegistryPackageId, TransportError,
    artifact::download_artifact,
    response::{json_object, json_response},
    transport::request_url_is_safe,
};
use std::collections::{BTreeMap, BTreeSet};
use tapid_core::{PackageName, PackageVersion, RegistryOrigin};
use url::Url;

const NPM_INSTALL_V1_ACCEPT: &str = "application/vnd.npm.install-v1+json";
const NPM_FULL_METADATA_ACCEPT: &str = "application/json";

mod inspection;
mod packument;
pub use inspection::{NPM_ATTESTATION_MAX_BYTES, NpmPackageEvidence};

/// Read-only npm metadata and artifact client over an injected transport.
pub struct NpmRegistry<T> {
    transport: T,
    origin: RegistryOrigin,
}
impl<T: HttpTransport> NpmRegistry<T> {
    /// Creates a client bound to one canonical npm registry origin.
    pub fn new(transport: T, origin: RegistryOrigin) -> Self {
        Self { transport, origin }
    }
    /// Fetches abbreviated npm metadata and excludes versions without integrity.
    pub fn fetch(&self, package: &str) -> Result<Vec<RegistryArtifact>, RegistryClientError> {
        self.fetch_with_options(package, false)
    }
    /// Fetches abbreviated npm metadata with an explicit integrity compatibility policy.
    ///
    /// When `allow_missing_integrity` is false, versions without registry-declared
    /// SHA-512 integrity are excluded. Setting it to true preserves those versions
    /// for a caller that separately warns and records the weaker trust property.
    pub fn fetch_with_options(
        &self,
        package: &str,
        allow_missing_integrity: bool,
    ) -> Result<Vec<RegistryArtifact>, RegistryClientError> {
        self.fetch_inner(package, allow_missing_integrity, None)
    }
    /// Like [`Self::fetch_with_options`], but each artifact carries a registry-reported
    /// publication time bound. Abbreviated npm metadata has no per-version times, but
    /// it does carry the packument's `modified` time, which the registry sets on every
    /// write and which is never earlier than any version's publication. When
    /// `modified` is before `quiet_before` (Unix seconds), every version is at least
    /// that old, so each gets `modified` as its time and the abbreviated response is
    /// enough. Otherwise, or when `modified` is missing or unparsable, the full
    /// packument is fetched for exact per-version times. The stamped time can only
    /// understate a version's age, never overstate it.
    pub fn fetch_with_publication_times(
        &self,
        package: &str,
        allow_missing_integrity: bool,
        quiet_before: i64,
    ) -> Result<Vec<RegistryArtifact>, RegistryClientError> {
        self.fetch_inner(package, allow_missing_integrity, Some(quiet_before))
    }
    fn fetch_inner(
        &self,
        package: &str,
        allow_missing_integrity: bool,
        quiet_before: Option<i64>,
    ) -> Result<Vec<RegistryArtifact>, RegistryClientError> {
        let name: PackageName = package.parse().map_err(|_| {
            RegistryClientError::Metadata(MetadataError::InvalidPackageName(package.into()))
        })?;
        let url = format!("{}/{}", self.origin, package.replace('/', "%2F"));
        let response = self
            .transport
            .get_with_accept(&url, NPM_INSTALL_V1_ACCEPT)
            .map_err(RegistryClientError::Transport)?;
        if response.status == 404 {
            // A package may exist only in obsolete dependency metadata. Treat
            // an exact not-found response as no candidates so graph selection
            // decides whether the missing package is relevant.
            return Ok(Vec::new());
        }
        let mut abbreviated =
            packument::parse(json_response(&response)?).map_err(RegistryClientError::Metadata)?;
        let needs_libc = needs_full_libc_metadata(&abbreviated, &name)?;
        let quiet_modified = quiet_before.and_then(|limit| {
            let text = abbreviated.get("modified")?.as_str()?;
            let modified =
                time::OffsetDateTime::parse(text, &time::format_description::well_known::Rfc3339)
                    .ok()?;
            (modified.unix_timestamp() < limit).then(|| text.to_owned())
        });
        if quiet_before.is_none() && !needs_libc {
            return parse_npm_object(&self.origin, &name, abbreviated, allow_missing_integrity);
        }
        if let Some(modified) = quiet_modified
            && !needs_libc
        {
            let times = abbreviated
                .get("versions")
                .and_then(serde_json::Value::as_object)
                .map(|versions| {
                    versions
                        .keys()
                        .map(|version| (version.clone(), serde_json::Value::from(modified.clone())))
                        .collect::<serde_json::Map<_, _>>()
                })
                .unwrap_or_default();
            abbreviated.insert("time".into(), serde_json::Value::Object(times));
            return parse_npm_object(&self.origin, &name, abbreviated, allow_missing_integrity);
        }
        let full_response = match self
            .transport
            .get_with_accept(&url, NPM_FULL_METADATA_ACCEPT)
        {
            Ok(response) => response,
            // A packument over the response bound cannot give exact times. Keep the
            // abbreviated candidates without times, marked so the caller reports them as
            // times-unavailable (held back under enforce) instead of failing the install.
            Err(crate::TransportError::TooLarge { .. })
                if quiet_before.is_some() && !needs_libc =>
            {
                let mut artifacts =
                    parse_npm_object(&self.origin, &name, abbreviated, allow_missing_integrity)?;
                for artifact in &mut artifacts {
                    artifact.publication_times_unavailable = true;
                }
                return Ok(artifacts);
            }
            Err(error) => return Err(RegistryClientError::Transport(error)),
        };
        let full = packument::parse(json_response(&full_response)?)
            .map_err(RegistryClientError::Metadata)?;
        if quiet_before.is_some() {
            // The full document carries the times and the platform fields itself.
            return parse_npm_object(&self.origin, &name, full, allow_missing_integrity);
        }
        let enriched_body = merge_full_libc_metadata(abbreviated, full, &name)?;
        parse_npm_object(&self.origin, &name, enriched_body, allow_missing_integrity)
    }
    /// Downloads one validated artifact URL through this registry's transport policy.
    pub fn download_artifact(
        &self,
        artifact_url: &str,
    ) -> Result<HttpResponse, RegistryClientError> {
        download_artifact(&self.transport, artifact_url)
    }
}

fn needs_full_libc_metadata(
    root: &serde_json::Map<String, serde_json::Value>,
    expected_name: &PackageName,
) -> Result<bool, RegistryClientError> {
    if root
        .get("name")
        .and_then(serde_json::Value::as_str)
        .is_some_and(|name| name != expected_name.to_string())
    {
        return Err(RegistryClientError::Metadata(
            MetadataError::ConflictingField("name".into()),
        ));
    }
    let Some(versions) = root.get("versions").and_then(serde_json::Value::as_object) else {
        return Ok(false);
    };
    for entry in versions.values() {
        let Some(entry) = entry.as_object() else {
            return Ok(false);
        };
        if entry.contains_key("libc") {
            continue;
        }
        let (Ok(os), Ok(cpu)) = (
            parse_platform_list(entry.get("os"), "os"),
            parse_platform_list(entry.get("cpu"), "cpu"),
        ) else {
            continue;
        };
        let may_run_on_linux = os.is_empty()
            || os.iter().any(|platform| platform == "linux")
            || (!os.iter().any(|platform| !platform.starts_with('!'))
                && !os.iter().any(|platform| platform == "!linux"));
        if may_run_on_linux && (!os.is_empty() || !cpu.is_empty()) {
            return Ok(true);
        }
    }
    Ok(false)
}

fn merge_full_libc_metadata(
    mut abbreviated: serde_json::Map<String, serde_json::Value>,
    full: serde_json::Map<String, serde_json::Value>,
    expected_name: &PackageName,
) -> Result<serde_json::Map<String, serde_json::Value>, RegistryClientError> {
    let expected_name = expected_name.to_string();
    for root in [&abbreviated, &full] {
        if root
            .get("name")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|name| name != expected_name)
        {
            return Err(RegistryClientError::Metadata(
                MetadataError::ConflictingField("name".into()),
            ));
        }
    }
    let full_versions = full
        .get("versions")
        .and_then(serde_json::Value::as_object)
        .ok_or_else(|| {
            RegistryClientError::Metadata(MetadataError::MissingField("versions".into()))
        })?;
    let abbreviated_versions = abbreviated
        .get_mut("versions")
        .and_then(serde_json::Value::as_object_mut)
        .ok_or_else(|| {
            RegistryClientError::Metadata(MetadataError::InvalidJson(
                "versions must be an object".into(),
            ))
        })?;
    for (version, value) in abbreviated_versions {
        let Some(entry) = value.as_object_mut() else {
            return Err(RegistryClientError::Metadata(MetadataError::InvalidJson(
                "version entry must be an object".into(),
            )));
        };
        if entry.contains_key("libc") {
            continue;
        }
        let (Ok(os), Ok(cpu)) = (
            parse_platform_list(entry.get("os"), "os"),
            parse_platform_list(entry.get("cpu"), "cpu"),
        ) else {
            continue;
        };
        let may_run_on_linux = os.is_empty()
            || os.iter().any(|platform| platform == "linux")
            || (!os.iter().any(|platform| !platform.starts_with('!'))
                && !os.iter().any(|platform| platform == "!linux"));
        if !may_run_on_linux || (os.is_empty() && cpu.is_empty()) {
            continue;
        }
        let full_entry = full_versions
            .get(version)
            .and_then(serde_json::Value::as_object)
            .ok_or_else(|| {
                RegistryClientError::Metadata(MetadataError::MissingField(format!(
                    "versions.{version}"
                )))
            })?;
        if full_entry
            .get("name")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|name| name != expected_name)
            || full_entry
                .get("version")
                .and_then(serde_json::Value::as_str)
                != Some(version.as_str())
        {
            return Err(RegistryClientError::Metadata(
                MetadataError::ConflictingField("version".into()),
            ));
        }
        let abbreviated_dist = entry
            .get("dist")
            .and_then(serde_json::Value::as_object)
            .ok_or_else(|| {
                RegistryClientError::Metadata(MetadataError::MissingField("dist".into()))
            })?;
        let full_dist = full_entry
            .get("dist")
            .and_then(serde_json::Value::as_object)
            .ok_or_else(|| {
                RegistryClientError::Metadata(MetadataError::MissingField("dist".into()))
            })?;
        for field in ["tarball", "integrity"] {
            if abbreviated_dist.get(field) != full_dist.get(field) {
                return Err(RegistryClientError::Metadata(
                    MetadataError::ConflictingField(format!("dist.{field}")),
                ));
            }
        }
        if let Some(libc) = full_entry.get("libc") {
            parse_platform_list(Some(libc), "libc")?;
            entry.insert("libc".into(), libc.clone());
        }
    }
    Ok(abbreviated)
}

fn required_str<'a>(
    object: &'a serde_json::Map<String, serde_json::Value>,
    key: &str,
) -> Result<&'a str, MetadataError> {
    object
        .get(key)
        .and_then(serde_json::Value::as_str)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| MetadataError::MissingField(key.into()))
}

#[cfg(test)]
fn parse_npm(
    origin: &RegistryOrigin,
    name: &PackageName,
    body: &[u8],
    allow_missing_integrity: bool,
) -> Result<Vec<RegistryArtifact>, RegistryClientError> {
    let root = packument::parse(body).map_err(RegistryClientError::Metadata)?;
    parse_npm_object(origin, name, root, allow_missing_integrity)
}

pub(super) fn parse_npm_object(
    origin: &RegistryOrigin,
    name: &PackageName,
    root: serde_json::Map<String, serde_json::Value>,
    allow_missing_integrity: bool,
) -> Result<Vec<RegistryArtifact>, RegistryClientError> {
    if let Some(metadata_name) = root.get("name").and_then(|value| value.as_str())
        && metadata_name != name.to_string()
    {
        return Err(RegistryClientError::Metadata(
            MetadataError::ConflictingField("name".into()),
        ));
    }
    let tags = root
        .get("dist-tags")
        .map(|value| {
            let object = value
                .as_object()
                .ok_or_else(|| MetadataError::InvalidJson("dist-tags must be an object".into()))?;
            Ok::<_, MetadataError>(
                object
                    .iter()
                    .filter_map(|(tag, value)| {
                        // Match version-key handling: unusable targets are not candidates.
                        let version = value.as_str()?.parse::<PackageVersion>().ok()?;
                        Some((tag.clone(), version))
                    })
                    .collect::<BTreeMap<_, _>>(),
            )
        })
        .transpose()
        .map_err(RegistryClientError::Metadata)?
        .unwrap_or_default();
    let Some(versions) = root.get("versions") else {
        let metadata_name_matches =
            root.get("name").and_then(|value| value.as_str()) == Some(name.to_string().as_str());
        let is_abbreviated_tombstone = root
            .get("modified")
            .and_then(|value| value.as_str())
            .is_some_and(|modified| !modified.is_empty())
            && root.keys().all(|key| key == "name" || key == "modified");
        let is_full_tombstone = root.get("_id").and_then(|value| value.as_str())
            == Some(name.to_string().as_str())
            && root
                .get("_rev")
                .and_then(|value| value.as_str())
                .is_some_and(|revision| !revision.is_empty())
            && root
                .get("time")
                .and_then(|value| value.as_object())
                .is_some_and(|time| {
                    time.get("modified")
                        .and_then(|value| value.as_str())
                        .is_some_and(|modified| !modified.is_empty())
                        && time
                            .get("unpublished")
                            .is_some_and(serde_json::Value::is_object)
                });
        let is_tombstone = metadata_name_matches && (is_abbreviated_tombstone || is_full_tombstone);
        if is_tombstone {
            // npm serves abbreviated and full tombstones for fully unpublished packages.
            return Ok(Vec::new());
        }
        return Err(RegistryClientError::Metadata(MetadataError::MissingField(
            "versions".into(),
        )));
    };
    let versions = versions.as_object().ok_or_else(|| {
        RegistryClientError::Metadata(MetadataError::InvalidJson(
            "versions must be an object".into(),
        ))
    })?;
    let mut artifacts = Vec::new();
    let mut undeclared_integrity = false;
    let mut declared_integrity = false;
    for (key, value) in versions {
        let Ok(version) = key.parse::<PackageVersion>() else {
            continue;
        };
        let version_entry = value.as_object().ok_or_else(|| {
            RegistryClientError::Metadata(MetadataError::InvalidJson(
                "version entry must be an object".into(),
            ))
        })?;

        if version_entry
            .get("version")
            .and_then(|value| value.as_str())
            != Some(key)
        {
            return Err(RegistryClientError::Metadata(
                MetadataError::ConflictingField("version".into()),
            ));
        }
        if version_entry
            .get("name")
            .and_then(|value| value.as_str())
            .is_some_and(|metadata_name| metadata_name != name.to_string())
        {
            return Err(RegistryClientError::Metadata(
                MetadataError::ConflictingField("name".into()),
            ));
        }
        let dist = version_entry
            .get("dist")
            .and_then(|value| value.as_object())
            .ok_or_else(|| {
                RegistryClientError::Metadata(MetadataError::MissingField("dist".into()))
            })?;
        let artifact_url = required_str(dist, "tarball").map_err(RegistryClientError::Metadata)?;
        let integrity = match dist.get("integrity") {
            None if allow_missing_integrity => None,
            // Historical npm records may predate integrity metadata. Exclude those
            // records rather than making newer verifiable releases unusable.
            None => {
                undeclared_integrity = true;
                continue;
            }
            Some(value) => {
                declared_integrity = true;
                let value = value.as_str().ok_or_else(|| {
                    RegistryClientError::Metadata(MetadataError::InvalidIntegrity(key.clone()))
                })?;
                Some(value.parse().map_err(|_| {
                    RegistryClientError::Metadata(MetadataError::InvalidIntegrity(value.into()))
                })?)
            }
        };
        let parsed_artifact_url = Url::parse(artifact_url).map_err(|_| {
            RegistryClientError::Metadata(MetadataError::InvalidArtifact(artifact_url.into()))
        })?;
        if !request_url_is_safe(artifact_url, &parsed_artifact_url) {
            return Err(RegistryClientError::Metadata(
                MetadataError::InvalidArtifact(artifact_url.into()),
            ));
        }
        let artifact_url = artifact_url.to_owned();
        let mut dependencies = parse_dependencies(version_entry.get("dependencies"))?;
        let mut peer_dependencies = parse_dependencies(version_entry.get("peerDependencies"))?;
        let mut optional_peer_dependencies = parse_optional_peer_dependencies(
            &peer_dependencies,
            version_entry.get("peerDependenciesMeta"),
        )?;
        let mut optional_dependencies =
            parse_dependencies(version_entry.get("optionalDependencies"))?;
        dependencies.retain(|name, _| !optional_dependencies.contains_key(name));
        // The archive carries its own copies of these, so nothing is selected for them.
        let bundled = bundled_dependencies(
            version_entry,
            dependencies.keys().chain(optional_dependencies.keys()),
        );
        dependencies.retain(|name, _| !bundled.contains(name));
        optional_dependencies.retain(|name, _| !bundled.contains(name));
        // A package that also depends on its peer uses its own dependency, as in npm.
        peer_dependencies.retain(|name, _| {
            !bundled.contains(name)
                && !dependencies.contains_key(name)
                && !optional_dependencies.contains_key(name)
        });
        optional_peer_dependencies.retain(|name| peer_dependencies.contains_key(name));
        let platform = match (
            parse_platform_list(version_entry.get("os"), "os"),
            parse_platform_list(version_entry.get("cpu"), "cpu"),
            parse_platform_list(version_entry.get("libc"), "libc"),
        ) {
            (Ok(os), Ok(cpu), Ok(libc)) => PackagePlatform { os, cpu, libc },
            _ => continue,
        };
        let published_at = root
            .get("time")
            .and_then(serde_json::Value::as_object)
            .and_then(|times| times.get(&version.to_string()))
            .and_then(serde_json::Value::as_str)
            .and_then(|text| {
                time::OffsetDateTime::parse(text, &time::format_description::well_known::Rfc3339)
                    .ok()
            })
            .map(time::OffsetDateTime::unix_timestamp);
        // Only SLSA provenance counts. npm also lists a registry-signed "publish"
        // attestation under the same URL, which says nothing about the build.
        let has_attestation = dist
            .get("attestations")
            .and_then(|attestations| attestations.get("provenance"))
            .and_then(|provenance| provenance.get("predicateType"))
            .and_then(serde_json::Value::as_str)
            == Some("https://slsa.dev/provenance/v1");
        let attestation_url = dist
            .get("attestations")
            .filter(|_| has_attestation)
            .and_then(|attestations| attestations.get("url"))
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned);
        artifacts.push(RegistryArtifact {
            published_at,
            has_attestation,
            attestation_url,
            publication_times_unavailable: false,
            dist_tags: tags
                .iter()
                .filter(|(_, target)| *target == &version)
                .map(|(tag, _)| tag.clone())
                .collect(),
            identity: RegistryPackageId::from_source(origin.clone().into(), name.clone(), version),
            artifact_url,
            integrity,
            dependencies,
            peer_dependencies,
            optional_peer_dependencies,
            optional_dependencies,
            platform,
            registry_kind: RegistryKind::Npm,
        });
    }
    if undeclared_integrity && !declared_integrity {
        return Err(RegistryClientError::Metadata(
            MetadataError::UndeclaredIntegrity(name.to_string()),
        ));
    }
    artifacts.sort_by_key(|artifact| std::cmp::Reverse(artifact.identity.version.clone()));
    Ok(artifacts)
}

/// Names of the dependencies inside the archive. npm accepts both spellings, and `true`
/// for every dependency. It never packs a package that is only a peer, even when listed.
fn bundled_dependencies<'a>(
    version: &serde_json::Map<String, serde_json::Value>,
    dependencies: impl Iterator<Item = &'a String>,
) -> BTreeSet<String> {
    let value = version
        .get("bundleDependencies")
        .or_else(|| version.get("bundledDependencies"));
    match value {
        Some(serde_json::Value::Bool(true)) => dependencies.cloned().collect(),
        Some(serde_json::Value::Array(names)) => dependencies
            .filter(|name| names.iter().any(|bundled| bundled == name.as_str()))
            .cloned()
            .collect(),
        _ => BTreeSet::new(),
    }
}

fn parse_platform_list(
    value: Option<&serde_json::Value>,
    field: &str,
) -> Result<Vec<String>, RegistryClientError> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    let values: Vec<&str> = if let Some(value) = value.as_str() {
        vec![value]
    } else if let Some(values) = value.as_array() {
        values
            .iter()
            .map(serde_json::Value::as_str)
            .collect::<Option<Vec<_>>>()
            .ok_or_else(|| {
                RegistryClientError::Metadata(MetadataError::InvalidDependency(field.into()))
            })?
    } else {
        return Err(RegistryClientError::Metadata(
            MetadataError::InvalidDependency(field.into()),
        ));
    };
    if values.len() > 32
        || values.iter().any(|value| {
            value.is_empty()
                || value.len() > 32
                || !value.is_ascii()
                || !value
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"_!.-".contains(&byte))
        })
    {
        return Err(RegistryClientError::Metadata(
            MetadataError::InvalidDependency(field.into()),
        ));
    }
    Ok(values.into_iter().map(str::to_owned).collect())
}

// Names stay as published: one version with an unusable name must not hide the
// package's other versions. Candidate normalization rejects that version.
fn parse_dependencies(
    value: Option<&serde_json::Value>,
) -> Result<BTreeMap<String, String>, RegistryClientError> {
    let Some(value) = value else {
        return Ok(BTreeMap::new());
    };
    let object = value.as_object().ok_or_else(|| {
        RegistryClientError::Metadata(MetadataError::InvalidDependency("dependencies".into()))
    })?;
    object
        .iter()
        .map(|(name, requirement)| {
            let requirement = requirement.as_str().ok_or_else(|| {
                RegistryClientError::Metadata(MetadataError::InvalidDependency(name.clone()))
            })?;
            Ok((name.clone(), requirement.to_owned()))
        })
        .collect()
}

fn parse_optional_peer_dependencies(
    peer_dependencies: &BTreeMap<String, String>,
    value: Option<&serde_json::Value>,
) -> Result<BTreeSet<String>, RegistryClientError> {
    let Some(value) = value else {
        return Ok(BTreeSet::new());
    };
    let metadata = value.as_object().ok_or_else(|| {
        RegistryClientError::Metadata(MetadataError::InvalidDependency(
            "peerDependenciesMeta".into(),
        ))
    })?;
    peer_dependencies
        .keys()
        .filter_map(|name| {
            let value = metadata.get(name)?;
            Some((name, value))
        })
        .map(|(name, value)| {
            let entry = value.as_object().ok_or_else(|| {
                RegistryClientError::Metadata(MetadataError::InvalidDependency(format!(
                    "peerDependenciesMeta.{name}"
                )))
            })?;
            match entry.get("optional") {
                None | Some(serde_json::Value::Bool(false)) => Ok(None),
                Some(serde_json::Value::Bool(true)) => Ok(Some(name.clone())),
                Some(_) => Err(RegistryClientError::Metadata(
                    MetadataError::InvalidDependency(format!(
                        "peerDependenciesMeta.{name}.optional"
                    )),
                )),
            }
        })
        .collect::<Result<Vec<_>, _>>()
        .map(|values| values.into_iter().flatten().collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TransportError;

    #[test]
    fn dist_tags_preserve_exact_targets_and_skip_unusable_targets() {
        let origin = "https://registry.npmjs.org".parse().unwrap();
        let name = "pkg".parse().unwrap();
        let body = serde_json::json!({"name":"pkg", "dist-tags":{"next":"2.0.0-beta.1", "latest":"1.0.0", "missing":"3.0.0"}, "versions": {
            "1.0.0": {"name":"pkg", "version":"1.0.0", "dist":{"tarball":"https://registry.npmjs.org/pkg/-/pkg-1.tgz"}},
            "2.0.0-beta.1": {"name":"pkg", "version":"2.0.0-beta.1", "dist":{"tarball":"https://registry.npmjs.org/pkg/-/pkg-2.tgz"}}
        }});
        let artifacts =
            parse_npm(&origin, &name, &serde_json::to_vec(&body).unwrap(), true).unwrap();
        assert_eq!(artifacts.len(), 2);
        for artifact in artifacts {
            let expected = if artifact.identity.version.to_string() == "1.0.0" {
                "latest"
            } else {
                "next"
            };
            assert_eq!(artifact.dist_tags, BTreeSet::from([expected.into()]));
        }
        for target in [
            serde_json::json!(123),
            serde_json::json!(null),
            serde_json::json!("^1"),
            serde_json::json!("1.0.0+build"),
        ] {
            let mut mixed = body.clone();
            mixed["dist-tags"]["latest"] = target;
            let artifacts =
                parse_npm(&origin, &name, &serde_json::to_vec(&mixed).unwrap(), true).unwrap();
            assert_eq!(artifacts.len(), 2);
            assert!(
                artifacts
                    .iter()
                    .all(|artifact| !artifact.dist_tags.contains("latest"))
            );
            assert!(
                artifacts
                    .iter()
                    .any(|artifact| artifact.dist_tags.contains("next"))
            );
        }
        for tags in [
            serde_json::json!([]),
            serde_json::json!(null),
            serde_json::json!("latest"),
        ] {
            let mut invalid = body.clone();
            invalid["dist-tags"] = tags;
            assert!(
                parse_npm(&origin, &name, &serde_json::to_vec(&invalid).unwrap(), true).is_err()
            );
        }
    }

    pub(super) struct Fake {
        body: Vec<u8>,
        url: String,
        status: u16,
        content_type: Option<String>,
        pub(super) expected_accept: Option<&'static str>,
    }
    impl HttpTransport for Fake {
        fn get_with_accept(&self, url: &str, accept: &str) -> Result<HttpResponse, TransportError> {
            if let Some(expected) = self.expected_accept {
                assert_eq!(accept, expected);
            }
            self.get(url)
        }
        fn get(&self, url: &str) -> Result<HttpResponse, TransportError> {
            assert_eq!(url, self.url);
            Ok(HttpResponse {
                status: self.status,
                content_type: self.content_type.clone(),
                body: self.body.clone(),
            })
        }
    }
    pub(super) fn fake(body: &[u8], url: &str) -> Fake {
        Fake {
            body: body.to_vec(),
            url: url.into(),
            status: 200,
            content_type: Some("application/json; charset=utf-8".into()),
            expected_accept: None,
        }
    }

    struct LibcFallbackFake {
        abbreviated: Vec<u8>,
        full: Vec<u8>,
        url: String,
        accepts: std::sync::Mutex<Vec<String>>,
    }
    impl HttpTransport for LibcFallbackFake {
        fn get(&self, _url: &str) -> Result<HttpResponse, TransportError> {
            panic!("npm metadata must use accept-aware requests")
        }

        fn get_with_accept(&self, url: &str, accept: &str) -> Result<HttpResponse, TransportError> {
            assert_eq!(url, self.url);
            self.accepts.lock().unwrap().push(accept.to_owned());
            let body = match accept {
                NPM_INSTALL_V1_ACCEPT => self.abbreviated.clone(),
                "application/json" => self.full.clone(),
                other => panic!("unexpected Accept header: {other}"),
            };
            Ok(HttpResponse {
                status: 200,
                content_type: Some("application/json".into()),
                body,
            })
        }
    }

    struct OversizedFullFake {
        abbreviated: Vec<u8>,
    }
    impl HttpTransport for OversizedFullFake {
        fn get(&self, _url: &str) -> Result<HttpResponse, TransportError> {
            panic!("npm metadata must use accept-aware requests")
        }
        fn get_with_accept(
            &self,
            _url: &str,
            accept: &str,
        ) -> Result<HttpResponse, TransportError> {
            match accept {
                "application/json" => Err(TransportError::TooLarge { limit: 1 }),
                _ => Ok(HttpResponse {
                    status: 200,
                    content_type: Some("application/json".into()),
                    body: self.abbreviated.clone(),
                }),
            }
        }
    }

    #[test]
    fn only_slsa_provenance_counts_as_an_attestation() {
        let integrity = "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==";
        let version = |v: &str, attestations: serde_json::Value| {
            let mut dist = serde_json::json!({"tarball": format!("https://cdn.example/{v}.tgz"), "integrity": integrity});
            if !attestations.is_null() {
                dist["attestations"] = attestations;
            }
            serde_json::json!({"name": "foo", "version": v, "dist": dist})
        };
        let url = "https://registry.npmjs.org/-/npm/v1/attestations/foo@1.0.0";
        let body = serde_json::json!({"name": "foo", "versions": {
            "1.0.0": version("1.0.0", serde_json::json!({"url": url, "provenance": {"predicateType": "https://slsa.dev/provenance/v1"}})),
            "1.1.0": version("1.1.0", serde_json::json!({"url": url})),
            "1.2.0": version("1.2.0", serde_json::Value::Null),
            "1.3.0": version("1.3.0", serde_json::json!({"url": url, "provenance": {"predicateType": "https://example.test/other"}})),
        }});
        let origin: RegistryOrigin = "https://registry.npmjs.org".parse().unwrap();
        let name = "foo".parse().unwrap();
        let artifacts =
            parse_npm(&origin, &name, &serde_json::to_vec(&body).unwrap(), false).unwrap();
        let attested: Vec<String> = artifacts
            .iter()
            .filter(|artifact| artifact.has_attestation)
            .map(|artifact| artifact.identity.version.to_string())
            .collect();
        assert_eq!(attested, ["1.0.0"]);
        for artifact in &artifacts {
            let expected = artifact.has_attestation.then(|| url.to_owned());
            assert_eq!(artifact.attestation_url, expected);
        }
    }

    #[test]
    fn an_oversized_full_packument_falls_back_to_unknown_publication_times() {
        let integrity = "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==";
        let abbreviated = serde_json::to_vec(&serde_json::json!({
            "name":"foo","versions":{"1.0.0":{"name":"foo","version":"1.0.0",
            "dist":{"tarball":"https://cdn.example/1.tgz","integrity":integrity}}}
        }))
        .unwrap();
        let origin: RegistryOrigin = "https://registry.npmjs.org".parse().unwrap();
        let artifacts = NpmRegistry::new(&OversizedFullFake { abbreviated }, origin)
            .fetch_with_publication_times("foo", false, 0)
            .unwrap();
        assert_eq!(artifacts.len(), 1);
        assert_eq!(artifacts[0].published_at, None);
        // Marked, so the caller can tell this from a registry that sends no times.
        assert!(artifacts[0].publication_times_unavailable);
    }

    struct AcceptAwareFake {
        body: Vec<u8>,
        url: String,
    }
    impl HttpTransport for AcceptAwareFake {
        fn get(&self, _url: &str) -> Result<HttpResponse, TransportError> {
            panic!("npm metadata must use the accept-aware transport method")
        }

        fn get_with_accept(&self, url: &str, accept: &str) -> Result<HttpResponse, TransportError> {
            assert_eq!(url, self.url);
            assert_eq!(accept, "application/vnd.npm.install-v1+json");
            Ok(HttpResponse {
                status: 200,
                content_type: Some("application/json".into()),
                body: self.body.clone(),
            })
        }
    }

    #[test]
    fn npm_metadata_uses_full_packument_libc_when_abbreviated_metadata_omits_it() {
        let abbreviated = br#"{"name":"@img/sharp-linuxmusl-arm64","versions":{"0.35.5":{"name":"@img/sharp-linuxmusl-arm64","version":"0.35.5","os":["linux"],"cpu":["arm64"],"dist":{"tarball":"https://cdn.example/sharp-musl.tgz","integrity":"sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="}}}}"#;
        let full = br#"{"name":"@img/sharp-linuxmusl-arm64","versions":{"0.35.5":{"name":"@img/sharp-linuxmusl-arm64","version":"0.35.5","os":["linux"],"cpu":["arm64"],"libc":["musl"],"dist":{"tarball":"https://cdn.example/sharp-musl.tgz","integrity":"sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="}}}}"#;
        let url = "https://registry.npmjs.org/@img%2Fsharp-linuxmusl-arm64";
        let transport = LibcFallbackFake {
            abbreviated: abbreviated.to_vec(),
            full: full.to_vec(),
            url: url.into(),
            accepts: std::sync::Mutex::new(Vec::new()),
        };
        let origin: RegistryOrigin = "https://registry.npmjs.org".parse().unwrap();
        let artifacts = NpmRegistry::new(&transport, origin)
            .fetch("@img/sharp-linuxmusl-arm64")
            .unwrap();

        assert_eq!(artifacts.len(), 1);
        assert_eq!(artifacts[0].platform.libc, ["musl"]);
        assert_eq!(
            *transport.accepts.lock().unwrap(),
            [NPM_INSTALL_V1_ACCEPT, "application/json"]
        );
    }

    #[test]
    fn publication_times_come_from_the_full_packument_only_when_requested() {
        let integrity = "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==";
        let version = |v: &str| {
            serde_json::json!({"name":"foo","version":v,
                "dist":{"tarball":format!("https://cdn.example/{v}.tgz"),"integrity":integrity}})
        };
        let abbreviated = serde_json::to_vec(&serde_json::json!({
            "name":"foo","modified":"2026-03-01T00:00:00Z",
            "versions":{"1.0.0":version("1.0.0"),"1.1.0":version("1.1.0"),"1.2.0":version("1.2.0")}
        }))
        .unwrap();
        let full = serde_json::to_vec(&serde_json::json!({
            "name":"foo","versions":{"1.0.0":version("1.0.0"),"1.1.0":version("1.1.0"),"1.2.0":version("1.2.0")},
            "time":{"modified":"2026-01-01T00:00:00Z","1.0.0":"2026-01-02T03:04:05.000Z","1.1.0":"not a time"}
        })).unwrap();
        let transport = LibcFallbackFake {
            abbreviated,
            full,
            url: "https://registry.npmjs.org/foo".into(),
            accepts: std::sync::Mutex::new(Vec::new()),
        };
        let origin: RegistryOrigin = "https://registry.npmjs.org".parse().unwrap();
        let registry = NpmRegistry::new(&transport, origin);
        let plain = registry.fetch("foo").unwrap();
        assert!(plain.iter().all(|artifact| artifact.published_at.is_none()));
        assert_eq!(*transport.accepts.lock().unwrap(), [NPM_INSTALL_V1_ACCEPT]);

        // Modified after the quiet limit: the full packument gives exact times.
        let quiet_before = 1_767_225_600; // 2026-01-01T00:00:00Z
        let timed = registry
            .fetch_with_publication_times("foo", false, quiet_before)
            .unwrap();
        assert_eq!(
            *transport.accepts.lock().unwrap(),
            [
                NPM_INSTALL_V1_ACCEPT,
                NPM_INSTALL_V1_ACCEPT,
                NPM_FULL_METADATA_ACCEPT
            ]
        );
        let at = |v: &str| {
            timed
                .iter()
                .find(|a| a.identity.version.to_string() == v)
                .unwrap()
                .published_at
        };
        assert_eq!(at("1.0.0"), Some(1_767_323_045));
        // Unparsable and missing times stay unknown rather than defaulting to old.
        assert_eq!(at("1.1.0"), None);
        assert_eq!(at("1.2.0"), None);

        // Modified before the quiet limit: every version is at least that old, so the
        // abbreviated response suffices and the full packument is not requested.
        transport.accepts.lock().unwrap().clear();
        let quiet = registry
            .fetch_with_publication_times("foo", false, 1_900_000_000)
            .unwrap();
        assert_eq!(*transport.accepts.lock().unwrap(), [NPM_INSTALL_V1_ACCEPT]);
        assert_eq!(quiet.len(), 3);
        assert!(
            quiet
                .iter()
                .all(|artifact| artifact.published_at == Some(1_772_323_200))
        );
    }

    #[test]
    fn npm_metadata_rejects_full_libc_response_with_different_artifact_identity() {
        let package = "@img/sharp-linuxmusl-arm64";
        let integrity = "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==";
        let body = |tarball: &str, include_libc: bool| {
            let mut version = serde_json::json!({
                "name": package,
                "version": "0.35.5",
                "os": ["linux"],
                "cpu": ["arm64"],
                "dist": {"tarball": tarball, "integrity": integrity}
            });
            if include_libc {
                version["libc"] = serde_json::json!(["musl"]);
            }
            serde_json::to_vec(&serde_json::json!({
                "name": package,
                "versions": {"0.35.5": version}
            }))
            .unwrap()
        };
        let transport = LibcFallbackFake {
            abbreviated: body("https://cdn.example/sharp-musl.tgz", false),
            full: body("https://cdn.example/other.tgz", true),
            url: "https://registry.npmjs.org/@img%2Fsharp-linuxmusl-arm64".into(),
            accepts: std::sync::Mutex::new(Vec::new()),
        };
        let origin: RegistryOrigin = "https://registry.npmjs.org".parse().unwrap();
        let error = NpmRegistry::new(&transport, origin)
            .fetch(package)
            .unwrap_err();

        assert!(matches!(
            error,
            RegistryClientError::Metadata(MetadataError::ConflictingField(field))
                if field == "dist.tarball"
        ));
    }

    #[test]
    fn npm_metadata_requests_the_abbreviated_install_representation() {
        let body = br#"{"name":"foo","versions":{"1.0.0":{"name":"foo","version":"1.0.0","dist":{"tarball":"https://cdn.example/foo.tgz","integrity":"sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="}}}}"#;
        let origin: RegistryOrigin = "https://registry.npmjs.org".parse().unwrap();

        let artifacts = NpmRegistry::new(
            AcceptAwareFake {
                body: body.to_vec(),
                url: "https://registry.npmjs.org/foo".into(),
            },
            origin,
        )
        .fetch("foo")
        .unwrap();

        assert_eq!(artifacts.len(), 1);
    }

    #[test]
    fn npm_maps_platform_compatible_optional_dependency_metadata() {
        let body = br#"{"name":"parent","versions":{"1.0.0":{"name":"parent","version":"1.0.0","dependencies":{"native":"2.0.0","required":"3.0.0"},"optionalDependencies":{"native":"1.0.0"},"os":["darwin"],"cpu":["arm64"],"libc":["glibc"],"dist":{"tarball":"https://cdn.example/parent.tgz","integrity":"sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="}}}}"#;
        let origin: RegistryOrigin = "https://registry.npmjs.org".parse().unwrap();
        let artifacts = NpmRegistry::new(fake(body, "https://registry.npmjs.org/parent"), origin)
            .fetch("parent")
            .unwrap();

        assert_eq!(
            artifacts[0].optional_dependencies.get("native"),
            Some(&"1.0.0".to_owned())
        );
        assert_eq!(artifacts[0].platform.os, vec!["darwin"]);
        assert_eq!(artifacts[0].platform.cpu, vec!["arm64"]);
        assert_eq!(artifacts[0].platform.libc, vec!["glibc"]);
        assert!(!artifacts[0].dependencies.contains_key("native"));
        assert_eq!(
            artifacts[0].dependencies.get("required"),
            Some(&"3.0.0".to_owned())
        );
    }

    #[test]
    fn npm_uses_the_dependency_when_a_package_also_declares_it_as_a_peer() {
        // ajv-formats lists ajv in both.
        let body = br#"{"name":"foo","versions":{"1.0.0":{"name":"foo","version":"1.0.0","dependencies":{"ajv":"^8"},"peerDependencies":{"ajv":"^8","other":"1"},"peerDependenciesMeta":{"ajv":{"optional":true},"other":{"optional":true}},"dist":{"tarball":"https://cdn.example/foo.tgz","integrity":"sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="}}}}"#;
        let origin: RegistryOrigin = "https://registry.npmjs.org".parse().unwrap();
        let artifacts = NpmRegistry::new(fake(body, "https://registry.npmjs.org/foo"), origin)
            .fetch("foo")
            .unwrap();
        assert_eq!(artifacts[0].dependencies["ajv"], "^8");
        assert_eq!(
            artifacts[0].peer_dependencies.keys().collect::<Vec<_>>(),
            ["other"]
        );
        assert_eq!(
            artifacts[0].optional_peer_dependencies,
            BTreeSet::from(["other".to_owned()])
        );
    }

    #[test]
    fn npm_leaves_out_dependencies_that_the_archive_bundles() {
        let version = |number: &str, field: &str| {
            format!(
                r#""{number}":{{"name":"foo","version":"{number}","dependencies":{{"inside":"1","outside":"1"}},"optionalDependencies":{{"inside-optional":"1"}},"peerDependencies":{{"inside-peer":"1"}},"peerDependenciesMeta":{{"inside-peer":{{"optional":true}}}},{field}"dist":{{"tarball":"https://cdn.example/foo.tgz","integrity":"sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="}}}}"#
            )
        };
        let names = r#"["inside","inside-optional","inside-peer"]"#;
        let body = format!(
            r#"{{"name":"foo","versions":{{{},{},{},{}}}}}"#,
            version("1.0.0", ""),
            version("2.0.0", &format!(r#""bundleDependencies":{names},"#)),
            version("3.0.0", &format!(r#""bundledDependencies":{names},"#)),
            version("4.0.0", r#""bundleDependencies":true,"#),
        );
        let origin: RegistryOrigin = "https://registry.npmjs.org".parse().unwrap();
        let artifacts = NpmRegistry::new(
            fake(body.as_bytes(), "https://registry.npmjs.org/foo"),
            origin,
        )
        .fetch("foo")
        .unwrap();

        let selected = artifacts
            .iter()
            .map(|artifact| {
                artifact
                    .dependencies
                    .keys()
                    .chain(artifact.optional_dependencies.keys())
                    .chain(artifact.peer_dependencies.keys())
                    .map(String::as_str)
                    .collect::<Vec<_>>()
            })
            .collect::<Vec<_>>();
        assert_eq!(
            selected,
            [
                vec!["inside-peer"],
                vec!["outside", "inside-peer"],
                vec!["outside", "inside-peer"],
                vec!["inside", "outside", "inside-optional", "inside-peer"],
            ]
        );
    }

    #[test]
    fn npm_skips_versions_with_malformed_platform_metadata() {
        let body = br#"{"name":"foo","versions":{"1.0.0":{"name":"foo","version":"1.0.0","os":42,"dist":{"tarball":"https://cdn.example/foo-1.tgz","integrity":"sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="}},"2.0.0":{"name":"foo","version":"2.0.0","dist":{"tarball":"https://cdn.example/foo-2.tgz","integrity":"sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="}}}}"#;
        let origin: RegistryOrigin = "https://registry.npmjs.org".parse().unwrap();

        let artifacts = NpmRegistry::new(fake(body, "https://registry.npmjs.org/foo"), origin)
            .fetch("foo")
            .unwrap();

        assert_eq!(artifacts.len(), 1);
        assert_eq!(artifacts[0].identity.version.to_string(), "2.0.0");
    }

    #[test]
    fn npm_metadata_preserves_peer_dependencies_separately() {
        let body = br#"{"name":"plugin","versions":{"1.0.0":{"name":"plugin","version":"1.0.0","dependencies":{"runtime":"^1.0.0"},"peerDependencies":{"host":"^2.0.0"},"dist":{"tarball":"https://cdn.example/plugin.tgz","integrity":"sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="}}}}"#;
        let origin: RegistryOrigin = "https://registry.npmjs.org".parse().unwrap();
        let artifacts = NpmRegistry::new(fake(body, "https://registry.npmjs.org/plugin"), origin)
            .fetch("plugin")
            .unwrap();

        assert_eq!(
            artifacts[0].dependencies.get("runtime"),
            Some(&"^1.0.0".to_owned())
        );
        assert_eq!(
            artifacts[0].peer_dependencies.get("host"),
            Some(&"^2.0.0".to_owned())
        );
        assert!(!artifacts[0].dependencies.contains_key("host"));
    }

    #[test]
    fn npm_metadata_preserves_optional_peer_dependencies() {
        let body = br#"{"name":"plugin","versions":{"1.0.0":{"name":"plugin","version":"1.0.0","peerDependencies":{"optional-host":"^2.0.0","required-host":"^3.0.0"},"peerDependenciesMeta":{"optional-host":{"optional":true}},"dist":{"tarball":"https://cdn.example/plugin.tgz","integrity":"sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="}}}}"#;
        let origin: RegistryOrigin = "https://registry.npmjs.org".parse().unwrap();
        let artifacts = NpmRegistry::new(fake(body, "https://registry.npmjs.org/plugin"), origin)
            .fetch("plugin")
            .unwrap();

        assert!(
            artifacts[0]
                .optional_peer_dependencies
                .contains("optional-host")
        );
        assert!(
            !artifacts[0]
                .optional_peer_dependencies
                .contains("required-host")
        );
    }

    #[test]
    fn npm_metadata_maps_tarball_and_integrity() {
        let body = br#"{"name":"foo","versions":{"1.0.0":{"name":"foo","version":"1.0.0","dependencies":{"bar":"^2.0.0"},"dist":{"tarball":"https://cdn.example/foo.tgz","integrity":"sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="}}}}"#;
        let origin: RegistryOrigin = "https://registry.npmjs.org".parse().unwrap();
        let artifacts = NpmRegistry::new(fake(body, "https://registry.npmjs.org/foo"), origin)
            .fetch("foo")
            .unwrap();
        assert_eq!(artifacts[0].artifact_url, "https://cdn.example/foo.tgz");
        assert!(artifacts[0].integrity.is_some());
        assert_eq!(
            artifacts[0].dependencies.get("bar"),
            Some(&"^2.0.0".to_owned())
        );
    }

    #[test]
    fn npm_preserves_empty_historical_dependency_ranges() {
        let body = br#"{"name":"foo","versions":{"1.0.0":{"name":"foo","version":"1.0.0","dependencies":{"bar":""},"dist":{"tarball":"https://cdn.example/foo.tgz","integrity":"sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="}}}}"#;
        let origin: RegistryOrigin = "https://registry.npmjs.org".parse().unwrap();

        let artifacts = NpmRegistry::new(fake(body, "https://registry.npmjs.org/foo"), origin)
            .fetch("foo")
            .unwrap();

        assert_eq!(artifacts.len(), 1);
        assert_eq!(artifacts[0].dependencies.get("bar"), Some(&String::new()));
    }

    #[test]
    fn npm_unpublished_package_has_no_install_candidates() {
        let body = br#"{"name":"foo","modified":"2026-01-01T00:00:00.000Z"}"#;
        let origin: RegistryOrigin = "https://registry.npmjs.org".parse().unwrap();

        let artifacts = NpmRegistry::new(fake(body, "https://registry.npmjs.org/foo"), origin)
            .fetch("foo")
            .unwrap();

        assert!(artifacts.is_empty());
    }

    #[test]
    fn npm_full_unpublished_package_has_no_install_candidates() {
        let body = br#"{"_id":"foo","name":"foo","time":{"created":"2012-04-26T00:42:41.775Z","modified":"2025-12-02T22:01:08.798Z","unpublished":{"time":"2025-12-02T22:01:08.798Z","versions":["0.1.0"]}},"_rev":"10-example"}"#;
        let origin: RegistryOrigin = "https://registry.npmjs.org".parse().unwrap();

        let artifacts = NpmRegistry::new(fake(body, "https://registry.npmjs.org/foo"), origin)
            .fetch("foo")
            .unwrap();

        assert!(artifacts.is_empty());
    }

    #[test]
    fn npm_rejects_arbitrary_metadata_without_versions() {
        for body in [
            br#"{}"#.as_slice(),
            br#"{"name":"foo","error":"temporary failure"}"#.as_slice(),
            br#"{"name":"foo","modified":"2026-01-01T00:00:00.000Z","extra":true}"#.as_slice(),
        ] {
            let origin: RegistryOrigin = "https://registry.npmjs.org".parse().unwrap();
            let result =
                NpmRegistry::new(fake(body, "https://registry.npmjs.org/foo"), origin).fetch("foo");

            assert!(matches!(
                result,
                Err(RegistryClientError::Metadata(MetadataError::MissingField(field)))
                    if field == "versions"
            ));
        }
    }

    #[test]
    fn npm_rejects_non_object_versions_metadata() {
        let body = br#"{"name":"foo","versions":[]}"#;
        let origin: RegistryOrigin = "https://registry.npmjs.org".parse().unwrap();

        let result =
            NpmRegistry::new(fake(body, "https://registry.npmjs.org/foo"), origin).fetch("foo");

        assert!(matches!(
            result,
            Err(RegistryClientError::Metadata(MetadataError::InvalidJson(message)))
                if message == "versions must be an object"
        ));
    }

    #[test]
    fn npm_retains_valid_prereleases_for_requirement_selection() {
        let body = br#"{"name":"foo","versions":{"1.0.0-rc.1":{"name":"foo","version":"1.0.0-rc.1","dependencies":{"unenv":"2.0.0-rc.24"},"dist":{"tarball":"https://cdn.example/foo-rc.tgz","integrity":"sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="}},"1.0.0":{"name":"foo","version":"1.0.0","dist":{"tarball":"https://cdn.example/foo.tgz","integrity":"sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="}}}}"#;
        let origin: RegistryOrigin = "https://registry.npmjs.org".parse().unwrap();

        let artifacts = NpmRegistry::new(fake(body, "https://registry.npmjs.org/foo"), origin)
            .fetch("foo")
            .unwrap();

        assert_eq!(artifacts.len(), 2);
        assert_eq!(artifacts[0].identity.version.to_string(), "1.0.0");
        assert_eq!(artifacts[1].identity.version.to_string(), "1.0.0-rc.1");
        assert_eq!(
            artifacts[1].dependencies.get("unenv").map(String::as_str),
            Some("2.0.0-rc.24")
        );
    }

    #[test]
    fn npm_rejects_non_object_prerelease_entries() {
        let body = br#"{"name":"foo","versions":{"1.0.0-rc.1":null,"1.0.0":{"name":"foo","version":"1.0.0","dist":{"tarball":"https://cdn.example/foo.tgz","integrity":"sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="}}}}"#;
        let origin: RegistryOrigin = "https://registry.npmjs.org".parse().unwrap();

        let result =
            NpmRegistry::new(fake(body, "https://registry.npmjs.org/foo"), origin).fetch("foo");

        assert!(matches!(
            result,
            Err(RegistryClientError::Metadata(MetadataError::InvalidJson(message)))
                if message == "version entry must be an object"
        ));
    }

    #[test]
    fn npm_skips_stable_historical_versions_without_integrity() {
        let body = br#"{"name":"foo","versions":{"1.0.0":{"name":"foo","version":"1.0.0","dist":{"tarball":"https://cdn.example/foo-old.tgz"}},"2.0.0":{"name":"foo","version":"2.0.0","dist":{"tarball":"https://cdn.example/foo.tgz","integrity":"sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="}}}}"#;
        let origin: RegistryOrigin = "https://registry.npmjs.org".parse().unwrap();

        let artifacts = NpmRegistry::new(fake(body, "https://registry.npmjs.org/foo"), origin)
            .fetch("foo")
            .unwrap();

        assert_eq!(artifacts.len(), 1);
        assert_eq!(artifacts[0].identity.version.to_string(), "2.0.0");
    }

    #[test]
    fn npm_rejects_non_https_artifact_url() {
        let origin: RegistryOrigin = "https://registry.npmjs.org".parse().unwrap();
        let body = br#"{"name":"foo","versions":{"1.0.0":{"name":"foo","version":"1.0.0","dist":{"tarball":"http://cdn.example/foo.tgz","integrity":"sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="}}}}"#;

        let result =
            NpmRegistry::new(fake(body, "https://registry.npmjs.org/foo"), origin).fetch("foo");

        assert!(matches!(
            result,
            Err(RegistryClientError::Metadata(MetadataError::InvalidArtifact(url)))
                if url == "http://cdn.example/foo.tgz"
        ));
    }

    #[test]
    fn npm_rejects_noncanonical_artifact_urls() {
        for (case, artifact_url) in [
            ("leading space", " https://cdn.example/archive.tgz"),
            ("path space", "https://cdn.example/archive .tgz"),
            ("trailing newline", "https://cdn.example/archive.tgz\n"),
            ("uppercase scheme", "HTTPS://cdn.example/archive.tgz"),
            ("uppercase host", "https://CDN.EXAMPLE/archive.tgz"),
            ("backslash", "https://cdn.example\\archive.tgz"),
            ("empty userinfo", "https://@cdn.example/archive.tgz"),
            (
                "Unicode IDNA separator",
                "https://cdn\u{3002}example/archive.tgz",
            ),
            (
                "explicit default port",
                "https://cdn.example:443/archive.tgz",
            ),
            ("percent-encoded host", "https://%63dn.example/archive.tgz"),
            (
                "encoded dot path",
                "https://cdn.example/a/%2e%2e/archive.tgz",
            ),
            ("encoded control path", "https://cdn.example/%0Aarchive.tgz"),
            (
                "encoded unreserved path",
                "https://cdn.example/%61rchive.tgz",
            ),
        ] {
            let body = serde_json::json!({
                "name": "foo",
                "versions": {
                    "1.0.0": {
                        "name": "foo",
                        "version": "1.0.0",
                        "dist": {
                            "tarball": artifact_url,
                            "integrity": "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="
                        }
                    }
                }
            })
            .to_string();
            let origin: RegistryOrigin = "https://registry.npmjs.org".parse().unwrap();

            let result = NpmRegistry::new(
                fake(body.as_bytes(), "https://registry.npmjs.org/foo"),
                origin,
            )
            .fetch("foo");

            assert!(
                matches!(
                    result,
                    Err(RegistryClientError::Metadata(MetadataError::InvalidArtifact(url)))
                        if url == artifact_url
                ),
                "npm accepted {case}: {artifact_url:?}"
            );
        }
    }

    #[test]
    fn npm_missing_integrity_can_be_explicitly_allowed() {
        let origin: RegistryOrigin = "https://registry.npmjs.org".parse().unwrap();
        let body = br#"{"name":"foo","versions":{"1.0.0":{"name":"foo","version":"1.0.0","dist":{"tarball":"https://cdn.example/foo.tgz"}}}}"#;
        let result = NpmRegistry::new(fake(body, "https://registry.npmjs.org/foo"), origin)
            .fetch_with_options("foo", true)
            .unwrap();
        assert!(result[0].integrity.is_none());
    }

    #[test]
    fn npm_skips_malformed_version_keys_without_hiding_usable_versions() {
        let origin: RegistryOrigin = "https://registry.npmjs.org".parse().unwrap();
        let body = br#"{"name":"foo","versions":{"not-semver":{"name":"foo","version":"not-semver","dist":{"tarball":"https://cdn.example/bad.tgz","integrity":"sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="}},"1.0.0":{"name":"foo","version":"1.0.0","dist":{"tarball":"https://cdn.example/foo.tgz","integrity":"sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="}}}}"#;

        let artifacts = NpmRegistry::new(fake(body, "https://registry.npmjs.org/foo"), origin)
            .fetch("foo")
            .unwrap();

        assert_eq!(artifacts.len(), 1);
        assert_eq!(artifacts[0].identity.version.to_string(), "1.0.0");
    }

    #[test]
    fn one_version_with_an_unusable_dependency_name_does_not_hide_the_others() {
        let origin: RegistryOrigin = "https://registry.npmjs.org".parse().unwrap();
        let integrity = format!("sha512-{}==", "A".repeat(86));
        // The names published by @types/cors 0.0.16-alpha and 0.0.17-alpha.
        for field in ["dependencies", "peerDependencies", "optionalDependencies"] {
            let body = serde_json::json!({"name":"foo","versions":{
                "0.0.1": {"name":"foo","version":"0.0.1",field:{"equire('express'":"*"},
                    "dist":{"tarball":"https://cdn.example/bad.tgz","integrity":integrity}},
                "1.0.0": {"name":"foo","version":"1.0.0",field:{"express":"*"},
                    "dist":{"tarball":"https://cdn.example/foo.tgz","integrity":integrity}},
            }})
            .to_string();
            let artifacts = NpmRegistry::new(
                fake(body.as_bytes(), "https://registry.npmjs.org/foo"),
                origin.clone(),
            )
            .fetch("foo")
            .unwrap();

            assert_eq!(artifacts.len(), 2, "{field}");
            assert_eq!(artifacts[0].identity.version.to_string(), "1.0.0");
            // Kept as published, so the consumer can say why it rejects 0.0.1.
            let names = [
                &artifacts[1].dependencies,
                &artifacts[1].peer_dependencies,
                &artifacts[1].optional_dependencies,
            ]
            .into_iter()
            .flat_map(|values| values.keys())
            .collect::<Vec<_>>();
            assert_eq!(names, ["equire('express'"], "{field}");
        }
    }

    #[test]
    fn npm_skips_malformed_version_keys_before_entry_validation() {
        let origin: RegistryOrigin = "https://registry.npmjs.org".parse().unwrap();
        let body = br#"{"name":"foo","versions":{"not-semver":null}}"#;

        let artifacts = NpmRegistry::new(fake(body, "https://registry.npmjs.org/foo"), origin)
            .fetch("foo")
            .unwrap();

        assert!(artifacts.is_empty());
    }

    #[test]
    fn npm_skips_stable_versions_with_build_metadata() {
        let origin: RegistryOrigin = "https://registry.npmjs.org".parse().unwrap();
        let body = br#"{"name":"foo","versions":{"1.0.0+build":{"name":"foo","version":"1.0.0+build","dist":{"tarball":"https://cdn.example/foo.tgz","integrity":"sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="}}}}"#;

        let artifacts = NpmRegistry::new(fake(body, "https://registry.npmjs.org/foo"), origin)
            .fetch("foo")
            .unwrap();

        assert!(artifacts.is_empty());
    }

    #[test]
    fn malformed_npm_is_rejected() {
        let origin: RegistryOrigin = "https://registry.npmjs.org".parse().unwrap();
        let error = NpmRegistry::new(
            fake(br#"{"versions":[]}"#, "https://registry.npmjs.org/foo"),
            origin,
        )
        .fetch("foo");
        assert!(error.is_err());
    }

    #[test]
    fn npm_package_not_found_has_no_install_candidates() {
        let origin: RegistryOrigin = "https://registry.npmjs.org".parse().unwrap();
        let mut response = fake(
            br#"{"error":"Not found"}"#,
            "https://registry.npmjs.org/foo",
        );
        response.status = 404;

        let artifacts = NpmRegistry::new(response, origin).fetch("foo").unwrap();

        assert!(artifacts.is_empty());
    }

    #[test]
    fn npm_missing_integrity_produces_no_unverified_candidates() {
        let origin: RegistryOrigin = "https://gitlab.com/api/v4/packages/npm".parse().unwrap();
        let url = "https://gitlab.com/api/v4/packages/npm/@org%2Ffoo";
        let tarball =
            "https://gitlab.com/api/v4/projects/1/packages/npm/@org/foo/-/@org/foo-1.0.0.tgz";
        let body = format!(
            r#"{{"name":"@org/foo","versions":{{"1.0.0":{{"name":"@org/foo","version":"1.0.0","dist":{{"shasum":"e89d9ff133666bfc5cd8d87ba63f11d42801cf98","tarball":"{tarball}"}}}}}}}}"#
        );
        assert!(matches!(
            NpmRegistry::new(fake(body.as_bytes(), url), origin).fetch("@org/foo"),
            Err(RegistryClientError::Metadata(
                MetadataError::UndeclaredIntegrity(name)
            )) if name == "@org/foo"
        ));

        // Another version has a digest, and only its platform metadata excludes it.
        let integrity = format!("sha512-{}==", "A".repeat(86));
        let mixed = body.replacen(
            r#""versions":{"#,
            &format!(
                r#""versions":{{"2.0.0":{{"name":"@org/foo","version":"2.0.0","os":5,"dist":{{"integrity":"{integrity}","tarball":"{tarball}"}}}},"#
            ),
            1,
        );
        let origin: RegistryOrigin = "https://gitlab.com/api/v4/packages/npm".parse().unwrap();
        let artifacts = NpmRegistry::new(fake(mixed.as_bytes(), url), origin)
            .fetch("@org/foo")
            .unwrap();
        assert!(artifacts.is_empty());
    }

    #[test]
    fn metadata_requires_success_and_json_content_type() {
        let origin: RegistryOrigin = "https://registry.npmjs.org".parse().unwrap();
        let mut response = fake(br#"{"versions":{}}"#, "https://registry.npmjs.org/foo");
        response.status = 204;
        assert!(matches!(
            NpmRegistry::new(response, origin.clone()).fetch("foo"),
            Err(RegistryClientError::Metadata(MetadataError::HttpStatus(
                204
            )))
        ));
        let mut response = fake(br#"{"versions":{}}"#, "https://registry.npmjs.org/foo");
        response.content_type = Some("text/plain".into());
        assert!(matches!(
            NpmRegistry::new(response, origin).fetch("foo"),
            Err(RegistryClientError::Metadata(
                MetadataError::UnsupportedContentType(_)
            ))
        ));
    }
}
