//! Component inventory derived from `tapid.lock` for SBOM export.
//!
//! Read-only and offline: the lockfile is the only source, so the inventory
//! covers what the project locked, never what a registry now reports. Output
//! order depends only on lockfile content.

use crate::application::{
    lifecycle::resolve_workspace, outcome::OperationalError, why::read_validated_lock,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};
use tapid_lockfile::LockfilePackageSource;

const DEFAULT_REGISTRY: &str = "https://registry.npmjs.org";

#[derive(Debug)]
pub(crate) struct Inventory {
    pub(crate) root: Root,
    /// Packages reachable from the lock roots, ordered by name, version, then exact key.
    pub(crate) components: Vec<Component>,
    /// Stable digest of the lockfile content, used to derive document identifiers.
    pub(crate) lock_digest: String,
    /// False when an older lock records no roots; every locked package is then listed.
    pub(crate) roots_recorded: bool,
}

#[derive(Debug)]
pub(crate) struct Root {
    pub(crate) name: String,
    pub(crate) version: String,
    /// References of the components the project depends on directly.
    pub(crate) depends_on: Vec<String>,
}

#[derive(Debug)]
pub(crate) struct Component {
    pub(crate) reference: String,
    pub(crate) name: String,
    pub(crate) version: String,
    /// `registry`, `copied`, or `workspace`.
    pub(crate) source_kind: &'static str,
    /// Package URL; absent where an npm purl would misattribute the source.
    pub(crate) purl: Option<String>,
    /// Lowercase hex SHA-512 of the locked archive.
    pub(crate) sha512: Option<String>,
    pub(crate) download_url: Option<String>,
    pub(crate) peer_context: String,
    pub(crate) platform_context: String,
    pub(crate) depends_on: Vec<String>,
    /// Peer names with zero or several candidate providers in the lock. No edge is
    /// emitted for them: the lock does not establish which provider is bound.
    pub(crate) unresolved_peers: Vec<String>,
}

pub(crate) fn inventory(project_dir: &Path) -> Result<Inventory, OperationalError> {
    let selection = resolve_workspace(project_dir, None)?;
    let lock = read_validated_lock(&selection.root_dir)?;
    let graph = lock.graph().map_err(OperationalError::from)?;
    let reachable = graph.reachable();
    let roots_recorded = reachable.roots_recorded;
    let selected: BTreeSet<&String> = if roots_recorded {
        reachable.occurrences.keys().collect()
    } else {
        graph.nodes().keys().collect()
    };
    let reference = |key: &str| format!("tapid-{}", &hex::encode(Sha256::digest(key))[..16]);

    let mut components = Vec::new();
    for key in &selected {
        let parsed = &graph.nodes()[*key];
        let locked = lock.packages().get(key.as_str());
        let origin = parsed.source.registry().map(|origin| origin.as_str());
        let source_kind = match &parsed.source {
            LockfilePackageSource::Registry(_) => "registry",
            LockfilePackageSource::Copied(_) => "copied",
            LockfilePackageSource::Workspace(_) => "workspace",
        };
        let mut depends_on = graph.edges()[*key]
            .iter()
            .filter(|edge| selected.contains(&edge.target))
            .filter(|edge| {
                edge.kind != "peer"
                    || !reachable
                        .unresolved_peers
                        .contains(&((*key).clone(), edge.name.clone()))
            })
            .map(|edge| reference(&edge.target))
            .collect::<Vec<_>>();
        depends_on.sort();
        depends_on.dedup();
        components.push(Component {
            reference: reference(key),
            name: parsed.name.to_string(),
            version: parsed.version.to_string(),
            source_kind,
            purl: origin.map(|origin| {
                purl(
                    &parsed.name.to_string(),
                    &parsed.version.to_string(),
                    origin,
                )
            }),
            sha512: locked.and_then(|package| sha512_hex(package.artifact_integrity())),
            download_url: locked
                .and_then(|package| package.artifact_url())
                .map(str::to_owned),
            peer_context: parsed.peer_context.clone(),
            platform_context: parsed.platform_context.clone(),
            depends_on,
            unresolved_peers: reachable
                .unresolved_peers
                .iter()
                .filter(|(consumer, _)| consumer == *key)
                .map(|(_, peer)| peer.clone())
                .collect(),
        });
    }
    // Keys are unique, so the reference breaks ties between context variants.
    components.sort_by(|a, b| {
        (&a.name, &a.version, &a.reference).cmp(&(&b.name, &b.version, &b.reference))
    });

    let mut root_refs = graph
        .roots()
        .iter()
        .map(|(_, key)| reference(key))
        .collect::<Vec<_>>();
    root_refs.sort();
    root_refs.dedup();
    let lock_json = lock.to_json().map_err(OperationalError::from)?;
    Ok(Inventory {
        root: Root {
            name: selection.manifest.name().to_string(),
            version: selection.manifest.version().to_string(),
            depends_on: root_refs,
        },
        components,
        lock_digest: hex::encode(Sha256::digest(lock_json.as_bytes())),
        roots_recorded,
    })
}

/// `sha512-<base64>` integrity to lowercase hex; anything else yields no hash.
fn sha512_hex(integrity: &str) -> Option<String> {
    let bytes = STANDARD.decode(integrity.strip_prefix("sha512-")?).ok()?;
    (bytes.len() == 64).then(|| hex::encode(bytes))
}

fn purl(name: &str, version: &str, origin: &str) -> String {
    let encode = |value: &str| {
        value
            .bytes()
            .map(|byte| match byte {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'.' | b'-' | b'_' | b'~' => {
                    (byte as char).to_string()
                }
                _ => format!("%{byte:02X}"),
            })
            .collect::<String>()
    };
    let name = name.split('/').map(encode).collect::<Vec<_>>().join("/");
    let mut purl = format!("pkg:npm/{name}@{}", encode(version));
    let origin = origin.trim_end_matches('/');
    if origin != DEFAULT_REGISTRY {
        purl.push_str(&format!("?repository_url={}", encode(origin)));
    }
    purl
}

/// Context summary used by renderers for properties.
pub(crate) fn contexts(component: &Component) -> BTreeMap<&'static str, &str> {
    let mut contexts = BTreeMap::new();
    if !component.peer_context.is_empty() {
        contexts.insert("peer-context", component.peer_context.as_str());
    }
    if !component.platform_context.is_empty() {
        contexts.insert("platform-context", component.platform_context.as_str());
    }
    contexts
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn purl_encodes_scope_and_names_non_default_registries() {
        assert_eq!(
            purl("@scope/app", "1.0.0+build", "https://registry.npmjs.org/"),
            "pkg:npm/%40scope/app@1.0.0%2Bbuild"
        );
        assert_eq!(
            purl("@jsr/std__path", "1.1.6", "https://npm.jsr.io"),
            "pkg:npm/%40jsr/std__path@1.1.6?repository_url=https%3A%2F%2Fnpm.jsr.io"
        );
    }

    #[test]
    fn integrity_converts_only_well_formed_sha512() {
        assert_eq!(
            sha512_hex(&format!("sha512-{}==", "A".repeat(86))),
            Some("0".repeat(128))
        );
        assert_eq!(sha512_hex("sha1-AAAA"), None);
        assert_eq!(sha512_hex("sha512-AAAA"), None);
    }
}
