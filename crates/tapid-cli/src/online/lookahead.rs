//! Requests package documents before resolution asks for them.
//!
//! Resolution learns about a dependency only after it has read the parent, so waiting for
//! it makes the depth of the graph set the pace. This follows the dependencies of the
//! version each known requirement is likely to select, as soon as a document arrives.
//! It only decides what to request early; resolution still makes every choice itself.
use super::{
    BTreeMap, BTreeSet, JSR, PackageName, PackageSource, RegistryArtifact, Requirement,
    current_platform_matches,
    prefetch::{Fetched, Key, Prefetcher},
    quiet_before,
    routing::{self, TransportCache},
};
use crate::registry::RegistryConfig;
use std::sync::Arc;

/// Requested or unread documents held at once. Resolution keeps what it reads anyway, so
/// this only stops a hostile graph from growing without limit before anything is read.
const MAX_OUTSTANDING: usize = 1024;

pub(super) struct Lookahead<'a> {
    prefetcher: Prefetcher,
    config: &'a RegistryConfig,
    allowed_origins: &'a [String],
    allow_missing_integrity: bool,
    quiet_before: Option<i64>,
    transports: TransportCache,
    /// Requirements seen for each package, by their text.
    wanted: BTreeMap<Key, BTreeMap<String, Requirement>>,
}

impl<'a> Lookahead<'a> {
    pub(super) fn new(
        config: &'a RegistryConfig,
        allowed_origins: &'a [String],
        allow_missing_integrity: bool,
    ) -> Self {
        Self {
            prefetcher: Prefetcher::new(MAX_OUTSTANDING),
            config,
            allowed_origins,
            allow_missing_integrity,
            quiet_before: quiet_before(config),
            transports: TransportCache::new(),
            wanted: BTreeMap::new(),
        }
    }

    /// Follows `requirement` for `name`, requesting documents that were not requested yet.
    pub(super) fn want(
        &mut self,
        registry: &PackageSource,
        name: &PackageName,
        requirement: &Requirement,
    ) {
        self.follow(vec![(registry.clone(), name.clone(), requirement.clone())]);
    }

    /// Works through a list instead of calling itself: a document can hold a chain as long
    /// as its version count, which would otherwise decide how deep the stack gets.
    fn follow(&mut self, mut pending: Vec<Prediction>) {
        while let Some((registry, name, requirement)) = pending.pop() {
            if let Some(artifacts) = self.note(&registry, &name, &requirement) {
                pending.extend(predicted_dependencies(
                    self.config,
                    &registry,
                    &artifacts,
                    [&requirement],
                ));
            }
        }
    }

    /// Notes that something needs `name`, and requests its document unless that was done.
    /// Returns a document that has arrived when the requirement is new for it.
    fn note(
        &mut self,
        registry: &PackageSource,
        name: &PackageName,
        requirement: &Requirement,
    ) -> Option<Arc<Vec<RegistryArtifact>>> {
        let key = (registry.clone(), name.clone());
        let known = self.wanted.get(&key);
        if known.is_some_and(|known| known.contains_key(&requirement.raw)) {
            return None;
        }
        let requested = known.is_some();
        self.wanted
            .entry(key.clone())
            .or_default()
            .insert(requirement.raw.clone(), requirement.clone());
        if requested {
            // A document that is waiting to be read can select another version for this
            // requirement. One that is still on its way is handled when it arrives.
            return self.prefetcher.finished(&key);
        }
        // An invalid route or credential is left for the ordinary fetch to report, if
        // resolution needs the package.
        let origin = registry.registry()?;
        if let Ok(transport) = routing::metadata_transport_handle_for_package(
            &mut self.transports,
            self.config,
            origin,
            name,
            self.allowed_origins,
        ) {
            self.prefetcher.request(
                registry,
                name,
                transport,
                self.allow_missing_integrity,
                self.quiet_before,
            );
        }
        None
    }

    /// Returns the document if it was requested, following arrivals while it waits.
    pub(super) fn take(&mut self, key: &Key) -> Option<Fetched> {
        loop {
            while let Some((arrived, artifacts)) = self.prefetcher.next_arrival() {
                self.arrived(&arrived, &artifacts);
            }
            if let Some(answer) = self.prefetcher.take_or_wait(key) {
                return answer;
            }
        }
    }

    /// Follows a document that was fetched without a request made here.
    pub(super) fn arrived(&mut self, key: &Key, artifacts: &[RegistryArtifact]) {
        let requirements = self
            .wanted
            .get(key)
            .map(|known| known.values().cloned().collect::<Vec<_>>())
            .unwrap_or_default();
        self.follow(predicted_dependencies(
            self.config,
            &key.0,
            artifacts,
            &requirements,
        ));
    }
}

type Prediction = (PackageSource, PackageName, Requirement);

/// Dependencies of the version each requirement most likely selects: the one tagged
/// `latest` when it matches, otherwise the highest match for this platform. Aliases, URLs
/// and JSR parents are left to the ordinary fetch.
fn predicted_dependencies<'r>(
    config: &RegistryConfig,
    parent: &PackageSource,
    artifacts: &[RegistryArtifact],
    requirements: impl IntoIterator<Item = &'r Requirement>,
) -> Vec<Prediction> {
    if parent
        .registry()
        .is_none_or(|origin| origin.to_string() == JSR)
    {
        return Vec::new();
    }
    let mut selected = BTreeSet::new();
    let mut predicted = Vec::new();
    for requirement in requirements {
        let Some(artifact) = artifacts
            .iter()
            .filter(|artifact| {
                requirement.matches_tagged_version(&artifact.identity.version, &artifact.dist_tags)
                    && current_platform_matches(&artifact.platform)
            })
            .max_by_key(|artifact| {
                (
                    artifact.dist_tags.contains(tapid_resolver::LATEST_TAG),
                    &artifact.identity.version,
                )
            })
        else {
            continue;
        };
        if !selected.insert(&artifact.identity.version) {
            continue;
        }
        let peers = artifact
            .peer_dependencies
            .iter()
            .filter(|(name, _)| !artifact.optional_peer_dependencies.contains(*name));
        for (name, range) in artifact
            .dependencies
            .iter()
            .chain(&artifact.optional_dependencies)
            .chain(peers)
        {
            if range.contains(':') {
                continue;
            }
            let (Ok(name), Ok(range)) = (name.parse::<PackageName>(), range.parse()) else {
                continue;
            };
            if let Ok(source) = config.registry_for_dependency(parent, &name) {
                predicted.push((source, name, range));
            }
        }
    }
    predicted
}

#[cfg(test)]
mod tests {
    use super::super::NPM;
    use super::*;
    use tapid_registry_client::{PackagePlatform, RegistryKind, RegistryPackageId};

    fn artifact(version: &str, dependencies: &[(&str, &str)]) -> RegistryArtifact {
        RegistryArtifact {
            published_at: None,
            has_attestation: false,
            attestation_url: None,
            publication_times_unavailable: false,
            dist_tags: BTreeSet::new(),
            identity: RegistryPackageId::from_source(
                NPM.parse().unwrap(),
                "app".parse().unwrap(),
                version.parse().unwrap(),
            ),
            artifact_url: String::new(),
            integrity: None,
            dependencies: dependencies
                .iter()
                .map(|(name, range)| ((*name).into(), (*range).into()))
                .collect(),
            peer_dependencies: BTreeMap::new(),
            optional_peer_dependencies: BTreeSet::new(),
            optional_dependencies: BTreeMap::new(),
            platform: PackagePlatform::unrestricted(),
            registry_kind: RegistryKind::Npm,
        }
    }

    #[test]
    fn a_long_chain_inside_one_document_does_not_deepen_the_stack() {
        const VERSIONS: usize = 3000;
        let config = RegistryConfig::default();
        let mut lookahead = Lookahead::new(&config, &[], false);
        lookahead.prefetcher = Prefetcher::with_fetch(MAX_OUTSTANDING, |_| {
            Ok((0..VERSIONS)
                .map(|n| match n.checked_sub(1) {
                    Some(older) => {
                        artifact(&format!("1.0.{n}"), &[("app", &format!("1.0.{older}"))])
                    }
                    None => artifact("1.0.0", &[("end", "^1")]),
                })
                .collect())
        });
        let (source, name) = (NPM.parse().unwrap(), "app".parse().unwrap());
        let newest = format!("1.0.{}", VERSIONS - 1).parse().unwrap();
        lookahead.want(&source, &name, &newest);

        let key = (source, name);
        assert!(lookahead.take(&key).unwrap().is_ok());

        assert_eq!(lookahead.wanted[&key].len(), VERSIONS);
        assert!(
            lookahead
                .wanted
                .contains_key(&(key.0, "end".parse().unwrap()))
        );
    }

    fn names(parent: &str, artifacts: &[RegistryArtifact], ranges: &[&str]) -> Vec<String> {
        let requirements = ranges
            .iter()
            .map(|range| range.parse().unwrap())
            .collect::<Vec<Requirement>>();
        predicted_dependencies(
            &RegistryConfig::default(),
            &parent.parse().unwrap(),
            artifacts,
            &requirements,
        )
        .into_iter()
        .map(|(source, name, range)| {
            assert_eq!(source.as_str(), NPM);
            format!("{name}@{}", range.raw)
        })
        .collect()
    }

    #[test]
    fn each_requirement_follows_the_version_it_selects() {
        let mut elsewhere = artifact("1.9.0", &[("wrong-platform", "^1")]);
        elsewhere.platform.os = vec!["none".into()];
        let mut tagged = artifact("2.0.0", &[("tagged", "^2")]);
        tagged.dist_tags.insert("latest".into());
        let artifacts = [
            artifact("1.0.0", &[("lowest", "^1")]),
            artifact("1.5.0", &[("old", "^1")]),
            elsewhere,
            tagged,
            artifact("2.1.0", &[("untagged", "^2")]),
            artifact("3.0.0-beta.1", &[("prerelease", "^3")]),
        ];
        assert_eq!(names(NPM, &artifacts, &["^1"]), ["old@^1"]);
        assert_eq!(names(NPM, &artifacts, &["^2", "*"]), ["tagged@^2"]);
        assert_eq!(
            names(NPM, &artifacts, &["^1", "^2.1"]),
            ["old@^1", "untagged@^2"]
        );
        assert!(names(NPM, &artifacts, &["^9"]).is_empty());
        assert!(names(JSR, &artifacts, &["^1"]).is_empty());
    }

    #[test]
    fn optional_and_required_peer_dependencies_are_followed_but_other_sources_are_not() {
        let mut app = artifact(
            "1.0.0",
            &[
                ("plain", "^1"),
                ("aliased", "npm:other@^1"),
                ("from-git", "github:owner/repo"),
            ],
        );
        app.optional_dependencies
            .insert("native".into(), "1.0.0".into());
        app.peer_dependencies.insert("host".into(), "^1".into());
        app.peer_dependencies.insert("extra".into(), "^1".into());
        app.optional_peer_dependencies.insert("extra".into());
        assert_eq!(
            names(NPM, &[app], &["^1"]),
            ["plain@^1", "native@1.0.0", "host@^1"]
        );
    }
}
