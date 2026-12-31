//! The shipped metadata bounds, which unit tests replace with smaller ones.
use std::collections::{BTreeMap, BTreeSet};
use tapid_core::PackageVersion;
use tapid_resolver::{
    Dependency, PackageVersionMetadata, RegistryMetadata, ResolutionOptions, ResolveError,
    resolve_graph,
};

fn versions(count: u64) -> RegistryMetadata {
    let packages = (0..count)
        .map(|patch| PackageVersionMetadata {
            dist_tags: BTreeSet::new(),
            name: "pkg".parse().unwrap(),
            version: PackageVersion::stable(1, 0, patch),
            dependencies: BTreeMap::new(),
            peer_dependencies: BTreeMap::new(),
            optional_peer_dependencies: BTreeSet::new(),
        })
        .collect();
    RegistryMetadata {
        registry: "https://registry.npmjs.org".parse().unwrap(),
        packages,
    }
}

#[test]
fn a_graph_the_size_of_firebase_resolves_and_a_far_larger_one_is_rejected() {
    let root = Dependency::new(
        "https://registry.npmjs.org".parse().unwrap(),
        "pkg".parse().unwrap(),
        "*".parse().unwrap(),
    );
    let resolve = |metadata| {
        resolve_graph(
            std::slice::from_ref(&root),
            &[metadata],
            ResolutionOptions::default(),
        )
    };

    let resolution = resolve(versions(125_000)).unwrap();
    assert_eq!(resolution.roots[0].version.to_string(), "1.0.124999");
    assert_eq!(
        resolve(versions(500_001)),
        Err(ResolveError::MetadataLimitExceeded)
    );
}
