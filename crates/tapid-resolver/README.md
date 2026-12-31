# tapid-resolver

[![CI](https://github.com/LimeTip/tapid/actions/workflows/ci.yml/badge.svg)](https://github.com/LimeTip/tapid/actions/workflows/ci.yml)
[![Crates.io](https://img.shields.io/crates/v/tapid-resolver)](https://crates.io/crates/tapid-resolver)
[![Crates.io downloads](https://img.shields.io/crates/d/tapid-resolver)](https://crates.io/crates/tapid-resolver)
[![Docs.rs](https://docs.rs/tapid-resolver/badge.svg)](https://docs.rs/tapid-resolver)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](https://github.com/LimeTip/tapid/blob/main/LICENSE)
[![Rust 1.88+](https://img.shields.io/badge/rust-1.88%2B-000000?logo=rust&logoColor=white)](https://www.rust-lang.org/)

Pure deterministic resolution for normalized npm- and JSR-compatible registry metadata.

Registry adapters own network access and normalize metadata. The resolver accepts only those values and performs no HTTP, archive, or filesystem work. Package identities retain source identity, so equal names and versions from registries, copied file tarballs, and pinned Git archives remain distinct.

Normalization and resolution reject metadata above 500,000 version records,
5,000,000 combined dependency, peer, optional-peer, and tag declarations, or
512 MiB of metadata text and retained parsed requirement storage, including tags,
alias targets, range clauses, comparators, and prerelease identifiers even when
callers edit the public diagnostic text. Resolution applies these bounds across
all supplied registries before building its candidate index, including
caller-edited records that bypass normalization. Root registries, names, and
retained requirements share that byte budget before root constraints are cloned.
Root declarations are also capped at 100,000. Oversized input returns
`MetadataLimitExceeded`.

The supported npm range contract is differentially tested against pinned `node-semver` 7.8.5: exact and partial versions, `x`/`*` wildcards, comparator sets and intersections, caret/tilde including zero-major boundaries, hyphen ranges, and non-empty `||` alternatives. An alternative that is not a range is ignored when another one is, as in npm. Empty range strings have npm wildcard semantics at the range parser; registry metadata separately rejects blank dependency declarations as malformed. Prerelease eligibility follows npm's same-base comparator rule, and build metadata is ignored for satisfaction. Candidate selection remains a separate deterministic policy. Git, file, and workspace declarations are source specifications rather than ranges and return structured `UnsupportedRange` errors at this parser. The CLI prepares immutable copied source metadata before resolution. Dist-tags are separate from version ranges: `Requirement::matches` cannot match a tag without metadata, while candidate selection uses each exact version's `dist_tags`. Tags select their exact target, including prereleases, and missing tags never fall back to the highest version.

`resolve_graph` walks transitive dependency maps deterministically, handles cycles through registry-qualified exact identities, and can select different versions of one transitive package for different parent edges. `resolve_graph_with_routing` accepts a caller-owned route selector for each transitive dependency and peer provider; root identities remain caller-selected, and routing failures are returned as `RegistryRouting` errors. It reports sorted requirements and candidates for conflicts. Offline resolution succeeds only with supplied cached metadata. Frozen resolution requires a lockfile replay input from the consumer layer and never falls back to the network.

Candidate failures retain `RequirementOrigin`, including the local dependency
name and the exact declaring package for transitive edges. Root origins leave
the declaring package absent so callers can attach their manifest locations.
Peer failures retain typed requiring/provider identities, including source and
version, instead of flattening those identities to strings.

Npm alias requirements retain the actual target name alongside the parsed version range. Resolution selects the actual registry identity while retaining local root bindings and parent edge names. Routing callbacks receive the actual target name. Peer providers are selected by local root name and validated against the actual target registry; explicit alias peers must also match the target name. A required peer without any provider is added: resolution runs again with the collected requirements, reuses a selected version that satisfies all of them or selects one, falls back to one version for each requirement when they conflict, and reports the additions in `Resolution::automatic_peers`. A root whose range also allows a version that a mismatched peer accepts is resolved again with both ranges. A remaining mismatch is an error for a direct dependency; for an indirect one it is listed in `Resolution::peer_conflicts`. Its metadata is requested through `MissingMetadata` like any other. Distinct local aliases can select different versions of one actual package.

`resolve_graph_with_preferences` accepts exact locked version preferences. Compatible preferences precede the default rule, which takes the version tagged `latest` when it satisfies the range and the highest satisfying version otherwise, while retaining registry identity and range checks. The CLI supplies locked graph metadata and requests fresh metadata only when the prior candidates cannot satisfy changed inputs. `withheld_latest` names `latest` versions that the caller's rules exclude, so that earlier versions precede later ones that were never the default. `refresh_roots` applies the default rule to named local root bindings while retaining locked preferences for transitive edges and other aliases of the same actual package. Frozen installs replay the exact graph outside fresh resolution.

`resolve_graph_with_targets` extends the route selector to return an explicit
source and package name while retaining the declared edge binding. The CLI uses
this for generated JSR compatibility names. Existing route-only entry points
retain their source-selection contract and do not rename targets.
