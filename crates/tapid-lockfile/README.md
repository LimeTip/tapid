# tapid-lockfile

[![CI](https://github.com/LimeTip/tapid/actions/workflows/ci.yml/badge.svg)](https://github.com/LimeTip/tapid/actions/workflows/ci.yml)
[![Crates.io](https://img.shields.io/crates/v/tapid-lockfile)](https://crates.io/crates/tapid-lockfile)
[![Crates.io downloads](https://img.shields.io/crates/d/tapid-lockfile)](https://crates.io/crates/tapid-lockfile)
[![Docs.rs](https://docs.rs/tapid-lockfile/badge.svg)](https://docs.rs/tapid-lockfile)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](https://github.com/LimeTip/tapid/blob/main/LICENSE)
[![Rust 1.88+](https://img.shields.io/badge/rust-1.88%2B-000000?logo=rust&logoColor=white)](https://www.rust-lang.org/)

Deterministic lockfile models and canonical JSON serialization for Tapid.

`LockedPackage::artifact_url()` and `artifact_integrity()` expose the pinned download URL and SHA-512 integrity. The model permits omitted URLs for older or fixture-generated locks; `tapid ci` requires every registry URL regardless of cache contents, except when an explicit local registry fixture supplies artifacts. `tapid ci` uses these fields to fetch missing artifacts without resolving versions, and also verifies the extracted tree against `tree_digest()`.

The current contract provides:

- Schema version `7`, `9` when approved dependency hooks produce derived trees, or `10` when copied sources are present, root manifest digest, resolver/linker compatibility versions, and exact canonical direct-root package keys.
- Exact package name and version keys, registry origin, canonical padded SHA-512 SRI, required schema 6 registry-integrity provenance, SHA-256 unpacked digest, and explicit `treeDigest` replay identity.
- Deterministic package ordering through `BTreeMap` serialization.
- HTTPS registry and artifact URL validation. A URL on `registry.npmjs.org` must name the locked package, as must any URL that uses npm's `/-/` layout. Other registry layouts carry no name to compare.
- Rejection of local file download URLs, query fragments, userinfo, and unsupported versions.
- Rejection of missing registry-integrity provenance and missing, dangling, duplicate, unordered, or noncanonical schema 6 roots.
- Round-trip parsing and replay validation through `Lockfile::from_json` and `validate_replay`.
- Package identities retain registry origin and canonical peer-provider context; direct roots identify the exact selected package instances without merging peer requirements into regular dependencies.
- Online lifecycle operations publish staged verified trees only while holding the store's cross-process lock, retain rollback until project activation succeeds, and commit the resulting lockfile/project state together; failed activation restores prior shared-store entries.

Schema `4` remains readable for controlled compatibility when package keys use canonical or empty contexts and SHA-512 integrity is padded canonically. When such a schema 4 lockfile has no explicit roots, CLI replay reconstructs one root per direct manifest identity by applying all requirements from dependencies, development dependencies, and optional dependencies, then selecting the highest matching locked version. Replay rejects missing candidates, ambiguous package contexts, and legacy values that cannot be normalized safely. Schema versions earlier than 4 are not accepted implicitly.

Persisted registry identities must be canonical in package records, keys, roots
and edges. `NonCanonicalRegistryIdentity` rejects older uppercase/default-port
spellings, including schema 4, without rekeying or collapsing identities. Preserve
a separate verified backup, deliberately remove the incompatible original lock,
then re-resolve using online `tapid install` without
`--offline`/`--frozen`, then review the new graph. This may change versions and
artifacts; it is not a byte-preserving migration. See the repository
[compatibility and recovery contract](https://github.com/LimeTip/tapid/blob/main/docs/compatibility.md#persisted-registry-identity-compatibility).

Package keys encode empty contexts as `peer=-|platform=-`. Non-empty peer contexts use canonical `name=...;version=...` fields. Platform contexts use fixed canonical fields such as `os=linux;cpu=x86_64;libc=gnu`. Reserved context characters are percent-encoded, and noncanonical wire representations are rejected.

`LockfilePackageKey::peer_context()` and `platform_context()` return typed values
using the same canonical validation as key parsing. Consumers do not need a
separate decoder. Public-field mutations remain subject to validation.

Consumer replay uses `STORE/trees/<digest>/` and a regular `.tapid-tree` marker containing the exact digest. Before reading store trees, the CLI rejects schema 5 locks that lack the schema 6 provenance contract and packages marked as lacking registry-declared integrity, validates every explicit schema 6 root against direct manifest identity and version requirements, and requires exactly one root per direct identity. It then validates every referenced tree and stages the managed layout before atomically replacing `node_modules`; offline and frozen replay never execute dependency lifecycle scripts. Approved online hooks record authenticated derived outputs in schema 9 for exact replay. `tapid install --store-dir PATH` supplies a dynamic store root.

This is a lockfile model and replay contract, not a complete npm lockfile implementation or dependency resolver. Rich peer, optional, platform, lifecycle, provenance, audit, and complete dependency-edge semantics remain limited to the tested subset.

Schema 7 preserves alias names separately from actual package identities. `rootBindings` maps local direct names to exact package keys. `dependencyAliases` records each renamed transitive dependency and its actual target name; it must agree with the exact dependency key. Alias metadata in older schemas, unsafe names, inconsistent targets, and dangling bindings are rejected. Schema 6 locks without alias metadata retain their existing replay support. Older clients reject schema 7.

CLI frozen installation can hydrate missing trees using recorded artifact URLs and registry-declared integrity provenance. It verifies archive integrity and the pinned tree digest without changing the graph or serialized lock. Offline requires existing verified trees. Locks lacking these archive fields can still replay warm content under the documented schema rules, but cannot hydrate cold content.

Locks containing a logical JSR source are a deliberate exception: all locked
trees, including npm dependencies, must be locally verified before frozen
hydration begins. Missing or corrupt content fails without artifact retrieval.
See [ADR 0014](../../docs/adr/0014-local-only-jsr-replay.md).

Schema 9 adds ordered `derivedHooks` records with exact recipe keys, verified output tree digests, and store-local HMAC attestations. Source archive integrity and `treeDigest` retain their original meanings. Replay validates every recipe and output before selecting the final installed tree. Older schemas cannot contain derived-hook records. See [dependency lifecycle scripts](../../docs/dependency-lifecycle.md).

`NpmLockInventory::parse` lists the dependencies recorded in an npm lockfileVersion 2 or 3 file with their install-script flag and whether the lock records the exact public npm tarball for that name and version. It is for inspection only: it accepts sources the importer rejects and cannot be converted to a Tapid lock.

`ImportedNpmLockfile` provides the separate schema 8 offline npm v3 import contract. It preserves validated npm placements, root and member-level links to declared workspace members, separate member registry entry points with local or hoisted placements, member manifest digests, and constraints. It records tree digests only after artifact verification, with each receipt bound to the imported tarball URL and integrity value. Ordinary `Lockfile` uses schema 7, or schema 9 with approved lifecycle outputs. Imported graph parsing uses existing semver/alias requirement validation without invoking resolution. `graph()` returns a shared `Arc<ImportedNpmGraph>` cached after validation; the cache is never serialized, and deserialized data is validated before caching. See [migration and rollback](../../docs/npm-lockfile-import.md) and [ADR 0008](../../docs/adr/0008-offline-npm-lock-import.md).

Schema 10 adds immutable copied package sources. File source identities pin a
root-relative archive path and SHA-256; Git identities pin a canonical HTTPS
repository, full commit, and archive SHA-256. `LockfilePackageSource::Copied`
keeps them distinct from registry and workspace sources. The historical JSON
`registry` field stores the complete source identity for copied entries, without
`registryIntegrityDeclared`. Archive SHA-512 and tree digests remain mandatory.
Older schemas reject copied entries. See [copied dependency behavior](../../docs/compatibility.md#copied-file-tarballs-and-pinned-git-dependencies).

`Lockfile::graph()` revalidates the native model through the owning reader and
indexes exact source-qualified nodes, named dependency edges and recorded roots.
It retains same-name roots, aliases, workspace identities, and all recorded
platform/peer contexts without host filtering. Rootless legacy inputs have no
recorded roots; callers must disclose that missing coverage rather than infer
registry identities. Imported npm graphs continue to use
`ImportedNpmLockfile::graph()`, preserving placements and multi-platform
constraints rather than coercing them into native keys.

`LockedGraph::paths_to()` shares the cycle-safe explanation traversal used by
`tapid why`, with limits of 50 paths, 128 levels and 10,000 visits and an explicit
truncation flag. Native peer edges retain all same-origin contextual candidates
for explanation; they do not prove an exact security-evidence subject. Consumers
must establish applicability separately. Graph inspection does not load store
content, recover transactions, resolve versions, or mutate the lock.

`ImportedNpmGraph::paths_to()` uses the same bounded traversal over npm placement
keys. Callers supply registry or workspace entry points; local workspace links,
registry dependencies and recorded peer placements remain traversable, including
optional and platform-specific branches without host selection. A workspace root
uses its root-relative source path, not the physical link path. Registry entry
point section kinds remain generic `dependency`; recorded package peer edges
are labeled `peer`.

Both graph types provide `paths_to_key()` for explaining one exact native key or
imported placement. Other same-name occurrences do not consume its displayed
path budget. Paths retain incoming alias names; imported identity, peer targets
and platform alternatives remain in the original graph rather than being
coerced into a native identity. Paths are ordered by length, and a truncated search
still starts with a shortest path. Path truncation describes explanation display,
not security-check coverage or proof of applicability.

`reachable_from()` on both graph types limits reachability to selected entry points.
`LockedGraph::reachable()` projects native recorded roots without the explanation
path budget. It retains each exact key and all incoming names, excludes orphan
records, stops cycles, and includes all candidate peer branches without host
filtering. Missing roots and peer names with zero or multiple candidates are
explicit. A unique candidate is still a recorded explanation candidate, not proof
of provider applicability. This inventory does not establish security coverage.

`ImportedNpmGraph::reachable()` reuses the imported explanation edge projection
without its display limits. It includes recorded root and workspace entry points,
local workspace links, aliases and exact peer placements without host filtering.
The owning reader already rejects unreachable selected entries. Its keys remain imported placements or
workspace source paths; they are not native package keys.

## Persisted graph observations

`GraphSnapshot::from_bytes` validates an explicit native or imported snapshot using
`Lockfile::from_json` or `ImportedNpmLockfile::from_json`. `inspect` inventories every persisted instance, including
disconnected records. `compare` compares exact identities and recorded selection
sites. These library operations perform no filesystem, store, registry, resolver,
installation, recovery, or script operations. Imported schema 8 reuses the existing cached all-placement graph, without
platform selection. Other formats remain unsupported; raw npm locks are never
implicitly imported.

Instances retain the full source-qualified key, including peer/platform contexts,
workspace identity and copied file/Git pins. Stable `instance-v1-` SHA-256
references hash a domain-separated full identity; display strings never determine
identity. Snapshot digests identify the original bytes, so whitespace can change a
snapshot digest without changing its semantic comparison.

Named root bindings correspond by local name. Dependency sites correspond only
through the same exact parent identity and local name. Replaced parents do not
pair their children by package name. Unnamed root membership compares as an exact
set. Root or binding dimensions unavailable on either side are omitted from
relationship differences and exposed through per-side availability. Recording
previously absent alias metadata therefore does not establish a selection change.

Instance deltas, named selection-site changes and relationship deltas are
overlapping views; do not sum them as independent upgrades. Evidence differences
are separate: declaration digests, source/artifact fields (including historical
unpacked evidence), and derived outputs. Attestations are compared but exposed
only as a change indication. A changed declaration digest cannot identify an
edited requirement. Missing evidence is not equality. Exact scripts, host
toolchains, declaration requirements, native peer-provider targets and
verification receipts are unavailable for native snapshots. Observations do
not approve execution or certify package safety.

Inputs are limited to 32 MiB, 100,000 instances and 500,000 recorded relationships.
A streaming structural pass counts native package entries, roots, bindings and
dependencies before typed parsing and graph normalization; typed validation
remains authoritative. Nesting is limited to 128, with stricter parser recursion
limits retained. Input/analysis failures produce no graph or complete summary.

`inspect_scope` and `compare_scope` accept `GraphScope::Packages` (actual names)
or `GraphScope::Instances` (opaque references). At most 64 values of 4,096 UTF-8
bytes each are accepted before sorting and deduplication. Values form a union;
unknown values select nothing. Inspection includes incident edges without
expanding the selected instance set. Comparison retains full retargets when
either side touches scope. Root declaration-digest evidence remains explicitly
global. Coverage records total and excluded counts after examining complete
inputs; filtered results say nothing about excluded instances.

Instances sort by full identity. Relationships sort by root membership, named
root bindings, then dependencies, followed by full parent identity, local name,
and full target identity. Evidence sorts by declarations, source/artifact, then
derived outputs, with full subject identity within each category.

Imported exact identities encode a versioned tuple of placement, name, version,
registry, recorded peer targets and platform/optional constraints. URLs, integrity
and verification receipts remain evidence. Placement records provide stable
selection sites; named incoming edges remain separate overlapping observations.
Imported `imported_entry` relationships describe the importer's root entry-point
set, including hoisted member entry points, rather than claiming every entry is a
root declaration. Member edges and workspace links preserve their recorded scope.
The importer does not expose dependency kinds/ranges as selected edges; persisted
root/member requirement fields are compared independently as declaration evidence.
Member digest additions are declaration evidence, never a package upgrade.

Native/imported comparison sets `selected_graph_supported = false` with reason
`cross_format_selection_equivalence`. Graph delta fields are unavailable in that
case, even though their containers are empty. Only root declaration digest evidence
is compared independently; no graph equality or zero-change claim is established.
Imported/imported comparisons preserve artifact and receipt changes separately.
Receipt absence means verification is unrecorded, not that an artifact failed or is
safe. Exact hook scripts and host toolchains remain unavailable in both formats.

Streaming preflight also bounds nested imported npm package entries (including
root and workspace-link entries) and declared dependency/optional/peer fields.
These structural bounds can reject a lock before normalization even when some
entries would merge into one selected edge. Normalized instances and relationships,
including placement records, are checked against the same analysis limits.

These are library observations, not a CLI JSON rendering contract. Public display
metadata is untrusted and unsanitized: consumers must apply their existing path,
credential, scalar and output-size protections. CLI readers must enforce the
input limit while reading. The CLI exposes bounded detail pages through `lock inspect` and `lock compare`;
see [the JSON contract](../../docs/json-results.md#persisted-lock-graph-observations).
