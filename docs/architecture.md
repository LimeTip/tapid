# Tapid Architecture

The Tapid client is a domain-oriented modular monolith in one Rust workspace and one public repository. Domain capability modules provide strong internal separation without distributing the contributor experience or adding network boundaries. A crate is useful when it expresses a cohesive capability and dependency direction, not merely because code can be moved into it.

The engineering standard behind this architecture is in [engineering-principles.md](engineering-principles.md). ADR 0002 records the decision.

## Module design

Each domain capability should be a deep module: a small interface hides substantial cohesive behavior, invariants, and failure handling. Implementation stays private. A library crate root exposes a curated interface through deliberate re-exports rather than making its internal module tree public. Callers should not need to understand internal file layout.

Use hexagonal ports only at real I/O seams such as registries, artifact storage, the filesystem, clocks, process execution, and terminal interaction. Pure domain collaboration does not need a port. Do not create traits for hypothetical replacement or turn every function call into an adapter boundary.

Behavior grows as tested vertical slices. A slice starts at an observable interface, crosses only the capabilities it needs, and includes failure behavior. Broad horizontal layers and speculative abstractions are not completion.

## Workspace crates

```text
crates/
├── tapid-cli
├── tapid-core
├── tapid-manifest
├── tapid-lockfile
├── tapid-resolver
├── tapid-registry-client
├── tapid-archive
├── tapid-store
├── tapid-linker
├── tapid-policy
├── tapid-runner
├── tapid-publish
├── tapid-protocol
├── tapid-signatures
├── tapid-attestations
├── tapid-security-provider
├── tapid-advisories
├── tapid-transparency
└── tapid-test-support
```

The workspace contains both implemented crates and intentionally narrow scaffold crates. A crate name or README description does not mean its future capability is implemented. New behavior belongs in a tested vertical slice in the most focused capability.

## `tapid-core`

`tapid-core` is the small, pure domain foundation shared by Tapid capabilities. It owns stable value objects and deterministic validation that remain meaningful across npm-compatible and Tapid-native workflows.

Current examples include:

- `PackageName`, including scoped and unscoped package identity.
- `PackageVersion`, including semantic version validation.
- `ArtifactDigest`, including validated SHA-256 artifact identity.
- `ArtifactUrl`, including canonical credential-free HTTPS artifact references.
- `RegistryOrigin`, `PackageSource`, `GitRepository`, `PackageInstanceId`, and lossless `PackageIntegrity` for source-qualified package identity and integrity metadata. Registry HTTP inputs retain the narrower `RegistryOrigin`; copied file/Git sources carry immutable artifact pins.
- `PeerContext` and `PlatformContext`, deterministic context primitives used by dependency resolution and lockfile identity.
- `PackagePlatform`, including npm platform aliases, constraint matching, and selected context identity.

## npm lockfile migration

The lockfile capability owns offline npm v3 parsing, selection validation, placement lookup, and platform selection. Its `Requirement` dependency validates selected ranges and aliases without invoking the resolver. Imported schema 8 keeps pending tree evidence separate from ordinary schema 7 verified-tree locks. The CLI fetches exact pinned artifacts and uses existing transactional publication and activation. Imported ancestor peer placements can become explicit linker edges; ordinary online resolver peer placement retains the limits below. See [ADR 0008](adr/0008-offline-npm-lock-import.md).

## Peer dependency lifecycle boundary

The resolver supports registry package peer requirements when a compatible provider is selected as a direct project root from the same registry. The provider is not flattened into ordinary dependency metadata; its selected version is captured in the requiring package's peer context, lockfile key, and linker instance. A missing or incompatible root provider fails before transaction commit.

This is deliberately narrower than npm/pnpm. A project's own `peerDependencies` are declarations and are not fetched or installed as ordinary roots. Nested/ancestor provider lookup and multiple placements of one exact package instance under different peer contexts remain unsupported and must fail closed. `tapid add --peer` writes only the peer declaration through the existing atomic lifecycle transaction; it does not imply that the project has installed or supplied that peer at runtime.

The supported direct-root slice guarantees these invariants:

- Peer requirements remain distinct from ordinary dependencies throughout metadata parsing, graph resolution, and lockfile edges.
- A package's identity includes its peer context. The same registry/name/version under different peer contexts must have distinct lockfile keys and linker instances; unsupported topologies must not be silently conflated.
- `tapid add --peer` writes the declaration to `peerDependencies`, never `dependencies`; it does not imply that the peer itself should be installed as an ordinary dependency.
- Resolution, artifact preparation, lockfile writing, and materialization are transactional: any peer validation failure leaves the manifest, lockfile, and installed tree unchanged.

Full npm/pnpm compatibility and automatic peer placement are not claimed.

`tapid-core` must not depend on the CLI, filesystem, network, operating system, registry implementation, process execution, clock, environment, or global mutable state. It must not become a general utility crate or a place to hide ambiguity between focused capabilities.

A shared type belongs in `tapid-core` only when it is a stable domain value with deterministic validation. Wire contracts belong in `tapid-protocol`, test fixtures in `tapid-test-support`, and capability-specific types in their owning crate. See the task map in [AGENTS.md](../AGENTS.md).

## Focused responsibilities

- `tapid-cli`: command parsing, terminal and machine output, exit behavior, prompts, and user-facing orchestration.
- `tapid-manifest`: parsing and validation of supported `package.json` fields. It uses `tapid-core` primitives and does not own CLI behavior or project mutation.
- `tapid-lockfile`: lockfile model, versioning, and canonical serialization. It remains independent of terminal presentation and registry transport.
- `tapid-resolver`: deterministic dependency graph resolution and peer-dependency context handling.
- `tapid-registry-client`: registry transport, metadata retrieval, origin routing, and authentication seams. It is distinct from the future Tapid Registry service.
- `tapid-protocol`: shared wire and interface contract types that clients and services can use without depending on the CLI or local store.
- `tapid-archive`: package archive validation, safe paths, extraction rules, and artifact integrity handling.
- `tapid-store`: local verified content-addressed storage, offline reuse, quarantine, leases, and conservative garbage collection. It is not the online Tapid Registry.
- `tapid-linker`: deterministic project materialization, `node_modules` layout, links, junctions, shims, and activation.
- `tapid-policy`: evidence evaluation, approval decisions, stable reason codes, and lifecycle policy. It is pure where possible.
  Audit thresholds consume the classified v2 report DTOs from `tapid-protocol`;
  evidence verification and collection completeness remain caller prerequisites.
- `tapid-runner`: controlled process and executable invocation, environment handling, output and time limits, and script execution policy enforcement.
- `tapid-publish`: package packing, publication preparation, staging, and promotion workflows.
- `tapid-signatures`: signing and signature verification primitives.
- `tapid-attestations`: artifact-bound provenance, audit claims and authenticated package-security evidence verification.
- `tapid-security-provider`: explicitly authorized raw-stream retrieval through
  the shared v2 verifier, with Unix and Windows owner-only durable replay floors stored
  separately from evictable evidence. An explicit HTTPS query adapter enforces
  exact inventory consent, configured credential selection, no redirects and
  request/collection deadlines. CLI activation, production trust provisioning
  and cache lifecycle remain separate; this foundation does not establish complete
  audit coverage.
- `tapid-advisories`: offline matching of caller-supplied public OSV advisory
  snapshots against exact npm-registry versions. Results are unauthenticated and
  labelled as such; origin applicability stays with the caller. See ADR 0014.
- `tapid-provenance`: offline verification of npm SLSA provenance bundles against a pinned Sigstore root. No I/O. See ADR 0017.
- `tapid-transparency`: append-only transparency records and verification foundations.
- `tapid-test-support`: fixtures, fake registries, adversarial inputs, and shared test utilities. Production crates must not depend on it.

## Dependency direction

The CLI composes domain capabilities but does not own their rules:

```text
tapid-cli
  -> manifest, lockfile, resolver, registry-client, archive,
     store, linker, policy, runner, publish

focused capabilities -> tapid-core only for stable domain primitives
protocol, signatures, attestations, and transparency remain independent
of CLI and local filesystem presentation
```

Avoid circular dependencies. If two crates need a type, decide whether it is a genuine core primitive, a protocol contract, or a test fixture before moving it into a shared crate. Shared use alone is not sufficient reason to put a type in `tapid-core`.

## Root-script containment boundary

[ADR 0005](adr/0005-default-on-root-script-sandbox.md) defines two assurance levels for the `tapid run` target architecture. **Restricted** contains requested authority before spawn and propagates it to descendants. It provides no cleanup guarantee, although a backend may report best-effort cleanup it actually attempted or observed, with scope and uncertainty. **ManagedTree** includes Restricted and additionally requires race-free kernel- or VM-owned descendants, a complete cleanup/kill boundary, and configured tree-wide timeout, output, process, and memory semantics. Unsupported required dimensions fail before spawn. The implemented schema uses `assurance = "restricted"` for an explicit Restricted profile and interprets omission as legacy-safe ManagedTree. The schema and experimental macOS Restricted backend plus a Linux Landlock/seccomp Restricted backend are implemented. Linux has targeted Ubuntu 24.04.5 x86_64 local-VM and hosted CI validation; the broader common probe matrix is pending. Linux ManagedTree enforces configured tree-wide resource limits through delegated cgroup v2 and private namespaces. macOS ManagedTree and Windows native containment remain unsupported.

A checked-in `tapid.toml` contains platform-neutral `[run.defaults]` and `[run.scripts.<name>]` profiles with the `assurance` selector plus `read`, `write`, `network`, `environment`, `subprocess`, `timeout_seconds`, `max_output_bytes`, `max_processes`, and `max_memory_bytes`. The named script profile overrides only its specified default fields; paths are project-relative, environment entries are names to copy when present rather than values to store, and project configuration cannot disable containment. A Restricted profile must not request a limit scope its backend cannot enforce exactly. `network = true` currently grants unrestricted networking. Application `--hostname` and `--port` arguments are not policy, and narrower listen/connect scopes require a future schema.

The CLI owns `tapid.toml` discovery, `tapid run <SCRIPT> -- <ARGS...>` parsing, interaction, and human or machine rendering. This optional root-script runner currently selects Node.js only; Tapid is not a runtime selector for Deno, Bun, or other engines. Arguments after the separator remain ordered opaque script arguments and are not parsed as Tapid options or authority rules. `tapid-runner` owns strict configuration validation, policy resolution, backend selection, minimal environment and descriptor construction, supervision, limits, and enforcement receipts. It must construct a controlled `PATH` containing the managed `node_modules/.bin` entry and only the runtime locations required to start the selected shell and executable; it must not clone the caller environment. Listed environment variables are copied only if present.

Checked launch evidence reports every dimension's request, mechanism, assurance level, enforcement state, scope, and limitation, and is accepted only when the exact request is enforced. `CanonicalPath` is path-binding evidence with a documented host-race assumption; it is never equivalent to `NativeObject`. Requested, declared, observed, and enforced states remain distinct. Completion evidence reports lifecycle and cleanup only; it cannot re-attest launch authority and, for Restricted, distinguishes no cleanup guarantee from best-effort cleanup actually attempted or observed.

The macOS 26 Restricted backend uses experimental Seatbelt through deprecated/private native APIs with path-based grants; native ManagedTree remains unsupported. Deprecated `sandbox-exec` installs a deny-default parameter-bound profile and launches the current executable private helper. A versioned nonce-bound READY/GO handshake gates target exec until the parent registers kqueue `NOTE_EXEC | NOTE_EXIT`; receipt acceptance requires READY, NOTE_EXEC, and CLOEXEC status EOF. Descriptors close at exec and the environment is explicit. Native sampled controls gate support; they do not prove every Seatbelt operation. Checked receipts distinguish exact root directory data, global metadata, explicit runtime devices, and project authority, and disclose CanonicalPath and best-effort lifecycle limitations. The macOS CLI places a private verified Node hard link before local `.bin`, then ordinary runtime tools. Human and JSON receipts share the [versioned CLI contract](../crates/tapid-cli/README.md).

Linux Restricted uses Landlock, `no_new_privs`, seccomp, explicit environment, and descriptor sanitation. Runtime support depends on kernel feature probes; the backend refuses to spawn if required restrictions are unavailable. Restricted does not guarantee ownership or cleanup of detached descendants. Configured tree-wide limits require the separate Linux ManagedTree backend. Windows remains planned around AppContainer or LPAC plus a Job Object. Unsupported platforms and assurance dimensions fail closed before untrusted spawn.

## Security state transitions

Security-sensitive behavior is modeled as explicit, validated state transitions. Examples include unverified to verified artifact, staged to active layout, candidate to accepted policy decision, and staged to active or quarantined release. Each transition identifies evidence, authorization, failure state, and allowed recovery. Invalid, stale, interrupted, or unauthorized transitions fail closed. State must not be inferred from a filename, mutable URL, or partially completed side effect.

Tests cover successful transitions and rejection, interruption, replay, and recovery paths. Human and machine-readable output derive from the same transition result.

## Client and hosted ownership

[ADR 0010](adr/0010-client-and-hosted-ownership.md) records the separation between
the public client and the private hosted applications. This is the intended
ownership; it does not establish that hosted scanning or authentication exists.

- `tapid` owns local package management, public interchange contracts and
  conformance fixtures, evidence verification, audit output, and local policy
  enforcement. Supported local operations build, test, and work independently
  of private repositories and hosted accounts.
- `tapid-web` owns the website, docs rendering, package explorer, dashboard,
  sign-in experience, and account/organization management. One account authority
  owns memberships and roles. Billing and entitlements are separately scoped
  future capabilities.
- `tapid-cloud` owns hosted security-intelligence ingestion, scan jobs, analysis
  results, evidence issuance and publication/withdrawal, and authorization of
  access to those resources. Its implementation remains closed source.

Web and the CLI consume the same versioned security-evidence contract. Web may
maintain a display/search projection, but it does not independently collect or
reinterpret the same security findings. Public CLI documentation has one
editable owner here; private applications consume reviewed, pinned inputs.

Web presents sign-in and credential management. Cloud validates credentials
and authorizes each resource, using the single account authority rather than a
second user or membership database. Browser sessions, scoped CLI/CI credentials,
and evidence signatures have separate purposes. The CLI calls Cloud directly
after authorization. Define membership revocation and outage behavior before
enabling authenticated use.

Published public evidence remains anonymously readable; private inventories,
uploads, and scan results require explicit scoped access. Sign-in alone does
not authorize disclosure, publication, hook execution, or installation. Missing,
stale, unavailable, partial, and invalid evidence remain distinct from no known
findings. A signature authenticates the issuer and bytes, not scanner accuracy.

Hosted checks are explicit. A project may require fresh evidence, in which case
unavailable required evidence blocks that operation. Other supported local
operations retain their local contract, and offline operations make no requests.
Required checks precede hooks and activation and reuse existing rollback and
recovery operations. Immutable artifact identity remains separate from changing
security knowledge.

Repository ownership does not require a deployment per module. The hosted
applications must agree on account authority, result publication, compatibility,
revocation, and shutdown before rollout. Workers, credentials, and databases
must have explicit access scopes; separate repositories alone provide no
runtime isolation. Client integration work is tracked in #312 through #315.

Account authorization is independent of evidence issuer authentication. The
public [security evidence contract](security-evidence.md) and
[ADR 0011](adr/0011-security-evidence-contract.md) define the versioned schemas,
verification rules, and conformance fixtures. Security evidence stays outside
immutable resolution identity and the lock schema.

## Registry seam

The future Tapid Registry handles package metadata, publishing and distribution.
Registry transport remains a real I/O seam, separate from local verified storage in
`tapid-store`. These responsibilities do not make the CLI the owner of provider rules.

## Architecture decisions and checks

Consequential, cross-cutting, or difficult-to-reverse decisions require an ADR in `docs/adr/`. An ADR records context, decision, alternatives, consequences, and enforcement or follow-up.

Node.js 22.7.0 or later and Cargo are required. `node --experimental-strip-types tools/check_architecture.ts` scans tracked production Rust files. Tests and top-level generated or build output trees are excluded, while ordinary production modules named `build` or `generated` remain in scope. Eight hundred physical lines is an advisory review trigger, not a pass/fail rule. When a file exceeds it, review cohesion, interface depth, change locality, and navigability before deciding whether splitting improves the module. A cohesive file may remain larger without an exception. The checker separately enforces a 100 physical line entrypoint threshold for `crates/tapid-cli/src/main.rs`; a temporary exception must document any existing migration debt.

The same command inspects root workspace declarations with `cargo metadata --manifest-path <root>/Cargo.toml --no-deps --format-version 1 --offline --locked`. Cargo must be able to read the workspace manifests; input failures fail the check. It inspects manifest declarations only: with `--no-deps`, Cargo does not read or validate `Cargo.lock`. It does not compile crates or execute build scripts. For normal and build dependencies:

- Members other than the CLI (`tapid`) and `tapid-test-support` cannot depend on `tapid`.
- Members other than `tapid-test-support` cannot depend on `tapid-test-support`.
- `tapid-core` permits only the explicit direct dependency allowlist `base64`, `semver`, and `url`.

Dev dependencies are permitted. All root workspace members are inspected, including non-default members, inactive target declarations, optional dependencies, workspace inheritance, and renamed packages by their underlying package name. The separate `tests/integration` workspace is a test harness outside this production member set. Source-size exceptions cannot waive dependency violations. These checks constrain direct declarations; they do not prove semantic purity, restrict every transitive dependency, or detect standard-library I/O. The existing release-contract CI lane runs both fixture tests and the repository check with an explicitly provisioned Rust toolchain.

When a capability or crate interface changes, update its implementation and focused tests, then update the documentation that describes the changed contract. Update this document when capability ownership or dependency direction changes. Write or supersede an ADR for a consequential decision, not for every interface edit. Private refactors with unchanged contracts do not require documentation churn. Do not expand scaffold crates or `tapid-core` horizontally without an exercised user or protocol behavior.

Dependency lifecycle policy and derivation identity belong to `tapid-runner`, script discovery belongs to `tapid-manifest`, and generated-tree validation belongs to `tapid-archive`. The CLI composes private build copies with existing store publication and project activation. `tapid-store` authenticates recipe/output bindings with a private store-local key; schema 9 in `tapid-lockfile` carries those attestations separately from source identity. Linux ManagedTree assigns the trusted launcher to a limited delegated cgroup before fork and uses private PID/mount namespaces, a read-only root view, capability removal, Landlock, and seccomp. Unsupported hosts reject execution. See [ADR 0008](adr/0008-dependency-lifecycle-derived-trees.md).
