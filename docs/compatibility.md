## Peer dependency behavior

Manifest and registry parsing preserve `peerDependencies` separately from regular dependencies. `tapid add --peer <name>@<range>` records only a manifest declaration; it is not itself installed or checked as an ordinary dependency. Registry-package peers are checked against direct project roots from the same registry, then against the packages installed around them. A required peer that none of these provides is added, as described below. Workspace member peers are checked against either a matching local workspace member or a compatible direct project root; missing or incompatible providers fail before project mutation and are revalidated during frozen/offline replay. Registry peer provider versions are stored in the lockfile and linker peer context; workspace peer providers are validated against persisted workspace or root identities.

### Added peers

When a package requires a peer that nothing in the graph provides, Tapid adds it. The
manifest does not change; the package appears in `tapid.lock` and in install previews.

- A version that the graph already contains is used when it satisfies every range.
  Otherwise one version is selected that satisfies all packages that need the peer. If
  no version does, each range gets a version of its own, as npm would nest them.
- Added packages are selected like any other: release age, provenance, known malware,
  organization rules, root `overrides`, registry routing, and dependency scripts being
  denied by default all apply.
- Optional peers are not added. A peer that the project declares under the same name
  from another source is an error.
- A local workspace package or linked folder satisfies a peer of the same name when its
  version is in the range. Otherwise the install fails: a registry package never replaces
  a local one. It also fails when a parent of the package depends on a registry package
  of that name.
- When only some of a package's parents supply the peer, that provider is used for all
  of them. When parents supply different providers, an optional peer uses the newest one
  in its range. A required peer uses the one provider in its range, and fails when
  several are, or when the providers differ and none is.

### Providers outside the declared range

A provider can exist and still not match the range that a package declares:

- When the project's own range also allows a version that suits the package, the project
  gets that version.
- When a direct dependency of the project does not accept the version that the project
  chose, installation fails with `PEER_DEPENDENCY_UNSATISFIED`. The project can fix it.
- For a package further down, installation continues, as in npm. The package gets a
  version of its own when its parents do not depend on the same peer. Otherwise it uses
  the version of its parents, and the warning `PEER_DEPENDENCY_MISMATCH` names the
  package, the range and the version.

See [ADR 0023](adr/0023-automatic-peer-dependencies.md) for the reasons.

This bounded model does not implement multiple placements of the same package under different peer contexts, or add peers that workspace members declare. The consuming project's own `peerDependencies` remain declarations and are not installed as roots; their presence does not prove that the consuming runtime supplies them.

# Compatibility matrix

This matrix distinguishes current implemented behavior from accepted target contracts that are explicitly marked pending. Supported means covered by relevant local contract or runtime tests; an ADR or configured CI job alone is not support evidence. It does not mean full npm compatibility, and it is not the evidence record that the [adoption checklist](production-adoption.md) describes.

| Contract | Current behavior | Stable limitation |
|---|---|---|
| Manifest | Parses selected npm-shaped fields, dependency maps, scripts, string or object `bin` metadata, and root `overrides`; lifecycle mutations preserve unknown fields and dependency kinds. Workspace discovery supports root `workspaces` string or array declarations and `workspaces.packages` string or array declarations with the implemented glob subset; duplicate member names and paths escaping the canonical root are rejected. Internal directory symlinks may be followed after canonical containment checks; external symlink escapes and unsupported symlink targets are rejected, while symlinks to regular files are ignored because they cannot be workspace directories. Root install recognizes local direct dependencies with ordinary semver or `workspace:*`, `workspace:^`, and `workspace:~`; it resolves member registry dependencies transitively and validates member peers against local members or compatible direct root providers. Unsupported `workspace:` forms and missing or incompatible local targets fail closed before mutation | Glob behavior is narrower than npm's full minimatch semantics. `--workspace <name>` selects a member manifest for install and lifecycle mutations, while the workspace root remains the lockfile, store-coordination, and activation project. The selected member is the mutation target; root `package.json` continues to define direct resolution roots and root overrides for install and replay. Selected-member lifecycle mutations resolve sibling packages locally and never fall back to a registry. |
| npm registry | Reads npm `versions`, validates package/version identity and HTTPS tarballs, and requires a valid SHA-512 `dist.integrity` by default; `tapid install --allow-unverified-registry-artifacts` is an explicit interactive compatibility escape hatch | The escape hatch is not allowed with `--offline` or `--frozen`, emits a warning, and does not provide registry-declared artifact authentication; npm `.npmrc` settings other than [`legacy-peer-deps`](#npm-peer-setting) and [scoped registries](#npm-scoped-registries) and complete packument behavior are unsupported; copied file/Git sources have a separate [immutable artifact contract](#copied-file-tarballs-and-pinned-git-dependencies); configure private registry routes and exact-origin credentials through Tapid's explicit registry configuration |
| JSR registry | Public scoped semver declarations; official compatibility metadata, declared SHA-512, generated archive identity/revision binding, logical source identity, and local-only mixed-graph replay | Experimental bounded flow; pinned live install, Node exports, and replay verified. No native TypeScript/Deno semantics, private JSR, or generic npm aliases in JSR metadata. See [JSR](jsr.md) |
| Resolution | Deterministic exact-identity graph selection; npm [root overrides](#root-overrides) replace matching transitive regular, optional, or peer dependency ranges; the version tagged `latest` is selected when it satisfies the range, otherwise the highest satisfying version; range satisfaction is differentially tested against pinned `node-semver` 7.8.5 for exact/partial versions, `x`/`*` wildcards, comparators and intersections, caret/tilde including zero-major bounds, hyphen ranges, OR ranges, prerelease eligibility, and build metadata; distinct parents may select different versions of one transitive package; npm optional dependencies are left out when the version that would be chosen excludes this platform by its bounded `os`, `cpu`, and `libc` metadata; packages that an npm archive bundles come from that archive and are not resolved or checked separately; registry peer requirements are checked against compatible direct project roots and peer provider versions are retained in peer contexts. A peer with no direct root provider binds to the requiring package's parent or to a sibling dependency of that parent; a required peer found in neither is looked up the same way from each ancestor, and [added](#added-peers) when no ancestor provides it. The provider is linked beside the package; parents that select different providers of a required peer for one package identity fail instead of splitting it. Workspace packages have distinct identities, resolve locally without registry fallback, and member registry dependencies are recursively resolved and recorded as member edges. Each member's registry requirements resolve independently of the root and of other members, so members may select different versions of one package; incompatible requirements inside one member still fail. A name every scope binds to one version stays hoisted in the root `node_modules`; when scopes disagree, the root keeps only its own binding and each member whose version differs gets its own `node_modules` entry, which Node resolves before the root's. Lock replay derives the same placement from the lock's root bindings and member edges, with no registry lookup. Direct declarations that map one local install name to conflicting registry or workspace identities are rejected before mutation; registry origin remains part of package identity | Glob and `workspace:` compatibility are bounded. Overrides of direct dependencies unless the range is identical are unsupported. Other `node-semver` edge cases beyond the pinned compatibility contract and full npm CLI/package-specifier behavior are not guaranteed; optional-peer lookup beyond the direct parent and its siblings, multiple peer contexts for the same exact package instance, and all optional-dependency failure semantics remain incomplete; stable-range selection does not select prerelease candidates. `outdated` recognizes ordinary unaliased workspace dependency specs; aliased or prefixed workspace declarations are not fully reported yet |
| Online install | Replays matching locks without metadata requests (it still asks OSV about [known malware](../crates/tapid-cli/README.md#known-malware)); changed manifests prefer compatible locked selections, and `update` explicitly refreshes the graph. Resolves necessary npm metadata, downloads and verifies archives, writes `tapid.lock`, stages verified trees for rollback, and atomically activates `node_modules`; store publication commits only after activation succeeds; durable project/store journals recover pre-commit crashes by rolling back and post-commit crashes by finishing cleanup; schema 7 records separate workspace package identity, registry integrity provenance, and peer contexts. Root workspace installs resolve member registry dependencies recursively, persist member edges, validate peers against local or direct-root providers, and stage local links for activation | Dependency lifecycle scripts require exact checked-in approvals and Linux ManagedTree; `add`, `remove`, `update`, read-only `outdated` with direct version/range impact and explicit `--offline` unknown metadata, and atomic managed-tree `prune` are available. Pre-commit resolution, integrity, archive, peer, workspace, or materialization failures restore prior project/store state when rollback succeeds; typed outcomes distinguish failed recovery and committed changes with cleanup pending. Windows junction behavior and broad cross-platform workspace-link verification remain unverified. The compatibility escape hatch records locally computed integrity and offline/frozen replay rejects it. Static path/symlink escapes are rejected and detected failures roll back, but pathname-based lifecycle recovery can race a concurrent local path substitution; containment is not race-free under concurrent filesystem mutation |
| Locked CI install | `tapid ci` requires a matching root manifest and workspace graph, preserves the manifest and lockfile bytes, and installs exact locked versions and edges. Missing trees are downloaded from locked HTTPS URLs and verified against locked integrity and tree digests. Store publication and managed activation share the lifecycle transaction; dependency scripts do not run | Uses `tapid.lock`, not npm lockfiles. Download URLs are required for every registry package regardless of cache contents or `--offline`; incomplete locks require deliberate online regeneration. Explicit local registry fixtures can supply artifacts without locked URLs. `--offline` requires all verified trees. Unmanaged `node_modules` is rejected; full npm dependency semantics remain unsupported |
| Offline and frozen install | Requires a lockfile, matching root manifest digest, verified registry store trees, and valid `.tapid-tree` markers; schema 7 persists exact registry roots, workspace source identities, and integrity provenance; replay rebuilds local links and reconstructs member registry edges and peer providers from current contained manifests, validates them against the lock, and does not resolve metadata. Frozen can hydrate missing trees from pinned registry URLs or copied sources after archive and tree-digest verification; offline forbids downloads | Schema 6 remains readable for registry-only locks; schema 5 requires online regeneration because it lacks the schema 6 provenance contract. Registry cold hydration requires pinned URLs and registry-declared integrity provenance. Copied sources use their schema 10 archive pins. Corrupt local trees and changed registry routes or recorded target contexts fail closed. This is not complete npm frozen-lockfile policy |
| `.bin` | Package `bin` metadata is planned and materialized from verified regular files; Unix symlinks and Windows `.cmd` plus PowerShell wrappers | Other platforms are unsupported; unsafe targets fail closed. A command provided by several packages goes to a directly declared package, then to the package of the same name; other collisions fail closed |
| Dependency lifecycle scripts | Default deny and skipped-hook warnings; exact policy approvals can build private derived trees on Linux ManagedTree, with source identities preserved in schema 9 | Preparation hooks, cyclic approved graphs, live workspace inputs, and macOS/Windows execution are unsupported. Offline/frozen replay requires exact verified prerequisites and never executes hooks. See [policy and limits](dependency-lifecycle.md) |
| Root scripts | Default-on fail-closed CLI, explicit `assurance = "restricted"`, and legacy-safe omitted assurance as ManagedTree are implemented. Native macOS Restricted uses sampled native controls; Linux Restricted uses Landlock, `no_new_privs`, seccomp, and explicit environment/descriptor setup. Local `.bin` commands precede runtime tools, while a byte-verified private Node snapshot on a distinct inode preserves runtime selection; runtimes under project write authority are rejected. Human and JSON receipts include authority and completion evidence. Post-separator arguments remain opaque | Linux ManagedTree and all four resource ceilings require delegated cgroup v2 and private namespaces. macOS ManagedTree, narrower network scopes, and `--no-sandbox` remain unsupported. Targeted Ubuntu 24.04.5 x86_64 local-VM consumer and runner tests pass on code commit `3dd67f75c8d6f4187f8f1145f4a615939472e1c4`; the broader common Restricted probe matrix remains incomplete. Scripts can use all granted authority; host writes or races after final validation remain outside Restricted containment |
| Archive | Bounded hostile-path, duplicate (except a file repeated with identical contents), case-collision, symlink, and special-file validation; materialization accepts a direct package root or exactly one named top-level npm wrapper containing `package.json` | Missing or ambiguous package roots fail closed; malware scanning and executable analysis are outside the crate |
| Store and lockfile | SHA-256 content-addressed staging, executable-aware tree identity, exact tree replay, advisory replay leases, canonical lockfile schema 7, schema 9 with approved derived-hook outputs, or schema 10 with immutable copied sources, with exact registry roots, separate root-relative workspace identities, registry-integrity provenance, and peer-context identities; controlled schema 4 and 6 read compatibility, rollback-capable staged tree publication under cross-process locking with durable lifecycle coordination, and recoverable atomic managed activation | Schema 5 requires online regeneration; schemas earlier than 4 are rejected; schema 6 remains registry-only, workspace members are not represented as verified registry artifacts, and no remote cache, garbage collection, or full npm lockfile graph exists |
| Platforms | Experimental macOS Restricted uses native Seatbelt APIs and path bindings; Linux Restricted uses Landlock and seccomp; Windows implements AppContainer/Job Object execution, existing declared-target writes and graceful Ctrl+C. Native controls and exact integrated-revision acceptance gate claims | Windows missing/unsafe write targets and network-enabled policies remain unsupported and fail closed; full Windows support and the broader common Restricted matrix remain pending. Targeted Ubuntu local-VM evidence is recorded at `3dd67f75c8d6f4187f8f1145f4a615939472e1c4`; Windows pre-integration native and hosted results are documented separately. New merged-revision acceptance remains required. See platform-validation.md |

## Persisted registry identity compatibility

New registry inputs are canonicalized as HTTPS origins: lowercase/IDNA hosts,
canonical IP literals, no default `:443`, and no trailing root slash. Userinfo,
queries, and fragments are rejected. Non-default ports remain part of identity.

A registry can have a path, such as `https://gitlab.com/api/v4/packages/npm`. The
path is part of its identity, so two registries on one host stay distinct. It must be
written in its normalized form, without `.` or `..` segments or doubled slashes.

Persisted registries must already have that canonical spelling in package records,
map keys, roots, and dependency references, including schema 4 locks. Older builds
could emit uppercase hosts or explicit default ports (for example
`https://REGISTRY.example.test:443`). Those locks now fail with
`NonCanonicalRegistryIdentity`, rather than being silently rekeyed. Distinct legacy
entries can normalize to one identity with different artifacts or graph edges;
normalizing only the keys also disconnects exact roots and dependencies. No
byte-preserving legacy replay or automatic lockfile migration is provided.

### Deliberate recovery

1. Stop concurrent project installs. Preserve a separate, byte-for-byte backup of
   `tapid.lock` in a new, non-existing backup location; verify the copy before
   continuing. Keep it until the replacement graph is approved. Do not rely on
   Tapid's temporary transactional backup, which is discarded after success.
2. Review the manifest and registry routing. Run `tapid install --project-dir PATH`
   **without** `--offline` or `--frozen` (and with the intended `--store-dir` when
   applicable), after deliberately removing the incompatible original lock.
   Ordinary online install reads and validates existing locks and refuses silent
   identity migration. Generating a replacement requires
   available metadata/artifacts and can select different versions, digests, roots,
   and dependency edges. It is re-resolution, not identity-preserving migration.
3. Compare the replacement lock against the preserved backup, review all identity,
   artifact and graph changes, and run `tapid lock verify` from the project plus
   frozen replay against the verified store before adopting it.

If the original registry cannot be reached through supported routing, or the old
exact graph must be retained, stop: this release cannot safely migrate that lock.
Do not alias origins, drop colliding entries, or bypass integrity checks. Invalid
credential-bearing origins remain rejected, not treated as recoverable aliases.
Offline/frozen rejection performs no network work and leaves the lock, manifest,
store, layout and activation state untouched for an unchanged incompatible lock.
The CLI checks before acquiring activation state and checks again under the lock;
this is not a transaction against arbitrary concurrent external file writers.

Package keys encode empty contexts as `peer=-|platform=-`. Peer contexts use canonical `name=...;version=...` fields. Platform contexts preserve independent OS, CPU, and libc fields using named fields, for example `platform=os=linux;cpu=;libc=` for OS-only, `platform=os=;cpu=x86_64;libc=` for CPU-only, or `platform=os=linux;cpu=x86_64;libc=gnu` when all are present. Reserved characters are percent-encoded. Duplicate, unordered, malformed, and noncanonical context representations are rejected.

Schemas 6 and 7 require sorted, unique, canonical roots for every nonempty package graph and explicit registry-integrity provenance for every registry package. During replay, each root must satisfy a direct manifest identity and all requirements contributed by the supported manifest maps, and every direct identity must have exactly one root. Schema 5 locks require online regeneration. Rootless schema 4 compatibility reconstructs the highest matching locked version per direct identity and rejects incomplete or context-ambiguous reconstruction.

Local fixtures are runtime-derived and do not imply live registry or cross-platform validation. Existing CI consumer jobs do not establish ADR 0005 containment; platform status requires the exact-commit evidence in [platform-validation.md](platform-validation.md).

## npm workspaces

Run commands from the workspace root, or pass `--project-dir <root>`. Tapid does
not search ancestor directories for a workspace root. With no `--workspace`,
commands select the root manifest or root script. `--workspace <name>` selects
one member by its exact package name, including its scope. Paths, multiple
selectors, and an implicit selection from the current member directory are not
supported.

Root `workspaces` accepts a string, an array of strings, or an object whose
`packages` field is a string or array. Patterns use relative directory paths
with `/` separators. A whole path component `*` matches one directory level.
For example, `apps/news`, `packages/*`, and `packages/*/*` are supported.
Overlapping patterns discover each canonical member once, and members are
sorted by package name. Directories without a `package.json` entry are ignored;
existing non-regular entries, including dangling manifest symlinks, are rejected. A
missing directory traversed to expand `*` produces an error. Root and member
manifest reads are limited to 32 MiB each; oversized manifests fail discovery
before parsing.

`**` stands for any number of directories, `*` can be part of a name, as in
`packages/ui-*`, and a pattern that starts with `!` leaves directories out. `?`,
character classes, braces, extglobs, and backslash escapes are rejected with a
diagnostic. Empty patterns and root-only patterns are also rejected. Absolute
paths and parent-directory components are forbidden. This is a bounded subset
of npm glob behavior, not full minimatch support.

Every discovered member is linked under root `node_modules`, including members
not declared as root dependencies. Ordinary semver declarations resolve to a
matching local member before registry lookup. A local member with an incompatible
version fails without registry fallback. The separate compatibility syntax
`workspace:*`, `workspace:^`, and `workspace:~` uses any local version, a caret
range based on the current local version, and a tilde range based on that version,
respectively. Other `workspace:` forms and missing protocol targets are rejected.
Members can depend on each other in cycles. Registry dependencies contributed by
members are installed too, but incompatible ranges for the same registry package
across members remain unsupported.

When `package.json` has no `workspaces`, the `packages` list of
`pnpm-workspace.yaml` declares the members. Each member needs a `name`, and two
members cannot share one; pnpm accepts both. Of the other settings in that file, Tapid
reads only [catalogs](#catalogs). Overrides, patches, and package extensions there have
no effect.

`install --workspace <name>` activates the entire workspace graph. `add`,
`remove`, and `update` change only the selected manifest, while root overrides
continue to apply. `prune --workspace <name>` replays the root lock without
changing the member manifest. The lock, shared-store coordination, and managed
activation belong to the root; Tapid does not create member locks or member
`node_modules`. Offline and frozen install revalidate member manifest digests,
local identities, and dependency edges before rebuilding links from the root
lock. They require verified registry trees in the store and perform no lookup.

`run <script>` executes the root script, and `run <script> --workspace <name>`
executes the selected member's script from its directory. Both use the root
`tapid.toml` policy and containment root. Installation does not run lifecycle
scripts.

Root and member manifests must be regular files. Root scripts validate this
before loading run policy. Internal directory symlinks
are accepted only after canonical containment checks; member manifest symlinks,
external directory targets, duplicate package names, and members inside
`node_modules` are rejected before mutation. These checks do not prevent races
with concurrent filesystem replacement.

The CLI reference fixture in `crates/tapid-cli/tests/fixtures/workspace` has a
root, `apps/news`, and `packages/ui`. The news app imports `@example/ui` through
ordinary semver and a verified fixture registry dependency. The
`workspace_acceptance` tests check Node imports after root/member install,
offline/frozen rebuilding, and root/member add/remove/update/prune. Failure
tests compare manifest, lock, store, and activation bytes and link targets.
These tests run in the native CLI lane and in the existing news-site consumer
job on Ubuntu 24.04 with Node 22, the reference environment for #150. Both
require Node assertions. Local execution on another platform does not establish
Linux or Windows results.

## npm aliases

Declarations such as `"h3-v2": "npm:h3@2.0.1-rc.20"` install the verified `h3`
artifact under the local import name `h3-v2`. Scoped local and actual names are
supported, as are exact versions, supported semver ranges, and omitted ranges,
which select the version tagged `latest`, or the highest stable version without one. Explicit dist-tags such as `latest` and
`next` are supported. Nested aliases, non-registry targets, aliases under a `jsr:` manifest key, and
aliases in JSR package metadata are rejected. Copied file and Git declarations use the separate source contract below.

Registry routing and authentication use the actual package name and scope.
Different local aliases can select different versions of one actual package.
Regular and optional transitive edges retain their declared local names.
Executable names come from the actual package's `bin` metadata, and existing
shim collision checks still apply. Dependency lifecycle scripts are denied by default; exact checked-in approvals can execute on Linux ManagedTree.

Schema 7 adds `rootBindings`, mapping local root names to exact actual package
keys, and `dependencyAliases`, explicitly recording renamed transitive edges.
Package keys, artifact integrity, and verified store identities keep the actual
registry package name. Frozen and offline replay restore the recorded local
names and verify root targets against the manifest and configured registry.
Schema 6 locks without aliases remain readable and replayable. Older clients
reject schema 7. Schema 4 compatibility and schema 5 regeneration rules are unchanged.

`tapid add 'local@npm:actual@^1'` and `tapid i 'local@npm:actual@^1'` preserve the
alias declaration. `update` preserves its range, `update --latest` changes only
the target range to a caret requirement for the resolved version by default. Explicit
`--save-exact`, `--save-caret`, and `--save-tilde` select the save policy.
`outdated` looks up the actual registry package.
Simple overrides of an aliased transitive edge's local name replace its range
while preserving the target package. An override whose value is an alias also replaces
the target package.

The synthetic alias fixture covers scoped routing, distinct versions, the h3
prerelease declaration, bins, malformed declarations, and frozen/offline replay.
This does not establish full npm compatibility or support for every arvtree dependency.

## npm lockfile import

`tapid import-package-lock <path>` imports the documented registry and workspace npm v3 subset offline into schema 8. Imported install/replay preserves selected nested versions, ancestor peer edges, supported distinct peer contexts, and optional/platform constraints without resolution. This is separate from ordinary online resolution and its direct-root peer limits. Root and member-level workspace links, member-local registry selections, and conflicting dependency versions across members are supported. Root and member trees share a recoverable install decision. Unmanaged trees, links inside registry packages, and unrepresentable entries fail before writing. First frozen installation can fetch pinned artifacts and record verified tree receipts. See the [migration guide](npm-lockfile-import.md) for supported fields, platform differences, runtime boundaries, and rollback.

## Root overrides

The project's own `overrides` apply to regular, optional and peer dependencies of npm
packages. A value is a version range, an `npm:` alias, or `$name`, which stands for the
range that the project declares for `name`.

An override can be limited to the dependencies of one package, at every depth below it:

```json
{
  "overrides": {
    "mocha@^11": { "glob": { ".": "^13.0.0", "minimatch": "^10.0.0" } }
  }
}
```

`.` sets the version of the package itself, and the most specific entry wins. A range
after the name selects the versions whose dependencies are changed. It is not supported
for the package that is replaced, such as `"glob@7": "^8"` or `"glob@7": { ".": "^8" }`.

An override can also point to a [local folder](#local-folder-dependencies), when the
project has the same folder dependency. Every package then uses that folder.

npm can install one version twice, with and without an override. A Tapid graph holds each
version once, so a version that is used both inside and outside the named package follows
the override in both places.

Overrides that undo each other, overrides below a workspace package, and overrides of a
direct dependency that do not repeat its range are errors.

## Registry dist-tags

Use declarations such as `"react": "latest"` or `"local": "npm:react@next"`,
or pass `react@next` to `tapid add`. Supported tag names start with an ASCII
letter and contain ASCII letters, digits, dots, underscores, or hyphens. Strings
that parse as version ranges retain range semantics.

Online resolution reads npm's `dist-tags` and selects the exact tagged version,
including a prerelease when the tag points to one. Missing tags, missing target
versions, incompatible platforms, or targets without required integrity fail
without selecting an unrelated version. Root, transitive, optional, alias, and
peer requirements use the actual package's routed registry metadata.

The manifest retains the tag declaration. `tapid.lock` records concrete versions,
artifact integrity, exact dependency edges, and the manifest digest. Matching
ordinary installs, frozen installs, offline installs, and `ci` replay those
selections without checking the mutable tag. `update` refreshes tags;
`outdated` reports the current tag target as the compatible version. Legacy
locks without explicit root bindings cannot replay tagged roots and require
online regeneration. JSR tags and npm lock import of tag requirements remain
unsupported.

A package argument without a version, or with `@latest`, does not save a tag or
`*`. `tapid add react`, `tapid add react@latest`, `tapid install react`, and
`edit-dependencies` select the version tagged `latest`, or the newest usable
version when policy holds that one back, and save it with a caret, such as
`^19.0.0`. An alias saves `npm:actual@^1.2.3`. Any other version, range, or tag,
including an explicit `*`, is saved as written. A package from the local
workspace is saved as `*`.

## Local folder dependencies

`file:packages/tool`, `link:packages/tool` and `./packages/tool` link a folder of the
project, as npm does. The folder becomes a local member: its dependencies are installed
with the project's, and `tapid.lock` records its path and manifest digest. The declared
name must be the `name` in the folder's `package.json`. A folder can link to another
folder, relative to its own location.

The project itself (`file:.`) and folders outside it (`file:../tool`) are linked too,
together with their commands. They do not become members: as with npm, install their own
dependencies in that folder. An outside folder may be missing, for example before a
build creates it; the link is made and the install warns. A missing folder inside the
project is an error. `tapid.lock` does not record these folders, so a new version of an
outside folder is not checked until dependencies are resolved again. Scripts that run in
the sandbox can only reach an outside folder that their policy grants.

Tapid does not run install scripts of linked folders. Add the declaration to
`package.json`; `tapid add` does not create it. Importing an npm lockfile that links the
project itself or an outside folder is not supported.

## Catalogs

A dependency declared as `catalog:` or `catalog:<name>` takes its range from the
project's catalogs: `catalog` and `catalogs` in `pnpm-workspace.yaml`, in Yarn's
`.yarnrc.yml`, or in `package.json` and its `workspaces` object, where Bun keeps them. A
missing entry is an error. `tapid.lock` records the selected versions, and a changed
range that excludes the locked version needs a new resolution. Changing an entry to a
tag, such as `next`, takes effect with `tapid update`. Tapid keeps `catalog:` references in
`package.json` but does not edit the catalogs.

## npm scoped registries

A line such as `@acme:registry=https://packages.acme.example/npm/` in the project's
`.npmrc` selects the registry for that scope, as in npm. Entries in `tapid.toml` come
first: a scope or `[registries.default]` configured there wins. Tapid never reads tokens
or the default registry from `.npmrc`; put a registry that needs a token in `tapid.toml`
with `token-env`. An address that is not HTTPS, or contains a variable, is an error when
a package of that scope is needed.

GitLab's npm registry publishes no SHA-512 digests, so installs from it stop unless
`--allow-unverified-registry-artifacts` accepts unchecked downloads. Such a lock cannot
be used with `ci`, `--frozen`, or `--offline`.

## npm peer setting

With `legacy-peer-deps=true` in the project's `.npmrc`, Tapid ignores the peer
requirements of installed npm packages, as npm does. A package is then neither added nor
refused because of a peer. The setting applies when versions are resolved, and an existing
`tapid.lock` keeps its selections. Apart from [scoped registries](#npm-scoped-registries),
Tapid reads no other `.npmrc` setting.

## Copied file tarballs and pinned Git dependencies

Project-root dependency, development dependency, and optional dependency maps
accept `file:vendor/tool.tgz`, `.tar.gz`, or `.tar` archives and
`git+https://example.test/tool.git#main` repositories. The short forms `owner/name`,
`github:owner/name`, `gitlab:owner/name` and `bitbucket:owner/name`, with an optional
`#reference`, stand for the HTTPS repository. `tapid add` accepts
`local@file:vendor/tool.tgz` and `local@git+https://example.test/tool.git#main`.
The local install name may differ from the archive's actual package name.
Package names, versions, registry dependencies, peers, platform constraints,
and bins come from the copied archive's `package.json`.

File archives must be regular files inside the project root. Absolute paths,
parent traversal, and symlink components are rejected.
The lock pins the root-relative path and archive SHA-256. Every replay checks
the current file against that digest, including warm offline replay.

Git references may be branches, tags, or full commit hashes. Tapid peels the
reference to a full commit and archives that exact commit without a checkout.
The lock pins the canonical HTTPS repository, commit, and archive SHA-256.
Matching installs retain the accepted pin after the reference moves or disappears.
`update` refreshes mutable references. A changed root manifest resolves copied
Git declarations again. Cold frozen installation and `ci` fetch the exact commit
and verify the pinned archive and tree; offline requires verified store trees.

Tapid downloads Git smart HTTPS v0 advertisements and shallow packs with a
32 MiB metadata limit and a 512 MiB response limit before staging any pack.
Redirects, proxies, and credentials are disabled. SHA-1 and SHA-256 repositories
are initialized using the advertised object format. Packs are limited to one
million objects to bound index writes. Git runs only local validation and archive
commands with an empty inherited environment, isolated configuration and home,
and disabled credential helpers, prompts, hooks, and other protocols. Archive
output is read through a pipe capped at 512 MiB, with no archive file on disk.
Each HTTP request and local Git command has a 120-second deadline. Dumb HTTP
repositories and ambiguous branch/tag names are unsupported.
Credentialed or query-bearing URLs, SSH, arbitrary protocols, revision expressions,
semver reference selectors, and submodules are rejected. Git must be installed
for live Git fetching. Private authenticated repositories are unsupported.

Copied packages use the existing archive validation, verified storage,
transaction recovery, materialization, and bin checks. Schema 10 keeps copied
source identities distinct from registry and workspace identities, even for
the same package name and version. It records locally verified archive evidence
without claiming registry-declared authentication. Older clients reject schema 10.
`update --latest` preserves copied declarations; `outdated` reports the locked
version without looking up a registry replacement.

Copied declarations in workspace members or published package dependency maps,
live directory dependencies, Git preparation hooks, and approved copied-package
lifecycle execution are outside this contract. Copied sources do not fall back
to registry resolution. See [ADR 0009](adr/0009-immutable-copied-dependency-sources.md).

## Workers consumer scope

The [synthetic Workers fixture](../examples/workers-consumer/README.md) checks
Tapid installation and npm v3 migration independently, followed by reconstructed
frozen/offline replay and project-local TypeScript/Wrangler/workerd execution.
Its dedicated CI reference is Ubuntu 24.04 x86_64/glibc with exact toolchain pins.
Only successful source-matched evidence establishes that combination; this is
not general Workers/npm compatibility or deployment validation. Tapid remains
the package manager, workerd the Worker runtime and Wrangler the development and
deployment tool. See the fixture for migration, rollback, optional binaries,
default-denied hooks and evidence limits.
