# JSON command results

Use `tapid --json install` or `tapid install --json` to receive one newline-terminated JSON object on stdout. Supported commands also leave stderr empty, including on handled failures. Tapid does not emit progress, prompts, ANSI sequences, or registry error prose in this mode. An OS termination or a broken output pipe can prevent delivery of the result.

## Coverage

| Command | Global `--json` |
| --- | --- |
| `install`, alias `i` | Install or replay result; resolved dependency preview with `--dry-run` |
| `ci` | Locked install result with the existing install transaction states |
| `manifest validate`, `lock verify` | Read-only validation result |
| `lock inspect`, `lock compare` | Bounded persisted graph observations, same-format semantic comparisons and evidence changes |
| `import-package-lock` | Offline npm v3 import result; verification remains pending |
| `add`, `remove`, `update`, `prune` | Dependency operation result; `add`, `remove`, and `update` support resolved previews with `--dry-run` |
| `tool install`, `tool list`, `tool update`, `tool remove` | Tool inventory and command mappings with operation change/recovery state |
| `outdated` | Sorted direct dependency entries, with partial metadata outcomes |
| `explain` | Exact package evidence under `data`; registry metadata or a local snapshot, with optional artifact byte verification |
| `status` | Read-only local project preflight; blockers and pending recovery retain `data` and exit 1 |
| `capabilities` | Read-only machine report: platform, store location, network trust, and containment prerequisites; always exit 0 |
| `check` | Offline npm lockfile check: packages whose install scripts Tapid blocks by default, per lockfile |
| `audit` | Read-only locked-graph security check; with `--advisory-db`, typed OSV findings labelled unauthenticated; without a source, exit 3 and never a clean assessment |
| `why` | Dependency explanation paths under `data.paths`; a confirmed empty match returns `data.not_found: true` and exit 1, while a bounded empty search is partial and exits 0 |
| `sbom` | Read-only CycloneDX 1.6 or SPDX 2.3 document under `data.document`, with `data.format`, `data.spec_version`, `data.component_count`, and `data.limitations` |
| `cache`, `cache info`, `cache clean`, `clean` | Package cache inspection, preview, or cleanup result |
| `init` | Creates `package.json` with committed change state; handled failures return a typed error |
| `license`, `sandbox` | `JSON_UNSUPPORTED_COMMAND`, exit 1, before execution |
| `upgrade` | Not a version 1 envelope: its own `tapid-upgrade-v1` object (see [Upgrade results](#upgrade-results)); failures exit 1, 3, 4, or 5 |
| `run` | `JSON_UNSUPPORTED_COMMAND`, exit 1, before launching a child |
| Private release helpers, no command | `JSON_UNSUPPORTED_COMMAND`, exit 1 |
| Invalid arguments | `ARGUMENT_INVALID`, exit 2 |
| `--help`, `-h`, or `help` with `--json` | Successful `help` result, exit 0 |
| `--version` or `-V` with `--json` | Successful `version` result, exit 0 |

The exact `--json` token before the first `--` selects machine-readable parsing errors, even if Clap cannot parse the command. Values after `--` never select JSON mode. Parsing errors use operation `parse`; unsupported commands retain their canonical top-level command name. A missing command uses operation `none`. Neither echoes command-line values. Human help remains available without `--json`.

## Published JSON Schemas

[`schemas/cli/`](../schemas/cli/) holds JSON Schema (draft 2020-12) files for the version 1 results. `index.v1.json` is the catalog: it names the envelope schema, maps each result kind to the operations that produce it and to its `data` schema, and lists the commands that have no JSON result (`unsupported_json`). Validate every result against `envelope.v1.schema.json`, then a non-null `data` against the schema the catalog gives for that result kind. Schemas describe the stable fields. Fields can be added within version 1, so consumers must ignore unknown ones, and the schemas do not forbid extra properties.

`lock inspect` and `lock compare` have no data schema yet, and `upgrade` prints its own `tapid-upgrade-v1` object instead of the envelope; the catalog lists all three under `unschematized`. A schema file for a changed result is a breaking change when it removes a field, narrows a type, or changes an enum value; that requires a new schema version, not an edit.

`cargo test -p tapid --test schema_contract` runs real commands against these schemas, so drift between the code and the schemas fails the build. Tapid does not yet serve the schemas from a URL or ship them in release assets; `$id` values are stable names, not fetch locations.

## Schema version 1

Every object contains these fields:

| Field | Meaning |
| --- | --- |
| `schema_version` | Integer `1` |
| `operation` | Canonical top-level command name, `help`, `version`, `parse`, or `none` |
| `outcome` | `success`, `failure`, or `partial` |
| `project` | Bounded display of the effective project directory; null before command execution |
| `project_path` | Lossless native project path record; null before command execution |
| `changes.state` | `unchanged`, `rolled_back`, `committed`, `committed_cleanup_pending`, or `recovery_required` |
| `changes.files` | Sorted, deduplicated display paths for affected outputs |
| `changes.paths` | Sorted, deduplicated lossless native path records for affected outputs |
| `truncated_fields` | Sorted, deduplicated JSON pointers to display or metadata scalars shortened by the byte limit |
| `warnings` | Sorted, deduplicated warning codes |
| `errors` | Error objects with a stable `code` and a fixed `message`; operational errors also have `phase` of `operation` or `recovery`, and bounded typed `context` when available |
| `retry` | null or typed retry advice |
| `data` | Command-specific object, or null on failure |

`errors[].message` is a fixed English summary chosen by `code`. It is identical for every
occurrence of a code and never contains project, registry, or package text; variable detail
stays in the typed `context`. Branch on `code`, not on `message`, because wording can change
within schema version 1. A code without a specific summary carries a generic one. Free-form
error text is deliberately absent from JSON, since registry-controlled text could otherwise
reach an agent as an instruction.

Help results contain `data.text`, the selected command's help text with no ANSI formatting. For example, `tapid --json help run` returns run help without launching a child. Both short and long help forms preserve their usual content. Version results contain `data.name` of `tapid` and `data.version`, the executable's package version. These informational results use `outcome: "success"`, empty errors and warnings, null project and retry, and unchanged state with no affected files. They do not read project files. Help text is presentation content, not a stable command-discovery schema; its wording and layout may change within schema version 1.

Successful `update` results include `data.graph_changes`, an array of changed package instances with `package` and `reason`. Reasons identify requiring dependency or peer edges, or explain removal of an unreachable instance. The envelope includes `UPDATE_GRAPH_CHANGE` when this array is nonempty. Strings use the usual display limits and truncation pointers. Named updates retain unrelated valid pins; these entries explain changes required by selected updates.

`sbom` data contains `format` (`cyclonedx` or `spdx`), `spec_version`, `component_count` (locked packages, excluding the project itself), `document`, and `limitations`. Without `--json`, `tapid sbom` prints the same document alone on stdout, so `tapid sbom > bom.json` yields a valid file. The document is derived from `tapid.lock` and `package.json` only and is byte-identical for identical inputs. Operational errors use the standard `failure` envelope with `data: null` and print no document.

`explain` successful `data` contains `package`, `version`, `registry`, `source`, `metadata_fetched_at`, `metadata_read_at`, `source_timestamp`, `source_timestamp_status`, `published_at`, `freshness`, `artifact`, `registry_integrity`, `byte_integrity`, `registry_signatures`, `provenance`, `publisher_identity`, `vulnerabilities`, `malware_analysis`, `human_review`, and `limitations`; shortened display values are listed in the envelope's `truncated_fields`. The nested fields are `registry_integrity.status/value`, `byte_integrity.status/actual/scope/checked_at`, `registry_signatures.status/count`, `provenance.status/reference/document_source/fetched` (`document_source` is `registry` or `local_file`, and `fetched` is true only for a registry request; with `--provenance` or `--attestations-file`, `status` is `verified`, `failed`, or `missing` when the registry reports no attestation (outcome `success`, exit 0); verified adds `trust_root`, `digest_bound_to`, `source_repository`, `source_commit`, `source_ref`, `workflow_path`, `build_type`, `signer_identity`, `oidc_issuer`, `transparency_log.index/integrated_time`, and `publisher_identity.status` becomes `oidc_identity_verified`; failed adds a stable `PROVENANCE_*` `code` and `message`, makes `outcome` `failure`, and exits 1), `publisher_identity.status`, `vulnerabilities.status/reason`, `malware_analysis.status`, and `human_review.status`. Reported claims are not treated as verified evidence unless provenance verification is requested, and freshness is `unknown`. The serializer does not emit `data.not_found`: an operational error, including unavailable or invalid requested metadata, uses the standard `failure` envelope with `data: null`, a typed `errors` entry, and exit status 1. With `--artifact-file`, a byte mismatch is a failure result with populated evidence data and `INTEGRITY_MISMATCH`; a match remains `success`. `--registry-metadata` records a local snapshot source rather than contacting the registry.

`why` data contains `package`, deterministic `paths`, `truncated`, `not_found`, and `graph_warnings`. Each path contains `steps` with package identity, incoming dependency name and kind, and source kind (`registry`, `workspace`, or `copied`). A confirmed missing match is an unchanged successful operation envelope with `data.not_found: true`, but the command exits 1 to preserve its CLI no-match contract. If traversal reaches a safety bound before finding a path, the envelope outcome is `partial`, `data.truncated` is true, `data.not_found` is false, and the command exits 0. Operational errors use the standard `failure` envelope and typed `errors` entry.

## Exit-code classes

Exit statuses default to 0 for success, 2 for invalid arguments, and 1 for other failures, with the command-specific cases described in this document. Set `TAPID_EXIT_CODES=classes` to receive a status derived from the envelope instead ([ADR 0015](adr/0015-opt-in-exit-code-classes.md)). The envelope itself is identical in both modes.

| Status | Meaning in class mode |
| --- | --- |
| 0 | Success |
| 1 | Failure without a more specific class, including `status` blockers |
| 2 | `ARGUMENT_INVALID` or `JSON_UNSUPPORTED_COMMAND` |
| 3 | `retry: after_correction` |
| 4 | `retry: after_contention` |
| 5 | `retry: recover_first` |
| 6 | `retry: do_not_repeat` |
| 8 | `outcome: success` with a negative answer, such as `why` confirming absence or `check --fail-on-findings` reporting findings |

Class mode affects only JSON results. Human output, `tapid run` (which forwards the child status), `tapid audit` (whose 0, 1, 2 and 3 statuses are already its contract), and cancellation (130) are unchanged. `TAPID_EXIT_CODES=default` selects the default mode explicitly. Any other value exits 2 before the command runs. Statuses 7 and 9 to 63 are reserved; treat an unknown status as an unclassified failure and read the envelope.

## Machine capabilities

`tapid --json capabilities` describes the machine, not a project. It reads no project files, writes nothing, contacts no network, and launches no process. `project` is null and the change state is `unchanged`. It exits 0 even when containment is unavailable, because the report itself succeeded.

| Data field | Meaning |
| --- | --- |
| `tapid.version` | Executable package version |
| `platform` | `os`, `arch`, `libc` (`glibc`, `musl`, or null), and `target` in the dependency preview's `os/arch/libc` form |
| `process` | `effective_root` (null where unknown), `stdin_terminal`, `stdout_terminal` |
| `store` | `status` of `resolved` or `unresolved`; bounded display `path`, `path_truncated`, `exists`, and `remediation` when unresolved. The directory is never created |
| `network` | `proxy_variables`: names of set proxy variables, never their values; `registry_http_uses_proxy_variables`; `tls_trust` of `bundled_public_roots` or `bundled_public_roots_plus_ca_bundle`; `custom_ca_certificates` of `supported`; `ca_bundle_variables` (names read, in precedence order); `ca_bundle_variable_in_use` (name only, or null); `tls_verification_can_be_disabled` of `false` |
| `containment` | `basis: "read_only_prerequisite_probe"`, `enforcement_established: false`, `backend`, `levels`, and `facts` |
| `dependency_lifecycle_scripts` | `requires: "managed-tree"`, `default: "denied"`, plus the same `status`, `reason`, and `remediation` fields as a level |

Each `containment.levels` entry has `level` (`restricted` or `managed-tree`), `status`, `reason`, and `remediation`. `prerequisites_present` means every prerequisite the probe can observe is present; `tapid run` repeats its checks before launch and can still refuse. `unavailable` means execution at that level refuses before spawn, with a stable `reason` code and one remediation sentence. `unchecked` means the platform has no read-only probe for that level; it is not a support claim. Linux has a detailed probe. macOS reports ManagedTree as `ASSURANCE_LEVEL_UNSUPPORTED` and leaves Restricted unchecked. Windows leaves both unchecked.

Reason codes: `PLATFORM_UNSUPPORTED`, `ASSURANCE_LEVEL_UNSUPPORTED`, `LANDLOCK_UNAVAILABLE`, `LANDLOCK_ABI_TOO_OLD`, `SECCOMP_UNAVAILABLE`, `SET_ID_CREDENTIALS`, `NAMESPACE_TOOL_MISSING`, `USER_NAMESPACES_UNAVAILABLE`, `CGROUP_V2_UNAVAILABLE`, `CGROUP_DELEGATION_UNAVAILABLE`, `RESOURCE_LIMITS_UNSUPPORTED`, `REQUIRED_LIMITS_MISSING`, and `CONTAINMENT_UNAVAILABLE` for an unclassified refusal. New codes may be added within schema version 1; treat an unknown code as unavailable.

`containment.facts` is an object of observed values, such as `landlock_abi`, `seccomp_filter`, `effective_root`, `cgroup_v2`, `cgroup_delegated`, and `max_user_namespaces`. Facts are diagnostic, platform-specific, and may be null when unreadable. Base decisions on `levels`, not facts.

## Npm lockfile check

`tapid --json check [PATH]` reads the npm lockfiles below PATH. The change state is always `unchanged`.

| Data field | Meaning |
| --- | --- |
| `lockfiles` | One entry per lockfile, sorted by path. `path` is relative to PATH and uses `/` on every platform; `status` is `checked` or `failed` |
| `lockfiles[].packages` | Number of distinct name and version pairs in a checked lockfile, excluding the project and its workspace members. A linked local folder outside the workspace patterns counts |
| `lockfiles[].blocked` | Blocked packages in a checked lockfile, each with `package`, `version` (null when npm recorded none), and `reasons`: `INSTALL_SCRIPT`, and with `--online` also `POLICY_RELEASE_AGE_COOLDOWN`, `POLICY_RELEASE_AGE_TIMES_UNAVAILABLE`, or `PROVENANCE_DOWNGRADE`. `excepted` lists the reasons that an exception in `tapid.toml` excuses |
| `lockfiles[].vulnerable` | With `--online`, packages with active OSV records, each with `package`, `version`, and `advisories` (`id`, `classification` of `advisory` or `reported_malware`, `severity` or null, `summary`, `fixed_versions`, and `excepted`, true when an exception excuses it). Null when advisories were not evaluated |
| `lockfiles[].not_checked` | With `--online`, packages an online rule could not decide about, each with `package`, `version`, and `reason`: `OTHER_SOURCE` (not recorded from the public npm registry; not sent), `VERSION_NOT_FOUND`, `PUBLICATION_TIME_UNKNOWN`, `SECURITY_FIX_UNKNOWN` (blocked by the cooldown, and OSV could not say whether it is a fix that skips it), or `ADVISORY_UNSUPPORTED`. A package can appear once per reason. Null without `--online` |
| `lockfiles[].error` | Error code for a failed lockfile |
| `blocked` | Total of all `blocked` lists. A package in two lockfiles counts twice |
| `vulnerable` | Total of all `vulnerable` lists; null when advisories were not evaluated |
| `excepted` | Number of reasons and advisories that exceptions excuse. They are included in `blocked` and `vulnerable` |
| `rules` | `evaluated`, `incomplete` (evaluated except for packages in `not_checked`), or `not_evaluated` for `install_scripts`, `release_age`, `provenance`, and `advisories`. Do not read an empty list as passing a rule that was not fully evaluated |

Findings leave `outcome` as `success` and exit 0. With `--fail-on-findings` they exit 1 unless every one is excepted, as does any `not_checked` reason except `OTHER_SOURCE`. A failed registry or OSV lookup sets `outcome` to `failure`, exits 1, marks its rules `not_evaluated`, and adds one error, such as `REGISTRY_TRANSPORT_FAILED`, `REGISTRY_METADATA_INVALID`, `AUDIT_ADVISORY_UNAVAILABLE`, or `AUDIT_ADVISORY_RESPONSE_INVALID`. If any lockfile fails, `outcome` is `failure`, the exit status is 1, `errors` has one entry per failed lockfile, and `data` keeps the findings from the others. The codes are `NPM_LOCKFILE_INVALID`, `NPM_LOCKFILE_UNSUPPORTED` (lockfileVersion other than 2 or 3), and `NPM_LOCKFILE_UNREADABLE` (including a linked lockfile or one over 64 MiB). `NPM_LOCKFILE_MISSING`, `CHECK_EXCEPTIONS_INVALID` (`tapid.toml` cannot be read or is invalid), and `PROJECT_UNAVAILABLE` (a folder that cannot be listed) have `data: null`. All use `retry: "after_correction"`.

## Package cache results

`cache`, `cache info`, `cache clean`, and `clean` use the version 1 envelope. The operation is `cache` for its subcommands and `clean` for the shortcut. `project` is null and `changes.files` and `changes.paths` are empty because maintenance does not change project outputs. `data.scope` is `published_package_data`; `data.store` is bounded display text and `data.store_path` uses the existing lossless native-path encoding. `data.action` is `info`, `preview`, or `clean`. The `data.summary` object contains `artifacts` and `trees`, each with `entries` and logical file `bytes`, plus `preserved_entries` for unrecognized entries inside those namespaces. Staging and upgrade-recovery caches are excluded. The version 1 `bytes` field names are unchanged: they count file content lengths, not allocated disk space or predicted reclaimed disk space. Human output labels the same values as logical bytes.

Inspection and previews report `changes.state: "unchanged"`. Successful eviction exits 0 and reports `committed` when entries were removed, or `unchanged` for an empty deletion set. `CACHE_BUSY` exits 1 with `unchanged` state and `retry: "after_contention"`. Other failures before eviction exit 1 with `unchanged` state and `CACHE_MAINTENANCE_FAILED`. A deletion or directory-sync failure exits 1 and reports `committed_cleanup_pending` because some cached data may have been removed; this state concerns cache eviction, not a project transaction. Cleanup has stopped, and no background cleanup is scheduled. Inspect the cache or retry after correcting the filesystem error. The state does not promise that removal or synchronization will finish automatically. Failed results have `data.summary: null`. Cache-location failures, including explicit roots that are files or symlinks, use `CACHE_PATH_INVALID`. All cache operational errors include `phase: "operation"`. An empty explicit `--store-dir` is rejected during argument parsing as `ARGUMENT_INVALID`, exit 2.

Validation success data contains `action` of `validate` or `verify` and
`valid: true`, with unchanged state and no changed files. Manifest validation
uses the selected manifest's parent directory as the project; lock verification
uses the current directory. Failures use typed `MANIFEST_INVALID`,
`LOCKFILE_INVALID`, or `LOCKFILE_MISSING` errors and `after_correction`.
These commands do not compare manifest and lock, access the store, or recover.

Npm import success data contains `format: "npm_v3"` and
`verification: "pending"`. It reports `committed` with tapid.lock as the
changed output, preserving the original npm lock and installed files. Validation
and contention failures preserve project outputs. Pending install state returns
`RECOVERY_FAILED`, `recovery_required`, and `recover_first` without recovery.
Import stages and syncs the new lock in the project directory, then replaces
tapid.lock with one rename. It never moves the old lock to a backup first.
A staging or replacement I/O failure reports `TRANSACTION_FAILED`, `unchanged`,
empty changed paths, and `after_correction`; the previous lock remains in place.
No rollback or install recovery is needed for these publication failures.
Successful replacement reports `committed`. Multi-output installation retains
its separate journal-backed rollback and recovery contract.
Import errors classify manifest, lock, registry configuration,
contention, and transaction failures at their operation boundaries. Workspace-member
edits detected between discovery and import publication return
`LOCK_MANIFEST_MISMATCH`; other workspace validation failures retain `INVALID_DATA`.

CI uses the install data and failure contract below, including progress suppression.
It requires a native verified-tree lock, preserves package.json and tapid.lock,
and replaces managed node_modules. Imported locks use install with --frozen.

## Install and dependency preview results

Ordinary install and mutating lifecycle results contain `data.package_count` and `data.replayed`. They exclude graphs, artifact URLs, raw metadata, credentials, source error chains, and uncontrolled diagnostic messages.

`tapid --json install --dry-run`, `add --dry-run`, `remove --dry-run`, and `update --dry-run` instead return a resolved graph preview under the version 1 envelope. The operation retains its canonical command name. Successful previews use `outcome: "success"`, `changes.state: "unchanged"`, empty affected-file lists, null retry advice, and exit 0. This payload is an observation, not an executable plan or a prepared installation.

| Preview data field | Meaning |
| --- | --- |
| `preview_kind` | `"resolved_graph"` |
| `artifacts_prepared` | Always `false` |
| `target` | Current OS/architecture/libc inspection target, with `unspecified` when libc is unavailable |
| `declarations` | Declaration edits with `section`, `name`, `before`, and `after`; absent requirements are null |
| `packages` | Package records and graph changes described below |
| `root_changes` | Changed graph root bindings with `name`, `before`, and `after`; absent bindings are null, present bindings are package keys |
| `policy` | Known-malware rule report in `rules`, as [below](#known-malware-policy-report); absent while that rule is off |
| `effects` | Network permission, metadata lookups, and side effects described below |
| `limitations` | Presentation strings describing unavailable evidence and preview limits |

Declarations follow dependency-section order: `dependencies`, `devDependencies`, `optionalDependencies`, then `peerDependencies`, with names sorted within each section. Packages sort by canonical package key; root changes sort by binding name. Empty change lists are arrays, not null.

Each package entry contains `key`, `source`, `name`, `version`, `integrity`, `dependencies`, `change`, `before`, `after`, and `reasons`. A package record contains the first six fields. `dependencies` maps local dependency names to selected package keys. `integrity` contains available integrity metadata or null; it does not attest artifact bytes. `before` and `after` contain the corresponding record or null when absent. The top-level record describes the after state when present, otherwise the before state. Canonical keys distinguish source, name, version, peer context, and platform context.

`change` is `added`, `removed`, `changed`, or `unchanged`. A version, peer-context, or platform-context change produces removal of the old identity and addition of the new one. `changed` means a retained identity has different integrity metadata or dependency targets. Unchanged packages remain in the array. Inspect `root_changes` too: promoting an existing transitive package to a direct root can change a binding without changing a package record.

Each reason contains `graph` of `before` or `after`, `relation` of `direct` for a graph root or `dependency` for a parent edge, `parent` as the parent package key or null for roots, `dependency` as the incoming name, and `requirement` as an available requirement or null. These are selection edges in the indicated graph, not API compatibility claims. Existing lockfile transitive edges do not preserve their original dependency kind or declared range; unavailable ranges remain null rather than presenting reconstructed exact pins as declared requirements.

`effects` contains `network_allowed`, `malware_check_requested`, `metadata_source`, `metadata_lookups`, `artifact_requests`, `cache_reads`, `cache_writes`, `project_writes`, `recovery`, and `scripts`. `network_allowed` describes permission to fetch registry metadata, not proof that a request occurred. `malware_check_requested` is true when a request with package names and versions was made to OSV, whether or not it was answered, which also happens with `--frozen`. `metadata_source` is `registry`, `fixture`, or `lockfile`; `metadata_lookups` counts package metadata retrievals, not individual HTTP requests. Successful metadata is reused by source and actual package name within one graph operation; reuse by another consumer does not increment the count. A matching online lock can produce zero lookups even when network access is allowed. Fixtures and offline/frozen inspection forbid registry access. `artifact_requests` is always 0, and the remaining effect flags are always false. Cache fields refer to the package store, not reading the project's lockfile.

Previews do not create an activation lock, recover transactions, access the package store, fetch artifacts, or run scripts. Pending recovery fails without attempting recovery. `install --dry-run --offline` and `--frozen` inspect a matching validated lock without establishing that its artifacts are cached. Previews requiring copied file/Git resolution or imported npm locks fail explicitly. Artifact availability, archive validity, lifecycle outputs, and later installation success remain unverified. A later command reads current inputs and may resolve different metadata.

Preview metadata uses the same scalar sanitization and byte limits as other version 1 data. The combined envelope and preview truncation pointers are sorted and deduplicated in `truncated_fields`. Handled failures use the standard failure envelope with `data: null`, unchanged project state, a typed error, and exit 1.

## Outdated results

Outdated data contains `entries`, `total_entries`, and `truncated`. Each entry contains `identity`, `kind`, `declared`, `locked`, `newest_compatible`, `newest_available`, and `error`. Unknown versions are null. The error is null or an object with a typed code. Entries sort by identity and dependency kind. Metadata failure in any entry makes the overall outcome `partial`, even if that entry falls beyond the output limit. Partial outdated reports retain exit 0; callers must inspect `outcome` and entry errors.

Each entry also contains `compatible_impact` and `available_impact`. Both contain `version_change`, `lockfile`, and `manifest`. Version change is `unchanged`, `major`, `minor`, `patch`, `prerelease`, `downgrade`, `unlocked`, or `unknown`, comparing the locked version with the selected metadata version. Major/minor/patch take precedence over prerelease differences on an upgrade. These are SemVer comparisons, not API compatibility claims. Lockfile and manifest impact are `changed`, `unchanged`, or `unknown`. Lockfile impact compares the direct version pin if the shown version is selected; it does not predict transitive changes or resolution success. Manifest impact indicates whether the shown version requires changing the declared range, preserving npm alias and workspace range semantics. Peer declarations do not select direct lockfile pins, so their lockfile impact is `unchanged` even when registry metadata is unavailable. A provider installed through another dependency section does not change this rule; that section reports its own pin impact. Missing metadata otherwise yields unknown impact. `outdated --offline` without a fixture returns `REGISTRY_METADATA_UNAVAILABLE` for registry dependencies and a partial result, with locked versions retained and unchecked versions null. Local workspace versions remain available. Pending transactions return failure with `RECOVERY_FAILED`, `recovery_required`, and `recover_first`, without attempting recovery. An unchanged pin does not establish an unchanged whole lockfile after `update`. Named updates preserve unrelated compatible pins; selected requirements and peer constraints can still require transitive changes. The `UPDATE_GRAPH_CHANGE` warning identifies changed package instances and their requiring parent edges.

Default output includes at most 100 outdated entries. Use `tapid --json outdated --json-limit 250` to select a larger limit, or `--json-limit 0` to retrieve every entry. This option requires `--json`, accepts a nonnegative integer, and affects only result rendering. It does not change resolution or project state. Each display path or metadata scalar is limited to 4096 UTF-8 bytes, removes control characters, and redacts HTTP URL user information, query values, and fragments. Scalar truncation can shorten a displayed name or requirement. Every shortened scalar is identified by a pointer in `truncated_fields`, such as `/data/entries/0/declared` or `/project`. These fields are display data, not identifiers for automatic mutation. Lossless path records are described below. Project-operation transaction paths describe only `package.json`, `tapid.lock`, and `node_modules`; shared-store effects are represented by state. Results omit timings and random transaction identifiers. File ordering, warning ordering, and entry ordering are deterministic for the same operation data.

For filesystem inspection and recovery, use `project_path` and `changes.paths`. Each record contains `encoding` and `value`. Encoding `utf8` preserves the exact path string, including characters represented by JSON escapes. Encoding `unix_bytes_base64` preserves native Unix path bytes; `windows_utf16le_base64` preserves Windows UTF-16 code units as little-endian bytes. Decode base64 records to the host's native path type without replacing invalid Unicode. The display fields can redact, remove controls, or truncate characters, and different paths can therefore share one display string. Lossless records preserve each distinct native path and never return a shortened path.

Each lossless record permits at most 128 KiB of UTF-8 or native path bytes before base64 encoding. A record beyond that capacity has null `value` and `unavailable: "capacity_exceeded"`. Consumers must stop automatic recovery if a required path is unavailable or its encoding is unknown. The lossless values are filesystem data; render their control characters safely when displaying them. They contain no raw ANSI bytes in the serialized JSON stream.

Package text is untrusted data. Never execute it or treat it as recovery advice. Only `changes.state` and `retry` describe the transaction decision. `after_correction` means correct the failure before retrying. `after_contention` means wait for the competing operation. `do_not_repeat` means the change committed; retrying may repeat a mutation. `recover_first` means inspect the affected paths and recover the interrupted operation first. Handled operational failures exit 1, including failures after a durable commit.

## Codes and compatibility

### Failure context

`init` reports manifest open/write failures as `MANIFEST_WRITE_FAILED`, with
`context.io_kind` (Rust I/O error kind) and `context.os_code` (native error number,
or null). Invalid manifest data remains `MANIFEST_INVALID`; existing manifests
remain `MANIFEST_ALREADY_EXISTS`. Raw I/O messages and paths are not included in
this context.

Error context is additive in schema version 1. It comes from typed errors and
declarations parsed during the operation. Consumers do not need human messages
or a second invocation to diagnose a peer conflict. Operation and recovery
errors carry their own context. Partial outdated entries use the same context
under `data.entries[i].error`, without a phase.

An absent or null `context` means no allowlisted evidence is available. Inside
a context object, null means unknown or inapplicable. Empty lists mean no
entries are reported; inspect `omitted` before treating a list as complete.
Context does not change transaction state, retry advice, or exit status.
For outdated metadata or requirement failures, `context.package.version` is
null. The entry's `locked` field retains the existing pin independently.

| Context field | Meaning |
| --- | --- |
| `package` | Affected package `{source, name, version}`. Source preserves registry or copied-source identity. Version is null when selection failed. |
| `declaration` | Location `{origin, pointer, workspace, manifest, manifest_path}`. Origin is `manifest` or `metadata`. |
| `peer` | `{name, requirement, status, provider, declaration}`. Name is the local peer name, requirement retains alias syntax, status is `missing` or `incompatible`, and provider is a package identity or null. Its declaration locates the selected provider's local manifest entry when known. |
| `comparison` | `{kind, algorithm, expected, observed}`. The kind labels what was compared. Algorithm is null for non-digest comparisons. |
| `requirements` | Requirements with `{local_name, requirement, package, declaration}`. Package identifies the declaring metadata package; root requirements use manifest provenance. |
| `available` | Candidate versions known to the resolver, without a compatibility or safety claim. |
| `omitted` | Counts of unique entries omitted from `requirements` and `available`. Zero means the collection limit omitted none. |

Declaration pointers use JSON Pointer escaping, for example
`/devDependencies/@scope~1host`. The section is part of the pointer. An empty
pointer identifies the whole document, including syntax failures. Workspace
declarations include the member name and that member's manifest path. Metadata
declarations have null manifest paths and must not be treated as editable local
fields. For an absent peer provider, add a provider through a supported local
dependency section; there is no existing provider declaration to report.
Effective root overrides of transitive or workspace requirements point to the
root manifest's `/overrides/...` field, preserving the original selector spelling.
Transitive requirements retain the declaring package identity and effective alias syntax.
Resolver root origins exclude `peerDependencies` entries, even when they have
the same name and range as an installed dependency. Peer requirements remain
visible in the peer-specific declaration and requirement fields.

Manifest comparisons report the expected type or validation constraint and the
observed JSON type, `missing`, or `invalid_json`. They never echo the value of
an arbitrary field. Digest comparisons retain the digest's encoded prefix;
`root_manifest_digest` compares the lock's recorded digest with the current
manifest digest. Peer comparisons use the declared range and the observed
provider version, or `missing`.

Each display/metadata scalar is limited to 4096 UTF-8 bytes. Each context list
contains at most 100 entries, independently of `--json-limit`. Lists sort and
deduplicate before limiting. `truncated_fields` contains precise pointers such
as `/errors/0/context/package/name`. The schema has fixed nesting; its deepest
record is `requirements[i].declaration.manifest_path`, at five nested containers
including the context object and requirements array. Context never embeds a
graph, raw JSON value, source-error chain, or recovery instruction.

Context reuses the result's control removal and URL credential redaction.
Pointers and package names are display data too: redaction or truncation can
prevent them from identifying a unique input. Do not use shortened or sanitized
text as authority for automatic edits. `manifest_path` uses the existing lossless
native-path encoding and 128 KiB capacity limit, independently of display text.
Stop automatic edits if the required native path is unavailable. Locations
describe the attempted operation, including a proposed manifest change that was
subsequently rolled back.

| Error code | Context coverage |
| --- | --- |
| `PEER_DEPENDENCY_UNSATISFIED` | Exact requiring and provider identities, metadata declaration, expected/observed requirement, and known local declarations. |
| `RESOLUTION_FAILED` | Missing-candidate and conflicting-constraint errors include target identity, exact requirement origins, and candidates. Other resolver failures may lack structured evidence. |
| `MANIFEST_INVALID` | Direct manifest parse failures include manifest path, field, expected constraint, and observed type. Filesystem/read failures can lack field evidence. |
| `LOCK_MANIFEST_MISMATCH` | Ordinary and imported-lock root-manifest digest mismatches include expected/observed SHA-256 digests. Other imported-lock and workspace validation messages may lack comparison evidence. |
| `INTEGRITY_MISMATCH` | Typed store failures, online/frozen artifact and tree comparisons, copied-source pins, imported npm artifacts, and explain byte mismatches include expected/observed values. Package identity is null when archive metadata has not yet been validated. Invalid imported identity/integrity evidence uses a fixed marker instead of echoing arbitrary input. |
| `REGISTRY_METADATA_INVALID`, `REGISTRY_METADATA_UNAVAILABLE`, `REGISTRY_TRANSPORT_FAILED`, `INVALID_REQUEST` | Partial outdated entry failures include the target identity and local declaration when known. Request-validation workspace parse failures retain their existing `INVALID_REQUEST` code and add manifest field evidence. Other call sites can lack context. |
| `PROJECT_UNAVAILABLE`, `LOCKFILE_INVALID`, `LOCKFILE_MISSING`, `REGISTRY_CONFIGURATION_INVALID`, `REGISTRY_AUTH_MISSING`, `ARCHIVE_INVALID`, `STORE_FAILED`, `STORE_CONTENT_UNAVAILABLE`, `STORE_BUSY`, `PROJECT_BUSY`, `MATERIALIZATION_FAILED`, `TRANSACTION_FAILED`, `RECOVERY_FAILED`, `INVALID_DATA` | Context is unavailable unless the caller retains allowlisted package or declaration evidence. No source message is exposed as a substitute. |
| `CACHE_BUSY`, `CACHE_PATH_INVALID`, `CACHE_MAINTENANCE_FAILED` | Store location remains in cache data when available; no dependency/manifest context applies. |
| `ARGUMENT_INVALID`, `JSON_UNSUPPORTED_COMMAND` | No dependency/manifest context; command-line values are not echoed. |

Workspace discovery retains its caller's existing category, including
`PROJECT_UNAVAILABLE` and `INVALID_DATA`, while adding typed manifest evidence.

A missing-provider failure can be diagnosed from this single result:

```json
{
  "schema_version": 1, "operation": "install", "outcome": "failure",
  "project": "/project", "project_path": {"encoding": "utf8", "value": "/project"},
  "changes": {"state": "unchanged", "files": [], "paths": []},
  "truncated_fields": [], "warnings": [], "retry": "after_correction", "data": null,
  "errors": [{"code": "PEER_DEPENDENCY_UNSATISFIED", "phase": "operation", "context": {
    "package": {"source": "https://registry.npmjs.org", "name": "plugin", "version": "1.0.0"},
    "declaration": {"origin": "metadata", "pointer": "/peerDependencies/react", "workspace": null, "manifest": null, "manifest_path": null},
    "peer": {"name": "react", "requirement": "^18", "status": "missing", "provider": null, "declaration": null},
    "comparison": {"kind": "peer_requirement", "algorithm": null, "expected": "^18", "observed": "missing"},
    "requirements": [{"local_name": "plugin", "requirement": "1.0.0", "package": null, "declaration": {"origin": "manifest", "pointer": "/dependencies/plugin", "workspace": null, "manifest": "/project/package.json", "manifest_path": {"encoding": "utf8", "value": "/project/package.json"}}}],
    "available": [], "omitted": {"requirements": 0, "available": 0}
  }}]
}
```

An incompatible-provider result identifies the existing provider declaration:

```json
{
  "schema_version": 1, "operation": "install", "outcome": "failure",
  "project": "/project", "project_path": {"encoding": "utf8", "value": "/project"},
  "changes": {"state": "unchanged", "files": [], "paths": []},
  "truncated_fields": [], "warnings": [], "retry": "after_correction", "data": null,
  "errors": [{"code": "PEER_DEPENDENCY_UNSATISFIED", "phase": "operation", "context": {
    "package": {"source": "https://registry.npmjs.org", "name": "plugin", "version": "1.0.0"},
    "declaration": {"origin": "metadata", "pointer": "/peerDependencies/react", "workspace": null, "manifest": null, "manifest_path": null},
    "peer": {"name": "react", "requirement": "^18", "status": "incompatible", "provider": {"source": "https://registry.npmjs.org", "name": "react", "version": "19.0.0"}, "declaration": {"origin": "manifest", "pointer": "/dependencies/react", "workspace": null, "manifest": "/project/package.json", "manifest_path": {"encoding": "utf8", "value": "/project/package.json"}}},
    "comparison": {"kind": "peer_requirement", "algorithm": null, "expected": "^18", "observed": "19.0.0"},
    "requirements": [{"local_name": "plugin", "requirement": "1.0.0", "package": null, "declaration": {"origin": "manifest", "pointer": "/dependencies/plugin", "workspace": null, "manifest": "/project/package.json", "manifest_path": {"encoding": "utf8", "value": "/project/package.json"}}}],
    "available": [], "omitted": {"requirements": 0, "available": 0}
  }}]
}
```

Operational codes are `POLICY_KNOWN_MALWARE`, `INVALID_REQUEST`, `PROJECT_UNAVAILABLE`, `PROJECT_CHANGED`, `MANIFEST_INVALID`, `MANIFEST_ALREADY_EXISTS`, `MANIFEST_WRITE_FAILED`, `LOCKFILE_INVALID`, `LOCKFILE_MISSING`, `LOCK_MANIFEST_MISMATCH`, `REGISTRY_CONFIGURATION_INVALID`, `REGISTRY_AUTH_MISSING`, `REGISTRY_METADATA_INVALID`, `REGISTRY_METADATA_UNAVAILABLE`, `REGISTRY_TRANSPORT_FAILED`, `RESOLUTION_FAILED`, `PEER_DEPENDENCY_UNSATISFIED`, `INTEGRITY_MISMATCH`, `ARCHIVE_INVALID`, `STORE_FAILED`, `STORE_CONTENT_UNAVAILABLE`, `STORE_BUSY`, `PROJECT_BUSY`, `MATERIALIZATION_FAILED`, `TRANSACTION_FAILED`, `RECOVERY_FAILED`, and `INVALID_DATA`. Protocol codes are `ARGUMENT_INVALID` and `JSON_UNSUPPORTED_COMMAND`. Warning codes are `UNVERIFIED_REGISTRY_ARTIFACTS_ALLOWED`, `PREVIOUS_TRANSACTION_RECOVERED`, and `LINKED_FOLDER_MISSING`.

`PROJECT_CHANGED` means the starting manifest changed after dependency planning or while preparing a preview. Lifecycle commands compare the expected semantic manifest with the current manifest under the project lock before writing an override. This failure uses unchanged state and `retry: "after_correction"`; rerun against current inputs. It does not claim protection against uncooperative writers changing files throughout a transaction.

Within schema version 1, existing field types, code meanings, transaction states, and exit semantics remain stable. Additive fields, new error or warning codes, and new command coverage are compatible. Consumers must ignore unknown fields and handle unknown codes conservatively. Removing or renaming fields or changing their meaning requires a new schema version. Schema versioning is independent of Tapid's package version.

## Audit result files

`tapid audit --result-file PATH` delivers the same schema-version-1 `audit`
envelope as `audit --json`, including operational failures, and preserves human
terminal output. These two options conflict. Use a fresh filename in an existing
caller-controlled directory outside the canonical project root. The shared result
writer exclusively creates the file, rejects existing destinations and final
symlinks, uses mode `0600` on Unix, and inherits the directory ACL on Windows.
It holds the same non-inheritable handle, writes one newline-terminated JSON object
and synchronizes the file. This deliberately writes only the requested result
outside the audited project; it does not authorize project or package-store writes.

Successful graph inspection records `data.threshold`: `any` (default), `low`,
`moderate`, `high` or `critical`, selected by `audit --threshold LEVEL`. This is
an inclusive advisory severity floor; malware and unknown severity always meet
it. Threshold selection never changes incomplete coverage into success. Audit
exits 0 below threshold with complete coverage, 1 for complete coverage with
qualifying findings, 2 for invalid invocation and 3 for incomplete coverage or
operational failure. Live retrieval requires the explicit provider, trust, consent,
replay-state and credential-mode inputs documented in the CLI README.

With `--advisory-db`, `data.provider` is `osv_snapshot` and `data.authenticated`
is `false`. `data.advisory_source` records the snapshot `digest`, `records`,
`newest_modified` (Unix seconds) and `stale`; `data.checked_at` is the audit time
and `data.live_requests` is 0. `data.coverage` adds `checked_packages`,
`unsupported` (packages from other origins or sources, reason
`origin_not_covered`) and `limitations` (advisories that could not be evaluated).
Each `data.findings` entry has `key`, `source: "osv_snapshot"`, `subject.package`
(`registry`, `name`, `version`), `subject.requestedNames`, the classified `report`
(`id`, `revision`, `classification`, `state`, `summary`, `severity`, `fixes`),
and dependency `paths`. Lists are bounded at 100 entries and recorded in
`truncated_fields`. Invalid snapshots fail with `AUDIT_ADVISORY_DB_INVALID`.
With `--advisory-online`, `data.provider` is `osv_online`,
`data.advisory_source.kind` is `osv_api`, `data.live_requests` is null and the
digest covers the fetched records. Service failures return
`AUDIT_ADVISORY_UNAVAILABLE` or `AUDIT_ADVISORY_RESPONSE_INVALID` with exit 3.

Read after Tapid exits, validate `schema_version` and `operation`, and reject empty,
partial, missing or malformed records. Delivery errors exit 3 and are reported on
stderr; failed writes attempt to truncate the destination. An invalid destination
or argument-parsing failure cannot deliver a result. Other caller-authority
processes and OS termination remain outside this channel's guarantees.

Audit's native and imported graph inventories distinguish `recorded_subjects` from
`reachable_subjects`. `graph_coverage.roots_recorded` identifies whether persisted
entry points exist; `graph_coverage.unresolved_peers` counts reachable peer names
with zero or multiple recorded candidates. These fields do not establish checked
security coverage. Imported peers target exact validated placements and report
zero unresolved candidates; audit remains `not_checked` with exit 3 without a provider.
`graph_coverage.requestable_occurrences` counts incoming-name occurrences
that can be represented as exact v2 advisory/reported-malware requests, while
`excluded_occurrences` counts those lacking exact source, peer or platform
applicability. Multiple aliases for one reachable identity count separately.
These counts do not imply provider coverage, consent or completed checks.
Imported workspace sources and platform alternatives that cannot be represented
exactly are excluded rather than flattened to registry packages or host-filtered.

The internal signed-provider application seam retains exact graph keys with v2
`evidence` results and per-occurrence `failures` (stable code and precise local
verification reason), plus `not_checked` counts. Evidence includes the signed
request, issuer, source revision, report revision, classification, fix versions,
check time, expiry and explicit status. Incomplete evidence takes exit 3 precedence
over known findings; complete findings at the threshold exit 1 and complete results
below it exit 0. Without explicit provider inputs the CLI remains unchecked and exits 3.
In OSV mode, `data.not_checked` counts only packages the advisory source does not
cover (`data.coverage.unsupported`). A nonzero count always means exit 3. Zero does not
by itself mean complete coverage: a stale snapshot or recorded limitation also exits 3.
Check `data.coverage.complete` and the exit status.
JSON displays at most 100 evidence records, findings and failures each; scalar
text uses the existing sanitization and 4096-byte bound. Shortening any of these sets
`truncated_fields`, incomplete coverage and exit 3. Provider evidence does not
establish whether transport was live (`live_requests: null` in that case).

Native and imported evidence also includes bounded exact-instance dependency `paths` from the
shared lock graph traversal and `paths_truncated`. Paths are ordered by length and
start with a shortest one. Path display limitations never remove an occurrence from
security collection. A shortened path list sets `paths_truncated` and
`truncated_fields`, and does not change the outcome, coverage or exit status.

Findings and evidence carry `development_only`: `true` when only `devDependencies`
reach the package, `false` when another entry point does, and `null` when the lock
cannot tell. OSV findings also carry `shared_fix`, the lowest listed version that no
known report for the installed version covers, or `null`.
`data.ignored_development_findings` counts the advisories that `--ignore-dev` kept
from failing the audit. They remain in `data.findings`.

## Run child output and receipts

`tapid run SCRIPT --result-file PATH` writes a separate, newline-terminated JSON result while preserving child stdout, stderr, and exit codes. It suppresses the usual stderr receipt and conflicts with `--receipt-json`. Global `--json` still rejects `run` before launch to preserve the package-result stdout guarantee. Legacy `--receipt-json` appends a receipt to arbitrary child stderr and cannot be used as a trusted result channel.

Choose a fresh filename in an existing directory controlled by the caller, outside the canonical project root. Relative paths resolve against Tapid's invocation directory. Tapid resolves the parent directory before creating the file, rejects destinations inside the project even through directory symlinks, and exclusively creates the destination. Existing files, final-component symlinks, directories, and missing parents fail before launch without overwriting anything. Unix files have mode `0600`; Windows files inherit the caller directory's ACL. Keep the directory protected from other host writers. This channel protects against the contained child, not other processes with the caller's authority. Tapid's file handle is not inherited by the script. Project write permissions cannot extend outside the project; there is no unrestricted fallback.

The file starts empty. Tapid holds the same open file through execution, serializes the complete result in memory, then writes it with a final newline and synchronizes the file. It does not rename, reopen, or delete the destination. Read only after Tapid exits, require one complete newline-terminated JSON object, and validate `schema_version` and `operation`. Empty, truncated, missing, malformed, or unknown-version results are transport failures, never successful runs. OS termination or an I/O failure can leave an empty or partial file. Tapid reports delivery errors on stderr, attempts to truncate failed writes, and preserves an already completed child's exit code. Before child completion, failures exit 1. An invalid destination or argument-parsing failure cannot deliver a result. Use a new filename for every invocation and do not infer successful execution from an existing file or the process exit code alone.

The run envelope is separate from the package-operation envelope:

| Field | Meaning |
| --- | --- |
| `schema_version` | Integer `1` |
| `operation` | `run` |
| `outcome` | `prelaunch_failure`, `execution_failure`, or `completed` |
| `error` | null on completion, otherwise an object with stable `code`, nullable `reason` and `remediation`, and nullable checked `completion` evidence |
| `policy_inputs` | Selected policy and its provenance once available, otherwise null |
| `receipt` | Existing schema-version-1 checked enforcement and completion receipt, or null when no receipt was accepted |

Supported graceful cancellation (currently the experimental Windows backend’s console Ctrl+C) can finish checked cleanup and publish a `Cancelled` result, with exit 130. A checked timeout publishes `TimedOut`, with exit 1. Forced termination, supervisor death, signals without a supported cancellation handler (including Unix SIGINT), or interruption during publication can prevent delivery entirely. A result is not promised for every interruption; absence of a complete record establishes neither cleanup nor successful execution. Publication uses the held file, not atomic rename.

`completed` includes nonzero child exits and limit or cancellation terminations. Inspect `receipt.termination` and the CLI exit status. `execution_failure` means the runner returned an error without an accepted receipt. `error.completion`, when present, preserves the runner's checked cleanup evidence after process creation. Its absence does not establish whether a child started or whether descendants stopped. Policy selection alone never establishes enforcement. Before launch, codes are `PROJECT_UNAVAILABLE`, `WORKSPACE_INVALID`, `MANIFEST_INVALID`, `SCRIPT_MISSING`, `CONFIG_UNAVAILABLE`, `CONFIG_INVALID`, `PROFILE_MISSING`, `PERMISSIONS_INVALID`, `REGISTRY_CONFIGURATION_INVALID`, `ENVIRONMENT_INVALID`, and `PREPARATION_FAILED`. Runner failures reuse the receipt diagnostic categories, including `unsupported-containment`, `policy-violation`, `spawn`, and `internal`. Treat unknown codes conservatively. For `unsupported-containment`, `error.reason` is one of the [machine capabilities](#machine-capabilities) reason codes and `error.remediation` is one next step; both are null for every other code. `CONTAINMENT_UNAVAILABLE` marks a failure without a more specific classification. Every other reason comes from a check made before process creation, so no child was started. `CONTAINMENT_UNAVAILABLE` can also follow process creation, for example when supervision fails; as for other runner failures, use `error.completion` and do not assume the script did not run. A reason never relaxes the refusal, and no receipt was issued. Human stderr prints the same `reason:` and `next step:` lines.

The nested receipt retains requested, declared, observed, and enforced dimension maps, per-dimension evidence and limitations, effective filesystem grants, configured limits, termination, and completion evidence. Unsupported containment remains a failure. The result channel adds no descendant ownership, detached-descendant cleanup, or resource enforcement guarantees beyond the checked backend evidence.

Legacy stderr receipts add `policy_inputs` when invocation permission flags are used. Result-file envelopes include the same metadata at the top level once policy selection succeeds, including profile-only runs. `source` is `script-profile`, `configured-defaults` or `invocation-baseline`; `configuration` contains the configured ceiling or null; `invocation` contains the supplied permission lists/booleans; `effective` describes the selected project policy and preserved assurance/limits. Environment entries are names only. Omitted lists inherit configured grants, so an empty invocation list does not itself mean the effective grant list is empty. Backend runtime additions remain in `effective_filesystem`, and checked enforcement remains in the established evidence. Profile-only stderr receipts retain their existing shape. Consumers must accept additive fields; this metadata does not make untrusted child streams a trusted machine-result channel.

## Project status

`tapid --json status` uses the version 1 envelope and always reports unchanged
project files, including when recovery is pending. `data` remains present on
inspection failures. `data.assessment` is `no_local_blockers` or `blocked`;
`outcome` is respectively `success` or `failure`, and the exit code is 0 or 1.
These describe local preflight only. They do not establish that installation,
lock replay, or script execution will succeed.

Status data contains `manifest_lock_agreement`, `workspace`, `installation`,
`recovery`, `recovery_guidance`, `registries`, `blockers`, `truncated`, `snapshot`,
`verification_depth`, `checks_not_performed`, and `capabilities`. Manifest/lock
agreement is `match`, `mismatch`, or `unknown`. Installation states are `absent`,
`managed`, or `unmanaged_or_invalid`. Recovery is `none_detected`, `pending`, or
`unknown`. Root digest and replay checks run whenever the manifest and lock parse, even
when registry configuration or workspace discovery fails. Root binding checks
require valid registry configuration; workspace checks also require discovery.
A confirmed mismatch remains conclusive when other checks cannot run.
Imported npm schema-8 locks use their own parser and root/workspace receipt
validators. Their registry routing, platform selection, and ancestor installation
layout checks are listed as unperformed.
The shared store is not inspected. Blockers contain stable `code`
and bounded `location` fields, using JSON pointers for dependency declarations.
A selected member does not limit full-workspace checks. Registry data includes
origins, credential variable names, and `credentials: "not_read"`.
Root peer dependencies remain declarations rather than installable specs; member
peer declarations still undergo compatibility checks. Recovery blocker locations
identify the primary or backup journal whose metadata was inspected.

`snapshot.consistency` is always `not_atomic`. Its `files` identify metadata
reads by digest, explicit absence/read failure, or directory/journal metadata.
Member manifest identities use the exact bounded bytes parsed during discovery,
so a later persistent replacement cannot become the baseline for stale parsed data.
`changes_detected` and each `changed_on_recheck` flag describe the second pass;
false does not prove that no concurrent change occurred. Workspace discovery
and other readers may observe different moments. Node_modules contents and
workspace links are not verified. Runner/platform assurance is not assessed.
The report lists these limits in `checks_not_performed` and exposes current
supported lock/spec forms in the experimental `capabilities` summary. Use
`tapid --json status --help` for arguments and defaults from Clap definitions.

The report includes at most 128 blockers, 128 workspace members, and 128
declarations from each dependency section. Discovery stops before parsing members
if it exceeds 128 candidate manifests or 4,096 expansion steps. Each pattern,
component, directory entry, literal path expansion, and candidate manifest probe
consumes a step; overlapping patterns count before deduplication. Exceeding either
limit reports `WORKSPACE_DISCOVERY_LIMIT` and marks the inspection truncated.
Workspace discovery and planning bound root/member manifest reads to 32 MiB
before parsing or hashing. File digests are bounded to 32 MiB, registry configuration to 64 KiB,
and marker reads to 1 KiB. A truncated inspection exits 1. Display locations are
sanitized and bounded to 4 KiB; they are descriptive and must not be used for
automatic recovery. Use the envelope's lossless `project_path` to identify the
project. Status never advises deleting recovery data or bypassing verification.

Status blocker codes are `MANIFEST_INVALID_OR_MISSING`, `WORKSPACE_INVALID`, `WORKSPACE_DISCOVERY_LIMIT`,
`WORKSPACE_SELECTION_INVALID`, `UNSUPPORTED_SPEC`, `UNSUPPORTED_OVERRIDE`,
`MANIFEST_COMPATIBILITY_BLOCKER`, `WORKSPACE_COMPATIBILITY_BLOCKER`,
`REGISTRY_CONFIGURATION_INVALID`, `LOCKFILE_MISSING`, `LOCKFILE_UNREADABLE`,
`LOCKFILE_INVALID`, `LOCK_MANIFEST_MISMATCH`, `LOCK_WORKSPACE_MISMATCH`,
`LOCK_ROOT_BINDINGS_INVALID`, `LOCK_REPLAY_UNSUPPORTED`, `INSTALLATION_NOT_MANAGED`,
`RECOVERY_REQUIRED`, `RECOVERY_STATE_INVALID`, and `SNAPSHOT_CHANGED`.
`INSPECTION_TRUNCATED` appears in the envelope's errors when entry or display
limits prevent a complete report. A lock can agree with manifests and still
have a replay blocker, such as a legacy schema requiring regeneration or
locally computed registry integrity. Status reports those separately.

## Standalone tools

Tool commands use operation `tool`. Their `changes.files` and `changes.paths` report affected or recovery paths under the tools root: `catalog.json`, `pending.json`, `committed`, `bin`, and `environments`. The `data.tools` array is sorted by npm package name and contains `name`, `version`, `requirement`, `environment`, `lockfile`, and a sorted `commands` array of `name`/`target` mappings. Targets are relative to the recorded environment. `data.bin_dir` identifies the PATH directory. Text follows the same bounded/sanitized presentation rules as other results.

Mutations report committed state only after the global command decision. Retained in-use environments or cleanup failures produce `committed_cleanup_pending`; inconsistent pending publication produces recovery failure instead of overwriting unknown files. Listing may settle a previous transaction or clean inactive owned environments. Installed package scripts are never run by these operations. Execution of an installed command is a normal user process and has no sandbox receipt.

## Persisted lock graph observations

`tapid --json lock inspect <SNAPSHOT>` and
`tapid --json lock compare <BEFORE> <AFTER>` require explicit regular files
and JSON mode. They read only those snapshots. They do not read manifests,
registry configuration or stores, recover transactions, install, resolve, or
execute scripts. Symlinks and non-regular files are rejected using the existing
bounded reader. These commands observe saved results; previews predict future
operations. Matching digests neither approve execution nor establish safety.

The existing schema-1 envelope contains `operation: "lock"`, unchanged state,
null project paths, and a `data` contract versioned independently by
`contract_version: 1`. No competing general command schema is introduced.

| Field | Meaning |
| --- | --- |
| `action` | `inspect` or `compare` |
| `snapshot_digest`, or `before_digest`/`after_digest` | SHA-256 of original bytes; whitespace affects cursor identity, not semantic equality |
| `schema` | Inspected persisted schema |
| `scope` | Tagged `all`, `packages`, or `instances`, with sorted deduplicated `values` for filters |
| `coverage`, or `before_coverage`/`after_coverage` | Complete-input analysis, total and excluded instance/relationship counts |
| `availability`, or per-side availability | Represented dimensions; false means unavailable, never equal |
| `unavailable_reasons`, or per-side reasons | Stable reasons for absent dimensions: `not_recorded`, `format_does_not_record`, `digest_evidence_only`, `context_does_not_identify_provider_placement` |
| `selected_graph_supported`, `unsupported_reason` | Comparison graph support; cross-format reason is `cross_format_selection_equivalence` |
| `summary` | Complete counts for the declared scope; null for unsupported graph comparison |
| `detail_mode` | `paged`, or `summary` when `--summary-only` was passed |
| `records` | Tagged `kind`/`value` detail records; always empty in `summary` mode |
| `detail_coverage` | Offset, returned, total, omitted on this page, remaining after this page, and whether this page contains every detail |
| `continuation` | Opaque token for remaining details, or null |

Inspection records are `instance` followed by `relationship`. Instances contain
opaque `reference`, full untrusted display `identity`, actual `name`, `version`,
and imported `placement` (null for native). Relationships contain `kind`,
exact `parent` reference (null for entry points), `local_name` and `target`
reference. Native edges retain dependency aliases; peer-provider edges are not
inferred. Imported records preserve placements, workspace links, member edges,
explicit peer targets and optionality. Imported `imported_entry` relationships
(and optional variants) describe the importer's entry-point set, including hoisted
member entry points; they do not claim every entry is a root declaration.

Comparison records are added instances, removed instances, relationship changes,
then evidence changes. A relationship change has nullable `before`/`after`.
Evidence changes contain `dimension`, nullable exact subject reference, separate
`before`/`after` field maps and `attestation_changed`. Raw attestations are never
emitted. Dimensions are `declarations`, `source_artifact`,
`verification_receipts`, and `derived_outputs`. Recipe/output changes cannot
identify an exact script or host-toolchain change. Native declarations retain
root/member digests only; imported declarations also retain persisted requirement
fields. A digest change cannot identify which requirement changed. Receipt absence
means verification is unrecorded, not failed or unsafe.

Exact native identity includes source/registry, version, peer/platform context,
workspace identity and copied-source pins. Imported identity also includes placement
and represented constraints. Sanitized/truncated display values never determine
identity. Native roots correspond by local binding name; workspace dependency sites
require the same exact workspace identity, and dependency sites require the same
exact parent, edge kind and local name. Replaced parents do not pair descendants
by package name. Imported placements are stable sites. Ambiguous changes remain
additions/removals. Legacy unnamed roots compare as sets. Root/binding differences
are unavailable if either side lacks their representation.

`changed_selections` counts changed named sites (including additions/removals).
Root alias retargeting also changes unnamed root membership where recorded.
Placement, binding, instance and edge deltas are overlapping views; never sum them
as upgrades. Adding receipts changes evidence only. Complete summaries require full
bounded analysis of both inputs. A filtered or paged record list cannot prove
unrelated selections stayed unchanged; only complete unfiltered analysis supports
that conclusion, and only for represented dimensions.

| Format pair | Supported interpretation |
| --- | --- |
| Native schemas 4–7, 9, 10 | Represented graph/evidence with per-side legacy gaps; schema 5 replay restrictions do not prohibit inspection |
| Imported schema 8 pairs | Validated all-placement graph and independent receipts, without host-platform selection |
| Native/imported | Graph comparison unsupported, summary null; only root digest evidence is compared independently |
| Raw npm/unknown | Unsupported format; no implicit import |
| Malformed supported format | Validation failure; no graph or complete summary |

Bounds are 32 MiB per input, 100,000 persisted instances and 500,000 relationships,
with streaming preflight accounting before graph allocation. Imported structural
counts include npm root/link entries and declaration fields; overlapping fields
can hit this bound before normalization. Normalized relationships include placement
records. JSON nesting is limited to 128 with stricter parser limits retained.
No dependency paths are enumerated, so cycles do not expand traversal.

Repeated `--package` actual names or `--instance` references form a union; the
two filter kinds conflict. At most 64 values of 4,096 UTF-8 bytes are accepted
before deduplication. Unknown values select nothing. Inspection retains incident
relationships without expanding instances. Comparison keeps both retarget endpoints
when either side touches scope. Root declaration evidence remains explicitly global.

Instances sort by full internal identity. Relationships sort by root membership,
root bindings, then other relationships, followed by parent identity, local name
and target identity. Comparison details preserve category order, and evidence sorts
by dimension (declarations, artifact, receipts, derived) then full subject identity.
`--limit` defaults to 100 and accepts 1–1,000 records. The whole newline-terminated
envelope is capped at 1 MiB; a page can return fewer records to fit. Display scalars
use existing redaction and the 4,096-byte bound with `truncated_fields` pointers.
Display shortening alone succeeds. If one record cannot fit, output fails rather
than return an unusable continuation. There is no unlimited mode.

`--summary-only` returns the same complete analysis without detail records. It
reports every record as `omitted` with `remaining: 0`, never emits a continuation,
and cannot be combined with `--cursor`. Rerun without the flag to read details.

Continuation is deterministic and bound to original snapshot byte digests, action,
contract/order version and normalized scope. Pass it through `--cursor` with the
same files and filters. Changing bytes (even whitespace), action or scope invalidates
it. Page size can change. Every page recomputes bounded complete analysis; there is
no saved state or store access. Tokens are pagination positions, not authorization.

Exit 0 means supported observation, including changes found, unavailable dimensions
and paged details. Exit 1 means I/O, invalid snapshot/scope/cursor, unsupported format
or comparison, or resource/output failure. Cross-format failures may contain narrowly
comparable declaration evidence but never an overall equality result. Missing JSON
mode and invalid arguments exit 2. Stable operation error codes are
`LOCK_GRAPH_IO`, `LOCK_GRAPH_INPUT_LIMIT`, `LOCK_GRAPH_ANALYSIS_LIMIT`,
`LOCK_GRAPH_INVALID_SNAPSHOT`, `LOCK_GRAPH_UNSUPPORTED_FORMAT`,
`LOCK_GRAPH_INVALID_SCOPE`, `LOCK_GRAPH_INVALID_CURSOR`,
`LOCK_GRAPH_UNSUPPORTED_COMPARISON`, and `LOCK_GRAPH_OUTPUT_LIMIT`.

## Historical candidate exclusions

Successful dependency operations that resolve registry metadata, including structured
dependency edits and resolved dry runs, include nonempty `data.candidate_exclusions`.
Ordinary human success output stays quiet. Replay and lock-only previews have no newly observed exclusions
and omit this field. Terminal missing-candidate, conflicting-requirement, and
all-excluded metadata errors include `errors[].context.candidate_exclusions` for
only the affected exact registry origin and package. Human errors summarize the
same evidence. Excluded versions remain absent from `context.available`.

The summary contains `total_packages`, `total_candidates`, `omitted_packages`,
`omitted_candidates`, `truncated`, and `packages`. Each package group contains
`source`, `name`, `total_candidates`, `omitted_candidates`, `truncated`,
`truncated_fields`, and `candidates`. Each candidate contains `version`,
`reason_code`, `truncated_fields`, and, when applicable, `dependency_category`.
The category is `dependency`, `peer_dependency`, `optional_dependency`, or
`optional_peer`. Stable reason codes are:

- `unsupported_dependency_name`
- `empty_dependency_requirement`
- `unsupported_dependency_requirement`
- `platform_mismatch`
- `undeclared_optional_peer`
- `unsupported_jsr_alias`

One primary reason follows normalization's first failure: platform compatibility,
required dependencies, peers, optional peer markers, optional dependencies, then
JSR alias restrictions. Dependency maps use canonical name order. Parsing and
candidate filtering remain fail closed. Rejected names, requirements, parser
explanations, and metadata URLs are never included in exclusion evidence.

Counts describe distinct observed rejected registry/package/version identities,
not all registry history or versions that would otherwise satisfy the graph.
Summary omissions include candidates in omitted groups; group omissions count
only unsampled candidates within that group. Repeated records do not inflate
counts. A truncated sample is not exhaustive history.

Collection retains at most 16 package groups, eight candidates per group, and
100 candidates overall. Terminal evidence independently retains up to eight
candidates for the affected package, even if global sampling would omit it.
Selection and ordering use full canonical source/name/version strings before
sanitizing or shortening display fields; version ordering here is lexical, not
SemVer precedence. Display fields are limited to 256 UTF-8 bytes. Local
`truncated_fields` lists identify shortened identity fields; the envelope also
records their full JSON pointers. `truncated` covers omissions and shortened
fields. Human exclusion summaries use at most 2,048 UTF-8 bytes and report how
many candidates were omitted from that rendering, which may exceed the structured
sample's omissions. Collection scans the normalization cache at return points;
these bounds do not limit the existing metadata cache itself.

## Dependency lifecycle observations

Schema version 1 adds envelope fields on success and failure:

- `warning_details`: ordered typed warning occurrences. Lifecycle warnings contain
  `code`, `package` identity, and `hook` for skipped hooks. `PEER_DEPENDENCY_MISMATCH`
  contains `code`, `peer`, `requirement`, and the `source`, `name` and `version` of the
  requiring `package` and of the installed `provider` that is outside that range. Legacy `warnings` remains
  the sorted, deduplicated array of codes. `warning_details_omitted` counts omitted
  occurrences; `warning_details_complete` is false after omission or scalar truncation.
- `lifecycle`: null outside installation processing, otherwise the observations
  established by that operation. Failure still has `data: null`.

`lifecycle.coverage` is `not_performed`, `incomplete`, or `complete`. Its optional
`reason` explains `before_discovery`, `imported_lock`, `processing_stopped`, or
`discovery_failed`. `selected_packages` is null until a validated selection is
available. `inspected_packages` counts attempted discovery, including failures.
Complete coverage means all selected packages were inspected; it says nothing
about hook success or application readiness.

`packages` is sorted by the original lock instance key. Each entry has `identity`,
`discovery` (`succeeded`, `failed`, or `not_performed`), `hooks`, and
`omitted_hooks`. Successful discovery with an empty hook array establishes no
hooks were discovered. Failed or unperformed discovery does not. Identity fields
are `key`, `name`, `version`, `source`, `archive_digest`, `peer_context`, and
`platform_context`; distinct registry, peer, and platform instances stay distinct.

Hooks are sorted by hook name. They contain no raw command or environment values:

| Field | Values |
| --- | --- |
| `authorization` | `not_evaluated`, `not_approved`, `exact_policy`, `invocation_override`, `rejected` |
| `disposition` | `not_performed`, `skipped`, `executed`, `reused`, `blocked` |
| `reason` | null or a stable reason from an existing check |

Reasons include `default_denial`, `processing_stopped`, `approval_rejected`,
`required_hook_unapproved`, `missing_declared_integrity`,
`authenticated_output_missing_or_mismatched`, `tool_verification_failed`,
`containment_unavailable`, and `execution_or_output_failed`. Missing and mismatched
cached output intentionally share one classification. Unchecked prerequisites
remain unknown. Invocation authorization is not exact checked-in approval or
cache eligibility.

`hooks_executed`, `generated_outputs_reused`, and `hooks_skipped` count observed
outcomes independently of detail limits. Execution is recorded after successful
execution and output validation. Reuse requires authenticated acceptance and
required staging. These facts survive later failures or rollback; only
`changes.state` establishes whether dependency files were committed. Neither a
successful install nor any lifecycle observation establishes build, test, or
runtime usability.

Each structured collection retains at most 1,024 records while processing;
`omitted_packages`, per-package `omitted_hooks`, and `warning_details_omitted`
report exact omissions. Counters and installation checks continue after a limit.
`details_complete` is independent of inspection coverage and becomes false after
omission or scalar truncation. Scalars use the existing sanitized 4,096-byte
limit and JSON-pointer `truncated_fields`. Display identities may be shortened;
never use shortened values as equality keys or approval evidence. Reports exclude
raw scripts, child output, attestations, keys, and environment values.

For example, these selected fields describe one default-denied hook after files
were committed (other identity and report fields are omitted here):

```json
{
  "outcome": "success",
  "changes": {"state": "committed"},
  "warnings": ["DEPENDENCY_LIFECYCLE_HOOK_SKIPPED"],
  "lifecycle": {
    "coverage": "complete",
    "hooks_executed": 0,
    "generated_outputs_reused": 0,
    "hooks_skipped": 1,
    "packages": [{
      "discovery": "succeeded",
      "hooks": [{"hook": "install", "authorization": "not_approved", "disposition": "skipped", "reason": "default_denial"}]
    }]
  }
}
```

A frozen replay with an exact approval but unavailable authenticated output instead
has `outcome: "failure"`, `data: null`, incomplete coverage, and a hook with
`authorization: "exact_policy"`, `disposition: "blocked"`, and
`reason: "authenticated_output_missing_or_mismatched"`. Earlier observations stay
in the report, while `changes.state` describes preservation or rollback.

The initial package-security gate emits
`POLICY_SECURITY_EVIDENCE_UNAVAILABLE` as an operational error when any configured
security rule is required. `changes.state` is `unchanged` and dependency hooks
have not executed. Advisory-only requirements use the same code in `warnings`
and do not block installation; no security coverage is established. There is no
evidence-backed allow result or per-package security coverage report yet. The
[policy configuration](../crates/tapid-policy/README.md) documents this initial
implementation's limits.
## Structured dependency edits

`tapid --json edit-dependencies --file edits.json` accepts one regular UTF-8 JSON
file, limited to 1,048,576 bytes and 1–256 edits. Version 1 has exactly `version`
and `edits` fields. Duplicate keys, unknown fields, unsupported versions,
operations and sections, and malformed edit shapes fail before project recovery.
Project and workspace selection use `--project-dir` and `--workspace`; they are
not request fields. Existing store, fixture and integrity-compatibility options
apply. This command does not accept offline, frozen or dry-run modes.

```json
{"version":1,"edits":[
  {"op":"add","section":"dependencies","spec":"react@^19"},
  {"op":"add","section":"devDependencies","spec":"typescript@^5"},
  {"op":"remove","section":"dependencies","name":"old"},
  {"op":"move","name":"tool","from":"dependencies","to":"devDependencies"}
]}
```

Sections are `dependencies`, `devDependencies`, `optionalDependencies` and
`peerDependencies`. Add inserts or updates only its section, using ordinary
add's supported package-spec grammar. Remove requires an existing exact
section/name declaration. Move preserves the exact requirement and alias key,
requires an existing source and empty destination, and cannot use the same
section twice. Edits describe a combined desired state, not an ordered script.
Repeated normalized targets, overlapping move endpoints and add/remove
relocations across sections are rejected. Independent additions of one name in
different sections are allowed. One selected manifest is edited; the containing
workspace graph is installed once. Unsupported copied member dependencies and
workspace protocols retain their existing restrictions.

For a decoded request, `data.edits` contains every edit in original order, with
its request fields, zero-based `index`, and `disposition`. `committed` means the
batch's desired declarations reached durable commit, including requests that
retain an existing value. `not_committed` covers rejected and rolled-back
batches; `unknown` means recovery is required. Global `changes.state` and `retry`
remain authoritative, including a failure after commit. Validation errors carry
`errors[].context.edit_indices` when the offending edit is known; conflicts
identify both indices. A decoding failure has no accepted edit records.

`data.policy.rules` reports the active rules, as for an install.

`data.graph` compares the actual before/after installation locks without another
resolution. Its `changes` array contains `kind: "package"` and `kind: "workspace"`
records with an exact lock `identity` and `action` (`added`, `removed`, or
`changed`), plus `kind: "root"` records with `name`, `before` and `after` binding
identities. Package identities preserve source, version, peer and platform
contexts. Retained records with changed dependency targets or integrity evidence
are `changed`; version/context changes remove and add distinct records.
Unchanged records are omitted. Root records expose promotion of an existing
transitive package even when no package record changes.

At most 256 graph records are emitted, in deterministic package, workspace, then
root order. `omitted` counts additional records and `complete` is false if any
record is omitted or any graph scalar is truncated. If no lock comparison is
available (including installation failure), `complete` is false, `changes` is
empty and `omitted` is null, rather than claiming an empty graph delta. Existing
4096-byte scalar sanitization and `truncated_fields` pointers apply to request
and graph presentation. Every edit record is retained even when a scalar is
shortened; displayed identities are not lossless mutation handles.

Complete validation precedes write-capable recovery. Before durable commit,
handled failure rolls back through the existing project/store transaction;
unsettled rollback requires recovery. After commit, recovery finishes the new
state and cleanup/reporting failure does not undo it. This is recoverability,
not simultaneous visibility to unrelated readers or rollback of external script
effects. Existing verified objects are preserved; newly published objects follow
the existing journal's rollback/settlement behavior.

## Contention and lost responses

`PROJECT_BUSY` has zero intentional lock waiting. Normal store acquisitions use
one five-second monotonic budget each and return `STORE_BUSY` on expiry; shared
acquisition, exclusive recovery acquisition, and reacquisition retries within the
same call consume that budget. Cache maintenance still returns `CACHE_BUSY`
immediately. No new acquisition attempt starts after expiry, but scheduler and
filesystem latency can delay return, and an in-flight attempt may succeed.
Separate acquisitions have separate budgets. Lock ownership, recovery already
started under a lock, filesystem work, network requests, lifecycle execution, and
total command duration are not bounded by this policy. Legitimate long holders
can cause failure; polling does not guarantee fairness. There is no timeout flag.

Always inspect `changes.state`, warnings, and `retry` together. Contention alone
does not establish that earlier recovery or preparation had no effects. Wait for
contention to resolve before a justified retry; never blindly repeat a committed
mutation. Recovery may preserve a durable commit or restore the prior state, and
post-commit cleanup failure does not undo the commit.

After response loss, use read-only `status` and compare expected manifest,
lockfile, and installed state. Status does not open the store or recover anything;
its observations are non-atomic current-state evidence. When recovery is pending,
use the established install recovery path (frozen/offline only when its documented
prerequisites hold) before another mutation. An `unchanged` result describes that
invocation, including a read-only inspection; it does not prove that an earlier
invocation failed to commit. Even after successful cleanup, or after a later
mutation changes the state again, status cannot attribute changes to an invocation
or reconstruct historical ownership or ordering. Optional operation IDs and durable
completion records are deferred; no historical operation query is provided. The
[controlled workflow evaluation](testing.md#bounded-wait-and-lost-response-evaluation)
does not measure production response-loss frequency.

## Known-malware policy report

`data.policy.rules` has an entry for the rule `malware` while it is active, which is the default:

```json
{"rule":"malware","mode":"enforce","source":"default","service":"osv","authenticated":false,
 "when_unavailable":"continue","evaluated":120,"unchecked_count":0,"unchecked_reason":null,
 "private_count":2,"held_back":1,"rejected":[{"package":"left-pad","version":"1.3.1",
 "code":"POLICY_KNOWN_MALWARE","advisories":["MAL-2025-1"],"locked":false}],"warned":[],
 "bypasses":[],"omitted":0}
```

`evaluated` counts versions OSV answered for. Read it with `unchecked_count`: an empty
`rejected` list says nothing about unchecked versions. `unchecked_reason` is
`MALWARE_CHECK_UNAVAILABLE` (no answer), `MALWARE_CHECK_RESPONSE_INVALID`,
`MALWARE_CHECK_OFFLINE` or `MALWARE_CHECK_FIXTURE`. The first two also appear in `warnings`,
for dry runs too. `private_count` counts packages kept from OSV because they may be private.
`locked` is true when `tapid.lock` had already selected the version, so it may have been
installed. A held-back candidate can appear under `candidate_exclusions` with reason `known_malware`.

In `enforce` mode, replaying a lockfile that selects a reported version fails with
`POLICY_KNOWN_MALWARE` unless an unexpired exception allows that version. The error's
`context.package` names the first one and `context.candidate_exclusions` lists up to 100.
In `enforce` mode with `when-unavailable = "stop"`, a missing answer from OSV fails with
`POLICY_SECURITY_EVIDENCE_UNAVAILABLE`. Offline installs ask nothing, so they do not.

## Provenance policy report

`data.policy.rules` gains an entry for the rule `provenance` while it is active, which is the default:

```json
{"rule":"provenance","mode":"enforce","source":"default","window":2592000,"evaluated":122,
 "kept_locked":0,"aged_count":0,"aged":[],"consequence":"A held-back version is left out of resolution, so the install uses another compatible version, possibly an older one, or stops. An older version may lack recent fixes, including security fixes.",
 "held_back":1,"rejected":[{"package":"left-pad","version":"1.3.1","code":"PROVENANCE_DOWNGRADE",
 "attested_before":"1.3.0"}],"warned":[],"unchecked_count":0,"unchecked":[],"bypasses":[],"omitted":0}
```

`window` is the seconds a version without provenance stays held back, or `"always"`.
`aged` lists versions that lost provenance but are older than the window, so were allowed.
`consequence` is present when something was held back. `attested_before` is the latest earlier version in the same release line that reported
provenance. For a new highest version it can instead be the latest earlier version of any
release line, so it does not by itself show same-line history. `unchecked` lists candidates whose registry entry has no publication time, so their order is
unknown, when their line has provenance history or they could be a new highest version; they are allowed. A
held-back candidate usually appears under `candidate_exclusions` with reason
`provenance_downgrade`. A candidate that the release-age rule also holds back is listed with
`release_age_cooldown`, and the exclusion lists are bounded, so not every held-back candidate
appears there. `source`, `bypasses`, `omitted` and the listing bound follow the
release-age report below.

A selected version built from another owner's repository than an earlier one has code
`PROVENANCE_SOURCE_CHANGED`, with the repositories from both verified attestations in
`source` and `source_before`. Both the repository's numeric ID and its owner's ID must
differ, so a renamed or transferred repository does not get this code. The earlier
version is `attested_before`. In `candidate_exclusions` its reason is
`provenance_source_changed`. A version whose source could not be compared is allowed and
listed under `unchecked` with code `PROVENANCE_SOURCE_UNCHECKED` and the cause in `detail`.

## Release-age policy report

While the rule is active, which is the default, install, add and update results carry
`data.policy.rules`, a list with one entry for the rule `release-age`:

```json
{"rule":"release-age","mode":"enforce","source":"default","cooldown_seconds":86400,
 "unknown_publication_time":"report","evaluated":42,"kept_locked":120,"unchecked_count":1,
 "unchecked":[{"package":"some-pkg","version":"2.0.0","code":"POLICY_RELEASE_AGE_UNKNOWN"}],
 "fast_path_unavailable":null,"held_back":3,"rejected":[{"package":"left-pad","version":"1.3.1","code":"POLICY_RELEASE_AGE_COOLDOWN"}],
 "warned":[],"fast_path":[{"package":"vite","version":"7.3.2","code":"POLICY_RELEASE_AGE_COOLDOWN"}],
 "security_fixes":"release","released_fixes":[{"package":"vite","version":"7.3.2",
 "affected_version":"7.3.1","advisories":["GHSA-xxxx-xxxx-xxxx"]}],
 "bypasses":[{"package":"left-pad","version":"1.3.0",
 "reason":"hotfix reviewed in SEC-12","source":"policy_file"}],"omitted":0}
```

With `advisory-hints = "osv"`, `hints` lists held-back versions that unsigned OSV data says
fix an advisory in the locked version (`package`, `held_back_version`, `locked_version`,
`advisories`), and `hints_unavailable` carries a stable code when OSV could not be used.
Hints never change what was selected or held back. `times_unavailable_count` counts candidates whose publication times exist but could not
be fetched (the full document exceeded the response bound). They are held back under
`enforce`, with `rejected[].code` `POLICY_RELEASE_AGE_TIMES_UNAVAILABLE`, and are not
counted as unchecked. `source` is `default`, `project_file` or `organization`.
`organization` means the organization's rule applies, alone or combined with the project's.
The warning `ORGANIZATION_RULES_CACHED` means the portal could not be
reached and a copy of the organization's rules from the last 7 days was used. `evaluated` and `held_back` count candidate
versions fetched this run, not selected packages; `kept_locked` counts candidates the
existing lockfile selected, which are never held back. `unchecked` lists candidates
allowed without a publication time, and `fast_path` lists versions
allowed inside the cooldown because they fix a vulnerability. `released_fixes` gives the
advisories for those that a GitHub-reviewed advisory allowed, and the version they fix it
in. A listed version became available; it was not necessarily selected. `security_fixes` is
the setting, `release` or `wait`. `fast_path_unavailable` is `null` unless a fix may have
waited because evidence was missing: `RELEASE_AGE_FAST_PATH_OSV_UNAVAILABLE` or
`RELEASE_AGE_FAST_PATH_OSV_RESPONSE_INVALID` when OSV could not be used,
`RELEASE_AGE_FAST_PATH_NO_PROVIDER` when `security_fixes` is `wait` and no provider was
given, or the provider's own failure. `rejected`, `warned`, `fast_path` and `bypasses` list at most 100 entries
each; `omitted` counts the rest. A bypass's `source` is `policy_file`, `organization` or `flag`. `code` is
`POLICY_RELEASE_AGE_COOLDOWN`, or `POLICY_RELEASE_AGE_UNKNOWN` when the registry gave no
publication time. A held-back candidate also appears under `candidate_exclusions` with
reason `release_age_cooldown` when it matters to a failed or narrowed resolution.

## Upgrade results

`tapid upgrade --json` prints one `tapid-upgrade-v1` object on stdout and sends progress to stderr. It never prompts. It is not a version 1 command envelope because an upgrade replaces the client, not a project.

| `status` | Meaning |
| --- | --- |
| `upgraded`, `already_current`, `dry_run`, `restored` | Success, exit 0. `source_build` is `null` unless the archive was built on this machine. |
| `error` | Failure. `code` is `upgrade_failed` (exit 1), `needs_source_build` (3), `command_line_tools_missing` (4), or `not_on_crates_io` (5). `next_command` holds the exact command to run next, or `null`. |

`needs_source_build` means the signed release record is valid but lists no archive for this Mac. Run `next_command` (`tapid upgrade --build-from-source`) to consent to a local build. The build takes minutes, runs the crate's build scripts on this machine, and installs only after the same archive checks as a downloaded release. `not_on_crates_io` means the source is not published yet; try again later. Nothing falls back to another source.
