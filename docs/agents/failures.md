# Failure reasons and remediations

Verified against `main` at Tapid 0.0.14. Codes marked *(observed)* were provoked
against a 0.0.14 build; the rest come from [JSON results](../json-results.md)
and the CLI's code. A code you do not find here is a failure: stop, report the
`code`, `context` and `changes.state`, and do not guess a fix.

Always read, in order: `outcome`, `changes.state`, `retry`, `errors[].code`,
`errors[].context`. `errors[].message` is a fixed summary for humans.

## Package operations

Each result's own `retry` field decides repeat behavior (see the [decision loop](README.md#the-decision-loop)); the right column is the general direction for a code. A null `retry` (seen with `ARGUMENT_INVALID`, `LOCKFILE_INVALID` from `why`, and every `audit` failure) gives no advice and is not permission to repeat.

| Code | Meaning | Do |
| --- | --- | --- |
| `ARGUMENT_INVALID` | Command line rejected before running; no values are echoed | Rerun `tapid COMMAND --help` and fix the invocation *(observed)* |
| `JSON_UNSUPPORTED_COMMAND` | `--json` used with `run`, `upgrade` or `license` | Drop `--json`; for `run` use `--result-file` *(observed)* |
| `INVALID_REQUEST` | A request, such as an edit file, failed validation | Fix the request; workspace parse failures also carry manifest field evidence |
| `MANIFEST_INVALID` | `package.json` is malformed or violates a constraint. `context.declaration` holds the field, `context.comparison` the expected and observed type | Edit the field named in `context`; nothing was changed *(observed)* |
| `MANIFEST_ALREADY_EXISTS`, `MANIFEST_WRITE_FAILED` | `init` met an existing file or could not write. `context.io_kind` and `os_code` for the latter | Pick another path or fix permissions |
| `LOCKFILE_MISSING` | No `tapid.lock` | Run `install` (or `import-package-lock`) to write one *(observed)* |
| `LOCKFILE_INVALID` | The lock failed validation | Regenerate through a supported command; do not hand-edit. `why` on an imported npm lock returned this in the fixture check *(observed)* |
| `NPM_LOCKFILE_MISSING` | `check` found no npm lockfile below PATH | Check PATH; do not report the project as clean |
| `NPM_LOCKFILE_INVALID`, `NPM_LOCKFILE_UNREADABLE`, `NPM_LOCKFILE_UNSUPPORTED` | `check` could not check the lockfiles marked `failed` in `data.lockfiles` | Restore or regenerate them with npm; version 1 needs `npm install --package-lock-only --lockfile-version=3`. Review version changes |
| `LOCK_MANIFEST_MISMATCH` | Manifest changed since the lock was written. `context.comparison` carries expected and observed SHA-256 digests | Run `install` to resolve and review the diff, or revert the manifest; `install --frozen` and `ci` refuse by design *(observed)* |
| `PROJECT_CHANGED` | The manifest changed while a lifecycle command planned | Rerun against current inputs |
| `PROJECT_UNAVAILABLE` | The project directory or workspace cannot be used | Check `--project-dir` and `--workspace` |
| `REGISTRY_CONFIGURATION_INVALID` | Registry routing or configuration is invalid | Fix the configuration; keep credentials bound to their configured origin |
| `REGISTRY_AUTH_MISSING` | The configured credential variable is not set | Supply the credential through its configured environment variable. Do not widen the route or paste a token elsewhere |
| `REGISTRY_METADATA_UNAVAILABLE`, `REGISTRY_TRANSPORT_FAILED` | The registry could not be reached or answered | Check network, proxy and CA variables with `capabilities`; retry later. `outdated` reports these per entry under `data.entries[i].error` with `partial` |
| `REGISTRY_METADATA_INVALID` | The registry returned unusable metadata | Treat as untrusted; do not retry in a loop |
| `RESOLUTION_FAILED` | No candidate satisfies the constraints. `context.requirements` lists each origin, `context.available` the candidate versions | Relax or correct the conflicting declaration named in `context` |
| `PEER_DEPENDENCY_UNSATISFIED` | A peer is `incompatible`, or `missing` where Tapid does not add it. `context.peer` names the requirement, status and provider | Add or change a declaration that provides it, using `context.peer.declaration` when present |
| `INTEGRITY_MISMATCH` | Bytes or digests differ from the lock or registry. `context.comparison` gives kind, expected and observed | Do not bypass. Investigate the source; never pass `--allow-unverified-registry-artifacts` to clear it |
| `ARCHIVE_INVALID` | An archive failed validation | Treat the artifact as hostile; do not extract it by other means |
| `STORE_CONTENT_UNAVAILABLE` | Offline mode needs content the verified store lacks | Populate the store with a networked frozen install, then rerun offline |
| `STORE_BUSY`, `PROJECT_BUSY`, `CACHE_BUSY` | Another process holds the store, project or cache | Wait and rerun. `PROJECT_BUSY` never waits, `STORE_BUSY` waits five seconds, there is no timeout flag |
| `STORE_FAILED`, `MATERIALIZATION_FAILED`, `TRANSACTION_FAILED` | Filesystem or transaction trouble | Read `changes.state` before anything else |
| `RECOVERY_FAILED` | A pending transaction could not be completed | Inspect `changes.paths`; do not delete transaction evidence |
| `CACHE_PATH_INVALID`, `CACHE_MAINTENANCE_FAILED` | A bad cache location, or eviction stopped | Fix the path or filesystem. A stopped eviction reports `committed_cleanup_pending` |
| `INVALID_DATA` | Persisted data failed a check | Report with the typed context |

Warning codes (in `warnings`): `UNVERIFIED_REGISTRY_ARTIFACTS_ALLOWED` means the
unsafe flag was in effect, and `PREVIOUS_TRANSACTION_RECOVERED` means this call
finished an earlier interrupted transaction first. Review the diff in both cases.
`PEER_DEPENDENCY_MISMATCH` means that an indirect dependency runs with a peer version
outside the range it declares, which npm also allows; `warning_details` names both.

### Transaction state decides what you may do next

| `changes.state` | Meaning | Allowed next |
| --- | --- | --- |
| `unchanged` | Nothing in the project changed in this call. It does not prove an earlier call changed nothing | Fix and retry per `retry` |
| `rolled_back` | The attempt was reverted | Fix and retry |
| `committed` | The change is durable | Review the diff; do not repeat the mutation |
| `committed_cleanup_pending` | Durable, but cleanup failed. Exit status is nonzero | Review the diff, resolve cleanup via [Troubleshooting](https://help.limetip.com/tapid/troubleshooting/) guidance, do not repeat |
| `recovery_required` | An interrupted operation needs recovery | `status`, then an install that recovers it. No other mutation first |

## Status blockers

`tapid --json status` fails with `data.blockers[].code` while keeping `data`. Fix
blockers in this order: manifest, workspace, lock, recovery.

| Blocker | Meaning | Do |
| --- | --- | --- |
| `MANIFEST_INVALID_OR_MISSING` | `package.json` cannot be read | Fix or create it (`init`) |
| `WORKSPACE_INVALID`, `WORKSPACE_DISCOVERY_LIMIT`, `WORKSPACE_SELECTION_INVALID` | Workspace layout or `--workspace` name is wrong | Fix patterns, or select an exact member name. The limit is 128 manifests |
| `UNSUPPORTED_SPEC`, `UNSUPPORTED_OVERRIDE`, `MANIFEST_COMPATIBILITY_BLOCKER`, `WORKSPACE_COMPATIBILITY_BLOCKER` | A declaration uses a form Tapid does not support. `location` is a JSON pointer | Change the declaration; stop if the project depends on it |
| `REGISTRY_CONFIGURATION_INVALID` | Registry config invalid | Fix the registry configuration |
| `LOCKFILE_MISSING` | No lock | Install to create one *(observed)* |
| `LOCKFILE_UNREADABLE`, `LOCKFILE_INVALID` | Unusable lock | Regenerate through a supported command |
| `LOCK_MANIFEST_MISMATCH`, `LOCK_WORKSPACE_MISMATCH`, `LOCK_ROOT_BINDINGS_INVALID` | Lock and manifests disagree | Run `install`/`update` and review the diff *(observed for the first)* |
| `LOCK_REPLAY_UNSUPPORTED` | The lock cannot be replayed, such as a legacy schema | Regenerate with `install` or `update` |
| `INSTALLATION_NOT_MANAGED` | `node_modules` was not produced by Tapid | Inspect `node_modules` and ask the project owner before replacing a tree Tapid did not create |
| `RECOVERY_REQUIRED`, `RECOVERY_STATE_INVALID` | A transaction is pending or its state is invalid | Recover with an install; never delete journal files |
| `SNAPSHOT_CHANGED` | Files changed during the inspection | Rerun `status` |

`INSPECTION_TRUNCATED` in `errors` means limits cut the report short; a truncated
inspection exits 1. Locations are display text: use the lossless `project_path`,
never a shortened pointer, for automatic edits.

## Run refusals

`tapid run SCRIPT --result-file PATH` reports `outcome: prelaunch_failure`,
`execution_failure` or `completed`. For `error.code: unsupported-containment`,
`error.reason` and `error.remediation` come from the same table as
`capabilities`, and no child process started (except `CONTAINMENT_UNAVAILABLE`,
which can follow process creation: read `error.completion`). A reason never
relaxes the refusal. The CLI returns the remediation sentence itself; below is
what each reason means.

| `reason` | Remediation (as the CLI states it) |
| --- | --- |
| `PLATFORM_UNSUPPORTED` | Run on Linux x86_64 or aarch64, macOS or Windows, or avoid commands that execute package code |
| `ASSURANCE_LEVEL_UNSUPPORTED` | Use `assurance = "restricted"` in the run profile, or run where the level is supported. macOS reports `managed-tree` this way |
| `LANDLOCK_UNAVAILABLE` | Use Linux 5.13 or newer with landlock in the `lsm=` list |
| `LANDLOCK_ABI_TOO_OLD` | Use Landlock ABI 3 or newer (about Linux 6.2) |
| `SECCOMP_UNAVAILABLE` | Run on x86_64 or aarch64 with seccomp; some outer sandboxes such as gVisor lack it |
| `SET_ID_CREDENTIALS` | Run Tapid without set-user-ID or set-group-ID credentials |
| `NAMESPACE_TOOL_MISSING` | Install util-linux so `/usr/bin/unshare` or `/bin/unshare` exists |
| `USER_NAMESPACES_UNAVAILABLE` | Enable unprivileged user namespaces (`user.max_user_namespaces` above 0), or run as root in a container that allows namespaces |
| `CGROUP_V2_UNAVAILABLE` | Use a host or container with the unified cgroup v2 hierarchy at `/sys/fs/cgroup` *(observed: the cloud sandbox this was written in)* |
| `CGROUP_DELEGATION_UNAVAILABLE` | Run in a delegated cgroup v2 subtree with the memory and pids controllers, for example `systemd-run --user --scope -p Delegate=yes` |
| `RESOURCE_LIMITS_UNSUPPORTED` | Remove timeout, output, process and memory limits from the profile, or use `managed-tree` on a host that supports it |
| `REQUIRED_LIMITS_MISSING` | Configure `timeout-seconds`, `max-output-bytes` (16 MiB or less), `max-processes` and `max-memory-bytes` in the profile |
| `CONTAINMENT_UNAVAILABLE` | Unclassified. Run `tapid --json capabilities` to see which prerequisite is missing |

Other `run` codes before launch: `PROJECT_UNAVAILABLE`, `WORKSPACE_INVALID`,
`MANIFEST_INVALID`, `SCRIPT_MISSING`, `CONFIG_UNAVAILABLE`, `CONFIG_INVALID`,
`PROFILE_MISSING`, `PERMISSIONS_INVALID`, `REGISTRY_CONFIGURATION_INVALID`,
`ENVIRONMENT_INVALID` and `PREPARATION_FAILED`. They name the input to fix. A
`completed` outcome includes a nonzero child exit: read `receipt.termination`
and the exit status.

## Before you retry anything

1. The same command with the same inputs cannot change a `retry: after_correction`
   result. Change something named in `context` first.
2. Never clear `INTEGRITY_MISMATCH`, `REGISTRY_AUTH_MISSING` or a containment
   refusal by loosening verification, credentials or sandboxing.
3. After a lost response or killed process, run `tapid --json status` before any
   mutation.
