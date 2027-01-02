# Command cheat sheet

Verified against `main` at Tapid 0.0.14. Prefix every command with `--json` except
`run`, `license` and `upgrade` (see the last table). Result shapes are in
[JSON results](../json-results.md); this page tells you which command to pick and
what it can change.

## Read-only commands

Safe to run at any time. None install, activate or delete anything.

| Command | Answers | Network | Notes |
| --- | --- | --- | --- |
| `capabilities` | What this machine supports | none | Exits 0 even when containment is unavailable. `project` is null |
| `status` | Is the project ready for a local install | none | Exit 1 when `data.assessment` is `blocked`. Does not open the store or recover |
| `manifest validate [PATH]` | Is `package.json` valid | none | |
| `lock verify` | Is `tapid.lock` structurally valid | none | Checks schema and consistency, not manifest agreement or store contents |
| `lock inspect SNAPSHOT`, `lock compare BEFORE AFTER` | What a saved lock contains, and what changed between two | none | Take explicit lock files; no project or store needed. Follow continuation tokens; only a complete unfiltered result proves selections unchanged |
| `why PACKAGE` | Which dependency paths pull a package in | none | Confirmed absence: `data.not_found: true` and exit 1. A bounded search that hit its limit is `partial`, exit 0. An imported npm lock returned `LOCKFILE_INVALID` in the 0.0.14 fixture check |
| `explain PACKAGE@VERSION [--artifact-file PATH]` | Integrity and provenance evidence for one exact version | registry metadata, or none with `--registry-metadata` | A byte mismatch is `INTEGRITY_MISMATCH` with evidence in `data` |
| `check [PATH] [--online]` | Which npm-locked packages Tapid would block; with `--online`, also known vulnerabilities | none | After 0.0.16. Needs no Tapid project. Offline without `--online`, and then checks install scripts only. `--online` sends public npm package names to npm, and names with versions to OSV: use it only when the user accepts that. Exit 0 even with findings unless `--fail-on-findings`, which reviewed `[[check.exceptions]]` in `tapid.toml` can excuse. Add an exception only when the user approves it. Exit 1 when a lockfile or lookup failed. Never report zero findings as safe |
| `audit` | Known advisories for the locked graph | none without a source | [Audit](audit.md). Exits 0, 1, 2 or 3 |
| `outdated` | Declared and locked versus registry versions | registry metadata | Can recover an interrupted transaction first. Partial metadata cannot prove freshness |
| `cache`, `cache info` | Store location and sizes | none | `--store-dir PATH` selects another store |

## Commands that change the project

All of these run one recoverable transaction over `package.json`, `tapid.lock` and
`node_modules`. Read `changes.state` and `retry` after each, never the exit status alone.

| Command | Changes | Preview |
| --- | --- | --- |
| `install` (alias `i`) | Replays the lock; resolves if the manifest changed or no lock exists | `--dry-run` |
| `ci` | `node_modules` only. Requires a native lock that agrees exactly with the manifests; keeps manifest and lock bytes | none |
| `add PACKAGE...`, `remove PACKAGE...` | Declarations, lock, `node_modules` | `--dry-run` |
| `update [PACKAGE...]` | Lock selections. Named updates keep unrelated pins; unnamed refreshes all. Review the lock diff | `--dry-run` |
| `edit-dependencies --file edits.json` | Mixed-section edits as one plan (at most 256 edits, 1 MiB) | validated before write; see [structured edits](../json-results.md#structured-dependency-edits) |
| `prune` | Rebuilds `node_modules` from the lock | none |
| `import-package-lock FILE` | Writes `tapid.lock` from an npm v3 lock, offline. `verification: pending` | none |
| `init [PATH]` | Creates `package.json`; never overwrites | none |
| `tool install/list/update/remove` | Standalone tools in separate locked environments | none |
| `cache clean`, `clean` | Evicts published store entries | preview by default; `--yes` deletes |

### Install modes

| Goal | Command | Downloads | Lock |
| --- | --- | --- | --- |
| Install what the manifest declares | `install` | yes | Replays a matching lock; resolves only necessary changes |
| Exact replay, cold store | `install --frozen` | pinned HTTPS archives only | Unchanged bytes; verifies SHA-512 and tree digest |
| Exact replay, no network | `install --offline --frozen` | none | Needs a complete verified store |
| CI from a native lock | `ci` | pinned artifacts unless offline | Unchanged bytes |
| CI, no network | `ci --offline` | none | Needs a complete verified store |
| Refresh selections | `update` | yes | Rewritten; review the diff |

`--offline` forbids downloads; `--frozen` alone does not. Dependency lifecycle
scripts are denied by default, and never run offline, frozen, in CI or from an
imported lock. Do not pass `--allow-unapproved-dependency-scripts`,
`--unsafe-no-dependency-sandbox` or `--allow-unverified-registry-artifacts`
unless the task's owner approved that exact flag.

## Commands without a global JSON result

| Command | Why | Use |
| --- | --- | --- |
| `run SCRIPT` | Runs project code with child output on stdout/stderr | `tapid run SCRIPT --result-file PATH` writes a separate JSON result. Refusals carry `error.reason`; see [Failure reasons](failures.md#run-refusals) |
| `upgrade` | Replaces the executable | `--dry-run` checks release inputs. Human output only |
| `license` | Prints the license | |

`--json` with these exits 1 with `JSON_UNSUPPORTED_COMMAND` before anything runs.

## Exit statuses

Default mode (nothing set):

| Status | Meaning |
| --- | --- |
| 0 | Success (including `partial` outcomes, `capabilities` without containment) |
| 1 | Any other handled failure; `status` blockers; `why` confirming absence |
| 2 | Invalid arguments (`ARGUMENT_INVALID`) |
| 3 | `audit` only: coverage incomplete or the audit could not run |
| 130 | Cancelled |
| other | `run` forwards the child's status |

With `TAPID_EXIT_CODES=classes`, JSON package results map the envelope to a status.
`audit`, `run` and cancellation keep their own statuses. Any other value of the
variable exits 2 before the command runs.

| Status | Meaning | Next step |
| --- | --- | --- |
| 0 | Success | Continue |
| 1 | Failure without a more specific class, including `status` blockers | Read `errors[].code` |
| 2 | `ARGUMENT_INVALID` or `JSON_UNSUPPORTED_COMMAND` | Fix the invocation |
| 3 | `retry: after_correction` | Fix the named input, rerun once |
| 4 | `retry: after_contention` | Wait, rerun |
| 5 | `retry: recover_first` | `status`, then recover |
| 6 | `retry: do_not_repeat` | Review the committed change; do not repeat it |
| 8 | Success with a negative answer (`why` confirming absence) | Treat as an answer, not an error |

Statuses 7 and 9 to 63 are reserved: treat them as an unclassified failure and read the envelope.
In class mode, `audit` still uses 0, 1, 2 and 3 as above, so status 3 means two
different things there. Select the command's table by `operation`, or read the
envelope.

## Environment variables that matter

| Variable | Effect |
| --- | --- |
| `TAPID_EXIT_CODES` | `default` or `classes`, see above |
| `TAPID_CA_BUNDLE`, `SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS` | PEM bundle added to the public roots; first non-empty wins. An unreadable bundle fails closed. TLS verification cannot be disabled |
| `HTTPS_PROXY`, `NO_PROXY` | Honored for registry HTTP. `capabilities` lists which are set, never their values |
