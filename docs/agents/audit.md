# Audit for agents

Verified against `main` at Tapid 0.0.14. Examples with an offline snapshot were run
against a one-record OSV directory and the `npm-import` test fixture.

`tapid audit` checks the **locked** graph for known advisories and reported malware.
It reads `package.json` and `tapid.lock`, never recovers a pending transaction, and
never touches `node_modules` or the store. Run it after the lock is stable, from
the project root or with `--project-dir PATH`.

## Exit statuses

Audit's statuses are its contract in both default and class mode.

| Status | Meaning | Do |
| --- | --- | --- |
| 0 | Coverage complete; no finding at or above the threshold | Proceed |
| 1 | Coverage complete; at least one finding at or above the threshold | Read `data.findings`, plan fixes, do not proceed as clean |
| 2 | Invalid invocation (for example an unknown `--threshold`) | Fix the arguments |
| 3 | Coverage incomplete, or the audit could not run | Not a clean result. Read `errors` and `data.coverage` |

Exit 3 wins over known findings: an incomplete audit that already found something
still exits 3. Treat 3 as "unknown", never as "zero findings".

## Choose a source

| Source | Command | Network | Trust |
| --- | --- | --- | --- |
| None | `tapid --json audit` | none | Exit 3, `data.assessment: not_checked`, `provider: unavailable`, `live_requests: 0`. Use it only to see graph counts |
| OSV snapshot | `tapid --json audit --advisory-db DIR` | none | `provider: osv_snapshot`, `authenticated: false` |
| OSV API | `tapid --json audit --advisory-online` | `https://api.osv.dev` | `provider: osv_online`, `authenticated: false`. Sends only exact name and version of reachable npm-registry packages |
| Signed provider | `--provider-config`, `--provider-trust`, `--inventory-consent`, `--replay-state`, `--credential-mode` together | provider | Needs caller-supplied trusted files outside the project. Tapid ships no production keys. See the [CLI README](../../crates/tapid-cli/README.md#explicit-security-provider-inputs) |

OSV data is unsigned, so Tapid labels results `authenticated: false` and never
stores them as verified evidence. `--advisory-db` and `--advisory-online` conflict
with each other and with the signed-provider options.

Build a snapshot directory outside the project, then audit against it:

```sh
curl -fsSLO https://osv-vulnerabilities.storage.googleapis.com/npm/all.zip
unzip -q all.zip -d /trusted/osv-npm
tapid --json audit --advisory-db /trusted/osv-npm --max-advisory-age 2 --threshold high
```

`--max-advisory-age DAYS` makes the audit incomplete (exit 3) when the newest record
is older than that. One malformed record fails the whole load.

`--ignore-dev` keeps advisories in development-only packages from failing the audit.
Reported malware still fails. Do not use it when the build ships code from
`devDependencies`.

## Read the result

Check in this order:

1. `operation` is `audit` and `schema_version` is 1. Otherwise stop.
2. Exit status (table above). It is authoritative for the verdict.
3. `data.coverage.complete`. `false` always pairs with exit 3. In OSV mode also read
   `data.coverage.unsupported` (packages the source cannot judge) and
   `data.coverage.limitations`.
4. `data.assessment`: `findings`, `below_threshold`, or `not_checked`.
5. `data.findings[]` when the exit is 1.

Fields worth knowing (OSV modes):

| Field | Meaning |
| --- | --- |
| `data.threshold` | `any` (default), `low`, `moderate`, `high` or `critical`; inclusive. Reported malware and unknown severity always meet it |
| `data.findings[].report` | `id`, `severity`, `state`, `summary`, `fixes[].version`. Withdrawn reports are not active findings |
| `data.findings[].subject.package` | Registry, name and exact version |
| `data.findings[].paths` | Bounded dependency paths from the roots. `paths_truncated` marks a shortened list |
| `data.findings[].development_only` | `true` when only `devDependencies` reach the package, `false` when the app does too, `null` when the lock cannot tell |
| `data.findings[].shared_fix` | Lowest listed version that none of the known reports for the installed version cover. Null when there is none. A suggestion: audit again after updating |
| `data.ignored_development_findings` | Advisories that `--ignore-dev` kept from failing the audit. They stay in `data.findings` |
| `data.advisory_source` | Snapshot `digest`, `records`, `newest_modified` (Unix seconds) and `stale` |
| `data.live_requests` | 0 for a snapshot; null for the API |
| `truncated_fields` | JSON pointers to values shortened by display limits. Findings, evidence and failures cap at 100 each; a result shortened there is incomplete and exits 3. A shortened `paths` list is only marked, because every finding is still present |

Example, offline snapshot with one HIGH record matching `parent`:

```text
$ tapid --json audit --advisory-db /trusted/osv-npm --threshold high
exit 1   data.assessment: "findings"   data.coverage.complete: true
         data.findings[0].report: id GHSA-test, severity high, fixes [{version: "9.0.0"}]
$ tapid --json audit --advisory-db /trusted/osv-npm --threshold critical
exit 0   data.assessment: "below_threshold"   data.coverage.complete: true
```

## Coverage limits

- Only packages from `https://registry.npmjs.org` are matched. Packages from other
  registry origins, copied sources and Git sources land in `data.coverage.unsupported`
  (reason `origin_not_covered`) and force exit 3, because a private package that
  shares a public name is a different package. JSR is not covered. Workspace members
  are the project's own source and are not counted; their dependencies are checked.
- Imported npm locks audit with the same sources. Workspace sources and platform
  alternatives that cannot be represented exactly are excluded and counted in
  `data.graph_coverage.excluded_occurrences`.
- At most 1,000 occurrences are prepared per collection in the signed-provider path;
  the rest are unchecked and the audit is incomplete.
- No SARIF output. Deliver the envelope itself with `--result-file`.

## Audit failures

An audit failure still carries a full envelope with `data.assessment: not_checked`.
All exit 3 unless noted.

| Code | Cause | Remediation |
| --- | --- | --- |
| `AUDIT_LOCK_UNREADABLE` | `tapid.lock` is missing or unreadable | Create it with an install, then rerun |
| `AUDIT_LOCK_INVALID` | The lock failed validation | Correct or regenerate the lock; audit never repairs it |
| `AUDIT_LOCK_MISMATCH` | The lock does not match `package.json` | Run `install` or `update` to reconcile, review the diff |
| `AUDIT_MANIFEST_INVALID`, `AUDIT_MANIFEST_UNREADABLE`, `AUDIT_PROJECT_UNREADABLE` | The project inputs could not be read | Fix the file named by `--project-dir` and `package.json` |
| `AUDIT_ADVISORY_DB_INVALID` | The snapshot directory is missing or invalid (observed with one unparseable record) | Rebuild the snapshot |
| `AUDIT_PROVIDER_INPUT_UNREADABLE` | A provider input file cannot be read (observed with a nonexistent `--advisory-db` path) | Pass an existing path outside the project root |
| `AUDIT_ADVISORY_UNAVAILABLE`, `AUDIT_ADVISORY_RESPONSE_INVALID` | The OSV API could not give a complete answer | Retry later or use a snapshot. Do not accept a partial answer |
| `AUDIT_PROVIDER_CONFIG_INVALID`, `AUDIT_TRUST_INVALID`, `AUDIT_CONSENT_INVALID`, `AUDIT_REPLAY_STATE_INVALID`, `AUDIT_PROVIDER_INPUT_IN_PROJECT`, `AUDIT_REPLAY_PLATFORM_UNSUPPORTED` | Signed-provider inputs were rejected, or replay protection is unavailable on this platform | Supply valid trusted inputs outside the project |
| `AUDIT_PROVIDER_UNAVAILABLE` | The configured signed provider could not be set up | Check the provider configuration; coverage was not established |
| `AUDIT_CLOCK_INVALID` | The system clock is invalid, so freshness cannot be judged | Fix the clock |

Result-file delivery: `tapid audit --result-file PATH` writes the same envelope to a
fresh file outside the project and keeps human output; it conflicts with `--json`.
Read it only after Tapid exits, and require one complete newline-terminated JSON
object. A creation or write failure exits 3.
