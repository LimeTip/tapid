# ADR 0014: OSV as an unauthenticated public advisory source for audit

Status: Accepted
Date: 2026-12-11
Amended by: [ADR 0021](0021-known-malware-check.md), which asks OSV about known malware
during install, and [ADR 0024](0024-security-fixes-skip-the-cooldown.md), which lets
advisories end a cooldown. Audit is unchanged.

## Context

`tapid audit` ([#313](https://github.com/LimeTip/tapid/issues/313)) checks the
locked dependency graph, but its only data source is signed `tapid-security-v2`
evidence from a configured issuer. No issuer exists yet, so every audit returns
`not_checked` and exits 3. Security agents in CI pipelines need a usable
known-vulnerability check now. They often run without a home directory, without
network access, or with network access only through a proxy.

[OSV](https://ossf.github.io/osv-schema/) is an open, documented advisory format.
The OSV project publishes the full npm advisory set as a downloadable archive and
offers a query API. It includes GitHub Security Advisories and the OpenSSF
malicious-packages reports (`MAL-` identifiers). The data is not signed.

## Decision

Add OSV as a second audit source, separate from signed evidence:

- **Offline first.** `tapid audit --advisory-db DIR` reads a caller-supplied
  directory of OSV JSON records, for example the extracted npm archive. Tapid
  never downloads, caches or updates the snapshot itself in this mode, and makes
  no network request.
- **Online by explicit opt-in.** `tapid audit --advisory-online` queries the
  OSV API (`/v1/querybatch`, then `/v1/vulns/{id}`) for the exact name and
  version of each reachable package locked from the public npm registry. Without
  the flag, audit makes no live request. It never sends packages from other
  registry origins, credentials, project paths or workspace names. Any transport
  failure, paginated result or malformed record fails the audit with exit 3.
- **Exact origin.** OSV's `npm` ecosystem describes the public npm registry. Only
  packages whose locked origin is `https://registry.npmjs.org` are matched.
  Packages from other origins, copied sources and Git sources are reported as
  `unsupported` and make coverage incomplete. A private package with a coinciding
  name is never matched against a public advisory.
- **Labelled trust.** OSV results are reported with `provider: "osv_snapshot"`
  and `authenticated: false`, the snapshot digest and the newest record time.
  They are never presented as verified evidence, never stored as replay state,
  and do not feed install-time policy. They inform the audit result and its exit
  code only.
- **Same result contract.** OSV matches use the existing audit finding fields:
  report ID, revision (`modified`), classification (`MAL-` records, and
  GitHub-reviewed records with a `MAL-` alias or CWE-506, are `reported_malware`;
  others are `advisory`), state (`withdrawn` records are
  withdrawn), summary, severity and fixed versions. Severity comes from the
  record's `database_specific.severity` when it is one of `low`, `moderate`,
  `high` or `critical`. Otherwise it is unknown, which always meets the
  threshold, so missing data cannot hide a finding.
- **Same exit codes.** 0 when complete with nothing at or above the threshold,
  1 when findings meet the threshold, 3 when coverage is incomplete, 2 for
  invalid usage.
- **Read-only.** Audit opens no store, transaction or project write, and runs no
  package code. Snapshot inputs inside the audited project are rejected, so an
  untrusted project cannot supply its own advisory data.

Matching uses OSV `SEMVER` ranges (`introduced`, `fixed`, `last_affected`) and
explicit `versions` lists, compared with SemVer precedence. A record with an
unsupported range type for a package it names makes that package's result
partial instead of silently clean.

## Alternatives considered

**Wait for signed provider evidence.** Rejected as the only path: no provider
exists yet, and audit is useful now. Signed evidence remains the preferred source
once available, and both sources can run in one audit.

**npm's bulk advisory endpoint.** Rejected: it is registry-specific, has no
offline snapshot and does not include malicious-package reports.

**Wrap OSV data in the signed envelope.** Rejected: Tapid would be signing data
it did not produce, which ADR 0011 forbids implying.

## Consequences

- Agents can run a meaningful, offline, read-only audit with no account, home
  directory or network.
- OSV completeness and accuracy are OSV's. A clean result means no known
  findings in the supplied snapshot at its stated age, not that a package is safe.
- Operators are responsible for refreshing the snapshot. Audit reports its age so
  a pipeline can reject stale data.
- Projects using a private registry for some packages get exit 3 until those
  origins have a source. This is deliberate: unchecked packages are not clean.

## Amendment: fewer false alarms

An audit that fails on everything gets ignored, so the report separates what matters:

- Human output groups advisories by installed package and names one version that
  clears them. JSON keeps every report.
- `--ignore-dev` is opt-in. It covers advisories only in packages that nothing but
  `devDependencies` reaches. Reported malware always fails. When the lock cannot
  prove the split, nothing is ignored.
- A workspace member is the project's own source, so it no longer counts as a package
  from an uncovered origin. Every workspace otherwise got exit 3.
- A shortened list of example paths no longer makes a complete audit incomplete.
  Every finding is still delivered, and larger projects otherwise always got exit 3
  from `--json`, whatever the threshold.
