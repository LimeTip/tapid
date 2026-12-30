# ADR 0019: Hold back versions that lose npm provenance

Status: Accepted (2026-12-30). The owner approved blocking installs on a provenance
downgrade after the v0.0.16 release, and chose to turn it on by default.

## Context

A stolen npm publish token publishes from a laptop or another CI system, so the new
version has no provenance even when the package's earlier releases had it. Provenance
that disappears is a cheap signal for that attack. [ADR 0017](0017-npm-provenance-verification.md)
verifies one attestation on request. This ADR uses what the registry already reports to
keep such a version out of resolution, like the release-age rule of
[ADR 0016](0016-release-age-policy.md).

## Decision

`[policy.provenance]` in `tapid.toml` takes `mode = "enforce" | "warn" | "off"` and
`window` and `[[policy.provenance.exceptions]]` with an exact `package`, `version`, `reason` of up to
256 bytes and `expires`. The layers, the unattended-flag limit and the report fields
`source` and `bypasses` are the release-age rule's. `tapid install` accepts
`--provenance-policy`, `--provenance-window` and `--provenance-bypass`. The rule is on by default. A project
that commits no section gets `enforce`, and the report says `source: "default"`.

A candidate that reports no SLSA provenance is held back, while it is recent, when an earlier version in its
release line reported it, or when it is a new highest version and any earlier version did. It is excluded from resolution like a platform mismatch,
so another compatible version is selected, possibly an older one, or resolution fails before any
download with candidate exclusion `provenance_downgrade`, code `PROVENANCE_DOWNGRADE`
and an exception snippet.

- **Where the claim comes from.** The packument's `dist.attestations.provenance`
  predicate type, which npm adds only for SLSA provenance. The registry-signed "publish"
  attestation under the same URL does not count. The rule fetches nothing extra: the
  release-age rule already requests the full packument, which carries publication times.
- **Order is registry time, not semver.** A patch published after an attested release is
  judged against it, so a back-dated or backported version cannot dodge the check.
- **When a version is held back.** Two cases. An earlier version in the same release
  line (the same major version, or the same minor below 1.0) had provenance. Or the
  candidate is a new highest version, above every version published before it, and any
  earlier version had provenance. The second case is what `latest` resolves to, so a
  stolen token publishing a new major is caught, which the line rule alone misses.
- **Why not "any lower version had it".** Measured on 2026-12-30 against 42 popular
  packages (24 had provenance somewhere), counting versions held back:
  - same line only: 21 versions in 5 packages.
  - same line, plus new highest version (chosen): 22. The addition is undici 7.0.0.
  - every earlier, lower version, across lines: 27. It adds axios 0.29.0 to 0.30.3, old
    line security releases, and undici 7.0.0.
  No rule held back a `latest` tag. Comparing across lines holds back backports to old
  lines whose maintainers never used provenance there, which sends users to older,
  vulnerable versions. The chosen rule covers the new-major takeover without that.
- **Window.** A version is held back only while it is recent. `window` is a number of
  seconds, 30 days by default, or `"always"` for the strict rule. After the window the
  version is allowed and listed under `aged` in the report and in the install output.
  Most malicious releases are found and removed within hours or days. A legitimate
  release without provenance, such as a security fix, should not be held back for good,
  because the fallback is an older and possibly vulnerable version. Unattended runs can
  lengthen the window but not shorten it, like the other flags (`--provenance-window`).
- **Undici.** 16 of the 22 versions are undici 6.x and 7.x releases published without
  provenance in 2024 and 2025, after attested releases in the same line. They include
  6.21.1, a security fix for CVE-2025-22150, and the newest attested version in that
  line, 6.19.2, is vulnerable. Without a window the default would choose the vulnerable
  version over its fix. With the 30 day window none of the 22 is held back today, and a
  version published yesterday without provenance still is. The window is the cost of
  that safety: an attack that stays undetected for longer than the window passes.
- **Saying so.** A held-back version is left out of resolution, so another compatible
  version is selected, possibly an older one. The report carries `consequence` (an older
  version may lack recent fixes, including security fixes), `rejected` with `attested_before`, and the candidate exclusions; the
  install output prints the same, plus the exception to add.
- **No publication time.** A candidate without a time cannot be ordered. When its line has
  provenance, or it is above every other version and some version has provenance, it is
  allowed and listed under `unchecked`.
- **Held-back versions are not a baseline.** A version this rule holds back does not count
  as published history when a later version is checked for being a new highest version.
  Otherwise a stolen token could publish an absurdly high version first, have it held back,
  and use it to let a plain new major through.
- **Unchanged.** Versions already in `tapid.lock`, offline and frozen replay, registries
  that report no attestations (JSR, most mirrors) and packages that never had
  provenance. Only `tapid install` takes the flags.

## What this does not do

- It does not verify. A held-back or allowed version has not had its attestation
  checked; the metadata claim is trusted like the registry's integrity value, and a
  compromised registry defeats it. `tapid explain --provenance` verifies one version.
  Fetching and verifying the selected versions, with an `unavailable-attestations`
  setting for an unreachable attestation endpoint and a stale-root rule, is the next step.
  This rule needs neither, because it fetches no attestation, so ordinary installs gain
  no new network failure.
- An attack that stays undetected for longer than the window passes, as does a malicious
  release that a maintainer's compromised pipeline publishes with provenance.
- An attacker who publishes with valid provenance from their own repository passes. So does
  a release on an older line that never had provenance. Tying the verified source
  repository to earlier versions covers the first and is planned.
- A maintainer who stops publishing with provenance is held back until the window ends or
  an exception is added. With `window = "always"` only an exception releases it. That is
  the intended cost; exceptions are exact, expiring and reported.

## Consequences

Packages that dropped provenance fall back to their last attested version, with the
reason and the exact exception to add in the install output. The rate of false holds is
worth watching in the real-project lane before the default ships in a release.
