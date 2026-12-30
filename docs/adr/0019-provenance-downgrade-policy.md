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
`[[policy.provenance.exceptions]]` with an exact `package`, `version`, `reason` of up to
256 bytes and `expires`. The layers, the unattended-flag limit and the report fields
`source` and `bypasses` are the release-age rule's. `tapid install` accepts
`--provenance-policy` and `--provenance-bypass`. The rule is on by default. A project
that commits no section gets `enforce`, and the report says `source: "default"`.

A candidate that reports no SLSA provenance is held back when an earlier version in its
release line reported it, or when it is a new highest version and any earlier version did. It is excluded from resolution like a platform mismatch,
so the newest older compatible version is selected, or resolution fails before any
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
- **Undici.** 16 of the 21 are undici 6.x and 7.x releases published without provenance
  between 2024 and 2025 by the maintainers, after attested releases in the same line
  (for example 6.19.3 to 6.22.0, 7.2.0, 7.6.0). They include 6.21.1, a security fix
  for CVE-2025-22150. Holding them back is a false block with a safety cost: the newest
  older attested version in that line, 6.19.2, is vulnerable. Maintainers who ship some
  releases without provenance get this until they add provenance or an exception is
  added; the install output prints the exception to add. The real-project lane should
  measure this before the default ships.
- **No publication time.** A candidate without a time in a line with provenance cannot be
  ordered. It is allowed and listed under `unchecked`.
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
- An attacker who publishes with valid provenance from their own repository passes. So does
  a release on an older line that never had provenance. Tying the verified source
  repository to earlier versions covers the first and is planned.
- A maintainer who stops publishing with provenance is held back until an exception is
  added. That is the intended cost; exceptions are exact, expiring and reported.

## Consequences

Packages that dropped provenance fall back to their last attested version, with the
reason and the exact exception to add in the install output. The rate of false holds is
worth watching in the real-project lane before the default ships in a release.
