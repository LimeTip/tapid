# ADR 0022: Compare where attested versions were built

Status: Accepted (2026-12-31).

## Context

[ADR 0019](0019-provenance-downgrade-policy.md) holds back a new version that lost its
provenance. An attacker with a stolen publishing account can avoid that rule by building
the malicious version in a repository of their own: npm then adds valid provenance, which
names that repository. The registry metadata only says that an attestation exists, so the
difference shows only in the verified attestation.

## Decision

The provenance rule also compares sources. When resolution selects an npm version that
reports an attestation, was published within the rule's window and is not in
`tapid.lock`, Tapid fetches and verifies its attestation and that of one earlier version
([ADR 0017](0017-npm-provenance-verification.md) describes the verification). The version
is held back with `PROVENANCE_SOURCE_CHANGED` when both the repository and its owner
differ, and resolution runs again without it. Mode, window, exceptions, flags and
organization rules are those of ADR 0019.

- **Numbers, not names.** GitHub's certificates carry the numeric ID of the repository
  and of its owner. A renamed or transferred repository keeps its ID, and an account that
  takes over a released name gets a new one. A match on either ID is enough.
- **Which earlier version.** The latest attested version published at least 30 days
  before the new one, otherwise the oldest attested version. An attacker who publishes
  twice would otherwise be compared with their own first version.
- **Only selected versions.** Comparing every candidate would fetch thousands of
  documents. A selected version costs at most two requests of about 16 KB. A hold can
  select another version, which is then compared too.
- **When the comparison is not possible.** The version is allowed and listed under
  `unchecked` with `PROVENANCE_SOURCE_UNCHECKED` and the cause. Attestation endpoints of
  mirrors are often missing, and stopping installs there would push people to turn the
  rule off.

Measured on 2026-12-31 on 3,974 attestations of 500 popular packages: 35 repository
changes in 32 packages. Each kept the repository ID or the owner ID, so the rule would
have held back none of them.

## What this does not do

- A malicious version built by the package's own compromised workflow has the expected
  repository and passes.
- A repository that really moves to another owner and also gets a new ID is held back
  until the window ends or an exception is added.
- A package whose first attested version is recent has little history to compare with.
- `tapid check --online`, versions already in `tapid.lock`, offline and frozen replay,
  and JSR packages are not compared.
- An attacker who can make the attestation request fail avoids the comparison. The
  install output says how many versions were not compared and names one, and the JSON
  report lists them.
