# ADR 0024: Public advisories can end the cooldown of a security fix

Status: Accepted (2026-12-31). The owner keeps the 24 hour cooldown and lets only the
lowest fixed version skip it. Amends [ADR 0016](0016-release-age-policy.md), which said
that OSV must never release a version.

## Context

The release-age rule holds back every version published less than 24 hours ago. That
includes the fix for a vulnerability that is already being exploited. The security fast
path of ADR 0016 needs a configured, signed provider, so most projects waited a day for
an urgent fix, or wrote an exception by hand.

OSV republishes GitHub's advisories. They name the fixed version, but they are not
signed, and a maintainer writes the first draft. Someone who takes over a package can
publish a malicious version and claim that it fixes something.

GitHub's staff review an advisory before it enters the global database, and OSV carries
that as `github_reviewed` with a time. From July 2025 to June 2026, 198 of 1,151 high and
critical npm advisories were reviewed while a fixed version was still inside its cooldown.

## Decision

Once a graph is resolved, or cannot be, Tapid asks OSV about packages that have a version
inside the cooldown. A version stops waiting only when all of these hold:

- An active `GHSA-` advisory, reviewed by GitHub, covers the newest older version that is
  not held back and can be installed on this platform. That is the version the project
  would get instead. For a stable version, the older one is stable too.
- The severity is high or critical. Others can wait a day.
- This is the exact lowest version that fixes it. "Fixed in 1.3.0 and later" admits 1.3.0
  alone, so a malicious 1.3.1 published on top of the fix still waits.
- GitHub reviewed the advisory after this version was published. A version number that is
  announced before it exists proves nothing about what is later published under it.
- The advisory is not a malware report, and no advisory covers this version that does not
  also cover the older one.
- Only its age holds the version back. A version that lost its provenance stays held back.

The graph is then resolved again with that version available. The checks for known malware
([ADR 0021](0021-known-malware-check.md)) and for a changed source
([ADR 0022](0022-provenance-source-comparison.md)) still apply to what is selected.

**Setting.** `security-fixes = "release" | "wait"` in `[policy.release-age]`, default
`"release"`. `"wait"` sends nothing for this rule. An advisory cannot do more than end the
cooldown early, and turning it off only makes the rule stricter.

**No answer.** If OSV cannot be reached or its answer is invalid, the fix waits. The
install goes on and the report says why in `fast_path_unavailable`. After a failure the
same install does not ask again.

**What is sent.** The name, the held-back version and the older version, only for packages
on `https://registry.npmjs.org`. As in ADR 0021, scoped packages whose route has a
`token-env` may be private and are not sent.

**Where it applies.** Every command that resolves versions, and `tapid check --online`.
Offline and frozen installs select nothing new and ask nothing.

## Trust boundaries and limits

- The review by GitHub is the only thing between a false advisory and an early release.
  Someone who controls a package and also gets a false high-severity advisory past that
  review within a day can have one version used early. Without the advisory they would
  have to stay unnoticed for 24 hours.
- Tapid trusts OSV and the connection to it for this. OSV's answers are unsigned, so
  whoever controls them can release a version from the cooldown, but not from the other
  rules.
- Publication times are the registry's claims, as in ADR 0016.
- Until GitHub has reviewed the advisory, its fix waits like any other version.
- Versions already in `tapid.lock` do not change until `tapid update` or a changed
  manifest selects again.
- An organization's rules ([ADR 0020](0020-organization-rules.md)) cannot set
  `security-fixes` yet.
- JSR has no advisories in OSV, so JSR versions always wait.

## Alternatives considered

- **Require provenance too.** It would rule out a stolen publishing token. Only 69 of the
  198 fixes had it. The React packages fixed for CVE-2025-55182 did not.
- **A signed list of fixes, kept by Tapid.** It removes the trust in OSV, but someone has
  to review every advisory within hours and protect a signing key. The list would be built
  from the same advisories.
- **Keep the notice only.** ADR 0016's hints tell a person about the fix. Unattended runs
  still wait.
- **A shorter cooldown.** It weakens the rule for every version to help a few.
