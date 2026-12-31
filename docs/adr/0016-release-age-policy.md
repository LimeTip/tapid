# ADR 0016: Release-age cooldown in the checked-in project policy

Status: Accepted (2026-12-27). The owner chose a 24 hour default and asked that the
security fast path allow only the lowest fixed version. Amended 2026-12-30: the rule is
on by default for every project, replacing the original opt-in. Amended 2026-12-31 by
[ADR 0024](0024-security-fixes-skip-the-cooldown.md): a GitHub-reviewed advisory can end
the cooldown of the version that fixes it.

## Context

Most malicious npm releases are removed within a day, and a freshly published version
is the riskiest one to resolve. Agents run Tapid unattended and resolve new versions
without a person looking at them. Issue #315 asks for reviewable project security
requirements that deny before hooks or activation, and #301 asks for narrow, typed
constraints rather than a policy language.

Two checked-in files exist. `tapid.lifecycle.toml` approves exact hook bytes and is
folded into build recipe keys, so changing a cooldown there would invalidate verified
builds. `tapid.toml` already holds registry routing and the `[security]` rules.

## Decision

One rules file: `tapid.toml`. The release-age rule is `[policy.release-age]` beside
`[security]`. `tapid.lifecycle.toml` stays the hook-approval ledger and gains no rules.
Every rule takes `mode = "enforce" | "warn" | "off"`. `[security]` now uses the same
words in place of `required` and `advisory`.

Layers, weakest authority last: committed `tapid.toml`, then flags. A flag layer may
always tighten. It may relax (warn or off, a shorter cooldown, a bypass) only when
Tapid runs at a terminal and `CI` is unset. Agents and CI weaken policy only through a
reviewed change to the committed file. Organization rules are a layer over the
committed file, described in [ADR 0020](0020-organization-rules.md). User configuration is
not implemented.

The rule is on by default. A project that commits no `[policy.release-age]` gets
`enforce` with a 24 hour cooldown, and the report says `source: "default"`. A project
turns it off, or changes it, in `tapid.toml`; an unattended flag cannot turn it off.
Versions already in the project's lockfile are never held back, so adopting the default
does not downgrade an existing project and `update` can only add newer, older-enough
versions. The two gaps that blocked the default are closed as follows.

Unknown publication time. `unknown-publication-time = "report"` (default) allows the
version and lists it as unchecked in the report, with a count; `"deny"` holds it back
under `enforce`. npm's abbreviated metadata has no times, so the rule fetches the full
packument instead. JSR's npm-compatible endpoint already returns times, so JSR
candidates are checked like any other and are not held back wholesale.

A held-back version is excluded from resolution like a platform mismatch, so an older
compatible version is selected or resolution fails before any download, hook or
activation. Locked selections, offline replay and frozen installs are unchanged.

Exceptions in the file name one exact `package@version`, a reason of up to 256 bytes
and an expiry. A flag bypass is the same exact identity plus a reason. Reports list
every bypass with its source and reason.

Security fast path: a candidate skips the cooldown only if it equals the lowest version
that fixes an advisory affecting the currently selected version. A fix range such as
"1.3.0 and later" admits 1.3.0 alone. Evidence must come from authenticated advisory
data, or meet the stricter conditions of
[ADR 0024](0024-security-fixes-skip-the-cooldown.md) for public advisories. The only
authenticated source is the configured security provider, which needs explicit `--provider-config`, `--inventory-consent`, `--provider-trust`,
`--replay-state` and `--credential-mode` (the `audit` inputs). When the evidence cannot
be used, the report carries `fast_path_unavailable` with a stable code, and an urgent fix
waits out the cooldown unless an expiring exception allows it.

Advisory hints. `advisory-hints = "osv"` in `[policy.release-age]` (default `"off"`) makes
`tapid install` ask OSV, after resolution, whether a held-back version fixes an advisory
in the version the project uses, and print that as a notice. It sends the exact name and
locked version of packages that had a version held back, at most 100, only for the
public npm registry, and nothing otherwise. OSV is unsigned and a maintainer can publish
an advisory, so the notice never releases a version, never adds an exception and never
feeds the fast path. If OSV is unreachable the report says so and nothing else changes.

## Trust boundaries and limits

- Publication times are registry claims. Unknown time is reported, and denied only
  with `unknown-publication-time = "deny"`; a future time counts as zero age. A
  registry that lies old, or omits times, defeats the rule, which is why unchecked
  candidates are listed rather than passed silently.
- The terminal check is a guardrail. An agent with a pseudo-terminal looks interactive.
  The committed file is the reviewable path.
- Fixtures and copied sources are operator-supplied and not evaluated.
- Only `tapid install` takes the flags; other commands honor the committed policy.
- Times come from the cheapest source that proves the age. The abbreviated document
  carries the packument's `modified` time, which the registry sets on every write and
  which is never earlier than any version's publication. When `modified` is older than
  the cooldown, every version is at least that old and the abbreviated response is
  enough; each version is stamped with `modified`, which can only understate its age.
  A package whose full document exceeds the response bound, with times that exist but
  cannot be fetched, is a different case from a registry that sends none. A publisher
  can provoke it, and it arises exactly when a new version has just been published, so
  it is not allowed silently: under `enforce` versions that are not in `tapid.lock` are
  held back with `POLICY_RELEASE_AGE_TIMES_UNAVAILABLE` (exclusion
  `release_age_times_unavailable`), under `warn` they are kept with a warning, and an
  exception still allows one version. The report counts them in `times_unavailable_count`.
  Only packages touched inside the cooldown, 1 of 114 in the vite fixture, fetch the
  full packument (react 7.2 MB, `@types/node` 11 MB, vite 39 MB). Lock replay, offline
  and frozen installs fetch nothing extra. In the vite fixture the rule adds no
  measurable time: add and update take 16 seconds in a release build with the rule on
  or off, and the cost is dominated by one-at-a-time metadata requests.

## Consequences

Projects get a reviewable cooldown with exact, expiring exceptions and a stable JSON
report. Wiring advisory data into the fast path, flags on other commands, and user and
organization layers are separate changes.
