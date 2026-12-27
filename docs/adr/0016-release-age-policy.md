# ADR 0016: Release-age cooldown in the checked-in project policy

Status: Accepted (2026-12-27). The owner chose a 24 hour default and asked that the
security fast path allow only the lowest fixed version.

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
reviewed change to the committed file. User configuration and organization policy are
later layers and are not implemented.

The rule is opt-in: without `[policy.release-age]` nothing is held back. When enabled,
the cooldown is 24 hours unless set.

A held-back version is excluded from resolution like a platform mismatch, so an older
compatible version is selected or resolution fails before any download, hook or
activation. Locked selections, offline replay and frozen installs are unchanged.

Exceptions in the file name one exact `package@version`, a reason of up to 256 bytes
and an expiry. A flag bypass is the same exact identity plus a reason. Reports list
every bypass with its source and reason.

Security fast path: a candidate skips the cooldown only if it equals the lowest version
that fixes an advisory affecting the currently selected version. A fix range such as
"1.3.0 and later" admits 1.3.0 alone. Evidence must come from authenticated advisory
data. The CLI does not yet supply it, so today the fast path is closed.

## Trust boundaries and limits

- Publication times are registry claims. Unknown time fails closed under `enforce`;
  a future time counts as zero age. A registry that lies old defeats the rule.
- The terminal check is a guardrail. An agent with a pseudo-terminal looks interactive.
  The committed file is the reviewable path.
- Fixtures and copied sources are operator-supplied and not evaluated. JSR has no
  publication time, so `enforce` holds JSR candidates back until its client supplies one.
- Only `tapid install` takes the flags; other commands honor the committed policy.
- The full packument is fetched only when the rule is on, which costs an extra request
  per package.

## Consequences

Projects get a reviewable cooldown with exact, expiring exceptions and a stable JSON
report. Wiring advisory data into the fast path, flags on other commands, and user and
organization layers are separate changes.
