# tapid-policy

[![CI](https://github.com/LimeTip/tapid/actions/workflows/ci.yml/badge.svg)](https://github.com/LimeTip/tapid/actions/workflows/ci.yml)
[![Crates.io](https://img.shields.io/crates/v/tapid-policy)](https://crates.io/crates/tapid-policy)
[![Crates.io downloads](https://img.shields.io/crates/d/tapid-policy)](https://crates.io/crates/tapid-policy)
[![Docs.rs](https://docs.rs/tapid-policy/badge.svg)](https://docs.rs/tapid-policy)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](https://github.com/LimeTip/tapid/blob/main/LICENSE)
[![Rust 1.88+](https://img.shields.io/badge/rust-1.88%2B-000000?logo=rust&logoColor=white)](https://www.rust-lang.org/)

Explainable policy planning primitives. Evidence is typed as `declared`, `inferred`, `observed`, `enforced`, or explicitly ambiguous; policy decisions are `allow`, `warn`, `prompt`, or `deny` with stable reason codes and deterministic JSON serialization.

This crate makes no execution or containment claim. Unattended operation fails closed when evidence would require an interactive decision.

Package security configuration is being implemented separately from capability
policy. `SecurityPolicy` validates version 1 malware, vulnerability-threshold and
content-analysis requirements. The current `unavailable_evidence` gate denies
required rules and warns for advisory rules; it does not consume or authenticate
security reports, evaluate findings or implement review exceptions.

The CLI recognizes this checked-in configuration in `tapid.toml`:

```toml
[security]
version = 1

[[security.rules]]
id = "malware"
kind = "malware"
mode = "enforce"
sources = ["approved-provider"]
max-age-seconds = 3600
status = "cached"
```

Rules require explicit mode (`enforce`, `warn` or `off`), sources, positive maximum
age in seconds and status requirement (`cached` or `current`). Vulnerability
rules use `kind = "vulnerability"` and `threshold = "low"`, `"moderate"`, `"high"`
or `"critical"`. Content-analysis rules use `kind = "content_analysis"` plus
`profile` and `revision`. Unknown fields, duplicate IDs and invalid combinations
are rejected. The configuration remains bounded by the CLI's 64 KiB limit.

Until the shared authenticated audit/evidence consumer is integrated, every
explicit required rule denies installation before preparation, hooks or store
publication, including offline/frozen replay. Advisory-only rules warn that
coverage was not established; they introduce no service request. Omitting the
section introduces no security-evidence requirement. Cached package bytes and
lifecycle approvals do not satisfy a requirement. This initial gate is not
complete evidence-backed policy enforcement or a release support claim; tool
policy persistence, exact exceptions and two-gate evidence validity remain
unimplemented.
Audit policy uses `evaluate_audit` on verified v2 reports. The default
`AuditThreshold::Any` fails for every active advisory or reported-malware finding.
Explicit advisory floors are low, moderate, high and critical (inclusive).
Unrecognized or missing severity always meets the threshold, as does active
reported malware. Withdrawn reports do not trigger a finding decision.

`AuditOutcome::Incomplete` takes precedence over findings when collection is
incomplete. The caller must establish current verified evidence and complete
coverage; an empty iterator alone cannot establish a clean audit. Policy does not
perform signature verification, retrieval, authorization or persistence, and does
not discard reports below threshold from the caller's output.

`AuditOutcome::exit_code()` maps below-threshold, findings and incomplete results
to 0, 1 and 3 respectively. Invalid invocation/configuration uses CLI exit 2
before policy evaluation.

## Release age

`release_age::ReleaseAgePolicy` is a pure rule: it decides from a candidate's
registry-reported publication time and a caller-supplied clock, with no I/O. The
default cooldown is 24 hours as one configurable value, and `built_in()` is the rule a
project gets when it commits none. An unknown publication time is allowed and reported
as unchecked under the default `unknown-publication-time = "report"`, and held back
under `"deny"`; a future time counts as zero age. A candidate inside the
cooldown still passes through exactly three doors: an unexpired committed exception
for that exact `package@version`, a per-invocation bypass, or the security fast path.
The fast path takes the lowest fixed version of each advisory that affects the
currently selected version. Only a candidate equal to one of them skips the cooldown;
later versions in a "fixed in X and later" range wait like any other release, so a
fresh malicious release cannot ride a fix. `FixIndex` builds those versions from
`SecurityResultV2` results the caller already authenticated; withdrawn findings add
nothing. It is empty unless the CLI is given a security provider.

`Candidate::reviewed_fixes` carries unsigned claims from public advisories. They open the
fast path only under `security-fixes = "release"`, the default, and only for the exact
fixed version, a high or critical severity, and a review that came after the version was
published. The caller establishes that GitHub reviewed the advisory and that it covers the
version used instead. See [ADR 0024](../../docs/adr/0024-security-fixes-skip-the-cooldown.md).

`Overlay` carries flags and environment above the committed file. For an
`Invocation::Unattended` run, an overlay that switches mode toward `warn` or `off`,
shortens the cooldown, or adds a bypass fails with a `LayerError`.
