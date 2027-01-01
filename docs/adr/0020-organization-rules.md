# ADR 0020: Rules an organization sets for its repositories

Status: Accepted (2026-12-30). The owner asked for rules that organizations configure
centrally, where each organization decides whether they overrule a repository's file.

## Context

[ADR 0016](0016-release-age-policy.md) and [ADR 0019](0019-provenance-downgrade-policy.md)
put the rules in each repository's `tapid.toml`. An organization with many repositories has
to edit every one to change a rule, and anyone who can merge to a repository can turn its
rules off. Accounts and organizations belong to the hosted portal
([ADR 0010](0010-client-and-hosted-ownership.md)). The client must stay usable without it.

## Decision

With `TAPID_ORG_TOKEN` set, resolution first reads the organization's rules from
`https://app.limetip.com/api/cli/rules`. Without the variable nothing changes and nothing is
requested. `crates/tapid-policy` owns the format and how each rule combines with the
project's. The CLI owns the request and the cached copy.

- **Default or overrule, per rule.** With `overrules-repositories = false` the
  organization's rule applies only where the repository has none. With `true` the stricter
  value of each setting applies, so a repository may still be stricter. Replacing the
  repository's rule outright would weaken repositories that need more.
- **Exceptions.** The organization's exceptions always count. While it overrules, exceptions
  in `tapid.toml` count only if it allows them, and errors then say to ask an admin instead
  of suggesting a section that would be ignored.
- **Flags.** While the organization overrules, flags can only tighten, at a terminal too.
- **Only resolution reads the rules.** Locked, offline and frozen installs request nothing,
  because the rules decide which new versions enter the lockfile. A change of rules does
  not break existing installs.
- **Outages.** The last answer is kept for at most 7 days and used with the warning
  `ORGANIZATION_RULES_CACHED`. After that resolution fails. Continuing without the rules
  would let anyone who can block one request turn them off.
- **Refused token.** Resolution fails and the cached copy is deleted, so a removed token
  does not live on.
- **Unknown content fails.** An unknown field, rule or format version stops resolution and
  asks for an upgrade. Ignoring one could drop a requirement.
- **Fixed address.** No file or variable changes where the token is sent, so a repository
  cannot collect it. The cache file is named by the token's hash and never contains it.
- **Missing token.** Tapid cannot know that a repository belongs to an organization. A
  repository can commit `[policy] organization = "required"` to make a missing token an error.

## Consequences

This guards against mistakes and against one repository weakening shared rules. It does not
stop someone who controls the machine: they can unset the variable, use another package
manager or edit the lockfile. Protect `tapid.toml` and `tapid.lock` with code review, and
use `organization = "required"` in repositories that must not run without the rules.

Resolving with a token makes one extra request. Organizations that pin outgoing traffic
must allow `app.limetip.com`.
