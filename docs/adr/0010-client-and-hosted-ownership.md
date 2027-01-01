# The public client works without hosted services

Accepted, 2026-10-18. Shortened 2026-12-31 to the decisions that concern this repository.

## Decision

This repository owns local package management, the public interchange schemas,
evidence-verification rules, their limitations, and the conformance fixtures. The
[architecture section](../architecture.md#client-and-hosted-ownership) describes
that contract. The client builds, tests, and runs its local operations without
private source, credentials, an account, or a running service.

The hosted portal at `app.limetip.com` is a separate application. It uses the public
contracts at reviewed versions. Accounts and organizations belong to it, and CLI and
CI access uses scoped credentials rather than browser cookies.

## Consequences

The split requires versioned interfaces and compatibility tests on both sides. A
signed result authenticates its issuer and content; it does not certify safety.
Separate repositories do not establish sandboxing or tenant isolation.
