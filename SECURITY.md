# Security Policy

This policy covers the Tapid command-line tool and its installers. Security fixes go into a new release, so update to the [latest release](https://github.com/LimeTip/tapid/releases/latest) and check that the problem is still there before you report it. Tapid does not run a package registry.

## Reporting a vulnerability

Please do not disclose security vulnerabilities in public issues, discussions, pull requests, or social media.

[Send a private report on GitHub](https://github.com/LimeTip/tapid/security/advisories/new). If you can't use GitHub, write to support@limetip.com.

A useful report includes:

- A short description and affected component.
- Reproduction steps or a minimal proof of concept.
- Security impact and attack assumptions.
- Affected commit, version, platform, or configuration.
- Suggested mitigation, if known.

Do not include passwords, access tokens, private customer data, or unrelated personal information. Replace secrets with `[REDACTED]`.

## Research expectations

Security testing must be authorized and proportionate. Do not access, alter, or disrupt systems, registries, packages, or data that you do not own or have permission to test.

Please allow maintainers reasonable time to validate and address a report before public disclosure. We will coordinate disclosure and credit with the reporter where appropriate.

## Security scope

Reports may concern:

- Dependency resolution or lockfile integrity.
- Registry identity, scope routing, and dependency confusion.
- Credential handling and cross-origin redirects.
- Archive extraction, path traversal, symlink escape, or resource exhaustion.
- Store integrity, cache poisoning, or unsafe cleanup.
- Lifecycle-script approval and executable isolation.
- Unattended policy bypasses.
- Signed metadata, provenance, attestations, revocation, or rollback protection.
- Private registry authorization or tenant isolation.
- CI, release, installer, website, or registry infrastructure.

## Security principles

Tapid treats package metadata, archives, scripts, native binaries, and executable code as untrusted. By default it verifies artifacts by digest, disables dependency lifecycle scripts, fails closed for unsafe unattended decisions, keeps private registry routing explicit, and separates factual evidence from policy decisions.

One option weakens digest verification. With `--allow-unverified-registry-artifacts`, an online install accepts an npm artifact whose metadata declares no integrity digest, and warns that it could not be authenticated.
