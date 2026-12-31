# ADR 0023: Add required peers that nothing provides

Status: Accepted (2026-12-31).

## Context

npm has installed missing peer dependencies since version 7, and packages now rely on
it. `vitest`, `expo`, `storybook`, `react-native` and `@sveltejs/kit` failed to install
with Tapid because one of their dependencies requires a peer that no other package
declares. The user could only read the error, add the package by hand, and repeat.

## Decision

Tapid adds a required peer when no direct dependency and no surrounding package provides
it.

- **One version for everyone.** All packages that miss the same peer share one version
  that satisfies every range. A version already in the graph is preferred. npm can nest
  several versions instead, but a peer is normally a package that must exist once, and a
  package version in Tapid has one set of peers.
- **Only when missing.** A provider that does not match the range is an error. Adding a
  second version beside the one that the project chose would hide the conflict.
- **No separate path.** The resolver reports the peer as missing metadata, so the CLI
  fetches and judges it like any other package. No rule has an exception for added peers.
- **Local names stay local.** A peer with the name of a workspace package is an error.
  Installing a registry package of that name would let a stranger's package take the
  place of a private one.
- **The manifest stays unchanged.** `tapid.lock` records the added package and the edge
  to it, so `--frozen` and offline installs repeat the result.

Peer ranges are often open, such as `*`. The highest version is then a poor choice:
`react-native` has a placeholder version 1000.0.0. Tapid therefore selects the version
tagged `latest` when it satisfies the range, for every dependency, as npm does. When a
rule holds that version back, earlier versions precede later ones.

## Consequences

- A project can receive packages that neither it nor its dependencies list as regular
  dependencies. Previews and the lockfile show them.
- Different `latest` tags can change a fresh resolution without a new version being
  published. Locked versions are unaffected.
- Peers that the project itself or a workspace member declares are still not installed.
