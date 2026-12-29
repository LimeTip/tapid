# Releaser allowlist authorization

This decision amends [ADR 0012](0012-maintainer-self-approved-releases.md). The `stable-release` approval click is replaced by an allowlist of people who may start a release.

## Decision

`docs/releases/authorized-releasers.json` lists the GitHub users (login and numeric ID) who may release. Before signing, the protected job requires that the run's `actor` and `triggering_actor` are the same human user from that list. The list is read from the exact `main` commit the run executes. Bots, renamed or recycled accounts, and everyone else are rejected. A retry must come from the same releaser as the retained first-attempt receipt. The receipt records the releaser, the run URL and the environment ID in place of a review URL.

`stable-release` no longer needs a required reviewer, and the policy checker accepts either state. It still requires administrator bypass off and a single `main` branch policy. `crates-io-release` is unchanged.

## What is unchanged

The signing key stays an environment secret restricted to `main`, and workflows that use it never run on pull request triggers. Changing the allowlist is a change to `main`, so it goes through the protected-branch review rules; an edit on a pull request has no effect until it is merged. Candidate identity, CI and CodeQL gates, native verification, public smoke tests, registry read-back and fresh authorization for each recovery run are unchanged.

## Consequences

GitHub no longer stops a release started by mistake or by someone who controls a releaser's account. An assistant session that works through a releaser's account can release when that person asks for a named version; that wait is a rule the assistant follows, not a GitHub control. Account security for every listed releaser carries the risk. Re-add a required reviewer on `stable-release` to restore a hard checkpoint; it is compatible with this design.

Anyone with Write access can still dispatch the release workflow or the signing-key check, but they stop at the allowlist check before signing, and the key check runs only code already on `main`.
