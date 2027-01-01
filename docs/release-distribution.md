# Client release distribution

The ordinary release entrypoint and activation checklist are in [Automated releases](release-automation.md). [ADR 0007](adr/0007-one-candidate-one-release-approval.md) supersedes the separate dispatch and promotion approvals described by the historical manual procedure below. This document retains the asset contracts, verification details, and exceptional recovery procedures.

Tapid 0.0.11 completed the first signed-record and generated-installer rollout. Ordinary subsequent releases require no website edit. Repository code alone does not establish that the automatic lane's App and environment configuration has been activated.

## Scope and sources of truth

The Unix installer updates startup files for the default install directory.
`--no-modify-path` turns this off, and an unsafe startup file is left alone with
printed instructions instead of failing the installation. A custom directory
requires `--configure-path`, which fails the installation when a startup file
cannot be updated safely. Smoke checks with a custom directory that exercise
persistence must pass it; other installs print a direct activation command. `--shell-mode login|interactive|both` defaults to both for
Bash/Zsh/fish and login for POSIX (which rejects other modes). Bash discovers login
files in `.bash_profile`, `.bash_login`, `.profile` order and uses `.bashrc`
for interactive startup. Zsh uses `.zprofile`/`.zshrc`, honoring an absolute
exported `ZDOTDIR` without executing existing startup files. Default and custom
absolute install directories use literal, duplicate-safe blocks that preserve
empty PATH segments. Delimiters and line breaks are rejected before installation.

Fish uses a single marked block in `$XDG_CONFIG_HOME/fish/config.fish` (default
`$HOME/.config/fish/config.fish`), requiring an absolute non-empty override.
The installer probes `fish_add_path --path --prepend` without user startup files
before downloading. Mode guards select login, interactive, or their union;
manual guidance omits the guard so it activates the current shell directly.
No universal variables are written. Fish normalizes empty PATH segments to
`.` and supplies defaults for unset PATH; its native representation is preserved.
An existing fish receipt with a different mode is refused until uninstall.
The existing release-contract CI lane provisions fish and requires native probes.

New profile writes stage a private `.tapid-path-v1` receipt beside the binary.
A one-profile receipt retains its original seven-file layout. A two-profile
receipt has a manifest declaring count 2 and numbered directories `1` and `2`,
each containing the same seven allowlisted fields: manifest, install, target,
payload, before, after, state. Both targets are preflighted and both records
published before writing either block. Each record independently advances from
pending to completed after read-back; a preexisting state records an unmarked
export without claiming ownership. Scalars are bounded at 64 KiB and snapshots
at 8 MiB. Parsers verify exact expected payloads and snapshot consistency, never
execute receipt data, and reject unknown fields or unsafe filesystem objects.

Retries accept exact pending before/after snapshots and refuse conflicting edits.
Uninstall uses recorded locations independently of the current shell, including
after missing binary or interrupted executable activation, and preserves unowned
exports. Legacy one-profile receipts expand to Bash/Zsh both-mode when their
recorded target matches either selected profile. The original record is copied
without changing its payload, ownership or snapshots, and both targets are
rechecked before publication. A private `.tapid-path-previous-v1` receipt bridges
the two publication renames. Retry or uninstall restores the old receipt if
publication stopped in the gap; after publication, it verifies that the old
record exactly matches a new numbered record before retiring the recovery copy
by rename. Profile writes start only after this reconciliation. Interrupted
staging/retirement may leave private temporary directories, which are never
used as ownership evidence. Other target-set changes remain refused.
Unreceipted two-profile blocks are also refused. Legacy cleanup searches bounded
default locations with exact payload checks.

A default Windows install updates the user PATH and the current session, and
tells running programs that the environment changed. `-NoModifyPath` turns this
off, and a failed update does not fail the installation. A custom directory
requires `-ConfigurePath`, which reports a failure as an error and does not
activate the current session. Comparison
keys normalize case, slash direction and trailing separators for fully qualified
paths; stored tokens, empty segments, ordering and registry String/ExpandString
kinds remain intact. Environment-variable tokens are compared only after a
successful fully qualified expansion. Relative, malformed and unresolved tokens
remain opaque. Percent characters in a Windows install directory require manual
activation; persistence refuses them before installation because environment
expansion could change their literal meaning.

The Windows receipt has fixed fields: manifest, directory, before, after,
present, kind, inserted, state. It is staged before the registry write; pending
before/after snapshots reconcile on retry and completion follows read-back.
Readers reject unknown fields, unsupported versions, inconsistent snapshots,
reparse points and foreign ownership. Uninstall restores an exact unchanged
owned snapshot and preserves pre-existing equivalents. After other edits it
removes only the single recorded entry; several matching entries retain the
receipt and return an error, so remove the duplicates before retrying. Missing
executables do not skip cleanup. Receipt parsers are deliberately repeated in
the standalone scripts so generated installers need no sibling files.

The complete native matrix still requires Windows CI evidence under issue #37. The Windows contract CI lane requires a fresh-session
probe built from persisted machine/user values, with registry restoration in a
finally block. Local PowerShell tests use isolated persistence snapshots and do
not establish native Windows registry or process-resolution evidence.

Local macOS POSIX login and Bash/Zsh/fish login and interactive probes launch
startup modes without explicit profile
sourcing and resolve a custom fixture executable. Other platforms require their
own evidence. Read-back and native resolution remain separate claims.

This document is the operator runbook for releasing the Tapid command-line client. The implementation sources of truth are:

- `.github/workflows/release-publication.yml` for binary builds and draft GitHub releases;
- `.github/workflows/release-public-smoke.yml` for public installer verification;
- `.github/workflows/crates-publication.yml` for the automatic release coordinator and crates.io Trusted Publishing;
- `tools/release/release.ts` for tag validation, checksums, and release-record generation;
- `tools/release/publish.ts` for the dependency-ordered crates.io plan;
- `docs/releases/intent.json` for the reviewed automatic release intent;
- `docs/releases/<version>.md` for reviewed release notes.

ADR 0004 records the GitHub-native foundation; ADR 0006 defines immutable signatures; ADR 0007 defines candidate approval and automatic promotion. This runbook records detailed verification and recovery contracts.
The [`v0.0.8` operations record](releases/0.0.8-operations.md) preserves the first complete release's concrete evidence and failure lessons.

## Trust model

Tapid relies on the reviewed repository, an annotated version tag, GitHub Actions, the owned domain and its route configuration, the release provider, HTTPS, and repository release immutability. New release archives are accompanied by `SHA256SUMS` and the [release record](release-record-v1.md). GitHub remains the initial provider.

The checksum detects corruption, truncation, and accidental asset substitution. Because the checksum and archive come from the same GitHub release, it is not an independent authenticity proof. The detached Ed25519 sidecar separately authenticates the release record against the embedded production keyring. Immutable record sidecars do not expire; the legacy signed-manifest protocol keeps its expiry checks.

The new installers accept only stable `vX.Y.Z` versions and HTTPS release endpoints. They consume the record through `limetip.com/tapid/releases/v1/latest.tsv`, or the corresponding `vVERSION.tsv` route for an explicit new version. If `limetip.com` is unreachable they use the same signed record from the GitHub release assets (`releases/latest/download/tapid-release-v1.tsv` or `releases/download/vVERSION/tapid-release-v1.tsv`) and report that; verification is identical, invalid received metadata is never retried elsewhere, and an explicit `TAPID_RELEASE_RECORD_URL` is never widened. Both the record and its `.sig` must stay among the release assets. They validate metadata and archive size, verify SHA-256, require exactly one expected regular executable in the archive, extract into a temporary directory, and stage the destination before replacement. The pinned bootstrap enforces its embedded version as a minimum for signed installs. Before replacement, it checks the installed managed executable's version, rejects changed executable bytes at the same version, and applies the durable archive digest and version floor in `.tapid-release-state.json`. It persists the verified archive and new state before replacement, so interruption retains the floor and permits retry or cached recovery of that exact release. An existing destination without a valid ownership marker or readable version fails closed. Explicit versions through 0.0.10 retain the historical GitHub archive and `SHA256SUMS` path unless `TAPID_RELEASE_RECORD_URL` is supplied. That historical path permits fresh installs and byte-identical reinstalls only, and refuses destinations with durable release state. Use `tapid upgrade` for existing managed installations.

Released Tapid 0.0.10 first attempts signed discovery, then uses the canonical GitHub Releases API and `SHA256SUMS` when both default endpoints are unavailable. The current default upgrade path reads the same owned-domain release record as the installers, and, only when the default address is unreachable, uses the same signed record from the GitHub release assets; it never uses the GitHub Releases API or `SHA256SUMS`. `--release-url` or `TAPID_RELEASE_RECORD_URL` overrides the record URL; explicit `--endpoint` retains the legacy signed protocol. Invalid received metadata and mismatched downloads fail. Metadata unavailability may use last-known-good recovery but reports that the latest release could not be checked. Identical verified executable bytes leave the installation unchanged. Use `tapid upgrade --dry-run` to inspect the selected release without replacing the binary.

## First release-record rollout

This historical one-time cutover was completed for 0.0.11. Subsequent releases generate the record and installers in the release workflow and need no website edit. The steps below preserve the rollout contract for investigation or a future provider migration.

1. Review the client, installers, publisher, website routes, and tests together. Prepare the website change, but do not deploy the new default installer redirects while the latest public release lacks `tapid-release-v1.tsv`.
2. Build and review the first eleven-asset draft (the original rollout included an Intel macOS archive). Verify the record and signature against all six downloaded archives, including version, immutable URLs, sizes, and hashes. Keep existing public installation working during draft review.
3. Publish the reviewed draft after approval. Deploy the prepared record/signature routes and generated installer redirects at the controlled cutover, then verify the latest and explicit-version public record routes and public installation. The route returns 404 before a record-bearing release is public, so source tests alone cannot prove this step.
4. Require the public smoke evidence described below. If the automatic publication run raced the website cutover, rerun the original release-event workflow run after the routes and installer redirects are deployed, and retain both attempts. A new manual dispatch does not satisfy the crates.io gate, which requires a successful `release` event run with the exact release title and tag commit.
5. Verify an installed 0.0.10 upgrades through its existing GitHub fallback to the new binary, then repeats through the new record path with an already-up-to-date result. Keep historical `/stable.json` behavior unchanged; placing unsigned metadata there breaks released signed-discovery clients.

The website routes are static provider mappings: `latest.tsv` redirects to GitHub's latest release asset, and `vVERSION.tsv` redirects to that version's asset. Matching `.sig` routes select the sidecars. The public installer endpoints redirect to the latest release's generated `install.sh` and `install.ps1` assets. Each installer embeds that release's archive checksums and uses its authenticated native binary to verify the release record. Provider migration changes those mappings and the published artifact URLs. It does not require per-release website deployment or signing-key operations.

## Versioning policy

The Git tag, GitHub release, `tapid` Cargo package, and `tapid --version` output share one product version.

Supporting crates are versioned independently. Publish a supporting crate only when its packaged contents or dependency requirements changed. Do not republish unrelated or unchanged workspace crates merely to align their numbers with the product release.

When an internal `0.0.x` crate changes, update its version and every affected dependent requirement deliberately. Cargo treats `0.0.x` requirements narrowly, so a changed dependency may require a dependent package version bump. The crates.io workflow checks exact-version availability for every workspace package, considers every publishable workspace package, skips exact versions already present on crates.io, and publishes the missing versions in dependency order with `tapid` last. A locally unpublishable path dependency is accepted only when that exact package version is already available from crates.io.

Reconsider a coordinated runtime-crate release group at `0.1.0` only if release evidence shows that nearly every runtime crate changes together. Do not retroactively normalize existing versions.

## Roles and approval boundaries

The automatic lane uses these boundaries:

1. A normal release PR reviews versions, dependency requirements, lockfiles, notes, and release intent.
2. Merging starts candidate preparation on protected `main`; it does not immediately publish.
3. The candidate summary binds the selected source commit, archive and installer bytes, notes, and exact crate plan. Required checks and package compatibility run before approval. The required `Release intent freshness` PR status and strict up-to-date protection prevent merging an intent analyzed from stale `main`.
4. A listed releaser (`docs/releases/authorized-releasers.json`, [ADR 0018](adr/0018-releaser-allowlist-authorization.md)) who starts the run authorizes the entire candidate, including later GitHub and crates.io publication. An optional `stable-release` reviewer adds an approval wait.
5. The workflow signs, creates or safely resumes the draft, and verifies its exact assets before automatic promotion.
6. Public installer and upgrade smoke must pass before automatic crates.io publication.
7. The main-only `crates-io-release` environment retains its OIDC identity. Once the reviewed setup is active, it has no second reviewer requirement.
8. Independent public and registry read-back determine completion.

This deliberately replaces the former separate publication approvals. The releaser allowlist replaced the `stable-release` approval in ADR 0018; remove that reviewer only after the allowlist change is on `main`. See [ADR 0007](adr/0007-one-candidate-one-release-approval.md).

## Historical manual procedure and recovery checks

The numbered procedure below describes the standalone workflows used for 0.0.11. It is a source of detailed verification requirements, not a set of current dispatch commands. Its separate dispatches, final draft publication approval, release-event smoke lookup, and crates.io approval apply to that legacy path, not the ordinary automatic lane. Workflow entrypoints have changed; do not copy the historical dispatch commands against current `main`. Follow [Automated releases](release-automation.md) for routine operation and recovery.

### 1. Prepare a reviewed release pull request

The release pull request must:

- update the `tapid` package to the intended product version;
- update only changed supporting-crate versions and affected dependency requirements;
- regenerate `Cargo.lock` through Cargo;
- add `docs/releases/<version>.md`;
- review and add the exact intended tag to both upgrade expectations and the self-upgrade expected-release list in `docs/examples/contracts.json`;
- avoid hardcoding the version in reusable smoke or installer automation;
- pass the complete required check set and automated review on its final head;
- have every actionable review conversation answered and resolved.

Run the release contract tests before declaring the pull request ready. The suite
checks that the release intent has reviewed published documentation expectations.
Preflight repeats that check on the exact selected source before tag creation or
release promotion. Unknown versions continue to fail closed.

```sh
node --experimental-strip-types --test tools/check_architecture_test.ts tools/release/*_test.ts tests/doc_examples_test.ts
```

Before merge, record the exact pull-request head and base. After merge, read back the concrete merge commit and verify that it is the expected protected `main` tip. Wait for post-merge CI and security checks on that exact commit.

### 2. Create the immutable annotated tag

Before tagging the first release-record release, run `release-signing-check.yml`
from reviewed `main` and require its protected `stable-release` key check to pass.
The draft job uses that environment's existing `TAPID_RELEASE_ED25519_PRIVATE_KEY`
secret and key-ID variable. Verify that the environment permits the intended
release-tag ref if using automatic tag-triggered signing. A `main`-only policy
requires dispatching the release workflow from `main` after the tag exists;
never bypass its approval. See
[release key management](security/release-key-management.md).

Set the intended values explicitly:

```sh
VERSION=X.Y.Z
TAG="v$VERSION"
COMMIT="REPLACE_WITH_VERIFIED_RELEASE_MERGE_COMMIT"
```

Verify the source before creating the tag:

```sh
set -euo pipefail
git fetch --no-tags origin "+refs/heads/main:refs/remotes/origin/main"
test "$(git rev-parse "origin/main^{commit}")" = "$COMMIT"
test "$(git show "$COMMIT:crates/tapid-cli/Cargo.toml" | sed -n 's/^version = "\([^"]*\)"/\1/p' | head -1)" = "$VERSION"

test -z "$(git tag --list "$TAG")" || {
  echo "local tag already exists; use the failed tag-push recovery procedure: $TAG" >&2
  exit 1
}
remote_tag_refs="$(git ls-remote origin "refs/tags/$TAG" "refs/tags/$TAG^{}")"
test -z "$remote_tag_refs" || {
  echo "remote tag already exists: $TAG" >&2
  exit 1
}
```

Create and push the annotated tag exactly once:

```sh
git tag -a "$TAG" "$COMMIT" -m "Tapid $TAG"
git push origin "refs/tags/$TAG"
```

Immediately read back both the tag object and peeled commit:

```sh
git ls-remote origin "refs/tags/$TAG" "refs/tags/$TAG^{}"
```

Record both object identifiers. Never move, recreate, delete and recreate, or force-push a release tag.

### 3. Verify the binary workflow

The tag-triggered workflow must:

- refetch and validate the remote annotated tag object;
- require the peeled commit to belong to `main`;
- check out the exact peeled commit for metadata validation and every build;
- build the five native targets on Linux, macOS, and Windows runners;
- execute each native binary and require `tapid <version>`;
- produce five platform archives;
- aggregate artifacts by explicit name pattern;
- create one new draft release only when no release already matches the tag;
- retain the numeric release ID returned by creation;
- tolerate brief collection read-after-write delay with bounded retries;
- require exactly one matching release whose ID equals the create response;
- generate `tapid-release-v1.tsv` from the immutable archive bytes;
- generate its `tapid-release-v1.tsv.sig` sidecar with the protected release key;
- upload and read back the exact ten-asset set.

Warnings and notices are evidence, not harmless decoration. Inspect the workflow annotations even when every job is green. Upgrade deprecated action runtimes and validate announced runner-image migrations in an ordinary pull request before their deadlines.

### 4. Review the draft by numeric release ID

The [pre-publication installer investigation](release-automation.md#pre-publication-installer-investigation-126) records why an exact-byte installer fixture was not added. Draft binary execution does not establish canonical installer execution; public endpoint smoke remains separate.

A draft is not public and some tag-based REST endpoints return 404 for drafts. List releases, including drafts, identify exactly one matching tag, and retain its numeric ID. Use that ID for subsequent API reads and asset downloads.

The expected asset set is exactly:

- `tapid-<version>-aarch64-apple-darwin.tar.gz`
- `tapid-<version>-aarch64-unknown-linux-gnu.tar.gz`
- `tapid-<version>-x86_64-unknown-linux-gnu.tar.gz`
- `tapid-<version>-aarch64-pc-windows-msvc.tar.gz`
- `tapid-<version>-x86_64-pc-windows-msvc.tar.gz`
- `SHA256SUMS`
- `tapid-release-v1.tsv`
- `tapid-release-v1.tsv.sig`
- `install.sh`
- `install.ps1`

This is ten assets for the new release flow. Releases through 0.0.15 also include an Intel macOS archive (`x86_64-apple-darwin`), for six archives and eleven assets; it is no longer built because Intel Macs are end of life, and tooling selects the archive set from the release version. Historical releases through 0.0.10 have seven assets and no release record. Public smoke uses those releases' original installer scripts pinned to their resolved commit SHA. New releases use the generated installer assets; the same distinction applies when comparing the public website installer with latest. Recovery must use the asset contract of the original tagged workflow; never add metadata to a published historical release.

### Releasing without the Apple Silicon archive

GitHub's hosted Apple Silicon runners can be unavailable for days, and a release must not wait for them. The Apple Silicon archive (`aarch64-apple-darwin`) is the only optional target.

Merging the release PR starts a push run that cannot pass `omit_apple_silicon`, so it always builds every archive. To ship without Apple Silicon, cancel that push run as soon as it starts (it waits for CI on the merge commit, then tags the same commit and builds; it creates no draft before the candidate job, and the dispatched run reuses the tag because the commit matches), then dispatch **Release Tapid** from `main` with `omit_apple_silicon` set and no `release_tag`. Do not merge anything else to `main` in between: the dispatch must run on the release merge commit. A run that is dispatched under another account fails the releaser check before signing. The coordinator passes `omitted_targets=aarch64-apple-darwin` to the build, the candidate, and the draft verification. The release then has four archives and nine assets, and the unsigned candidate lists exactly those assets. With no approval click, signing follows the releaser check as soon as the candidate is assembled, so cancel the push run before its build completes. If the macOS build job is merely stuck in the queue, cancelling it loses nothing, because the candidate job only starts after every build job succeeds.

After approval every stage works from the approved list instead of a hardcoded one: the signed candidate's asset names drive draft creation, attestation, publication and the completion ledger's required platform jobs, and the signed record's rows drive public smoke. Only the Apple Silicon archive may be absent from any of these lists. A missing Linux or Windows archive is not an omission and still fails every exact-set check. A recovery run of a release that omitted the archive must set `omit_apple_silicon` again, or the draft no longer matches and verification fails. The macOS public smoke leg runs only when the selected, latest, and previous releases ship the archive.

A published release is immutable and signed, so the Apple Silicon archive cannot be added to it later. It returns with the next release, which builds it again when a runner is available.

On a Mac with no archive, both ways to install still work without one:

- `install.sh` builds the version it was published with from crates.io. It does not ask first, because running the installer is the request. It uses a Rust 1.88+ on `PATH` when one targets Apple Silicon, and otherwise downloads `rustup-init`, checks its published SHA-256, and installs a private toolchain in the temporary directory that is removed on exit. It stops and names the next step when Apple's Command Line Tools are missing or crates.io does not list the version yet. A custom `TAPID_RELEASE_RECORD_URL` or another `--version` never triggers a build. The release state records the result as unverified, because no signature covers locally built bytes; crates.io and TLS are the trust root.
- `tapid upgrade` does the same after asking, or with `--build-from-source`.

### Apple Silicon archive built on Linux

From 0.0.17 the `aarch64-apple-darwin` archive is cross-compiled on a Linux runner, so it no longer depends on a hosted Mac runner. `release.ts` marks it `builder: zigbuild` (`CROSS_BUILT_SINCE`). The build job downloads the zig distribution pinned by URL and SHA-256 in `tools/release/zig-pin.env` (a PyPI wheel is a zip of the official files, so it is unzipped and no Python or pip runs), installs `cargo-zigbuild` with `--locked` at a fixed version, and runs `cargo zigbuild --release --locked --target aarch64-apple-darwin` with `MACOSX_DEPLOYMENT_TARGET=11.0`. No Apple SDK is used. The only system library zig cannot supply is `libsandbox`, which `crates/tapid-runner` links for Seatbelt; `tools/release/macos-stubs/libsandbox.tbd` is a link-time stub that names the seven functions the runner declares (a test keeps the two in step). At run time macOS provides the real library, and dyld refuses to start the binary if a symbol is missing, so a bad link cannot leave a package running without the sandbox.

No required job can execute this binary. Instead `tools/release/macho_check.ts` runs in the build job and again in draft verification, and fails the release unless the executable is arm64, carries an ad-hoc signature (Apple Silicon refuses unsigned binaries), requires macOS 11.0 or older, links only `libSystem`, `libiconv`, `libcharset` and `libsandbox`, and imports exactly the expected `sandbox_*` functions. The Mac install-and-execute job in draft verification and the macOS leg of the public smoke run are not required for these releases, which is how a missing Mac runner stops blocking them.

What this does not establish: the binary was not run on Apple Silicon before release, so launch behavior, `tapid upgrade` and the Seatbelt sandbox on macOS are not verified by these workflows. The `ci-macos.yml` lanes test the same source on a Mac when a runner exists, but they test a natively built binary, not this archive. Release notes say the archive was cross-built and not run. After a successful release run, `.github/workflows/release-macos-advisory.yml` starts by itself. On a hosted Apple Silicon runner it checks the published archive's checksum, code signature, `--version`, `--help` and signed release record, installs with the documented command, confirms that the installed file is the published binary, and runs the quickstart and the root-script sandbox contract. When the previous release also has an Apple Silicon archive, it upgrades from that release. GitHub cancels a job that gets no macOS runner, so the workflow tries again every six hours until a run on main has passed, for at most seven days after publication. Start it by hand with a tag to test an older release; that run does not test the upgrade and does not stop the retries. It has no secrets and gates nothing: a failed check means the archive needs attention, not that the release is invalid. Apple Silicon can still be omitted with `omit_apple_silicon`, and an omitted archive is left out of every list as described above.

### Homebrew source formula

`node --experimental-strip-types tools/release/homebrew.ts vX.Y.Z <full-commit-sha> Formula/tapid.rb` renders a formula that builds the tag from source with the locked dependency graph. It pins the tag and its commit, so a moved tag is rejected by Homebrew. It needs no archive from GitHub, so it works for releases without the Apple Silicon build. A source build downloads Rust and compiles, which takes minutes. Publish the generated file to the tap repository `LimeTip/homebrew-tapid`. That repository does not exist yet, so no installer or upgrade message points to it.

Before publication:

1. Require `draft=true`, `prerelease=false`, the exact tag, and the expected release ID.
2. Require exactly ten assets (eleven for releases through 0.0.15) and no unexpected names for a new release. A release that declared the Apple Silicon omission has nine.
3. Record every asset ID, name, and provider-reported size.
4. Download every asset from GitHub by numeric asset ID into a fresh directory.
5. Compare each downloaded size with the provider-reported size.
6. Verify every archive the release lists (five, or four when Apple Silicon was omitted) against the downloaded `SHA256SUMS`. Regenerate both installers with `tools/release/bootstrap.ts` from these downloaded archives and the exact release download base URL, then compare their bytes with the draft's installer assets.
7. Require each archive to contain exactly one regular file named `tapid` or `tapid.exe`, as appropriate.
8. Execute the locally compatible downloaded binary and require `tapid <version>`.
9. Correlate the other binaries with successful native build jobs that executed the version check.
10. Review `docs/releases/<version>.md` and require the draft body to match it exactly.
11. Parse the release record and compare every row (five, or four when Apple Silicon was omitted) with the downloaded archive names, byte counts, SHA-256 values, and immutable public download URLs. Require its version to match the tag.

On macOS, checksum verification can use:

```sh
(cd <download-directory> && shasum -a 256 -c SHA256SUMS)
```

On Linux, use `sha256sum -c SHA256SUMS`.

An HTTP 200 response does not prove installation or asset correctness.

### 5. Edit draft metadata safely

The create-release API requires `tag_name`; the update-release API does not. During `v0.0.8`, however, an incomplete metadata update through the client and payload shape used at the time exposed the draft under an internal `untagged-*` slug. Treat that observed failure as a reason to make draft edits explicit and immediately verifiable, not as a claim that every PATCH requires a complete record.

Avoid editing metadata after final draft approval. If notes or other metadata must change before approval, identify the release by numeric ID, snapshot its current state, and send a minimal update containing only the fields that are intentionally changing. Avoid a client or payload shape that injects defaults for omitted fields.

Before and after the update, compare:

- `tag_name`;
- `target_commitish`;
- `name`;
- `body`;
- `draft=true`;
- `prerelease=false`;
- `make_latest=false`.

For an existing annotated tag, `target_commitish` does not determine source identity. Keep the draft's normal `main` value. The existing annotated tag and its peeled commit are the immutable source binding.

Changing `target_commitish` to an older commit that modifies `.github/workflows` relative to the default branch can require additional OAuth `workflow` scope. GitHub may deliberately return 404 when that scope is absent. Do not broaden token scope merely to make an unnecessary metadata edit work.

After every draft edit, read back the release by numeric ID and through the draft-aware `gh release view` surface. Require the original release ID, exact tag, expected asset set, reviewed body, `draft=true`, and unchanged remote tag object and peeled commit. Require every field outside the intended change set to remain byte-for-byte or value-for-value unchanged. The edit invalidates any prior approval; repeat the final draft review before publication.

### 6. Publish the reviewed draft

Publication requires explicit human approval after the final draft read-back. Promote the already-reviewed numeric release record without resupplying its notes, title, tag, target, or prerelease state:

```sh
RELEASE_ID="REPLACE_WITH_VERIFIED_NUMERIC_RELEASE_ID"
case "$RELEASE_ID" in
  ''|*[!0-9]*) echo "invalid numeric release ID" >&2; exit 1 ;;
esac
gh api --method PATCH \
  "repos/LimeTip/tapid/releases/$RELEASE_ID" \
  -F draft=false \
  -f make_latest=true
```

This minimizes the irreversible promotion mutation and prevents a dirty, stale, or later-modified local notes file from replacing the approved body at publication time.

Immediately verify through an unauthenticated API request that:

- the public release ID is the reviewed draft ID;
- `tag_name` equals the intended tag;
- `draft=false` and `prerelease=false`;
- the exact ten assets remain present for the new release;
- the release is immutable when repository release immutability is enabled;
- the remote annotated tag object and peeled commit are unchanged.

### 7. Verify public installation

For a manually published legacy release, publication triggers `.github/workflows/release-public-smoke.yml` at the tagged commit. The automatic coordinator calls public smoke explicitly after promotion and uses its exact-candidate result; it does not depend on a token-generated release event. Require the resolver to succeed and all three platform jobs:

- `Unix installer (ubuntu-latest)`;
- `Unix installer (macos-latest)`;
- `Windows installer`.

Each platform must:

1. Download the tagged installer from the source provider and retain its URL, release source revision, script digest, and installation evidence.
2. Install the explicit published version, execute it, and require `tapid <version>`.
3. Independently download the public `limetip.com/tapid` installer, install the explicit version, and require the same binary bytes as the tagged installer produced.
4. Install latest through the public website installer without an explicit version and verify its expected version.
5. For a latest release newer than 0.0.10, install the highest supported earlier stable version found among the latest 100 releases, upgrade it, and compare its resulting version and executable digest with the independent latest installation.
6. Repeat the upgrade and require the exact already-up-to-date output and unchanged executable bytes. Retain evidence even on failure.

The scheduled daily run covers Linux; release and manual runs cover Linux, macOS, and Windows. Historical latest versions through 0.0.10 explicitly skip the new truthful-repeat assertion. The canonical documentation upgrade check remains separate. Matching source and destination releases demonstrate repeated installation, not a previous-version upgrade.

Public smoke first runs a Linux public-inventory job, using the captured selected
and latest tags and source commits. Public GitHub metadata and asset reads send
no credentials. Both selected and latest releases must explicitly be public,
stable, and immutable in GitHub metadata. The current protocol requires exactly `expectedAssets(tag)` from
`tools/release/candidate.ts`, including every archive for that release's version. A source-built read-only
verifier authenticates the production signature and checks each archive's original
members without executing foreign binaries. The record and checksum generators
bind the downloaded bytes, sizes, versions, and immutable URLs. Owned versioned
and latest record/signature routes must match; immutable signatures do not expire.
Historical installer verification remains separate and is explicitly reported.

Generated installers must match templates at the corresponding source commit;
website installers must match captured latest. Both native lanes execute default
discovery without a version or record override, in temporary homes and install
roots, and run the real npm quickstart and frozen replay against that executable.
Selected and latest consumer evidence remains separate even when their tags match.
A concurrent promotion that changes public latest after capture fails the run.

The website source is maintained outside this repository. Inventory discovers
release-documentation links under `https://help.limetip.com/tapid/releases/` from
`https://limetip.com/tapid/` and performs bounded reads of those routes. Missing navigation or an
unreachable route fails; HTTP success does not substitute for native installation.

Rerun **Public installer smoke** using `release_tag` for an explicit stable tag,
or leave it empty to capture GitHub latest stable. Reruns only read releases.
The final **Public smoke report** job runs after failures and requires inventory
and every required native result. `public-smoke-summary` contains JSON and Markdown
with run identity, selected/latest commits, asset sizes/digests and public URLs,
platform outcomes, failures and skips. Missing, malformed, or mismatched artifacts
fail aggregation. Scheduled evidence is labeled **scheduled Linux only** and does
not establish cross-platform acceptance. Diagnostic records and existing installer,
consumer, and upgrade artifacts are retained on failures. These checks do not
establish complete crates.io publication or fresh hosted evidence by themselves.

Read the job steps and logs. Do not infer real installation from workflow success alone.

The supplemental root-script fixture uses `tests/fixtures/validate_consumer_project.js`
against the installed binary, not a source build. Before tagging, review its
`tests/fixtures/consumer_contracts.json` capability data alongside
`docs/examples/contracts.json`. The current contract uses the product version
from `crates/tapid-cli/Cargo.toml`; historical contracts list exact reviewed tags.
Unknown published tags fail until reviewed; never infer support from an arbitrary
command failure. The v0.0.11 native Restricted contract requires macOS and Linux child execution,
exact arguments, environment/exit-code checks and receipts. Windows must return
the specific unsupported-containment rejection with no child marker or receipt.
The historical v0.0.10 contract requires that rejection on Linux as well. The historical uncontained contract retains forwarding checks
without claiming containment. These expected contracts are not public execution
evidence.

Pull-request CI also runs `PR published-binary regression` on Linux and
Windows. This unprivileged test checks out the exact PR head, downloads the
installer from the pinned v0.0.10 source commit, and installs that immutable
published version with the installer's existing checksum and archive checks.
It uses isolated home, cache/store, binary and temporary directories. The existing
consumer validator checks install/lifecycle suppression and the platform-specific
root-script contract.
The job has read-only repository permissions, no secrets, no release environment
and no artifact uploads. Its logs identify the PR source, release source, binary
version and binary digest. These are **pre-merge regression results**, not public
release readiness, package compatibility, upgrade or website promotion evidence.
The trusted-main runner and approval gates in public installer smoke remain
unchanged; this PR lane does not satisfy those release gates.

Latest discovery and the configured Unix upgrade checks depend on their explicit
installation prerequisites, not on successful supplemental script checks. An
earlier failure still fails the job. Upgrade reports remain required for attempted
upgrades; a skipped upgrade does not trigger a misleading missing-artifact failure.
Inspect skipped prerequisites separately and do not count them as verified.

Do not start crates.io publication until the public release and all three installer jobs are verified against the exact tag commit.

### 8. Verify and dispatch crates.io publication separately

Run the publication planner from the tagged source tree (or pass that tree with `--workspace`):

```sh
node --experimental-strip-types tools/release/publish.ts --json
```

Planning is read-only by default and does not require crates.io credentials. It performs exact-version registry checks, excludes already-published versions, reports transient/429 lookups and unsafe version drift as blockers, and emits dependency-first order. The JSON plan lists the discovered root and nested `Cargo.lock` files, locked metadata checks for nested workspaces, workspace package verification, and the clean `tapid` install/version commands. `--publish` is the only mode that can mutate crates.io; do not use it outside the protected workflow. After a partial publication, rerun the planner and review the remaining dependency-ordered suffix.

The workflow first displays the machine-readable plan in an unprivileged preflight job. Before the protected job can start, preflight must also pass `cargo package --workspace --locked` and the nested integration-workspace metadata check from the exact tagged source tree, using an isolated Cargo home and no publication credentials. This full workspace package verification runs before any OIDC token exists and blocks on package or API/version incompatibilities (including the class tracked by #28). After authentication, the protected job recomputes the plan using read-only Cargo metadata and registry checks, then runs only `cargo publish --no-verify --locked`; it performs no package/build/test verification with the token present. Publication uses the pre-verified immutable tag source, the publish subprocess receives a restricted environment containing the short-lived token and necessary system settings only, and the job waits for exact crates.io read-back before advancing.

Review the exact missing package/version sequence. Every package in that plan must have exactly one crates.io Trusted Publisher configuration with:

- repository owner `LimeTip`;
- repository name `tapid`;
- workflow `crates-publication.yml`;
- environment `crates-io-release`;
- trusted-publishing-only enabled.

The GitHub environment must:

- allow the workflow run from `main`;
- require the run to be started by a listed releaser (and an approval, only if an optional reviewer is configured).

Dispatch the trusted workflow from `main` only after separate explicit approval:

```sh
gh workflow run crates-publication.yml \
  --repo LimeTip/tapid \
  --ref main \
  -f tag="$TAG"
```

The workflow code is checked out from the trusted workflow commit on `main`; it fetches and validates the annotated release tag as a separate immutable source tree. It verifies the matching public GitHub release and exact-tag public smoke run, and refuses to continue if the publication plan changes between preflight and the protected job.

No long-lived crates.io token is stored in GitHub. Do not add one as a fallback.

After environment approval, the workflow publishes one crate at a time, reads back each exact version before advancing, then installs the exact `tapid` version from a clean Cargo home and executes the installed binary. If publication partially succeeds or registry propagation is delayed, query crates.io independently and rerun the plan; never blindly repeat `cargo publish` for a version that may already exist.

### 9. Complete final public read-back

A release is complete only after verifying:

- protected `main` and its post-merge checks;
- annotated tag object and peeled commit;
- public immutable GitHub release and reviewed release ID;
- exact asset names, sizes, and SHA-256 values from public downloads;
- archive structure and locally compatible binary version;
- public `limetip.com/tapid/install.sh` and `limetip.com/tapid/install.ps1` endpoints;
- latest and explicit-version `limetip.com/tapid/releases/v1/*.tsv` records matching the published archive metadata;
- the same installers and records at `tapid.dev`, which releases up to 0.1.0 use;
- explicit-version installation on Ubuntu, macOS, and Windows;
- latest-release discovery installation on Ubuntu, macOS, and Windows;
- previous-version upgrade and unchanged repeat upgrade on those platforms;
- every planned crates.io version;
- clean `cargo install tapid --version <version> --locked` behavior;
- final repository, release, tag, workflow, and registry state.

## Recovery procedures

Recovery must preserve the original annotated tag and exact tagged commit. The procedures below describe evidence checks and the historical standalone workflow recovery. Use the coordinator recovery entrypoint in [Automated releases](release-automation.md#recover-a-failed-run) for new releases; input-free build and separate crates dispatch commands below belong to the former workflow revisions.

### Local annotated tag exists after a failed push

If local tag creation succeeded but `git push` failed or returned an uncertain result, do not delete or recreate the local tag and do not rerun the tag-creation block.

Set `TAG` and `COMMIT` to the intended release values, then validate and safely resume:

```sh
set -euo pipefail
tag_ref="refs/tags/$TAG"

test "$(git cat-file -t "$tag_ref")" = tag
local_tag_object="$(git rev-parse "$tag_ref")"
local_tag_commit="$(git rev-parse "$tag_ref^{commit}")"
test "$local_tag_commit" = "$COMMIT"

git fetch --no-tags origin "+refs/heads/main:refs/remotes/origin/main"
git merge-base --is-ancestor "$COMMIT" origin/main

remote_refs="$(git ls-remote origin "$tag_ref" "$tag_ref^{}")"
if test -z "$remote_refs"; then
  git push origin "$tag_ref:$tag_ref"
else
  remote_tag_object=
  remote_tag_commit=
  while IFS=$'\t' read -r object_id ref_name; do
    case "$ref_name" in
      "$tag_ref") remote_tag_object="$object_id" ;;
      "$tag_ref^{}") remote_tag_commit="$object_id" ;;
    esac
  done <<< "$remote_refs"

  test "$remote_tag_object" = "$local_tag_object"
  test "$remote_tag_commit" = "$local_tag_commit"
fi

verified_refs="$(git ls-remote origin "$tag_ref" "$tag_ref^{}")"
verified_tag_object=
verified_tag_commit=
while IFS=$'\t' read -r object_id ref_name; do
  case "$ref_name" in
    "$tag_ref") verified_tag_object="$object_id" ;;
    "$tag_ref^{}") verified_tag_commit="$object_id" ;;
  esac
done <<< "$verified_refs"
test "$verified_tag_object" = "$local_tag_object"
test "$verified_tag_commit" = "$local_tag_commit"
```

An exact remote match means the original push succeeded despite the uncertain local result. An absent remote ref permits retrying the same local tag push. A lightweight remote tag, different tag object, or different peeled commit is a hard stop requiring investigation; never replace it.

### Tag-triggered workflow fails before draft creation

1. Diagnose the failed run and preserve its logs.
2. Fix the workflow through a normal reviewed pull request.
3. Merge and verify post-merge checks.
4. Manually dispatch the current input-free release workflow from `main`.
5. The workflow derives the expected tag from reviewed Cargo metadata, refetches the remote annotated tag, and builds the exact peeled commit.

Never recreate or push the tag again merely to retrigger the workflow. Do not rerun a historical workflow revision if it would build mutable `main` instead of the exact tag commit.

### Draft exists but workflow failed before or during asset upload

Do not dispatch the create-only workflow again and do not create a duplicate release.

1. Identify the existing draft by listing all releases and recording its numeric ID.
2. Confirm the draft tag and ID correspond to the failed create response.
3. Download only successful build artifacts from the exact failed run.
4. Require all expected archives (five, or six for releases through 0.0.15) and reject extra files.
5. Generate and verify `SHA256SUMS` from those exact bytes. For the new release flow, also generate the release record using that version's immutable public download directory.
6. Inspect archive layout and correlate native version checks with the build logs.
7. List assets already attached to the draft by numeric release ID. Require their names to be a unique subset of the expected asset set and reject unexpected or duplicate names. Use ten assets for the new flow, eleven for record-bearing releases through 0.0.15, or seven for a historical tagged workflow.
8. Download every existing asset by numeric asset ID. Require its size and SHA-256 to match the corresponding locally recovered file exactly. Stop on any mismatch; never overwrite or delete an ambiguous asset.
9. Upload only expected names that are not already present, using the existing numeric release ID.
10. Download every resulting asset back by numeric asset ID.
11. Recheck names, sizes, checksums, archive layout, draft state, tag object, and peeled commit.

Manual recovery is an evidence-preserving exception, not the normal release path.

### Draft tag becomes `untagged-*`

Stop before publication. Do not delete the release or tag.

1. Locate the draft through the release collection and confirm its original numeric ID and expected asset set.
2. Confirm the real annotated version tag still exists and peels to the original commit.
3. Restore the draft with a complete metadata update containing the intended `tag_name`, `target_commitish: main`, title, reviewed body, `draft=true`, `prerelease=false`, and `make_latest=false`.
4. Read back by numeric ID and with `gh release view <tag>`.
5. Require the same ID, exact tag, expected asset set, reviewed notes, draft state, and unchanged tag object before continuing.

A 404 while changing the target to an older workflow-bearing commit can mean the token lacks OAuth `workflow` scope. Keep `target_commitish: main` for an existing tag instead of expanding credentials. The annotated tag remains the source binding.

### Public smoke fails after publication

A published immutable release cannot be repaired in place.

1. Stop crates.io publication.
2. Preserve logs and determine affected platforms.
3. Communicate the limitation if users can encounter it.
4. Fix through a new reviewed patch release with a new annotated tag.
5. Do not move the existing tag, replace assets, or pretend a rerun changed published bytes.

### crates.io publication partially succeeds

Published crate versions are immutable.

1. Record every confirmed package/version and the failing package.
2. Query crates.io independently rather than trusting only the failed workflow log.
3. Run `node --experimental-strip-types tools/release/publish.ts --json` again against the registry.
4. Require the new plan to contain only the still-missing suffix of the dependency order.
5. Respect crates.io rate-limit instructions and avoid rapid blind retries.
6. Resume only after confirming the failure is safely resumable. The automatic lane must retain the approved candidate and restrict publication to its independently confirmed remaining package versions; the standalone fallback retains any approval gates required by its active configuration.

## Evidence ledger

Record the following for every release in the release issue, pull request, or operator record:

- release-preparation PR URL, final head, and merge commit;
- post-merge check-run IDs and conclusions;
- annotated tag object ID and peeled commit;
- binary workflow run ID and any recovery run ID;
- draft/public release ID;
- asset IDs, names, sizes, and SHA-256 values;
- release-notes source and exact read-back result;
- publication time and immutable state;
- public smoke run ID, tagged commit, three job names, and conclusions;
- crates.io dry-run plan;
- Trusted Publisher verification result;
- release coordinator run ID and candidate approval state;
- published package/version set;
- clean registry installation command and binary output;
- final public endpoint and repository-state verification.

Replace credentials, tokens, cookies, signing material, and secret values with `[REDACTED]`. Do not store them in the evidence ledger.

## Prohibited actions

Never:

- move, recreate, delete and recreate, or force-push a release tag;
- publish a draft before exact asset and note verification;
- use an HTTP 200 response as installation evidence;
- select a draft upload target only by tag when a numeric release ID is available;
- overwrite release assets or create a duplicate release during recovery;
- rebuild mutable `main` and label it as an existing tagged release;
- publish crates.io packages before public installer smoke succeeds;
- fall back to a long-lived crates.io token when Trusted Publishing fails;
- align unchanged crate versions merely for cosmetic consistency;
- call a release complete before independent public and registry read-back.

## Residual risks

- A compromised discovery route or release provider can replay a previously signed record but cannot change its bytes without the release key. A non-expiring signature does not prove latest-release freshness. Signed installers enforce the bootstrap-pinned minimum version even for fresh installs, and existing installations additionally enforce installed-version and durable digest/version floors. Replaying an older HTTPS-delivered installer can also replay its older bootstrap floor; these local floors do not prove latest-release freshness. Repository, workflow, or signing-key compromise can still authorize malicious releases.
- Historical checksum-only installers permit fresh installs or identical-byte reinstalls and cannot replace destinations with durable release state. Explicit development source installs remain separately selected operations.
- Public smoke tests run after publication and can detect but cannot prevent a broken release from briefly being available.
- macOS and Windows platform code signing are not part of this flow.

## Administrator lifecycle contract

This section reconciles [issue #3](https://github.com/LimeTip/tapid/issues/3).
Required versions and deployment timing belong to Intune/Company Portal, macOS MDM,
or Linux fleet management. Tapid does not implement enterprise policy or Entra
integration. The scope here is the **executing user's installation context** with
an explicit absolute destination. Elevation does not select another user's home
or configure that user's shell. Local fixtures do not establish MDM certification,
machine-wide installation, public availability, or production support.

### Capability inventory

| Requested capability | Current implementation or disposition |
| --- | --- |
| Versioned native releases | [Publication workflow](../.github/workflows/release-publication.yml): `aarch64-apple-darwin`, `aarch64-unknown-linux-gnu`, `x86_64-unknown-linux-gnu`, `aarch64-pc-windows-msvc`, `x86_64-pc-windows-msvc`. Each archive is `tapid-VERSION-TARGET.tar.gz`, including Windows. |
| Stable installer and selected version | Generated [bootstrap installers](../tools/release/bootstrap.ts), `https://limetip.com/tapid/install.sh` and `https://limetip.com/tapid/install.ps1`; record routes `https://limetip.com/tapid/releases/v1/latest.tsv` and `https://limetip.com/tapid/releases/v1/vVERSION.tsv`, with matching `.sig` sidecars. Archive URLs use `https://github.com/LimeTip/tapid/releases/download/vVERSION/tapid-VERSION-TARGET.tar.gz`. Historical compatibility restrictions above still apply. |
| Integrity and authenticity | `SHA256SUMS`, signed [release records](release-record-v1.md), embedded trusted keyring, bounded archive validation. Checksums alone do not authenticate the provider. [ADR 0006](adr/0006-immutable-release-signatures.md) explains why immutable signatures do not prove discovery freshness. macOS notarization/platform signing and Windows Authenticode are not provided by this flow. |
| Installed version | Offline `tapid --version`; exact-path detection scripts below validate complete successful output. |
| Available version | Explicit `tapid upgrade --dry-run` verifies metadata **and downloads/verifies the archive**. It is not a lightweight notification check. |
| Upgrade and recovery | Existing [upgrade application](../crates/tapid-cli/src/application/upgrade.rs), ownership checks, durable release floors and verified recovery cache. No intentional downgrade workflow. |
| Unattended deployment | Existing installers accept explicit versions and paths without an interactive prompt. No dedicated silent switch. Exit/PATH limitations and fixture coverage are below. |
| Enterprise packages | MSI, PKG, DEB and RPM are deferred until a demonstrated deployment requirement identifies a gap in archives/installers. No fleet policy engine is planned. |
| Notifications, prompts, automatic replacement | Notifications are proposed below; runtime implementation is deferred. Prompts and automatic replacement are outside this delivery. |
| Release notes and runtime requirements | Reviewed [release notes](releases/) accompany releases. Installer prerequisites below are distinct from binary minimum OS/libc/runtime support, which remains unestablished without native evidence. Build-runner names do not establish runtime minimums. |
| Developer source installs | Contributor `cargo install --path crates/tapid-cli --locked` / `cargo uninstall tapid` use Cargo ownership. They are separate from managed release installs; do not assume release self-update support or add an ownership marker manually. See [installation details](../README.md#installation-details). |

Unix release installation requires a POSIX shell, HTTPS-capable `curl`, `tar` with
gzip support, `shasum` or `sha256sum`, and standard filesystem/text utilities.
Windows installation requires PowerShell with .NET HTTP support and `tar.exe`.
The PowerShell detector uses PowerShell 7 (`pwsh`) and .NET process APIs. None of
these prerequisites establishes minimum binary OS/libc support. The shell
detector also requires the standard `od` utility for exact byte comparison.

### Operations and exit behavior

Download and review generated installer files before execution. The following
forms use administrator-selected paths and version `1.2.3` as an example; select
an actually published version. Run with stdin closed in automation. Installers
need network access and writable destination/temp locations. They authenticate
records and validate archives before replacement.

```sh
sh '/absolute/path/install.sh' --version 1.2.3 --install-dir '/absolute/path/Tapid bin' </dev/null
'/absolute/path/Tapid bin/tapid' upgrade --dry-run </dev/null
'/absolute/path/Tapid bin/tapid' upgrade </dev/null
sh '/absolute/path/uninstall.sh' --install-dir '/absolute/path/Tapid bin' </dev/null
sh '/absolute/path/detect-version.sh' '/absolute/path/Tapid bin/tapid' 1.2.3 </dev/null
```

```powershell
pwsh -NoProfile -NonInteractive -File 'C:\Reviewed installers\install.ps1' -Version 1.2.3 -InstallDir 'C:\Tapid bin'
& 'C:\Tapid bin\tapid.exe' upgrade --dry-run
& 'C:\Tapid bin\tapid.exe' upgrade
pwsh -NoProfile -NonInteractive -File 'C:\Reviewed installers\uninstall.ps1' -InstallDir 'C:\Tapid bin'
pwsh -NoProfile -NonInteractive -File 'C:\Reviewed installers\detect-version.ps1' -ExecutablePath 'C:\Tapid bin\tapid.exe' -ExpectedVersion 1.2.3
```

| Operation | Scope, effects, and result |
| --- | --- |
| Install selected version | Executing user's context. Explicit absolute destination avoids reliance on PATH discovery. On Unix, the default destination is added to PATH in startup files unless `--no-modify-path` is given; a custom destination requires `--configure-path`. Windows adds the default destination to the user PATH and the current session unless `-NoModifyPath` is given; a custom destination requires `-ConfigurePath`. When PATH is left unchanged, installers print activation guidance. Windows can report persistence failure after installing bytes. No input prompt or dedicated silent switch. |
| Repeat install | Selected-version fixtures preserve managed executable and marker bytes. Native policy rejects changed bytes at the same version. This is not a universal package-manager idempotency guarantee. |
| Upgrade / inspect | Invoke the installed executable by absolute path. Application success/failure is 0/1; argument parsing errors use the CLI parser's separate nonzero behavior. Dry-run does not replace the executable or persist recovery state. An unchanged verified upgrade reports already current. |
| Uninstall | Existing [shell](../scripts/uninstall.sh) and [PowerShell](../scripts/uninstall.ps1) scripts require an owned marker for an installed binary. On Unix, a valid PATH receipt also permits cleanup after interrupted activation when both binary and marker are absent. Successful removal deletes the executable and marker, preserving durable release state and project files. Unix profile cleanup runs before binary removal; unsafe profile state preserves the installation and receipt; restore the exact receipted profile snapshot and retry cleanup. Conflicting edits retain the receipt and fail closed. After successful cleanup, another uninstall rejects the missing marker. Uninstall is not transactional. |
| Detect selected version | Offline exact-path invocation only; no configuration/feed lookup or file creation. Exit 0 is an exact match; exit 1 covers invalid arguments, missing/relative path, failed invocation, nonzero native status, malformed output or mismatch. Diagnostics are stderr-only; success emits nothing. |
| Downgrade | Running-version and durable release floors reject earlier releases. There is no supported administrator downgrade procedure. Removing durable state or uninstalling is not a supported bypass. |
| Recover | Discovery unavailability may restore the exact verified cached release. Output reports inability to check latest; recovery does not claim freshness and is distinct from intentional downgrade. Invalid received metadata/artifacts fail closed instead of using recovery. |

Shell installer/uninstaller validation failures return 1, while failures from
host utilities may have other nonzero statuses. PowerShell exceptions under
`-File` return nonzero; argument binding and host startup can fail separately.
Deployment tools must treat any nonzero status as failure and perform explicit
version detection afterwards. Exit 0 alone does not prove another user's PATH
works. Version detection does not authenticate the invoked executable.

The maintained [shell detector](../tools/release/detect-version.sh) takes exactly
two positional arguments; the [PowerShell detector](../tools/release/detect-version.ps1)
takes `-ExecutablePath` and `-ExpectedVersion`, rejecting unknown arguments.
Both accept canonical stable decimal `X.Y.Z` with no leading zeroes except zero.
They compare strings without numeric ordering. Complete stdout must be exactly
`tapid X.Y.Z`, optionally followed by one LF or CRLF. Extra lines/terminators,
whitespace, prefixes, suffixes, prerelease and build text are failures. They
invoke only the selected absolute executable with `--version`.

PowerShell applies one five-second monotonic deadline to execution and completion
of both output reads. Expiry returns exit 1 with the existing detection diagnostic;
cleanup attempts to terminate the live process tree and waits at most one additional
second before closing redirected streams. A descendant retaining a pipe after the
root exits also fails within that deadline; termination of an already orphaned
descendant is not guaranteed. The POSIX detector has no internal deadline: its
caller must impose an execution timeout for unattended inventory.

### Evidence and ownership

The [detection suite](../tools/release/detect_version_test.ts) executes success,
argument, path, output and failure cases, including spaces, extra newlines and
BOM-prefixed output. Both detectors compare stdout bytes without decoding.
PowerShell deadline fixtures cover a hung executable and a root that exits while
a descendant retains the output pipes, with finite fixture lifetimes and cleanup.
The shared output matrix runs shell and PowerShell on Unix; Windows has native
failure probes. PowerShell-on-macOS results do not establish native Windows
compatibility. Full native Windows success/output evidence remains a platform
limit of this delivery.

The generated [installer fixtures](../tools/release/installers_test.ts) cover
closed stdin, selected-version repetition and spaced destinations in
`Unix unattended selected-version install repeats with closed stdin and a spaced destination`.
`Unix preactivation failures preserve destination, marker, durable state and profile`
covers signature/digest rejection, delegated ownership-policy failure and an
invalid destination-parent shape. Native policy is stubbed there: the durable
state is a sentinel, not proof of real verifier behavior. Existing malformed
record, signature, rollback-policy and profile-validation cases complement it.
`Unix uninstall preserves installation on profile cleanup failure and supports retry`
proves installation preservation and receipt-backed retry after restoring the exact installed profile snapshot. Invalid filesystem shapes exercise write failure
without depending on chmod behavior under privileged runners. Existing PowerShell
parser/policy/uninstall fixtures do not prove end-to-end unattended Windows
installation, user PATH persistence isolation, or MDM behavior; those need native
Windows evidence before support claims.

[Upgrade regressions](../crates/tapid-cli/tests/upgrade.rs) include
`dry_run_leaves_executable_and_recovery_state_untouched`,
`repeated_upgrade_reports_already_current_without_replacing_files`,
`cached_recovery_does_not_claim_latest_or_upgrade`,
`rejected_record_or_artifact_never_uses_existing_recovery_cache`, and
`earlier_release_is_rejected_after_successful_upgrade`.
`lifecycle_operations_preserve_project_state` snapshots manifest, lockfile,
installed graph/store sentinels and directory entries across dry-run, upgrade,
repeat, rejected metadata and cached restoration. CLI upgrades do not select or
resolve project dependencies. Fixture results do not substitute for public smoke
or native platform validation.

The [upgrade application tests](../crates/tapid-cli/src/application/upgrade.rs)
`failed_activation_does_not_persist_pending_release_state` and
`persistence_failure_rolls_back_the_activated_executable` cover activation and
persistence failure ordering. These failure-injection checks do not establish
crash recovery under every native filesystem or power-loss condition.

Release workflow/evidence remains owned by [#115](https://github.com/LimeTip/tapid/issues/115),
[#117](https://github.com/LimeTip/tapid/issues/117),
[#123](https://github.com/LimeTip/tapid/issues/123) and
[#124](https://github.com/LimeTip/tapid/issues/124).
[#37](https://github.com/LimeTip/tapid/issues/37) owns PATH follow-up;
[#38](https://github.com/LimeTip/tapid/issues/38)'s synchronization proposal remains
superseded. [#158](https://github.com/LimeTip/tapid/issues/158) owns production
support and [#311](https://github.com/LimeTip/tapid/issues/311) sequencing.
These ownership links do not assert refreshed issue status or close the umbrella.

## Proposed opt-in notifications (not implemented)

This is the selected future contract, not current CLI support. Runtime hooks,
cache and transport require a separate implementation slice.

- Process environment only: `TAPID_UPDATE_NOTIFICATIONS=1` opts in. Unset, `0`,
  and every other value disable. `TAPID_DISABLE_UPDATE_CHECK=1` overrides opt-in.
  Project configuration cannot authorize checks; persistent user settings are deferred.
- Only a successful ordinary `tapid install` with stdout and stderr both attached
  to terminals is eligible. Exclude nonempty `CI`, JSON, offline/frozen operation,
  errors, help/version probes and all other commands. Default/disabled operation
  makes zero automatic requests.
- Run after success; preserve stdout and exit status. Emit at most one informative
  stderr line for a strictly newer verified stable release. Never prompt, fetch
  an archive, replace an executable or resolve dependencies through notifications.
- Fetch production owned-domain metadata and signature only, using the embedded
  production keyring and existing validation rules. Do not inherit registry
  credentials or explicit-upgrade endpoint/keyring overrides.
- Allow at most two seconds total added latency for cache/lock work, both requests,
  verification, cleanup and rendering. Pass one remaining deadline throughout;
  enforce it with monotonic time. No detached process. Failures are silent and
  cannot fail the underlying command.
- Successful verification permits another attempt after 24 hours; failed/timed-out
  attempts impose 24 hours of backoff. An equal/older signed release is a successful
  observation without a notification. Future-dated observations/attempts suppress
  checks until wall time catches up.
- Cache separately at `tapid/update-notifications-v1.json` under absolute
  `XDG_CACHE_HOME` or `~/.cache` on Linux, `~/Library/Caches` on macOS, or
  `LOCALAPPDATA` on Windows. Missing usable locations disable checks. Never use
  project storage or durable upgrade state. Treat the cache as untrusted and cap
  it at 16 KiB. Invalid data cannot influence release selection/floors.
- Use private atomic writes and a nonblocking single-writer lock; losers skip
  fetching. A lock older than five minutes may be reclaimed with ownership-safe
  operations. Failure to persist an attempt/backoff marker prevents fetching.
- During the 24-hour success interval, a verified newer cached observation may be
  shown with its observation time. After that interval, failed refresh produces
  no stale notification. Observation timestamps do not prove provider freshness.
- Transmit no project paths, dependencies, credentials, persistent identifiers or
  telemetry. Ordinary HTTP connection information remains visible to the provider.

Future deterministic tests must cover configuration precedence and zero requests,
all excluded contexts, 24-hour boundaries, rollback clocks, persistence failure,
concurrent attempts, total deadlines, invalid signatures, no archive requests,
dated cache output, stderr-only rendering and unchanged command exit/project state.
