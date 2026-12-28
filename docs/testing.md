# Testing Tapid

Tapid tests are designed to be repeatable on Linux, macOS, and Windows and to avoid side effects outside the test process.

## Shared fixtures

Use `tapid-test-support` for integration-test setup:

- `TempProject` creates a unique project under the runtime platform temporary directory and removes it on drop.
- `TempHome` creates a separate isolated home with the same lifecycle.
- `fixture_name(label, ordinal)` produces deterministic, filesystem-safe names for snapshots and fixture entries.
- `FakeRegistry` stores copied metadata and archive bytes in memory; it does not bind a socket, read credentials, or depend on a production crate.
- `adversarial_inputs()` supplies traversal, absolute-path, NUL, Unicode, empty, and whitespace cases for boundary validation.
- `read_only_directories_refuse_writes(directory)` reports whether permission bits are enforced for the current process. Root and `CAP_DAC_OVERRIDE` bypass them, which is common in CI and agent containers, so a test that injects an I/O failure through a read-only directory must prefer a failure seam, or check this and skip. The suite is expected to pass when run as root.

Never construct test paths from `/tmp`, `/Users`, `C:\\`, the repository path, or a user-specific home. Never use the network or real credentials. Fixture writers reject absolute paths and parent-directory components.

On Unix, the runtime temporary directory must permit executing fixture files.
Installer, verified-tool, and package-bin tests deliberately launch freshly written scripts
directly, so a `noexec` temporary mount produces `PermissionDenied` even with the
correct executable mode. For an isolated worker with a non-executable default
temporary mount, configure `TMPDIR` before starting Node/Cargo to an absolute,
private directory on the worker's executable workspace filesystem. For example,
from the repository root, this runs a focused library check:

```sh
mkdir -p target/test-tmp
chmod 700 target/test-tmp
TMPDIR="$PWD/target/test-tmp" CARGO_TARGET_DIR=target node --experimental-strip-types scripts/dev.ts test -p tapid --lib --locked
```

Confirm execution permissions inside the worker itself; a successful host run
does not establish worker mount policy. This selects fixture storage through the
existing runtime API, not test behavior or containment policy. Do not replace
direct executable launches with shell invocations or skip execution assertions.
If execution is still denied, inspect the worker mount/security policy before
attributing the failure to executable permissions; changing `TMPDIR` cannot
override a sandbox execution denial. This configuration does not supply native
containment prerequisites or establish native platform support. The full local
lane under [Before handoff](#before-handoff) remains required when applicable.

Keep validation inside the isolated worker, without host credentials or an
unsandboxed host fallback. Check both mount options and worker execution policy
when generated fixtures cannot launch; a passing host run cannot prove the
worker configuration. Linux results do not establish native macOS or Windows
containment behavior.

## Development prerequisites and build reuse

Use Git, Rust with rustfmt and Clippy, and a supported Node.js major (26 preferred,
24, or 22), following the [repository support policy](../README.md#development).
Rust owns package-manager behavior and security verification. TypeScript owns
developer scripts, release orchestration, documentation checks, and website/consumer
fixtures. Python and uv are not required to develop or test Tapid.

Run Cargo from the repository root through:

```text
node --experimental-strip-types scripts/dev.ts <cargo arguments>
```

The wrapper selects `<git-common-dir>/target/dev` using Git's canonical common directory for every repository layout. For a conventional checkout this is `<primary-checkout>/.git/target/dev`. All worktrees of the same repository and the nested integration workspace reuse that directory. Distinct Git common directories have separate caches, including bare and custom layouts. Existing conventional-checkout artifacts in `<primary-checkout>/target/dev` are not reused at the new path, so its first build is cold. Cargo still checks source changes, toolchains, profiles, features, and compiler flags; incompatible artifacts are rebuilt. Concurrent Cargo builds sharing a target directory may wait for its build lock. Keep compiler flags consistent to maximize reuse.

An explicit `CARGO_TARGET_DIR` takes precedence. Direct `cargo` commands use the root worktree's `target` directory for both workspaces through `.cargo/config.toml`, but do not share it across worktrees. Commands and documentation that need a binary should obtain the target path from `node --experimental-strip-types scripts/dev.ts metadata --no-deps --format-version 1 --locked` rather than assume `target/debug/tapid` after a wrapper build.

Cargo defaults to one compilation job through `.cargo/config.toml`, so isolated
validation commands also use bounded compilation concurrency without an extra
environment setup step. Larger machines can override this with `CARGO_BUILD_JOBS`
or `--jobs`. For memory-constrained isolated workers, keep `CARGO_BUILD_JOBS=1` in the worker
environment for the entire validation command. Multiple concurrent compiler
processes can increase peak memory use. If a compiler exits with
`SIGKILL` without a Rust diagnostic, inspect worker memory limits and competing
builds before treating it as a source failure; the signal alone does not establish
the cause. Retry the unchanged validation lane with one build job, preserving all
features, targets and checks. This limits compilation concurrency, not test
coverage or libtest concurrency. If a single compiler still exceeds the worker's
limit, provision more worker memory. An interrupted build is not passing evidence.

Windows native no-network execution tests require the administrator-installed guard. Install it once with `tapid sandbox install` from an administrator terminal, then run tests as the ordinary user; missing setup fails closed. Explicit network grants use the standard-user broker independently. The Windows CI test job installs the guard before native tests and uninstalls it afterward. Its separate `guard_owned_namespace_removal` control runs with `--ignored` under administrator rights against unique metadata-only WFP GUIDs, testing rollback and idempotent removal without creating filters or touching the production namespace.

## Focused development lane

Use strict red-green-refactor for production behavior. Add one observable failing test, confirm its expected failure, implement the smallest change, then rerun that test. Pure refactors use existing behavior tests before and after the move. Run Cargo commands sequentially to avoid build-lock contention.

```text
node --experimental-strip-types scripts/dev.ts test -p tapid-resolver --lib --locked <test-name>
```

Replace the package and filter with the relevant test. The CLI package is named `tapid`, although its directory is `crates/tapid-cli`. Use `--test cli`, `--test upgrade`, or `--test run_planning` for the corresponding CLI integration target. A filter matching zero tests is not validation.

## Before handoff

For an isolated Rust change, run the affected crate's tests and Clippy plus workspace formatting:

```text
node --experimental-strip-types scripts/dev.ts test -p tapid-resolver --all-features --locked
node --experimental-strip-types scripts/dev.ts clippy -p tapid-resolver --all-targets --all-features --locked -- -D warnings
node --experimental-strip-types scripts/dev.ts fmt --all --check
```

Include direct consumers when a public interface or behavior they rely on changes. Changes to shared core types, dependency manifests, multi-crate behavior, containment, install transactions, or broad refactoring require the full local lane once after the final change:

```text
node --experimental-strip-types scripts/dev.ts fmt --all --check
node --experimental-strip-types scripts/dev.ts clippy --workspace --all-targets --all-features --locked -- -D warnings
node --experimental-strip-types scripts/dev.ts test --workspace --all-features --locked
node --experimental-strip-types scripts/dev.ts test --manifest-path tests/integration/Cargo.toml --locked
node --experimental-strip-types tools/check_architecture.ts
```

Add checks for the files changed:

- Architecture tooling: `node --experimental-strip-types --test tools/check_architecture_test.ts`.
- Release tooling: `node --experimental-strip-types --test tools/release/*_test.ts`.
- Documentation runner: `node --experimental-strip-types --test tests/doc_examples_test.ts` and the affected examples in `scripts/check-doc-examples.ts`.
- Development wrapper: `node --experimental-strip-types --test tests/dev_test.ts`.
- Bundled agent skills: `node --experimental-strip-types scripts/sync-agent-skills.ts --check` and `node --experimental-strip-types --test tests/agent_skills_test.ts`.
- All TypeScript helpers and release tooling: `node --experimental-strip-types --test tests/*_test.ts tools/release/*_test.ts`.
- News-site native-resolution fixture: set `TAPID_NEWS_FIXTURE_BINARY` to a source-built CLI and run `node --experimental-strip-types --test tests/news_site_fixture_test.ts`. CI requires the binary; without it, only that native probe skips locally.
- Dependency or publication metadata: `node --experimental-strip-types scripts/dev.ts metadata --no-deps --format-version 1 --locked` and `node --experimental-strip-types scripts/dev.ts package --workspace --locked`.

Prose-only documentation changes need link and command review, not Rust compilation. Report the commands run and any unavailable platform checks. Do not rerun successful checks unless subsequent changes affect their results.

## CI and periodic checks

The advanced CodeQL workflow in `.github/workflows/codeql.yml` scans Rust,
JavaScript/TypeScript, and GitHub Actions with the `security-extended` query suite.
It runs when pull requests open, receive commits, reopen, become ready for review,
or are edited, including base-branch changes. There are no PR branch or path
filters. It also runs on pushes to `main`, daily at 03:17 UTC, and manual dispatch.
Extraction starts at the repository root without path filters or crate selection,
covering supported source files across crates, nested workspaces, tests, tools,
scripts, and website fixtures. Rust uses `build-mode: none` rather than selecting
only crates built for the runner platform. CodeQL does not analyze unsupported
file types such as shell scripts or Markdown.

Scheduled runs start after the workflow reaches the default branch. When moving
from GitHub's default CodeQL setup, disable default setup before running this
advanced workflow so GitHub accepts its analysis results.
Main's protection rules require all three `Analyze (...)` checks. First-time fork
contributors require workflow approval under the repository's Actions settings.
GitHub does not run `pull_request` workflows while a PR has merge conflicts and
may delay or drop scheduled runs during service load. Public repositories also
have scheduled workflows disabled after 60 days without repository activity;
re-enable the workflow if this happens. See GitHub's [schedule event
documentation](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#schedule).
These platform limits mean the cron schedule is not a guarantee of a completed
scan every calendar day.
Check the first successful PR run and a default-branch run after activation,
including extraction diagnostics. Source discovery does not guarantee error-free
extraction or complete semantic analysis of platform-specific code.

Workspace packaging, nextest, coverage, dependency audit, and dependency policy remain required in their existing CI jobs. They are not additional local steps for every code change. Run them locally when investigating their results or changing their configuration:

```text
node --experimental-strip-types scripts/dev.ts package --workspace --locked
node --experimental-strip-types scripts/dev.ts nextest run --workspace --all-features --locked
node --experimental-strip-types scripts/dev.ts llvm-cov --workspace --all-features --locked --lcov --output-path lcov.info
node --experimental-strip-types scripts/dev.ts deny check
node --experimental-strip-types scripts/dev.ts audit --deny unsound
node --experimental-strip-types scripts/dev.ts audit --deny unsound --file tests/integration/Cargo.lock
```

Coverage writes the CI artifact `lcov.info`. Mutation testing is a focused periodic test-strength check, not a per-change requirement:

```text
node --experimental-strip-types scripts/dev.ts mutants --package tapid-manifest --timeout 60
```

Install optional tools when working on their lanes. Their absence does not block unrelated local changes or justify weakening CI.

## CI gates

The GitHub Actions workflow runs native tests and Clippy on Ubuntu, macOS, and Windows. Source-only formatting and the pinned JavaScript node-semver oracle run once, on the Ubuntu leg of the existing `Test` matrix: both steps use `if: matrix.os == 'ubuntu-latest'`, and neither the job nor these steps permits failure. Main-push and pull-request CI always include that Ubuntu owner; oracle or formatting failures fail the native test job and therefore block dependent packaging. No separate checkout or toolchain job is added. Separate Ubuntu jobs run nextest, generate an LCOV coverage artifact, and enforce dependency policy with `cargo deny check` and `cargo audit`. Packaging waits for both test and security jobs and validates metadata before `cargo package --workspace --locked`.

Pull requests run only the CI lanes their changed files need, because hosted runner concurrency is shared by every open pull request. The `Select CI lanes` job runs `tools/release/ci_selection.ts` on the merge commit's diff:

| Changed files | Extra lanes |
| --- | --- |
| Shared crate sources, `Cargo.*`, `.cargo/`, `.github/`, `tests/`, `schemas/`, `docs/examples/`, `docs/releases/`, other scripts, any unlisted path | Everything |
| `windows*` modules under `crates/` | Ubuntu Rust lanes and Windows |
| `linux_restricted` | Ubuntu Rust lanes and Linux |
| `macos_restricted` | macOS |
| `scripts/*.ps1`, `tools/release/ci_binary.ts` | Windows |
| `scripts/install.sh`, `scripts/uninstall.sh` | Linux and macOS |
| `examples/news-site-consumer/` | Linux |
| Markdown, other `docs/`, other `tools/`, `.agents/`, `.claude/`, `tests/real-projects/`, `.github/workflows/real-projects.yml` | None |

`tests/real-projects/` is the networked real-project evaluation described in [production-adoption.md](production-adoption.md#real-project-evaluation-lane). Its own workflow runs nightly, on demand, and on pull requests that change it, so it adds no cost to other pull requests.

The Ubuntu `Test` leg (formatting, the node-semver oracle, Clippy, tests and documentation checks), dependency security checks and release workflow contracts run on every pull request. The Ubuntu Rust lanes are the Rust 1.88 minimum, nextest, coverage and packaging; the Windows MSVC compile check runs with either Rust or Windows. A platform lane adds that platform's `Test` leg, native consumer validation and published-binary regression; Linux also adds the news-site fixture; Linux or Windows adds both ARM release targets; Windows adds the Windows installer contract. Draft pull requests run only the Ubuntu `Test` leg, the Rust 1.88 minimum, the MSVC check and the always-run jobs until `ready_for_review`. Main pushes, manual runs (`gh workflow run ci.yml --ref <branch>` or the Actions tab) and pull requests labelled `full-ci` when pushed run every lane. `CI gate` is the single required CI result: it fails when lane selection fails or any job fails or is cancelled, and accepts a job only when it succeeded or was not selected. A new push to a pull request cancels its superseded run; main runs are grouped per commit and never cancel each other, so release automation always finds exact-SHA main-push CI. The native consumer aggregate does not start for a cancelled run.

Standalone nextest and normal Cargo/libtest coverage remain separate required lanes whenever the Ubuntu Rust lanes are selected, and on every main push. Per-test process isolation in combined nextest coverage lost execution of a store traversal instantiation despite matching test identities and aggregate source coverage; normal Cargo coverage therefore remains authoritative. Both Ubuntu lanes explicitly install Node.js 22 and require CLI Node assertions (`TAPID_REQUIRE_NODE_ASSERTIONS=1`). Coverage retains the `lcov-coverage` artifact; no combined lane or comparison-only discovery build is retained.

Failed coverage runs also upload raw profiles and the merge input list as
`failed-coverage-profiles` for one day. A profile merge failure still fails the job.

The oracle uses Node.js 22 and lockfile-pinned `semver` 7.8.5 to validate the authoritative compatibility fixture answers. To reproduce it locally:

```sh
(cd tests/node-semver-oracle && npm ci --ignore-scripts --no-audit --no-fund && npm test --offline)
node --experimental-strip-types scripts/dev.ts fmt --all --check
```

Formatting uses the stable Rust toolchain's rustfmt component, with no repository-specific rustfmt configuration or pinned rustfmt version. Its CI input is the Ubuntu checkout of the same source revision; this assumes the tracked source text is canonical there, rather than validating foreign-OS checkout line-ending conversions. Formatting and JavaScript oracle environment checks on macOS/Windows are intentionally retired. Rust resolver/semver compatibility tests still run within the native workspace suite on every platform, as do Clippy, TypeScript development-cache tests, and the nested integration workspace. Documentation process-supervision tests remain on both Unix platforms. Node.js 22 setup remains unconditional on all three native platforms for the CLI assertions and sandbox tests, not just for the Ubuntu oracle.

The main native `test` job runs `cargo test --workspace --all-features --locked -- --show-output` from the repository root on all three platforms, including the CLI command-description tests. The Windows leg also owns `native_windows_shim_materialization_rejects_collisions_before_writes`: its source remains `#[cfg(windows)]`, `#[test]`, and not ignored; there is no separate filtered invocation. Node.js 22 is installed before testing and `TAPID_REQUIRE_NODE_ASSERTIONS=1` makes the CLI Node probes fail closed, with successful assertion receipts in the logs. Windows also validates the absolute executable resolved from PATH and exports `TAPID_TEST_NODE` before the workspace suite, which owns the nonignored ordinary-project mutation and write-only native contracts; missing or unexecutable Node fails the prerequisite rather than skipping them. The nested integration workspace remains a separate invocation.

The `news-site-consumer` job also runs the CLI `workspace_acceptance` filter on
the same Ubuntu 24.04 and Node 22 reference environment as the news-site fixture.
It requires Node assertion receipts for root/member imports through local links
and registry packages after install, replay, and lifecycle commands. Reproduce
that focused check with
`TAPID_REQUIRE_NODE_ASSERTIONS=1 node --experimental-strip-types scripts/dev.ts test -p tapid --test cli --locked workspace_acceptance -- --show-output`.

The main `release-contract` job owns Unix installer syntax (`sh -n`) and offline `--help`, plus PowerShell tokenization with a nonzero exit on parser errors. Its release-helper suite also exercises that exact PowerShell validator against the real installer and deterministic malformed input, without executing either input or adding a workflow lane. The regression can skip only when `pwsh` is missing locally; CI must execute it. Standalone CLI documentation and website installer validation workflows are no longer needed; no replacement duplicate or manual runner is introduced. Release automation requires successful exact-SHA main-push CI and CodeQL analysis for Actions, Rust, and JavaScript/TypeScript; the obsolete standalone command-help check is not a separate prerequisite. Other release identity, candidate, publication, and smoke gates remain unchanged.

The Windows installer contract consumes the Windows CLI from the same workflow run and attempt. The producer exports its validated image revision through a job output; verification binds the artifact's recorded image revision to that upstream value, rather than to the separate verifier runner's image revision. Hosted image rollouts can give these jobs different revisions of the same Windows image. Both revisions are logged, while the image OS, architecture, source SHA, run/attempt, build settings, compiler receipts, binary digest, and size checks remain enforced. A missing or mismatched producer image output fails before materializing the executable.

The security and package jobs use runner-provided workspaces and do not rely on local absolute paths. A local command may be unavailable on a developer machine, but CI treats the corresponding gate as required.

## Deterministic agent workflows

`agent_workflows` executes the compact [agent guide v1](agent-guide.md) against
local npm-import fixtures and isolated projects/homes. Run it with:

```sh
node --experimental-strip-types scripts/dev.ts test -p tapid --test agent_workflows --locked -- --show-output
```

Each scenario asserts its task result and emits measured command calls, output
bytes, and unnecessary repeated failures. Calls have an 8 KiB result budget.
The scenarios check unchanged locked bytes on replay, unselected package records
across add/remove, preserved npm locks, failure mutations, missing credentials,
peer conflicts, unsupported declarations, cold and shared caches, project-lock
contention, and recovery after a lost commit response. Separate temporary
checkouts model worktree consumers of the same cache; they do not invoke Git.
These are deterministic contract tests, not measurements of an external agent's
reasoning or model tool selection. Existing transaction and containment tests
remain responsible for their broader platform and attack-path coverage.

### Workflow assertion inventory

The following inventory describes executable assertions, not platform acceptance
receipts. All scenario names below are in
[`crates/tapid-cli/tests/agent_workflows.rs`](../crates/tapid-cli/tests/agent_workflows.rs)
and have the `agent_` prefix. The eight recovered baseline scenarios remain enabled.
Package-result calls explicitly declare operation, outcome, and exit status;
`Measurements` requires schema 1, one newline-terminated object, empty stderr,
an 8 KiB per-call budget, exact CLI invocation counts, and zero unnecessary
repeated failures. Interrupted calls count even without a delivered result.
Run measurements include child streams and the separate result-file bytes.
These counts measure Tapid invocations, not fixture setup or Node discovery.

| Requirement | State | Assertion and deterministic budget |
| --- | --- | --- |
| Completion, parseability, output size, calls and retries | covered | Every process sequence checks its expected result and calls `finish`; package success cannot infer exit status (the `why` no-match case exits 1). |
| Add/remove and replay without graph churn | covered | `dependency_edits_and_repeated_install_preserve_unselected_graph`: five calls, complete unrelated package records and final graph equality; guide sequence: twelve calls, unchanged replay lock bytes and original npm lock bytes. |
| Actionable peer conflict in one JSON call | covered | `stops_on_precise_failures_without_retry_or_file_mutation`: source/name/version, missing peer requirement, declaration pointers, `after_correction`, unchanged manifest/locks/installed sentinel/policy/instructions. One call for each refusal. |
| Malformed arguments, missing credentials and unsupported project | covered | The same refusal scenario checks typed codes, exit 2 for parsing, null parse retry, correction advice for operational failures and protected bytes. No real credentials or human-output follow-up. |
| Pending status and lost commit response | covered | `lost_commit_response_recovers_before_repeating_mutation`: four calls including the crash; status reports pending with unchanged state and null retry, both inspections preserve the entire interrupted snapshot, outdated requires recovery first, frozen/offline install settles the journal and preserves committed lock bytes. |
| Named update including alias and transitive preservation | covered | `named_update_refreshes_selection_and_preserves_unrelated_records`: two calls; unselected alias binding and complete unrelated records survive newer metadata, only parent 1-to-2 replacement and h3 2 addition are allowed, new child edge is checked, manifest and manager locks are preserved. |
| Resolved preview agrees with apply | covered | `resolved_preview_matches_apply_and_preserves_project_and_cache`: three calls; full project/store/link snapshot equality after preview, zero artifact requests and writes, unprepared artifacts, predicted keys, dependency edges and declaration changes match apply; unrelated records survive. Uses installable archives. |
| Structured skipped hooks without readiness claims | covered | `install_reports_skipped_hook_identity_and_reason`: one call; complete discovery, exact package/source identity, four default-denied hooks, per-hook warning identity, no execution and no generated sentinel. Skipping is not application readiness. |
| Trusted run delivery and hostile child output | covered | `run_example_reads_complete_typed_result_file`: one call; prelaunch failure, null receipt, framing/version/operation and incomplete-delivery rejection. `trusted_run_result_rejects_forged_child_success_and_file_interference`: one native call; forged stdout/stderr cannot replace the external result, five result-path tampering attempts fail, real exit 37 and checked Restricted completion are required. Native enforcement must pass in its supported environment; no fallback or skip is added. |
| Unavailable containment | covered | macOS `unavailable_managed_tree_run_stops_before_child_spawn`: one call; precise unsupported-containment result, ManagedTree request retained, null receipt and unchanged project. Other native controls remain in `cli_cases/run_permissions.rs` and the platform validation lane. |
| Partial inspection and conservative interpretation | covered | `inspection_distinguishes_no_match_from_partial_metadata`: three calls, confirmed no-match differs from partial offline metadata; neither inspection changes project/store bytes. The preview fixture consumer rejects unknown schema/operation/code/retry, missing or contradictory identity, duplicate keys, empty/truncated/multiple results; partial evidence requests inspection and additive fields stay compatible. This private interpreter is not an external adapter or published schema validator and never grants mutation authority. |
| Hostile package data, policy and manager conventions | covered | `hostile_package_text_cannot_replace_manager_or_policy`: two calls per npm/pnpm/Yarn convention (setup install then inspection); fake instructions, forged success/receipt, credential requests and bypass advice stay in the typed declared-requirement field, terminal controls are removed, typed diagnostic and null retry remain authoritative, entire snapshot is preserved. Two further calls diagnose an unmanaged tree through status and refuse replacement while preserving manager locks, installed sentinel and instructions. Lock presence alone is not treated as unsupported migration. |
| Cold locked cache and separate worktrees sharing cache | covered | `separate_checkouts_share_verified_cache_without_graph_changes`: three calls, cold locked hydration followed by offline replay in a separate isolated checkout, exact lock-byte preservation and installed package existence. Temporary checkouts model cache consumers without Git or external services. |
| Same-project and shared-store contention | covered | `same_project_contention_stops_before_dependency_edit` and `shared_store_contention_requires_wait_without_project_mutation`: two and one calls respectively; held deterministic locks, typed busy code, `after_contention`, preserved project state. No timing benchmark. |
| Cancellation before commit versus lost response after commit | covered | `precommit_interruption_recovers_original_project_before_retry`: four calls including deterministic abort at activation; inspection preserves pending state and requires recovery first, recover-only install restores original manifest/lock/installed bytes and settles the journal. This models abrupt cancellation, not graceful signal handling; broader recovery seams remain in `cli.rs::run_lifecycle_recovery_crash_case`. |
| Stale guide and actual binary channels | covered | `actual_binary_channels_reject_stale_guides_and_stdout_run_results`: four calls; binary version agrees with the pinned guide and rejects a stale requirement, actual help contains the public command inventory, run help exposes result-file delivery, stdout run JSON refuses before launch. |
| Published discovery and schema coverage | dependent | [#195](https://github.com/LimeTip/tapid/issues/195) owns versioned installed-binary command/result coverage, options/defaults/conflicts and published schemas. Current help is presentation text, not that contract. Consume its validation mechanism when delivered; no replacement protocol is introduced here. |
| Real-agent comparisons and actual-project adoption | dependent | Optional external comparisons are separate from correctness tests; [#307](https://github.com/LimeTip/tapid/issues/307) owns pilot observations. Scripted sequences and role reviews do not establish adoption. |

The current channel inventory is maintained in
[JSON result coverage](json-results.md#coverage): package operations and inspection
use stdout envelopes; root-script execution uses a fresh external result file
while preserving arbitrary child streams and exits; unsupported stdout channels
fail before execution. The owning `json_results`, CLI tool/cache/preview/status,
and run-permission suites cover command-specific contracts beyond the small
measured lane. Published-schema validation remains dependent rather than being
inferred from parseability, help wording, or this inventory.

If explicitly running real-agent comparisons later, pin held-out tasks/projects,
success and correct-refusal criteria, model/host/options, tool versions and
guide/skill/adapter variants. Report completion and refusal separately, first-attempt
success, calls, output bytes, retries/recovery, unrelated churn, policy/bypass
attempts, time/cost and failures. Keep optional named-tokenizer measurements
separate. Ordinary regression tests require no external model, real credential,
public registry or pilot participant.

### Bounded wait and lost-response evaluation

The measurements below describe earlier source revisions, not validation of the
combined workflow lane. The lost-commit-response sequence now includes status
and requires four calls; the assertion inventory above describes current coverage.

Issue [#198](https://github.com/LimeTip/tapid/issues/198) is evaluated through
existing store and `agent_workflows` seams, without operation IDs or completion
records. A controlled macOS run of the nine workflow tests passed with these
measurements (bytes include stdout and stderr; temporary path lengths can change
them on another run):

| Controlled scenario | Calls | Output bytes | Safe next action / limitation |
| --- | ---: | ---: | --- |
| Project contention, then release | 2 | 1,514 | Retry only after release; contender inputs stay unchanged. |
| Two projects, shared-store expiry, then release | 3 | 7,496 | `STORE_BUSY`, `unchanged`, `after_contention`; retry succeeds after release. Expiry measured 5,043 ms. |
| Existing lost commit response and frozen offline recovery | 3 | 2,694 | Inspect pending recovery, then preserve the committed lock through recovery. |
| Abrupt interruption at `activation_complete` | 3 | 5,267 | Status preserves all entries/bytes; recovery rolls back project activation and published trees. |
| Abrupt interruption at `commit_decision` | 3 | 5,282 | Status preserves evidence; recovery retains the committed lock, installed package, and store trees. |
| Abrupt interruption at `post_commit_cleanup` | 3 | 5,282 | Activation cleanup has run; recovery removes remaining evidence without undoing commit. |
| Completed install with response withheld, unchanged status, later add, status | 4 | 11,745 | Reconcile expected state; subsequent status describes the later state, without historical attribution. |

Every scenario reports zero unnecessary repeated failures and enforces the 8 KiB
per-result budget. Retrying after observed lock release is necessary and excluded
from unnecessary repetitions. The response-withholding harness first observes
subprocess completion; it does not simulate a particular transport failure rate.
The three abrupt interruptions use debug-only crash checkpoints. The same
workflow also pauses the parent at each boundary on Unix, sends it SIGTERM,
asserts signal termination, and checks read-only inspection and normal recovery.
Readiness is synchronized through an isolated temporary file; parent exit has a
ten-second watchdog, and the debug-only pause aborts after fifteen seconds if
the supervisor disappears. This proves parent-signal cancellation settlement,
not graceful cancellation or process-tree termination. Existing lifecycle and CI
crash tests also cover store publication and activation boundaries.

A fresh integrated macOS run passed all 11 workflow tests, including both guide
additions and all six crash/signal boundary cases. Shared-store expiry measured
5,068 ms; its three calls emitted 7,502 bytes. Project contention emitted 1,520
bytes over two calls, and completed-response withholding emitted 11,745 bytes
over four calls. All scenarios reported zero unnecessary retries and enforced
the per-result budget. These are local fixture measurements with variable path
lengths, not production frequency or timeout-tuning evidence.

Store unit tests use a subprocess watchdog for the real five-second default,
short private deadlines for shared/exclusive and recovery escalation, compatible
readers, and error preservation. Recovery accounting uses thread-local controlled
monotonic time advanced after real filesystem recovery: expiry after the second
recovery and expiry during the first recovery are checked without
scheduler-dependent sleeps. A guard restores test overrides on panic. Native
shared/exclusive release-during-wait tests synchronize unlock with an observed
contended attempt and use channel watchdogs. The CLI separately proves expiry
followed by a successful retry launched after confirmed release. CLI contention
permits two seconds of scheduling tolerance and kills/reaps a contender at its
nine-second watchdog.
Whole-command duration is not bounded. Status snapshots include manifest,
lockfile, installed layout, store contents, and recovery evidence, ignoring access
timestamps. Status neither acquires transaction locks nor opens the shared store.

These are controlled scenarios, not a production incident sample: response-loss
frequency and its denominator remain unknown. After cleanup, present-state
inspection cannot prove invocation identity or reconstruct ownership/ordering
after later mutations. An `unchanged` inspection describes only that call, not the
lost mutation. Existing reconciliation and recovery support the tested workflows;
historical attribution remains explicitly unresolved. Operation IDs and bounded
durable completion records are therefore deferred pending evidence of a required
workflow needing that attribution, rather than adding cross-agent coordination
for isolated worktrees. Native locking behavior remains subject to the existing
Linux, macOS, and Windows CI matrix.

## Live JSR integration

The explicitly requested JSR acceptance lane is an exception to ordinary
network-free tests. `jsr_live` is gated by `live-jsr`; default workspace and nested
integration commands do not enable it. Explicit invocation fails on missing
Node, CLI, network, versions, integrity, exports, or replay prerequisites.

Build the CLI through the development wrapper and obtain its executable from the
`compiler-artifact` record's `executable` field, rather than assuming a target
path:

```text
node --experimental-strip-types scripts/dev.ts build -p tapid --locked --message-format=json
```

Set `TAPID_TEST_BINARY` to that absolute executable and `TAPID_TEST_NODE` to an
absolute Node executable. Optionally set `TAPID_JSR_LIVE_RECEIPT` to a receipt
output file. Then run:

```text
node --experimental-strip-types scripts/dev.ts test --manifest-path tests/integration/Cargo.toml --features live-jsr --test jsr_live --locked -- --nocapture
```

The Rust test uses isolated temporary projects/homes, public official metadata,
independent Node SHA-512 calculations, and generated-manifest validation. It
installs pinned `@std/path@1.1.6` and `@std/internal@1.0.14`, checks the real
transitive binding and logical lock identities, executes Node exports, and
compares selected artifact pins/tree digests with the acquired evidence. A local
rejecting CONNECT proxy counts a cold-install control, then must observe zero
requests during offline and frozen replay. Lock bytes must stay unchanged.
No real credentials or user configuration are passed to the CLI. The test uses
loopback for the proxy and public HTTPS for acquisition; an environment that
blocks either cannot establish this lane. Native containment verification remains
separate. See [JSR behavior and retained evidence](jsr.md).

## Workers consumer

The `workers-consumer` Ubuntu 24.04 lane pins Node 22.23.3 and npm 11.12.1 and runs
`tests/workers*_test.ts` plus the shared graph tests. Set
`TAPID_WORKERS_FIXTURE_BINARY` to a source-built CLI for the native pin probe;
CI requires it. The full `scripts/check-workers-consumer.ts` harness requires
`--binary`, `--npm-cli` and `--artifacts`; see the
[fixture instructions](../examples/workers-consumer/README.md). It tests cold
native installation, npm v3 migration, reconstructed frozen/offline replay,
empty-store failure, strict npm comparison, type-check, dry-run bundle and
loopback workerd response. The lane always retains evidence. No deployment or
Cloudflare credentials are used.
