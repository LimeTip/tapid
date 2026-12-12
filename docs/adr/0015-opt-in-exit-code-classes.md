# ADR 0015: Opt-in exit-code classes for automation

Status: Accepted (2026-12-11). The owner delegated the call on condition that it stays backward compatible. Implemented as below.

## Context

Tapid exits 0 on success, 2 for invalid arguments (`ARGUMENT_INVALID`), and 1 for
almost every other failure. `tapid run` instead forwards the child's exit status,
and Ctrl+C cancellation exits 130. The JSON envelope already tells an agent what
to do next through the typed `retry` field (`after_correction`, `after_contention`,
`do_not_repeat`, `recover_first`) and stable error codes, documented in
[JSON command results](../json-results.md) and the [agent guide](../agent-guide.md).

Agents increasingly run Tapid inside pipeline steps that only see the exit status:
a CI `run:` step, a `Makefile` target, or a tool call that captures stdout but
branches on the code. Exit 1 cannot tell those steps whether to retry later, stop,
recover, or fix inputs. Reading the envelope is the precise answer, but the exit
status is the only signal some runners route on.

The current exit codes are part of the public contract. `docs/json-results.md`
names them, the agent guide tells agents that failures usually exit 1, and user
scripts test `$? -eq 1`. Redefining code 1 for existing callers would break them
without any change on their side.

## Decision

Keep the default exit codes unchanged. Add an opt-in class mode, selected by the
environment variable `TAPID_EXIT_CODES=classes`. `TAPID_EXIT_CODES=default` or an
unset variable keeps today's codes. Any other value exits 2 before the command runs
(`ARGUMENT_INVALID` in JSON mode), so a typo never silently keeps the old mode. An
environment variable fits pipelines, which set it once per job, and also covers
argument-parsing failures, which happen before any flag could be read. A global
flag can be added later without changing the classes.

Class mode applies only to results delivered as a version 1 JSON envelope (`--json`).
Human output keeps today's codes, because human failures carry no typed retry advice.

In class mode, package commands that already emit a version 1 envelope map the
existing typed result to a code. No new failure semantics are introduced; the code
is derived from fields the envelope already carries.

| Code | Class | Derived from |
| --- | --- | --- |
| 0 | Success | `outcome: success`, unchanged |
| 1 | Failure without a more specific class | Any failure not listed below, unchanged |
| 2 | Invalid invocation | `ARGUMENT_INVALID`, unchanged; also `JSON_UNSUPPORTED_COMMAND`, which exits 1 today |
| 3 | Fix inputs, then retry | `retry: after_correction` |
| 4 | Retry later | `retry: after_contention` |
| 5 | Recover first | `retry: recover_first` |
| 6 | Committed; do not repeat | `retry: do_not_repeat` |
| 8 | Negative answer | `outcome: success` with a nonzero status, such as `why` confirming that a package is absent |

Rules:

- `tapid run` keeps forwarding the child status and is excluded; its trusted result
  file already carries typed `error.code` and `error.reason`.
- `tapid audit` is excluded. Its statuses are already a documented security
  contract (0 clean, 1 findings at the threshold, 2 invalid arguments, 3 incomplete
  coverage), and remapping 3 would let incomplete coverage read as "correct and retry".
- Code 130 for cancellation is unchanged.
- The envelope stays authoritative. A code never carries information that the
  envelope lacks, and agents that read the envelope need no change.
- `status` blockers keep exit 1: blocked results have no retry advice, and inventing
  one here would add meaning the envelope lacks.
- Code 7 is reserved for "this machine cannot do it" once a JSON command reports
  containment or platform prerequisites as a typed error. Today only `tapid run`,
  which is excluded, reports them.
- Codes 7 and 9 to 63 are reserved for later classes. New classes are additive and
  go through this ADR's process.

## Consequences

- Existing scripts and agents see no change unless they opt in.
- Pipeline steps can branch on the exit status alone, for example retrying only on 4.
- `docs/json-results.md` documents both modes.
- One mapping function at the point where every envelope is written owns the
  table, so commands cannot drift.

## Alternatives considered

- **Change the default.** Simplest for new users, but it silently breaks existing
  callers that test for 1. Reconsider only alongside an envelope schema version 2.
- **Only document the envelope.** No contract risk, but leaves exit-status-only
  runners unable to tell a transient failure from a permanent one.
- **Per-command codes.** More precise, but grows into an unbounded table and
  duplicates the error codes that the envelope already provides.

## Open question

Whether class mode should become the default in a future envelope schema version 2.
