# AGENTS.md

## Project

This repository contains the Go implementation candidate for the IntroTree system.

## Semantic source of truth

The semantic source of truth is the TLA+ specification repository.

In Codex runs, the prompt must provide the absolute path to the TLA+ repository
as `SPEC_REPO`.

Do not assume that these files exist under the Go repository's `docs/`
directory unless the prompt explicitly says a spec-context bundle has been
copied there.

Required semantic reference files:

~~~text
<SPEC_REPO>/docs/IntroTree_Model_Index.md
<SPEC_REPO>/docs/contracts/IntroTree_StateSemantics_Contract.md
<SPEC_REPO>/docs/contracts/IntroTree_Implementation_Action_Map.md
<SPEC_REPO>/docs/contracts/IntroTree_Conformance_Test_Map.md
~~~

If `SPEC_REPO` is not provided, stop and report that the TLA+ specification
repository path is missing.

## Current task class

For implementation inventory tasks:

- inspect code;
- classify code as Keep / Adapt / Split / Remove / Defer / Unknown;
- do not rewrite code unless explicitly instructed;
- do not invent missing architecture;
- report mismatches against the TLA+ V19 baseline.

## Known implementation context

Read:

- `docs/implementation/Current_Go_Implementation_Reality.md`

before making conclusions about existing code.

## `err2` package solving Go limitations

- unit testing and error handling uses `err2` package that allows developers use
  same assert statements for both runtime and for testing harness.
- `err2` also allows automatic error propagation and annotation. It brings
  automatic and runtime configurable (CLI flags) errors traces

### Mandatory err2 idioms

The err2 family is the project's standard mechanism for error handling,
validation and testing. Its use is an intentional architectural and
readability choice, not an optional stylistic preference.

- Use `try.To`, `try.To1`, `try.To2`, `try.To3` and their established
  alternatives for ordinary error propagation. Do not introduce explicit
  error branches whose sole purpose is propagation.

- Use `try.Out*` and the error-handling DSL for localized error handling,
  translation, filtering and exceptional cleanup where applicable.
  Ensure every error-handling chain handles its remaining errors.

- Express validation requirements using specific `assert` functions.
  Prefer individual, meaningful assertions over compound conditional
  error-return blocks. Use `assert.That` for predicates without a
  suitable specialized assertion.

- Keep recovery, compensation and synchronization visible; use scoped
  `assert.Plain` only where needed. Do not add helper wrappers or generic
  callbacks for style alone, or expand the assertion API.

- Every adopting error-returning function and transaction callback must
  have its own correctly scoped error-handling boundary. Preserve
  rollback, cleanup order, error identity and unexpected panic behavior.

- Centralize error translation with `err2.Handle` where errors share
  the same semantic classification. Sanitize sensitive errors before
  throwing them if diagnostic tracing could expose their contents.

- Retain explicit control flow for genuine business decisions, expected
  absence, state transitions and recovery logic. Do not introduce
  unnecessary handlers merely to eliminate an `if` statement.

- Before completing a task, review all new and modified code for missed
  opportunities to use the err2 family. Explain significant exceptions.
  Passing tests and lint alone does not establish style compliance.

- Use `err2.Handle` error handlers for failure-only cleanup, resource
  release and compensation. Prefer this over separate deferred closures
  that merely test the named error. Preserve the original error unless
  cleanup requires additional error information. Use `err2.Err` where
  appropriate for side-effect-only error handlers.

- Retain ordinary `defer` for unconditional cleanup and resource release
  that must also occur during unexpected panics. Preserve acquisition,
  cleanup, rollback and error-handler ordering.

- Use `err2.Catch` where appropriate at non-error-returning entry points,
  including goroutine workers. Define how failures reach the supervisor
  or test goroutine. Unexpected panics must not be silently swallowed;
  specify an explicit panic-handling policy.

- Use `try.To*` or `try.Out*` to execute fallible operations.
  Do not hide error-returning operations inside assertions merely
  to translate their errors. Use assertions to express properties
  and validation requirements.

Reference implementation style: owner review commit `6e708e2`.
Apply these rules to new and modified code, not unrelated legacy code.

## Go conventions

Prefer `range` loops when semantics match, including integer ranges for
fixed-count loops. Preserve deliberate loop behavior and owner review edits;
do not perform unrelated modernization.

Use `errors.AsType` instead of `errors.As`. Example of the `gopls` warning:
```go
if errors.As(err, &tooLarge) {     ■ errors.As can be simplified using AsType[*http.MaxBytesError]
```
By using generics based `AsType` you can avoid temp variable. In the example
`tooLarge`.

- Use `defer assert.PushTester(t)()` in assertion-based tests.
  Report worker errors on the test goroutine; preserve deliberate panic/error
  and exact-sentinel tests. Work in small, tested behavioral increments.
  Prefer focused positive/negative tests and executable examples over prose;
  examples may annotate errors and use normal assertion messages.

- Treat vertical whitespace as part of the code's semantic structure.
  Organize function bodies into logical paragraphs, with blank lines
  separating distinct responsibilities or phases.

  Typical phases include error-handling setup, input validation,
  resource acquisition, computation, state mutation, and returning
  results. Keep closely related statements together, including
  resource acquisition and its associated cleanup.

- Optimize code for fast human comprehension and review.
  A reader should be able to identify the major phases of a function
  by skimming its visual structure.

- Explicitly review vertical whitespace and semantic grouping in all
  new and modified code before completing a task. Passing gofmt and
  lint does not establish readability.

- Use `gofmt` and approximately 80-column semantic wrapping. Use installed
  `golines` only on touched files if needed. Run `make lint` before and after
  changes; never reformat the repository or loosen lint to obtain a green run.

- Markdown uses inline code, semantic wrapping, and tilde fences.
  Preserve intended behavior; avoid unrelated formatting or legacy cleanup.

## Git rules

In unattended `codex exec` mode:

- do not commit;
- do not tag;
- do not run destructive Git commands;
- report dirty state instead of trying to fix it.

## Cross-repo rules

The Go repo is the active implementation workspace.

The TLA+ repo, when mounted with `--add-dir`, is reference material unless
explicitly stated otherwise.

Do not modify the TLA+ repo from this Go-repo task.
