# GO_LOOP-08 — Authorized inactive baseline restore

Status: `completed` — implementation, real offline C Tor, required tests,
race checks, lint, style/scope audit and report passed. Started 2026-12-12 at
16:34:03 UTC; deadline 17:04:03 UTC. Final elapsed time is recorded below.

This increment connects the exact confirmed development point 0 to a freshly
provisioned replacement. A separate local owner recovery capability authorizes
Wallet release. The replacement commits exact history and staged identity and
standby material, and remains inactive after reopening. This is the bounded
history/material portion of Restore, not complete V4 Restore or V19 refinement.

**Frozen preflight and inputs.**

| Input | Observed value |
|---|---|
| Go physical root | `/home/parallels/go/src/github.com/lainio/ic` |
| Go branch | `tla-spec-based-refactoring-v1` |
| Actual Go HEAD | `e53a82e6a7d0a4e61d374343cd2f7bc4de87a7bf` |
| Reviewed baseline | `c3ae23b706645103e997aa31fe1d13d1fa91926b` |
| GO_LOOP-07 ancestor | `6e3c03c8b43b6a4f1a4035f87f9b5d82e91622d3` |
| Spec physical root | `/home/parallels/go/src/github.com/optechlab/intro-tree` |
| Spec branch | `pw-protocol-modelling` |
| Spec HEAD | `c58ff518b77302400749346e270edde250b9a0a3` |

Both trees were initially clean, including untracked files. Approximately
13 GiB was available. The reviewed baseline is an ancestor; its entire
additional committed delta is 15 added lines in `AGENTS.md`, exactly the
permitted cleanup/Catch rules. No other baseline exception was accepted.
The local integration branch and cached remote integration reference both
already pointed to the actual Go HEAD; neither was changed or queried remotely.

All 25 input hashes in the GO_LOOP-01 ledger inherited by GO_LOOP-07 were
verified, substituting only the authorized current Go `AGENTS.md` hash.
Relevant SHA-256 values:

~~~text
Go AGENTS.md
19aafaf54bbbad84b25ae088cdcc70a3ca0e16f0658efb881712d190acade7f3
Makefile
9895fb0f9167dde5270a4d796086d7552fe70149fa25b91d4d2104f8a68099e9
IntroTreePWRecoveryV4.tla
0197adfd28931257873e2e12e4a6c4d317ce28c413cdc08401ec33c95a473341
wallet/baseline_point.go
751959d5b94ab554be18c4d475203961de68ebda649ce7da0bff45d3ff43da20
wallet/vaultstore/baseline_point.go
a7793d25721f1217f84ea4b8aadb2019b3de8c2e4db472fcdab2bebbd50c0de9
~~~

Read applicable instructions, implementation reality, GO_LOOP-07 and relevant
01–06 reports, the live model index and state/action/conformance contracts,
the specified draft recovery-contract sections and live V4 operators. Reviewed
owner changes `6e708e2`, `c3ae23b` and the corrected `105e609` Tor harness.
No semantic conflict, missing required reference or overlapping work was found.
The first batched preflight output was truncated; the separately captured
pre-edit `make lint` exited 0 with zero issues before any edit.

**Authorization and trust assumptions.**

[`NewBaselineRestoreAccess`](../../wallet/baseline_restore.go#L29) binds the
exact configured `BaselineRecovery`, independent Root/local pins and role,
and a SHA-256 credential digest. Trusted local composition generates and
independently retains a separate random 32-byte owner recovery credential.
Tests use `crypto/rand.Read`; no key, public pin, marker or existing owner API
token serves as that credential. The constructor receives only its digest.

[`ReleaseConfirmedBaseline`](../../wallet/baseline_restore.go#L47) accepts
only context and the presented credential. Exact length is required before
SHA-256 and `subtle.ConstantTimeCompare`. Authorization precedes the aggregate
read. Missing/wrong credentials return no candidate and cause no source read.
The caller cannot choose source, verifier, expected identity or role. The
internal restore request likewise cannot choose a destination.

After authorization, the existing aggregate port supplies one owned state.
The existing private `checkMarker` and `validate` paths require the point-0
marker, exact complete binding, real history signatures, identity unwrap,
signed own/peer declarations and activation-material verification. Successful
release transfers the candidate from that same validated read. There is no
status-then-unchecked-reread path, confirmation, repair, fallback or Wallet
write. Failure clears private candidate buffers, including partial values
returned with a port error. Unexpected panics are cleaned up and rethrown.
Successful callers own and clear their copies.

This is a local bearer-capability prototype. Selection of the designated
Wallet and real verifiers, independent pins/role, credential provisioning and
fresh replacement provisioning remain trusted composition. The token grants
access to its configured source; copied tokens and compromised composition
are not resisted. This chooses no production Wallet authentication, mobile
custody, remote authorization, credential lifecycle or exclusive-key policy.

**Node installation and local boundaries.**

| Source | Responsibility |
|---|---|
| [Configured operation:33](../../internal/pw/recovery_restore_v2.go#L33) | Concrete Wallet access, fixed destination Vault, shared owner mutation/lifecycle mutex, independently copied Root/local pins and explicit role. The constructor is package-private; no production call site exists. |
| [Restore:62](../../internal/pw/recovery_restore_v2.go#L62) | Holds that owner boundary throughout release, independent history/role validation and the one Node Update. Returns only an error; success follows commit. |
| [Freshness checks:109](../../internal/pw/recovery_restore_v2.go#L109) | Rejects any root record and every applicable known operational/archive namespace, including empty namespaces and wrong-kind slots. |
| [Staged format:124](../../internal/pw/recovery_restore_v2.go#L124) | Dedicated versioned inactive recovery material, separate from runtime identity and service registries. |
| [Private reader:136](../../internal/pw/recovery_restore_v2.go#L136) | Reopen inspection with bounded canonical decoding and sanitized diagnostics. No general export API. |

Trusted composition provisions a new database with fresh random Vault/key IDs,
storage secret and independent accounting. Tests implement that provisioning
explicitly, rather than copying the original Node database or reusing fixture
IDs. Freshness is a precondition: `Each` skips child namespaces, so the checks
do not prove arbitrary whole-database freshness. They do reject all known
operational namespaces and root records used by this implementation.

All Wallet reads, identity/contact/Tor validation and encoding finish before
Node Update. Inside it, `installInactiveHistoryV2` installs the exact accepted
record and requester attempt or target Consumed invitation. The same Update
adds one canonical CBOR record under
`node-inactive-recovery-material-v1` / `point-0`:

~~~text
[version=1, exactWrappedIdentity, exactOwnDeclaration,
 exactPeerDeclaration, exactOpaqueOwnTorToken]
~~~

The envelope is bounded at 18,752 bytes using existing per-field limits.
Encoding uses the existing wire codec. Decoding sanitizes private decoder
errors before throwing and verifies canonical bytes, version, lengths and
existing token syntax. Authenticity comes from the full Wallet validation;
this private reader is not an alternate admission path.

Exactly three record encryptions are spent on a successful restore, separately
from the one spent provisioning a fresh Vault. No marker, owner credential,
wrapping key, storage key or source accounting is copied. There is no source,
Wallet or peer read, signer callback, Tor call, application filesystem I/O or
nested transaction in Update. Wallet and Node have no shared transaction.

Cancellation is checked before release, before handoff, before Update, on
callback entry and immediately before callback success admits commit.
Cancellation observed before admission rolls back all Node writes; later
cancellation cannot undo a committed result. Errors preserve storage identity
and never refund encryption. Exact repeats refuse, including after reopen.

Only historical acceptance/companion and inactive material are installed.
There is no holding, Known/verified ad, device/grant, trust, policy, session,
seen or active service state. Consumed remains historical, never Active.
Missing policy is not proof of Allow, and no Allow, Deny or restored trust is
created. No establishment or `BootstrapLocal` is rerun. Restoring usable key
material does not authorize activation, device recovery or PW reauthorization.

**Acceptance evidence.**

| Tests | Observed evidence |
|---|---|
| [Wallet authorization:44](../../wallet/baseline_restore_test.go#L44) | Missing, short, long, other-Wallet and substituted credentials refuse before any read. One-read substitution probe proves the released value is the exact validated aggregate, even if source state changes immediately after that read. |
| [Wallet configuration/cleanup:84](../../wallet/baseline_restore_test.go#L84) | Wrong pins/role, nil configuration, missing/corrupt/mismatched marker, archive mismatch, unavailable source, verifier failures, cancellation, sanitized private diagnostics and unexpected-panic propagation. No publication occurs. |
| [Both roles:244](../../internal/pw/recovery_restore_v2_test.go#L244) | Actual v2 establishment, real identity/history/contact validation and confirmed aggregates. Exact history/role, original contacts and staged material survive replacement reopen; a recovered signer verifies a fresh challenge under the original pin. Explicit `activationProbe` supplies orchestration evidence only. |
| [Refusals:282](../../internal/pw/recovery_restore_v2_test.go#L282) | Complete archives without a marker, all missing/corrupt archive/marker slots, independently valid but byte-different wrapped material, wrong pins/role, unavailable source, wrapping/activation-verifier failure and unrelated Wallet refusal. Destination is empty throughout; no refusal relies on occupancy. |
| [Peer Wallet:651](../../internal/pw/recovery_restore_v2_test.go#L651) | The actual peer from the same establishment has its own confirmed Wallet and independently valid credential. It cannot authorize the designated source or install its own role/identity into the independently bound replacement. Both Wallets remain unchanged. |
| [Destination refusal:386](../../internal/pw/recovery_restore_v2_test.go#L386) | Every known name rejects empty/corrupt records and empty child namespaces; canonical orphan history refuses. Reopen does not turn occupied or partial state into permission. |
| [Rollback/cancellation:442](../../internal/pw/recovery_restore_v2_test.go#L442) | Both roles fail staging after both history Puts; nothing survives reopen and the two spent encryptions remain spent. Cancellation before reading, after history writes and before commit admission leaves no records or staging namespace. The latter cases spend three seals without refund. |
| [Concurrency:499](../../internal/pw/recovery_restore_v2_test.go#L499) | Eight installs through two operation objects sharing one owner boundary produce exactly one winner and three restore encryptions. All others refuse without merge. |
| [Encoding:546](../../internal/pw/recovery_restore_v2_test.go#L546) | Bad version, empty/oversized fields, invalid token, malformed/noncanonical/trailing/oversized envelopes refuse without returning material. Enabled tracing does not expose a synthetic private decoder value. |
| [Real Tor:595](../../internal/pw/recovery_restore_v2_test.go#L595) | Actual C Tor 0.4.9.11 before and after original loss, real authorized restore, replacement reopen, recovered staged signer challenge and staged own-key Match. No activation probe supplies this evidence. |

The real loss test reuses `baselineBeforeLoss(t, true)` and `startOfflineTor`
without editing either. The independent recovery credential exists before loss.
The helper confirms before deleting both original Node databases and all
fixture identity/unlock files, clearing candidate/token copies, discarding
signer references and stopping/reaping/removing the generator. Only Wallet,
its original provider/accounting, independent pins, wrapping key and separate
owner credential are recovery inputs.

After Wallet-only reopen, fresh isolated offline C Tor authenticates the
confirmed material through actual Wallet access. The actual restore installs
it in the freshly keyed replacement. Comparison material is read from the
Wallet only after installation; it cannot supply restore inputs. Exact marker
validation ties it to the pre-loss confirmed bytes. After replacement reopen,
only the staged wrapped record plus independent wrapping key reconstructs the
signer. A fresh challenge verifies under the original pin. Real offline Match
uses only staged own declaration and token. Entire Wallet bytes and accounting
remain unchanged throughout this window. A stopped verifier refuses another
otherwise empty replacement.

C Tor uses `DisableNetwork=1`, no SOCKS/OR/Dir ports, disposable private data,
and the corrected empty regular torrc harness. Matching creates only temporary
offline control objects; existing deletion/connection cleanup checks pass.
Both processes stop and their private directories disappear. No Tor process
remained at the process audit. Normal/race suites do not start Tor by default.
The authentic GO_LOOP-03 replay/guard tests also run in the required PW/race
selections, preserving their independently established guard prerequisites.
No operational guard was changed.

**Semantic mapping and remaining obligations.**

D01–D05 remain intact: portable Wallet domain, independent Vault/key boundary,
Node ownership of restored state, Wallet ownership of protected confirmation
and validated release, and transport independence. V4 `Init` already contains
point 0; this four-archive profile is only a development prerequisite.

Draft recovery contract L36–68/L70–101/L116–164 and V4 `Provision` L190,
`Restore` L194 support the bounded loss/provision/inactive-material sequence.
`OriginBindingImmutable` L335 corresponds to exact signed history and roles;
`NoAuthorityResurrection` L342 corresponds to absent holding/device/grant/use
state and retained Consumed history. `LocalFrames` L394 corresponds to separate
Wallet read and Node commit. `ReauthorizePW` L203 and `ActivateContact` L208
remain separate and unimplemented here. Wrong wallet and Inactive restore
cases are directly exercised within the approved profile.

Policy/trust history, later essential changes, renewal, retirement, automatic
preservation, recovery grants, replenishment, reauthorization, operational
activation and fresh message use remain out of scope. The profile does not
promise complete release recovery, first-release protection, complete V4
Restore, V19 refinement, anti-rollback or exclusive custody. V19 snapshot and
device authority semantics are not implemented or weakened by this change.

These are disposable local fixtures in one Go process, with Wallet reopen
using the original in-process provider/accounting. They do not prove separate
physical failure domains, production durable accounting, power-loss behavior,
secure heap/disk erasure or runtime identity-file lifecycle changes. Clearing
owned buffers is best effort. No production service/UI/HTTP call site exists.

**Commands and results.** Go uses the existing offline environment:
`GOPROXY=off`, `GOSUMDB=off`, `GOTOOLCHAIN=local`, `GOFLAGS=-mod=readonly`.
No dependency fetch occurred. Independent final suites ran concurrently;
reported wall times are per command, not additive.

| Command | Exit / elapsed / result |
|---|---|
| Pre-edit `make lint` | 0; 0.25 s captured; zero issues |
| Focused `go test -mod=readonly -count=1 ./wallet/... ./internal/pw -run '^TestRestoreBaseline'` | Final 0; 3.498 s wall, PW 0.948 s |
| `go test -mod=readonly ./internal/pw -list '^(TestRestoreBaseline\|TestBaselinePoint\|TestReconstructHistory\|TestRecoveryIdentity\|TestRecoveryActivationMaterial)'` | 0; all eight new PW tests, explicit real-Tor selection and regression families listed |
| `go test -mod=readonly ./wallet/... -list '^TestRestoreBaseline'` | 0; all three new Wallet tests listed |
| `INTRO_TREE_REAL_TOR=1 go test -mod=readonly -count=1 -v ./internal/pw -run '^(TestRestoreBaselineRealTorV2\|TestBaselinePointRealTorV2\|TestRecoveryActivationMaterialRealTorV2)$'` | 0; final 2.756 s wall, PW 2.351 s. New restore 0.58 s, baseline 1.16 s, previous material test 0.61 s. Earlier explicit run also passed. |
| `make test_wallet TEST_ARGS='-mod=readonly -count=1'` | 0; 0.746 s wall; Wallet 0.016 s, adapter 0.302 s |
| `go test -mod=readonly -count=1 ./internal/pw/... ./internal/torcontrol/...` | 0; 155.568 s wall; PW 154.789 s, messagehttp 0.024 s, torcontrol 0.047 s |
| `go test -mod=readonly -race -count=1 ./wallet/...` | 0; 3.926 s wall; Wallet 1.084 s, adapter 1.506 s; no race report |
| `go test -mod=readonly -race -count=1 ./internal/pw -run '^(TestRestoreBaseline\|TestBaselinePoint\|TestReconstructHistory\|TestRecoveryIdentity\|TestRecoveryActivationMaterial)'` | 0; 24.896 s wall, PW 11.442 s; no race report |
| `go test -mod=readonly -count=1 ./...` | 0; 156.809 s wall; all packages passed, PW 153.136 s, storage 8.106 s |
| Final-code `make lint` | 0; 29.593 s wall; zero issues. Optional analysis-cache persistence emitted read-only-filesystem warnings; no cache/sandbox workaround or escalation. |
| `git --no-optional-locks diff --check` | 0; explicit untracked whitespace/EOF audit also performed |

Development failures were corrected before these final checks: an initial
partial test file had unused imports; initial tests overlooked the separate
provisioning encryption and used a namespace-only fixture helper for a root
row; lint found two unchecked returns in a refusal helper. The cleanup audit
also exposed an unsupported three-argument `err2.Handle` combination; the
supported error-handler plus panic-handler form now preserves exact errors,
clears failure material and rethrows unexpected panics. Focused tests passed
after each correction. No silent retry, dependency fetch or guard relaxation
was used. Read-only filename probes that missed guessed names were resolved
to the existing files; no required reference was missing.

**Style, scope and final audit.**

New propagation uses `try.To*` and complete `try.Out*` translation chains.
Assertions express separate requirements, with boolean comparisons for private
bytes, pins and transcripts so failures do not print their contents.
Failure-only material cleanup uses `err2.Handle`, including `err2.Err` where
identity is retained. Explicit panic handlers clear owned failure material and
rethrow; ordinary defer releases locks and clears unconditional temporary
buffers even on unexpected panic. The concurrent test worker uses `err2.Catch`
to report expected failures to the test goroutine and explicitly re-panics
unexpected panics. No new worker framework or assertion API was added.

Direct returns in fault doubles model injected failures; explicit branches
cover expected absence, role choice and admission decisions. No significant
style exception remains. Only the four new Go files were formatted, and all
are at most 85 columns. No `errors.As`, secret-value diagnostic, dependency
change or repository-wide formatting was introduced.

Only these five new paths are intended; every previously tracked file,
including `wallet/baseline_point.go`, owner review edits and Makefile, remains
unchanged:

~~~text
wallet/baseline_restore.go
wallet/baseline_restore_test.go
internal/pw/recovery_restore_v2.go
internal/pw/recovery_restore_v2_test.go
docs/implementation/GO_LOOP-08-result.md
~~~

Both physical roots, branches and HEADs match preflight. The spec remains
clean. Go has exactly the five allowed new untracked paths, no tracked edits
and no staged changes. All 25 frozen hashes still match with the intentional
AGENTS exception; integration refs and Makefile are unchanged. All four Go
files pass `gofmt -l`, and explicit whitespace/EOF checks include the untracked
report. Source links resolve. Approximately 13 GiB remains available; no Tor
process remains. No blocker remains for this bounded development profile.

No commit, tag, branch operation, remote operation or other Git write occurred.
No external network, Docker, live onion publication, TLA+ check, escalation or
sandbox workaround occurred. No sub-agents were delegated. The owner reviews
and commits.

Final audit at 2026-12-12 16:49:43 UTC: **15 minutes 40 seconds**
elapsed, within the 30-minute budget.
