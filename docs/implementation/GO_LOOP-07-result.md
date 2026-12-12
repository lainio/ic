# GO_LOOP-07 — Confirmed baseline recovery point

Status: `completed` — implementation, required checks including actual C Tor,
lint, style/scope audit and report completed. Started 2026-12-12 at
15:19:56 UTC; the 30-minute deadline is 15:49:56 UTC. Final elapsed time is
recorded below.

The implementation explicitly confirms one fixed development profile in the
independent Wallet Vault. Individual archives remain `RecoveryUnconfirmed`.
This profile grants no permission to restore or communicate and records no
policy, historical trust, later Node changes, renewal or retirement.

**Frozen preflight.** Physical roots, branches and HEADs matched. Both trees
were clean, including untracked paths; the allowed new paths were absent.
Approximately 13 GiB was available. Baseline `make lint` exited 0 with zero
issues before edits.

| Repository | Root | Branch | HEAD |
|---|---|---|---|
| Go | `/home/parallels/go/src/github.com/lainio/ic` | `tla-spec-based-refactoring-v1` | `105e6098699455b2dc38a30671be705a1a330cac` |
| Read-only spec | `/home/parallels/go/src/github.com/optechlab/intro-tree` | `pw-protocol-modelling` | `c58ff518b77302400749346e270edde250b9a0a3` |

Read live applicable instructions, implementation reality, GO_LOOP-01 through
06 reports, required model index/state/action/conformance references, the
specified draft recovery-contract sections and V4 operators. All 25 frozen
input hashes matched the GO_LOOP-05/06 baseline, including the intentional Go
`AGENTS.md` update:

~~~text
AGENTS.md
b767381ae5bb6a09fbf73506575f8ad57f621aa44d835c44c14d31e152562967
IntroTreePWRecoveryV4.tla
0197adfd28931257873e2e12e4a6c4d317ce28c413cdc08401ec33c95a473341
Makefile
9895fb0f9167dde5270a4d796086d7552fe70149fa25b91d4d2104f8a68099e9
~~~

Reviewed owner style commit `6e708e2` and the `105e609` Tor harness fix.
Reviewed GO_LOOP-06 commit `b5c8e737ace1ce331e75208a8b05263291eb33e4`
is an ancestor of HEAD. The local integration branch and cached remote
integration ref remain at the frozen Go HEAD; neither was changed or queried
remotely. Existing `test_wallet`, the empty regular torrc fix and the historical
06 report are preserved. No relevant drift, missing reference or overlapping
work was found. Read-only filename probes that missed old guessed fixture
names were resolved to the existing fixtures; no required reference was missing.

The owner reported installing C Tor 0.4.9.11 and a prior explicit 06 test pass
in 0.589 s, other tests passing and code review. That is owner-provided evidence,
not an execution in this run. The old 06 report correctly retains its original
missing-Tor blocker. New actual C Tor evidence is described separately below.

**APIs and exact profile.**

| Source | Responsibility |
|---|---|
| [wallet/baseline_point.go:30](../../wallet/baseline_point.go#L30) | `BaselineRecoveryCandidate` owns the four existing archive values. Its completeness and exact equality operations are specific to this fixed history profile. It is not an argument to domain confirmation. |
| [wallet/baseline_point.go:96](../../wallet/baseline_point.go#L96) | Narrow `BaselineRecoveryStore` reads one aggregate state and publishes one marker after an exact reread. This is a trusted storage port, not a domain admission or designated-wallet authentication API. |
| [wallet/baseline_point.go:125](../../wallet/baseline_point.go#L125) | `Wallet.BaselineRecoveryPoint(store, identity, contacts, activation)` constructs the typed component with this Wallet's independent Root/local pins, explicit role and existing history verifier. The aggregate store is the sole source and destination; configuration of four separate handles is never treated as destination evidence. |
| [wallet/baseline_point.go:141](../../wallet/baseline_point.go#L141) | `ConfirmBaselineRecoveryPoint(ctx)` reads, validates and explicitly publishes. Exact existing confirmation still receives full validation before a no-write retry. No caller-supplied snapshot, pins, role or validation flag enters this operation. |
| [wallet/baseline_point.go:160](../../wallet/baseline_point.go#L160) | `ReadConfirmedBaselineRecoveryPoint(ctx)` returns zero/false/nil without a marker. An occupied marker requires exact binding and full revalidation; failures return zero/false/error without repair. |
| [wallet/baseline_point.go:191](../../wallet/baseline_point.go#L191) | Reuses existing bounded history, identity, contact and activation checks and real verifier ports outside transactions. A component-local mutex serializes borrowed verifier use; no lock is held during Vault transactions. |
| [wallet/baseline_point.go:220](../../wallet/baseline_point.go#L220) | Domain-separated SHA-256 binding with ordered length-framed fields. |
| [vaultstore/baseline_point.go:34](../../wallet/vaultstore/baseline_point.go#L34) | One View reads all four canonical archival records and any marker using existing namespaces and package-local envelope decoders. Partial decoding failures return no aggregate. |
| [vaultstore/baseline_point.go:56](../../wallet/vaultstore/baseline_point.go#L56) | One final Update rereads every archive and marker from the destination Vault, compares exact candidate values and publishes only on complete unchanged state. |
| [vaultstore/baseline_point.go:144](../../wallet/vaultstore/baseline_point.go#L144) | Bounded canonical marker decoding, explicit version/profile/point checks, fixed-length binding and sanitized decoder errors. |

Profile identifier: `pw-v2-four-archive-generation-0-development/v1`.
Returned metadata contains only that profile, point `0`, and status
`RecoveryConfirmedBaseline` (`confirmed-development-baseline`). It contains
no signer, key, fingerprint or authorization token. A future authorized
restore must consume the exact material through its own API.

The dedicated namespace is `wallet-confirmed-baseline-v1`, key `point-0`.
Its maximum 128-byte canonical CBOR envelope is the array
`[version=1, profile, point=0, bindingBytes32]`. It duplicates none of the
four archives. The binding hashes these fields in this exact order:

1. ASCII domain `IntroTree/Wallet/BaselineRecoveryPoint/SHA256/v1`.
2. Version byte `1`, profile bytes, point byte `0`.
3. Independent Root public-key bytes, local public-key bytes, pinned role
   byte, and stored history role byte.
4. Exact accepted-history bytes and exact role-specific companion bytes.
5. Exact wrapped identity-record bytes.
6. Exact own and peer signed declaration bytes, in that order.
7. Exact opaque own Tor token bytes.

Every field, including the domain and numeric fields, is prefixed by its
unsigned 64-bit big-endian byte length. Numeric values occupy one byte.
Canonical existing envelopes uniquely encode their decoded fields and fixed
versions; their formats remain unchanged. The binding stays in trusted local
encrypted storage. It is not a signature, public receipt, anti-rollback
mechanism or proof of production wallet authentication. No private binding
value is recorded here or logged by new code.

**Atomic and validation boundaries.** The first View obtains owned values.
Outside it, existing `HistoryVerifierV2` authenticates the exact committed
history and companion. Real `nodeidentity.OpenRecoveryMaterial` uses the
independently retained wrapping key and verifies the derived public key against
the established local pin. `RecoveryContactsVerifierV2` authenticates both
generation-0 declarations against that history, pins and roles. Concrete
`RecoveryActivationVerifierV2` imports the opaque key into C Tor and compares
the resulting ServiceID with the authenticated own declaration.

The final Update uses the same aggregate decoder directly on its transaction;
it calls neither another View nor an external verifier. Exact candidate
comparison includes all six byte slices and history role. An occupied marker
must also be valid and identical. Exact retry aborts with the internal unchanged
sentinel before Put, then maps that sentinel to success. Different, incomplete
or corrupt state never repairs or replaces a marker. Failed sealing publishes
neither marker nor namespace. Storage error identity is retained.

Context cancellation is checked before reading, after validation, on entering
the final Update, before publication and immediately before returning success
from its callback. That return is commit admission; cancellation afterward
does not undo a successful commit. A cancellation detected after encryption
can spend accounting while rolling back, as in the underlying storage model.
No Node or peer transaction participates.

**Observed evidence.**

| Test | Boundary exercised |
|---|---|
| `TestBaselinePointFraming` | Independent framing oracle, all archive fields, both identity pins, pinned/stored role, companion and ambiguous-concatenation pairs. Comparisons never print bindings. |
| `TestBaselinePointDomainBoundaries`, `TestBaselinePointSensitiveErrorsAndPanic` | Explicit-marker absence, distinct status, context refusal, storage error identity, invalid marker fields, verifier revalidation, sanitized secret-bearing injected errors and unexpected panic propagation. Doubles here test orchestration, not evidence authenticity. |
| `TestBaselinePointStorePublication` | Eight concurrent exact publications spend exactly one encryption. Exact retry and read spend none, including at exhausted allowance; exact candidate and marker survive reopen with original provider/accounting. |
| `TestBaselinePointStoreCompareAndRollback` | Changed complete candidate refuses unchanged; injected sealing failure after all four archives exist leaves neither marker nor namespace after reopen. Prior archives and remaining allowance survive unchanged. |
| `TestBaselinePointStoreCorruption`, `TestBaselinePointMarkerEncoding` | Every occupied archival/marker slot rejects corruption without repair, publication or partial aggregate. Invalid version/profile/point, noncanonical/trailing/oversized envelopes and binding lengths fail. Private synthetic marker data does not enter enabled error tracing. |
| [TestBaselinePointEvidenceV2:130](../../internal/pw/recovery_baseline_point_v2_test.go#L130) | Both roles use real establishment, real identity unwrap and real history/contact signatures. Wrong pins, roles and unavailable/wrong wrapping keys refuse. A test-only activation probe supplies transaction/composition coverage, never Tor possession evidence. Node/peer files and accounting remain unchanged. |
| [TestBaselinePointDestinationRecheckV2:269](../../internal/pw/recovery_baseline_point_v2_test.go#L269) | Deterministic mutation immediately before final Update refuses. A separately stored, independently valid wrapped-record whitespace variant read from another Vault cannot be published over the original destination. Cancellation immediately before publish refuses. No marker appears. |
| [baselineUnconfirmedFaults:206](../../internal/pw/recovery_baseline_point_v2_test.go#L206) | In the explicit real-Tor test, each missing archive, invalid history/companion/role, wrong pins, damaged wrapped record, wrong/unavailable wrapping key, damaged declaration signatures, swapped declarations and the real peer Tor key refuse confirmation. |
| [baselineOccupiedFaults:172](../../internal/pw/recovery_baseline_point_v2_test.go#L172) | Occupied marker plus any missing/corrupt archive fails both confirmation and readback unchanged. An independently usable wrapped-record variant and independently authenticated alternate signed history/contact pair also fail the exact marker binding. Original records are restored only by explicit test fault injection, never by production readback. |
| [TestBaselinePointRealTorV2:357](../../internal/pw/recovery_baseline_point_v2_test.go#L357) | Actual C Tor 0.4.9.11, with `DisableNetwork=1`, both before-loss and after-loss confirmation, Wallet-only reopen, fresh isolated verifier, exact no-write retry and concurrent exact confirmation with one durable publication. Stopping the verifier makes confirmed read fail, preserving storage. |

The first explicit Tor run passed the old 06 test and the new before-loss case,
but failed concurrent after-loss confirmation: overlapping imports of one key
into one Tor process caused verifier refusal. The component now serializes its
verifier calls, outside transactions; a repeated explicit command passed both
new cases and the old test. Serialization is component-local, not a global
Tor-process scheduling guarantee for unrelated components.

The new test retains the four archives through actual Wallet APIs before loss.
No marker means unconfirmed even with all ingredients present. In the first
case it confirms before loss; in the second it confirms only after all original
sources are gone. The loss helper clears candidate/token copies, stops and
reaps the generator, removes its private directory, closes/removes both Node
databases, removes all original fixture identity directories and unlock files,
checks those paths absent and discards signer references.

Only the Wallet database, its original independent provider/storage secret and
spent accounting, independent public pins, and independently retained identity
wrapping-key allocation cross that loss boundary. No source signer, source
wrapped-record copy or spare Tor token is returned. A fresh offline Tor with
fresh private data then checks the key read only from the reopened Wallet.
Original archive equality is checked before loss; binding revalidation ties
readback to precisely those archived values. Exact retry/read work after
reducing remaining encryption allowance to zero, never replenishing it.

Known operational namespaces and root records remain empty in the Wallet.
Confirmation/readback create no holding, trust, policy, device/grant, session
or runtime authority. No reconstruction helper is called. Offline ADD_ONION
temporarily creates a local Tor object for matching; existing DEL_ONION,
owning-connection listing and connection-close checks remove it. Both generator
and verifier processes stop without forced termination and their private
directories are removed. A process check found no remaining Tor process.
No live onion publication or external connection is evidence in this task.

**Semantic mapping.** References are in the pinned read-only spec repository;
no model check ran.

| Reference | Meaning and limit |
|---|---|
| Draft recovery contract L36–62; V4 `Material` L22 | Exact immutable history, signed own/peer generation-0 declarations and real matching own activation material are retained together. Identity wrapping remains independently usable. |
| V4 `Init` L95, `CompleteEntry` L106, `RestorableOwn` L113; contract L70–95 | This fixed point-0 confirmation supplies a bounded initialization prerequisite. V4 already initializes point 0; its actual `ConfirmProtectedPoint` L163 advances to point 1 after both renewal parts. This code implements neither that successor transition nor a renewal journal. |
| V4 `OriginBindingImmutable` L335, `LocalFrames` L394 | Original bytes and role remain bound; only one Wallet-local marker is committed. No Node/peer write, shared transaction or cross-store atomicity claim. |
| V4 `Restore` L194, `NoAuthorityResurrection` L342; contract L136–164 | No Restore, reauthorization, activation or readiness follows confirmation. No Allow, historical trust or absence of later changes is inferred. |
| V19 state/action/conformance contracts | Retained evidence and usable private material do not become verified device/grant authority. No refinement proof, full V4/V19 recovery conformance or complete release protection guarantee is claimed. |

D01–D05 remain intact: portable Wallet domain, independent Vault/key boundary,
Node operational ownership, Wallet protected-state ownership and transport
independence. The draft recovery contract remains unapproved as a whole.

**Commands and results.** All Go commands used the existing offline toolchain:
Go `1.27.1 linux/arm64`, `GOPROXY=off`, `GOSUMDB=off`,
`GOTOOLCHAIN=local`, `GOFLAGS=-mod=readonly`. No dependency was fetched.
Independent suites overlapped; package durations are not summed wall time.

| Command | Exit / result |
|---|---|
| `make lint` before edits | 0; zero issues |
| `go test -mod=readonly -count=1 ./wallet/...` after initial implementation | 0 |
| `go test -mod=readonly -count=1 ./wallet/... -run '^TestBaselinePoint'` | First exit 1: a stray character in a new test signature; corrected. Subsequent executions 0, including marker diagnostic audit. |
| `go test -mod=readonly -count=1 ./wallet/... ./internal/pw -run '^TestBaselinePoint'` | 0; focused suites passed, normal run explicitly skips real Tor |
| `INTRO_TREE_REAL_TOR=1 go test -mod=readonly -count=1 -v ./internal/pw -run '^(TestBaselinePointRealTorV2\|TestRecoveryActivationMaterialRealTorV2)$'` | First exit 1: concurrent same-key imports described above. After serialization, exit 0; old test 0.64 s, new test 1.48 s (before 0.83 s, after 0.64 s). Final-code rerun exit 0: old test 1.37 s, new test 2.09 s (before 1.12 s, after 0.97 s); package 3.487 s. |
| Intermediate `make lint` followed by the list command | The enclosing shell exited 0 after listing tests. Lint reported two spelling issues and make reported failure; its exit was not separately captured. Labels were corrected to `canceled`; the next standalone `make lint` exited 0 with zero issues. |
| `go test -mod=readonly ./internal/pw -list '^(TestBaselinePoint\|TestRecoveryActivationMaterial\|TestRecoveryContact\|TestRecoveryIdentity\|TestReconstructHistory\|TestWalletHistory)'` | 0; includes all three new PW tests and the explicit real-Tor test |
| `go test -mod=readonly ./wallet/... -list '^TestBaselinePoint'` | 0; all seven new Wallet/adapter tests selected |
| `make test_wallet TEST_ARGS='-mod=readonly -count=1'` | 0 initially; final-code rerun 0, Wallet 0.045 s, adapter 0.366 s |
| `go test -mod=readonly -count=1 ./internal/pw/... ./internal/torcontrol/...` | First exit 0 (PW 144.436 s); final-code rerun 0 (PW 150.026 s, messagehttp 0.011 s, torcontrol 0.055 s) |
| `go test -mod=readonly -race -count=1 ./wallet/...` | 0 initially; final-code rerun 0, Wallet 1.083 s, adapter 1.551 s; no race report |
| `go test -mod=readonly -race -count=1 ./internal/pw -run '^(TestBaselinePoint\|TestRecoveryActivationMaterial\|TestRecoveryContact\|TestRecoveryIdentity\|TestReconstructHistory\|TestWalletHistory)'` | 0 initially (7.571 s); final-code rerun 0 (10.760 s), no race report |
| `go test -mod=readonly -count=1 ./...` | First exit 0 (PW 143.574 s); final-code rerun 0, all packages passed (PW 149.858 s, storage 7.768 s) |
| Final `make lint` | 0; zero issues |
| `git --no-optional-locks diff --check` | 0; explicit untracked-file whitespace/EOF checks also passed |

During the final diagnostic audit, new marker decoding was changed to sanitize
CBOR errors before any throwing boundary, matching the existing activation
decoder's approach. A synthetic private-marker trace test passes. Required
checks are repeated on that final code; earlier runs are retained above.

**Style and scope audit.** Ordinary propagation uses `try.To*`. Localized
translation and exact-retry handling use complete `try.Out*` chains. Each
adopting function and fallible transaction callback owns its error boundary.
Specific nil, equality and slice assertions express individual requirements;
`assert.That` handles predicates and prevents private-value diagnostic output.
`assert.Plain` scopes validation errors. Private verifier and marker decoder
errors are sanitized before throwing; tracing tests exercise that boundary.

Explicit branches denote expected absence, occupied-marker decisions, failure
cleanup and test fault injection. Synchronization and cleanup remain visible.
Test workers send errors to the test goroutine. Direct error returns in test
doubles represent injected storage/verifier behavior. The deliberate unexpected
panic test uses raw recovery to assert propagation. SHA-256 `Write` results
are explicitly ignored because `hash.Hash.Write` cannot fail. No `errors.As`
call, dependency change, assertion API expansion or generic callback framework
was introduced. No significant production style exception remains.

All five new Go files alone were formatted. No existing source, test, Makefile,
AGENTS, runner, dependency, Tor configuration, protocol/crypto/storage engine,
guard, UI or specification file was edited. The only intended paths are:

~~~text
wallet/baseline_point.go
wallet/baseline_point_test.go
wallet/vaultstore/baseline_point.go
wallet/vaultstore/baseline_point_test.go
internal/pw/recovery_baseline_point_v2_test.go
docs/implementation/GO_LOOP-07-result.md
~~~

**Limits and outstanding obligations.** These are disposable independent local
files and keys in one Go test process with disposable C Tor children. Wallet
reopen uses its original in-process provider/accounting, not a new independent
Wallet process. This demonstrates bounded loss/reopen and transaction failure
behavior, not power-loss recovery, durable external accounting, rollback
resistance, separate physical failure domains, exclusive key custody or secure
disk/heap erasure. Best-effort clearing cannot erase backend/Go-heap copies.

Original local capture remains trusted for the fact of the Node commit; signed
transcripts alone cannot prove that a hostile Node committed. Wrong
identity/role pins are not proof of production wrong-wallet authorization. Designated-wallet authorization, owner authentication and
production key custody remain separate. So do local policy/trust history,
later essential changes, automatic preservation, journal/checkpoint coverage,
renewal and replenishment, receipts, retirement, authority handling by class,
inactive restoration, reauthorization, service activation and fresh-use
reconnection. An unrecorded change is never labelled protected by this profile.
No production endpoint or owner-auth scheme was added.

No external network, Docker, live onion publication, TLA+ check, dependency
fetch, escalation or sandbox workaround occurred. Existing local regression
transports were permitted. No sub-agents were delegated. No commit, tag,
branch operation, remote operation or other Git write occurred; the owner
reviews and commits.

**Final audit.** Both physical roots, branches and HEADs still match the
frozen baseline. All 25 frozen hashes match. The specification remains clean;
Go has exactly the six allowed new untracked paths, no tracked modifications
and no staged changes. Integration refs, Makefile, AGENTS, dependencies, the
owner Tor harness fix and historical reports are unchanged. All five new Go
files pass `gofmt -l` with no output and have no lines over 85 columns. Explicit
whitespace/EOF checks cover all untracked files; report source links resolve.
Approximately 13 GiB remains available. No Tor process remains. No blocker
remains for this bounded development profile. Final audit at 2026-12-12
15:36:36 UTC: **16 minutes 40 seconds** elapsed. This report was finalized
immediately afterward, within the 30-minute budget. The owner reviews and
commits.
