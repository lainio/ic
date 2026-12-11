# GO_LOOP-02 — Wallet establishment-history retention

Status: `completed` — implementation, required tests, lint and scope checks
passed. The retained candidate remains **unconfirmed as a recovery point**.
Started 2026-12-11 at 17:40:41 UTC; final scope audit at 18:00:30 UTC:
**19 minutes 49 seconds**, with this report finalized immediately afterward,
within the 30-minute budget.

**Baseline.** Read `GO_LOOP-01-baseline-result.md` first and reused its evidence
map. Both roots, branches and HEADs matched; both working trees were clean,
including untracked paths. No overlapping work or existing result file existed.

| Repository | Root | Branch | HEAD |
|---|---|---|---|
| Go | `/home/parallels/go/src/github.com/lainio/ic` | `tla-spec-based-refactoring` | `962f50c8eeb55d4b42b25c625e543236e80c30f6` |
| Spec, read-only | `/home/parallels/go/src/github.com/optechlab/intro-tree` | `pw-protocol-modelling` | `c58ff518b77302400749346e270edde250b9a0a3` |

The Go delta from `29ec9e5dfdce3cf16e5f4e5468b8f406215514b6` was only the
GO_LOOP-01 report. All 25 input SHA-256 identities listed there matched live
files. Recovery V4 matched
`0197adfd28931257873e2e12e4a6c4d317ce28c413cdc08401ec33c95a473341`.
Read live repository instructions, implementation reality, model index,
state/action/conformance contracts, draft recovery contract and relevant model
operators/scenario/mutation evidence. No semantic conflict was found.
Disk had approximately 15 GiB available, 88% utilization. The existing offline
runner environment supplied `GOPROXY=off`, `GOSUMDB=off`,
`GOTOOLCHAIN=local`, `GOFLAGS=-mod=readonly`; Go is `1.27.1 linux/arm64`.

**Changes and actual API.** Only these seven allowed paths changed:

| File | Change / locator |
|---|---|
| [wallet/history_v2.go](../../wallet/history_v2.go#L37) | New owned `EstablishedPWHistoryV2`: explicit role, exact accepted record and exact companion. `New` at L91 pins independent Root/local identity and role with trusted verifier/store dependencies. `PreserveEstablishedPWHistoryV2` at L105 validates before retention; `ReadEstablishedPWHistoryV2` at L118 revalidates and distinguishes absence from errors. `RecoveryStatus` at L56 is always `RecoveryUnconfirmed`. |
| [wallet/vaultstore/history_v2.go](../../wallet/vaultstore/history_v2.go#L44) | New adapter borrows an independently provisioned open Vault. One bounded canonical version-1 archival envelope in `wallet-established-pw-history-v2`, key `history`. L53 compares and publishes within one Update: exact duplicate aborts without Put/commit and succeeds; different evidence conflicts; failures propagate. L78 reads without writes. |
| [internal/pw/recovery_capture_v2.go](../../internal/pw/recovery_capture_v2.go#L19) | New read-only `CaptureEstablishedPWHistoryV2` authenticates with `readLocalHistoryV2` and copies exact accepted/companion bytes in the same source View. `HistoryVerifierV2` at L60 is the real stateless verifier supplied by trusted Wallet composition, with no Node lookup or signer. |
| [internal/pw/history_v2.go](../../internal/pw/history_v2.go#L68) | Extracted canonical accepted-record decoding and pure request/response/role/companion checks at L81. Existing operational holding/use validation and legacy behavior remain in the Node reader. |
| [internal/pw/invitation.go](../../internal/pw/invitation.go#L200) | Extracted pure canonical invitation validation; existing read behavior, errors and eligibility remain unchanged. |
| [internal/pw/recovery_capture_v2_test.go](../../internal/pw/recovery_capture_v2_test.go#L81) | New integration and rejection tests use existing requester/acceptance APIs, disposable identity fixtures and independent encrypted Vault provisioning. All Wallet API tests use the real verifier. |
| `docs/implementation/GO_LOOP-02-result.md` | This execution report. |

The domain package imports only standard-library bytes/errors and existing
`err2` packages. Node capture and Wallet retention are separate operations;
no database handle, transaction or callback crosses the domain API. Pins are
copied at construction, inputs are copied before validation/publication and
read results are owned. Only the required requester attempt or target Consumed
invitation accompanies the exact accepted transcript. No operational authority,
holding, policy/trust, device, session, signer, token or activation record is
archived. The consumed invitation remains historical evidence only.

**Semantic mapping.** Locators below are in the pinned read-only spec root.

| Boundary | Evidence and implementation meaning |
|---|---|
| Independent local commits | [Invitation `BobAccept`:153 and `ReceiveAcceptance`:178](/home/parallels/go/src/github.com/optechlab/intro-tree/IntroTreePWInvitationV1.tla#L153), [action contract:84](/home/parallels/go/src/github.com/optechlab/intro-tree/docs/contracts/IntroTree_Implementation_Action_Map.md#L84). Capture requires the selected local accepted record; Bob's commit cannot make Alice's pending attempt exportable. |
| Exact immutable origin/contact orientation; no resurrection | [Invitation `HistoryNeverResurrects`:351 and `ContactHistoryIsImmutable`:412](/home/parallels/go/src/github.com/optechlab/intro-tree/IntroTreePWInvitationV1.tla#L351), [V4 `OriginBindingImmutable`:335](/home/parallels/go/src/github.com/optechlab/intro-tree/IntroTreePWRecoveryV4.tla#L335), [state contract:310](/home/parallels/go/src/github.com/optechlab/intro-tree/docs/contracts/IntroTree_StateSemantics_Contract.md#L310). Shared validation authenticates the canonical request, ad, response purposes/signatures, complete binding and exact request digest; retention cannot replace the original bytes. Historical validity requires no fresh bootstrap data or current permission. |
| Separate local stores | [V4 `LocalFrames`:394](/home/parallels/go/src/github.com/optechlab/intro-tree/IntroTreePWRecoveryV4.tla#L394), [conformance contract:514](/home/parallels/go/src/github.com/optechlab/intro-tree/docs/contracts/IntroTree_Conformance_Test_Map.md#L514). Source View and destination Update are separate, with no peer writes, nested transactions or network I/O in transactions. |
| Archival prerequisite only | [V4 `Init`:95](/home/parallels/go/src/github.com/optechlab/intro-tree/IntroTreePWRecoveryV4.tla#L95), [combined prefix:127](/home/parallels/go/src/github.com/optechlab/intro-tree/MCIntroTreePWRecoveryV4_CombinedRecovery.tla#L127), [documented incomplete-confirmation/holding/authority mutations:1066](/home/parallels/go/src/github.com/optechlab/intro-tree/docs/architecture/IntroTreePWRecoveryV1.md#L1066), [draft recovery contract:3](/home/parallels/go/src/github.com/optechlab/intro-tree/docs/contracts/IntroTree_PW_Recovery_Contract.md#L3). This supplies only part of independently retained point-0 initialization material. It is not `TransferPart`, `ConfirmProtectedPoint` or `Restore`, and claims no formal refinement. |

**Acceptance evidence.** Tests are in `recovery_capture_v2_test.go` above.

| Test / line | Result and limit |
|---|---|
| `TestWalletHistorySurvivesOriginalNodes`, L81 | Both roles independently pass, including Bob capture before Alice commits and refusal of Alice's pending capture. Exact accepted/companion bytes, signed identities and contact orientation match. Both Node DBs are closed and removed; only the Wallet DB reopens with its own retained provider/key and unchanged spent budget. Readback uses no source handle or Node lookup. Pin/input/output ownership, unchanged source/peer files and encryption counters, archival-only state and unconfirmed status are asserted. |
| `TestCaptureHistoryRejectsUnestablishedAndLegacy`, L180; `TestCaptureHistoryRejectsCorruptLocalCommit`, L224 | Missing, pending, genuine v1, malformed/noncanonical, bad signatures, changed contacts/ad and missing/mismatched companion evidence fail closed. Genuine v1 is also rejected by direct Wallet admission. |
| `TestWalletHistoryRejectsWrongPinsAndRole`, L252; `TestWalletHistoryDirectAdmission`, L404 | Independent wrong Root/local pins and wrong roles fail. Direct submissions cannot bypass canonical/signature/purpose/digest/full-binding/companion checks; invalid candidates make no destination writes. Wrong pins also refuse retained readback. |
| `TestWalletHistoryDuplicateAndAuthenticatedConflict`, L436; `TestWalletHistoryConcurrentPublication`, L468 | Duplicate succeeds with exhausted encryption budget and byte-identical DB. A different, independently verified valid signature on the same accepted payload conflicts and preserves the original. Concurrent valid candidates produce one winner, one conflict and exactly one seal. |
| `TestWalletHistorySealFailurePublishesNothing`, L505 | Existing finite-lease fixture injects destination sealing failure. Error propagates; no record or newly created namespace survives, including after reopen. Budget is never reset. Closed-store read/write errors also propagate. This is not a power-loss/backend-crash experiment. |
| `TestWalletHistoryReadRevalidatesStoredEvidence`, L538 | Test-only encrypted storage tampering with envelope/evidence/version/role/companion is rejected after reopen, returning zero history and an error, never usable data or absence. |
| `TestWalletHistoryNeedsNoCurrentAuthority`, L588 | After local Deny, holding deletion and loss of Known/device prerequisites, expired historical evidence still archives and verifies. Node records remain unchanged and no signer operation occurs. |

**Commands and outcomes.** Read-only preflight used `git --no-optional-locks`,
`rg`, file reads, Python SHA-256 comparisons and `df -h`. Optional path probes
reported absent ancestor instruction files and two old fixture filenames;
all required references and the actual fixtures were present. No rejected
sandbox operation or baseline failure occurred.

| Validation command | Exit / result |
|---|---|
| `make lint` before edits | 0; `0 issues` |
| Existing invitation/contact regression selection with `go test -mod=readonly -count=1 ./wallet/... ./internal/pw -run '^(TestReceiveAcceptanceV2IndependentContacts\|TestContactV2CorruptionNeverBecomesAbsenceOrDeletion\|TestInvitationIssuanceAndTimeBoundary)$'` | 0; PW 1.001 s |
| `go test -mod=readonly -count=1 ./wallet/... ./internal/pw -run '^(TestWalletHistory\|TestCaptureHistory)'` | Initial exit 1 detected an adapter error-propagation omission and an incorrect fixture comparison. Both were fixed; rerun exit 0, 1.175 s. After additional genuine-v1/role checks and semantic wrapping, exit 0, 1.159 s. |
| `go test -mod=readonly -count=1 ./wallet/... ./internal/pw/...` | 0; PW 123.971 s, messagehttp 0.004 s |
| `go test -mod=readonly -race -count=1 ./wallet/... ./internal/pw/...` | 0; PW 434.550 s, messagehttp 1.017 s; no race reports |
| `go test -mod=readonly -count=1 ./...` | 0; all repository packages passed; PW 149.791 s |
| `make lint` after changes | 0; `0 issues` |
| `git --no-optional-locks diff --check` | 0 |
| Explicit `gofmt -l` and new-file whitespace/EOF checks | 0; all six changed Go files formatted; all five untracked files separately checked for trailing whitespace and final newline |

No required check was skipped. The race suite, repository-wide suite and final
lint overlapped; their reported package durations are not summed wall time.
All final checks used the installed offline toolchain without downloads.

**Deferred obligations.** D01–D05 approve only this archival slice. No complete
point confirmation, signed wallet receipt, restoration, reauthorization,
activation, automatic synchronization or new authority is implemented. No
model, contract, storage engine, crypto, protocol wire format, dependency,
Makefile, runner, UI or transport change was made. Tests reuse existing local
test transports in required regression suites; no network experiment, Docker,
standalone service or TLA+ run was started.

Signed transcripts and companions cannot prove a hostile Node's local commit;
the capture boundary is trusted for that fact. Production Wallet ownership
authentication, key custody, truly independent failure domains, rollback/crash
protection, complete recovery material, later policy/trust preservation and
actual restoration remain unverified. Separate local files demonstrate bounded
independent retention, not production custody or all V4/V19 recovery semantics.

**Final scope/status audit:** both roots, branches and HEADs still match the
baseline table; all 25 recorded input identities still match. Spec status is
clean. Go has exactly the seven allowed paths below, no staged changes and no
unrelated changes. Disk availability remains approximately 15 GiB. No commit,
tag, branch switch, destructive Git command or other Git write was performed.
No agents were delegated. No blocker remains for this bounded archival task.

~~~text
 M internal/pw/history_v2.go
 M internal/pw/invitation.go
?? docs/implementation/GO_LOOP-02-result.md
?? internal/pw/recovery_capture_v2.go
?? internal/pw/recovery_capture_v2_test.go
?? wallet/history_v2.go
?? wallet/vaultstore/history_v2.go
~~~
