# GO_LOOP-03 — Inactive PW history reconstruction

Status: `completed` — implementation, required tests/lint and scope audit passed.
Started 2026-12-11 at 18:39:53 UTC; final audit at 18:56:06 UTC:
**16 minutes 13 seconds**, with this report finalized immediately afterward,
within the 30-minute budget. Wallet history remains `RecoveryUnconfirmed`.

**Baseline.** Both live roots, branches and HEADs matched the frozen inputs;
both trees were clean, including untracked paths. The report path was absent.

| Repository | Absolute root | Branch | HEAD |
|---|---|---|---|
| Go | `/home/parallels/go/src/github.com/lainio/ic` | `tla-spec-based-refactoring-v1` | `266e46e783e711a7e36d95c9d401b47f35562994` |
| Spec, read-only | `/home/parallels/go/src/github.com/optechlab/intro-tree` | `pw-protocol-modelling` | `c58ff518b77302400749346e270edde250b9a0a3` |

The entire Go delta from reviewed `613afeec50250f87febff0682d2bbcc6f18cc831`
was the owner's `PKG_WALLET` and `test_wallet` Makefile addition; preserved.
Read GO_LOOP-01/02 reports, applicable instructions, implementation reality,
the live model index, state/action/conformance contracts, and the draft recovery
contract with its referenced actions, witnesses and mutation evidence. All 25
recorded GO_LOOP-01 input hashes matched. Recovery V4 SHA-256 matched
`0197adfd28931257873e2e12e4a6c4d317ce28c413cdc08401ec33c95a473341`.
Disk had approximately 15 GiB available. The existing offline environment used
Go `1.27.1 linux/arm64`, `GOPROXY=off`, `GOSUMDB=off`, `GOTOOLCHAIN=local`
and `GOFLAGS=-mod=readonly`. Baseline lint passed with zero issues.

**Implementation.** The private
[`installInactiveHistoryV2`](../../internal/pw/recovery_reconstruct_v2.go#L22)
takes a caller-owned `storage.WriteTx`, independently pinned Root/local keys
and owned `wallet.EstablishedPWHistoryV2` with explicit role. Only the test
file calls it. There is no public recovery endpoint or authorization flag.

| File / line | Responsibility |
|---|---|
| [Helper:12](../../internal/pw/recovery_reconstruct_v2.go#L12) | Documents caller transaction ownership, future designated-wallet authorization, confirmed complete point and fresh-destination prerequisites. Slot checks do not prove whole-DB freshness. |
| [Helper:29](../../internal/pw/recovery_reconstruct_v2.go#L29) | Calls the real `HistoryVerifierV2`, retaining shared canonical/signature/purpose/full-binding/role/companion validation and existing errors. No Node validation flag is trusted. |
| [Helper:36](../../internal/pw/recovery_reconstruct_v2.go#L36) | Probes all eleven live singleton keys before writing, including v1/v2 attempts, invitation, acceptance, holding, first-use and message/receipt state. Empty, malformed, partial and namespace conflicts refuse unchanged. |
| [Helper:43](../../internal/pw/recovery_reconstruct_v2.go#L43) | Exactly two original-byte Puts: accepted record, then saved requester attempt or matching target Consumed invitation. Errors return to the owning Update for rollback; exact repeats refuse. |
| [Tests:64](../../internal/pw/recovery_reconstruct_v2_test.go#L64) | Both roles use real establishment and completed source first use, Wallet preservation, closure/removal of both Node DBs, Wallet reopen with its original provider/accounting, and a freshly keyed replacement. Exact bytes, request/result identity, accepted-record digest, contact orientation, two-record-only state and absence of holding/session are checked after reopen. |
| [Tests:144](../../internal/pw/recovery_reconstruct_v2_test.go#L144), [188](../../internal/pw/recovery_reconstruct_v2_test.go#L188), [235](../../internal/pw/recovery_reconstruct_v2_test.go#L235), [276](../../internal/pw/recovery_reconstruct_v2_test.go#L276) | Invalid evidence, pins, role, companion, genuine v1 input/occupied state, all eleven empty/corrupt/wrong-kind slots, canonical orphan rows and an Active invitation refuse without writes, including after reopen. |
| [Tests:322](../../internal/pw/recovery_reconstruct_v2_test.go#L322) | Existing finite lease allows the first Put and fails the second. The error propagates, no history survives and the spent encryption remains spent after reopen. Closed-Vault errors also propagate. |
| [Tests:356](../../internal/pw/recovery_reconstruct_v2_test.go#L356), [390](../../internal/pw/recovery_reconstruct_v2_test.go#L390) | Separate disposable fixtures explicitly bootstrap local device/Known prerequisites and supply exact public ad fixtures, independently of reconstruction. Real device and contact guards pass. Exact acceptance/reply replay, new redemption of Consumed, usable-contact, first-use, outgoing/envelope/incoming/receipt paths remain inactive, including authentic old traffic, before and after reopen. |

The Wallet stays `RecoveryUnconfirmed`. Its retained evidence is exact across
reopen; its complete DB file and encryption accounting are unchanged throughout
readback and reconstruction. Existing Bolt reopening changes backend metadata,
so physical file equality is measured after that explicit lifecycle step.
The first test version incorrectly included reopen in that physical equality
window; the test was corrected without changing storage. No Wallet record,
key provider or spent accounting is replaced/reset. The guard fixtures use
existing fixture-style public ad injection, not online verification or recovery
of authority. Existing discarded signer-usability probes remain permitted;
reconstruction has no signer, and replay cannot generate a new acceptance
signature, consumption, holding or history rewrite.

**Semantic mapping.** References are in the pinned read-only spec root.

| Boundary | Live source and scope |
|---|---|
| Original independent acceptance | `IntroTreePWInvitationV1.tla`: `BobAccept` L153, `ReceiveAcceptance` L178. Tests reuse actual Go acceptance/capture; reconstruction does not rerun establishment. |
| Immutable history, no resurrection | Invitation `HistoryNeverResurrects` L351, `ContactDoesNotGrantUse` L404, `ContactHistoryIsImmutable` L412; V4 `OriginBindingImmutable` L335 and `NoAuthorityResurrection` L342. Exact accepted evidence survives with no holding or current session. |
| Inactive local reconstruction prerequisite | V4 `Restore` L194 and `LocalFrames` L394; draft recovery contract L47–56, L90–101 and Both losses/Inactive restore cases. Only one Node transaction changes; Wallet state never advances. |
| Limits of point-0 evidence | Combined checker `PrefixStep` L127 restores Late at point 0 after unconfirmed successor transfers. Combined architecture witness states 15–17 remain inactive. V1 architecture L1066–1076 documents incomplete-point, restored-holding and restored-Live mutations. These are historical references, not checks rerun here. |

**Validation.** Commands used the existing local offline toolchain. Existing
local regression transports are the only network use. No network experiment,
Docker, standalone service or TLA+ check ran.

| Command | Exit / result |
|---|---|
| `make lint` before edits | 0; zero issues |
| `go test -mod=readonly -count=1 ./internal/pw -run '^TestReconstructHistory'` | Final focused run 0; 0.928 s. Earlier iterations caught an incorrect map assertion and the Bolt reopen equality assumption; both test issues were corrected. |
| `make test_wallet TEST_ARGS='-mod=readonly -count=1'` | 0; both Wallet packages currently have no standalone test files; integration coverage is in PW |
| `go test -mod=readonly -count=1 ./internal/pw/...` | 0; PW 142.128 s, messagehttp 0.004 s |
| `go test -mod=readonly -race -count=1 ./wallet/... ./internal/pw/...` | 0; PW 427.738 s, messagehttp 1.017 s; no race reports |
| `go test -mod=readonly -count=1 ./...` | 0; all repository packages passed; PW 150.175 s |
| `make lint` after code/test changes | 0; zero issues |
| `git --no-optional-locks diff --check` | 0 |
| Explicit new-file `gofmt`, whitespace/EOF and allowed-path audit | 0; both Go files formatted, all three new paths checked separately |

The longer regression commands overlapped; package durations are not summed
wall time. No dependencies were fetched and no sandbox workaround was used.

**Unresolved obligations.** D01–D05 are retained: portable Wallet domain,
independent Vaults/keys, Node operational-state ownership, Wallet protected-state
ownership and transport-independent API. This is only an internal non-authorizing
building block. Future production use must establish designated-wallet
authorization, a confirmed complete recovery point and fresh destination.
No complete V4 Restore, V19 snapshot refinement, production key custody,
end-to-end recovery, power-loss/rollback proof, policy/trust restoration,
service material, activation or reauthorization is claimed. No existing guard,
architecture, dependency, Makefile, runner, contract or specification changed.

Only the following three new paths are intended changes; no commit/tag/branch
operation or other Git write was performed. The owner commits.

~~~text
docs/implementation/GO_LOOP-03-result.md
internal/pw/recovery_reconstruct_v2.go
internal/pw/recovery_reconstruct_v2_test.go
~~~

**Final audit:** both roots, branches and HEADs still match the baseline table;
all 25 recorded input hashes match. The spec tree is clean. Go contains exactly
the three allowed untracked paths above, with no tracked or staged changes.
The owner's Makefile addition and integration branch remain untouched. Both
new Go files are gofmt-clean; all three files passed explicit whitespace/EOF
checks, including untracked content. Approximately 15 GiB remains available.
No agents were delegated. No blocker remains for this bounded prerequisite.
