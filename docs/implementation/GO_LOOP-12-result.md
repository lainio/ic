# GO_LOOP-12 — Fresh authenticated recovery use

Status: `completed` — implementation, explicit real offline C Tor, required
tests/lint, style/scope audit and report completed within the budget.
Work started 2026-12-13 at 09:41:55 UTC; deadline 10:11:55 UTC.
Owner review and commits remain with the owner.

This implements the bounded development V4 `SendUse`, `RespondUse`,
`ReceiveUse` and `TimeoutUse` slice for one existing v2 PW, both Nodes
restored, generation 0, one configured initiator and at most two attempts.
Both original requester/target orientations are exercised. `Ready` and `Seen`
are independently committed, authenticated local observations. They provide
neither current remote permission nor application-message authority.

**Frozen inputs and preflight.**

| Input | Observed value |
|---|---|
| Go physical root | `/home/parallels/go/src/github.com/lainio/ic` |
| Go branch / HEAD | `tla-spec-based-refactoring-v1` / `42b512226f5ff6ffa806c22afd8b4020e22956dd` |
| Spec physical root | `/home/parallels/go/src/github.com/optechlab/intro-tree` |
| Spec branch / HEAD | `pw-protocol-modelling` / `c58ff518b77302400749346e270edde250b9a0a3` |
| C Tor | `0.4.9.11`, Linux, Libevent 2.1.12-stable, OpenSSL 3.0.13 |
| Initial free disk | Approximately 12 GiB |

Both trees were initially clean, including untracked paths. Read applicable
AGENTS instructions, implementation reality, GO_LOOP-08–11 and relevant
01/07 evidence, the live model index and state/action/conformance contracts.
Focused reads covered the specified recovery contract, V4 actions,
`SessionRecords`, `Permits`, independent combined-checker `AttemptOrder` and
`ReceiveAdmission`, combined architecture restrictions, product handoff §7.3
and V19 StrongUse/Deny/Delete/Allow. Large initial outputs were truncated;
focused follow-up reads supplied the relevant sections. No relevant drift,
overlap, missing required reference or semantic conflict was found.

All 25 inherited GO_LOOP-01 input hashes matched, substituting only the supplied
current Go AGENTS hash. The current committed cleanup and prior reports were
preserved. The local integration branch and cached remote integration ref
both pointed to the frozen Go HEAD; neither was changed or queried remotely.
Pre-edit `make lint` exited 0 with zero issues, in 0.47 seconds.

~~~text
Go AGENTS.md
19aafaf54bbbad84b25ae088cdcc70a3ca0e16f0658efb881712d190acade7f3
IntroTreePWRecoveryV4.tla
0197adfd28931257873e2e12e4a6c4d317ce28c413cdc08401ec33c95a473341
Makefile
9895fb0f9167dde5270a4d796086d7552fe70149fa25b91d4d2104f8a68099e9
wallet/vaultstore/baseline_point.go
b7f0dad0b6c684460c447037b25b5a795847b2c0fd9085007387065cf8e18694
internal/pw/recovery_activation_material_v2_test.go
283a913400902ca8fb098eb5d398e0ff3c054dc670dc5f12944b5744f47b16ed
~~~

**Actual APIs and source mapping.** All recovery-use composition and wire
types remain package-private; there is no production endpoint.

| Source | Responsibility |
|---|---|
| [Wire:15](../../internal/pw/recovery_use_wire_v2.go#L15) | Three distinct request, response and exact-request-digest purposes. |
| [Wire arrays:26](../../internal/pw/recovery_use_wire_v2.go#L26) | Versioned original-role/use-direction binding, request and response arrays. |
| [Wire validation:62](../../internal/pw/recovery_use_wire_v2.go#L62) | Bounded canonical decoding and signatures against independent expected pins. |
| [Composition:33](../../internal/pw/recovery_use_v2.go#L33) | `newRecoveryUseV2(permission, initiatorRole, wrappingKey, standby)` fixes the restored Node and shared owner boundary; opens only staged wrapped identity using `nodeidentity.OpenRecoveryMaterial`. |
| [Local evidence:70](../../internal/pw/recovery_use_v2.go#L70) | Existing permission/history/staging validators, full deny-set checks and exact immutable evidence fingerprint. |
| [Stored evidence:132](../../internal/pw/recovery_use_v2.go#L132) | Independently checks stored binding, request signature, attempt/nonce and exact response signature/digest. |
| [Commit:180](../../internal/pw/recovery_use_v2.go#L180) | One final local Update rereads exact evidence, current permission and complete prior phase before one record Put and final cancellation check. |
| [SendUse:201](../../internal/pw/recovery_use_v2.go#L201) | Fresh random nonce, recovered identity signature, durable Await before returning owned request bytes. |
| [RespondUse:233](../../internal/pw/recovery_use_v2.go#L233) | Local holding/policy, bounded monotonic request admission, fresh owning-connection observation and durable Seen before returning response bytes. |
| [ReceiveUse:275](../../internal/pw/recovery_use_v2.go#L275) | Exact outstanding authenticated request/response pair becomes local Ready. |
| [TimeoutUse:303](../../internal/pw/recovery_use_v2.go#L303) | Await-0 becomes Idle-1; Await-1 becomes terminal Canceled, without touching emitted bytes. |
| [Read/Close:327](../../internal/pw/recovery_use_v2.go#L327) | Authenticated local readback and owner-serialized component shutdown; no sending or service restart. |
| [Storage:38](../../internal/recoveryuse/record.go#L38) | Single root slot, canonical structural validation and owned reads. |
| [Cancellation:138](../../internal/recoveryuse/record.go#L138) | `CancelInTx` validates independent Root/local binding and exact peer, clears current evidence and retains a terminal record. |
| [Deny:172](../../internal/policy/denied.go#L172) | Scoped cancellation in the SAME existing policy Update. |
| [Delete:284](../../internal/pw/recovery_reauthorize_v2.go#L284) | Scoped cancellation in the SAME restored-profile Delete Update as holding removal and Deleted lifecycle. |
| [Fresh destination:103](../../internal/pw/recovery_restore_v2.go#L103) | New slot added to the existing known-slot exclusion list. |

**Wire and authorization choices.**

The new wire arrays have version 1 and are separate from v2 first-use wire
formats. They use the existing canonical CBOR, `key.HashTagged` and identity
signature helpers. Each message is bounded to 2048 bytes. The request payload
is `[binding, attempt, nonce32]`; binding is:

~~~text
[version=1, Root, originalRequester, originalTarget, acceptedDigest32,
 selectedInitiator, selectedResponder, generation=0, responderHostname]
~~~

Original roles occupy distinct positions; use direction can reverse them.
The accepted digest is the existing `outgoingHistoryPurposeV2` hash of the
exact accepted record, including original signed evidence. This introduces
no new PW ID. The hostname comes from the locally authenticated responder
standby declaration, never an incoming request. Both declarations are
authenticated against the local accepted history on every evidence read.

The request signs `pw-recovery-use-request/v1`. The response payload is
`[version=1, entireRequestPayload, exactSignedRequestDigest32]`, signed under
`pw-recovery-use-response/v1`. Its digest uses
`pw-recovery-use-request-digest/v1` over the entire exact signed request bytes.
A separately signed encoding of the same request payload cannot substitute
for the committed request. Purpose, signature, canonical encoding, all binding
fields, attempt and nonce checks reject legacy or mismatched evidence.

Each Send calls `crypto/rand.Read` for 32 fresh bytes. Equality with the
previous attempt's nonce is refused, without an internal retry. Attempts 0/1
are bounded local indices, not epochs, time, grants or generations. There is
no TTL, automatic retry or liveness claim.

Trusted composition supplies the fixed restore/permission object, selected
initiator role, independently retained wrapping key and, for the responder,
the existing standby component for the SAME restore object. The constructor
authenticates staging and history before unwrapping outside the transaction.
Generated signatures are verified under the original independent local pin;
no signer-reported identity supplies authority. Key possession alone is
insufficient: every use admission and final commit needs actual authenticated
holding, Applied lifecycle, exact signed historical Allow and current local
non-Deny, with the entire deny-set validated. Pending, Deleted, absent or
corrupt permission/history/staging refuse use.

The component holds the shared owner mutex across local reads, signing,
service observation and final commit, then releases it before returning bytes
for explicit delivery. Neither endpoint has the other Node or Wallet as an
input. Use does not read even its own Wallet. The tests close both Wallets
and stop verification Tor before completing the exchange.

Responder activation follows GO_LOOP-11 ordering: Start while Pending, then
separately reauthorize. No restart guard is relaxed. Respond uses the owned
`standbyActivationV2.service` handle under the already-held owner mutex and
calls its fresh `Observe`, avoiding recursive locking. That handle was
created by Start against the exact authenticated own declaration for the
same immutable restored material. Observation proves momentary owning-control
presence only. External Tor loss can intervene afterward. The initiator
requires no own active service. Service lifetime remains independent of use,
policy and holding.

**Local state and cancellation boundaries.**

The only new persistent record is root key `local-recovery-use-v1`, bounded
to 5120 bytes:

~~~text
[version=1,
 [Root, local, peer, acceptedDigest32, selectedInitiator],
 state, attempt, previousNonce, exactSignedRequest, exactSignedResponse]
~~~

`Canceled` is the canonical Go/storage spelling of the model's `Cancelled`
terminal state, following the existing lint spelling rule; its semantics
are unchanged. Absent state represents initial Idle at attempt 0. Stored
Idle exists only at attempt 1 and retains the prior nonce. Await stores the
exact request; Ready/Seen store the exact request and response. Canceled
retains binding and attempt but no request, response or prior nonce.

Send, Respond, Receive and Timeout each make one local record write. The
final Update revalidates the complete prior record and exact history,
companion, signed assertion and staging fingerprint. Signing, identity unwrap
and Tor operations are outside transactions; no callback, nested transaction,
Wallet read or network delivery occurs in Update. A failed seal or context
cancellation before commit admission returns no outgoing bytes/Ready, rolls
back the record and never refunds encryption usage. Unexpected panics are
propagated; locks and unconditional temporary-buffer cleanup still run.

The responder accepts attempt 1 when 0 was never observed. After Seen-0 it
requires a strictly higher attempt and a different nonce; after Seen-1 it
refuses every further request. Duplicates and delayed earlier requests never
replace Seen. This monotonic admission is a deliberate restricted
implementation choice, stronger than V4's general RespondUse action.

Deny and restored-profile Delete call the small shared storage helper inside
their existing local Update. It needs no signer, Wallet, Tor observation or
peer availability. Deny retains holding; Delete removes holding and marks
permission Deleted. Both clear the active recovery observation atomically.
Malformed/wrong-kind/unbound storage fails closed. Policy intentionally checks
structural local binding, while PW owns signature/admission verification;
protective cancellation needs no protocol signer or signature callback.
An unrelated-peer Deny leaves this PW's use record unchanged. Absent state
adds no cancellation write, and exact valid repeats remain no-write/no-seal.
Storage errors retain their identity in the new helper and Deny path; the
preexisting public Delete API's `ErrDeleteHeld` translation is unchanged.

Allow removes only the existing policy block. It cannot reset Canceled or
recreate holding. Before any use record exists, explicit Allow can permit a
fresh first attempt if the original Applied authorization and holding remain
valid. A general subsequent Allow/reopen protocol is deferred.

Readback authenticates local records after reopen. Active observations also
require current local policy/holding; absent and terminal state are distinct
from corruption. No automatic sending or restored pre-loss session occurs.
A response emitted before responder Deny/Delete can still be accepted by a
permitted Await initiator. Conversely, initiator Deny cancels Await so delayed
delivery cannot revive it, even after Allow. No remote-permission claim,
shared session flag or packet recall is inferred.

**Observed acceptance evidence.**

| Tests / source | Evidence |
|---|---|
| [Original loss:36](../../internal/pw/recovery_use_v2_test.go#L36) | One actual establishment, two independently keyed Wallets, identical oppositely oriented signed contacts, own token only, correct companion/wrapped identity/confirmed historical permission. Both original stores and identity/unlock files are removed and generator Tor reaped before either restore. |
| [Exchange:366](../../internal/pw/recovery_use_v2_test.go#L366) | Both use orientations; unheld initiator refusal, locally permitted Send while responder unheld, authentic request refused until separate responder reauthorization, independent commits, genuine delayed response and same-contact retry, original signed evidence hashes unchanged, owned-byte delivery and reopen. |
| [Real C Tor:471](../../internal/pw/recovery_use_v2_test.go#L471) | Actual both-restored exchange with recovered signers, separate verification/service Tor, both Wallets unavailable during use, owning-service observation and a separate otherwise-eligible stopped-service refusal. |
| [Lost request:512](../../internal/pw/recovery_use_v2_test.go#L512) | Attempt 1 accepted without observed attempt 0; second timeout with authentic response still pending is terminal; packets remain owned by the test. |
| [Wire:14](../../internal/pw/recovery_use_wire_v2_test.go#L14) | Authentically signed wrong Root/roles/origin/direction/contact/generation/attempt/nonce-length, wrong purposes/signers, malformed/oversized/noncanonical bytes, substituted response and exact-request-signature digest. |
| [Nonce/configuration:155](../../internal/pw/recovery_use_wire_v2_test.go#L155) | Reused nonce at higher attempt, wrong roles/pins/wrapping key/standby and reverse API direction refuse. |
| [Corruption:537](../../internal/pw/recovery_use_v2_test.go#L537) | Stored signature/state/binding/prior nonce, canonical bounds, wrong-kind slot, staging, permission and malformed deny-set refuse read/use/reopen; structurally corrupt cancellation refuses without writes. |
| [Signer/recheck:631](../../internal/pw/recovery_use_v2_test.go#L631) | Sanitized private signer error with tracing enabled, unexpected panic propagation, cancellation and reentrant Deny between read and commit. |
| [Concurrency:696](../../internal/pw/recovery_use_v2_test.go#L696) | Eight concurrent Sends and eight concurrent Responds each have one winner; workers report errors on the test goroutine with explicit panic policy. |
| [Security:762](../../internal/pw/recovery_use_v2_test.go#L762) | Actual Deny/Delete in absent, Await-0, Idle-1, Await-1, Ready and Seen phases, Wallets closed; holding/lifecycle effects, exact retries, Allow non-resurrection, remote-independent delayed response and reopen. |
| [Atomic failure:878](../../internal/pw/recovery_use_v2_test.go#L878) | Seal failure for every use action; cancellation after sealing before admission; Deny/Delete fail after cancellation's first seal with all state rolled back and usage spent. |
| [Owner ordering:974](../../internal/pw/recovery_use_v2_test.go#L974) | Both security-before-use and concurrent use-before-security orders; owner mutex spans signing and commit. |
| [Shared slot:47](../../internal/recoveryuse/record_test.go#L47) | Structural/canonical/bounds checks, owned reads, exact-peer cancellation, absent/terminal no-write behavior and preserved storage error identity. |

The pre-loss recovery response is explicitly a separately signed probe, not
an actual pre-loss recovery exchange. The legacy v2 first-use response is
produced by the real old first-use API on the SAME original exchange. Both
fail against the new outstanding request. Existing
`TestReconstructHistoryCannotResurrectAuthorityV2` also ran explicitly in both
roles, with authentic old messages and independently satisfied legacy guard
prerequisites. New Ready/Seen leaves legacy use, device, Known, ad and message
slots absent; existing first-use and message-history admission still refuse.

Normal tests use the explicit local controller protocol probe, which is not
Tor evidence. Real tests use existing `startOfflineTor` with
`DisableNetwork=1`, no SOCKS/OR/Dir ports, disposable private directories and
the unchanged regular empty torrc fix. Requests/responses are explicitly
delivered as byte copies in test code, never through Tor. All Tor children
are closed/reaped and their private directories removed by the harness.

**Commands and results.** All Go commands used the existing offline toolchain:
`GOPROXY=off`, `GOSUMDB=off`, `GOTOOLCHAIN=local`, `GOFLAGS=-mod=readonly`.
No dependency fetch occurred. Independent checks overlapped; elapsed times
below are per command, not additive. Logs are disposable `/tmp/go-loop12-*.log`.

| Command | Observed exit / elapsed |
|---|---|
| Pre-edit `make lint` | 0 / 0.47 s; zero issues |
| Focused `go test -mod=readonly -count=1 ./internal/recoveryuse ./internal/pw -run '^(TestRecoveryUse\|TestRecord)'` | 0 / 13.49 s; PW 8.492 s, record 0.012 s |
| `go test -mod=readonly ./internal/pw ./internal/recoveryuse -list ...` | 0 / 0.51 s; all 14 new PW tests, two record tests, seven explicit Tor tests and authentic legacy regression listed |
| Explicit seven-test real-Tor selection from the task | 0 / 12.70 s; PW 11.922 s; all seven ran, no skips |
| `make test_wallet TEST_ARGS='-mod=readonly -count=1'` | 0 / 1.55 s |
| `go test -mod=readonly -count=1 ./internal/recoveryuse/... ./internal/policy/... ./internal/pw/... ./internal/torcontrol/...` | 0 / 197.96 s; PW 196.311 s |
| `go test -mod=readonly -race -count=1 ./wallet/... ./internal/recoveryuse/... ./internal/policy/...` | 0 / 6.02 s; no race |
| `go test -mod=readonly -race -count=1 ./internal/pw -run '^(TestRecoveryUse\|TestReauthorizeBaseline\|TestPermissionBaseline\|TestStandbyActivation\|TestRestoreBaseline\|TestDeleteHeld)'` | 0 / 59.65 s; PW 46.370 s; no race |
| Explicit `-v -run '^TestReconstructHistoryCannotResurrectAuthorityV2$'` | 0 / 2.18 s; both roles ran |
| `go test -mod=readonly -count=1 ./...` | 0 / 153.46 s; all packages passed |
| Final `make lint` | 0 / 25.91 s; zero issues |
| `git --no-optional-locks diff --check` | 0; final untracked audit below |

The explicit Tor command was:

~~~sh
INTRO_TREE_REAL_TOR=1 go test -mod=readonly -count=1 -v ./internal/pw \
    -run '^(TestRecoveryUseRealTorV2|TestReauthorizeBaselineRealTorV2|TestPermissionBaselineRealTorV2|TestStandbyActivationRealTorV2|TestRestoreBaselineRealTorV2|TestBaselinePointRealTorV2|TestRecoveryActivationMaterialRealTorV2)$'
~~~

The `-list` command selected
`^(TestRecoveryUse|TestRecord|TestReauthorizeBaseline|TestPermissionBaselineRealTorV2|TestStandbyActivationRealTorV2|TestRestoreBaselineRealTorV2|TestBaselinePointRealTorV2|TestRecoveryActivationMaterialRealTorV2|TestReconstructHistoryCannotResurrectAuthorityV2)`
across `./internal/pw ./internal/recoveryuse` with `-mod=readonly`.

Development corrections were explicit: initial compilation caught the
`try.Out1(...).Handle(...).Val1` accessor, a copied validator constant, unused
test imports and the slice-specific `assert.SNil` requirement. Focused tests
then passed. Lint caught a test parameter shadowing builtin `real` and its
American spelling requirement for Canceled, including the storage label.
The label was corrected without a suppression or lint change; final
verification was rerun on that representation. Formatting-only test wrapping
was subsequently rechecked. Final fixture review extended Wallet byte/usage
comparison from immediately after reopen through restore, activation and use;
a parenthesis typo in that additional test assertion was corrected before
the focused, explicit Tor, race and full-suite rechecks. The final diagnostic
audit also changed the same-contact assertion to a boolean comparison so a
failed test cannot print the contact; focused tests and lint rechecked that
diagnostic-only change. Optional analysis-cache persistence warnings on
the read-only golangci-lint cache are the inherited nonfatal condition; no
cache relocation, escalation or sandbox workaround was attempted.

**Style, scope and limitations.**

All new error-returning adopters and transaction callbacks have scoped
`err2.Handle` boundaries. Ordinary propagation uses `try.To*`; signer error
translation uses a complete `try.Out1` chain before diagnostics. Validation
uses specific assertions where applicable and boolean comparisons for keys,
records and transcripts. No new assertion API or style-only wrapper exists.
Ordinary defers release owner locks and clear unconditional temporary
material, including during unexpected panics. No new failure-only deferred
closure tests a named error. Worker `err2.Catch` explicitly forwards expected
errors and re-panics unexpected panics.

The public-key validator deliberately returns boolean classification with
explicit branches, matching the existing canonical P-256 predicate; these
are not error-propagation branches. Test doubles retain direct returns for
injected errors and explicit panic behavior. The inherited Delete error
classification is preserved. No other significant err2 exception remains.
Only touched files were formatted with installed gofmt/golines. No private
key, credential, assertion, binding or transcript value is logged by new code.

D01–D05 remain intact: independent Wallet protection and keys, Node-owned
local state, Wallet-owned confirmed authorization/release and transport
separation. The permission profile remains historical Allow with no recorded
trust. Current local Deny/Delete override it. Later unprotected original
changes can still be lost; this adds no journal, anti-rollback mechanism or
exclusive-key-custody guarantee.

This is not V19 `StrongUsePW`, authenticated key exchange, release readiness,
device/grant restoration, a production authorization route, a transport or
application communication. Software signer recovery creates no device,
Known/ad, recovery-grant or trust authority. Full V19 Delete cleanup and
strong-use freshness remain separate. The combined checker's both-restored
and single-selected-initiator restrictions are explicit composition bounds.
Original-peer integration, actual Tor message transport, application messages,
device/strong-use composition, general Allow/reopen, longer replay horizons,
generation 1, replenishment and repeated losses remain deferred.

These are disposable fixtures in one Go process, not proof of physical
failure-domain independence, durable production accounting, power-loss
behavior or secure heap/disk erasure. Wrapped signer cleanup is best effort.

Changed paths are exactly the allowed three existing files and seven new files:

~~~text
internal/policy/denied.go
internal/pw/recovery_reauthorize_v2.go
internal/pw/recovery_restore_v2.go
internal/pw/recovery_use_wire_v2.go
internal/pw/recovery_use_wire_v2_test.go
internal/pw/recovery_use_v2.go
internal/pw/recovery_use_v2_test.go
internal/recoveryuse/record.go
internal/recoveryuse/record_test.go
docs/implementation/GO_LOOP-12-result.md
~~~

Final audit at 2026-12-13 10:09:29 UTC: **27 minutes
34 seconds elapsed**, within the 30-minute budget. Both physical roots,
branches and HEADs match preflight. The specification remains clean, including
untracked paths. Go has exactly the ten allowed changed paths above, no
staged changes and no other tracked modifications. The 25-entry input ledger
still matches; Makefile, committed vaultstore cleanup, torrc fixture, prior
reports and both integration refs are unchanged.

All nine touched Go files pass gofmt inspection and semantic wrapping checks;
tracked and untracked whitespace/EOF checks pass, and report source links
resolve. Approximately 11 GiB remains available. The process audit found no
Tor process; the fixture's explicit stop/remove checks passed. All test and
lint processes finished successfully after the documented corrections.

No Git write, commit, tag, branch change, remote operation, external network,
Docker, live onion publication, TLA+ check, dependency fetch, escalation,
sandbox workaround or sub-agent delegation occurred. No blocker remains for
this bounded development slice. Owner review and commits remain outstanding.
