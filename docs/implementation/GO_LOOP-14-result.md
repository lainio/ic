# GO_LOOP-14 — Authenticated message delivery after recovery

Codex status: `completed` for the bounded implementation/offline gate: code,
required offline checks, style/scope audit and report. This does not accept
the owner live gate or overall GO_LOOP-14.

**OWNER LIVE GATE: PENDING / UNRUN.** Codex has not enabled the live opt-in,
published an onion service, or tested public Tor reachability. Owner review
and the actual live test remain required.

Work started on 2026-12-13 at 12:52:04 UTC. The 30-minute deadline is
13:22:04 UTC. Final verification and elapsed time are recorded below.

The new development component delivers one disposable signed UTF-8 payload
from the selected recovered initiator to its recovered responder, with one
immutable outgoing/inbox slot and a separately committed sender ACK. It is
not V19 `StrongUsePW`, general messaging, application-payload recovery, AKE,
or a production endpoint. Signatures authenticate the payload; this adds no
end-to-end encryption beyond Tor transport. Local records use the existing
Vault protection.

**Owner evidence for GO_LOOP-13.** The owner reports that the live GO_LOOP-13
test, review, lint, other checks and tests passed and were committed as
`a88c99ed6e09a806533eb6bed458bb8934ba87e3`. This is owner-provided acceptance
evidence, not execution in this Codex run. No explicit recorded addendum was
found in the historical report. Its original PENDING/UNRUN wording and all
its bytes remain unchanged. No owner-test duration, Tor version or raw logs
are inferred.

**Frozen inputs and preflight.**

| Input | Observed value |
|---|---|
| Go physical root | `/home/parallels/go/src/github.com/lainio/ic` |
| Go branch / HEAD | `tla-spec-based-refactoring-v1` / `a88c99ed6e09a806533eb6bed458bb8934ba87e3` |
| Required owner ancestor | `e14ecf7f9cc836a3f108d9db6b142832202f6363`; ancestry check passed |
| Spec physical root | `/home/parallels/go/src/github.com/optechlab/intro-tree` |
| Spec branch / HEAD | `pw-protocol-modelling` / `c58ff518b77302400749346e270edde250b9a0a3` |
| Native offline C Tor | `0.4.9.11`, Linux, Libevent 2.1.12-stable, OpenSSL 3.0.13 |
| Initial free disk | Approximately 11 GiB |
| Initial working trees | Both clean, including all untracked paths |

Pre-edit `make lint` exited 0 in 0.41 seconds, with zero issues. Applicable
AGENTS, implementation reality, reports 13/12 and relevant 08–11/01 sections,
owner changes `6e708e2` and `e14ecf7`, the live model index, required
state/action/conformance contracts, message model and architecture/test
references, recovery contract L63–114 and L158–181, combined-checker bounds,
product handoff §7.3 and StrongUsePW L409–417 were inspected. Focused reads
followed large truncated reference outputs. No specification edit or check
occurred.

All 25 GO_LOOP-01 inherited input hashes match, substituting only the supplied
current Go AGENTS hash. Both local and cached remote integration refs remain
at `a88c99e`; no remote operation occurred. The current Makefile, dependencies,
regular empty torrc fixture, owner edits and previous reports are preserved.

~~~text
Go AGENTS.md
7f37bf25e37894755c8ed257d1591aef6e4d6333d18f0b07e17e1cdbbd27323e
IntroTreePWRecoveryV4.tla
0197adfd28931257873e2e12e4a6c4d317ce28c413cdc08401ec33c95a473341
IntroTreePWMessageV1.tla
42e70db37d8e007d76c3b59e2c1e1d9d596a67bdb3def98d274170b235d1d3ea
~~~

**Authority and semantic mapping.**

This is the explicitly requested bounded development demonstration, inspired
by the existing message transaction/receipt semantics. It is not a mechanical
composition or refinement of the standalone message model, V4, or V19.
In particular, the standalone message model permits historical ACK observation
after the sender's own Deny/Delete; this prototype requires current local
Ready, holding, Applied permission and non-Deny for ACK and readback. The
separate record cannot grant entry to any existing message or strong-use API.
Formal contracts are unchanged.

| Implementation source | Reference and boundary |
|---|---|
| [Configuration:31](../../internal/pw/recovery_message_v2.go#L31), [read:42](../../internal/pw/recovery_message_v2.go#L42) | Reuses [use evidence/read:70](../../internal/pw/recovery_use_v2.go#L70) and [record:38](../../internal/recoveryuse/record.go#L38). Recovery contract L63–114 requires independent local permission, exact session and local commit revalidation; neither endpoint reads peer state. |
| [Prepare:163](../../internal/pw/recovery_message_v2.go#L163) | `IntroTreePWMessageV1.tla` L76 `CreateOutgoing` and L93 `RetryExact` inspire immutable save-before-send and explicit exact retry. New recovery-specific guards replace no legacy guard. |
| [Accept:211](../../internal/pw/recovery_message_v2.go#L211), [service:198](../../internal/pw/recovery_message_v2.go#L198) | Message model L99 `AcceptIncoming` and L113 `ReturnReceipt`; recovery contract `RespondUse` L97 and fresh-use discussion L103–114. Inbox and exact receipt commit together before receipt bytes escape. |
| [ObserveReceipt:249](../../internal/pw/recovery_message_v2.go#L249) | Message model L72 `MatchingReceipt`, L123 `ObserveReceipt` and L265 `ReceiptDiscipline` inspire exact evidence and separate ACK effects. Current Ready/permission is this prototype's stricter admission rule. |
| [Commit:115](../../internal/pw/recovery_message_v2.go#L115) | Action map L133–140 requires local transaction/transport separation and current exact retry guards. Message model L248 `HistoryAndIdempotence` and L279 `PolicyAndIsolation` inspire immutable evidence and one-store effects. |
| [Read:281](../../internal/pw/recovery_message_v2.go#L281) | Recovery contract L158–164 separates payload coverage and V19 freshness. State contract L409–417 still requires fresh device/epoch views for StrongUsePW; none are installed here. |
| [Shared live fixture:144](../../internal/pw/recovery_use_live_v2_test.go#L144) | Product handoff §7.3 at L196–208 requires inactive restore, separate authorization and fresh authenticated communication. Combined recovery architecture L15–27 limits the exercise to both restored Nodes and one selected initiator. |

The specification sources above are under the frozen read-only
`/home/parallels/go/src/github.com/optechlab/intro-tree` root:
`IntroTreePWMessageV1.tla`, `docs/architecture/IntroTreePWMessageV1.md`,
`docs/contracts/IntroTree_PW_Recovery_Contract.md`,
`docs/contracts/IntroTree_Implementation_Action_Map.md`,
`docs/contracts/IntroTree_StateSemantics_Contract.md`,
`docs/architecture/IntroTreePWRecoveryV4_CombinedRecovery.md`, and
`docs/IntroTree_First_Release_Consolidated_Product_Architecture_Handoff_2026-11-27.md`.
The message architecture L17–29 and L46–62 explicitly describe historical
ACK semantics; that policy remains separate from this recovery slot.

**Wire, session and local storage.**

[Wire definitions:16](../../internal/pw/recovery_message_wire_v2.go#L16) use
canonical CBOR arrays and existing identity signatures and `key.HashTagged`:

~~~text
binding = [version=1, Root, exactAcceptedRecordDigest,
           selectedInitiator, selectedResponder, exactSessionDigest]
message = [[binding, UTF8Text], senderSignature]
receipt = [[binding, exactSignedEnvelopeDigest], recipientSignature]
local-recovery-message-v1 = [version=1, exactEnvelopeBytes, receiptBytesOrNil]

session digest: pw-recovery-message-session/v1
  over canonical [version=1, exactSignedUseRequest, exactSignedUseResponse]
message signature: pw-recovery-message/v1
receipt signature: pw-recovery-message-receipt/v1
envelope digest: pw-recovery-message-envelope/v1
~~~

The accepted-record digest retains the existing `outgoingHistoryPurposeV2`
purpose. Expected identities and session come exclusively from authenticated
local `u.read(tx, true)`, which verifies both transcript signatures, exact
request-response binding, attempt, nonce, roles, contacts and generation.
A new valid signature over identical logical transcript or message contents
is different exact evidence. No incoming digest supplies the expectation.

Payloads are 1–256 bytes of valid UTF-8. Each actual encoded envelope and
receipt must fit 2048 bytes before publication. The local record is bounded
to 5120 bytes. Decoding sanitizes errors before tracing, re-encodes and
compares canonical bytes, and rejects trailing, malformed, oversized,
wrong-purpose, wrong-signature and mismatched fields. Existing recovery-use
and legacy wire formats are unchanged. The new key is included in the
[fresh-destination exclusions:103](../../internal/pw/recovery_restore_v2.go#L103).

**Commit, retry and security boundaries.**

`newRecoveryMessageV2` accepts only the fixed recovery-use component. Its
operations accept context and either disposable text or untrusted bytes;
there is no caller-selected signer, Vault, peer, destination or session.
It borrows the same owner mutex and recovered signer. Current local
history/holding, Applied permission, full deny-set, immutable staging and
no-legacy-first-use checks run for every operation and final admission.
Wallets can be closed after separate reauthorization.

Prepare signs outside storage, then saves one exact outgoing envelope in
one local Update before returning owned bytes. The responder freshly observes
its owned standby under the owner lock, signs outside storage, then commits
inbox and receipt together with one Put. The sender separately authenticates
and saves the receipt as ACK with one Put. No notification or receipt escapes
a failed commit. No signer/service/network operation or external callback
runs inside Update. Owner locks are released before HTTP dispatch or writing.

Eligible exact Prepare and Accept retries return the exact saved signed bytes,
without signing, sealing or writing. Eligible exact ACK duplicates also have
no write or seal. They reauthenticate in a final View: even an empty Bolt
Update would change physical database bytes. Different text or signed
variants conflict. **Prepare after ACK refuses**, including identical text;
there is no automatic dispatch. Read returns owned, authenticated local
records, not current remote policy or availability.

The existing Deny/Delete cancellation remains atomic with its own security
change; no second cancellation action was added. Deny retains holding;
Delete removes holding and marks Deleted. Allow cannot reset Canceled.
An emitted receipt can still reach a locally eligible sender after recipient
Deny/Delete. Sender-local cancellation blocks ACK. Higher responder attempts
invalidate old-session records and messages; occupied slots cannot be reused
or deleted implicitly. Corrupt, canceled, missing or superseded sessions
cannot expose active message observations. Historical bytes may remain;
general historical display/deletion policy is deferred.

Context cancellation observed before final callback admission rolls back the
proposed write; consumed encryption is not refunded. Cancellation or response
loss after receiver commit cannot undo its inbox. Concurrent exact preparations
and admissions converge on one signature and one seal per side. Protective
security actions work with Wallet closed, signer unavailable, service stopped
and malformed message records. No policy/Delete implementation change was needed.

**Transport and owner-only live composition.**

[PostMessage:134](../../internal/pw/internal/recoveryhttp/client.go#L134) uses
one fixed `/peer/pw/recovery-message` route. The existing authenticated use
binding supplies its host through `recoveryHTTPClient`. The SOCKS-only Unix
client retains exact onion/port/framing bounds, no environment proxy, redirects,
replay, direct fallback or automatic retry. HTTP success returns untrusted
receipt bytes; `ObserveReceipt` alone verifies and commits ACK.

[NewMessageServer:58](../../internal/pw/internal/recoveryhttp/server.go#L58)
explicitly installs a typed responder by trusted composition. `NewServer`
continues to refuse the message route. Existing Post/Probe/use routes retain
their behavior. Method/host/path/media/body checks precede domain admission.
The inherited worker supervisor and sanitized errors remain unchanged.

[TestRecoveryMessageLiveTorV2:133](../../internal/pw/recovery_message_live_v2_test.go#L133)
shares GO_LOOP-13's exact original-loss, independent-Wallet, native offline
verifier, authorized live standby, two live Tor children, private SOCKS,
readiness probe and attempt-1 recovery exchange. The test and live process
starter both require `INTRO_TREE_LIVE_TOR=1`. Explicit opt-in setup/network/
protocol failures fail, never silently skip. There is no local fallback.

After independent Ready/Seen, the live exercise sends the new payload, verifies
but withholds its first receipt from ACK, checks committed inbox/exact receipt,
explicitly prepares/posts identical saved bytes, compares receipt bytes and
commits ACK. It checks one recipient seal, two sender seals, reopened evidence,
Wallet bytes/accounting, original history and unchanged staging/use evidence,
and absence of legacy/device/Known/ad authority. The new reopen helper carries
the bounded live context. No old Node or spare signer/key is recovery input.

The shared fixture retains the six-minute probe budget, nine-minute overall
context and bounded child/server cleanup inside the owner's ten-minute test
timeout. Defers and registered cleanup cover failures. Successful cleanup
closes the client, owned standby, backend and children, reaps the offline
verifier and removes private directories. This is implemented cleanup policy;
actual live cleanup evidence remains UNRUN here.

**Executable offline evidence.**

| Test | Observed coverage |
|---|---|
| `TestRecoveryMessageBothRolesV2` | Actual v2 establishment; both originals removed before restores; recovered signers; separate holdings; before-Ready and before-Seen refusal despite keys/holding; owned buffers, exact retries, separate ACK, one seal per effect, reopen, unchanged peer/Wallet/evidence and legacy refusal. |
| `TestRecoveryMessageWireV2` | Signed wrong Root/origin/peer/direction/session/version/purpose/signer; altered signature/payload, invalid UTF-8, bounds/canonical/trailing rejection; authentic distinct signed variant and wrong-envelope receipt conflicts. |
| `TestRecoveryMessageExactTranscriptAndDiagnosticsV2` | Authentic receipt before saved outgoing refuses; API direction refuses; newly signed equivalent response changes the session; synthetic decoder markers and text stay out of traces; closed component refuses. |
| `TestRecoveryMessageSecurityV2` | Actual Deny/Delete before preparation, before admission, after inbox, before ACK; holding/Deleted effects, Allow non-resurrection, Wallet unavailable and remote-independent receipt admission. |
| `TestRecoveryMessageStoppedAndSupersededV2` | Stopped service blocks duplicate admission/read; authentic old-session messages fail after higher Seen with both empty and occupied slots; occupied old slot cannot admit a fresh message. |
| `TestRecoveryMessageCorruptAndSecurityIndependentV2` | Corrupt wire/receipt/version/record, wrong-kind slot, transcript, permission and deny-set fail closed; message corruption and signature-only use corruption do not prevent protective Deny/Delete. |
| `TestRecoveryMessageCommitRollbackV2` | Every new write refuses on exhausted seal lease and cancellation after sealing before callback admission; no partial outgoing/inbox/receipt/ACK, unchanged database and prior state after reopen, no usage refund. |
| `TestRecoveryMessageConcurrentV2`, `TestRecoveryMessageOwnerOrderingV2` | Eight concurrent exact prepares/admissions converge; one signature and seal each; actual concurrent Deny/Delete wait for the owner boundary, then block retries. |
| `TestRecoveryMessageSignerAndFinalGuardsV2` | Sanitized signer errors, unexpected panic propagation, no active storage transaction during signing, owner lock held, final cancellation and reentrant Deny recheck. |
| `TestRecoveryMessageHTTPV2` | Actual PW handler commits before deliberately failed response write; owner lock released; explicit exact retry returns committed receipt; actual security refusal. |
| `TestRecoveryMessageSOCKSResponseLossV2` | Fixed authenticated onion target/port and new route through local Unix SOCKS double and real PW APIs; first connection loses response after commit, explicit second POST returns exact receipt, separate ACK and reopen. No Tor reachability claim. |
| Recovery HTTP suite | Both use/message routes exercise exact destination, framing, body/header bounds, environment-proxy isolation, redirects, refusal, loss, no fallback/replay; unconfigured message route refuses. Existing panic/cancellation/private-socket tests retained. |
| Existing recovery/security/legacy suites | All seven real offline Tor tests ran without skip; authentic legacy replay regression ran explicitly in both roles; all GO_LOOP-13 tests retained, live opt-in disabled. |

**Commands and results.**

Go validation uses the installed local toolchain with `GOPROXY=off`,
`GOSUMDB=off`, `GOTOOLCHAIN=local`, `-mod=readonly`, and live opt-in disabled.
Lint uses `GOFLAGS=-mod=readonly`. No dependencies were fetched. Independent
checks overlap; elapsed times are per command. Logs/time records are disposable
`/tmp/go-loop14-*` files.

| Command | Observed exit / elapsed |
|---|---|
| Pre-edit `make lint` | 0 / 0.41 s; zero issues |
| Focused verbose message/wire/HTTP/use/legacy selection | 0 / 8.25 s |
| Seven-test explicit offline Tor selection | 0 / 9.37 s |
| `make test_wallet TEST_ARGS='-mod=readonly -count=1'` | 0 / 1.03 s |
| `go test -mod=readonly -count=1 ./internal/pw/... ./internal/torcontrol/...` | 0 / 183.18 s |
| `go test -mod=readonly -race -count=1 ./internal/pw/internal/recoveryhttp/...` | 0 / 2.35 s |
| `go test -mod=readonly -race -count=1 ./internal/pw -run '^(TestRecoveryMessage\|TestRecoveryUse\|TestReauthorizeBaseline\|TestDeleteHeld)'` | 0 / 74.86 s |
| `go test -mod=readonly -count=1 ./...` | 0 / 182.28 s |
| Local SOCKS/domain response-loss test, `-race -v` | 0 / 9.41 s |
| Final `make lint` | 0 / 21.41 s; zero issues |
| `git --no-optional-locks diff --check` | 0; tracked/untracked audit below |

The exact seven-test offline command from the task ran with
`INTRO_TREE_REAL_TOR=1`; its verbose log contains seven top-level PASS results
and no SKIP. `-list` confirmed the actual new message, wire, HTTP, recovery
security, real-Tor and legacy replay names. Default and race suites never
enabled live Tor.

Development corrections were explicit: the first focused run exposed empty
Update writes on exact retries, and a test assertion scope around the existing
fresh-destination guard. Final retries use a View and the negative test has
its own Plain/Handle boundary. Private database comparisons now use boolean
predicates rather than the older fixture's byte-dumping comparison. A lint
contextcheck failure prompted the bounded-context reopen helper. Final review
added the actual local SOCKS/domain response-loss composition, both empty and
occupied superseded slots, specific text assertions and clearer commit code;
focused/race/full checks were rerun after these changes. No lint setting or
legacy implementation was loosened. Nonfatal lint cache-write warnings under
the inherited read-only cache were left alone; no relocation or workaround.

**Style, scope, cleanup and limits.**

New fallible production functions and transaction callbacks use scoped
`err2.Handle`; propagation uses `try.To*` and localized decoder/service errors
use complete `try.Out*` chains. Existing `signRecoveryUse` sanitizes signer
errors before throwing and applies the new purposes. Assertions express
properties, with specific bounds and boolean private-value comparisons.
There are no fallible operations hidden in assertions merely to translate
errors. Ordinary defers release owner locks and clear temporary encodings
on errors and unexpected panics. No new failure-only named-error deferred
closures or compensation paths were needed. Test workers use `err2.Catch`,
report errors to the test goroutine and re-panic unexpected panics. The
transport's existing sanitized supervisor/HTTP-abort policy is preserved.

Direct returns in compatibility forwarders and test failure injection retain
their meaning; they introduce no propagation-only error branches. New test
helpers cover shared fixture setup, private frame comparison and context-bound
reopen, not generic application infrastructure. No `errors.As` use was added.
Only touched files were formatted, and private diagnostic markers are tested.

This remains both-restored, fixed generation 0 and one selected initiator,
with one immutable message slot. The first handoff milestone's original-peer
single-loss composition still requires separate work. General bidirectional
messages, fresh device/epoch views, full V19 Delete/Allow composition,
production custody/policy, later protected policy/trust changes, renewal,
retirement and replenishment remain deferred. D01–D05 retain operator-loss
independence as the objective, require the designated Wallet/data/keys to
survive, and exclude recovery after their loss and a solved copied-key threat.
There is no release-readiness, payload-backup, physical-failure-domain,
power-loss, exclusive-key-custody or secure-erasure claim.

Changed paths:

~~~text
internal/pw/recovery_message_v2.go
internal/pw/recovery_message_wire_v2.go
internal/pw/recovery_message_v2_test.go
internal/pw/recovery_message_wire_v2_test.go
internal/pw/recovery_message_live_v2_test.go
internal/pw/internal/recoveryhttp/client.go
internal/pw/internal/recoveryhttp/server.go
internal/pw/internal/recoveryhttp/http_test.go
internal/pw/recovery_restore_v2.go
internal/pw/recovery_use_live_v2_test.go
docs/implementation/GO_LOOP-14-result.md
~~~

Final audit at 2026-12-13 13:10:23 UTC: **18 minutes 19 seconds elapsed**,
with report finalization immediately afterward, within the 30-minute budget.
Both physical roots, branches and HEADs match preflight. The spec tree remains
clean, including untracked paths. Go has exactly the eleven allowed changed
paths above, no staged changes and no other tracked modifications. All 25
inherited hashes still match; integration refs, dependencies, owner inputs,
regular empty torrc fixture and all previous reports are unchanged. Report
source links resolve; touched Go formatting and tracked/untracked whitespace
checks pass. Approximately 11 GiB remains available. No Tor process remains.
All test/lint processes completed successfully; local socket workers and
connections are closed and supervised, including failure-path cleanup.

No Git write, commit, tag, branch change, remote operation, external network,
Docker, live onion publication, TLA+ check, dependency fetch, escalation,
sandbox workaround or sub-agent delegation occurred. No blocker remains for
the bounded offline gate. Owner review and live acceptance remain outstanding.

**Owner live acceptance command — NOT executed by Codex:**

~~~sh
INTRO_TREE_LIVE_TOR=1 go test -mod=readonly -count=1 -v -timeout=10m \
    ./internal/pw -run '^TestRecoveryMessageLiveTorV2$'
~~~

This command participates in the public Tor network and publishes a temporary
onion service. The owner separately records actual outcome, elapsed time and
cleanup evidence without logging addresses, keys, credentials, payloads or
transcript bytes. Overall GO_LOOP-14 acceptance requires that result and owner
review; owner reviews and commits.
