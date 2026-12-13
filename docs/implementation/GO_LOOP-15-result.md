# GO_LOOP-15 — Recovery with a surviving original peer

Codex status: **COMPLETED for implementation, required offline checks,
audits and this report.** This does not accept the overall increment or its
separate owner live gate.

**GO_LOOP-15 OWNER LIVE GATE: PENDING / UNRUN.** No live opt-in, public
onion publication or external-network test occurred in this run.

Work started on 2026-12-13 at 14:14:37 UTC. The 30-minute deadline is
14:44:37 UTC. Final verification time is recorded below.

The original participant can retain its generation-0 signed contact pair
before loss, initiate the existing bounded recovery-use exchange with the
replacement, and send one authenticated application message. Both original
role orientations pass offline. The original keeps its database, installed
identity, holding, device/Known/ad eligibility, policy and legacy history.
Only the lost participant restores and independently reauthorizes.

**Owner evidence, separate from this run.** The owner reports that both
GO_LOOP-13 and GO_LOOP-14 live tests, reviews, lint and other checks passed.
GO_LOOP-14's accepted ancestor is `6abea6fe11c49b6d7da76b2baa5970c2efe1498a`.
These are owner-provided results, not tests executed here. Historical reports
retain their original PENDING/UNRUN wording byte-for-byte. No owner timing,
Tor logs or cleanup result is invented.

**Frozen inputs and preflight.**

| Input | Observed value |
|---|---|
| Go physical root | `/home/parallels/go/src/github.com/lainio/ic` |
| Go branch / HEAD | `tla-spec-based-refactoring-v1` / `eb26470107e7cc62b0c4f59fc7222620e2f715ef` |
| Spec physical root | `/home/parallels/go/src/github.com/optechlab/intro-tree` |
| Spec branch / HEAD | `pw-protocol-modelling` / `c58ff518b77302400749346e270edde250b9a0a3` |
| Initial working trees | Both clean, including all untracked files |
| Installed offline C Tor | `/usr/sbin/tor`, version 0.4.9.11 |
| Disk | Approximately 11 GiB available |
| Pre-edit lint | Exit 0, 0.49 seconds, zero issues |

The two commits after the accepted GO_LOOP-14 ancestor change only the
cleanup comment in `recovery_use_live_v2_test.go` and the semantic-paragraph
instructions in `AGENTS.md`. Ancestry and their exact diff were checked.
Both local and cached remote integration refs resolve to `eb264701`; no
remote operation or Git write occurred.

All 25 inherited inputs in [GO_LOOP-01](GO_LOOP-01-baseline-result.md)
match, substituting only the intentional current Go AGENTS bytes from HEAD.
The actual current Go AGENTS SHA-256 is:

~~~text
5c0985243af9909d7a456f2c7b6c603ac11226e497b61c0d95f041180652a18e
~~~

The exact V4 SHA-256 remains:

~~~text
0197adfd28931257873e2e12e4a6c4d317ce28c413cdc08401ec33c95a473341
~~~

Applicable AGENTS, implementation reality, reports 14/13/12/11 and relevant
07–09/01 evidence were read. References inspected include the live model
index, required state/action/conformance contracts, recovery contract
L36–68, L96–134 and L147–185, the requested V4 operators, product decisions
D09/D18–D22/D29 and sections 7.3/7.4. The locally available implementation
handoff at
`/home/parallels/go/src/github.com/optechlab/IntroTree_Go_Implementation_Loop_Handoff_2026-12-10.md`
L251–266 explicitly describes reconnection with the existing peer without
updating its contact list. Owner style commits `6e708e2`, `e14ecf7` and
`eb26470` were inspected and preserved. No model was edited or checked.

**APIs and source mapping.** All new composition remains package-private.

| Source | Responsibility |
|---|---|
| [Record:20](../../internal/pw/recovery_original_v2.go#L20) | `original-recovery-contacts-v1`: canonical `[1, exactOwnDeclaration, exactPeerDeclaration]`, maximum 2080 bytes, public declarations only. |
| [Retention:54](../../internal/pw/recovery_original_v2.go#L54) | `retainOriginalRecoveryContactsV2(ctx, vault, owner, root, local, role, signer, pair) (bool, error)` is an explicitly authorized local retention operation. |
| [Local access:35](../../internal/pw/recovery_original_v2.go#L35) | `recoveryUseLocalV2` and `node()` share only Vault, owner mutex and independent pins/role between the two actual modes. |
| [Signer inspection:124](../../internal/pw/recovery_original_v2.go#L124) | Real `device.InspectLocal` with the installed signer through the existing sanitizing `localSigner` adapter, outside transactions. |
| [Original eligibility:150](../../internal/pw/recovery_original_v2.go#L150) | Authenticated original v2 history/holding, exact companion, complete deny-set and durable `contactGuardsV2`; rejects any inactive staging. |
| [Pair read:194](../../internal/pw/recovery_original_v2.go#L194) | Bounded decode, canonical re-encode comparison and `RecoveryContactsVerifierV2` against current authenticated local history; owned readback. |
| [Original constructor:221](../../internal/pw/recovery_original_v2.go#L221) | `newOriginalRecoveryUseV2(vault, owner, root, local, role, signer)` reads the already retained pair. No contact, network destination or Wallet argument exists. |
| [Evidence:242](../../internal/pw/recovery_original_v2.go#L242) | Same wire binding as the recovered endpoint; original fingerprint covers exact role/history/companion/pair, excluding mutable authority and session state. |
| [Recovered constructor:34](../../internal/pw/recovery_use_v2.go#L34), [evidence:73](../../internal/pw/recovery_use_v2.go#L73) | Existing recovered construction, permission checks, evidence fingerprint and `noFirstUseV2` retained. |
| [Use commit:195](../../internal/pw/recovery_use_v2.go#L195) | Final transaction checks exact prior record, binding/evidence and current local guards before saving existing recovery-use state. |
| [Message snapshot:105](../../internal/pw/recovery_message_v2.go#L105), [commit:124](../../internal/pw/recovery_message_v2.go#L124) | Shared local access and original signer admission; existing Prepare/Accept/ObserveReceipt and exact retry logic reused. |
| [Ordinary Delete:94](../../internal/pw/delete_held.go#L94) | Exact-peer `recoveryuse.CancelInTx` in the same ordinary v2 deletion Update, immediately before holding removal. |
| [Fresh restore:103](../../internal/pw/recovery_restore_v2.go#L103) | New known original-contact slot excluded from fresh restore destinations. |
| [Owner live test:22](../../internal/pw/recovery_original_live_v2_test.go#L22) | Existing live Tor/HTTP/SOCKS/probe/message composition, with only the replacement restored and reauthorized. UNRUN here. |

**Original versus recovered authority.**

Original admission requires a nonclosed composition, authenticated accepted
v2 history, actual holding, current non-Deny and the existing durable
device/Known/ad prerequisites. `contactGuardsV2` reuses requester or target
permissions, including `device.IsAuthorizedLocalInTx`, and authenticates
the exact retained ad/identity binding. No fake running listener is supplied:
this outbound-only path requires no own standby service. Existing ordinary
v2 contact/first-use/message guards remain unchanged.

Every original use/message admission, including exact message retries,
response observation, receipt observation and active readback, freshly
inspects the installed signer outside storage under the owner mutex. The
final View/Update rechecks durable eligibility and immutable evidence.
Retention also performs the existing diagnostic signer-usability probe;
it creates no declaration signature, key or stored permission assertion.
Original RespondUse and message Accept explicitly refuse.

Recovered admission still requires its authenticated inactive history and
staging, Applied permission, holding, current non-Deny and no legacy first
use. RespondUse and message Accept retain their owned standby observation.
Activation occurs while Pending; reauthorization is a separate Wallet action.
Neither mode treats a stored signature, key possession or HTTP success as
current permission or peer state.

The original never calls Restore/Reauthorize, creates Applied, imports the
lost peer's Wallet/key, or resets session/device/history records. Its contact
pair is retained before loss and remains byte-identical afterward. The
retained pair is public evidence only; it carries no private Tor token,
wrapped identity, Wallet authorization, registry, trust or authority.

**Local commit, rollback and cancellation.**

Retention validates current original history/holding/policy and both signed
declarations in one Update. An empty slot accepts one Put. Exact duplicate
returns an internal sentinel before Put, aborting even backend bookkeeping;
different or malformed occupied state refuses unchanged. Both history and
contacts are reauthenticated on private readback. The fingerprint includes
exact accepted bytes and role companion, but excludes mutable holding,
policy, first-use/message history and recovery-use state.

The shared owner lock spans local guards, signer use and final commit, then
releases before delivery. No Wallet I/O, Tor operation, signer callback or
nested transaction occurs in storage callbacks. SendUse commits Await before
returning bytes; ReceiveUse commits Ready only for its exact current signed
request/response. TimeoutUse admits at most one retry with a distinct nonce.
Message Prepare commits before emission. The recovered recipient commits
inbox plus exact receipt before response; the original separately commits
the receipt as ACK. Eligible exact message/receipt retries use a final View
and spend no seal or write. The original's eligibility probe may sign a
discarded local diagnostic on a retry; the saved wire bytes remain exact.

Existing `policy.DenyLocal` already cancels this original participant's
scoped recovery-use record in its own transaction. Allow cannot revive it.
Ordinary v2 Delete now cancels the exact peer in the same Update as holding
removal. The restored branch is unchanged. Absence or terminal cancellation
adds no encryption; an exact unheld repeat remains no-write. Protective
actions need no signer, Wallet or Tor and retain historical contacts and
messages. A stale response or receipt cannot reestablish locally canceled
use. Already emitted authentic packets are not recalled by remote policy.

Seal exhaustion and failures at final commit admission were injected for
retention and original deletion. The retention cancellation fires after its
seal; deletion aborts after observing its pending cancellation and holding
removal. Reopen confirms rollback with no partial result and no usage refund.
These are storage callback/commit-admission failures, not a power-loss or
new physical-disk-failure claim.

**Executable evidence.**

| Tests | Observed coverage |
|---|---|
| `TestOriginalPeerBothRolesV2` | Actual establishment; pre-loss contact retention; one lost DB/identity/unlock removed; lost signer/material discarded; only the lost peer restored; Pending refusal; distinct retry and authentic delayed response refusal; message/receipt/ACK. Original history, companion, pair, holding, device/Known/ad and preexisting first-use/outgoing-message evidence remain exact. |
| `TestOriginalPeerReopenV2` | Original DB and installed identity reopened without restore; pair/session/outgoing message persist; exact no-write retries before ACK and after reopened ACK. Recovered receipt also survives reopen. |
| `TestOriginalPeerRetentionV2` | Both roles, exact no-write duplicate, independently valid different-pair conflict, owned readback. |
| `TestOriginalPeerRetentionRefusalsV2`, `TestOriginalPeerHistorySourcesV2` | Wrong signature/role/digest/pins, missing declarations, corrupt/wrong-kind occupied slots, denied/unheld sources, missing/wrong signer, durable device/Known/ad failures, real pending/legacy histories and old four-archive restored staging. |
| `TestOriginalPeerAdmissionV2`, `TestOriginalPeerPairEncodingAndDiagnosticsV2` | Post-construction loss/corruption/staging/eligibility/signer/close refusal, including exact message retries and receipt observation; bounds, wrong-kind, version, noncanonical/trailing encoding and sanitized decoder diagnostics. |
| `TestOriginalPeerFinalBindingV2` | Valid differently signed own contact substituted after snapshot during signing; final SendUse and Prepare refuse without publishing bytes or a session/message write. Signer callback runs under owner lock and outside storage. |
| `TestOriginalPeerCancellationV2`, `TestOriginalPeerProtectiveIndependenceV2` | Both roles, actual Deny/Delete during Await, after preparation, receipt and ACK; Allow non-revival; unrelated Deny leaves use intact; signer unavailable/Wallet closed/service stopped; reopened cancellation rejects stale receipt; terminal Delete/repeat adds no seal. |
| `TestOriginalPeerRetentionRollbackV2`, `TestOriginalPeerDeleteRollbackV2` | Seal exhaustion and final admission rollback; original files unchanged, no partial success, consumed usage retained after reopen. |
| `TestOriginalPeerSignerFailureAndPanicV2` | Private signer diagnostics sanitized; unexpected panic propagates and releases the owner lock. |
| `TestOriginalPeerFreshRestoreSlotV2` | Occupied new known namespace refuses fresh restore. |
| `TestOriginalPeerRecoveryRealTorV2` | Actual offline generation, independent lost-peer Wallet, fresh verification, observed standby, actual signatures and byte-delivered use/message/receipt; no original contact update or legacy reset. Generator, verifier and service children reaped and private directories removed. |
| Existing both-restored/security/replay tests | Preserved and executed. `TestReconstructHistoryCannotResurrectAuthorityV2` explicitly passed both roles with authentic old messages and independently satisfied old prerequisites. |

The new live test uses the same offline generator/verification and one-loss
fixture, then separate service Tor and SOCKS client, `recoveryhttp.Bind`,
`NewMessageServer`, `serveRecoveryHTTP`, `probeRecoveryReachability` and
`recoveryHTTPClient`. It posts the actual signed use request, verifies Pending
refusal, reauthorizes only the replacement, exercises a distinct retry and
stale response, then posts the signed message and exact retry. It checks one
inbox effect, exact receipt/ACK, unchanged original evidence and unchanged
replacement Wallet after reopen. No direct byte-delivery fallback exists.
The existing nine-minute context, six-minute reachability budget and bounded
cleanup remain in use. Successful cleanup precedes its success log; defers
and fixture cleanup protect premature exits. This describes implemented test
behavior; its live outcome and actual live cleanup remain UNRUN.

**Commands and results.**

All Codex Go commands unset `INTRO_TREE_LIVE_TOR` and use the installed local
toolchain with `GOPROXY=off`, `GOSUMDB=off`, `GOTOOLCHAIN=local` and
`-mod=readonly`. Default/race/full suites also unset `INTRO_TREE_REAL_TOR`.
Only the explicit offline command enables it. Independent checks overlap;
elapsed times are per command. Logs and timing records are disposable
`/tmp/go-loop15-*` files.

| Command | Observed exit / elapsed |
|---|---|
| Pre-edit `make lint` | 0 / 0.49 s; zero issues |
| Final focused original-peer and authentic legacy replay selection, `-v -count=1` | 0 / 9.11 s |
| `-list` original-peer, all eight offline Tor names and authentic replay test | 0 / 1.51 s |
| Exact eight-test offline Tor command below | 0 / 17.68 s; eight top-level PASS, no SKIP |
| `make test_wallet TEST_ARGS='-mod=readonly -count=1'` | 0 / 1.78 s |
| Required PW race selection after final production edit | 0 / 107.09 s |
| Required policy/recoveryuse/recoveryhttp race selection | 0 / 4.15 s |
| `go test -mod=readonly -count=1 ./...` after final production edit | 0 / 202.46 s |
| `make lint` after final test wrapping | 0 / 30.97 s; zero issues |
| `git --no-optional-locks diff --check` | 0; final untracked audit below |

~~~sh
go test -mod=readonly -count=1 -v ./internal/pw \
    -run '^(TestOriginalPeer|TestReconstructHistoryCannotResurrectAuthorityV2)'

go test -mod=readonly ./internal/pw \
    -list '^(TestOriginalPeer|TestRecoveryUseRealTorV2|TestReauthorizeBaselineRealTorV2|TestPermissionBaselineRealTorV2|TestStandbyActivationRealTorV2|TestRestoreBaselineRealTorV2|TestBaselinePointRealTorV2|TestRecoveryActivationMaterialRealTorV2|TestReconstructHistoryCannotResurrectAuthorityV2)'

INTRO_TREE_REAL_TOR=1 go test -mod=readonly -count=1 -v ./internal/pw \
    -run '^(TestOriginalPeerRecoveryRealTorV2|TestRecoveryUseRealTorV2|TestReauthorizeBaselineRealTorV2|TestPermissionBaselineRealTorV2|TestStandbyActivationRealTorV2|TestRestoreBaselineRealTorV2|TestBaselinePointRealTorV2|TestRecoveryActivationMaterialRealTorV2)$'

go test -mod=readonly -race -count=1 ./internal/pw \
    -run '^(TestOriginalPeer|TestRecoveryUse|TestRecoveryMessage|TestDeleteHeld|TestReauthorizeBaseline)'

go test -mod=readonly -race -count=1 ./internal/policy/... \
    ./internal/recoveryuse/... ./internal/pw/internal/recoveryhttp/...
~~~

The list command found all 16 original-peer test names, including the two
explicit Tor gates. The focused run passed the 14 ordinary original-peer
tests and authentic legacy replay test, and skipped both Tor gates as intended.
The explicit offline run passed `TestOriginalPeerRecoveryRealTorV2` in
2.30 seconds, including generator shutdown before loss and explicit standby,
verifier and service cleanup before its success log.

Development corrections were explicit: initial compilation found unused
test imports, then incorrect fixture/namespace API assumptions. A focused
negative test attempted a record write over the target ad namespace and
correctly failed; it now removes the actual retained slot. Subsequent focused
tests passed. Final review added encoding/panic checks, reopened ACK evidence,
clearer semantic paragraphs and fallback clearing of test candidate material.
The final production change completed retention's sentinel filtering with
`try.Out(...).HandleIf(...).Handle()`. Its focused check passed in 5.55 seconds;
the full, PW race and eight-test Tor selections above were then rerun and
passed. Earlier successful full runs took 181.11 and 174.73 seconds; earlier
PW race runs took 91.78 and 92.88 seconds. Final test-only wrapping was followed
by the final lint check. No failed external operation was retried.
No production guard, dependency, Makefile or lint rule was weakened.
The inherited nonfatal read-only golangci-lint cache warnings remain; no
cache relocation, escalation or sandbox workaround occurred.

**Style, scope and semantic limits.**

New fallible adopters and transaction callbacks use scoped `err2.Handle`.
Ordinary propagation uses `try.To*`; decoder/provider diagnostic translation
uses complete `try.Out*` chains before throwing. Properties are asserted
separately, with canonical decode/re-encode checks preserved. No generic
permission callback, dummy restore object or style-only assertion wrapper was
introduced. Ordinary defers retain unconditional lock/resource cleanup and
panic behavior. There is no new failure-only closure testing a named error.
Existing HTTP/Tor worker supervision and its explicit `Catch`/panic policy
are reused; no new goroutine worker was added. Expected-error tests and the
dedicated panic-propagation test deliberately inspect failures directly.

Every new/modified function was visually reviewed after formatting for
handler setup, validation, acquisition/cleanup, computation, transition and
return phases. Only touched files were formatted. Boolean comparisons keep
contacts, keys, credentials and transcripts out of assertion diagnostics.
No significant err2 or semantic-paragraph exception remains; direct return
of a fallible call without additional work follows the existing convention.

The recovery contract's permission and immutable-origin rules, V4 Init/loss/
restore/activation/local frames and the product handoff motivate this bounded
development route. Literal V4 SendUse and TimeoutUse select a Restored
initiator; this task explicitly authorizes the separate surviving-original
case. Neither the both-restored combined checker nor these tests establish
V4/V19 refinement or StrongUsePW. Original durable eligibility is preserved
explicitly; it is not replaced by the recovered permission profile.

D01–D05 remain in force. There is no original responder, new generation,
renewal, journaling, retirement, replenishment, automatic fallback, authority
recovery, trust synthesis, production endpoint or first-release protection
claim. Later unprotected changes on the lost Node can still be lost. Tests
use disposable local files and in-process accounting, not production custody,
physical failure-domain independence, secure erasure or power-loss evidence.

Changed paths, all allowed:

~~~text
internal/pw/recovery_original_v2.go
internal/pw/recovery_original_v2_test.go
internal/pw/recovery_original_live_v2_test.go
internal/pw/recovery_use_v2.go
internal/pw/recovery_message_v2.go
internal/pw/delete_held.go
internal/pw/recovery_restore_v2.go
docs/implementation/GO_LOOP-15-result.md
~~~

Final audit: both physical roots, branches and full HEADs still match the
preflight table. The spec tree remains clean, including untracked files.
The Go tree contains exactly the eight allowed changed paths above, four
tracked modifications and four new untracked files; the index is unchanged.
The 25-input ledger was rehashed successfully, with only the documented
current HEAD AGENTS substitution. The integration refs, e14ecf7 decoder
refactoring, Makefile, dependencies, vaultstore cleanup, torrc fix, historical
reports and GO_LOOP-14 cleanup comment remain untouched.

`gofmt -l` on the seven touched Go files is empty. The tracked diff passes
`git --no-optional-locks diff --check`; all eight changed files, including
untracked files, have no trailing whitespace and exactly one final newline.
The final visual review covers every touched function and callback; new Go
lines fit within 85 columns with four-column tab expansion. Decoder/signer
diagnostic tests passed without emitting their synthetic private markers.
The process probe found no Tor process, and no disposable Tor test directory
remained. Actual child reaping and directory removal were asserted by the
offline fixture, rather than inferred solely from that process probe.

Closing audit exited 0 in 0.10 seconds at **2026-12-13 14:37:44 UTC**,
23 minutes 7 seconds after the recorded start and within the 30-minute
budget. Report finalization followed immediately; no check remains running.

**Owner command — outside Codex, with explicit network participation.**

~~~sh
INTRO_TREE_LIVE_TOR=1 go test -mod=readonly -count=1 -v -timeout=10m \
    ./internal/pw -run '^TestOriginalPeerRecoveryLiveTorV2$'
~~~

Record the actual live result and cleanup evidence separately. Owner review,
commit and this separate live pass are still required for the overall increment.
