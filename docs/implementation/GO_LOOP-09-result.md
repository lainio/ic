# GO_LOOP-09 — Authorized standby activation lifecycle

Status: `completed` — implementation, explicit real offline C Tor, required
tests, lint, style/scope audit and report passed.
Started 2026-12-12 at 17:09:16 UTC; the
30-minute deadline is 17:39:16 UTC. Final elapsed time is recorded below.

The replacement can explicitly activate its exact generation-0 own standby
material after authorized release and revalidation by its designated Wallet.
The actual offline Tor object survives the start call and cancellation of the
finished request. Owner-authorized stop works with the verifier unavailable.
This establishes local service-object lifetime, not live publication, peer
reachability, complete V4 `ActivateContact` conformance or release readiness.

**Frozen inputs and preflight.**

| Input | Observed value |
|---|---|
| Go physical root | `/home/parallels/go/src/github.com/lainio/ic` |
| Go branch | `tla-spec-based-refactoring-v1` |
| Go HEAD | `6c697956f55a963f0277eb1a8d193b613fa9dd06` |
| Specification physical root | `/home/parallels/go/src/github.com/optechlab/intro-tree` |
| Specification branch | `pw-protocol-modelling` |
| Specification HEAD | `c58ff518b77302400749346e270edde250b9a0a3` |
| Native C Tor | `0.4.9.11`, Linux, Libevent 2.1.12-stable, OpenSSL 3.0.13 |

Both repositories were initially clean, including untracked paths. About
13 GiB was available. Baseline `make lint` exited 0 with zero issues before
edits. The local integration branch and cached remote integration reference
both pointed to the frozen Go HEAD; neither was changed or queried remotely.

Read live applicable instructions, implementation reality, GO_LOOP-08 and
the relevant earlier reports, the model index and required state/action/test
contracts, the specified draft recovery-contract sections and V4 operators.
Reviewed owner style commit `6e708e2` and the `105e609` empty regular torrc
fix. No relevant drift, missing reference, semantic conflict or overlapping
work was found. Large initial reference reads were truncated; focused reads
then supplied the relevant live sections and prior input ledger.

All 25 input hashes inherited by GO_LOOP-08 match the GO_LOOP-01 ledger with
the authorized current Go `AGENTS.md` value. Additional GO_LOOP-08 hashes
and the unchanged harness were checked against HEAD. Relevant SHA-256 values:

~~~text
Go AGENTS.md
19aafaf54bbbad84b25ae088cdcc70a3ca0e16f0658efb881712d190acade7f3
IntroTreePWRecoveryV4.tla
0197adfd28931257873e2e12e4a6c4d317ce28c413cdc08401ec33c95a473341
Makefile
9895fb0f9167dde5270a4d796086d7552fe70149fa25b91d4d2104f8a68099e9
wallet/baseline_point.go
751959d5b94ab554be18c4d475203961de68ebda649ce7da0bff45d3ff43da20
wallet/vaultstore/baseline_point.go
a7793d25721f1217f84ea4b8aadb2019b3de8c2e4db472fcdab2bebbd50c0de9
internal/pw/recovery_activation_material_v2_test.go
283a913400902ca8fb098eb5d398e0ff3c054dc670dc5f12944b5744f47b16ed
~~~

**APIs and lifecycle.**

| Source | Responsibility |
|---|---|
| [Standby:21](../../internal/torcontrol/standby.go#L21) | One process-local controller, public ServiceID, mutex and terminal close result. No private token or durable running flag. |
| [Client.Start:32](../../internal/torcontrol/standby.go#L32) | Validates exact token/hostname and reuses private Unix socket/cookie authentication. A five-second startup context includes dialing. Returns an owned handle only on success. |
| [startStandby:44](../../internal/torcontrol/standby.go#L44) | Authenticates, checks `DisableNetwork=1`, imports exact key with the existing dummy mapping, validates returned ServiceID and exact owning-list presence, then transfers ownership. |
| [present:97](../../internal/torcontrol/standby.go#L97) | Requires exactly the expected own ID from the owning connection's `GETINFO onions/current`. |
| [Observe:108](../../internal/torcontrol/standby.go#L108) | Fresh bounded observation serialized with close; nil authenticates local presence at that query only. Failure cannot report active. |
| [Close:132](../../internal/torcontrol/standby.go#L132) | Five-second deletion/list deadline; `DEL_ONION`, exact empty owning list, then unconditional connection close. Repeated confirmed cleanup is harmless; uncertainty remains an error. |
| [Parser:288](../../internal/torcontrol/control.go#L288) | Minimal data-block extension from empty-only to empty or one syntactically valid ID. Multiple IDs fail. Existing size, status, field, framing and terminal-OK checks remain. |
| [Node configuration:35](../../internal/pw/recovery_standby_v2.go#L35) | Package-private composition binds the existing restore operation, dedicated service Tor and independently provisioned credential digest. |
| [Node authorization:51](../../internal/pw/recovery_standby_v2.go#L51) | Exact 32-byte credential length and constant-time SHA-256 digest equality; no request-supplied digest, validity flag, source or destination. |
| [Node Start:64](../../internal/pw/recovery_standby_v2.go#L64) | Holds the shared owner boundary across authorized Wallet release, independent validation, one Node View and service handoff. Publishes only a successful handle, without persistent writes. |
| [Node Observe/Stop:149](../../internal/pw/recovery_standby_v2.go#L149) | Observation uses the owned handle; stop authenticates locally without Wallet, verifier or staged-state reads. |
| [Node Close:180](../../internal/pw/recovery_standby_v2.go#L180) | Unconditional component shutdown, separate from owner-authorized Stop. Releases the handle and permanently closes this component. |

Startup cancellation closes its control connection. Handoff requires stopping
the cancellation callback, successful deadline clearing and a final context
check. Cancellation observed before this admission fails and cleans up; later
cancellation cannot retract a completed admission. A callback already started
prevents handoff. No callback waiter or persistent worker is added. Later
operations use fresh deadlines. Observation cancellation deliberately loses
the owning connection and therefore the non-detached service.

On startup failure, a known valid service ID receives a bounded deletion
attempt; all paths close the connection. Malformed replies without a trusted
ID rely on non-detached connection closure. Unexpected panics are cleaned up
and rethrown. `ErrCleanup` supersedes an ordinary failure if deletion or close
is uncertain. Successful start performs neither deletion nor close.

Close always releases the connection, including deletion/list failures and
unexpected panics. Nil requires confirmed removal and successful close;
connection failure alone never proves deletion. The terminal cleanup result
is retained across repeated Close. Node Stop clears the owned handle even on
failure, retains that uncertain result and refuses subsequent starts. A failed
observation alone grants no active-state claim; the owner still explicitly
stops or shuts down the component. No global existence or absence claim is
made from an owning-connection list.

`Generate` and `Match` retain their existing APIs and immediate deletion/close
behavior. Activation uses no NEW key, Detach, DiscardPK, configuration change,
backend listener or external connection. The mapping remains
`Port=80,127.0.0.1:8080`; no backend is needed for this offline object test.

**Authorization, exact material and composition assumptions.**

Trusted composition creates one component per replacement and supplies the
same restore binding: concrete `wallet.BaselineRestoreAccess`, independent
Root/local/role, restored Vault and shared owner mutation/lifecycle mutex.
It supplies the same digest of the independently generated owner recovery
credential to both boundaries. This equality and the separation of service
Tor from verification Tor are composition obligations, not request options or
new Wallet inspection APIs. This is a local bearer-capability prototype; it
does not resist copied credentials or compromised trusted composition.

Start checks local authorization before calling `ReleaseConfirmedBaseline`.
The latter fully revalidates the marker and all four archives, including
identity unwrap and actual own-key Match when composed with the real verifier.
The returned candidate is the same authorized aggregate read. Node-side
history and declaration verifiers independently check the configured pins,
role and existing generation-0 declaration rules.

One Node View authenticates local history with `readLocalHistoryV2`, reads the
existing accepted/companion keys and staged record, and compares exact bytes
for history, companion, wrapped identity, own and peer declarations and own
opaque token against that candidate. It rejects operational root records and
known namespaces, and extra staging rows. The expected hostname comes from
the authenticated own declaration. The existing storage API cannot enumerate
arbitrary child namespaces; this inherits the restored-profile limitation,
not an arbitrary whole-database freshness proof.

All Wallet and Tor I/O is outside the Node transaction. The owner boundary
remains held until handoff, stop or shutdown finishes. All mutations and Vault
close must use that same boundary. Owned private candidate and readback bytes
are cleared on every exit. There is no source mutation, marker write, Node
write, encryption expenditure, active registry, automatic reactivation or
production endpoint. Reopen contains only the existing inactive history and
staging. Stop depends only on the pinned local credential and owned handle.

**Observed evidence.**

| Test | Boundary exercised |
|---|---|
| [Controller lifetime:51](../../internal/torcontrol/standby_test.go#L51) | Exact import, expected ServiceID, owning-list presence after return and request cancellation, deletion/list/close and harmless repeat. |
| [Controller refusals:70](../../internal/torcontrol/standby_test.go#L70) | Offline refusal, wrong ID, extra key, empty/wrong/multiple list, missing/unknown fields, malformed framing/status and missing terminal OK. |
| [Cleanup/cancellation:124](../../internal/torcontrol/standby_test.go#L124) | Delete/list/close failures, bounded oversized reply, cancellation, expired deadline and lost connection preserve failure. |
| [Handoff/observation:225](../../internal/torcontrol/standby_test.go#L225) | Cancellation during deadline clearing, failure to clear deadline and later empty/wrong/error observation cannot return success. |
| [Panic/diagnostics/private client:269](../../internal/torcontrol/standby_test.go#L269) | Unexpected panic propagates after known-service cleanup; enabled error tracing excludes the synthetic private diagnostic. Actual private Unix socket/cookie entry point is exercised. |
| [Both roles:167](../../internal/pw/recovery_standby_v2_test.go#L167) | Actual authorized inactive restore, then explicit probe activation; duplicate start and unauthorized stop retain the existing handle; original guards still refuse use and all records/accounting remain unchanged. |
| [Node refusals:212](../../internal/pw/recovery_standby_v2_test.go#L212) | Wrong/missing credential, wrong pins/role, missing marker, missing/corrupt/different staged material, missing/corrupt accepted/companion records, unrelated Wallet and unavailable source all refuse before import. |
| [Concurrency:315](../../internal/pw/recovery_standby_v2_test.go#L315) | Eight simultaneous starts yield exactly one owned service; eight stops yield one deletion and harmless repeats. |
| [Owner boundary/shutdown:369](../../internal/pw/recovery_standby_v2_test.go#L369) | A blocked import proves the shared mutex remains held. Concurrent unconditional shutdown waits, deletes the service, clears the handle and forbids subsequent start/observation. |
| [Configuration:426](../../internal/pw/recovery_standby_v2_test.go#L426) | Missing configured Wallet/binding, missing Tor configuration, empty digest and canceled request refuse. |
| [Actual peer Wallet:455](../../internal/pw/recovery_standby_v2_test.go#L455) | The actual peer from the same establishment has its own confirmed, independently authorized Wallet. Peer authorization, peer source and peer opaque-key substitution cannot activate the exact restored requester. Explicit probes establish orchestration only. |
| [Real C Tor:523](../../internal/pw/recovery_standby_v2_test.go#L523) | Actual service-object lifetime after total original loss, real Wallet release and replacement reopen; separate service/verification Tor, retained object after cancellation and independent authorized stop. |

The real test generates the independent owner credential before
`baselineBeforeLoss(t, true)`. That existing fixture confirms the Wallet,
removes both original Node stores and all fixture identity/unlock files,
clears token/candidate copies and stops/reaps/removes the generator.
Only surviving Wallet material and independently retained authorization,
pins and wrapping key supply the replacement.

After Wallet reopen, a fresh verifier performs actual authorized inactive
restore into `newRestoreDestination`. After replacement reopen, a separate
fresh offline C Tor imports only the exact staged own material. A fresh
owning-connection query succeeds after Start returns and after its startup
context is canceled. The hostname is the previously signed own declaration.
Comparison release through the separate verifier leaves the existing service
present. There is no old Node or spare activation token input.

While that object exists, `assertRestoredBaseline` verifies exact historical
evidence and original contacts, absent holding/session/device state, and
unchanged usable-contact/message-use refusals. Whole Node and Wallet file
bytes and accounting remain unchanged across start, observe and stop.
Stopping the verifier makes Wallet release fail. The authorized stop still
confirms deletion and empty owning list before close; a fresh start with no
handle then fails because the Wallet cannot revalidate. Reopen contains no
active registry. Both post-loss Tor processes are reaped and their private
directories removed; the generator was already reaped before restoration.
The unchanged fixture retains the empty regular torrc fix and runs with
`DisableNetwork=1`, `SocksPort=0`, `ORPort=0`, `DirPort=0`.

**Commands and results.** All Go commands used the existing offline settings:
`GOPROXY=off`, `GOSUMDB=off`, `GOTOOLCHAIN=local`, `GOFLAGS=-mod=readonly`.
Independent suites ran concurrently; package durations below are not additive.

| Command | Observed exit and result |
|---|---|
| Pre-edit `make lint` | 0; zero issues |
| `go test -mod=readonly -count=1 ./internal/torcontrol ./internal/pw -run '^(TestStandby\|TestController)'` | 0; controller 2.047 s, PW 0.355 s |
| `go test -mod=readonly ./internal/torcontrol ./internal/pw -list '^(TestStandby\|TestRestoreBaselineRealTorV2\|TestBaselinePointRealTorV2\|TestRecoveryActivationMaterialRealTorV2)'` | 0; eight controller tests, seven standby PW tests and all three earlier real-Tor tests listed |
| Explicit real-Tor command below | 0; final PW 3.481 s, standby 0.95 s; all four named tests passed without skips. Earlier explicit run also passed. |
| `make test_wallet TEST_ARGS='-mod=readonly -count=1'` | 0; Wallet 0.019 s, adapter 0.390 s |
| `go test -mod=readonly -count=1 ./internal/torcontrol/... ./internal/pw/...` | Final 0; controller 2.079 s, PW 146.584 s, messagehttp 0.004 s |
| `go test -mod=readonly -race -count=1 ./internal/torcontrol/... ./wallet/...` | 0; controller 3.198 s, Wallet 1.105 s, adapter 1.577 s; no race report |
| `go test -mod=readonly -race -count=1 ./internal/pw -run '^(TestStandbyActivation\|TestRestoreBaseline\|TestBaselinePoint\|TestReconstructHistory\|TestRecoveryActivationMaterial)'` | 0; final PW 14.793 s; no race report (earlier run 11.651 s) |
| `go test -mod=readonly -count=1 ./...` | Final 0; all packages passed, PW 145.865 s, storage 7.187 s |
| Final-code `make lint` | 0; zero issues; repeated after the responder correction |
| `git --no-optional-locks diff --check` | 0; new-file whitespace/EOF audit recorded below |

~~~sh
INTRO_TREE_REAL_TOR=1 go test -mod=readonly -count=1 -v ./internal/pw \
    -run '^(TestStandbyActivationRealTorV2|TestRestoreBaselineRealTorV2|TestBaselinePointRealTorV2|TestRecoveryActivationMaterialRealTorV2)$'
~~~

Normal and race suites skip explicit real-Tor tests unless opted in; their
ordinary skips are not counted as real evidence. The explicit command above
ran real C Tor twice. Development failures were corrected before final checks:
an initial partial test file had one unused import; the expired-start fixture
raced its own deadline setup; and the first Node positive test exposed that
`HasChild` rejects an existing root record. The final implementation separately
authenticates those two root records before checking namespaces. One initial
smoke regex selected no controller test; the full focused controller suite and
listed final selection corrected that. No silent retry or guard relaxation
was used.

The first full package and repository runs exited 1 in the new test responder
teardown: explicit socket close could beat peer EOF. The responder now treats
`net.ErrClosed` as expected only while its teardown flag is set, and cleanup
assertions have their own tester scope. Ten race-enabled repetitions of the
affected lifetime/shutdown tests passed (4.742 s); full affected suites were
rerun after this correction. No production behavior was changed by this fix.

**Style and scope audit.** New propagation uses `try.To*` and complete
`try.Out*` sanitization chains. Validation uses specific assertions and
boolean equality for private material so diagnostics cannot render its bytes.
Every adopting function and transaction callback owns its error boundary.
Startup failure-only cleanup uses `err2.Handle`; its handler deliberately
retains the original error unless cleanup becomes uncertain. Ordinary defer
clears unconditional owned buffers, releases locks and closes resources even
on unexpected panics. Panic handlers rethrow. Worker `err2.Catch` handlers
report errors to the test goroutine and explicitly re-panic unexpected panics.

Direct error capture in Node stop records the terminal cleanup result before
clearing the handle; this is visible lifecycle state handling, not an ordinary
propagation branch. Controller close inspects the unconditional Close result
to preserve cleanup uncertainty. Explicit branches otherwise describe actual
role, absence, terminal-state or fault-probe decisions. No significant err2
style exception remains; `err2.Err` is not needed for handlers that replace
errors on uncertain cleanup. No new assertion API or dependency was added.

Only touched Go files were formatted. All new Go files are at most 85 columns;
the existing 94-column recognized-field list in `control.go` is unchanged.
No token, cookie, private reply or raw diagnostic is logged or placed in CLI
arguments, environment or report. Clearing owned bytes remains best effort,
not secure heap/disk erasure.

Allowed changed paths:

~~~text
internal/torcontrol/control.go
internal/torcontrol/standby.go
internal/torcontrol/standby_test.go
internal/pw/recovery_standby_v2.go
internal/pw/recovery_standby_v2_test.go
docs/implementation/GO_LOOP-09-result.md
~~~

**Semantic mapping and remaining obligations.** D01–D05 remain intact:
portable Wallet domain, independent Vault/key boundary, Node-owned restored
state, Wallet-owned confirmed release and transport independence. V4
`RestorableOwn` L113 and `ActivateContact` L208 map only to exact available
own material and this bounded local activation prerequisite. `StopContact`
L215 maps to independent owner authorization. `LocalFrames` L394 is respected
by read-only Wallet/Node inspection and process-local controller state.
`NoAuthorityResurrection` L342 and the V19 snapshot authority boundary remain
unchanged. This is not a refinement proof or complete V4/V19 conformance.

Activation and stop grant no `Permits`, holding, trust, device authority,
policy, session, ad update or message transmission. Missing policy is never
interpreted as Allow. `ReauthorizePW` L203 remains separate and unimplemented.
The fixed four-archive development profile has no renewal or retirement state;
no retirement flag or protection claim is added. Original contacts remain
immutable. The next steps still require policy/trust preservation semantics,
separate PW reauthorization, operational transport and fresh authenticated
use, as well as production custody, authority handling and reconciliation.

No external network, Docker, live onion publication, TLA+ checks, dependency
fetch, escalation, sandbox workaround or sub-agent delegation occurred.
Only disposable offline Tor and existing local regression transports ran.
No Git write or remote operation occurred. The owner reviews and commits.

**Final verification.** Both physical roots, branches and HEADs match the
frozen baseline. The specification remains clean, including untracked paths.
Go has exactly the six allowed paths: one tracked parser/comment change and
five new untracked files, with no staged changes. Integration refs, owner
inputs, dependencies, Makefile, AGENTS, prior reports and the Tor harness fix
are unchanged. All 25 inherited hashes match. All touched Go files pass
`gofmt -l`; explicit whitespace/EOF checks include untracked files and this
report, and source links resolve. About 12 GiB remains available. No Tor
process or standby test directory remains. No blocker remains for this bounded
development profile; the owner reviews and commits.

Final audit at 2026-12-12 17:27:33 UTC: **18 minutes
17 seconds** elapsed. The report was finalized immediately afterward,
within the 30-minute budget.
