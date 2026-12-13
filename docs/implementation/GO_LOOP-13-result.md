# GO_LOOP-13 — Recovery use over live Tor transport

Codex status: `completed` — the bounded implementation/offline gate passed
within the execution budget. This status does not accept the live increment.

**OWNER VALIDATION PENDING / UNRUN.** Codex did not execute the live test,
publish an onion service, or establish live reachability. This report does
not assert GO_LOOP-13 acceptance. Acceptance requires the separate owner
command below, its recorded outcome, and owner review.

Work began on 2026-12-13 at 11:46:50 UTC; the 30-minute deadline is
12:16:50 UTC. The final audit time and elapsed duration appear below.

This adds a development transport for the existing GO_LOOP-12 signed bytes.
It preserves the PW, both original roles and contacts, generation 0,
recovered signers, local permission, and independent local session commits.
It does not implement application messaging, V19 `StrongUsePW`, device/grant
recovery, production custody/endpoints, or the whole release milestone.

**Frozen inputs and preflight.**

| Input | Observed value |
|---|---|
| Go physical root | `/home/parallels/go/src/github.com/lainio/ic` |
| Go branch / HEAD | `tla-spec-based-refactoring-v1` / `e14ecf7f9cc836a3f108d9db6b142832202f6363` |
| GO_LOOP-12 ancestor | `6a7c5e72176d92f0724dcdbfd12e9cd9f57c4018`; ancestry check passed |
| Spec physical root | `/home/parallels/go/src/github.com/optechlab/intro-tree` |
| Spec branch / HEAD | `pw-protocol-modelling` / `c58ff518b77302400749346e270edde250b9a0a3` |
| Native C Tor | `0.4.9.11`, Linux, Libevent 2.1.12-stable, OpenSSL 3.0.13 |
| Initial free disk | Approximately 12 GiB |

Both repositories were clean, including untracked paths. Applicable Go and
reference-repository instructions were read. The live model index, required
state/action/conformance contracts, recovery contract L63–114, L127–134 and
L147–164, V4 L208–215 and L226–276, combined checker admission rules, product
handoff §7.3, implementation reality, GO_LOOP-12 and relevant GO_LOOP-08–11
evidence were inspected. Broad outputs that truncated were followed by
focused reads. No model check or specification edit occurred.

All 25 inherited GO_LOOP-01 ledger entries matched, substituting only the
intentional current Go AGENTS hash. Its bytes equal `e14ecf7:AGENTS.md`.
The owner commit changes exactly AGENTS and the wire decoder as described.
The local integration branch and cached remote integration reference both
remain at `e14ecf7`; no remote operation occurred. Pre-edit lint passed.

~~~text
AGENTS.md
7f37bf25e37894755c8ed257d1591aef6e4d6333d18f0b07e17e1cdbbd27323e
IntroTreePWRecoveryV4.tla
0197adfd28931257873e2e12e4a6c4d317ce28c413cdc08401ec33c95a473341
Makefile
9895fb0f9167dde5270a4d796086d7552fe70149fa25b91d4d2104f8a68099e9
go.mod
60240a1fc2c75dd12fce612d95025743590585fa8ae8b999e4c228a7de446ab4
go.sum
a0dcf69260fa6d13e2a9bd3b0b78a3e90c08da2ca8c893bae644b4fd2f8bc91c
internal/pw/recovery_use_wire_v2.go
94249751e955ee5ce90a76648fb69f39d0b8bf054d0a30d2a063c5adcb4fa32c
internal/pw/recovery_activation_material_v2_test.go
283a913400902ca8fb098eb5d398e0ff3c054dc670dc5f12944b5744f47b16ed
~~~

**APIs and trust boundaries.**

| Source | Behavior |
|---|---|
| [StartLive:58](../../internal/torcontrol/standby.go#L58) | Trusted `netip.AddrPort` must be exactly IPv4 `127.0.0.1` with nonzero port, before connecting or forming a command. |
| [Shared import:82](../../internal/torcontrol/standby.go#L82) | Same private Unix control/cookie authentication, exact retained token, expected ServiceID, owning-list observation, non-detached ownership and error/panic cleanup. Live requires `DisableNetwork=0`; old Start requires `1`. No setting changes or mode fallback. |
| [Live PW constructor:39](../../internal/pw/recovery_standby_v2.go#L39) | Fixes the backend and service Tor in trusted composition. The existing Start credential, Wallet release, exact Node/Wallet comparison, Pending and owner/lifecycle guards are shared unchanged. Only the final import branch differs. |
| [Client binding:12](../../internal/pw/recovery_use_live_v2.go#L12) | Selects the hostname from the authenticated `recoveryUseV2.binding`, never an incoming request. |
| [SOCKS client:54](../../internal/pw/internal/recoveryhttp/client.go#L54) | Canonical checksum/version-validated v3 onion name; private Unix socket and parent; explicit `socks5h` proxy with a dialer accepting only its fixed internal proxy label and dialing only Unix. |
| [Post:123](../../internal/pw/internal/recoveryhttp/client.go#L123) | One raw CBOR POST to the fixed route, virtual port 80, 2048-byte message limit, 30-second bounded context/client timeout. Returns untrusted bytes only. |
| [Exchange:142](../../internal/pw/internal/recoveryhttp/client.go#L142) | No environment proxy, direct fallback, redirect following, cookies, compression, keepalive reuse, authentication header or GetBody replay. Bounded headers/body and exact successful media/length; rejects encoding/trailers. |
| [Bind/server:35](../../internal/pw/internal/recoveryhttp/server.go#L35) | Ephemeral numeric IPv4 loopback listener; fixed responder/host; bounded headers and read/write/idle timeouts. Composition owns Serve, Shutdown and worker supervision. |
| [Handler:73](../../internal/pw/internal/recoveryhttp/server.go#L73) | Exact method/host/path/media and bounded body precede actual RespondUse. Refusal is empty generic HTTP 403. Only committed response bytes get HTTP 200, no-store and explicit length. |

Live import uses only `ADD_ONION <retained token>
Port=80,127.0.0.1:<bound port>` on the authenticated owning connection.
No live NEW, Detach, DiscardPK, public backend, service registry, SETCONF or
automatic restart was added. Generate and Match remain offline. Local import
success proves service presence at that observation, not publication or
reachability. Existing Close preserves deletion/connection uncertainty.

SendUse commits Await before transport. RespondUse commits Seen before
network response writing. ReceiveUse remains a separate explicit canonical
signature/binding check and Ready commit. TimeoutUse remains an explicit
local action. No owner/Vault lock spans HTTP/SOCKS delivery. Failed delivery
cannot undo a responder commit. `ErrDelivery` and `ErrRefused` retain
commit uncertainty; an HTTP refusal is not authenticated remote policy.
The owner test independently checks local Pending/no-Seen evidence.

Installed `tor(1)` documents Unix SocksPort, OnionTrafficOnly and SafeSocks.
Installed Go transport source confirms domain SOCKS addressing and that
dialing detaches from request cancellation for possible reuse. Each completed
exchange therefore closes abandoned transport work too; cancellation testing
checks both prompt return and closure of the unfinished SOCKS connection.
No custom production SOCKS implementation or dependency was introduced.

**Owner test composition, implemented but unrun.**

[TestRecoveryUseLiveTorV2:134](../../internal/pw/recovery_use_live_v2_test.go#L134)
is gated only by `INTRO_TREE_LIVE_TOR=1`. The child-start helper independently
requires that same opt-in. Explicit opt-in setup/reachability/protocol failure
fails; there is no mocked or local delivery fallback.

The minimal [fixture extraction:217](../../internal/pw/recovery_use_v2_test.go#L217)
preserves every existing assertion and Wallet byte/accounting comparison from
immediately after reopen. The original two Nodes/identity files and offline
generator disappear before either restore. Both surviving real Wallets,
independent wrapping/owner credentials, fresh replacement stores, separate
offline verifier, and staged recovered signers are reused.

The owner test starts two disposable native Tor children with separate private
directories, empty regular torrc/defaults-torrc, `DisableNetwork=0`,
`ORPort=0`, `DirPort=0`, `ClientOnly=1`, private control sockets/cookies and
discarded raw output. Service Tor has `SocksPort=0`; client Tor has only a
private Unix SocksPort with OnionTrafficOnly and SafeSocks. No system Tor
configuration or production data is used.

The backend binds before authorized live standby start while Pending.
Endpoints are then constructed and the initiator independently reauthorized.
Only this test installs a fixed read-only health route with a random disposable
32-byte response. Probes use the same SOCKS-only client, report counts/status,
wait five seconds between failures, and stop after six minutes. No SendUse
occurs before reachability. A nine-minute overall child context reserves
cleanup time inside the owner's ten-minute test timeout.

The fixed Requester initiates attempt 0 while the responder remains Pending;
its POST must refuse with no Seen. The responder is independently reauthorized
and the same outstanding request is explicitly delivered once. That intentional
negative-test redelivery is not automatic retry. The actual signed response
is verified and compared with committed Seen, but retained without ReceiveUse.
After explicit timeout, attempt 1 uses the same hostname and a distinct nonce.
The genuinely delayed response, pre-loss probe and legacy response all fail.
The actual attempt-1 response must bind the exact signed request digest before
ReceiveUse commits Ready. Original evidence and existing legacy/application
refusals remain checked. Neither endpoint gets a remote-state oracle.

Success explicitly closes the standby and backend, reaps both live children
and the offline verifier, and checks directory removal. Defers plus registered
cleanup also run on test failure; child stop/reap and server shutdown are
bounded. Raw Tor/control/HTTP/SOCKS diagnostics and private values are not
logged. Cleanup uncertainty fails rather than becoming a successful result.

**Offline evidence.**

| Tests | Observed boundary |
|---|---|
| [Live controller:22](../../internal/torcontrol/standby_test.go#L22), [cancellation:92](../../internal/torcontrol/standby_test.go#L92) | Exact key/mapping, online/offline mismatch, wrong ID/key, invalid backend, handoff cancellation and retained cleanup error. Existing lifetime/parser/offline tests also pass. These are local protocol doubles, not Tor reachability. |
| [PW composition:32](../../internal/pw/recovery_standby_v2_test.go#L32) | Wrong credential, offline service in live mode, and unchanged Applied/Deleted restart refusal; no import or Node/Wallet writes. |
| [SOCKS/HTTP:92](../../internal/pw/internal/recoveryhttp/http_test.go#L92) | Exact domain ATYP and port 80, one POST, environment-proxy isolation, redirects, malformed/oversize/header/trailer/encoding failures and response loss. |
| [Missing proxy:154](../../internal/pw/internal/recoveryhttp/http_test.go#L154) | A listening local backend remains untouched with a missing proxy; direct TCP dial targets are explicitly rejected. |
| [Admission:205](../../internal/pw/internal/recoveryhttp/http_test.go#L205) | Wrong method/host/query/alias/media, empty/oversize body and owner-auth headers cannot call the responder. |
| [Diagnostics:267](../../internal/pw/internal/recoveryhttp/http_test.go#L267), [workers:313](../../internal/pw/internal/recoveryhttp/http_test.go#L313) | Synthetic sensitive HTTP and responder errors remain absent from traces; unexpected panic reaches the supervisor and aborts the connection; shutdown completes. |
| [Cancellation:351](../../internal/pw/internal/recoveryhttp/http_test.go#L351) | Cancellation during SOCKS handshake returns and closes the socket; insecure socket/parent configurations refuse. |
| [Actual handler:37](../../internal/pw/recovery_use_live_v2_test.go#L37) | Pending and invalid signed messages refuse without state change; Seen exists before a deliberately failed write; owner lock is released; initiator remains Await. Explicit timeout and current response work. |
| [Security:102](../../internal/pw/recovery_use_live_v2_test.go#L102) | Actual Deny/Delete refuse through HTTP, preserving local cancellation semantics. |
| Existing recovery/standby suites | Both orientations, true offline Tor loss/restoration, policy cancellation, rollback, exact evidence, legacy refusal and no authority resurrection remain green. |

**Commands and results.**

Verification used `GOPROXY=off`, `GOSUMDB=off`, `GOTOOLCHAIN=local`, and
`-mod=readonly` for Go tests. Final lint also used `GOFLAGS=-mod=readonly`.
No dependency fetch occurred. Independent checks overlapped; elapsed times
are per command. Logs are disposable `/tmp/go-loop13-*.log` files.

| Command | Exit / elapsed |
|---|---|
| Pre-edit `make lint` | 0 / 0.46 s; zero issues |
| Focused controller/HTTP/PW selection, `-count=1 -v` | 0 / 3.81 s; new tests ran, live test explicitly skipped |
| Seven-test explicit offline Tor command below | 0 / 10.34 s; all seven ran, no skips |
| `make test_wallet TEST_ARGS='-mod=readonly -count=1'` | 0 / 1.30 s |
| `go test -mod=readonly -count=1 ./internal/torcontrol/... ./internal/pw/...` | 0 / 179.03 s; final recheck 0 / 161.62 s |
| `go test -mod=readonly -race -count=1 ./internal/torcontrol/... ./internal/pw/internal/recoveryhttp/...` | 0 / 4.59 s |
| `go test -mod=readonly -race -count=1 ./internal/pw -run '^(TestRecoveryUse\|TestStandbyActivation)'` | 0 / 31.88 s |
| `go test -mod=readonly -count=1 ./...` | 0 / 177.90 s; final recheck 0 / 161.70 s |
| Final combined focused race selection below | 0 / 35.62 s; no race |
| Final `make lint` | 0 / 29.83 s; final formatting audit 0 / 28.20 s; zero issues |
| `go test -mod=readonly ... -list ...` | 0; all new tests and seven offline Tor tests listed; live opt-in absent |
| `git --no-optional-locks diff --check` and untracked whitespace/gofmt audit | 0 |

~~~sh
INTRO_TREE_REAL_TOR=1 go test -mod=readonly -count=1 -v ./internal/pw \
    -run '^(TestRecoveryUseRealTorV2|TestReauthorizeBaselineRealTorV2|TestPermissionBaselineRealTorV2|TestStandbyActivationRealTorV2|TestRestoreBaselineRealTorV2|TestBaselinePointRealTorV2|TestRecoveryActivationMaterialRealTorV2)$'

go test -mod=readonly -count=1 -v \
    ./internal/torcontrol ./internal/pw/internal/recoveryhttp ./internal/pw \
    -run '^(TestStandby|TestSOCKS|TestMissingSOCKS|TestHandler|TestDiagnostics|TestServerWorker|TestRecoveryUseHTTP|TestRecoveryUseLiveTorV2)'

go test -mod=readonly -race -count=1 \
    ./internal/torcontrol/... ./internal/pw/internal/recoveryhttp/... ./internal/pw \
    -run '^(TestStandby|TestSOCKS|TestMissingSOCKS|TestHandler|TestDiagnostics|TestServerWorker|TestRecoveryUse)'

go test -mod=readonly ./internal/pw ./internal/pw/internal/recoveryhttp \
    ./internal/torcontrol \
    -list '^(TestRecoveryUse|TestStandby|TestSOCKS|TestMissingSOCKS|TestHandler|TestDiagnostics|TestServerWorker|TestReauthorizeBaselineRealTorV2|TestPermissionBaselineRealTorV2|TestRestoreBaselineRealTorV2|TestBaselinePointRealTorV2|TestRecoveryActivationMaterialRealTorV2)'
~~~

Development corrections were explicit. Initial compilation exited 1 for
interface assertion names and then for two test API signatures. An early
HTTP fixture used an absolute request-target and correctly received 403;
the fixture was corrected to normal origin-form. Early lint exited 2 for
context parameter ordering and one test authorization call using the wrong
context. These were fixed without loosening guards/lint. Subsequent focused
checks passed. Lint's inherited read-only optional analysis-cache warnings
remain nonfatal; no cache relocation, escalation or workaround was used.
Final style review made failed response writes an explicit handled err2 chain
and added an explicit HTTP-refusal sentinel assertion. Focused race and lint
rechecked these changes, followed by broad final-file rechecks. Unrelated
golines changes in existing tests were removed; original assertions remain.

**Style and scope audit.**

New error-returning adopters have scoped `err2.Handle` boundaries. Ordinary
fallible operations use `try.To*` or fully handled `try.Out*` chains. Sensitive
HTTP/SOCKS/filesystem/decoder errors are translated before throwing.
Assertions express properties; expected-error tests deliberately inspect
errors. No new assertion API or generic networking/authorization framework
was added. Ordinary defers close unconditional resources and release locks.

Significant explicit exceptions: HTTP's non-error-returning handler uses a
small raw recovery boundary to sanitize *arbitrary* panic values before
net/http can log them. It sends `ErrWorker` to the required supervisor and
panics with `http.ErrAbortHandler`; the panic is not silently discarded.
Expected response-write failures are fully handled without retry or rollback.
The process Wait worker forwards exit status for startup/stop supervision,
without rendering it, and re-panics unexpected panics. Server worker failures
reach the test goroutine. Existing control cleanup behavior is preserved.

Only these paths changed:

~~~text
internal/torcontrol/standby.go
internal/torcontrol/standby_test.go
internal/pw/recovery_standby_v2.go
internal/pw/recovery_standby_v2_test.go
internal/pw/recovery_use_v2_test.go
internal/pw/recovery_use_live_v2.go
internal/pw/recovery_use_live_v2_test.go
internal/pw/internal/recoveryhttp/client.go
internal/pw/internal/recoveryhttp/server.go
internal/pw/internal/recoveryhttp/http_test.go
docs/implementation/GO_LOOP-13-result.md
~~~

AGENTS, owner wire refactoring, protocol state/permission/policy/legacy guards,
Wallet/storage/identity, dependencies, Makefile, the regular empty torrc fix,
runner and prior reports are preserved. D01–D05 remain in force. Original-peer
integration, application messages, later protected policy, renewal, retirement
and replenishment remain separate. This does not supply production custody,
secure erasure, physical failure-domain independence, V19 strong-use freshness,
device/grant restoration, or a full refinement/first-release acceptance result.

Final audit at 2026-12-13 12:07:26 UTC: **20 minutes 36 seconds elapsed**.
Both physical roots, branches and HEADs match preflight. All 25 inherited
hashes still match with only the intentional AGENTS substitution. The spec
tree remains clean, including untracked files. Go has exactly the eleven
allowed paths above, all unstaged; no other tracked modifications exist.
Both integration refs remain unchanged. The preserved owner files, prior
reports, formatting, tracked/untracked whitespace and source links pass
inspection. Approximately 11 GiB remains available. No Tor process remains;
the actual offline fixture stop/reap/directory-removal assertions passed.
All verification processes finished successfully after the documented fixes.

No live Tor, external network, Docker, TLA+ execution, Git write/remote
operation, dependency fetch, escalation, sandbox workaround or sub-agent
delegation occurred. Owner review and commits remain outstanding.

**Owner command — outside Codex only.**

~~~sh
INTRO_TREE_LIVE_TOR=1 go test -mod=readonly -count=1 -v -timeout=10m \
    ./internal/pw -run '^TestRecoveryUseLiveTorV2$'
~~~

The owner records the actual command, outcome, Tor version, elapsed time,
phase/cleanup evidence and any failure in an addendum, without keys, raw
control replies, credentials or contact addresses. Until that separate test
succeeds and is reviewed, live delivery and overall acceptance remain pending.
