# GO_LOOP-06 — Independent Tor activation material

Status: `partial`. The development adapter, Wallet archive and offline tests
are implemented. **Real C Tor verification is BLOCKED / UNRUN**: no native
`tor` executable is installed on PATH or in the standard executable locations.
The explicitly enabled integration test exits 1 with a fixed missing-executable
error; it does not skip. No C Tor key generation, real wrong-peer-key rejection,
post-loss key match or real Tor cleanup was observed in this run. Mock success
does not establish possession. This task does not meet the completion gate.

Started 2026-12-12 at 13:32:45 UTC. Final elapsed time and verification are
recorded below. The wall-clock limit is 30 minutes.

**Frozen preflight.** Both physical roots, branches and HEADs matched. Both
trees were clean, including untracked paths, and the allowed new paths were
absent. Approximately 14 GiB was available. Baseline `make lint` exited 0 with
zero issues before edits.

| Repository | Root | Branch | HEAD |
|---|---|---|---|
| Go | `/home/parallels/go/src/github.com/lainio/ic` | `tla-spec-based-refactoring-v1` | `8f8bbbee42668604862685afc1642dedba2f0734` |
| Read-only spec | `/home/parallels/go/src/github.com/optechlab/intro-tree` | `pw-protocol-modelling` | `c58ff518b77302400749346e270edde250b9a0a3` |

Read live instructions, implementation reality, GO_LOOP-01 through GO_LOOP-05
reports, the required model index/state/action/conformance references, relevant
recovery contract sections and V4 operators. Inspected owner review `6e708e2`.
No semantic conflict or overlapping work was found. All 25 frozen input hashes
match GO_LOOP-05's baseline, including the updated Go `AGENTS.md`:

~~~text
AGENTS.md
b767381ae5bb6a09fbf73506575f8ad57f621aa44d835c44c14d31e152562967
IntroTreePWRecoveryV4.tla
0197adfd28931257873e2e12e4a6c4d317ce28c413cdc08401ec33c95a473341
Makefile
9895fb0f9167dde5270a4d796086d7552fe70149fa25b91d4d2104f8a68099e9
~~~

The local integration branch and cached remote integration ref both point to
the frozen Go HEAD. No remote operation or Git write occurred. Makefile,
AGENTS, dependencies and all existing code remain unchanged. The existing
offline toolchain is Go `1.27.1 linux/arm64`, `GOPROXY=off`, `GOSUMDB=off`,
`GOTOOLCHAIN=local`, `GOFLAGS=-mod=readonly`.

The local PoC was available at
`/home/parallels/go/src/github.com/lainio/intro-tree-tor-poc`. Its
`scripts/tor_recovery.py` control authentication, generation and import code
and `docs/results/TOR-Recovery-01.md` were inspected. That historical experiment
used C Tor **0.4.9.18**, online generation, Docker and plaintext development
custody. Those are historical observations, not this run's environment or
offline evidence. No PoC command was executed. External Tor documentation was
not fetched under the zero-external-network budget.

**Actual APIs and storage.**

| Source | Responsibility |
|---|---|
| [control.go:44](../../internal/torcontrol/control.go#L44) | Trusted `torcontrol.Client{SocketPath, CookiePath}`. `Generate(ctx)` returns the canonical hostname and owned exact opaque token; `Match(ctx, hostname, token)` imports that token and compares Tor's ServiceID with the expected hostname. There is no live activation API or production Node call site. |
| [control.go:69](../../internal/torcontrol/control.go#L69) | Private Unix socket and regular 32-byte cookie checks, private parent directories, cookie authentication, bounded dialing and a five-second controller-operation deadline with cancellation. Filesystem/controller errors are replaced before throwing. |
| [control.go:106](../../internal/torcontrol/control.go#L106) | `ValidateToken` bounds tokens to 256 bytes, requires the existing `ED25519-V3:` prefix and strict nonempty base64 framing, and rejects whitespace, controls, unsupported types and command injection. C Tor alone validates the actual opaque secret. No Ed25519 seed interpretation or private-key derivation is implemented. |
| [control.go:149](../../internal/torcontrol/control.go#L149) | Authentication and exact `DisableNetwork=1` verification precede ADD_ONION. Generation uses `NEW:ED25519-V3`; import uses the retained prefix exactly once. Both use `Port=80,127.0.0.1:8080`, without Detach or DiscardPK. |
| [control.go:208](../../internal/torcontrol/control.go#L208) | DEL_ONION plus GETINFO onions/current on the owning connection verifies removal. The connection always closes. Malformed replies without a trusted ID rely on non-detached connection closure. Any deletion/list/close failure prevents success and discards generated output. |
| [control.go:222](../../internal/torcontrol/control.go#L222) | Commands are bounded to 512 bytes before CRLF; each reply to 4096 bytes. Strict 250 statuses, CRLF framing, recognized nonrepeated fields and terminal OK are required. GETCONF alone may terminate with its key/value field. Only an empty dot-terminated onions/current data block is accepted. |
| [activation_material.go:30](../../wallet/activation_material.go#L30) | Owned `wallet.ActivationMaterial{Token}`, `Clone`, framing `Validate`, and unconditional `RecoveryUnconfirmed`. No peer key or runtime state is included. |
| [activation_material.go:88](../../wallet/activation_material.go#L88) | `RecoveryContactArchive.ActivationMaterial(store, verifier)` attaches the typed archive to that same Wallet's history/contact archive. `PreserveActivationMaterial(ctx, material)` and `ReadActivationMaterial(ctx)` use the real `ReadRecoveryContactsV2` API first; it reauthenticates history, independent pins, roles and both declarations. The candidate cannot choose the expected declaration or identity. |
| [recovery_activation_material_v2.go:22](../../internal/pw/recovery_activation_material_v2.go#L22) | `RecoveryActivationVerifierV2.VerifyActivationMaterial` extracts the hostname from the authenticated own declaration and invokes the concrete Tor matcher. This verifier port is a trusted dependency; its declaration is not an independently authorized public input. |
| [vaultstore/activation_material.go:33](../../wallet/vaultstore/activation_material.go#L33) | Existing Store implements the typed port in the existing Wallet Vault/accounting. One canonical `[1, exactTokenBytes]` record, namespace `wallet-activation-material-v1`, key `own`, maximum envelope 272 bytes. Compare/publish share one Update. Exact duplicate aborts without Put/commit; different bytes conflict; failures roll back. |
| [vaultstore/activation_material.go:66](../../wallet/vaultstore/activation_material.go#L66) | Owned read distinguishes absence from corruption/storage failure. Decoding revalidates canonical form, version, bounds and token syntax; Wallet readback then repeats authenticated contact reading and actual matching. Errors return no usable result. |

The immutable history and contact slots supply the record's binding to one
generation-0 own declaration; the activation record does not duplicate that
declaration or add a new identifier. Trusted composition must use the same
independent Wallet Vault for all ports. All prior archive reads and Tor I/O
finish outside the final local transaction. No nested or cross-store
transaction or generic archive framework was introduced.

**Observed test evidence.**

| Tests | Observed boundary |
|---|---|
| `TestControllerGenerateAndMatch` | Deterministic net.Pipe generation/import parsing, exact hostname and token ownership, matching and mismatching IDs. Both successful and wrong-key attempts require DEL_ONION, owning-connection GETINFO and connection closure. This is parser evidence only. |
| `TestControllerRejectAndSanitize` | Missing/repeated/unknown fields, invalid IDs, malformed framing/status, missing terminal OK and controller errors fail closed. A synthetic marker does not occur in returned errors or enabled err2 error tracing. |
| `TestControllerOfflineAndCleanup`, `TestControllerCleanupCannotSucceed`, `TestControllerCloseFailure` | Refusal before ADD_ONION without verified offline configuration; known-ID/missing-key removal; DEL/list/close failure cannot report success or return generated material. Nonempty owning-connection lists fail. |
| `TestControllerBoundsTimeoutAndTokens`, `TestControllerPrivateUnixConnection` | Oversized replies, deadline expiry and unsafe tokens; actual local Unix connection and cookie handshake against a deterministic test responder; refusal of nonprivate cookie permissions and wrong cookie length. No Tor process is involved. |
| `TestActivationMaterialDomain`, `TestActivationMaterialConfigurationAndBounds` | Independently selected own declaration, missing history/contacts, bounds/configuration, verifier refusal, input/output ownership, unconfirmed status, sanitized verifier errors/traces, history revalidation, storage error identity and unexpected panic propagation. |
| `TestActivationMaterialStore` | Concurrent candidates produce one intact winner, one conflict and exactly one encryption. Exact duplicate succeeds with exhausted encryption allowance. Conflicts spend nothing; owned results and exact bytes survive reopen with the original provider and accounting. |
| `TestActivationMaterialCorruptionAndSealFailure`, `TestActivationMaterialCorruptOccupiedSlot` | Canonical/version/type/bounds corruption is rejected without secret diagnostics. Failed sealing publishes no record or namespace after reopen. Corrupt occupied state cannot be replaced and consumes no extra encryption. |
| `TestRecoveryActivationMaterialEvidenceV2` | Real existing v2 establishment and signed GO_LOOP-05 declarations, direct Wallet admission with an explicitly test-only verifier probe, unchanged source/peer stores and earlier archives, duplicate without encryption, revalidation and swapped-declaration refusal. The probe supplies no key-possession evidence. |
| `TestRecoveryActivationMaterialRollbackAndCorruptionV2` | Real authenticated history/contacts precede a destination seal failure; no partial activation namespace survives reopen. Corrupt activation readback fails while original history remains readable. |

The focused PW race selection explicitly lists both new non-Tor tests above.
The real-Tor test is also selected but skips unless separately opted in; its
ordinary skip is not counted as real verification.

**Real-Tor test, implemented but unverified.**
[`TestRecoveryActivationMaterialRealTorV2`](../../internal/pw/recovery_activation_material_v2_test.go#L413)
is explicitly gated by `INTRO_TREE_REAL_TOR=1`. Missing executable/version,
failed process/socket setup or offline ADD_ONION fail the test. Its intended
sequence is:

1. Start a disposable foreground C Tor in a fresh private `0700` directory,
   using `--defaults-torrc /dev/null -f /dev/null`, `DisableNetwork 1`,
   `SocksPort 0`, `ORPort 0`, `DirPort 0`, cookie authentication and a private
   Unix control socket. There is no backend or configured hidden service.
   Raw process diagnostics go to discard; no token is passed in CLI or env.
2. Generate two keys with C Tor; sign the corresponding own and peer
   generation-0 declarations using GO_LOOP-05's real identity signers and
   existing v2 establishment. Preserve history, contact pair and the earlier
   wrapped identity archive in a separately keyed Wallet Vault. Direct Wallet
   admission uses the concrete Tor verifier and refuses the peer key unchanged
   before retaining only the owner's key.
3. Clear local token copies, stop/reap the generator, remove its exact private
   data directory, close/remove both original Node stores and drop signers.
   The helper returns only public history/contact evidence and the earlier
   wrapped identity bytes for preservation checks, never a spare Tor token,
   generator or Node handle.
4. Reopen the Wallet with its original provider and unchanged spent accounting.
   Start a fresh isolated offline C Tor with fresh data. Readback imports only
   the retained Wallet key and matches the exact previously signed own
   hostname. Duplicate admission and owned readback leave the Wallet unchanged;
   previous archives and empty operational state remain unchanged. Stop/reap
   this verifier and remove its directory too.

Shutdown has a three-second interrupt deadline and a bounded kill/reap fallback;
requiring forced termination fails the test. Each successful adapter operation
also verifies deletion through the owning controller before closing it.
These are implemented assertions, **not observed C Tor cleanup/loss evidence**.
The attempted run stopped before starting any Tor process. No native Tor
version is available to report. Existing unit-test sockets and disposable
Vaults were cleaned up by their test lifecycles.

Offline ADD_ONION would create a temporary local Tor service object. It would
not demonstrate live publication, reachability or modeled `ActivateContact`.
DisableNetwork suppresses ordinary Tor connections but is not a network
sandbox; the test does not change or bypass the existing execution boundary.

Owner command from the Go root, with native C Tor already installed in an
authorized isolated offline execution environment:

~~~sh
INTRO_TREE_REAL_TOR=1 go test -mod=readonly -count=1 -v ./internal/pw -run '^TestRecoveryActivationMaterialRealTorV2$'
~~~

**Semantic mapping.** All semantic references are in the pinned read-only
spec root; no model check ran.

| Reference | Meaning in this slice |
|---|---|
| Draft recovery contract L36–56; V4 `Material` L22 | Own includes the owner's contact and matching key; Peer remains public contact only. The new record supplies the own-key portion alongside the immutable authenticated pair. |
| V4 `Init` L95; contract L70–101 | This is part of point-0 initialization prerequisites, not TransferPart, ConfirmProtectedPoint or a complete protected point. All statuses remain unconfirmed. |
| V4 `OriginBindingImmutable` L335 | Expected role, generation, owner and hostname come from exact authenticated retained evidence. Earlier slots cannot be replaced; original establishment bytes and accepted-record identity remain unchanged. |
| V4 `LocalFrames` L394 | One dedicated Wallet-local compare/publish transaction follows all source reads and verifier I/O. No Node/peer write or shared transaction is introduced. |
| V4 `Restore` L194, `ActivateContact` L208, `NoAuthorityResurrection` L342; contract L103–114 and L136–155 | Key matching grants no holding, trust, device/PW permission, service activity, readiness, session, retirement eligibility or confirmation. No Restore or operational activation is implemented. |
| V19 state contract L614; action map L133; conformance map L514 | Received/retained material cannot become restored verified authority. Independent transactions and exact durable evidence remain required. This is not complete V4/V19 refinement or recovery conformance. |

**Validation commands.** All use the existing offline toolchain. Package
durations are observations, not additive wall-clock time; suites overlapped.

| Command | Observed result |
|---|---|
| `make lint` before edits | Exit 0; zero issues |
| `go test -mod=readonly -count=1 ./wallet/... -run '^TestActivationMaterial'` | Initial exit 1 from a test helper's incorrect storage type name; corrected to `storage.Database`. Final exit 0. |
| `go test -mod=readonly -count=1 ./internal/torcontrol` | Initial private-socket test refused the test directory's default permissions. Explicit `0700` fixed the fixture and was applied to the real harness. Final exit 0, including terminal-OK negative tests. |
| `go test -mod=readonly -count=1 ./wallet/... ./internal/torcontrol/... ./internal/pw -run '^(TestActivationMaterial\|TestController\|TestRecoveryActivationMaterial)'` | Exit 0; all new default tests pass, real Tor explicitly gated |
| `INTRO_TREE_REAL_TOR=1 go test -mod=readonly -count=1 ./internal/pw -run '^TestRecoveryActivationMaterialRealTorV2$'` | **Exit 1: native tor executable missing. Real verification BLOCKED / UNRUN.** No fallback, fetch, Docker or networking enablement. |
| `make test_wallet TEST_ARGS='-mod=readonly -count=1'` | Exit 0 |
| `go test -mod=readonly -count=1 ./internal/torcontrol/... ./internal/pw/...` | First complete run exit 0; PW 144.028 s. Final rerun recorded below. |
| `go test -mod=readonly -race -count=1 ./wallet/... ./internal/torcontrol/...` | Exit 0; no races, including final private-socket/cleanup tests |
| `go test -mod=readonly -race -count=1 ./internal/pw -run '^(Test.*RecoveryActivationMaterial\|TestRecoveryContact\|TestRecoveryIdentity\|TestReconstructHistory\|TestWalletHistory)'` | Exit 0; first run 5.935 s; both new non-Tor tests included |
| `go test -mod=readonly -count=1 ./...` | First complete run exit 0; PW 144.861 s, storage 6.772 s. Final rerun recorded below. |
| `go test -mod=readonly ./internal/pw -list '^(Test.*RecoveryActivationMaterial\|TestRecoveryContact\|TestRecoveryIdentity\|TestReconstructHistory\|TestWalletHistory)'` | Exit 0; actual new non-Tor tests and prior recovery regressions listed |
| `make lint` after changes | Initial harness lint requested `t.TempDir`; corrected without suppression. Subsequent runs exit 0, zero issues. One run emitted read-only cache-persistence warnings, without a code issue or failed exit. No cache-path/permission workaround was used. |
| `git --no-optional-locks diff --check` and explicit untracked formatting/whitespace/EOF checks | Exit 0; final recheck below |

**Style and secret-handling audit.** Ordinary propagation uses `try.To*`.
Localized translation uses complete `try.Out*().Handle(...)` chains, and
duplicates use `HandleIf(..., err2.Reset).Handle()`. Adopting functions and
transaction callbacks have their own err2 boundaries. Specific length, nil,
equality and error assertions are used; boolean assertions compare secret
bytes without printing them. Decoder/controller errors are sanitized before
they can enter an err2 throw/trace. Known classifications remain fixed.
No `errors.As` call, assertion API expansion or dependency was added.

Explicit branches implement absence, duplicate/conflict, role-independent
fixture decisions and recovery/cleanup. Cleanup checks deliberately preserve
ordering and prevent success on failure. The cancellation callback ignores a
SetDeadline error because operation I/O/close still decide success. Test-only
process signaling ignores signal/kill errors while bounded reap and exact
directory removal determine cleanup failure. Test server workers return
sanitized errors to the test goroutine; deliberate panic propagation remains
visible. Two fixed error-classification functions are used specifically to
sanitize primitive controller I/O before throwing, not as propagation wrappers.

Production tokens remain byte slices with owned copies and best-effort
clearing of temporary commands, cookie buffers, decoder records and failed
outputs. This does not claim heap zeroization: Go/runtime/library copies may
survive until collection. No real token was generated in this run. Test marker
strings are synthetic parser data, not valid C Tor activation secrets. No
token or credential values are included in this report, and raw controller or
process transcripts are never emitted by the harness. Only the eight new Go
files were formatted with installed golines/gofmt.

**Remaining gaps.** Native offline Tor generation/import and all real key-loss
evidence still require the explicit passing test. Production mobile custody,
designated-wallet authentication/authorization, complete recovery-point
confirmation, anti-rollback/failure-domain guarantees, renewal/retirement,
inactive Restore, PW/device reauthorization, runtime activation and fresh use
remain separate work. There is no new network transport, service manager,
SOCKS client or production call site.

Only these nine new paths are intended changes:

~~~text
internal/torcontrol/control.go
internal/torcontrol/control_test.go
internal/pw/recovery_activation_material_v2.go
internal/pw/recovery_activation_material_v2_test.go
wallet/activation_material.go
wallet/activation_material_test.go
wallet/vaultstore/activation_material.go
wallet/vaultstore/activation_material_test.go
docs/implementation/GO_LOOP-06-result.md
~~~

No external network, live onion publication, Docker, dependency fetch, TLA+
check, sub-agent, sandbox workaround or Git write was used. Existing local
regression transports and deterministic local test sockets were used. The
specification remains read-only. The owner reviews and commits.

**Final verification.** The final package-suite rerun exited 0: torcontrol
0.045 s, PW 148.722 s, messagehttp 0.016 s. The final full-repository rerun
exited 0: PW 148.849 s, storage 7.835 s; all other packages passed. Final race
runs exited 0: Wallet 1.058 s, Vault adapter 1.236 s, torcontrol 1.231 s,
focused PW 9.814 s. Final `make lint` exited 0 with zero issues. The real-Tor
failure remains the sole execution blocker and is not counted as a pass.

Final audit at **13:49:54 UTC**, **17 minutes 9 seconds** after start, with
this report finalized immediately afterward within budget: both roots,
branches and HEADs still match; spec status is clean; all 25 frozen hashes
match; Makefile, dependencies and integration refs are unchanged. Go contains
exactly the nine allowed new untracked paths, no tracked/staged changes.
All eight Go files pass gofmt; explicit untracked whitespace/EOF and report
file/line-link checks pass, as does `git --no-optional-locks diff --check`.
Approximately 13 GiB remains available. No test process remains running.
