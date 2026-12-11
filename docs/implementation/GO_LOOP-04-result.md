# GO_LOOP-04 — Independent identity-key continuity

Status: `completed` — implementation, required tests/lint and scope audit passed.
Recovery remains `RecoveryUnconfirmed`. Started 2026-12-11 at 19:19:58 UTC;
final elapsed time is recorded below.

**Frozen baseline.** Both live Git roots, branches and HEADs matched the
supplied inputs. Both trees were clean, including untracked paths; no allowed
new path already existed. Approximately 15 GiB was available on `/dev/sda2`.

| Repository | Absolute root | Branch | HEAD |
|---|---|---|---|
| Go | `/home/parallels/go/src/github.com/lainio/ic` | `tla-spec-based-refactoring-v1` | `b868b336e3d96d0389d3e5b0ff695b19a6d18d2f` |
| Spec, read-only | `/home/parallels/go/src/github.com/optechlab/intro-tree` | `pw-protocol-modelling` | `c58ff518b77302400749346e270edde250b9a0a3` |

Read live instructions, GO_LOOP-01/02/03 evidence, implementation reality,
the model index and required state/action/conformance contracts, the draft
recovery contract and the referenced holding/authority mutation evidence.
All 25 input SHA-256 identities recorded in GO_LOOP-01 matched live files.
Recovery V4 matched
`0197adfd28931257873e2e12e4a6c4d317ce28c413cdc08401ec33c95a473341`.
The contract remains unapproved as a whole; this task supplies only its
explicitly authorized usable-identity-key prerequisite.

Baseline `make lint` exited 0 with zero issues. The existing offline environment
is Go `1.27.1 linux/arm64`, `GOPROXY=off`, `GOSUMDB=off`,
`GOTOOLCHAIN=local`, `GOFLAGS=-mod=readonly`. No dependencies were fetched.
The local integration branch and cached remote integration ref both pointed to
the frozen Go HEAD. No remote query or Git write was performed.

**Actual API and file mapping.** D01–D05 remain intact: portable Wallet domain,
independent Vaults/keys, Node operational-state ownership, Wallet protected-state
ownership and transport-independent API. Existing history APIs are unchanged.

| File / line | Responsibility |
|---|---|
| [identity.go:60](../../internal/nodeidentity/identity.go#L60) | Existing `Open` uses shared `restoreRecord` at L69. Its bounded JSON decoder, authenticated unwrap, validated P-256 preflight and derived-versus-stored public-key check remain shared. Recovery additionally requires equality to the independent pin. `Create` and version-1 JSON fields are unchanged. |
| [identity.go:99](../../internal/nodeidentity/identity.go#L99) | Existing strict private regular-file read, no-follow/opened-file checks and 16 KiB bound remain. Failed-read buffers and decoded temporary wrapped buffers are cleared best effort; plaintext preflight clearing remains. |
| [recovery_material.go:19](../../internal/nodeidentity/recovery_material.go#L19) | `ReadRecoveryMaterial(path, wrappingKey, expected)` returns owned exact bytes only after private-file reading and real authentication. Missing files remain distinguishable through filesystem errors. |
| [recovery_material.go:36](../../internal/nodeidentity/recovery_material.go#L36) | `OpenRecoveryMaterial(data, wrappingKey, expected)` requires a separate 32-byte key and nonempty bounded pin, bounds before decoding, returns no handle on failure and translates failures to fixed `ErrRecoveryMaterial`. No key generation, file write, private DER export or global `key.Enclave`. |
| [identity_material.go:21](../../wallet/identity_material.go#L21) | `IdentityMaterial{WrappedRecord}` owns bytes and always reports `RecoveryUnconfirmed`. Typed `IdentityMaterialVerifier` and `IdentityMaterialStore` ports at L38/L46 keep Node, backend, filesystem and concrete storage out of the domain. |
| [identity_material.go:61](../../wallet/identity_material.go#L61) | `Wallet.IdentityMaterial(store, verifier)` constructs an archival component of the same Wallet, copying its existing independent local pin. `PreserveIdentityMaterial` at L73 authenticates before retention; `ReadIdentityMaterial` at L87 reauthenticates, returning no material on corruption. No caller-supplied validity flag. |
| [vaultstore/identity_material.go:32](../../wallet/vaultstore/identity_material.go#L32) | Existing `Store` additionally implements the identity port in the same independent Wallet Vault. Canonical CBOR array `[1, exactWrappedJSONBytes]`, dedicated namespace `wallet-identity-material-v1`, key `identity`, bounded envelope at L81. Compare/publish share one Update. Exact duplicates abort without Put/commit and succeed; different bytes conflict unchanged. |
| [vaultstore/identity_material.go:59](../../wallet/vaultstore/identity_material.go#L59) | Owned readback distinguishes absence, storage failure and malformed/version/noncanonical/oversized envelopes. Domain readback additionally authenticates the inner identity record. |
| [recovery_identity_v2_test.go:25](../../internal/pw/recovery_identity_v2_test.go#L25) | Test-only trusted verifier invokes the real byte-based API using the independently retained key. It retains no signer and obtains no key from candidate contents. |

No existing test fixture required edits. The unmodified
[`newSigner`](../../internal/pw/fixtures_test.go#L105) already uses real
`nodeidentity.Create`, followed by the strict existing file-open path.
`newOutgoingV2` reuses actual v2 requester/target commits and completed first
use. No production recovery call site or endpoint was added.

**Custody and loss inputs.**
[`preserveBeforeIdentityLoss`:42](../../internal/pw/recovery_identity_v2_test.go#L42)
uses one established requester PW. Before loss, trusted test composition reads
the identity-specific 32-byte key from the disposable separate unlock file into
an independently retained owner-side allocation. That allocation survives Node
loss and Wallet reopening. It is not part of either archival record and is
never supplied by the candidate, logged or sent through a transport.

The same encrypted Wallet Vault retains exact accepted history and wrapped
identity bytes. Its independently random storage secret is distinct from the
identity wrapping key and original Node storage secret. The replacement uses
a fresh secret, checked against all three relevant key contexts. The Wallet
reopens with its original provider and unchanged encryption accounting.

The test closes and removes the original requester database, identity file and
unlock file, verifies their absence, clears the Node storage-key allocation and
discards the original signer/probe references. The helper returns no original
identity-file copy or usable signer. Only public history/pins, a digest of the
wrapped record and a digest of the original storage key remain as comparison
oracles. Actual reconstruction inputs are read from the reopened Wallet plus
the independently retained key. The peer Vault is retained only to assert no
peer mutation.

**Acceptance evidence.**

| Test / line | Observed boundary |
|---|---|
| [TestRecoveryMaterialBytes:16](../../internal/nodeidentity/recovery_material_test.go#L16) | Authenticated exact record read, identity-file deletion, successful reconstruction and fresh signature verified with the independent public key after discarding input bytes. Missing file returns no material. |
| [TestRecoveryMaterialRejects:37](../../internal/nodeidentity/recovery_material_test.go#L37) | Missing/oversized/malformed/tampered/unsupported record; wrong/missing/short/long key; missing/wrong pin; different valid identity under the same key; private-file refusal. Fixed recovery errors and nil handles/material. Existing nodeidentity rejection, private-file, Create/Open and process tests also run. |
| [TestIdentityMaterialAdmissionAndReadback:40](../../wallet/identity_material_test.go#L40) | Direct domain admission and corrupt readback use the real verifier. Invalid candidates never reach storage; invalid reads return no material. Pins, input and returned bytes are independently owned; missing pins are rejected at component construction. |
| [TestIdentityMaterialStore:54](../../wallet/vaultstore/identity_material_test.go#L54) | Concurrent conflicting publication yields one success, one conflict and one encryption. Exact duplicate succeeds at zero remaining encryptions. Input/output mutation and reopening preserve original stored bytes and accounting; closed-store errors return no result. This port-level test uses opaque bytes; domain/integration tests supply real identities. |
| [CorruptEnvelope:116](../../wallet/vaultstore/identity_material_test.go#L116), [CorruptReadAndRetain:138](../../wallet/vaultstore/identity_material_test.go#L138) | Reject missing/malformed/unsupported/noncanonical/trailing/oversized envelopes and oversized inner bytes. Corrupt occupied state cannot be replaced and consumes no new encryption. |
| [TestRecoveryIdentitySurvivesNodeLossV2:94](../../internal/pw/recovery_identity_v2_test.go#L94) | Reopen only Wallet after requester loss, recover the original key, sign a new random challenge and verify against the requester public key in accepted history. Reconstruct in a fresh Vault through GO_LOOP-03's private helper, with no Wallet call, signing or external I/O inside its transaction. |
| [assertIdentityRecoveryInactive:169](../../internal/pw/recovery_identity_v2_test.go#L169) | Reuses `assertInactiveHistory` before/after replacement reopen. Device inspection remains zero; usable contact is empty; outgoing preparation refuses. The fresh replacement has only the two installed history rows, no holding/session/current-ad/device/Known state. No recovery bootstrap, peer mutation or application traffic. |
| [Preservation:69](../../internal/pw/recovery_identity_v2_test.go#L69) | Exact duplicate leaves whole Wallet file/accounting unchanged. A valid whitespace variant of the same identity conflicts unchanged. Reopened readback matches the original identity digest and exact history. |
| [Corrupt readback:150](../../internal/pw/recovery_identity_v2_test.go#L150) | After the successful unchanged-recovery window, a separate deliberate negative step corrupts only identity bytes under a valid archival envelope. Reopen/read fails closed while exact PW history remains readable and unconfirmed. |
| [TestRecoveryIdentitySealFailureV2:189](../../internal/pw/recovery_identity_v2_test.go#L189) | Exhausted destination lease fails sealing after namespace creation was attempted. Entire file unchanged, no partial identity namespace after reopen, unchanged exhausted accounting and intact PW archive. |

**Semantic mapping.** Recovery contract L36–56 describes independent surviving
material and immutable origin; L90–101 separates Restore from reauthorization
and activation; L136–152 leaves custody, confirmation and broader protection
obligations open. V4 `Restore` L194 is only a semantic boundary here, not an
implemented complete action. The existing private helper preserves inactive
history; usable key continuity supplies another prerequisite abstracted by V4.

V4 `OriginBindingImmutable` L335, `NoAuthorityResurrection` L342 and
`LocalFrames` L394 correspond to exact signed history, no recovered authority
and separate Wallet/Node transactions. V19 `RecoverDevice` L695 and
`RestoreSafeRecoverySnapshot` L735 retain their grant/device rules; no grant
is consumed, created or promoted here. Consulted recovery V1 architecture
L1066–1076: incomplete confirmation, restored holding and restored Live
authority mutations were detected historically. These are reference evidence,
not model checks rerun by this task.

**Validation.** All required final commands passed.

| Command | Exit / result |
|---|---|
| `make lint` before edits | 0; zero issues |
| `go test -mod=readonly -count=1 ./wallet/... ./internal/nodeidentity/... ./internal/pw -run '^(TestRecoveryMaterial\|TestIdentityMaterial\|TestRecoveryIdentity)'` | 0; final focused PW run 0.138 s |
| `make test_wallet TEST_ARGS='-mod=readonly -count=1'` | 0; Wallet 0.014 s, adapter 0.047 s |
| `go test -mod=readonly -count=1 ./internal/nodeidentity/... ./internal/pw/...` | 0; nodeidentity 0.071 s, PW 152.741 s, messagehttp 0.021 s |
| `go test -mod=readonly -race -count=1 ./wallet/... ./internal/nodeidentity/...` | 0; Wallet 1.053 s, adapter 1.089 s, nodeidentity 3.198 s; no race reports |
| `go test -mod=readonly -race -count=1 ./internal/pw -run '^(Test.*RecoveryIdentity\|Test.*IdentityRecovery\|TestReconstructHistory\|TestWalletHistory\|TestCaptureHistory)'` | 0; 9.939 s; no race reports |
| `go test -mod=readonly -count=1 ./...` | 0; all repository packages passed; PW 152.221 s |
| `make lint` after changes and after suites | 0; zero issues |
| `git --no-optional-locks diff --check` | 0 |
| Explicit allowed-path, `gofmt -l`, whitespace/EOF and 25-input hash checks | 0; all nine paths including untracked files checked; report links resolve |

The exact race regex was also checked with `go test -list`; it includes both
`TestRecoveryIdentitySurvivesNodeLossV2` and
`TestRecoveryIdentitySealFailureV2`. An intermediate extra private-scalar
cleanup attempt triggered staticcheck's deprecated ECDSA-field check (lint
exit 2). It was removed, keeping the supported temporary-buffer clearing and
unchanged lint configuration. Focused tests and all required commands were
rerun on final code. Suites overlap; package durations are not summed wall time.

**Limits and delivery.** This is development custody in one disposable local
test process. Independent owner memory and separate encrypted local files do
not establish mobile custody, production failure domains or production wallet
authorization. Possessing the wrapping key/material can permit copying the
software identity; no copied-key resistance or exclusive custody is claimed.
Best-effort clearing cannot erase backend/Go-heap copies or prove disk erasure.

No confirmed complete recovery point, public Restore API, recovery grant,
identity rotation, delegated signer, reauthorization, holding/trust restoration,
service material/activation or readiness is implemented. No cross-store
atomicity, complete V4 Restore or V19 refinement is claimed. No existing PW
production code, authority/policy/device guards, engine, dependency, transport,
UI, Makefile, AGENTS, runner or spec was changed. Existing regression-test local
transports are permitted; no network experiment, Docker, standalone service or
TLA+ check ran. No sub-agents were delegated.

Only these nine paths are intended changes; no fixture parameterization:

~~~text
internal/nodeidentity/identity.go
internal/nodeidentity/recovery_material.go
internal/nodeidentity/recovery_material_test.go
wallet/identity_material.go
wallet/identity_material_test.go
wallet/vaultstore/identity_material.go
wallet/vaultstore/identity_material_test.go
internal/pw/recovery_identity_v2_test.go
docs/implementation/GO_LOOP-04-result.md
~~~

**Final audit.** Both live roots, branches and HEADs match the frozen baseline;
all 25 recorded input hashes match, including Recovery V4. The spec tree is
clean. Go has exactly the nine allowed paths above: one modified tracked file
and eight new untracked files, with no staged changes. Both integration refs
remain at the frozen Go HEAD. Makefile SHA-256 remains
`9895fb0f9167dde5270a4d796086d7552fe70149fa25b91d4d2104f8a68099e9`;
`test_wallet` is preserved. Approximately 15 GiB remains available.
Final audit: 2026-12-11 19:32:18 UTC, **12 minutes 20 seconds** elapsed.
This report was finalized immediately afterward, within the 30-minute budget.
The owner reviews and commits; no commit, tag, branch operation, fetch or push.
