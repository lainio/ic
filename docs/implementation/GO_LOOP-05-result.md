# GO_LOOP-05 — Authenticated baseline recovery contacts

Status: `completed` — implementation, required tests/lint, style/scope audit
and report completed. All retained contacts remain `RecoveryUnconfirmed`.
Started 2026-12-12 at 12:59:33 UTC; final audit at 13:12:47 UTC:
**13 minutes 14 seconds**, with this report finalized immediately afterward,
within the 30-minute budget.

**Frozen preflight.** Both live physical roots, branches and HEADs matched.
Both trees were initially clean, including untracked paths. All seven allowed
new paths were absent. Approximately 14 GiB was available on `/dev/sda2`.

| Repository | Absolute root | Branch | HEAD |
|---|---|---|---|
| Go | `/home/parallels/go/src/github.com/lainio/ic` | `tla-spec-based-refactoring-v1` | `8c2e95e6d0d8e1e0bddac686ef9060ac05521134` |
| Spec, read-only | `/home/parallels/go/src/github.com/optechlab/intro-tree` | `pw-protocol-modelling` | `c58ff518b77302400749346e270edde250b9a0a3` |

Read live applicable instructions, implementation reality, GO_LOOP-01 through
GO_LOOP-04 reports, model index, required state/action/conformance references,
the draft recovery contract and relevant V4 operators. Reviewed the actual
`6e708e2` changes. Both that owner review and identity continuity commit
`49f5db8e207084be7c326a68dfc0c385f3e8ac64` are ancestors of Go HEAD.
No semantic conflict, overlapping work or missing required reference was found.

All 25 GO_LOOP-01 frozen inputs were checked. The 24 unchanged inputs match;
the intentionally updated Go `AGENTS.md` matches its committed HEAD bytes and
has SHA-256
`b767381ae5bb6a09fbf73506575f8ad57f621aa44d835c44c14d31e152562967`.
Recovery V4 remains
`0197adfd28931257873e2e12e4a6c4d317ce28c413cdc08401ec33c95a473341`.
Makefile remains
`9895fb0f9167dde5270a4d796086d7552fe70149fa25b91d4d2104f8a68099e9`.
The local integration branch and cached remote integration ref both point to
the frozen Go HEAD. No remote operation or Git write was performed.

Baseline `make lint` reported zero issues. The unchanged offline environment
uses Go `1.27.1 linux/arm64`, `GOPROXY=off`, `GOSUMDB=off`,
`GOTOOLCHAIN=local`, `GOFLAGS=-mod=readonly`. No dependencies were fetched.

**Actual APIs and format.** The new declaration and archival envelope both use
format version 1. The `V2` API suffix identifies the established history they
bind; existing v1/v2 establishment wire formats are unchanged.

| File / line | API and responsibility |
|---|---|
| [recovery_contacts_v2.go:23](../../internal/pw/recovery_contacts_v2.go#L23) | `RecoveryContactV2` is the canonical array `[version, Root, requester, target, acceptedDigest, owner, ownerRole, generation, ServiceID]`. `SignedRecoveryContactV2` at L36 wraps payload and signature. Requester/target positions retain the original roles; generation must be 0. |
| [recovery_contacts_v2.go:17](../../internal/pw/recovery_contacts_v2.go#L17) | New purpose `pw-recovery-contact/v1`. Verification hashes canonical payload bytes with existing `key.HashTagged` and checks the existing P-256 identity signature against the independently established owner, not a candidate-selected key. |
| [recovery_contacts_v2.go:48](../../internal/pw/recovery_contacts_v2.go#L48) | `RecoveryContactsVerifierV2.VerifyRecoveryContactsV2(root, local, role, history, contacts)` first calls real `HistoryVerifierV2`, checks explicit role, and computes the existing `pw-message-accepted-history/v2` digest over the exact accepted record. Both contacts and the exact response signature contribute. No message first-use guard, new PW ID, Node lookup or signing occurs. |
| [recovery_contacts_v2.go:81](../../internal/pw/recovery_contacts_v2.go#L81) | Bounded canonical declaration checks require exact Root/requester/target/digest, expected owner and role, generation 0, structural onion address and valid signature. Own uses the local established identity; Peer uses the other established identity. |
| [recovery_contacts_v2.go:118](../../internal/pw/recovery_contacts_v2.go#L118) | `validateRecoveryServiceID` accepts only a 62-byte lowercase v3 onion hostname: 56 base32 characters, `.onion`, decoded 35-byte layout, version 3 and SHA3-256 checksum. No scheme, port, path, alias or extra suffix is accepted; virtual HTTP port 80 is implicit. |
| [wallet/recovery_contacts.go:22](../../wallet/recovery_contacts.go#L22) | Owned `RecoveryContactsV2{OwnDeclaration, PeerDeclaration}`, `Clone`, and unconditional `RecoveryUnconfirmed` status. Each declaration is bounded to 1024 bytes. |
| [wallet/recovery_contacts.go:40](../../wallet/recovery_contacts.go#L40) | Typed `RecoveryContactsVerifier` and history-specific `RecoveryContactsStore` ports. Trusted composition supplies both; candidate data supplies neither pins, role, verifier nor expected history. No concrete storage, filesystem, network or Node import in the domain. |
| [wallet/recovery_contacts.go:63](../../wallet/recovery_contacts.go#L63) | `Wallet.RecoveryContactsV2(store, verifier)` constructs `RecoveryContactArchive` attached to that same Wallet. Existing independent pins and immutable history slot remain authoritative. |
| [wallet/recovery_contacts.go:80](../../wallet/recovery_contacts.go#L80) | `PreserveRecoveryContactsV2` bounds/clones input, reads independently authenticated retained history, verifies the pair, then retains it. History absence rejects admission. The history read completes before retention; no nested or cross-store transaction. |
| [wallet/recovery_contacts.go:97](../../wallet/recovery_contacts.go#L97) | `ReadRecoveryContactsV2` reauthenticates history and the stored pair, returns owned exact bytes, and never returns usable partial evidence on error. History corruption retains the existing history error classification; contact corruption is `ErrCorruptRecoveryContacts`. Storage errors propagate. |
| [vaultstore/recovery_contacts.go:34](../../wallet/vaultstore/recovery_contacts.go#L34) | Existing `Store` additionally implements the new port using its same independent Wallet Vault and accounting. One canonical `[1, exactOwnBytes, exactPeerBytes]` record, namespace `wallet-recovery-contacts-v1`, key `contacts`, maximum envelope 2064 bytes. One Update compares and publishes. Empty accepts; exact retry aborts without Put/commit and succeeds; different bytes conflict unchanged. |
| [vaultstore/recovery_contacts.go:67](../../wallet/vaultstore/recovery_contacts.go#L67) | Owned reads distinguish absence from storage/decoding failure. `decodeRecoveryContactsRecord` at L89 bounds and canonicalizes the versioned envelope; Wallet readback additionally authenticates its declarations. |

The onion layout and checksum follow the primary
[Tor onion-address encoding specification](https://spec.torproject.org/rend-spec/encoding-onion-addresses.html).
Validation is structural, not Ed25519 point validation, proof of service control,
reachability or possession of activation material. Tests create disposable
structural addresses from random public bytes; no Tor keys or services exist.
Original loopback contact/HTTP guards are unchanged.

Only the package-private test helper
[`signRecoveryContact`:37](../../internal/pw/recovery_contacts_v2_test.go#L37)
signs the new format, through existing real software identity handles.
There is no production signing, admission or transport call site. Production
issuance still requires its own authorized local operation.

**Acceptance evidence.** Every new test passed in the focused run and the
requested race selections. Domain-only tests use injected ports for ownership
and error boundaries; integration tests use real establishment, real history
verification, real declaration signatures and direct Wallet admission.

| Test / line | Observed boundary |
|---|---|
| [preserveBeforeContactLoss:113](../../internal/pw/recovery_contacts_v2_test.go#L113) | Actual Alice/Bob v2 establishment, with no first-use records. Both Wallets independently retain identical accepted history, existing wrapped identity archives and oppositely oriented copies of the same two signed declarations. Source Node files, peer Wallet and encryption counters remain unchanged during local retention. Valid conflicting declarations cannot replace the pair. Both disposable Node DBs are closed, removed and checked absent. The helper returns no Node, signer or wrapping key. |
| [TestRecoveryContactsSurviveBothNodesV2:187](../../internal/pw/recovery_contacts_v2_test.go#L187) | Each Wallet reopens using its original provider and unchanged spent accounting, then verifies using only its own Wallet and independent pins. Exact signed bytes, owner/peer orientation, generation, original signed contacts and accepted history survive. Exact retry works with zero encryption allowance. Input/output mutation cannot alter retained bytes. Existing identity/history archives remain exact; root operational records and known operational namespaces remain empty. All recovery status remains unconfirmed. |
| [TestRecoveryContactsRejectV2:240](../../internal/pw/recovery_contacts_v2_test.go#L240) | Both local roles and both declaration positions reject missing, malformed, oversized, truncated, noncanonical, trailing or tagged bytes; wrong version, Root, requester, target, owner, role, generation, digest, address/checksum, signature, signing identity or purpose. Direct Wallet admission refuses without retained history. Wrong independent pins, swapped pair, invalid explicit role and damaged authenticated-history companion also fail. Invalid candidates leave the destination unchanged. |
| [TestRecoveryContactAddressV2:374](../../internal/pw/recovery_contacts_v2_test.go#L374) | Strict lowercase host, alphabet, size, suffix, version and checksum checks; rejects schemes, port, path, aliases, padding, Unicode and mutations of public bytes/checksum/version. |
| [TestRecoveryContactsDifferentAcceptedHistoryV2:389](../../internal/pw/recovery_contacts_v2_test.go#L389) | A new valid acceptance signature over the same payload produces a different accepted-history identity. A fully re-signed valid history with a different original contact also differs. Both alternate histories and their declaration pairs authenticate independently but cannot enter the Wallet bound to the original history, for either role. Existing history replacement conflicts. |
| [TestRecoveryContactsSealFailureAndCorruptionV2:432](../../internal/pw/recovery_contacts_v2_test.go#L432) | Exhausted destination lease fails sealing; entire destination file/accounting is unchanged, and no contact namespace or partial pair survives reopen. The original history remains readable. A separate disposable Wallet with a valid archival envelope and corrupted declaration signature fails readback after reopen, preserving exact history. No lease is replenished. |
| [TestRecoveryContactsDomainBoundaries:80](../../wallet/recovery_contacts_test.go#L80) | Missing history with an occupied pair is corruption; oversized/missing declarations and verifier failures cannot reach storage. Wallet pins/role/history remain the trusted inputs. Input/output ownership, storage error identity, history revalidation, zero results on failure, invalid configuration and unexpected panic propagation are checked. |
| [TestRecoveryContactsStore:20](../../wallet/vaultstore/recovery_contacts_test.go#L20) | Concurrent conflicting publications produce one intact winner, one conflict and one encryption. Exact retry and either single-declaration conflict spend no encryption. Input/output ownership, unchanged accounting across reopen, and closed-store errors are checked. Worker errors are reported on the test goroutine. |
| [CorruptEnvelope:100](../../wallet/vaultstore/recovery_contacts_test.go#L100), [CorruptStore:126](../../wallet/vaultstore/recovery_contacts_test.go#L126) | Invalid envelope/version/canonical form/size or missing declarations fail closed. Corrupt occupied state cannot be replaced and consumes no extra encryption. Decoded byte slices own their storage. |

The original history and both original signed loopback contacts remain exact.
Retention writes only the dedicated archival record; it creates no holding,
trust, device, invitation authority, service, runtime or session state. The
state probe covers the existing operational scopes plus all three Wallet
archive namespaces; it is not a new storage enumeration API.

**Semantic mapping.** References below are in the pinned read-only spec root.

| Boundary | Meaning in this slice |
|---|---|
| Recovery contract L36–56; V4 `Origin` L11, `Contact` L19 and `Material` L22 | Preserve the complete original evidence and roles, while adding separately authenticated public generation-0 standby declarations. Own contact is only the public portion of Material; no activation key is supplied. |
| V4 `Part` L42, `Init` L95; contract L70–93 | The model assumes initial material. This supplies part of the point-0 prerequisite only; it implements neither successor `TransferPart` nor `ConfirmProtectedPoint`. Generation 0 is neither a V19 epoch nor a journal position. |
| V4 `OriginBindingImmutable` L335 | Existing history cannot be replaced. The declaration digest uses the established accepted-record identity, including exact response signature and original contacts. No original record is rewritten or re-signed by production code. |
| V4 `LocalFrames` L394 | One Wallet-local Update changes one dedicated namespace. History reads finish first. No Node/peer write, nested transaction or cross-store atomicity claim. |
| V4 `Restore` L194; contract L103–114 and L136–155 | Readback grants no holding, service activity, readiness or authority. No Restore, reconnection, renewed contact, retirement or protection confirmation is implemented. |
| V19 state/action/conformance contracts | Recovery material does not become verified grant/device authority. Existing V19 semantics and the invitation extension remain unchanged; no refinement proof or complete recovery conformance is claimed. |

**Validation.** Commands use the existing offline toolchain. Package durations
below are observations, not summed wall time; independent suites overlapped.

| Command | Exit / result |
|---|---|
| `make lint` before edits | 0; zero issues |
| `go test -mod=readonly -count=1 ./internal/pw -run '^TestRecoveryContact'` | Initial exit 1: the existing operational-state probe omitted Wallet namespaces. The test probe was extended in the allowed new test file. No production behavior changed for this correction. |
| `go test -mod=readonly -count=1 ./wallet/... ./internal/pw -run '^TestRecoveryContact'` | 0; Wallet 0.005 s, adapter 0.014 s, PW 0.203 s |
| `make test_wallet TEST_ARGS='-mod=readonly -count=1'` | 0; Wallet 0.020 s, adapter 0.106 s |
| `go test -mod=readonly -count=1 ./internal/pw/...` | 0; PW 149.633 s, messagehttp 0.013 s |
| `go test -mod=readonly -race -count=1 ./wallet/...` | 0; Wallet 1.055 s, adapter 1.105 s; no race reports |
| `go test -mod=readonly -race -count=1 ./internal/pw -run '^(Test.*RecoveryContact\|TestReconstructHistory\|TestWalletHistory\|TestRecoveryIdentity)'` | 0; 6.552 s; no race reports |
| `go test -mod=readonly -count=1 ./...` | 0; all repository packages passed; PW 148.875 s, storage 6.739 s |
| `go test -mod=readonly ./internal/pw -list '^(Test.*RecoveryContact\|TestReconstructHistory\|TestWalletHistory\|TestRecoveryIdentity)'` | 0; all five new PW tests are included, alongside existing history/reconstruction/identity tests |
| `make lint` after changes | 0; zero issues |
| `git --no-optional-locks diff --check` | 0 |
| Explicit `gofmt -l`, new-file whitespace/EOF, allowed-path and frozen-hash checks | 0; all seven new paths checked, including report links; no tracked-file changes |

An intermediate lint invocation reported read-only cache-persistence warnings
under `/home/parallels/.cache/golangci-lint` and zero code issues. A separate
standalone `make lint` completed with exit 0 and zero issues. No cache-path
change, permission escalation, sandbox workaround or lint relaxation was used.

**Style and scope audit.** All changed code was reviewed against mandatory
`err2` rules and the owner review. Ordinary propagation uses `try.To*`;
duplicate handling uses the complete `try.Out(...).HandleIf(...).Handle()`
chain. Adopting functions and transaction callbacks own their recovery
boundaries. Validation uses specific slice/equality/nil assertions, with
`assert.That` for predicates such as byte equality. Translation is centralized
at configuration, evidence and corruption boundaries; storage errors retain
identity. Public-only evidence needs no private-material error sanitization.
No `errors.As` call or dependency change is introduced.

Explicit branches represent absence, roles, duplicate/conflict decisions and
test-injected failed commits. Test doubles returning injected errors directly
are intentional boundary observations, not propagation wrappers. The deliberate
unexpected-panic test retains its raw `recover` assertion. Test callbacks
without fallible operations need no handler; fallible transaction callbacks
have their own handlers. No significant production style exception remains.
Only touched files were formatted, with semantic wrapping approximately 80
columns. Existing owner edits, Makefile, AGENTS and all old code are untouched.

**Limits and delivery.** This is public archival evidence, not a complete
protected point, Tor service ownership, key possession, production custody,
Wallet authorization or successful recovery. The next service-material
increment must authenticate that an independently retained opaque Tor key
matches its declared `ServiceID` before a complete point can be claimed.
Independent disposable local files/keys demonstrate this bounded retention
behavior, not production failure domains or power-loss/rollback protection.
Future production issuance/admission must have separately authorized call
sites. There is no renewal, confirmation, Restore, service activation, new PW,
new transport abstraction or generic archive framework.

Only these seven paths are intended changes; all are new, untracked files:

~~~text
internal/pw/recovery_contacts_v2.go
internal/pw/recovery_contacts_v2_test.go
wallet/recovery_contacts.go
wallet/recovery_contacts_test.go
wallet/vaultstore/recovery_contacts.go
wallet/vaultstore/recovery_contacts_test.go
docs/implementation/GO_LOOP-05-result.md
~~~

No network experiment, Docker, standalone service or TLA+ check ran. Existing
local regression transports were permitted; the referenced public Tor format
document was read. No sub-agents were delegated. The specification remains
read-only. The owner reviews and commits; no commit, tag, branch operation,
fetch, push or other Git write occurred.

**Final audit.** Both live roots, branches and HEADs still match the frozen
baseline. All 25 input identities match, with Go `AGENTS.md` checked against
the new committed baseline. Spec status is clean. Go has exactly the seven
allowed new untracked paths above, no tracked modifications and no staged
changes. Both integration refs, Makefile, `go.mod` and `go.sum` are unchanged.
Formatting, whitespace/EOF and report file/line links pass explicit checks.
Approximately 14 GiB remains available. No blocker remains for this bounded
public-contact archival prerequisite.
