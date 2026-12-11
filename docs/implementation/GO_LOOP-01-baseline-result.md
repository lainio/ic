# GO_LOOP-01 — Baseline result

**Codex status:** `completed`

The smallest missing operation is **capture of authenticated established-PW history into independently protected storage**. The Go code already separates accepted history from holding and usable contacts, but has no confirmed recovery-point or inactive-restore operation. The proposed capture should remain explicitly unconfirmed until wallet authorization and key-custody requirements are decided.

**Baseline.** Both expected repositories are accessible. Read-only Git checks at entry and exit showed:

| Repository | Absolute root | Branch | HEAD | Working tree |
|---|---|---|---|---|
| Go | `/home/parallels/go/src/github.com/lainio/ic` | `tla-spec-based-refactoring` | `29ec9e5dfdce3cf16e5f4e5468b8f406215514b6` | Clean; unchanged |
| Specification | `/home/parallels/go/src/github.com/optechlab/intro-tree` | `pw-protocol-modelling` | `c58ff518b77302400749346e270edde250b9a0a3` | Clean; unchanged |

Both use `/dev/sda2`, with approximately 14.8 GiB available and 88% utilization. Installed tools: Go `1.27.1 linux/arm64`, golangci-lint `2.13.2`, Git `2.43.0`, Python `3.12.3`; `golines` is installed. [go.mod](/home/parallels/go/src/github.com/lainio/ic/go.mod:3) declares Go `1.27.0` and `err2 v1.4.2`.

Applicable instructions were read before implementation inspection: [Go AGENTS.md](/home/parallels/go/src/github.com/lainio/ic/AGENTS.md), [core instructions](/home/parallels/go/src/github.com/lainio/ic/internal/core/AGENTS.md), [storage instructions](/home/parallels/go/src/github.com/lainio/ic/storage/AGENTS.md), and [specification AGENTS.md](/home/parallels/go/src/github.com/optechlab/intro-tree/AGENTS.md). Their relevant boundaries are read-only inventory, explicit semantic action boundaries, existing `err2` conventions, local transaction recovery, and no Git writes. No agents were delegated.

The required [implementation-reality document](/home/parallels/go/src/github.com/lainio/ic/docs/implementation/Current_Go_Implementation_Reality.md) was treated as historical context. Current source goes beyond its CLI-era description: it has persistent Node storage, owner/peer HTTP surfaces and v2 establishment. The older storage inventory also understates current restart accounting: `nodevault` now persists reservations, although copying/restoring its files remains explicitly unsupported.

Relative to historical Go milestone `53257bba9b1f44bba7266c701de46c22110e9b4d`, only two files changed: [run.sh](/home/parallels/go/src/github.com/lainio/ic/apps/node_ui/run.sh:3) now takes `<name> <run_id>`, and `scripts/tail-panev.sh` adds a log-pane helper. Neither changes recovery, establishment or storage semantics.

The recovery model hash matches the supplied expectation. The [recovery contract](/home/parallels/go/src/github.com/optechlab/intro-tree/docs/contracts/IntroTree_PW_Recovery_Contract.md:3) explicitly says “Draft for owner review” and requires a separate implementation decision. The invitation extension has documented bounded implementation intent; that does not approve the recovery draft. No mechanical composition, refinement or live conformance result is inferred.

**Focused evidence map.** “Absent” below means no implementation was found in the inspected recovery path and focused source searches.

| Obligation | Current symbol and evidence | Support / disposition |
|---|---|---|
| Same PW, roles and immutable origin | `EstablishmentV2` binds Root, requester, target, invitation, stable attempt, device/epoch, ad and both contacts: [establishment_wire.go:142](/home/parallels/go/src/github.com/lainio/ic/internal/pw/establishment_wire.go:142). `SignedAcceptedV2` authenticates the binding and exact signed-request digest: [accepted_v2.go:18](/home/parallels/go/src/github.com/lainio/ic/internal/pw/accepted_v2.go:18). Message identity additionally hashes the complete accepted record: [message_history_v2.go:39](/home/parallels/go/src/github.com/lainio/ic/internal/pw/message_history_v2.go:39). | **Present / Keep.** Preserve exact bytes and role; do not identify the PW merely by peer or endpoint. Current storage supports one local establishment slot. |
| Independent local establishment | `SaveAttemptV2`, `BobAcceptV2`, `BobReplyV2`, `ReceiveAcceptanceV2`. Bob atomically consumes invitation, records acceptance and holding: [bob_accept_v2.go:62](/home/parallels/go/src/github.com/lainio/ic/internal/pw/bob_accept_v2.go:62). Alice independently commits acceptance and holding: [requester_accept_v2.go:83](/home/parallels/go/src/github.com/lainio/ic/internal/pw/requester_accept_v2.go:83). | **Present / Keep.** This is the fixture path to reuse. Re-running these operations is not inactive restore: successful initial acceptance creates holding. |
| Accepted versus pending material | `readLocalHistoryV2` authenticates exact request/response, Alice’s matching saved attempt or Bob’s matching Consumed invitation, and optional holding/use records: [history_v2.go:30](/home/parallels/go/src/github.com/lainio/ic/internal/pw/history_v2.go:30). | **Present / Keep.** A pending attempt is distinguishable and must not become a recovery baseline. Missing holding with intact accepted history is already representable. |
| Historical versus usable contacts | `BobContactV2` / `RequesterContactV2` read accepted history; usable projections additionally require holding, runtime, signer/device and current local guards: [contact_v2.go:26](/home/parallels/go/src/github.com/lainio/ic/internal/pw/contact_v2.go:26), [contact_v2.go:93](/home/parallels/go/src/github.com/lainio/ic/internal/pw/contact_v2.go:93). | **Present / Keep.** History can remain visible while unusable. Signed contacts prove declarations, not service ownership or reachability. |
| Policy, holding and trust | `DenyLocal` persists a local deny set; `DeleteHeldLocal` removes only holding and preserves history: [denied.go:47](/home/parallels/go/src/github.com/lainio/ic/internal/policy/denied.go:47), [delete_held.go:20](/home/parallels/go/src/github.com/lainio/ic/internal/pw/delete_held.go:20). | **Partial / Adapt.** Full V19 Delete trust/cache/view cleanup is absent. No recorded-trust/effective-trust pair was found in this established-PW path; it cannot yet implement V4’s recorded-true trust case. |
| Local atomicity and reopen | `Vault.Update` commits all namespaces only on success: [tx.go:38](/home/parallels/go/src/github.com/lainio/ic/storage/tx.go:38). `nodevault.Open` reopens existing state and reserves usage: [vault.go:84](/home/parallels/go/src/github.com/lainio/ic/internal/nodevault/vault.go:84). | **Present / Keep.** Suitable local commit boundary. Wallet and Node commits must remain separate; network I/O stays outside transactions. |
| Snapshot/export/import and independent protection | No PW capture/import/restore API found. [Snapshot design:3](/home/parallels/go/src/github.com/lainio/ic/docs/architecture/managed-storage-snapshot-design.md:3) says implementation is paused. [nodevault/vault.go:30](/home/parallels/go/src/github.com/lainio/ic/internal/nodevault/vault.go:30) excludes copies/restores and rollback-resistant accounting. | **Absent / Adapt with a bounded capture.** Reopening or copying a Node database is neither independent protection nor safe authority restoration. |
| Identity signing custody | `nodeidentity.record` stores public key and wrapped handle; `Open` reconstructs and checks the public key using a supplied wrapping key: [identity.go:24](/home/parallels/go/src/github.com/lainio/ic/internal/nodeidentity/identity.go:24), [identity.go:58](/home/parallels/go/src/github.com/lainio/ic/internal/nodeidentity/identity.go:58). Unlock file must be outside the Node directory: [files.go:62](/home/parallels/go/src/github.com/lainio/ic/internal/nodeidentity/files.go:62). | **Partial / Keep.** The wrapped handle plus unlock key are usable recovery inputs if both survive. The unlock key alone cannot recover a lost identity record. Separate paths do not prove separate failure domains. |
| PW, storage, wallet and service keys | PW operations use the installed identity/device signer; no separate PW secret was found in this path. Storage uses externally supplied `VaultID`, `KeyID`, secret and lease: [keyprovider.go:5](/home/parallels/go/src/github.com/lainio/ic/storage/keyprovider.go:5). `nodevault` reserves 4096 encryptions per opening against a persisted limit: [provider.go:16](/home/parallels/go/src/github.com/lainio/ic/internal/nodevault/provider.go:16). | **Partial / Unknown custody.** IDs are not secrets or authority. A fresh destination should use fresh storage keys/accounting. No designated recovery-wallet key provider or onion activation-material record is connected to this PW path. |
| Owner versus recovery-wallet authorization | Operational owner credentials are fresh bearer tokens, separate from signer/storage keys. [auth.go:16](/home/parallels/go/src/github.com/lainio/ic/internal/ownerapi/auth.go:16), [credentials.go:188](/home/parallels/go/src/github.com/lainio/ic/internal/ownerapi/credentials.go:188). | **Partial / Adapt.** Existing owner access does not establish V4’s designated surviving wallet, its independent confirmation, or recovery authorization. |
| Restore, reauthorize and activate separately | No corresponding Go recovery operations found. V4 separates them at [IntroTreePWRecoveryV4.tla:194](/home/parallels/go/src/github.com/optechlab/intro-tree/IntroTreePWRecoveryV4.tla:194). | **Absent / Defer after capture and authority decisions.** Restore must clear effective holding/trust, service activity and sessions. Reauthorization restores precisely recorded trust; activation grants no PW permission. |
| Fresh use and message admission | `SaveFirstUseV2` / `BobFirstUseV2` / `ReceiveFirstUseV2` separately establish local session observations: [first_use_v2.go:32](/home/parallels/go/src/github.com/lainio/ic/internal/pw/first_use_v2.go:32). Messages require authenticated historical first use plus current local guards: [message_history_v2.go:19](/home/parallels/go/src/github.com/lainio/ic/internal/pw/message_history_v2.go:19), [message_incoming_v2.go:87](/home/parallels/go/src/github.com/lainio/ic/internal/pw/message_incoming_v2.go:87). | **Present for existing use / Adapt for recovery.** Copying Ready/useSeen would preserve an admission prerequisite. Restore must not install those old observations as current operational state. |
| Demo and future Tor transport boundary | Owner service invokes v2 acceptance under its mutation lock: [ownerapi/establishment.go:58](/home/parallels/go/src/github.com/lainio/ic/internal/ownerapi/establishment.go:58). Saved-message preparation and sending are separate: [message_send_v2.go:21](/home/parallels/go/src/github.com/lainio/ic/internal/pw/message_send_v2.go:21). Contacts and message URLs currently require numeric HTTP loopback: [establishment_wire.go:214](/home/parallels/go/src/github.com/lainio/ic/internal/pw/establishment_wire.go:214), [message_client.go:82](/home/parallels/go/src/github.com/lainio/ic/internal/pw/internal/messagehttp/message_client.go:82). | **Present seam / Defer Tor adaptation.** Later work must address descriptor validation, listener configuration and transport together. A proxy alone cannot make current signed contacts onion contacts. |

Historical authority requires class-specific treatment:

- **Invitations:** Bob’s Consumed row is required historical evidence. Preserve its consumed meaning; never restore Active eligibility. An unrelated active invitation is outside the proposed capture. V4’s `Closed` token is not a valid replacement for Go invitation states.
- **Device authorization:** [BootstrapLocal](/home/parallels/go/src/github.com/lainio/ic/internal/device/local.go:41) stores authorization separately from a fresh signer-usability probe. Copying that authorization into a replacement would be an authority decision; identity-key availability alone does not justify it.
- **Recovery grants:** V19’s [RestoreSafeRecoverySnapshot](/home/parallels/go/src/github.com/optechlab/intro-tree/models/active/IntroTreeV19.tla:735) restores received claims only, leaving verified and issued grants unchanged. No concrete Go grant-consumption recovery mapping was found.
- **Owner bearer tokens, Ready/useSeen and service activation keys:** none should become restored permission merely because their bytes survived. Retired own activation material must be excluded; the inspected Go path has no retirement/material-generation implementation yet.

Current demo commands, recorded from [pw_demo.py:1195](/home/parallels/go/src/github.com/lainio/ic/scripts/pw_demo.py:1195), are `python3 scripts/pw_demo.py up --chat-ready`, `python3 scripts/pw_demo.py status --run-id RUN_ID`, and `python3 scripts/pw_demo.py list`. The runner launches `tdc node serve` with separate identity unlock/storage-key files and owner/peer listeners. Status reports historical receipts, explicitly not current readiness or permission. These commands were **not executed**. The December 10 Tor PoC is treated only as the supplied portable-service-activation result; its source was not inspected or reused.

**Reusable tests.** These existing tests provide useful fixtures and assertions, not live passing results:

| Existing test | Evidence / reuse |
|---|---|
| `TestBobAcceptV2IndependentContactCommit` | [bob_accept_v2_test.go:29](/home/parallels/go/src/github.com/lainio/ic/internal/pw/bob_accept_v2_test.go:29): exact signed history, consumed invitation, independent commit. |
| `TestReceiveAcceptanceV2IndependentContacts` | [requester_accept_v2_test.go:28](/home/parallels/go/src/github.com/lainio/ic/internal/pw/requester_accept_v2_test.go:28): full establishment path, equal accepted bytes, contact orientation and reopen. |
| `TestContactV2CorruptionNeverBecomesAbsenceOrDeletion` | [contact_history_v2_test.go:93](/home/parallels/go/src/github.com/lainio/ic/internal/pw/contact_history_v2_test.go:93): corrupted signatures, bindings, roles and companion records fail closed. |
| `TestReceiveAcceptanceV2AtomicRollback` | [requester_accept_atomic_v2_test.go:156](/home/parallels/go/src/github.com/lainio/ic/internal/pw/requester_accept_atomic_v2_test.go:156): partial write/sealing failures leave no partial acceptance. |
| `TestReceiveAcceptanceV2DuplicateCannotRestoreDelete` | [requester_accept_atomic_v2_test.go:282](/home/parallels/go/src/github.com/lainio/ic/internal/pw/requester_accept_atomic_v2_test.go:282): retained acceptance cannot recreate holding. |
| `TestStoreAcrossProcesses`, `TestReservationSurvivesProcessExit` | [process_test.go:30](/home/parallels/go/src/github.com/lainio/ic/internal/nodevault/process_test.go:30): durable local storage/accounting, not independent recovery. |
| `TestCreateReopenAcceptance`, `TestRejectedRecords` | [identity_test.go:29](/home/parallels/go/src/github.com/lainio/ic/internal/nodeidentity/identity_test.go:29): usable reconstructed identity handle and invalid-material refusal. |
| `ExampleVault` | [example_test.go:16](/home/parallels/go/src/github.com/lainio/ic/storage/example_test.go:16): existing encrypted namespace/reopen API. |

Focused commands for a later authorized coding task, from the Go root:

~~~sh
go test -mod=readonly ./internal/pw -count=1 -run '^(TestBobAcceptV2IndependentContactCommit|TestReceiveAcceptanceV2IndependentContacts|TestContactV2CorruptionNeverBecomesAbsenceOrDeletion|TestReceiveAcceptanceV2AtomicRollback|TestReceiveAcceptanceV2DuplicateCannotRestoreDelete)$'
go test -mod=readonly ./internal/nodevault -count=1 -run '^(TestStoreAcrossProcesses|TestReservationSurvivesProcessExit)$'
go test -mod=readonly ./internal/nodeidentity -count=1 -run '^(TestCreateReopenAcceptance|TestRejectedRecords)$'
go test -mod=readonly ./storage -count=1 -run '^ExampleVault$'
~~~

[Makefile](/home/parallels/go/src/github.com/lainio/ic/Makefile:24) supplies `build`, `cli`, `test`, `test_fast`, `test_pwr`, storage/race targets and `lint`. A coding task must run the applicable checks, including the instructed before/after lint. **No tests, builds, lint, model checks or services ran here.**

**One next coding task: `CaptureEstablishedPWHistoryV2` — retain a non-authorizing history candidate.**

Proposed allowed files: new `internal/pw/recovery_capture_v2.go` and `internal/pw/recovery_capture_v2_test.go` only. Reuse existing history validation, canonical records, namespace transactions and test fixtures. No storage-engine, wallet-framework, transport, dependency or specification changes.

The operation would read one committed v2 establishment under independently pinned Root/local identity and explicit role, validate its exact history, and retain owned copies of the accepted record plus required role evidence in a dedicated archival namespace of a separately provisioned, independently keyed Vault. Bob’s consumed invitation stays consumed historical evidence; Alice’s saved attempt must match exactly. Source inspection and destination commit are sequential local transactions, never a cross-store transaction.

The output must be labelled **history captured, recovery point unconfirmed**. It must not populate operational holding, first-use, device, invitation-issuance or service state. This deliberately does not claim that public evidence alone is a complete V4 baseline.

Acceptance checks for this capture increment:

1. Establish through the existing v2 path; capture each role in focused subtests. After closing/making the source unavailable, reopen only the independent destination and authenticate byte-identical original request/result and contact orientation.
2. Refuse pending-only, missing, noncanonical, incorrectly signed, wrong-role or mismatched material. A failed destination transaction leaves no published candidate; an exact duplicate remains unchanged and a conflicting candidate is refused.
3. Source and peer records remain unchanged. No operational authority records, signing operation, network call or listener activation result from capture.

Governing semantics are invitation `BobAccept` / `ReceiveAcceptance`, immutable contact/origin evidence, V4 `OriginBindingImmutable`, `LocalFrames`, and the no-authority-resurrection boundary. **V4 initializes the independently retained baseline at point 0; it does not model initial capture or point-0 confirmation.** This task supplies part of that initialization prerequisite. It is not `TransferPart`, point-1 `ConfirmProtectedPoint`, or a claimed V19 snapshot refinement.

Relevant historical evidence is the combined checker’s point-0 restore despite already transferred but unconfirmed successor parts, and the documented mutations detecting incomplete confirmation, restored holding and restored Live authority: [combined prefix](/home/parallels/go/src/github.com/optechlab/intro-tree/MCIntroTreePWRecoveryV4_CombinedRecovery.tla:127), [break evidence](/home/parallels/go/src/github.com/optechlab/intro-tree/docs/architecture/IntroTreePWRecoveryV1.md:1060). The combined retirement mutation detects unsafe activation eligibility: [combined report](/home/parallels/go/src/github.com/optechlab/intro-tree/docs/architecture/IntroTreePWRecoveryV4_CombinedRecovery.md:123). These are documented historical results, not checks rerun here.

Stop this coding increment if it requires a generic backup format, copying `nodevault` files/accounting, treating a Vault pointer as wallet authentication, promoting historical material, or expanding into policy/trust/key recovery. Return the concrete decision rather than filling the gap implicitly.

The **first subsequent restore acceptance** should establish through the same APIs, retain an explicitly confirmed fixed point and usable identity/service material under independent custody, make the original Node store unavailable, and restore into a fresh independently keyed destination. Assert the same PW binding and exact original evidence, preserved recorded history/policy, absent holding and effective trust, empty usable contacts and Ready/useSeen, and no service/network activation. Wrong authenticated wallet and incomplete/mismatched material must leave no partial authority-bearing state. Retained consumed invitations must not become issuable/redeemable authority; grants/device credentials require their own mappings. Replaying historical use material must not enable messaging. This restore test is a later task, not part of the capture test matrix.

**Decisions and deferred obligations.** No inaccessible repository, denied command, missing required reference, unexpected model hash or genuine semantic conflict blocked this inspection. The proposed capture needs explicit coding authorization and an agreed independent destination/custody boundary; it does not require accepting the entire draft contract. Calling its output a confirmed recovery point would additionally require decisions on designated-wallet authentication, complete retained inputs, usable key references and explicit confirmation.

Later release work remains: inactive restore; separate local PW reauthorization and service activation; recorded versus effective trust; retired-material exclusion; authority handling by class; fresh recovery sessions and retry identity; automatic preservation and replenishment; and production custody/accounting. V4 fixes baseline policy to Allow and journals renewal. It does **not** establish preservation of later Deny/Delete/trust changes or changes beyond the confirmed point. Those obligations remain open, as do full V19 lifecycle composition and peer-controlled permission.

SHA-256 identities below were computed from the live files. All inputs were clean; there were no dirty semantic inputs. Paths are relative to the indicated repository root.

~~~text
SPEC_REPO
67d5ea8afb5d3189c52ec148e57cee6872ed223f688850b0c787e5ba55c362e0  docs/IntroTree_Model_Index.md
e6ba57db85582eda8b75c79c2169218ffb1329bf50ca491935e494bab69cd95b  docs/contracts/IntroTree_StateSemantics_Contract.md
c8410897e23d42b6b641a2b5d395dd2079f74d97bd3c86411f0439476b20b7ab  docs/contracts/IntroTree_Implementation_Action_Map.md
2dd12a08e53e601169bd2bd648541b17d6e354af009bd19158daf76959f59e88  docs/contracts/IntroTree_Conformance_Test_Map.md
29e8e2c2d5b577e40d24f91da82fbd1338a721f10e73d3c683b322835d716d73  docs/contracts/IntroTree_PW_Recovery_Contract.md
b34af9702312291853436eabd5ad9d3b8481ed025bd6fd2e7f1d67844beb72d2  docs/architecture/IntroTreePWRecoveryV4_CombinedRecovery.md
0197adfd28931257873e2e12e4a6c4d317ce28c413cdc08401ec33c95a473341  IntroTreePWRecoveryV4.tla
6b18eea7e55a77ebcf89669e5721ada8e9592920a2c8b33bc11eb6ad4738a693  MCIntroTreePWRecoveryV4_CombinedRecovery.tla
b4f567bd47e5e4aa20bdc29db453bc89b897a75d16d4ebfb53de79b0948a4bb3  MCIntroTreePWRecoveryV4_CombinedRecovery.cfg
a9ff48351dc814e320870bf6c90f29f86b940b14acb02c4dfdcf87c8684a389e  MCIntroTreePWRecoveryV4_PeerRefreshRetryWitness.cfg
97c9cd1fab91a1a58741f90487953c098727f035d4a3b4c3db02c1a58fef33c9  MCIntroTreePWRecoveryV4_OwnMaterialRetryWitness.cfg
88f3cd4b2e8253c102fc2e7689ca8950a544d8967dfa7adc51f1759070b02c56  models/active/IntroTreeV19.tla
c35674aea592a49e1295c90da55bd5e629aa3e1c499720b000b6314d44a863fa  models/active/MCIntroTreeV19_RecoverySnapshotRestore.tla
3b8b2d0573961799912d577b237079959d34aaa6ff13f97040bd559de1ef64a0  models/active/MCIntroTreeV19_RecoverySnapshotRestore.cfg
94e5f84f4aaebc3526ec7356832e2a8d9b0178eef2fcd9a8e9921a5dddc91ab8  IntroTreePWInvitationV1.tla
42e70db37d8e007d76c3b59e2c1e1d9d596a67bdb3def98d274170b235d1d3ea  IntroTreePWMessageV1.tla
b0d18874194ebdf993a332ee850e36290dda1a42c136ae0d813e76834d06fbdf  docs/architecture/IntroTreePWInvitationV1.md
aeac457cf63ffaa8c370efbc662fdb38b027f51661b9e9ac3f7a15a7d7957b42  docs/architecture/IntroTreePWRecoveryV1.md
3fde8bed284fc3025b5c11a4d70991c994bc01084133fba56ac7af165dca0457  AGENTS.md

GO_REPO
c948facdb6d957ed74908aad1cf719375ad9ab6f75445423e4bd2528e797cd77  AGENTS.md
2ff3b771440fe7be7350caa56893684608c100aca5ca07ca2f312f24f8114652  internal/core/AGENTS.md
8c408cf91d247b1a8b386da6ad34f27e2b152f7806d81746004a7a91e685187d  storage/AGENTS.md
41e8111f2d84d200fe8c4a2a8fa996f3d124eea9eeaded6dd95d928fff4b2f1a  docs/implementation/Current_Go_Implementation_Reality.md
0e47617ce4ccf3741aefabe5bf080a75b0f4a58fb44390bd241697ec9812519c  docs/architecture/managed-storage-snapshot-design.md
37546301c6636e050613566183bc2a3a0a3f998137c740e9a7a58828ca0db690  docs/architecture/managed-storage-current-system.md
~~~

Inspection elapsed **4 minutes 31 seconds**, from 14:56:47 to the final baseline recheck at 15:01:18 UTC. **Completed within budget:** zero repository changes, zero test/build/model-check/service-start commands, no network experiments, and no HEAD or working-tree drift.
