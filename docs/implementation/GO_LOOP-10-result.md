# GO_LOOP-10 — Protected local permission baseline

Status: `completed` — implementation, explicit real offline C Tor, required
tests/lint and scope/style audit passed. Owner review and commit remain with
the owner. Work started at 2026-12-12 18:02:07 UTC; the 30-minute deadline is
18:32:07 UTC. Final audit time and elapsed time appear below.

The independent Wallet can now explicitly confirm a separate point-0
**historical Allow** assertion for its exact already-confirmed four-archive
baseline. The profile is restricted to **no recorded trust**. It neither
represents unknown trust as false nor implements general trust preservation.
It supplies a prerequisite for subsequent designated-Wallet reauthorization;
it creates no holding, restored policy, effective trust or permission to
communicate. Existing confirmation, restore and standby APIs retain their
previous meanings.

**Frozen inputs and preflight.**

| Input | Observed value |
|---|---|
| Go physical root | `/home/parallels/go/src/github.com/lainio/ic` |
| Go branch / HEAD | `tla-spec-based-refactoring-v1` / `950e6adf2189304b004a71a1ffb148a4073c16d6` |
| Spec physical root | `/home/parallels/go/src/github.com/optechlab/intro-tree` |
| Spec branch / HEAD | `pw-protocol-modelling` / `c58ff518b77302400749346e270edde250b9a0a3` |
| Native C Tor | `0.4.9.11`, Linux, Libevent 2.1.12-stable, OpenSSL 3.0.13 |
| Toolchain | Go `1.27.1 linux/arm64`, existing dependencies and installed golines |
| Disk | Approximately 12 GiB available initially and at the final audit |

Both repositories were initially clean, including untracked paths. Applicable
Go instructions, implementation reality, GO_LOOP-09/08/07 and relevant 01
findings were read. Read the live model index, required state/action/test
contracts, specified draft recovery-contract sections, V4 operators and
product handoff D18–D22/§7.3. Focused reads supplied relevant sections after
some large initial outputs were truncated. Reviewed owner style commit
`6e708e2`; preserved the existing regular-empty-torrc harness fix.

All 25 inherited GO_LOOP-01 input hashes matched, using the explicitly
supplied current Go AGENTS hash. The current Makefile, baseline domain file,
Tor harness, prior reports and dependencies matched HEAD. Both the local
integration branch and cached remote integration reference still point to the
frozen Go HEAD; neither was changed or queried remotely. No relevant drift,
missing reference, overlapping work or semantic conflict was found.

~~~text
Go AGENTS.md
19aafaf54bbbad84b25ae088cdcc70a3ca0e16f0658efb881712d190acade7f3
IntroTreePWRecoveryV4.tla
0197adfd28931257873e2e12e4a6c4d317ce28c413cdc08401ec33c95a473341
Makefile
9895fb0f9167dde5270a4d796086d7552fe70149fa25b91d4d2104f8a68099e9
wallet/baseline_point.go
751959d5b94ab554be18c4d475203961de68ebda649ce7da0bff45d3ff43da20
wallet/vaultstore/baseline_point.go (input, before allowed cleanup adjustment)
a7793d25721f1217f84ea4b8aadb2019b3de8c2e4db472fcdab2bebbd50c0de9
internal/pw/recovery_activation_material_v2_test.go
283a913400902ca8fb098eb5d398e0ff3c054dc670dc5f12944b5744f47b16ed
~~~

**Live permission/trust limitation.** `AllowLocal` only removes Deny
([denied.go:69](../../internal/policy/denied.go#L69)); `DeleteHeldLocal`
removes holding while retaining history and adds no policy tombstone
([delete_held.go:20](../../internal/pw/delete_held.go#L20)). The established
v2 path has no recorded/effective trust pair or trust-update implementation.
The history reader authenticates acceptance, role companion and holding
separately. Establishment and first use do not create trust. This was checked
against live code before implementation, not inferred from missing restored
policy. The fixed profile must be revisited if a trust representation is
introduced; it cannot silently expand to that case.

**APIs and exact representation.**

| Source | Responsibility |
|---|---|
| [Local assertion:24](../../internal/pw/recovery_permission_v2.go#L24) | Canonical version-1 payload: Root, local, exact peer, explicit original role, generation 0, accepted-record digest, companion digest, `Allow`, `no-recorded-trust/v1`. Signed wrapper is `[payload, signature]`. |
| [Source capture:51](../../internal/pw/recovery_permission_v2.go#L51) | Package-private `capturePermissionBaselineV2`; one original Node View under its owner mutation/signer/lifecycle mutex, then signing outside that View while still holding the mutex. Only tests compose it. |
| [Pure verifier:126](../../internal/pw/recovery_permission_v2.go#L126) | `PermissionBaselineVerifierV2.VerifyPermissionBaseline` authenticates the exact v2 history and companion, independently pinned identities/role, every assertion field, canonical bytes and local signature. No Node or peer lookup. |
| [Wallet configuration:100](../../wallet/permission_baseline.go#L100) | `BaselineRecovery.PermissionBaseline(verifier)` uses the existing configured baseline and requires its same store to implement the aggregate port. No second destination, caller-selected pins or validity flag. |
| [Confirm:113](../../wallet/permission_baseline.go#L113) | `ConfirmPermissionBaseline(ctx, assertion)` owns the exact input, requires the existing marker, reuses `checkMarker` and serialized `validate`, checks the assertion, then invokes exact publication. |
| [Readback:141](../../wallet/permission_baseline.go#L141) | `ReadConfirmedPermissionBaseline(ctx)` returns only non-secret profile, point, status, historical policy and trust-profile information. Occupied extension requires complete validation; it is not an authorized material release. |
| [Aggregate read:33](../../wallet/vaultstore/permission_baseline.go#L33) | One View reads all four archives, original marker and optional extension through the shared `readBaselineState`. Returned values are owned; partial failure values are cleared. |
| [Publication:78](../../wallet/vaultstore/permission_baseline.go#L78) | One final Update rereads and compares the complete exact destination, existing marker and optional extension; no verifiers, external callbacks or nested transactions. |
| [Decoder:125](../../wallet/vaultstore/permission_baseline.go#L125) | Bounded canonical version-1 extension decoding, sanitized diagnostics and fixed-size marker binding. |
| [Shared reader:91](../../wallet/vaultstore/baseline_point.go#L91) | Sole existing-file change: supported `err2.Err` failure cleanup plus explicit cleanup/rethrow of unexpected panics. Existing API, format and successful behavior are unchanged. |

The public profile identifier is
`pw-v2-baseline-allow-no-recorded-trust/v1`; status is
`confirmed-historical-permission-baseline`. Assertion size is bounded to
1024 bytes. Signing uses `key.HashTagged` with the new purpose
`pw-local-permission-baseline/v1`. Accepted identity reuses
`outgoingHistoryPurposeV2` over the complete exact accepted record, including
signatures. The exact role companion is separately hashed under
`pw-local-permission-companion/v1`. Canonical CBOR array fields separate the
two digests unambiguously; no first-use prerequisite is imported.

The dedicated encrypted Wallet namespace is `wallet-permission-baseline-v1`,
slot `point-0`. Its at-most-1184-byte envelope is
`[version=1, exactCanonicalBaseMarker, exactSignedAssertion]`. The nested base
marker retains its existing version/profile/point/binding fields. Its binding
already covers every archive and independent pin. No archive is duplicated,
no profile registry is introduced, and the original marker is never replaced
or promoted. No private binding or raw assertion is returned by status APIs.

**Capture and publication boundaries.** Capture calls `readLocalHistoryV2`
in the same View as `policy.IsDeniedInTx`. It requires authenticated accepted
v2 history, its exact role companion and actual holding. Policy checks validate
the entire sorted, bound deny-set, including entries other than the peer.
Missing/pending/legacy/unheld/corrupt history, Deny, malformed policy and wrong
pins/role/signer fail. Existing inactive-restore staging also explicitly
refuses capture. A restored Node's absent policy or retained acceptance is
insufficient. There are no Node/peer writes, bootstrap, policy changes or I/O
to a peer. Signature verification uses the independent local pin rather than
the signer's self-reported public key.

The signature authenticates the local declaration. Trusted original capture
is the boundary for its truth; it cannot prove that a hostile Node reported
its state honestly. It describes the capture snapshot, not current consent or
the absence of a subsequent Deny/Delete. The owner mutex must be the same one
used by all mutations, signer changes and close. Production wiring and an
owner-facing endpoint are deliberately absent.

Confirmation reads one owned aggregate. Outside storage, it checks the exact
original marker, authenticated history, identity unwrap, signed contact pair,
own-key Match and the permission assertion. It reuses `BaselineRecovery`'s
component-local serialization for borrowed identity/contact/activation
verifiers. The added assertion verifier is pure and stateless. The concrete
aggregate adapter uses the same independent Wallet Vault for every read/write.
Trusted composition of that adapter and the real verifiers remains required.

The final Update compares every candidate byte and the marker at the actual
destination. An empty extension slot accepts the exact validated pair. Exact
repeat aborts before Put and maps to no-write success. A different valid
signature is different evidence and is refused, as are corrupt occupied slots.
Cancellation is checked before work, inside the Update, before publication and
after sealing immediately before callback success (commit admission). Failed
commit or pre-admission cancellation rolls back; spent seals are not refunded.

Readback never repairs. An absent permission slot reports this profile
unconfirmed, even with a valid old marker. An occupied extension with missing,
corrupt, mismatched or unverifiable base/evidence returns zero/false/error.
The existing four-archive reader ignores this separate extension and retains
its original semantics. Future permission-aware release must authorize the
designated Wallet and consume the exact base and extension together; that
consumer and `ReauthorizePW` are not implemented here.

**Observed evidence.**

| Tests / source | Evidence |
|---|---|
| [Both roles:63](../../internal/pw/recovery_permission_v2_test.go#L63) | Real v2 establishment and both local commits, actual held/non-denied capture, real signatures and identity unwrap. Explicit `activationProbe` supplies orchestration only. Source/peer files and accounting stay unchanged; old Wallet archives/marker stay exact; only one extension encryption is spent. Old marker alone is unconfirmed for permission. Exact retry is unchanged; another authentic signature conflicts. |
| [Source refusals:140](../../internal/pw/recovery_permission_v2_test.go#L140) | Both roles reject Deny, Delete/unheld, malformed other deny-set entry, corrupt history/companion, wrong pins/role/signer, signer error, real inactive restored source, empty, pending and valid legacy history. Sensitive signer diagnostics are excluded. |
| [Evidence refusals:253](../../internal/pw/recovery_permission_v2_test.go#L253) | Canonicality, size, version, generation, policy/profile, identities, peer, role, digests, wrong purpose/key and malformed signatures. Independently valid different accepted history and a valid different target companion cannot inherit the assertion. Missing/corrupt base archives or marker refuse direct Wallet confirmation. |
| [Concurrent / later Deny:381](../../internal/pw/recovery_permission_v2_test.go#L381) | Eight concurrent confirmations spend one seal. A separate disposable fixture subsequently Denies locally: the old historical Allow remains unchanged and recapture refuses. The later Deny is explicitly unprotected. |
| [Owner boundary:427](../../internal/pw/recovery_permission_v2_test.go#L427) | Signer observes the owner lock held, while a no-write source Update can enter because the View has ended. Unexpected signer panic propagates and releases the lock. Cancellation during signing returns no assertion. |
| [Readback:476](../../internal/pw/recovery_permission_v2_test.go#L476) | Reopen with missing/corrupt/mismatched extension, missing/changed base or archive, wrong pins/role and unavailable identity/Match; absence and occupied-error cases stay distinct and unchanged. |
| [Destination recheck:591](../../internal/pw/recovery_permission_v2_test.go#L591) | Exact aggregate change, removed marker, another destination and cancellation immediately before final publication all refuse without a permission record. |
| [Wallet domain:83](../../wallet/permission_baseline_test.go#L83) | Full validation on confirmation/read, fixed independent verifier inputs, storage error and partial-private-value cleanup, sanitized verifier error, explicit unexpected-panic propagation and configuration refusal. Doubles make no authenticity claim. |
| [Store publication:35](../../wallet/vaultstore/permission_baseline_test.go#L35) | Concurrent exact publish; no-write retry at zero allowance; different evidence conflict; exact archives, marker and extension survive reopen with original accounting. |
| [Store rollback:134](../../wallet/vaultstore/permission_baseline_test.go#L134) | Exhausted seal, actual bbolt commit WriteAt failure, cancellation before work and after sealing, changed candidate/marker. After reopen, no extension or partial namespace exists; previous base remains exact; failed commit/post-seal cancellation retain the one spent seal. |
| [Store corruption/encoding:211](../../wallet/vaultstore/permission_baseline_test.go#L211) | Every occupied archival/marker/extension slot fails corrupt read/publication after reopen. Bounded canonical decoder rejects altered fields and excludes synthetic private diagnostics. |
| [Real loss:704](../../internal/pw/recovery_permission_v2_test.go#L704) | `TestPermissionBaselineRealTorV2` confirms both profiles before loss, deletes original stores/identities and discards source signer/capture copies/generator, then reopens only Wallet and revalidates using fresh isolated offline C Tor. Only public historical status is compared. No restored operational authority or Node/peer lookup. |

The real test reuses `newBaselineFixture`, `startOfflineTor`, Tor stop and
Wallet reopen helpers. The new pre-loss composition helper follows GO_LOOP-07's
loss sequence because its original builder has no pre-loss extension hook;
no prior fixture or harness was edited. Only the Wallet database, original
independent provider/accounting, public pins and independently retained wrapping
key cross the loss boundary as inputs. No spare assertion, private token,
wrapped-record copy or original signer supplies readback. Removing the fresh
verifier makes readback fail without altering storage.

Tor runs with `DisableNetwork=1`, `SocksPort=0`, `ORPort=0`, `DirPort=0` and
the existing private local control socket/cookie harness. Matching creates
only temporary offline local service objects; existing deletion and owning
connection checks remove them. All children are stopped/reaped and their
private test directories removed. No Tor process remained at final audit.

**Commands and results.** All Go commands used `GOPROXY=off`, `GOSUMDB=off`,
`GOTOOLCHAIN=local`, `GOFLAGS=-mod=readonly`. No dependencies were fetched.
Independent suites overlapped. Durations below are observed Go package/test
durations, not additive command wall times; asynchronous command wall time was
not separately measured. Total task elapsed time is recorded below.

| Command | Exit / observed result |
|---|---|
| Pre-edit `make lint` | 0; zero issues; tool call 0.465 s |
| Existing `TestBaselinePointEvidenceV2` after implementation | 0; PW 0.105 s |
| Focused `go test -mod=readonly -count=1 ./wallet/... ./internal/pw -run '^TestPermissionBaseline'` | Final 0; Wallet 0.006 s, adapter 0.103 s, PW 1.894 s |
| `go test -mod=readonly ./internal/pw ./wallet/... -list '^(TestPermissionBaseline\|TestStandbyActivationRealTorV2\|TestRestoreBaselineRealTorV2\|TestBaselinePointRealTorV2\|TestRecoveryActivationMaterialRealTorV2)'` | 0; all eight new PW tests, three domain tests, four adapter tests and requested real-Tor regressions listed |
| `INTRO_TREE_REAL_TOR=1 go test -mod=readonly -count=1 -v ./internal/pw -run '^(TestPermissionBaselineRealTorV2\|TestStandbyActivationRealTorV2\|TestRestoreBaselineRealTorV2\|TestBaselinePointRealTorV2\|TestRecoveryActivationMaterialRealTorV2)$'` | 0; all five explicitly ran. New permission 0.53 s; material 0.58 s, baseline 1.14 s, restore 0.57 s, standby 0.81 s; PW 3.645 s |
| `make test_wallet TEST_ARGS='-mod=readonly -count=1'` | 0; Wallet 0.021 s, adapter 0.559 s |
| `go test -mod=readonly -count=1 ./internal/pw/... ./internal/torcontrol/...` | 0; PW 168.590 s, messagehttp 0.032 s, torcontrol 2.055 s |
| `go test -mod=readonly -race -count=1 ./wallet/...` | 0; Wallet 1.174 s, adapter 2.311 s; no race report |
| `go test -mod=readonly -race -count=1 ./internal/pw -run '^(TestPermissionBaseline\|TestStandbyActivation\|TestRestoreBaseline\|TestBaselinePoint\|TestReconstructHistory)'` | 0; PW 22.418 s; no race report |
| `go test -mod=readonly -count=1 ./...` | 0; all packages passed; PW 167.342 s, storage 8.402 s |
| Final `make lint` | 0; zero issues; repeated after final semantic wrapping |
| `git --no-optional-locks diff --check` | 0; explicit whitespace/EOF checks also cover untracked files |

Development failures were corrected, with subsequent commands explicitly
reported: initial test compilation had four fixture/import errors; source
fault tests used a child-only helper for root records; one file-equality check
incorrectly included normal reopen bookkeeping; intermediate lint rejected
three blank identifiers. The initial focused commands exited 1 in those
cases and intermediate make lint exited 2. No production guard was relaxed.
Final lint emitted nonfatal optional analysis-cache persistence warnings on
the read-only cache, as recorded previously in GO_LOOP-08. No cache relocation,
escalation, sandbox workaround or hidden retry was used.

**Style and scope audit.** Ordinary propagation uses `try.To*`; localized
sanitization and unchanged-sentinel translation use complete `try.Out*`
chains. Adopting functions and transaction callbacks have scoped recovery.
Assertions use specific forms, with boolean comparisons for evidence/private
bindings so values cannot enter diagnostics. Failure-only partial aggregate
cleanup uses `Handle`/`err2.Err`; panic handlers clean and explicitly rethrow.
Unconditional defers release mutexes and clear owned private buffers on errors,
success and unexpected panics. Workers report failures to the test goroutine
through `Catch`, explicitly rethrowing unexpected panics.

Explicit branches represent roles, expected absence, occupied-slot decisions
or test faults. Raw error capture before installing a cleanup defer preserves
partial port results. Test recovery deliberately verifies panic propagation.
The Linux-only disposable descriptor fault mirrors the existing policy test;
it changes no production portability or storage engine. No significant err2
style exception, new dependency or assertion wrapper was introduced. Only
touched files were formatted; all new Go files are at most 85 columns with
four-column tab expansion. No raw assertion, binding, credential, key or
private diagnostic appears in this report or new logging.

Changed paths, all within the allowed budget:

~~~text
internal/pw/recovery_permission_v2.go
internal/pw/recovery_permission_v2_test.go
wallet/permission_baseline.go
wallet/permission_baseline_test.go
wallet/vaultstore/permission_baseline.go
wallet/vaultstore/permission_baseline_test.go
wallet/vaultstore/baseline_point.go
docs/implementation/GO_LOOP-10-result.md
~~~

**Semantic mapping and remaining obligations.** V4 `Init` L95 and baseline
policy Allow provide the bounded point-0 context. This extension supplies one
missing initialization prerequisite; it is not point 1, `ConfirmProtectedPoint`,
renewal, journaling or a refinement of all V4/V19 policy actions. V4
`Permits` L104, `Restore` L194 and `ReauthorizePW` L203 remain distinct.
`OriginBindingImmutable` L335, `NoAuthorityResurrection` L342 and
`LocalFrames` L394 constrain the exact evidence and Wallet-only publication.
Product D18–D22/§7.3 retain separate historical state, local authorization
and fresh authenticated communication. D01–D05 remain intact: portable Wallet
domain, independent protection, Node operational ownership, Wallet protected
state ownership and transport independence. The specification remains read-only;
no contract edit or TLA+ run occurred.

Contract L147–152 remains an open obligation: later policy/trust changes must
be protected and changes beyond the point disclosed. **A subsequent original
Deny/Delete may be lost.** This profile does not advertise current or
release-complete policy protection. It preserves no general recorded-trust
value, synthesizes no trust and reactivates none. Explicit designated-Wallet
authorization, exact permission-aware release, holding installation and
`ReauthorizePW` remain for the next increment. Fresh use, production custody,
authority handling by class, journaling, renewal/replenishment, rollback
resistance and release-level protection remain separate obligations.

The tests use disposable local stores in one Go process. Reopen uses the same
independent provider/accounting; it does not prove a separate Wallet process,
physical failure domains, durable external accounting, power-loss behavior,
exclusive key custody or secure heap/disk erasure. Clearing is best effort.
Trusted capture/composition assumptions are not hostile-Node truth proofs.

No external network, live onion publication, Docker, model check, dependency
fetch, production endpoint, Git write, remote operation or sub-agent delegation
occurred. Existing local regression transports were permitted. Makefile,
AGENTS, owner changes, prior reports, operational guards, policy/trust/device
code, restore/standby lifecycle and all four archive/marker formats are intact.

Final audit at 2026-12-12 18:20:43 UTC: **18 minutes 36 seconds** elapsed.
Both physical roots, branches and HEADs match the frozen inputs; all 25
inherited hashes match. The specification remains clean. Go has exactly the
eight allowed changed paths (one tracked change and seven new files), with
no staged changes. Integration refs and preserved owner inputs are unchanged.
Formatting, whitespace/EOF checks including untracked files, report links and
`git diff --check` pass. No Tor process or Tor test directory remains. This
report was finalized immediately afterward, within the budget. The owner
reviews and commits.
