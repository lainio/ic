# GO_LOOP-11 — Explicit local PW reauthorization

Status: `completed` — implementation, explicit real offline C Tor, required
tests/lint, style/scope audit and report passed. Work started 2026-12-13 at
08:39:12 UTC; the 30-minute deadline is 09:09:12 UTC.
Owner review and commit remain with the owner.

This increment connects confirmed point-0 historical Allow to inactive restore
and a separate explicit designated-Wallet reauthorization. Both local roles
are tested. The profile remains restricted to **no recorded trust**. Restoring
historical Allow creates no holding; reauthorization creates only the original
v2 holding plus a local Applied record. Neither operation grants fresh use,
message permission, device authority, effective trust or a running service.

**Frozen inputs and preflight.**

| Input | Observed value |
|---|---|
| Go physical root | `/home/parallels/go/src/github.com/lainio/ic` |
| Go branch / HEAD | `tla-spec-based-refactoring-v1` / `44a789078f6a32734cdfc27a067d9f4f10404c5b` |
| Spec physical root | `/home/parallels/go/src/github.com/optechlab/intro-tree` |
| Spec branch / HEAD | `pw-protocol-modelling` / `c58ff518b77302400749346e270edde250b9a0a3` |
| Native C Tor | `0.4.9.11`, Linux, Libevent 2.1.12-stable, OpenSSL 3.0.13 |
| Toolchain | Go `1.27.1 linux/arm64`, existing dependencies and installed golines |
| Initial disk | Approximately 12 GiB available |

Both trees were initially clean, including untracked paths. Applicable Go
instructions, implementation reality, GO_LOOP-10/09/08, relevant 07/01
reports, live model index and required state/action/conformance contracts were
read. Focused reads supplied relevant sections after large combined outputs
were truncated. Read draft recovery contract L63–68, L90–101, L127–134 and
L147–152, the requested V4 operators, and product handoff §7.3. Reviewed owner
style commit `6e708e2`. No required reference, relevant drift, overlapping work
or semantic conflict was found. Some guessed historical report/source names
were absent; file discovery resolved them without changing scope.

All 25 inherited GO_LOOP-01 input hashes matched, substituting only the supplied
current Go AGENTS hash. The current committed vaultstore cleanup was preserved;
its obsolete pre-10 hash was not used. Both the local integration branch and
cached `origin/tla-spec-based-refactoring` reference remained at the frozen Go
HEAD. Neither was modified or queried remotely. Pre-edit `make lint` exited 0
with zero issues.

~~~text
Go AGENTS.md
19aafaf54bbbad84b25ae088cdcc70a3ca0e16f0658efb881712d190acade7f3
IntroTreePWRecoveryV4.tla
0197adfd28931257873e2e12e4a6c4d317ce28c413cdc08401ec33c95a473341
Makefile
9895fb0f9167dde5270a4d796086d7552fe70149fa25b91d4d2104f8a68099e9
wallet/vaultstore/baseline_point.go (current committed cleanup)
b7f0dad0b6c684460c447037b25b5a795847b2c0fd9085007387065cf8e18694
internal/pw/recovery_activation_material_v2_test.go
283a913400902ca8fb098eb5d398e0ff3c054dc670dc5f12944b5744f47b16ed
~~~

**Actual APIs and boundaries.**

| Source | Responsibility |
|---|---|
| [Wallet configuration:30](../../wallet/permission_restore.go#L30) | `BaselineRestoreAccess.PermissionRestore(verifier)` derives a configured permission-aware access from the SAME baseline/source, pins, role and credential digest. Only trusted composition supplies the verifier. |
| [Authorized release:44](../../wallet/permission_restore.go#L44) | `PermissionRestoreAccess.ReleaseConfirmedPermission(ctx, credential)` returns owned `PermissionRestoreMaterial{Base, Assertion}` from one validated aggregate. The result exposes neither marker binding. |
| [Shared authorization:73](../../wallet/baseline_restore.go#L73) | Existing exact-length, SHA-256 and constant-time credential check is shared privately. Wrong credentials fail before Wallet read, independently of destination occupancy. Existing four-archive release semantics remain intact. |
| [Node configuration:46](../../internal/pw/recovery_reauthorize_v2.go#L46) | Package-private `newPermissionRecoveryV2` derives from `inactiveBaselineRestoreV2`; fixes destination, independent pins/role, shared owner mutex and concrete Wallet access with real `PermissionBaselineVerifierV2`. |
| [Inactive restore:58](../../internal/pw/recovery_reauthorize_v2.go#L58) | `permissionRecoveryV2.Restore(ctx, credential)` installs exact accepted history, companion, old staged material and Pending permission record in one Node Update. |
| [Reauthorize:96](../../internal/pw/recovery_reauthorize_v2.go#L96) | `permissionRecoveryV2.Reauthorize(ctx, credential)` holds the owner boundary from release through commit; final Update revalidates exact local evidence/current Deny and writes only holding plus Applied. |
| [Record reader:188](../../internal/pw/recovery_reauthorize_v2.go#L188) | Bounded canonical typed local lifecycle record, with expected absence distinct from malformed/wrong-kind occupied state. |
| [Pure validation:227](../../internal/pw/recovery_reauthorize_v2.go#L227) | Authenticates local assertion against independent pins, role, exact accepted history/companion, signed contacts and original staged-material digest. No external I/O or signer. |
| [Deletion:268](../../internal/pw/recovery_reauthorize_v2.go#L268) | Pending/Applied becomes Deleted atomically with holding removal; exact Deleted repeat aborts unchanged. |
| [Delete dispatch:58](../../internal/pw/delete_held.go#L58) | Narrow restored-profile v2 branch. Ordinary/non-permission behavior and return semantics remain intact. |
| [Shared encoding:177](../../internal/pw/recovery_restore_v2.go#L177) | Minimal extraction of unchanged inactive staging encoding with owned-buffer failure/panic cleanup. Existing format/key and freshness checks are reused. |
| [Standby compatibility:125](../../internal/pw/recovery_standby_v2.go#L125) | Allows a valid optional Pending extension beside the original staging row. Retains every original runtime guard and four-archive Wallet release. |

Release requires the exact existing base marker and permission extension,
validates the record, and reuses `PermissionBaseline.validate`: authenticated
history, identity unwrap, signed contact pair, own-key Match and signed
permission assertion. It transfers material from that SAME read. There is no
status-then-reread, fallback, repair, marker creation or Wallet write. Partial
error results are cleared; unexpected verifier panics are cleaned and rethrown.
Successful callers own and clear their buffers. Cancellation before handoff
fails. Existing baseline confirmation behavior is unchanged.

This retains GO_LOOP-08's development bearer capability, independently random
and provisioned before loss. It is not production Wallet authentication and
does not resist credential copying or compromised trusted composition. The
request cannot select another source, destination, verifier, pins or role.
The configured object selects this single PW; no peer approval/availability,
Node signer or active service is a reauthorization prerequisite.

**Local record and commit semantics.**

The original staging row remains `node-inactive-recovery-material-v1` /
`point-0`, byte-for-byte in its existing format. The only additional row is
`permission-0`, bounded to 1104 bytes, using the existing canonical wire codec:

~~~text
[version=1, exactSignedHistoricalAssertion, stagedMaterialDigest32,
 lifecycle="Pending" | "Applied" | "Deleted"]
~~~

The assertion retains the exact signed historical Allow and explicit
`no-recorded-trust/v1` profile. The 32-byte local digest uses
`key.HashTagged("pw-inactive-recovery-material/v1", canonicalStagingBytes)`.
It lets protective Wallet-independent Delete detect changed identity/contact/
token staging without unwrapping an identity or calling Tor. It is NOT a copy
of the private Wallet marker binding, a recovery credential or an external
anti-rollback mechanism. The record contains no wrapping/storage key or
accounting. A coordinated hostile replacement of local records is outside
this local integrity guard; reauthorization still compares all bytes with the
freshly authorized Wallet aggregate.

Restore performs all Wallet I/O, full verification and encoding before Update.
The same Update installs both history rows, original staging and Pending.
It spends four record encryptions, apart from fresh Vault provisioning.
Occupied, repeated and partial destinations refuse using the existing checks.
Freshness of arbitrary unknown child namespaces is not proved by the storage
API; the inherited known-namespace checks remain the bounded precondition.
No holding or operational record is installed.

Reauthorization rereads and authenticates history, companion, staged material
and permission inside ONE final Update. It requires Pending, authenticated
unheld v2 history and no old first-use/session/message or other operational
state. `policy.IsDeniedInTx` validates the entire local deny-set, including
unrelated entries. Any Deny blocks without being cleared. Positive consent
comes from the restored signed historical Allow plus this explicit authorized
request; missing Deny alone never supplies Allow. `AllowLocal` may remove a
later local Deny but grants no holding itself.

The final writes are the existing canonical version-2 `heldRecord`, using
`acceptedPayloadV2(saved.binding, saved.request).RequestDigest`, and Pending
-> Applied. This is the same original request binding used by acceptance;
no new establishment evidence, signatures or messages are generated. Exactly
two seals are spent. Applied refuses repeated reauthorization even if holding
has separately disappeared; it cannot repair/reapply the holding.

Delete authenticates the local permission/history/staging without Wallet,
signer, service or current eligibility. Pending or Applied -> Deleted and
holding removal share one Update. **For this new branch, true means local
deletion committed even when Pending was already unheld.** Deleted repeat
returns false without writes or encryption. Corrupt evidence fails closed.
The signed assertion, original history and cancellation record remain. Deny
is independent; removing it after Delete cannot restore Pending/Applied.
No generic policy tombstone, trust cleanup or complete V19 Delete is claimed.

All mutations/close must share the same owner mutex; protective Delete/Deny
retain their existing caller-held owner-boundary contract. Wallet verification
occurs outside Node transactions. Pure evidence validation and writes occur
inside the final local Update, with no Wallet/Tor/filesystem/signing I/O.
Cancellation is checked before work, on Update entry and after final sealing
immediately before commit admission. Rollback preserves prior records, never
refunds spent seals, and no success is reported before commit.

**Observed acceptance evidence.**

| Tests | Evidence |
|---|---|
| [Wallet exact release:33](../../wallet/permission_restore_test.go#L33) | Wrong/missing credential causes zero reads; one-read substitution probe changes source after reading and still returns exactly the validated aggregate. No publication occurs. |
| [Wallet failures:70](../../wallet/permission_restore_test.go#L70) | Missing/corrupt/mismatched marker/record, partial port errors, verifier error/panic, cancellation and invalid configuration. Owned identity/token/assertion buffers clear on failure; sensitive synthetic verifier diagnostics do not enter enabled tracing. |
| [Both roles:121](../../internal/pw/recovery_reauthorize_v2_test.go#L121) | Actual v2 establishment/confirmed permission; real history/identity/contact/permission checks with explicit activation orchestration probe. Reopen preserves exact Pending/history/material; separate service-free, signer-free reauthorization yields exact original holding/Applied. Wallet and both original Nodes remain unchanged. Applied cannot repair a missing holding; old four-archive restore remains inactive and cannot reauthorize. |
| [Deny/Delete:210](../../internal/pw/recovery_reauthorize_v2_test.go#L210) | Both roles, Pending and Applied deletion. Actual Deny blocks; Allow removes it without holding. Delete works while Wallet is closed and Deny exists. Reopen and subsequent Allow still cannot undo Deleted. Exact retries/acceptance replay cannot resurrect holding; original history remains exact. |
| [Rollback:396](../../internal/pw/recovery_reauthorize_v2_test.go#L396) | Both roles: seal failure after all three old restore writes but before permission Put; after holding Put before Applied; Delete seal failure in Pending and Applied. Full prior database bytes/state survive failure and reopen. Spent seals remain spent. Cancellation before work and after final seals rolls back. |
| [Concurrency:484](../../internal/pw/recovery_reauthorize_v2_test.go#L484) | Eight concurrent explicit requests yield one winner and exactly two seals. |
| [Source refusals:588](../../internal/pw/recovery_reauthorize_v2_test.go#L588) | Both roles, empty destination authorization/pins/role refusals; missing/corrupt every base archive, base marker and permission marker; reauthorization refuses the same source damage on valid Pending replacements and closed Wallet. |
| [Local refusals:713](../../internal/pw/recovery_reauthorize_v2_test.go#L713) | Missing/malformed/version/state/canonicality/size/assertion faults; another genuine signed assertion; altered identity/contacts/token, extra staging, history/companion, malformed unrelated deny-set entry, old use/message/device state. Recomputed local digest over different material still fails exact Wallet comparison. Corrupt staging also refuses Delete. |
| [Owner ordering:895](../../internal/pw/recovery_reauthorize_v2_test.go#L895) | A blocked Wallet activation verifier proves owner mutex held across release. Actual Deny/Delete execute in both forced orders against reauthorization. Deny-first blocks; reauthorization-first then Deny retains holding. Delete in either order ends Deleted/unheld. Worker errors return to the test goroutine; unexpected panics rethrow. |
| [Actual peer Wallet:1026](../../internal/pw/recovery_reauthorize_v2_test.go#L1026) | Peer from the SAME establishment has its own independently valid confirmed permission Wallet and credential. Its credential cannot authorize this source, and its valid material cannot satisfy this replacement's bindings, both before restore and on Pending. |
| [Standby compatibility:1112](../../internal/pw/recovery_reauthorize_v2_test.go#L1112) | Both roles accept valid Pending even with the Wallet permission extension removed; only original four-archive confirmation is needed to start. Applied, Deleted and corrupt extensions still refuse startup. Original no-extension tests remain unchanged. |
| [Real loss:519](../../internal/pw/recovery_reauthorize_v2_test.go#L519) | Required `TestReauthorizeBaselineRealTorV2`: independent credential before loss, existing `permissionBeforeLoss`, Wallet-only reopen, fresh actual verifier, actual permission restore, replacement reopen, separate service Tor. Standby exists while unheld; explicit reauthorization preserves the same service handle and creates exact holding without sessions. Stop succeeds with verifier unavailable. |

The authentic existing acceptance-replay/deletion guard tests were explicitly
selected alongside focused tests and are also included in full regressions.
No prerequisites were weakened to obtain replay evidence. All new inspection
compares private buffers via boolean equality; no raw credential, assertion,
marker binding, transcript, identity or token is printed.

The real test uses no original Node, spare signer, token or assertion input.
Comparison material is released only after restore/start. Entire surviving
Wallet file bytes/accounting remain unchanged after reopen, including across
restore, start, reauthorization and stop. Originals were removed before
replacement work; no peer write is possible. Only disposable keys are used.
All real Tor processes use `DisableNetwork=1`, `SocksPort=0`, `ORPort=0`,
`DirPort=0` and the existing regular empty torrc/private socket/cookie harness.
No live publication occurs. Owning-connection presence and deletion are
observed, then all children are reaped and private test directories removed.

**Commands and results.** All Go commands used `GOPROXY=off`, `GOSUMDB=off`,
`GOTOOLCHAIN=local`, `GOFLAGS=-mod=readonly`. No dependencies were fetched.
Independent required suites overlapped. Timed durations below are actual
`/usr/bin/time -p` command elapsed times where supplied; package/test durations
are identified separately and are not additive.

| Command | Observed exit / elapsed or package result |
|---|---|
| Pre-edit `make lint` | 0; zero issues |
| Focused `go test -count=1 ./wallet ./internal/pw -run '^(TestPermissionRestore\|TestReauthorizeBaseline)'` | 0 throughout staged additions; final broad focused run including authentic replay tests: Wallet 0.005 s, PW 4.315 s |
| `go test -mod=readonly ./internal/pw ./wallet -list '^(TestReauthorizeBaseline\|TestPermissionRestore\|TestPermissionBaselineRealTorV2\|TestStandbyActivationRealTorV2\|TestRestoreBaselineRealTorV2\|TestBaselinePointRealTorV2\|TestRecoveryActivationMaterialRealTorV2)'` | 0; ten new PW tests, three Wallet tests and all six real-Tor names listed |
| Explicit real Tor selection below | 0; final command 6.78 s, PW 6.094 s; new reauthorization test 1.05 s. All six explicitly ran, no skips. Earlier implementation run also passed (PW 4.546 s). |
| `make test_wallet TEST_ARGS='-mod=readonly -count=1'` | 0; elapsed 2.09 s; Wallet 0.016 s, adapter 0.804 s |
| `go test -mod=readonly -count=1 ./internal/pw/... ./internal/torcontrol/...` | 0; elapsed 179.57 s; PW 178.186 s, messagehttp 0.019 s, torcontrol 2.066 s |
| `go test -mod=readonly -race -count=1 ./wallet/...` | 0; elapsed 10.05 s; Wallet 1.127 s, adapter 2.505 s; no race |
| `go test -mod=readonly -race -count=1 ./internal/pw -run '^(TestReauthorizeBaseline\|TestPermissionBaseline\|TestStandbyActivation\|TestRestoreBaseline\|TestReconstructHistory\|TestDeleteHeld)'` | 0; elapsed 58.30 s, PW 34.431 s; no race |
| Additional race `-run '^TestReauthorizeBaselineDenyDeleteV2$'` after strengthening post-Delete Allow observation | 0; elapsed 9.40 s, PW 1.861 s |
| `go test -mod=readonly -count=1 ./...` | 0; all packages passed; elapsed 180.79 s; PW 174.476 s, storage 8.420 s |
| Final `make lint` | 0; zero issues; elapsed 28.14 s after semantic wrapping |
| `git --no-optional-locks diff --check` | 0; untracked whitespace/EOF audit recorded below |

~~~sh
INTRO_TREE_REAL_TOR=1 go test -mod=readonly -count=1 -v ./internal/pw \
    -run '^(TestReauthorizeBaselineRealTorV2|TestPermissionBaselineRealTorV2|TestStandbyActivationRealTorV2|TestRestoreBaselineRealTorV2|TestBaselinePointRealTorV2|TestRecoveryActivationMaterialRealTorV2)$'
~~~

Normal suites do not enable Tor. Development failures were explicitly observed
and corrected: first compilation used read-only namespace handles at two write
sites (exit 1); intermediate lint found two unformatted edits (exit 2).
Subsequent focused tests and lint passed. An initial `-list` expression used an
exact prefix alternative and omitted the new suffixed names; the corrected
listing above includes all names and the actual explicit real-Tor command ran
all six. Final lint reports nonfatal optional-cache persistence warnings on the
read-only golangci-lint cache, as in prior reports. No cache relocation,
sandbox workaround, dependency fetch or approval escalation was attempted.

**Style/scope and semantic limitations.**

Ordinary propagation uses `try.To*`; localized verifier/decoder error
translation uses complete `try.Out*` chains. Adopting functions and transaction
callbacks own scoped `err2.Handle` boundaries. Specific assertions validate
length, presence and version; boolean comparisons keep private bytes out of
diagnostics. Failure-only partial-result cleanup uses `Handle`/`err2.Err`.
Ordinary defers release owner locks and clear unconditional owned buffers on
success, errors and unexpected panics. Panic cleanup explicitly rethrows.
Workers use `err2.Catch` with errors delivered to the test goroutine and an
explicit re-panic policy. No `errors.As` or new error/assertion wrapper appears.

Explicit branches represent roles, expected absence, state transitions and
fault injection. Raw partial-result capture in the port double is intentional:
it retains values returned with an error so cleanup can be observed. Dedicated
test recovery checks unexpected-panic propagation. No significant err2 style
exception is introduced. Only allowed touched files were formatted, with
semantic wrapping at at most 85 columns using four-column tab expansion.
Existing owner edits, Makefile, Tor harness, prior reports and dependencies are
preserved. No storage engine, policy/device implementation, HTTP/UI, first-use,
message guard, Tor controller, archive/marker format or spec change occurred.

V4 `Restore` L194 reconstructs recorded policy while unheld; `ReauthorizePW`
L203 separates selected local authorization from `ActivateContact` L208 and
fresh use. `OriginBindingImmutable`, `NoAuthorityResurrection` and `LocalFrames`
remain governing constraints. The local lifecycle record is only a guard
against reapplying this fixed point on this replacement, not a modeled recovery
grant, general policy/authority class, externally durable tombstone or proof
against restoring an older point into another fresh replacement. There is no
automatic reapplication after restart and no full V4/V19 refinement claim.
D01–D05 remain in force.

**A later original Deny/Delete not independently protected can still be lost.**
Historical Allow says nothing about current pre-loss policy, current peer
permission or changes beyond the protected point. General recorded/effective
trust preservation, device/grant handling by class, later policy protection,
journaling, renewed points, anti-rollback and release readiness remain deferred.
No unknown trust value is synthesized as a recovered false value.

Existing standby Start remains deliberately narrower than V4: it requires the
fresh inactive profile and permits only optional Pending. Broader service
restart after reauthorization/Deny/Delete is deferred. Reauthorization neither
starts nor stops a service; a service already active remains active. Stop
remains independent of Wallet. Production authentication/custody, remote Wallet
transport, live onion publication/reachability, fresh authenticated use and
actual communication remain separate increments. No actual communication is
performed here beyond permitted existing local regression transports.

Reopen uses the same independent provider/accounting in one test process.
These tests do not prove separate hardware failure domains, hostile-Node truth,
exclusive custody, durable external accounting, power-loss behavior or secure
heap/disk erasure. No new release guarantee follows from this bounded profile.

Changed paths, all allowed:

~~~text
wallet/permission_restore.go
wallet/permission_restore_test.go
wallet/baseline_restore.go
internal/pw/recovery_reauthorize_v2.go
internal/pw/recovery_reauthorize_v2_test.go
internal/pw/recovery_restore_v2.go
internal/pw/delete_held.go
internal/pw/recovery_standby_v2.go
docs/implementation/GO_LOOP-11-result.md
~~~

Final audit at 2026-12-13 08:53:02 UTC: **13 minutes 50 seconds** elapsed.
Both physical roots, branches and HEADs match the frozen inputs; all 25
inherited hashes match. The spec tree remains clean, including untracked
paths. Go has exactly the nine allowed changed paths (four tracked changes
and five new files), with no staged changes. Both integration references,
current committed vaultstore cleanup, Makefile, Tor harness, dependencies and
prior reports are unchanged. About 12 GiB remains available. Touched Go
formatting, whitespace/EOF including untracked files, report links and
`git diff --check` pass. No Tor process or real-Tor private test directory
remains. This report was finalized immediately afterward within the budget.

No external network, Docker, model check, Git write, remote operation or
sub-agent delegation occurred. The owner reviews and commits.
