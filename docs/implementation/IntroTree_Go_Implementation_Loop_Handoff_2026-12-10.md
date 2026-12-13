# IntroTree — release-oriented Go implementation loop

**Checkpoint:** 2026-12-10  
**Purpose:** First message in a new Go implementation discussion within the
Invitation Chain based WoT ChatGPT project.  
**Goal:** Publish a useful first application as early in 2027 as reasonably
possible. This is a target, not a validated schedule or permission to waive
release requirements.

## 1. Instructions for the new discussion

We are resuming the existing Go implementation, not starting a new project.
The focused TLA+ recovery loop and the Tor activation PoC have succeeded.
Use their results to deliver working software. Avoid another general design,
refactoring or formal-modeling campaign.

Act as my co-designer, semantic reviewer and Codex prompt author. I remain the
product/security owner and approve decisions and commits. Codex implements
small, explicitly bounded tasks in my local development environment. The first
response in this discussion should identify the minimum next implementation
increment and the live baseline evidence it needs. Do not immediately launch
an implementation or ask me to repeat our previous design decisions.

## 2. First-release product boundary

The governing objective is **no permanent Node-operator lock-in**. A small
known-peer group of technically capable collaborators should be able to use
persistent pseudonymous relationships for private messages and files, and leave
an operator that disappears or refuses to cooperate.

The November 27 consolidated product handoff is the controlling product intent:

- One designated authorized mobile wallet per owner survives with accessible
  encrypted protected state and usable recovery keys. Essential changes are
  preserved automatically outside the Node operator.
- A consistent snapshot plus complete durable journal tail defines the
  confirmed protected recovery point. Unprotected changes may be lost; the UI
  must distinguish pending protection from confirmed protection.
- Manual replacement Node/helper provisioning is acceptable. The target covers
  one original-Node failure per owner, including simultaneous failure, using
  authenticated active/standby contacts and preserving the same PW identity.
- Restore relationships inactive; authorize selected PWs locally using the
  wallet, reactivate recorded local trust, and require fresh authenticated
  first use under current local policy. No historical consumed/revoked
  authority is resurrected. Ordinary retirement must preserve recovery paths;
  Deny, revocation and protective shutdown must not wait for preservation.
- Replenish independent protection and peer knowledge before claiming further
  recovery capacity. If checkpoint replacement/compaction is implemented,
  validate the complete new durable combination before discarding the old one.
- Messaging and files first; relationship-centered Flutter UI. iOS-first
  publication preference, Android desired. Neither a required independent
  rendezvous service nor a new platform-wide infrastructure project is needed.

Do not silently expand the promise to copied-key hostile services, arbitrary
repeated losses before replenishment, loss of the designated wallet, guaranteed
network availability, full message/file recovery, cloud/multi-wallet sync,
automatic failover, general multitenancy, or advanced applications. Those are
excluded or separate investigations. A fixed-snapshot prototype is an increment,
not the complete release. The product requirements above remain in force.

Source: `IntroTree_First_Release_Consolidated_Product_Architecture_Handoff_2026-11-27.md`
[L83–115, L119–131, L172–216, L234–277]. Later recovery and Tor evidence updates
its earlier uncertainty, not its product scope.

## 3. Repository baselines — verify locally

| Role | Repository / historical checkpoint |
|---|---|
| Go implementation | `lainio/ic`, `/home/parallels/go/src/github.com/lainio/ic`; last reported milestone `53257bba9b1f44bba7266c701de46c22110e9b4d` (Nov 19) |
| Formal semantics | `optechlab/intro-tree`, `/home/parallels/go/src/github.com/optechlab/intro-tree`; recovery branch `pw-protocol-modelling` |
| Tor experiment | Separate PoC repo (suggested name `intro-tree-tor-poc`); task `TOR-Recovery-01`, main at entry `13c58d9bf88cc8906162a01c8a15abb6d237af5b` |

These are historical references, not verified live HEADs. Inspect actual branch,
HEAD, status, relevant commits/tags, live `AGENTS.md`, build/test entry points and
available disk before any coding task. Preserve subsequent changes. Do not reset
to an older commit or assume the suggested combined-recovery or Tor tags exist.

The last Go branch historically used `tla-spec-based-refactoring`; do not assume
it is still the intended branch. The semantic repo is read-only in a Go task.
Supply its absolute path as `SPEC_REPO` and mount it with the existing approved
workflow. Confirm any needed contract is present and reviewed; stop on genuine
semantic conflicts instead of silently inventing or weakening rules.

## 4. Where the Go implementation was left

The earlier Go loop is useful working software, not a blank slate:

- Managed storage reached a usable development checkpoint (`b68dfa1`, Oct 17),
  including create/write/read/reopen. The older storage proposal and Go reality
  inventory are historical, not a current code inventory. Production key
  accounting, durability across failure domains and recovery authority need
  evidence; a database snapshot is not independent wallet protection.
- PW v2 has authenticated immutable requester/target contact binding, separate
  Bob/Alice commits, exact retry handling and historical versus usable contacts.
  The v2 message work added bidirectional receiver admission, signed receipts,
  immutable singleton inbox records and sender receipt observation/ACK. Preserve
  legacy isolation where required; inspect current v1/v2 entry points rather
  than assume old routes are unchanged. Direct replacement of a record by a
  different valid peer-signed Vault record without an independent anchor was
  explicitly parked at Go-06 (`f860ca09968ad800790b4d46d29297b89b541da5`).
- At `53257bb` the HTTP regression demonstrated Bob's commit, lost response,
  expired ad, both persistent stores reopening, exact retransmission and
  original signed acceptance, then Alice committing once. Duplicate handling
  must not create authority or resurrect deleted holdings. Full Go regression,
  focused race check and lint were reported passing. Flutter rehearsal/demo
  subsequently succeeded; startup and log-monitoring scripts evolved.
- Historical demo entry points: `python3 scripts/pw_demo.py up --chat-ready`
  and `python3 scripts/pw_demo.py status`. Verify current commands. Keep the
  working demo runnable as the recovery slice develops.
- The err2 nested `assert.PushTester` restoration defect was fixed in v1.4.2.
  Retain repository err2/try/assert conventions and verify the current version.
  Prefer measured, safe parallelism; no blanket `t.Parallel()` migration or
  general performance campaign now.

Provenance: prior Go-loop checkpoints Oct 17, Nov 7, Nov 16–20 (chat history,
no stable line locators); Nov 27 product handoff [L244–246]. The new discussion
must confirm what has changed since these checkpoints. No live Go source was
inspected in this handoff. Do not infer production Tor or recovery implementation
from the successful Flutter demo.

## 5. Formal sources and validated recovery semantics

Read the current model index and reviewed contracts, particularly:

- `IntroTreeV19.tla`: core identity, authority, policy, trust, snapshot semantics.
- `IntroTreePWInvitationV1.tla`: local independent establishment commits,
  immutable signed original contacts, exact retry, distinct fresh first use.
- `IntroTreePWMessageV1` and its actual live contract/configs, if present:
  application-message semantics. Do not claim mechanical composition/refinement.
- `IntroTreePWRecoveryV4.tla`: latest bounded recovery candidate, standalone
  model incorporating V1–V3. SHA-256:
  `0197adfd28931257873e2e12e4a6c4d317ce28c413cdc08401ec33c95a473341`.
- `docs/contracts/IntroTree_PW_Recovery_Contract.md`: task-11 draft mapping
  recovery operators to observable Go behavior. Review before implementation;
  all proposed Go conformance tests were unrun at that checkpoint.

| Recovery milestone | Validated graph / contribution |
|---|---|
| V1 | 164,407,104 distinct states, exhausted bounded unrestricted V1; safe ordinary retirement, independent recovery, inactive restore |
| V2 | Focused late confirmation and peer-contact refresh |
| V3 | Focused own-material refresh; separate service activation |
| V4 | 97,420 distinct states, both retry witnesses, six detected mutations and clean pass |
| Combined V4 | 3,418,640 distinct / 33,979,696 generated, 16 initial states, depth 45, queue 0; both combined witnesses, retired-activation mutation, clean pass |

The combined checker schedules a reachable prefix and explores the bounded
suffix with one PW, one renewal, two owners/generations, one original-Node
loss per owner, one selected initiator after both restores, two attempts, and
one message slot per direction. It is not unrestricted V4 safety, liveness,
cryptographic correctness or proof of Go conformance. The last clean combined
TLC run took 11m16s. Its check and all 24 input hashes passed as reported.

Preserve these semantics when mapping to Go:

- `Prepare`/`ReceiveControl`/`CommitRenewal`: authenticate authorized successor
  descriptors; commit locally; keep PW identity and original signed history.
- `TransferPart`/`ConfirmProtectedPoint`/`SendWalletReceipt`/`OrdinaryRetire`:
  independent durable own and peer parts, complete confirmation, exact peer
  wallet receipt (not a Node ACK), durable retirement marker plus evidence.
  No cross-store atomic transaction or remote-state oracle. Retiring does not
  itself stop an already running service, but bars a new retired activation.
- `Restore`: only confirmed material; no retired own key restored; inactive
  holding/trust, empty active contacts and sessions, closed representative
  historical authority. `ReauthorizePW` is local and separate from activation.
- `RefreshPeerContact` / `RefreshOwnMaterial`: import only the matching
  confirmed part with the designated wallet; no permission or service effect.
  Allowed while inactive/Deny, not after Delete. `ActivateContact` separately
  requires matching usable protected own material and authorized wallet; it
  creates no PW authority. Responders still check their own permission.
- `SendUse`/`RespondUse`/`ReceiveUse`/`TimeoutUse`: bind exact roles, PW, origin,
  target and fresh attempt identity. Timeout abandons local session, not packets;
  same-contact retry must reject an authentic delayed previous response. The
  bounded index 0/1 is not a production nonce scheme. Use real freshness and
  review restart/concurrency bounds; do not copy the finite nonce literally.
- `PWOpen` and compatible-wallet predicates are checker-only observations, not
  runtime flags or evidence of current remote permission/reachability. Maintain
  separation between received/verified claims, held PW, trust and usable state.

Sources: `IntroTreePWRecoveryV1-validated-2026-12-02.md` [L1–47];
`IntroTreePWRecoveryV4.md` [L122–179]; task-11 combined architecture report
[L5–45, L119–144]; recovery contract [L36–114, L116–164].

## 6. Tor feasibility — demonstrated on December 10

`TOR-Recovery-01` completed all seven acceptance criteria with an actual Tor
network exchange. Live test: 38.38 seconds; driver exit 0. Cleanup found zero
experiment containers, volumes and networks. C Tor 0.4.9.18, native ARM64.

The owner generator made a separate standby key using `ADD_ONION
NEW:ED25519-V3`. The key was stored independently in a protected host file;
the generator was removed. Alice knew both public onion addresses before loss.
The original Node used its separate active address. After forcible removal of
that Node and backend, a replacement with fresh Tor data imported the saved
opaque key using authenticated control and `Flags=Detach`. The returned
ServiceID exactly matched Alice's prior standby contact. Alice's independent
SOCKS client received a fresh challenge response from the replacement after
the controller disconnected. Her contact-file hash was unchanged. Missing-key
and missing-explicit-request harness checks refused before sending ADD_ONION.

The experiment establishes **service-key portability and independent standby
activation**, not full wallet security or PW recovery. The host/controller and
replacement Tor can access/copy the key. It did not generate the key offline,
prove production authorization, recover identity/PW credentials or persist an
encrypted mobile wallet. Keep identity authority, PW authority and onion-service
authority distinct. Preserve Tor's returned `ED25519-V3:` value as opaque; do
not reinterpret it as a standard Ed25519 seed or add a second prefix. No secrets
in logs, args, env or Git. Reuse the PoC's scoped Unix control/cookie approach
where appropriate; no new Tor control framework without a concrete need.

Evidence: PoC `docs/results/TOR-Recovery-01.md` (uploaded as
`TOR-Recovery-01(2).md`) [L3–13, L23–45, L53–63, L80];
`TOR-Recovery-01.log` [L20–24, L55–115]. Log SHA-256 verified against report:
`2d87e427da02bacffbe3a137acefd966b9a6ffa7b4bf63e83611c8d1e75e0939`.
The PoC source was not reviewed here; inspect `compose.poc.yaml` and
`scripts/tor_recovery.py` locally before reusing implementation details.

## 7. Recommended implementation path — proposal for the new loop

~~~mermaid
flowchart TD
    A[Targeted Go baseline check] --> B[Reviewed recovery contract and key/storage mapping]
    B --> C[Minimal inactive restore from independent protected state]
    C --> D[Owner authorization and real Tor activation]
    D --> E[Fresh authenticated PW use and message after Node loss]
    E --> F[Automatic preservation, renewal and replenishment]
    F --> G[Flutter recovery journey, files, release acceptance]
    B -->|Specific unresolved semantics| H[Focused TLA+ or feasibility task]
    H --> B
~~~

This is a dependency sketch, not an instruction to implement all of it at
once. Reorder or combine only where the actual code and reviewed contract
justify it. Prefer the shortest end-to-end Go demonstration with disposable
identities, existing PW/HTTP paths, separate stores and real Tor. For that
initial fixed-point prototype, retain a confirmed snapshot and necessary keys;
no compaction or generic sync framework. Never advertise unimplemented
preservation, renewal or replenishment as release-ready.

**First proposed Codex task: targeted read-only baseline and contract mapping.**
Use the actual current Go and spec HEADs. Identify the existing PW transaction,
key-provider and storage boundaries, demo HTTP and first-use/message entry
points, transport abstraction, and recovery APIs/tests that already exist.
Review the task-11 draft against those paths. Identify the smallest missing
state/operation required to reconstruct a previously established PW inactive
from independent material. Return a short file/line map, exact tests to reuse,
any genuine semantic blocker, and a single bounded coding proposal. No general
inventory, dependency upgrades, repo restructuring or production-code edits.
Skip already answered inventory questions. Run only a small authorized baseline
smoke check if needed. The next chat should draft this prompt, not execute this
handoff as an unrestricted implementation request.

**First major acceptance milestone:** establish a real PW, preserve the required
material independently, make the original Node unavailable, restore the same
PW on a fresh Node inactive, authorize it locally, activate the retained
standby, and exchange a fresh authenticated message with the existing peer
without updating its contact list. Verify wrong-wallet/incomplete-artifact
refusal, no authority resurrection, and no use before authorization. Then
extend to the agreed simultaneous-loss, late-confirmation/refresh, retirement,
policy-history and replenishment cases using the contract conformance matrix.

Still required before release: durable encrypted wallet storage and automatic
preservation (including later local policy/trust changes), real authenticated
key transfer/owner authorization, authority-class safety, renewal/replenishment,
actual mobile/helper onboarding, appropriate retry/restart behavior, messaging
and file delivery, user-visible pending/protected state, and an operational
restore drill. Record exact exclusions and unrun tests; revisit a formal model
only for a specific correctness gap or new requirement. No automatic V5.

## 8. Execution discipline learned from previous loops

Use `FormalAgenticSDLC.md` as the method, not an excuse for process overhead.

- Human decides intent and reviews/commits/tags; ChatGPT designs and reviews;
  Codex implements specified semantics and conformance tests. Every task has
  a small scope, frozen reference identity, allowed files, exact observable
  outcomes and stop conditions. Use one **editable budget section at the top**
  of every prompt, with no duplicated literal budgets. Owner can change them
  before invocation. Invocation authorizes the scoped work, not extra approval
  gates inside an unattended task. Use normal interactive approvals for Docker.
- Follow live Go `AGENTS.md`, err2 conventions, four-space indentation where
  appropriate (Go uses gofmt). No Git writes by Codex, no sandbox bypasses,
  broad cleanup, silent retries or weakening tests to get green. Report actual
  status, diff, test commands, exits, timing and artifacts; preserve unrelated
  work. Human commits only reviewed increments. Do not upload secrets.
- Test positive and negative semantics independently; a deliberately false
  witness invariant is existence evidence, not a safety pass. Distinguish
  exhaustive bounded check, focused check, timeout and implementation test.
  When changing semantics, validate SANY/TLC, appropriate breaks, exact model
  restoration and clean rerun. Don't rerun all past TLC checks for every Go edit.
- The TLC starter is now Python; no need to reimplement it. For formal tasks
  use live `scripts/tlc run` / `scripts/tlc-check`, explicit `--budget` and
  checkpoint interval; use `scripts/tlc runs/show/resume` and native run.log,
  run.json and trace paths. Keep `LOG_OFF`/`SOUND_ON` unset; resume compatible
  checkpoints only; no automatic restart. `scripts/break.sh` forwards runner
  options and propagates exits. Gate real mutations on hashes, restore exact
  bytes. `exec-metrics` records time/tokens and renders final summary via Glow.
  Full Unicode via `tlauc --skip numsets`; SANY/TLC when changing TLA+.
- Keep prompts as downloadable Markdown with a complete inline tilde-fenced
  backup; concise discussion, one design question at a time. Use the expert
  loop for agreed semantics; learning loop where useful. Don't turn this
  release into a new tooling campaign. Docker smoke test already succeeded.

Sources: `ic-AGENTS.md` [L7–28, L48–71]; `FormalAgenticSDLC.md` [L51–59,
L101–149]; `scripts_README.md` [L16–59, L137–221, L349–372]; prior execution
loop decisions (chat history, no stable line locators).

## 9. Source material and startup checklist

Use project-file copies for context and live repos for execution authority:

| Source | Relevant locator |
|---|---|
| `IntroTree_Model_Index.md` | L420–519; check live additions for messaging/recovery |
| `IntroTree_StateSemantics_Contract.md` | L256–362, L429–473, L614–635 |
| `IntroTree_Implementation_Action_Map.md` | L84–157 |
| `IntroTree_Conformance_Test_Map.md` | Live tests and current coverage; do not use old line numbers as live locators |
| `IntroTree_First_Release_Consolidated_Product_Architecture_Handoff_2026-11-27.md` | L83–115, L172–216, L234–277 |
| `IntroTree_PW_Recovery_Contract.md` | `pw-recovery-11.zip`, `docs/contracts/…`, L3–34, L70–164 |
| `IntroTreePWRecoveryV4_CombinedRecovery.md` | Same ZIP, `docs/architecture/…`, L5–45, L119–144 |
| `IntroTreePWRecoveryV4.tla` | `pw-recovery-08.zip`; check frozen SHA in §5 |
| `TOR-Recovery-01(2).md`, `TOR-Recovery-01.log` | §6 locators above |
| `IntroTree_Flutter_UI_Design_Handoff_2026-11-04.md` | L14–25, L64–91; historical UI concept |

If the new discussion cannot access the latest conversation-only evidence,
attach `pw-recovery-11.zip` and the Tor report/log; use the local spec repo for
actual sources. Older documents may describe superseded proposals or incomplete
runs. Do not infer today's implementation from their names or rewrite them.

**Start here:** I am ready to resume the Go loop. Recommend our smallest next
increment and the corresponding bounded Codex task. Keep the first-release
journey in view and raise unresolved requirements explicitly rather than adding
speculative scope. We have invested in formal semantics precisely so that we can
now build with confidence, test against those semantics, and ship.
