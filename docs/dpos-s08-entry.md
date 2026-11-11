# S08 current handoff and historical entry inventory

## Current S08 capability and evidence (P8, 2026-11-10)

This reconciliation inspects source `49747c06bc8bb1f3696a59338604bc41daf853d8`
and support `d6c088068ab639cc914507fafe050976ec7fa5be` on `codex/dpos`.
P8 changes documentation only. The single next development work order is
[S09-P1 — bounded fee-aware ordinary admission](dpos-s09-entry.md), **NOT_RUN**
and requiring a new Codex session after a subsequent instruction. Broader S08
qualification is not an automatic prerequisite for that independent work.

| Capability | Enforcing source | Retained evidence and useful limit |
| --- | --- | --- |
| P1 routine retirement | [retirement reducer](../crates/cec-ledger/src/staking/retirement.rs), [contract](dpos-s08-retirement.md) | [P1][current-p1]: genuine signed offline retirement, Stage reconciliation, all-old/all-target handover and exact carried payment; original Activate FAIL retained. No live operational retirement admission follows. |
| P2 routine rotation | [rotation reducer](../crates/cec-ledger/src/staking/rotation.rs), [contract](dpos-s08-rotation.md) | [P2][current-p2]: genuine offline operator/PoP, original four financial keys, carried payment and historical liability. One fresh successor, not repeated lifecycle/recovery. |
| P3 emergency removal | [removal reducer](../crates/cec-ledger/src/staking/emergency_removal.rs), [contract](dpos-s08-emergency-removal.md) | [P3][current-p3]: offline removal, original-instance continuation, handover and liability; original assertion FAIL retained. Not native removal admission. |
| P4 rotation then removal | [composition reducer](../crates/cec-ledger/src/staking/rotation_removal.rs), [contract](dpos-s08-rotation-removal.md) | [P4][current-p4]: finite same-pool composition, two completed financial cuts and one inclusion. Original redundant-reference FAIL plus public-only correction on the same history; no repeated fresh monetary journey. |
| P5 construction / P6 first-E entry | [operational contract](dpos-s08-operational-entry.md), [ABCI adapter](../crates/cec-abci/src/application_operational_entry.rs), [guard](../tools/engine-guard/operational_entry.go) | [P5][current-p5] is construction/documentation. [P6][current-p6] proves one first-E7 native successor entry using E−1, signed H8/S(7), original writer/four financial slots and an incomplete first cut. First inclusion attempt FAIL and successful-entry shutdown FAIL remain. Production ABCI ran through its scoped fixture, not an ordinary node CLI or public wallet rollout. |
| F1 orderly shutdown | [maintained runner](../scripts/dpos-s08-operational-entry.py), [service lifecycle](../tools/engine-guard/sync_lifecycle.go) | [F1][current-f1]: one fresh ordered native shutdown, all four native exits zero. P6's aggregate-error cause remains undetermined; peer EOF is a hypothesis. |
| P7 used-successor ordinary restart | [guard `installSuccessorFloor`](../tools/engine-guard/operational_entry.go), [ordinary startup](../tools/engine-guard/main.go), [journal](../tools/engine-guard/journal.go) | [P7][current-p7]: **F=L=8**, fresh durable **C9** precommit matched to signed **H10** LastCommit authenticating **S(9)**, with fresh **H9** financial observation. Five native incarnations exited zero; 31 owned children reaped (historical counts). Same custody/lease/native stores/CEC writer; four original financial slots, first cut incomplete and **financial_ready=false**. No owner operation or handover completion. |
| F+1 private signing decision | [retained-history component](../tools/engine-guard/operational_entry_test.go), same startup gate | P7's genuine FilePV/journal regression covers retained L=F+1 with **DATA chain coordinates**. Its native history has L=F. No extra native campaign is selected simply to broaden this result. |

The operational adapter admits canonical routine `CECROT01`, with exact profile
routing and common evaluation; it does not activate the other offline controls.
Used-successor ordinary start requires verified private COMMIT history beginning
at E, exact current floor, next-set membership, receipt and custody continuity.
The E−1 first-entry branch remains. Public blocks cannot reconstruct private
signing decisions. Service restart, permission to sign and financial readiness
are separate. [Financial handover](dpos-financial-handover.md) still owns all-old/
all-target completion and carried original obligations.

### Remaining implementation and qualification work

Owners below are concrete code/workstream owners, not new grants to execute.

| Gap / type | Actual owner and present status | Next action and revisit trigger |
| --- | --- | --- |
| Native retirement/removal/composed removal admission — implementation | `cec-abci::application_operational_entry`, `application`, `cec-ledger::descriptor`, `tools/engine-guard/operational_entry.go`; current live seam frames only Rotate | Construct matched native admission, projection and guard routing before operational use of these actions. Reuse P1/P3/P4 offline evidence without claiming live qualification. |
| Repeated rotation, removed-key recovery/reentry — construction | `cec-nam::dpos::admin`, `staking::{rotation,emergency_removal,rotation_removal}`, `engine-guard::{rotation_custody,operational_entry}.go`; finite original-four/one-successor scope | Define the next bounded lifecycle and retained used-key/history rules on an explicit request. P7 restart creates no new successor or reentry right. |
| Compromised operator authority — authority/design decision | Immutable registration/admin verification in `cec-nam::dpos`, `staking::registry`; no replacement recovery root selected | Resolve exact recovery authority before constructing lost/compromised-admin recovery; never appoint one through local service recovery. |
| Monitoring and ordinary-service retry/backoff — product integration and qualification | `cec-node::{health,metrics,runtime,publication}`, `engine-guard::{sync_control,sync_lifecycle,main}.go`; health/status, bounded publication retry and lifecycle already exist | Connect operator-visible health/readiness/backoff to the ordinary service path and test the changed integration before operator product rollout; P7's scoped runner alone proves neither full absence nor full completion. |
| Remote fencing/manual standby/coordinated rollback — security and rollout | `engine-guard::{provider,guard,journal,rotation_custody}.go`, `cec-store::{guard,writer}` | Establish independently trustworthy fencing/monotonic private history before remote/manual standby or clone-resistant claims. A same-host lease does not fence remote copies; public replay cannot detect coordinated rollback of all trusted private copies. |
| Physical faults — qualification | Native guard journal/FilePV and store guard/Stage/Activate boundaries | Select physical power-loss/storage-fault cases only for a named affected-risk qualification; orderly exit/in-process reopen/cold-copy evidence is not electrical-power-loss proof. |
| Financial continuation — independent implementation/admission gate | `cec-store::{financial_handover,writer}`, `cec-core::{handover,protocol_handover}`; P6/F1/P7 deliberately leave the first cut incomplete | Complete the original all-old/all-target protocol and exact retained-state checks only on an authorized financial continuation; native height/restart grants no signature, unlock or payment authority. |
| Client trust/admitted owner use — security/product gate | [S07 handoff](dpos-s07-handoff.md), wallet ClientTrust/session and owner admission | Operational independent pins, clocks, rollback protection and admitted wallet integration before public wallet use; OPEN-10 remains open. Do not re-audit S07 financial histories here. |
| Native stopped L=F+1 — qualification limit | `engine-guard::installSuccessorFloor` and its retained-history regression | Existing component coverage plus native F=L scope suffice for this handoff. Revisit only for a concrete changed risk or explicitly selected qualification, with original history retained. |

**OPEN-10/20/21 stay open; L01 observation-only; jail/unjail disabled; Z1/Z2
UNRESOLVED; Treasury payout disabled. Whole S07/S08 remain unqualified and
AT-27/28/29 are not wholly passed.** [S07 evidence and gates](dpos-s07-handoff.md)
retain their original bindings. Independent S09 development closes none of these.

Simplification: replace stale present-tense navigation with this compact linked
map; retain, rather than duplicate or rewrite, original evidence and failures.
The P13 inventory below and the P5 construction inventory in the operational
contract remain historical, including their original execution boundaries.

[current-p1]: https://github.com/echo28303/cec-support/blob/d6c088068ab639cc914507fafe050976ec7fa5be/reports/CEC-DPoS/S08-retirement/SUMMARY.md
[current-p2]: https://github.com/echo28303/cec-support/blob/d6c088068ab639cc914507fafe050976ec7fa5be/reports/CEC-DPoS/S08-P2/SUMMARY.md
[current-p3]: https://github.com/echo28303/cec-support/blob/d6c088068ab639cc914507fafe050976ec7fa5be/reports/CEC-DPoS/S08-P3/SUMMARY.md
[current-p4]: https://github.com/echo28303/cec-support/blob/d6c088068ab639cc914507fafe050976ec7fa5be/reports/CEC-DPoS/S08-P4/SUMMARY.md
[current-p5]: https://github.com/echo28303/cec-support/blob/d6c088068ab639cc914507fafe050976ec7fa5be/reports/CEC-DPoS/S08-P5/SUMMARY.md
[current-p6]: https://github.com/echo28303/cec-support/blob/d6c088068ab639cc914507fafe050976ec7fa5be/reports/CEC-DPoS/S08-P6/SUMMARY.md
[current-f1]: https://github.com/echo28303/cec-support/blob/d6c088068ab639cc914507fafe050976ec7fa5be/reports/CEC-DPoS/S08-P6/FOLLOWUP-01.md
[current-p7]: https://github.com/echo28303/cec-support/blob/d6c088068ab639cc914507fafe050976ec7fa5be/reports/CEC-DPoS/S08-P7/SUMMARY.md

## Historical P13 inventory (original boundary retained)

**Design/work order only; S08 execution is not authorized by P13.** This inventory
is bound to source [3d3cef0beda6c6c63e4371ffeacd07f62d7b9849][source] and support
[39c1cea80e34cd0e82effe73b3ddfa5c4a458e01][support]. The [S07 handoff](dpos-s07-handoff.md)
owns economic/evidence status and open gates. There is exactly one selected work
order below, not a series of successor slices.

Authority comes from the owner's P13 continuation and packaged original design
through D31W, with later PR01-H/L01 decisions taking precedence. The retained
`CEC-DPoS-S07-P13-v0.1.0/references/DESIGN-OPERATOR.md` snapshot has SHA256
`63dc6d05493a3e8b0ad8075c299368217bddb683d0a88384df26c41f3296d4fd`;
`DESIGN-DECISIONS.md` has
`150c75d4ca214200aeb0cb4fde95fef7040930cb81645a668267c33b14737a28`.
D29A/B require separate authorities and retained signing decisions; D30B.2 approves
permanent registration retirement without forced liquidation, and D30C.2 preserves
independent inactive owner exits. D30D.2 supplies routine epoch/H+2 timing.
OPEN-20/21 and INV-06/23/24/27 remain broader construction/qualification work;
AT-27/28/29 are not declared wholly passed by this inventory.

## Authority and persistence map

Paths/symbols refer to the inspected source base. Runtime is unchanged by P13.

| Domain | Existing owning code | Authority, persistence and restart boundary |
| --- | --- | --- |
| Native consensus | [guard.go](../tools/engine-guard/guard.go): `openGuard`, `sign`, `verifyResult`, `SignVote`, `SignProposal`; [journal.go](../tools/engine-guard/journal.go): `read`, `append` | Retained native key/state and bound complete journal; canonical upstream FilePV H/R/S decisions, timestamp-safe exact retry and conflicts/regressions checked. PREPARE fsync precedes delegation; exact native state and parent sync plus journal COMMIT precede caller disclosure. Failure/pending intent disables signing. Startup validates complete history and exact state; it neither generates an existing key nor reconstructs private decisions from public blocks. |
| Native local custody | [provider.go](../tools/engine-guard/provider.go): `provision`, `bindFresh`, `guardedProvider.provide`; `openGuard` | One-time fresh binding, private inode-checked key and guard locks, exact genesis/config/key/PoP/profile context. Cooperative local exclusion is not remote/full-identity fencing. A stolen key may still sign elsewhere; a hash chain cannot detect coordinated rollback of every trusted copy. |
| Service lifecycle / terminal | [sync_lifecycle.go](../tools/engine-guard/sync_lifecycle.go): `finishSyncLifecycle`; [terminal.go](../tools/engine-guard/terminal.go): `terminalRequest`, `terminalClient.FinalizeBlock`; [main.go](../tools/engine-guard/main.go) | Ticketed synchronization and termination-aware close/exec retain signing history and revalidate on startup. Ordinary service restart alone grants no signing authority. Bound terminal response is journal-fenced before returning FinalizeBlock; restart may reconcile original H, never clear the fence. Frozen rosters are not post-H authority. |
| CEC financial signatures | [writer.rs](../crates/cec-store/src/writer.rs): `Inner::persist`, `Inner::sign`, `reserve`, `publish`, `resume_pending_votes`; [guard.rs](../crates/cec-store/src/guard.rs): `open_checked`, `prepare`, `commit` | Separate CEC key, durable canonical intent/signature events and authority/phase binding. Guard PREPARE → synchronous DB records → guard COMMIT before successful return. Exact signatures are reused; conflicts and invalid current emission refuse. `open_nam_with_limits` replays private events and compares exact records. Missing DB after committed history refuses. Storage failure poisons the live writer; public replay cannot rebuild this private authority. |
| Application state | [writer.rs](../crates/cec-store/src/writer.rs): Stage/Activate, `State::terminal_fenced`; [paged_state.rs](../crates/cec-ledger/src/paged_state.rs), [state_view.rs](../crates/cec-ledger/src/state_view.rs) | Guarded atomic persistence joins ledger/economic state, reservations and retries. Terminal Stage closes financial emission before committed activation. A staged candidate/fence is not itself finalized application authority. Reopen reconciles original intent; uncertainty never authorizes reset/refund/new payment. |
| Financial handover | [financial_handover.rs](../crates/cec-store/src/financial_handover.rs): `seal_financial`, `install_financial`, `release_financial`, `continue_financial`, emission validators; [handover.rs](../crates/cec-core/src/handover.rs), [protocol_handover.rs](../crates/cec-core/src/protocol_handover.rs): `financial_ready`, `financial_request` | Durable seal precedes report; verified durable installation precedes ACK; all old active reports and all target active ACKs precede release. Original proofs/certificates, reservations, locks and uncertainty carry forward. Native height progression does not finish an unfinished financial transition. Current fixed-four original-key contract allows 4→3 and 3→3 reweighting, not a second removal/reentry/replacement. |
| Operator administration | [genesis_partition.rs](../crates/cec-nam/src/genesis_partition.rs): `Registration::{encode,admin_message,pop_message}`, `Plan::registry_root`; [registry.rs](../crates/cec-ledger/src/staking/registry.rs): `select_all_inner` | Bootstrap Ed25519 operator signature and separate consensus PoP, stable pool ID, separate committed financial owner. Bootstrap encoding requires sequence=0 and retired=false; runtime selection reads genesis paused/retired flags. There is no authenticated runtime DPoS retirement/rotation action in the inspected operation/reducer surface. |
| Owner financial rights | [claim.rs](../crates/cec-nam/src/dpos/claim.rs): `Action`, `Statement`, owner proof; [accountant.rs](../crates/cec-ledger/src/staking/accountant.rs): `apply_checked_at_operation`; [dpos_owner.rs](../crates/cec-wallet/src/dpos_owner.rs) | Owners authorize claim transformations independently of operator consent. Operator administration and consensus possession cannot spend them. Admitted wallet profiles remain distinct from closed S07 component proofs and observation. Restoring financial state does not activate a consensus signer. |

The operation enum [Kind](../crates/cec-nam/src/operation.rs) contains asset-issuer
`Register`/`Rotate`, not DPoS administrator rotation. The DPoS `Action` enum has
owner claim operations, not an admin nonce or retirement. `PoolAccount.consensus`
is initialized from the immutable registration; serious-event history already
binds old consensus keys to stable identities. These facts establish the missing
administration boundary, not a missing cryptographic signing primitive.

## Existing evidence reused before choosing the gap

The guard README deliberately retains candidate-era NOT_RUN statements. They are
not current blanket gaps. The following later reports were read at the pinned
support base; their own source/artifact/profile identities govern their claims:

- [Native peer-history][nh]: five actual cases, peer-received partial prevote while
  committed heads are zero, retained crash retry and four selective stale/missing
  refusals. It does not detect coordinated rollback of all trusted copies.
- [Native sync run02][sync]: actual four-validator CEC same-image guarded restart,
  missing-checkpoint synchronization and independent replay. Prior failed run01
  remains failed; this is not full fault or physical-power qualification.
- [Cold-copy result][cold] and [independent acceptance review][cold-review]: latest
  stopped trusted copies, exact restoration, real private CEC/native history and
  missing-authority startup refusal. No arbitrary earlier backup/remote-clone or
  electrical power-loss guarantee follows.
- [S05-P4][s05p4] has genuine component handover/install interruption/reopen ACK;
  [S05-P5][s05p5] adds native fixed-four withheld-report/ACK and original-node
  restart. [S06-P11][s06p11] records native 4→3 and 3→3 catch-up; its then-pending
  financial endpoints are superseded by [S06-P12][s06p12] and [S06-P13][s06p13],
  not treated as current gaps. These older profiles are not PR01-H qualification.
- [S07-P12][p12] joins current offline financial realization and public 3→2
  progression. Both two-member writers remain not ready. It proves no owner
  operation under two and supplies no new financial admission authority.

Thus a replacement signer, journal wrapper or repeated restart campaign is not
the selected work. Manual standby still requires independently verified fencing
and trustworthy monotonic private history. Local suppression cannot prove deletion
of an attacker's copy; protocol exclusion takes effect only through finalized
scheduling. Loss of quorum may prevent removal from finalizing at all. Financial
recovery, service restart and permission to sign remain separate decisions.

## Selected work order: routine operator retirement

**Recommended entry goal:** implement one complete, authenticated runtime
retirement of an original registration in a fresh closed component profile,
through routine scheduling and guarded replay. Demonstrate a four-to-three
transition while retaining the existing financial handover. This is permanent
retirement under D30B.2, not reversible pause, a misconduct tombstone or compromise
recovery. It needs a separate owner instruction to execute; P13 does not adopt
new runtime choices or activate any lifecycle.

Why this boundary: the code has signed bootstrap administration but no runtime
consumer for it. Retirement needs no replacement keys, no observer reentry, no
lost-authority recovery root and no new financial quorum. It is smaller than
routine key replacement or emergency recovery, whose extra security/priority/halt
choices are not needed to establish this already-approved administration right.

The following are **proposed construction choices for this work order**, derived
from the approved retirement right, rather than claims of current implementation:

1. Add one bounded, domain-separated `Retire` request signed by the registration's
   existing operator-administration key. Bind full network/genesis/config/profile,
   stable pool, original consensus key, action, sequence=1 and canonical request
   identity. Neither a consensus signature, owner proof, asset `Rotate`, caller
   flag nor decoded DATA can create checked administration. Keep bootstrap
   registration and its signatures immutable. No new administrator or recovery
   key is appointed.
2. Accept the exact request in the common authenticated operation phase at R.
   Store one immutable receipt per original pool, with request identity, accepted
   R and eventual emission/effectiveness facts; same bytes retry identically,
   a different request at the used sequence refuses. Check and prepay combined
   actual state/history capacity before acceptance; at most four receipts in
   this original-four scope, no unbounded nonce/event log or cap increase.
   Enforce existing resource/fee rules for the chosen closed envelope; no free
   public control endpoint, fee waiver or wallet admission is implied.
3. From acceptance, refuse new delegation/admission into that retired registration;
   reconstruct already accepted entries and all pending obligations using their
   acceptance-height rights. Retain self-bond, pool shares, commission, rewards,
   debts, source bridges, spent facts, owner exits, reservations and uncertainty.
   Do not force liquidation, create penalty/Treasury credit or turn retirement
   into proof of past misconduct. A later valid old-key event can still assess
   the stable identity; retirement cannot reset its one-event cap/tombstone.
4. At the first routine snapshot H whose operation phase includes R (H=R when R
   is that snapshot), exclude the retired pool from future selection and compose
   one canonical E=H+2 update with existing scheduled entry/exit/move/security
   effects. Do not mutate an already-promised H+1 vector. Retain old effective
   rewards through E−1; remove its E allocation. No wall-clock acceleration,
   backdated inactive exit, new move conversion or subsidy change. This first
   closed construction admits one non-tombstoned active original pool only when
   the aggregate known projection is 4→3, accounting for already-emitted schedules,
   known security exclusions and every pending administration request. Pin at most
   one retirement in this bounded instance: any second request for another pool
   fails before acceptance/effects, including before the first routine snapshot.
   This is a DEVELOPMENT capability limit, not a new global retirement rule.
   Later genuine security evidence stays authoritative even if the combined
   removal leaves two members: do not reject evidence or cancel accepted retirement
   to preserve financial availability; financial signing stays closed. Existing
   H01 handling retains accepted receipts/pending obligations if execution halts;
   missing E never fabricates completion or an effective timestamp.
5. Keep three distinct facts: accepted permanent retirement, actual E native
   removal, and financial handover completion. CEC financial keys/history stay
   original. Require every old report including the retiring member and every
   target ACK; missing participation keeps financial readiness false even when
   native removal proceeds. Carried original obligations retain exact continuation.
   Neither an admin receipt nor native quorum can release financial locks.
6. Retain the retired key/identity/history permanently in this instance. No local
   key deletion, signer-history reset, automatic restart/standby, unretire, new key,
   unjail or tombstone reversal is provided. The old native guard keeps its private
   history; protocol key authority ends at actual E, not local request time.
   Public F/F+1 replay must authenticate both authority and receipt/reducer state.

No undecided recovery authority blocks this selected construction: D30B.2
already supplies the administration right. Compromised operator-authority
recovery remains undecided and is excluded; do not invent an override to proceed.
If implementing this narrow path actually requires a changed economic rule,
financial count or emergency outcome, stop with the exact conflict and concrete
recommendation. Do not quietly enlarge the work order.

### Owning edits and discriminating verification

One source implementation owner should use a small administration module beside
`cec-nam::dpos` for canonical request/checking; integrate the checked request into
`cec-ledger::{descriptor,state_view,paged_state}` and
`staking::{registry,scheduler,entry,codec}`. Add the bounded receipt to common
state/hash/reconstruction and reuse `cec-store::writer` Stage/Activate. Bind a
fresh matched closed descriptor/profile/format where changed bytes require it;
old formats refuse without migration. Exact semantic/capability owners also include
`staking::{mod,evidence}` (Config/profile equality), `cec-abci::{genesis,observer}`,
`tools/engine-observer/main.go::subsetCapabilityFor` and the S07 helper lock.
They must select the matched retirement profile explicitly while preserving
five-block cadence, PR01-H/M01, funded entry, financial handover and original-key
subset capability. Never let a new identity fall through to 240-block/non-M01
semantics or static/default observer admission; old/crossed identities refuse.
Use existing signature verification, original-key observer, financial guard and
handover. Do not change upstream
Comet, the native H/R/S journal, financial quorum algorithms or production/global
constants. Extend only the existing signed component fixture/loader needed to
carry and authenticate the exact admin operation. A public RPC or Tauri service
is not part of this work order.

| Smallest check | Expected discriminating result |
| --- | --- |
| Genuine Ed25519 admin authorization and exact receipt replay | Original admin succeeds; consensus key, financial-owner authority substituted for admin, wrong chain/pool/key/sequence and changed canonical bytes refuse before mutation. Asset rotation cannot invoke retirement. Exact accepted retry adds no receipt/effect. |
| One signed four-to-three history through actual evaluator, memory/paged/store and independent F/F+1 replay | Accept at R, preserve an already-promised H+1 vector, emit at routine H, remove at E; strict native signatures and unchanged scheduler comparison agree. Reward removal only at E, original economic lineage/obligations and issuer counters agree. Label scripted fixture timing/component evidence honestly. |
| One interruption after durable retirement Stage, same writer reopen/exact retry | Receipt and target vector activate once, exact state/sequence retry; pending claims/reservations/debts survive. Reuse existing guard write-boundary tests; no all-fault campaign. |
| Existing genuine all-old/all-target handover adapted only for the new retirement transition | Withhold retiring old report or one target ACK: financial readiness false. Supply original exact missing record: completion opens only three-member current authority. Same original carried reservation/signature retry; no new money/claim proof needed solely to test admin authorization. |
| Focused lifecycle refusals/overlap | Two different-pool retirements before H cannot both pass: second request refuses without state change. A later genuine security exclusion can still reduce the resulting set to two; accepted retirement/evidence remain, financial readiness stays false and no owner operation runs. Already retired/tombstoned requests cannot revive/reorder keys or create a penalty; pre-retirement obligations survive, new entry refuses; no authority/history reset. |

Reuse existing P7 participation, P8/P9 trust, P10/P11/P12 financial/evidence and
native guard evidence where unchanged. Do not repeat those campaigns. New checks
are future work, **NOT_RUN in P13**, and do not complete native AT-27/28/29.

### Entry prerequisites, publication and stop

Start only on a separate explicit S08 execution instruction using the published
P13 source/support commits or inspected compatible descendants. Refresh ownership
and actual deltas without reset; one coordinated build owner, Cargo16 by default,
compatible caches, focused offline selectors and one bounded independent review.
Bind the actual helper/binary pins to the selected format/profile before the
signed integration; reusing P12 binary bytes cannot authenticate a changed input
contract. Keep the specialized S07 component cadence if reused; a genuinely new
compatible local chain authenticates 12-second blocks/five-block epochs and does
not borrow S06 authorization.

Use fresh isolated test identities/stores only after that future authorization.
Keep private results at source `.local/dpos-s08-retirement/`; publish one result at
support `reports/CEC-DPoS/S08-retirement/SUMMARY.md`, plus maintained contracts.
Use separate normal `codex/dpos` commits/pushes, exact SHA/bytes/modes readback,
stop owned jobs and return ownership. Minimal success is a closed-profile runtime
admin-to-effective-retirement path with durable financial separation. It is not
public admission, general key rotation, remote fencing, financial continuation
under three, physical power-loss acceptance or whole-S08/S07 PASS. OPEN-10 stays
open, L01 observation-only and historical Z1/Z2 UNRESOLVED. No such execution,
new signing or owner operation is performed by P13; stop before P14/S08 execution.

[source]: https://github.com/echo28303/cec/commit/3d3cef0beda6c6c63e4371ffeacd07f62d7b9849
[support]: https://github.com/echo28303/cec-support/commit/39c1cea80e34cd0e82effe73b3ddfa5c4a458e01
[nh]: https://github.com/echo28303/cec-support/blob/39c1cea80e34cd0e82effe73b3ddfa5c4a458e01/reports/P5-native-history-peer.md
[sync]: https://github.com/echo28303/cec-support/blob/39c1cea80e34cd0e82effe73b3ddfa5c4a458e01/reports/P5-native-sync-cec-success-02.md
[cold]: https://github.com/echo28303/cec-support/blob/39c1cea80e34cd0e82effe73b3ddfa5c4a458e01/reports/P5-cold-backup-mode.md
[cold-review]: https://github.com/echo28303/cec-support/blob/39c1cea80e34cd0e82effe73b3ddfa5c4a458e01/reports/P5-cold-acceptance-review.md
[s05p4]: https://github.com/echo28303/cec-support/blob/39c1cea80e34cd0e82effe73b3ddfa5c4a458e01/reports/CEC-DPoS/S05-P4/SUMMARY.md
[s05p5]: https://github.com/echo28303/cec-support/blob/39c1cea80e34cd0e82effe73b3ddfa5c4a458e01/reports/CEC-DPoS/S05-P5/SUMMARY.md
[s06p11]: https://github.com/echo28303/cec-support/blob/39c1cea80e34cd0e82effe73b3ddfa5c4a458e01/reports/CEC-DPoS/S06-P11/SUMMARY.md
[s06p12]: https://github.com/echo28303/cec-support/blob/39c1cea80e34cd0e82effe73b3ddfa5c4a458e01/reports/CEC-DPoS/S06-P12/SUMMARY.md
[s06p13]: https://github.com/echo28303/cec-support/blob/39c1cea80e34cd0e82effe73b3ddfa5c4a458e01/reports/CEC-DPoS/S06-P13/SUMMARY.md
[p12]: https://github.com/echo28303/cec-support/blob/39c1cea80e34cd0e82effe73b3ddfa5c4a458e01/reports/CEC-DPoS/S07-P12/SUMMARY.md
