# DPoS S09 entry: bounded fee-aware ordinary admission

## Current P1 implementation (2026-11-11)

S09-P1 implements the bounded ordinary admission path in
[`admission.rs`](../crates/cec-node/src/admission.rs),
[`Node`](../crates/cec-node/src/lib.rs) and
[`runtime`](../crates/cec-node/src/runtime.rs). The displaced FIFO and collecting-ID
set are removed. Only genuine checked current NAM2 facts enter the registry;
canonical bytes and authenticated context/policy stay bound to the accepted ID.
Exact duplicates keep one charge and their original local ordinal, including at
saturation. A duplicate whose original lease finishes before insertion performs
fresh admission before acquiring a new ordinal.

The queue uses the descriptor-derived count, canonical-byte and candidate-work
caps below. A bounded scan reuses exact `compare_rates`, with known complete
receipts before known duties, followed by ordinary verified rates, ordinal and
full ID. Zero fees remain valid. The narrow writer view prepares bounded retained
facts while serialized, then takes the anchor fence and queue mutex. A checked
queue generation forces retry if concurrent acceptance changed the final set.
Ready publication uses that same queue mutex. Consensus and financial pauses keep
queue age/accounting; historical complete receipt exceptions and the 250ms resume
fallback remain.

One shared active lease holds the ID, accounting and collector slot through its
async task and all started blocking closures. Both durable workers and storage
read workers capture that lease; cancellation cannot release it early. Shutdown
joins tasks and waits for active leases before dropping ephemeral scheduling
state. Durable reservations, signing history and UNKNOWN remote exposure remain
owned by the existing writer/collector/recovery paths. Peer, conditional-fee,
publication and checkpoint routes keep their separate limits.

Focused offline evidence and publication identities are recorded in
[the P1 report](https://github.com/echo28303/cec-support/blob/codex/dpos/reports/CEC-DPoS/S09-P1/SUMMARY.md).
This implementation adds no eviction, replacement, queue journal, fee engine,
wallet change, new admission profile or activation. Whole S09 remains unqualified;
stop before P2. OPEN-10/20/21, L01, Z1/Z2 and whole-S07/S08 limits remain unchanged.

## Historical S08-P8 construction contract

**One selected work order: S09-P1. Execution NOT_RUN in S08-P8.** P8 supplied
this source-bound construction contract; execution required a new Codex session
and a subsequent owner instruction. Its dated inventories and future-check
statements below remain historical, not current P1 execution claims.

Inspected inputs: source `49747c06bc8bb1f3696a59338604bc41daf853d8`, support
`d6c088068ab639cc914507fafe050976ec7fa5be`, both `codex/dpos`. Use their published
P8 documentation descendants or inspect compatible changes. Preserve both mains,
concurrent work, every historical report and all private instances. Current S08
scope and remaining gates are in the [S08 handoff](dpos-s08-entry.md).

## Existing machinery to reuse

The original DPoS fee roadmap predates the [shared NAM/DPoS fee contract](nam-fees.md).
It is not evidence that the following mechanisms are missing.

| Interface / owner at the inspected source | Existing behavior and evidence scope |
| --- | --- |
| [`fees.rs`](../crates/cec-nam/src/fees.rs): `candidate_resources`, `ResourceUsage`, `ResourcePolicy`; [`fee_selection.rs`](../crates/cec-nam/src/fee_selection.rs): `compare_rates`; [`descriptor.rs`](../crates/cec-ledger/src/descriptor.rs): `resource_policy` | Canonical seven-dimensional work, independent bytes/work caps, checked u128 arithmetic and exact overflow-safe rational comparison. S10 measured DEVELOPMENT policy, reused by S11/S12, is not new calibration or home-hardware qualification. |
| [`Node`](../crates/cec-node/src/lib.rs): `submit_payment`, `validate_observed_for`, `require_submission_ready`; [`runtime.rs`](../crates/cec-node/src/runtime.rs): `next_queued_payment`; [`work.rs`](../crates/cec-node/src/work.rs) | Cheap checks, bounded complete verification, active-ID dedup, readiness recheck, count-bounded FIFO `mpsc(config.max_pending)` and separately bounded collectors/proof workers already exist. Missing local verified scheduling and explicit aggregate queued bytes/work are the selected gap. Current memory is not unbounded. |
| [`writer.rs`](../crates/cec-store/src/writer.rs): `reserve`, `publish`, `conditional_publish`, `learn_reservation`, `learn_fee_group`, `learn_receipt`, `resume_pending_votes`; [`protocol.rs`](../crates/cec-core/src/protocol.rs), [`protocol_conditional.rs`](../crates/cec-core/src/protocol_conditional.rs) | One serialized guarded writer owns durable intents, partial votes, exclusions, complete certificates, eight conditional slots, H01 carry and safe emission. Absence of a complete certificate does not imply absence of partial obligations. |
| [`collector.rs`](../crates/cec-node/src/collector.rs), [`fee_market.rs`](../crates/cec-node/src/fee_market.rs), [`peer.rs`](../crates/cec-node/src/peer.rs), [`publication.rs`](../crates/cec-node/src/publication.rs), runtime checkpoint relay | Collector takeover checks local then remote original artifacts. Reserve/conditional APIs and peer requests have their own bounded routes. Durable publication recovery and complete-receipt checkpoint relay continue independently of ordinary queue membership. Reserve-only retained FeeGroups deliberately do not auto-relay. |
| [`application.rs`](../crates/cec-abci/src/application.rs): proposal selection; [`ledger fee_market.rs`](../crates/cec-ledger/src/fee_market.rs), [`state_view.rs`](../crates/cec-ledger/src/state_view.rs) | Mandatory completion priority and reserved common economics capacity, then exact optional complete-group fee/work ranking and full target-ID ties. Target-alone and beneficial feasible subsets remain options. Consensus validates funds, certificates and capacity, not unseen mempool arrival/ranking. Preserve this evaluator unchanged. |
| [`pndr_send.rs`](../crates/cec-wallet/src/pndr_send.rs), [`pndr_send_protection.rs`](../crates/cec-wallet/src/pndr_send_protection.rs), [`pndr_send_store.rs`](../crates/cec-wallet/src/pndr_send_store.rs), [`pndr_owner_restore.rs`](../crates/cec-wallet/src/pndr_owner_restore.rs), [`fee_estimator.rs`](../crates/cec-wallet/src/fee_estimator.rs) | Explicit exact fee approval, independent funding, original outbox/candidate/frames, PNDR protection before release, exact retained retry and guarded original-kit/FENCE recovery. Node proof/certificate checks do not prove private ciphertext usability. No second node PNDR verifier is selected. |
| [`state_view.rs`](../crates/cec-ledger/src/state_view.rs), [`staking/scheduler.rs`](../crates/cec-ledger/src/staking/scheduler.rs): `finish_finalized(subsidy, fee_atoms)` | Existing exact-once fee holding credit/consumption/debit and S+F allocation. No second fee wallet, pool accumulator or monetary engine. |

[S10][nam10] records genuine native T/U/T+C selection, fees15 at F21, conditional
uncertainty/late retirement/funding reuse, and separate component DPoS funded-claim
checks. [S11][nam11] records current genuine group/H01/Stage/reopen/fee10 integration
and bare-contribution/cache refusals after format/lock changes. [S12][nam12] records
current-format native I/T+C/O, fees12 at F12, subsidy48,000,000, outstanding holding0,
PNDR import, original-kit recovery and exact uncertain continuation; it did not
rerun all S10 ranking/late-retirement variants. [S13][nam13] is documentation-only
reconciliation. Each retains its own source/profile/actual executed-role lineage;
none is fresh PR01-H/S08 qualification or a permit for S09 execution.

### OPEN-14–18: addressed portions and remaining gates

| Original open item | Addressed at the source/evidence scopes above | Remaining owner/action and trigger |
| --- | --- | --- |
| OPEN-14 conditional native operation | Immutable Transfer target, independent proved CEC, disjoint funding, eight certified slots, atomic FeeGroup settlement and terminal retirement/reuse exist; S10 native and S11/S12 current evidence | Shared fee/owner maintainers retain supported classes and exact protection/recovery; broader acceleration activation needs its selected rollout checks. No documentation-only global closure. |
| OPEN-15 reserved recovery | Serialized Reserve/Publish/ConditionalPublish, H01 carry, retained completion, terminal-only conditional retirement and exact uncertainty/recovery exist | Store/core/owner maintainers must cover any newly admitted state/lifecycle and its availability assumptions before that activation. Lost quorum can block progress; local absence/timeout cannot unlock. |
| OPEN-16 measured resources | DEVELOPMENT weights `[1,63,884499,812,1349,84929,134442]`, policy `fd5d41eadb2214e341ccb2cbfcc66427490d53b2aabb7f13453e546b83cdef49`, 131,072 bytes / 40,000,000 work; complete group/checkpoint accounting exists | Resource maintainers revisit representative hardware/worst shapes at pre-testnet integration or a changed expensive primitive. S10 Ryzen 9950X samples establish neither p99, throughput nor low-end hardware fitness; P8 invents no weights. |
| OPEN-17 local queue/verification budgets | Count/per-message, worker/API/transport/cache bounds and readiness exist | S09-P1 implements the local scheduling/accounting gap below; useful protected progress under public/adversarial pressure remains a separate rollout measurement trigger, not a mandatory new campaign here. |
| OPEN-18 estimator/spending parameters | Existing authenticated bounded-history advice, explicit manual/zero option, exact persisted approval and conditional slot/fee binding | Owner/UX maintainers select public suggestion windows/confidence/cumulative concurrent ceilings before wallet acceleration rollout. No unattended escalation or new estimator is selected by S09-P1. |

## S09-P1 construction contract

Implement one in-memory ordinary admission scheduler before collector dispatch.
Replace the FIFO ownership representation with one bounded queue/active registry;
reuse shared comparison/resources and existing financial state. Initially **NO
eviction, replacement or queue journal**. Remove the displaced FIFO sender/
receiver and separate collecting-ID set with their adapted callers/tests; do not
retain a second queue or introduce a general scheduler/recovery framework.

### Lane, verified identity and acceptance

The lane is `cec_api::Request::SubmitPayment` through `Node::submit_payment`, for
current canonical NAM2 candidates only, under the existing descriptor's
`network_admission_allowed`, `payment_id` and `check_payment_kind` gates. Keep
all already admitted ordinary classes: Transfer, funded/zero Register/Mint/Burn/
issuer Rotate, and only the currently profile-admitted DPoS claim/swap subsets.
This is one ordinary queue interface, not new admission for those classes.
Standalone FeeContribution, NativeReward, raw claims and DPoS admin envelopes
`CECRET01`/`CECROT01`/`CECERM01`/`CECRRM01` stay outside it. NAM issuer Rotate is
not DPoS operator rotation. S08 operational/S07 core profiles do not acquire a
node or wallet admission route. Preserve default-off/exact local permits.

Retain cheap decode/length/context/kind checks, checkpointed read-only retry,
bounded proof-worker permits and complete
`Ledger::verify_payment_admission` plus current spent checks. Change the private
validation result from ID-only to immutable checked metadata derived from
`VerifiedPayment`/`CheckedPayment::{bytes,tx_id,fee,nam_candidate}` and the pinned
descriptor policy: exact original bytes, full ID, wire network/config/profile,
NAM bootstrap/genesis/proof/policy context, policy ID, candidate-local
`candidate_resources` and positive `ResourcePolicy::work`. Require canonical
re-encoding to equal the original bytes. Never rank a decoded sender claim before
verification. An invalid high-fee proof obtains no entry, age or displacement.
A verified token authenticates immutable cryptography; live state and authority
still require their existing rechecks at writer/collector/application boundaries.

Acceptance linearizes only when the final readiness/classification checks and
queue insertion commit atomically under the lock order below. An exact accepted
duplicate may reuse its stored verified metadata after cheap binding and live
readiness checks, before acquiring another proof permit; this is an observation
of existing local acceptance, not a new eligibility or signing lease. Recheck
identity again at insertion when concurrent fresh validations race. Assign a checked
monotonic u64 local acceptance ordinal there (not a wall clock). An accepted exact
ID+context+bytes duplicate returns the existing PENDING_UNKNOWN observation,
retaining the original ordinal and single queued/active charge even at saturation.
A different byte/context binding for an existing ID refuses without mutation.
No renewed fee, proof, receipt or financial signature is created by dedup. Keep
existing readiness/refusal behavior before acknowledgement; checkpointed results
remain read-only observations, with bare-contribution refusal before that cache.

### Ordering and finite accounting

At each eligible dispatch, known complete-receipt continuations precede known
reserved/partial-duty continuations; those tiers use original accepted ordinal,
then full ID, without a fee auction. Among remaining verified ordinary entries,
use decreasing `compare_rates(verified_fee, candidate_work, ...)`, increasing
original ordinal, then lexicographic full 32-byte ID. The last tie is a total-order
fallback, not a network arrival claim. Zero-fee entries participate normally; no
positive acceptance floor or guaranteed inclusion/free lane is introduced.

Count only exact canonical candidate bytes, excluding JSON/base64, private frames
and ciphertext. Represented work is candidate-local seven-dimensional policy work,
not full FeeGroup/certificate/checkpoint cost and not measured runtime elapsed.
Complete-group/common mandatory accounting stays in the existing evaluator.

Use `N=config.max_pending` (currently 1..1024),
`B=min(descriptor.limits().max_transaction_bytes, policy.max_public_bytes)`,
`Q_count=N`, `Q_bytes=checked(N*B)`, `Q_work=checked(u128(N)*policy.max_work)`.
Require each candidate to fit B and its candidate-local policy capacity; these are
conservative local limits derived from existing authenticated caps, not new
consensus weights or qualified throughput. Check conversions, aggregate additions,
subtractions and ordinal exhaustion; initialization overflow refuses configuration,
admission exhaustion returns existing Busy with no partial insert/charge/age.
Allow smaller budgets only in focused tests; no new public tuning surface needed.

Queued totals exclude active collectors. Dequeue atomically transfers exactly one
entry and its count/byte/work charge to an active lease, bounded separately by
`collector_workers` (currently 1..4); both states share one ID registry. Active
memory/work is bounded by that collector count times the same per-entry caps.
A collector lease is non-preemptible, including before its first durable effect.
Retain its ID until BOTH its task and all its already-started blocking closures
finish: clone the lease into those closures, as `work::run` already retains the
proof permit until actual completion. Caller cancellation/quorum short-circuit
must not release the charge early or permit a duplicate collector while fsync
continues. Preserve independent `fee_collectors`, worker, read, transport and
peer bounds; do not multiply them as part of this change.

Successful completion or collector error/panic releases the active scheduling
charge once, after that lifetime ends, retaining the existing result/failure
observation. It never deletes durable rows, signs cancellation or releases funding.
A fresh exact retry after completed collector failure is a new local acceptance
only if no queued/active entry remains; prior durable facts still classify it as
a continuation. Pause keeps queued entries/age/charges. Pre-dispatch authenticated
terminal observation may remove a queue entry to the existing status path; a
read/storage/classification error keeps the entry and fails closed, never demotes
it to ordinary. Shutdown drops only ephemeral queue/registry ownership after
joining owned work; writer recovery/retries remain authoritative after restart.

### Obligation classification and concurrency boundary

The current `collecting` set is bookkeeping, not an obligation oracle. Current
`DurableWriter::inner` serializes `State::{local,intents,votes,outbox,financial}`,
guarded events and retained store artifacts. A committed `Ledger` snapshot or
`health_snapshot`/backlog count alone omits private signing duties. Use the
following classification for each queued ID and exact candidate:

| State / authoritative evidence | Scheduling treatment and preserved owner |
| --- | --- |
| Full matching historical receipt (first local retained variant, as current `complete_receipt_matches` requires), not yet committed | Complete-receipt continuation tier; relay remains eligible under consensus readiness through a financial-only pause. `collector::publish_receipt` and runtime checkpoint relay retain exact validation/retention. |
| Durable local Reserve intent/reservation, any partial Reserve/Publish vote or pending outbox/continuation; authenticated learned RC/exclusion; conditional binding involving this candidate/target | Reserved/partial-duty continuation tier for an explicitly accepted SubmitPayment. Inspect `State::intents/votes/outbox/financial`, `LocalState::{has_reservation,conditional_bindings}`, learned exclusions and retained RC/group records, including imported H01 history. A missing complete certificate never makes partial signing disposable. No new permission to sign follows. |
| No known local duty under the serialized read | Ordinary scheduling candidate with UNKNOWN remote exposure, never “globally unprotected.” It may be fee ordered locally, but cannot be evicted/cancelled/unlocked or used as proof of remote absence. Collector lookup still discovers/verifies remote retained RC/receipt before new work. |
| Active collector, including unknown remote responses or detached durable worker | Already transferred active lease; never reinsert/re-auction or start a second collector. Writer remains sole authority for exposure, conflicts and fresh emission. |
| Peer Reserve/Publish/ConditionalPublish, retained FeeGroup API retry, publication/recovery relay | Separate existing bounded route, not a new ordinary queue item. Preserve worker waiting/retention and fresh emission checks. Reserve-only or certify-only retention alone must not enqueue/publish a target or optional group. |
| Authenticated applied/terminal state | Existing terminal reconciliation/status owns the outcome. Retain private intent/signing history; no queue-derived refund/unlock. Conditional retirement remains target-terminal protocol logic. |

Construct a **narrow read-only writer admission view** for a bounded supplied set
of IDs, with a synchronous queue-update callback executed while the existing
writer mutex remains held. It returns only classification/readiness facts and
exact retained bindings, never mutable financial state or a signing capability.
Index/lookup existing state and records; do not scan all history or add a durable
classification index/journal. Add a narrow read-only `LocalState` accessor in
`protocol_conditional.rs`: look up a contribution through the existing
`conditional_by_contribution` map, and a target through exactly eight
`conditional_slots[(target, slot)]` probes (slot0..7), resolving each statement in
`conditional`. Do not use the lifetime `conditional_bindings()` iterator in the
queue view. Preserve terminal/retired classification and imported H01 bindings;
reserve-only is protected funding, not unconditional Publish authority or automatic
relay eligibility.

Replace all collecting/queue access with one node admission-state mutex. Fixed
lock order: **writer -> anchor admission fence -> node queue/active state**.
Add a narrow synchronous read guard to the existing
[`anchor_sync::Admission`](../crates/cec-node/src/anchor_sync/admission.rs) so its
pause generation cannot change across insertion/dequeue. Publish node `ready`
updates under the node admission mutex (including monitor and shutdown), and
check readiness inside that critical section. Never call a writer method while
holding queue/fence locks; never await, verify a proof, fsync or use network I/O
inside the callback. Bounded metadata/retained-row reads belong to the writer
view before queue locking. Convert current lock-then-`require_submission_ready`
code to this order; the current collecting->writer nesting must not survive.

Admission and every dispatch reclassify the entire bounded queued candidate set
under that same serialization before choosing the highest eligible entry. Peer
and collector persistence therefore occurs wholly before or after the queue
transition on the writer mutex. A later durable mutation is observed at the next
dispatch; it cannot cancel or preempt an active lease. Financial readiness comes
from that locked writer's actual handover state; complete historical receipts
retain their existing exception. Consensus pause keeps all queued rows; financial
pause keeps new-signature/reservation work queued while eligible retained-receipt
relays can proceed. Resume wakes the queue (bounded 250ms fallback remains) without
requiring another incoming payment, resetting age or extending deadlines.

Known durable continuations cannot fall behind newly paying queued work. Separate
publication/checkpoint/recovery relays keep their existing capacities and routes;
new optional queue work cannot consume or redefine reserved consensus completion
capacity. External proof requests still fail fast, while the bounded collector
set retains its existing worker wait semantics. Do not claim general starvation
freedom, public overload resistance or completion during loss of quorum from this
increment. Remote duties not yet learned keep exact existing peer/recovery paths;
local scheduling never determines their validity or safe release.

### Future edits, checks and stop

One implementation owner: `cec-node::{lib,runtime,work,collector}` and a small
queue module; `anchor_sync/admission.rs` for the fence read guard;
`cec-store::writer` plus its `lib` exports for the serialized read view only,
and `cec-core::protocol_conditional` for the bounded read accessor just specified.
Reuse `cec-crypto::CheckedPayment` and NAM resource/rate APIs. Keep common monetary,
conditional and proposal evaluators unchanged. Update tests that construct Node
with FIFO/collecting fields, plus maintained guides. No wallet rewrite, fee engine,
new protocol journal, public admission profile or automatic fee increase.

All rows below are **NOT_RUN in P8**; their selectors are future selections, not
claims of execution or automatically renewed historical permissions.

| Smallest future check | Concrete source/selector and discriminating result |
| --- | --- |
| Verified ordering / tie / dedup / caps | New focused queue tests using opaque metadata from genuine verification for a valid case; `cec-nam::fee_selection::tests::exact_rates_include_cross_product_overflow_and_zero` is existing arithmetic coverage. Cover unequal rates, exact rational ties, zero, stable full-ID fallback, duplicate at saturation retaining age, changed binding, independent count/byte/work +1 and arithmetic/ordinal overflow. Invalid high-fee candidate never enters. No repeated calibration. |
| Concurrent acceptance / dispatch | New node tests at the actual SubmitPayment queue boundary, with deterministic latches: two exact submissions yield one entry; two distinct admissions cannot overbook any budget; peer durable intent between validation/insertion or before dequeue reclassifies before selection. Race admission with readiness/pause and verify no reverse lock nesting or duplicate active lease. |
| Pause/resume and protected takeover | Adapt `runtime::tests::queued_admissions_survive_pause_and_resume_without_other_traffic`; existing `low_disk_tests::genuine_collector_readiness_handoff` / `readiness_handoff_tests::run_case` provide genuine handler/retained-artifact patterns. Financial pause keeps ordinary work/age; complete receipt still relays; resume dispatches without new traffic. A local-empty/remote-retained RC/receipt is discovered, not cancelled. |
| Cancellation / partial durable work | Extend `work::tests::quorum_cancellation_keeps_capacity_until_worker_finishes_then_retention_runs` and timeout/error/panic cases to active-ID/charge lifetime. Partial Reserve, conditional target dependency, retained Publish and failed collector keep exact durable duties. A duplicate cannot create another collector while the original blocking closure still owns its lease. |
| Representative changed-interface integration | Use one fresh authorized current NAM2 fee-bearing Transfer through real Node SubmitPayment verification -> queue -> collector/guarded writer, plus an invalid-proof refusal and one retained exact retry. Reuse current `cec-store/tests/nam/fixture.rs` and node readiness fixture patterns; supply genuine current context/policy/proof, not sender metadata or DATA money. A small second verified contender establishes actual dispatch order; do not require a whole native chain merely to observe local queue scheduling. |

Reuse NAM S11's `conditional::genuine_conditional_group_handover_stage_reopen_and_retired_funding_reuse`
(integration target `nam`) and S10/S12 financial/replay evidence at their recorded
scopes when unchanged; rerun affected integration only if the writer view/edit
could invalidate it. Source-inspect preserved ABCI mandatory/group ranking;
a broad native chain, provider campaign, overload matrix or benchmark requires a
concrete remaining question and matching authority. No retained private instance
is a new test fixture.

Future execution must follow [AGENTS](../AGENTS.md) and
[test efficiency](test-efficiency.md): one coordinated build owner;
`CARGO_BUILD_JOBS=16` and Cargo `-j 16` before `--`; compatible caches and optimized
binaries with actual source/lock/features/source-including-worker/object provenance.
For any genuinely new compatible isolated chain authenticate **12000ms and
EPOCH_BLOCKS=5** together; preserve historical specialized profiles and production
constants. If providers become necessary, verify actual read-reuse implementation
`9c89aef34c1eeb4cd7424935f3481f694a6da9d6` or equivalent/successor in the binaries
that execute, with full fresh locked audits, corruption/current-authority checks,
response/accounting bounds and WAL durability. Historical S06/NAM permits grant
no S09 run authority. None of these execution steps runs in P8.

Done means this one local admission path schedules and accounts correctly, with
the stated genuine case/refusals and protected concurrency evidence, maintained
docs, separate scoped commits and handback. Stop there. Eviction, new economics,
additional admission classes, public rollout and broader S08/AT qualification
remain separate instructions. Keep zero minimum/no guaranteed free lane, exact
original payment bytes/fees, independent authorized additions, eight-slot limits,
atomic exact-once settlement, private protection and terminal-only recovery.
Busy means local not-admitted availability, never cancellation, global invalidity,
a positive fee floor or permission to unlock. No ciphertext charges.

OPEN-10/20/21 remain open, L01 observation-only, jail/unjail and Treasury payout
disabled, Z1/Z2 UNRESOLVED; whole S07/S08 unqualified. P8 stops before P9 or
S09 execution; S09 starts in a new session only after a subsequent instruction.

[nam10]: https://github.com/echo28303/cec-support/blob/d6c088068ab639cc914507fafe050976ec7fa5be/reports/CEC-NAM/S10/SUMMARY.md
[nam11]: https://github.com/echo28303/cec-support/blob/d6c088068ab639cc914507fafe050976ec7fa5be/reports/CEC-NAM/S11/SUMMARY.md
[nam12]: https://github.com/echo28303/cec-support/blob/d6c088068ab639cc914507fafe050976ec7fa5be/reports/CEC-NAM/S12/SUMMARY.md
[nam13]: https://github.com/echo28303/cec-support/blob/d6c088068ab639cc914507fafe050976ec7fa5be/reports/CEC-NAM/S13/SUMMARY.md
