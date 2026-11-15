# Successor lifetime proposal — for review

2026-11-15 UTC. Owner direction: **“Develop a successor design for review.”**
This is a prospective design, not implementation or authority for another primary.
The published [P7 result](dpos-b10-lifetime-continuation.md) remains PARTIAL at
source `0323afaf35189b7d056fa4845c49cb3b75e40b2f` and support
`917a15ce25a99fec2f1b5512ef84cab3fbbcfe9f`. Preserve its keys, original payments,
approvals, locks, private decisions and failed attempts unchanged.

## Recommendation and review decision

Replace the **fixed final block height** in a future context with a **finite
financial admission bank, prepaid completion duties and bounded retained
checkpoints**. Block progress must remain available for previously funded rights
after new financial admission closes. Economic heights, actual clocks, ownership,
fees, supply and signatures keep their existing meanings.

Removing the final height also requires an explicitly approved prospective native
signing/operational-authorization rule before effects. A checkpoint cannot renew a
signing allowance. Existing P7 H32 and every used run's limits remain absolute.

This requires more than another finite-window token. Three obligations must be
proved before this construction can be implemented honestly:

1. A bounded current state is sufficient for every future permitted transition,
   including a dormant owner's old claim and automatic economics.
2. Removing a public prefix preserves its validity guarantee, while removing a
   private prefix preserves every future signing restriction under the same key.
3. Every permitted durable transition fits storage that fresh work cannot consume.

**Recommend preserving independent genesis validity.** Public prefix removal must
therefore carry a recursively verifiable proof of the existing transition
relation. Do not silently substitute a trusted snapshot. This is a new proof
system dependency, not an existing B08 feature; its feasibility and cost remain
unproved. Private compaction also needs an explicit retention-contract amendment.
The next review can approve bounded feasibility work on these obligations; it
cannot yet approve a financial run or declare the lifetime problem solved.

If that architectural cost is unsuitable before testnet, the honest alternative
is to retain P7 PARTIAL. A smaller trusted-checkpoint construction is described
below for an explicit owner decision, not selected by this proposal.

## Why a pause or larger terminal height does not close the gap

The existing vesting schedule is height based: `10 + 45 × 172800 = 7,776,010`.
Waiting at H32 cannot make the last tranche eligible. A much larger finite
envelope still permits an owner to wait until after its final block. Claims and
escrow refunds also require actual committed clock observations, not nominal
12-second cadence. Automatic native economics continues to create accounting
work while blocks advance; an empty user queue is not zero obligations.

Quiescence remains a useful operating state: stop new exposure and wait without
replacing rights or clocks. It is not an unconditional finite terminal delivery
route. A resumed native signer must use new heights and its original H/R/S history;
it cannot restamp a previously signed commit. Current financial trust expires
after five days; `renew` cannot revive an expired anchor, and existing `rebootstrap`
requires an independent pin and genuine full replay. None of these clocks renews
merely because a process restarts.

There is also a direct retention conflict. If each native block needs a retained
nonempty decision/history record, an arbitrarily long supported future requires
arbitrarily much retained storage. A quota can stop writes, but that stop can
strand the very rights that need a future block. Moving records to an archive
does not bound total retention. One must change the retained representation, the
verification contract, or the supported obligation semantics. This proposal
changes representation through explicit, checked compaction; it does not expire
rights or change economics.

## Financial admission and completion bank

A new inactive semantic profile would declare checked byte, row, work and
durable-transition budgets before effects. No numerical public defaults or new
fee policy are selected here. These budgets are independent of native height.

Canonical committed state owns a **global** admission allocation. The existing
per-writer union of known original IDs is a local safety check, not proof of a
global admission cap. A new original's admission must irreversibly allocate a
unique slot and its complete prospective cost before any financial signature.
The existing signed `ThroughHeight(D)` / `NoExpiration` contract remains separate:
NoExpiration bypasses neither admission allocation nor storage checks.

Every allocation includes a finite graph of allowed successors: exact original
financial phases, bounded authority/handover changes, owner publication states,
typed claim/escrow completion branches, recovery and final authentication. A
repeated selection or retry cannot mint another slot. UNKNOWN keeps the slot and
all reservations. An abandoned approval is not capacity returned to the bank.

The finite-graph claim must include rights created by later automatic economics,
not only rights outstanding when admission closes. If unchanged economics can
require unbounded distinct later claim payouts, a finite completion bank plus
retention of every financial decision/output cannot cover them. That is a
specific counterexample to this construction: stop before implementation unless
a sufficient representation and completion-allocation argument resolves it.
A recursive validity proof alone does not provide the missing output/debt space,
and no reward cutoff or forced owner exit is selected to evade the issue.

Genesis must prepay otherwise unrequested rights, including all 45 independent
vesting deliveries, unconsumed adoption entitlements, Active claim rights,
commission/carry obligations and their supported descendant branches. Current
`completion_work` returns zero for some ordinary Active metadata; that value
cannot establish absence of a latent owner right. Define conservative,
proof-updated obligation counts and dependency pins for all supported metadata
classes. Public statement metadata permits such accounting; it does not reveal
the private commitment-to-nullifier linkage or enumerate all owners.

After fresh admission closes:

| Operation | Supported route |
| --- | --- |
| Transfer and FeeContribution already allocated | Exact original continuation, unchanged bytes/proofs/approval/H/D and current guards. |
| Register, Mint, Burn, issuer Rotate and DPoS administration | Already allocated original and bounded promised continuation only; new operations require remaining admission capacity. No nonce or supply-policy reset. |
| Adopt, Request and later claim transitions | A proof-checked, prepaid genesis/claim right and a bounded permitted successor edge. No unrestricted Split/Move/entry that expands debt. |
| Vesting | Exact original tranche source, eligible original height, current owner proof and its separately prepaid delivery edge. Consuming one tranche does not consume the other 44. |
| Escrow Claim/Refund | Exact funded `(C,N)` promise, one unconsumed terminal branch, original clock/reveal conditions and current authorization. A competing new original is not automatically prepaid. |

Both canonical permission admission and the serialized writer must check the
same typed classification. P7's writer completion exception alone is insufficient:
the current canonical marker gate closes all new finite permissions. A late owner
may generate a new proof for its prepaid right, but cannot import P7 money into a
new context or relabel unrelated fresh work as completion. Any required fee
funding/output/dependency capacity must already be included in the allowed graph.

No terminal-complete status follows from an empty queue. Report outstanding rights
separately from financial UNKNOWN and operational readiness. Eventual completion
remains conditional on owners, quorum, genuine clock/height progress and required
external evidence becoming available; storage exhaustion must not be an additional
reason to lose an already allocated route.

## Bounded public state and checkpoint

Finite financial admissions and prepaid successor edges bound notes, nullifiers,
receipts, permissions, financial certificates, token/admin history and original
bytes. Retain those exact objects when future validation needs them. Native
height is a checked coordinate, not a 64-bit resource allowance.

Native history and automatic economics still require a sufficient-state design.
For each historical field, specify the bounded current aggregate, the finite
dependency pins for dormant rights, or the retained evidence window that replaces
its full prefix. Do not assume current staking serialization is bounded once H32
is removed. Reward/fee carries, liability/capture histories, scheduled authority,
historical keys, tombstones and trust rules must produce the same future results.
If any required history cannot be represented this way, this construction stops
at that exact unresolved lemma; a root hash cannot replace missing data.

A public checkpoint would bind:

- Original network, NAM/native genesis, configuration, proof and resource IDs;
  exact cut F, canonical state root, counters and consumed admission bank.
- Current/next authority, scheduled changes, trust/evidence floors and all
  outstanding genesis, claim, escrow and financial dependency commitments.
- Complete bounded state objects with availability sufficient for every supported
  dormant owner; a commitment without retrieval is insufficient.
- Signed F+1 authentication and a validity proof from the original genesis or the
  previously verified checkpoint, covering the exact native/application transition
  relation, proof/signature checks, money and resource rules. Authority at F+2
  must be derived correctly before any later signature.

The recursive proof certifies public validity only. It neither recovers private
signing history nor grants a new identity, context, admission allocation or local
execution permit. Ordinary consumers must verify the complete checkpoint and
suffix under their independently selected original context.

**Explicit alternative requiring a changed guarantee:** initialize from an
independently selected trusted public checkpoint and validate only its suffix.
This is smaller than a new validity-proof system, but gives up independent
genesis-validity recomputation for the removed prefix. Quorum signatures by
themselves do not prove the application's state transition was valid. Current
B08 snapshots, `verify_pin` and `rebootstrap` do not implement this alternative.
It must not be selected by calling it ordinary snapshot reuse.

## Private checkpoint and durable transition slots

Keep all financial decisions and exact required originals within the finite
admission/completion allocation. A private checkpoint may compact only information
proved irrelevant to every permitted future action; “settled” or “old height” is
not that proof. Explicitly preserve reservations, partial/complete votes, exact
retained certificates, conditional restrictions, historical authority dependencies,
UNKNOWN, approval/outbox state, irreversible signing floors and nonce allocations.
Missing or incomplete private authority still forbids signing. A public checkpoint
cannot instantiate an old private writer.

The same exclusive owner prepares a checkpoint, authenticates its source once,
writes and syncs the new generation, then atomically selects it with the original
guard's durable sequence/floor and DB state. Keep the predecessor until selection
and reconciliation are complete. A crash must select the old complete generation
or reconcile the exact new one; it must never combine a new DB with an old signing
floor. Retired generations must be rejected without trusting a mutable boolean.
Do not assume that a highest native H/R/S replaces all financial signing history.
The anti-rewind argument must state its external/private pin assumptions and
preserve the current protection rather than inventing rollback immunity.

Bound **semantic durable transitions**, not just transaction IDs. Existing
`keyed_variant(tx, rc)` storage and exact-Publish deduplication can retain different
valid certificate representations. A prospective rule should preserve the first
required full certificate per `(context, original, phase, authority)`; equivalent
alternatives are verified without another durable allocation. If an alternative
contains a new safety fact, it needs a separately priced slot. Necessary conflict
evidence is retained once and signing halts. Polls, ordinary refusals, repeated
opens and successful exact retries must not append new financial history.

## Physical storage ownership

For each store, enforce `used + proposed_peak + reserved_completion <= allocation`
with checked arithmetic under its owning lock before durable intent/signature.
The bank must cover journal framing, WAL/index/compaction peaks, public object
temporaries, two checkpoint generations, encrypted owner generations, proofs,
approvals/outbox, UNKNOWN, required failure evidence and recovery/halt space.
Reserved completion space cannot become fresh-work allowance after compaction.

Reuse the existing Guard framing/reconciliation, PageStore `PublicationGrowth` /
`PublicationPermit` and wallet indexed-store generation/completion guards. Install
one persistent aggregate accounting owner for each actual storage backend; do
not add a parallel accounting framework. Rejected/ambiguous publication must
reconcile the same reserved generation instead of creating unlimited new files.
Bound routine diagnostics separately; retain required safety evidence inside its
finite semantic slots. Historical P7 failure records remain untouched.

A dedicated fixed quota covering every owned store and log establishes a physical
fail-stop ceiling only. It does not prove completion capacity. RocksDB's current
buffer/background-job limits do not prove a WAL/SST/compaction peak envelope.
Before admission is enabled, either prove that envelope for the selected backend
and its protected reserve or select a bounded persistence layout whose writes
cannot consume another duty's extents. This is an implementation gate, not a claim
that an observed small database or preallocated spare file supplies that proof.

## Source owners and smallest next checks

| Boundary | Existing owner / prospective change |
| --- | --- |
| Canonical allocation and typed completion admission | [state_view.rs](../crates/cec-ledger/src/state_view.rs), [horizon.rs](../crates/cec-ledger/src/staking/horizon.rs), [monetary_capacity.rs](../crates/cec-ledger/src/staking/monetary_capacity.rs), [vesting.rs](../crates/cec-ledger/src/staking/vesting.rs). |
| Private decisions, duplicates and physical reservation | [writer.rs](../crates/cec-store/src/writer.rs), [guard.rs](../crates/cec-store/src/guard.rs), [financial_handover.rs](../crates/cec-store/src/financial_handover.rs), [store options](../crates/cec-store/src/lib.rs). |
| Public validity and retained-history contract | [observer.rs](../crates/cec-abci/src/observer.rs), [client_trust.rs](../crates/cec-abci/src/client_trust.rs), native observer/producer and wallet recovery-history reader. |
| Object and owner publication | [page_store.rs](../crates/cec-ledger/src/page_store.rs), [indexed_store.rs](../crates/cec-wallet/src/indexed_store.rs), protected DPoS/send/swap owner stores. |

Before another signed primary, a separately authorized feasibility slice should
produce three finite results: a field-by-field sufficient-state relation with
all-family edge examples; the public-proof/private-compaction contract with an
explicit anti-rewind argument; and checked backend peak/reservation ownership.
An emitted counterexample or exact unresolved lemma is a valid stopping result.
Do not start a generic proof framework, broad benchmark or long chain to conceal
an unresolved contract.

Only after those gates pass should an implementation packet select a new inactive
context and one fresh primary. Its smallest genuine trace should close fresh
admission, retain a nonzero latent right, cross an authenticated checkpoint with
actual interruption/reopen, then exercise that original right at a later original
height/time and settle exactly once. A missing proof/private generation and an
exhausted fresh allocation must refuse before effects. Existing unchanged family
proof/economic evidence can be reused at its original scope.

This proposal removes the idea of another cosmetic horizon increase or a second
selector framework. It preserves current economics and identifies the required
representation/verification amendments openly. D04, final public D05, D07, P8,
testnet qualification, activation and another primary remain unselected.

## Authorized feasibility follow-up — 2026-11-15 UTC

The owner subsequently authorized continuation of the recommended bounded
feasibility work. Its [checked results and exact remaining lemmas](dpos-b10-successor-lifetime-feasibility.md)
include finite subsidy exhaustion, three passing production/component
counterexamples, the public/private checkpoint relation and the physical reserve
gap. The successor is not ready for implementation; P7 remains PARTIAL.
