# Shared NAM/DPoS fees

This is the maintained shared fee contract introduced in S10. The shared arithmetic is
[`cec-nam::fees`](../crates/cec-nam/src/fees.rs), the canonical body/proof mapping is
[`cec-nam::operation`](../crates/cec-nam/src/operation.rs) and
[`cec-nam::proof`](../crates/cec-nam/src/proof.rs). The
[common evaluator](../crates/cec-ledger/src/state_view.rs) owns application through
the [group evaluator](../crates/cec-ledger/src/fee_market.rs). Actual evidence and
role applicability belong to the
[S10 report](https://github.com/echo28303/cec-support/blob/e2eb4240cfac9eab8f03cfcf505fc2a1fadca927/reports/CEC-NAM/S10/SUMMARY.md). Public/default
activation remains disabled. Current assembled
[S12 acceptance](https://github.com/echo28303/cec-support/blob/e2eb4240cfac9eab8f03cfcf505fc2a1fadca927/reports/CEC-NAM/S12/SUMMARY.md)
records actual fee12 at F12 and holding0 after exactly-once consumption with
subsidy48,000,000. It did not rerun all S10 ranking/late-retirement variants.
The [S11 report](https://github.com/echo28303/cec-support/blob/e2eb4240cfac9eab8f03cfcf505fc2a1fadca927/reports/CEC-NAM/S11/SUMMARY.md)
owns current component checks and bare-contribution/cache refusals. These are
separate evidence scopes, not a new fee or DPoS qualification.

## Offers and funded effects

The consensus minimum is zero. Each operation authorizes one exact `fee: u64`
in native CEC atoms, not a gas allowance or a timer-dependent debit. A zero
fee grants no guaranteed free lane. Advice cannot increase an approved fee.
PNDR ciphertext replication and service funding are separate from this charge.

For every asset a, the joined bounded-integer relation enforces:

```
inputs[a] + authorized_mint[a]
  = outputs[a] + authorized_burn[a] + (fee if a == CEC else 0)
```

Supported existing profiles retain NAM2. The isolated
[B10-P1 capability](dpos-b10-admission-deadline.md) selects NAM3 with an explicit
proof/authorization-bound first-admission policy; neither grammar is a fallback
for the other profile. Both have at most three real inputs and seven real
outputs INCLUDING CEC funding/change. A finite candidate first commits its exact
admission permission without collecting its fee; only actual monetary settlement
collects the approved fee once. Proof bytes are bounded at65,536 and must
be consumed completely by the current verifier. Unsupported old bodies/proofs
refuse without conversion, reset, a second reader or a legacy profile.

| Kind | Funding and authority |
| --- | --- |
| Transfer | Real owner-secret note proof; token-only fee0 selects no CEC. |
| Register / Rotate | Fee0 has no artificial input/output/proof. A positive offer proves real CEC funding/change bound to the complete control intent; admission/current issuer authorization covers the completed body and proof. |
| Mint | Fee0 preserves genuine inputless token issuance. A positive offer adds independently owned CEC inputs/change in the same joined proof. CEC cannot be minted; token value cannot fund a fee. |
| Burn | Current issuer nonce/signature plus real issuer-held/returned token spend and named retirement; positive fees require separate CEC funding. A full fee0 burn may have no output. |
| Supported DPoS user action | A genuine claim proof and, for a positive offer, a joined liquid CEC funding proof both bind the same complete body intent. Claim nullifiers/payout and fee nullifiers/change have distinct positions in the bounded union. Pool backing, projected payouts and claim units are not arbitrary fee funding. |
| Local S03 swap funding/claim/refund | One raw joined proof preserves full principal and separately owned CEC fee inputs/change. A prior committed ordinary transfer can pre-fund a zero-CEC claim payer. No same-checkpoint self-funding; swaps are not conditional-sponsorship targets. |
| Automatic native economics | No user fee payer. Its work consumes reserved checkpoint capacity. |

Issuer/admission authority and monetary ownership remain separate checks. Supply
policies, lifetime caps, issuer-managed authority, nonces and rotation rules are
unchanged. Burns do not replenish lifetime capacity. Unfinished staking action
classes remain closed; this contract does not activate paused swaps or new
issuer powers. A standalone claim proof is not a NAM candidate.

## Manual additions and immutable targets

The separately selected [B10-P4 conditional admission](dpos-b10-conditional-admission.md)
extends current explicit owner deadlines through the existing conditional path.
The [D07 owner amendment](dpos-s01-owner-decisions-v2.md#d07--open-18) selects
manual acceleration with explicit approval and user-set limits for the initial
synthetic testnet release candidate.

Anyone may manually offer their OWN CEC against an ordinary Transfer with a
real input. No target-payer relationship, target-owner co-signature or stable
wallet identifier is required. Knowing a public target never authorizes its
funds or changes its effects. Register/Mint/Burn/Rotate/native issuance/swaps/another
contribution cannot be targets.

The target candidate, final ID, proof, approvals, recipient amounts and private
frames remain byte-identical. A `FeeContribution {target, exclusion}` has its
own completed candidate ID, positive fee, independently proved CEC inputs and
optional CEC change. The target completes first, then its ID is an input to
the contribution intent; there is no circular final-ID dependency.

Eligibility requires a genuine still-active Reserve quorum certificate for the
exact monetary target under its authenticated network/bootstrap/genesis/proof/
policy and weighted authority. Local reserve intent, a timeout, block omission,
a status response and a syntactic digest are insufficient. The evidence ID is
the framed `NAM/exclusion` digest of context identity, target ID and complete
canonical certificate bytes (nonempty, at most32,768 bytes). Certificate variants
do not create another target or another funding entitlement.

The complete target/addition input union must be pairwise disjoint, accepted
under the authenticated pre-checkpoint root, unspent and consistent with seals,
recovery and retained exclusions. Target outputs or other same-checkpoint new
notes cannot fund an addition. Unknown outcomes retain guards.

## Conditional signing, slots and handover

`Phase::ConditionalPublish` is distinct from ordinary Publish. The selected
conditional ID is the framed digest under `CEC-NAM-conditional-publish` of
`(NAM context identity, target ID, contribution ID, exclusion ID)`. The voted
statement additionally binds slot0..7 under `CEC-NAM-conditional-slot`. Its
meaning is collect only WITH this exact target in the SAME committed checkpoint.
An ordinary Publish signature never authorizes an orphan contribution.

Before emitting a vote, the existing financial writer durably reserves the
funding conflicts, target/slot key, exact facts/dependencies and completion
capacity. Each writer forbids different statements in one target slot. Weighted
quorum intersection then prevents two certified occupants of a slot, so eight
slots bound the GLOBAL certified obligation set. Pairwise intersection plus a
local count alone would not prove this. Exact retries use the same slot and
signed bytes. Slots do not recycle while pending; low-rate donations can consume
availability, an explicit tradeoff of eight slots/no cancellation.

Admission plans the complete prospective H01 projection, including a previously
unknown target, before mutation/signature. Exact dependencies, slot bindings,
funding exclusions and reserves survive durable reopen and H01 manifest/install/
release. Imported bindings are checked against actual monetary candidates and
Reserve dependencies, not report assertions. A new signature from an old Reserve
requires the exact target and authority intent carried by qualified installed
H01 state; the old certificate alone cannot appoint a current writer.

Immutable cryptographic checks and live authority checks own different trust
boundaries. Historical signed replay resolves the authenticated historical
weighted authority and rechecks current monetary pre-state. The financial writer
separately enforces current qualification, readiness, imported signing history
and safe emission of NEW signatures. A cached proof/certificate result is not
fresh authority, terminality or permission to unlock.

## One native atomic group

The current FeeGroup envelope retains the target candidate/Reserve, optional
ordinary Publish evidence and selected conditional entries. The original target
ID is the outer entry identity. Target first, additions in strict full-ID order;
outer entries retain canonical ID order. Global flat sorting cannot scatter a
group or apply its addition before its target.

CheckTx, proposal selection/validation, FinalizeBlock, paged persistence, replay
and receipt extraction use the same evaluator. All members validate against one
authenticated pre-state and combined conflict set. Missing/invalid members,
duplicate operation IDs/nullifiers/commitments, stale context/authority, orphan
contributions and contributions after target finality refuse without partial
notes, fees, registry or pool effects. Stage does not activate anything; guarded
Activate joins the complete result once. Sender-declared work is never authority.

A settled target permanently disables EVERY uncollected addition, including a
certificate learned later. A committed historical contribution row is DATA, not
permission for standalone admission; ordinary admission refuses bare additions
before its settled-payment cache. Supported committed conflicting-spend
invalidation
has the same retirement effect. Only the relevant conditional effective guard
retires; immutable signing history/tombstones and unrelated exclusions remain.
An uncollected change is never appended, credited or minted as a refund. After
authenticated terminal reconciliation, a new approved spend may reuse the
original uncharged input, and cannot revive the old authorization. Local refusal,
collector failure, elapsed time or one absent block cannot release it. There is
no expiry, cancellation, arbitrary rejection certificate or release RPC.

## Work, capacities and selection

ResourceUsage has seven shared dimensions:

| Dimension | Work counted |
| --- | --- |
| public_bytes | Exact canonical candidate/evidence/group/checkpoint bytes and native transaction length framing, each once. |
| decode_items | Kind/input/output/signature/enclosing structured records. |
| monetary_proofs | Each actual current proof instance, including both claim and liquid funding when present; no phantom spending signature or repeated membership proof. |
| auth_signatures | Required issuer and enclosing quorum signatures, including cached verifications. |
| state_queries | Logical reads/writes not represented by dedicated nullifier/append terms; root, applied/terminal/holding/registry and automatic economics work. |
| nullifier_writes | Real consumed input writes. |
| output_appends | Real appended outputs; no dummy slots or uncollected change. |

The common evaluator counts complete entry overhead once and reserves common
checkpoint/effective-pool/request/source/holding/snapshot work once. Dedicated
writes are not duplicated as generic state writes. Mandatory reward, handover
and completion capacity remains available before optional traffic. Failed
validation consumes local work but creates no fee entitlement.

The measured DEVELOPMENT policy is in
[POLICY.json](https://github.com/echo28303/cec-support/blob/e2eb4240cfac9eab8f03cfcf505fc2a1fadca927/reports/CEC-NAM/S10/POLICY.json): weights
`[1,63,884499,812,1349,84929,134442]`, independent byte limit131,072 and work
limit40,000,000, policy identity
`fd5d41eadb2214e341ccb2cbfcc66427490d53b2aabb7f13453e546b83cdef49`.
Weights use positive integer ceilings with a100ns normalization and2x margin.
One conservative monetary-proof weight deliberately overprices cheaper claim
proofs; cache hits retain identical deterministic units. Measurements distinguish
setup, fresh proofs, warm/cold verification, decoded-cache-cold state, durable
index writes and private protection. This workstation is not low-end hardware;
the samples establish neither p99 nor throughput.

Policy identity binds seven little-endian u64 weights, byte limit, little-endian
u128 work limit and fixed u16 eight-slot bound under the framed
`CEC-NAM-resource-policy` digest. Arithmetic is checked u128; both limits apply.
The current u64 economic source is checked before promises/selection, not
truncated at FinalizeBlock. A policy replacement requires draining every pending
obligation to authenticated terminality and a fresh context; no repricing or
dual-policy evaluator is supplied.

Ordinary Publish/completion obligations retain terminal-priority/ID ordering
and precede optional groups. Fee rates apply only to contestable Reserve-backed
groups before unconditional publication. Rate = exact total selected eligible
fees / complete selected group work. Every addition pays its own denominator;
common checkpoint work stays in residual capacity. Exact continued-fraction
integer comparison avoids overflowing cross products. Ties use full target IDs.

A bounded subset search (at most256 for eight additions) reuses verified members,
retains target-alone and selects feasible beneficial additions. A spammy low-rate
or oversized addition cannot make target-alone worse; omitted additions earn no
priority. Consensus validates groups/funds/certificates/capacities, never unseen
mempool preferences or a proposer's local fee ordering.

The closed S10 and S12 development permits additionally bound optional selection to
3,150,000 work/131,072 bytes per opportunity, preserving the full mandatory
budget. Explicit local availability windows may hold Reserve-only traffic while
private work completes. They do not alter payment bytes, guards, consensus
validity, authority or fees. Restart defaults closed; after an optional finalized
group the window closes until explicitly reopened under current local control.
This scheduling seam grants no public activation or cancellation right.

## Conserved fee source and the existing DPoS consumer

For each committed engine block b:

```
F[b] = sum(exact authorized fees of operations actually settled in b)
fee_holding_debit[b] = F[b]
sum(pool_allocations[b]) = actual_subsidy[b] + F[b]
```

The [common finalized evaluator](../crates/cec-ledger/src/state_view.rs) credits
FeeHolding, checks the u64 source conversion, calls
[`staking.finish_finalized(subsidy, fee_atoms)`](../crates/cec-ledger/src/staking/scheduler.rs),
records
consumption and debits this block's holding in the SAME prepared transition.
The holding key uses authenticated engine block hash before application-state
hashing, avoiding a circular key. Existing applied identities prevent repeated
collection; retry/reopen cannot distribute twice. Without authenticated native
economics, the existing holding remains conserved; there is no wallet debit API.

The [existing commission contract](dpos-commission.md) allocates combined S+F
ONCE under the finalized block's effective positive-power vector, largest
remainders and full pool-ID ties, then applies its Q4096 commission/reserve/carry
rules. Funding records retain S and F separately. Fees are existing CEC, not new
issuance. Current `collected_fees_atomic` is outstanding/unallocated holding,
not historical gross fees; zero after allocation does not mean no fee occurred.
Claims/historical counters must not be added again as assets. The S12 result
therefore records both historical fee12 and outstanding holding0. Its source and
actual executed-role provenance remain in that report; the final HEAD does not
mean every role was rebuilt from it.

This shared consumer does not complete the DPoS program. The separate
[P9 result](https://github.com/echo28303/cec-support/blob/e2eb4240cfac9eab8f03cfcf505fc2a1fadca927/reports/CEC-DPoS/S06-P9/SUMMARY.md)
is maintained-core/guarded-archive development evidence; native claim, broader
protection/recovery and public activation remain separately selected gates.

## Owner approval, private protection and recovery

One maintained owner API, encrypted intent/outbox and prover retain per-asset
amounts, exact CEC offer, explicit approval, policy/work advice, command identity,
target/evidence/slot, original candidate/proof/frames and funding locks. A manual
addition needs public target/evidence plus the contributor's own funding, no
recipient opening or target private authority. Advice uses bounded authenticated
recent history and exact-file corroboration across configured nodes, deduplicates
blocks and refuses stale/foreign/conflicting data. Missing data means explicit
manual/zero choice, not fabricated confidence. Advice freshness uses native Unix
time separately from signed PNDR service time.

The ten-second advice probe window covers configured-node checkpoint requests.
The subsequent protected-selection validation keeps its existing provider bounds
and the original caller deadline; its time is not charged to a completed probe.
Neither deadline is renewed. Stale, foreign or conflicting observations and
failed protection checks remain refusals, and advice never changes the offer.

The local S06 advice path also recognizes Comet's `canonical:false` to `true`
RPC metadata change after a head becomes historical. Exact file hashes remain
the first comparison. Only that structurally identified boolean token may change
when reproducing the authenticated original hash; all header, signature, envelope
and other bytes remain exact. Ambiguous envelopes and other mismatches refuse.
Original retained files are never rewritten, and other profiles keep exact-file
comparison.

The ordinary owner guarded release is the private-protection trust boundary:
all real change and required sender/private recovery dependencies must be
protected before dispatch. Fee-only/no-change still retains/protects its durable
intent. As with ordinary SubmitPayment, the consensus node verifies monetary and
financial authority; its proof/certificate does not itself prove private PNDR
delivery. No second node-side private recovery verifier is introduced.

Uncertainty queries/reconciles exact retained bytes before further dispatch;
no new proof, fee, candidate or financial signature is authorized by a missing
reply. Completed conditional evidence is retrieved before recollection. Ordinary
Reserve-only continuation revalidates its already retained original certificate
and target under the current protected view and the unchanged release fence,
then returns those exact bytes without another Reserve RPC or quorum collection.
Invalid known evidence refuses; it never falls back to recollection or replaces
the immutable certificate with another valid signer subset. Ordinary
reopen and encrypted pending/terminal archives preserve the same exact mapping.
A recovered pending copy stays guarded until authenticated reconciliation;
retired-uncollected differs from collected and unobservable. S09's unchanged
restore/FENCE mechanism remains owner authority; restoring rows or hashing a
public target does not create a writer.

Simplification: one current grammar/relation, writer, resource model, native
entry path, owner outbox and existing pool consumer. Displaced fee-zero guards,
old body readers and duplicated calculations are removed with their callers.
There is no fee wallet, automatic escalation, fee-burning conversion, second
reward accumulator or parallel monetary engine. Retained history stays intact.
