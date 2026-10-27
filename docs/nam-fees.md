# Current NAM fee and conditional contribution contract

S02 selects the engineering rules below under the current CEC development
mandate and the owner's explicit third-party contribution decision below.
This is the selected shared contract, **not a joint DPoS agreement** or
runtime activation. Contribution admission remains disabled until the complete
S10 conditional lifecycle exists. The canonical shared arithmetic is
[`cec-nam::fees`](../crates/cec-nam/src/fees.rs); operation bytes, kind/context
binding and proof/signature boundaries are in
[`cec-nam::operation`](../crates/cec-nam/src/operation.rs).

The historical S02 bounded local counterpart check on October 26, 2026 found source `main`
at `02e5695df68f847b9b0de77ea918939695506734` and support `main` at
`e9e855e008ddb5829f902809a61642bda84d844f`, the S01 handoff identities. The
committed source/support delta since that handoff is empty. Current local and
remote-tracking ref names, registered worktree metadata and relevant source/
support filenames reveal no DPoS/economics counterpart. S00's reviewed search
and affected seams are unchanged: no counterpart owner, reviewed
agreement, calibrated policy, consumer or adoption is established. This does
not prevent selecting shared engineering semantics. It does prevent claiming
joint acceptance. S02 introduces one boundary, not a second fee engine.

## Requirements, offer and payer authority

Confirmed owner requirements: CEC-only fees, zero consensus floor,
deterministic total-work accounting with independent byte/work capacity,
explicit authorization of every offered amount, and authorized additions
after initial exclusion to an unchanged target. A zero offer is valid; it
does not promise a free lane or immediate inclusion. An estimate cannot
increase a retained offer. Off-chain PNDR service funding is separate.

Each ordinary operation's `fee: u64` is the exact offered CEC atomic amount,
bound by its canonical body, proof statement and applicable issuer
authorization. For each ordinary asset, proved inputs equal proved outputs,
plus this fee only for CEC. Positive fees cannot be funded by a token burn;
token-only zero-fee transfers need no CEC input. Note/fee fields are u64;
all aggregate fee accounting is checked u128. Issuance and issuer-held token burns
have their separately authorized supply effects. Native protocol subsidy is not
an ordinary fee-paying operation and cannot become a fee component merely
because it has deterministic validation costs.

The S08 current wire shapes retain zero offered fee for registration, mint and
rotation. These are bounded development shapes, not permanent fee exemptions.
Positive offers on those kinds require an atomic CEC-funding extension to the
shared operation/proof/runtime contract in S10; an unrelated CEC payment or a
conditional contribution cannot supply it. Burn supports a positive CEC offer:
its joined proof conserves CEC inputs against CEC outputs plus that offer,
separately from the named token's public retirement. A full token burn with no
fee may have no outputs. Burn now requires the same current issuer sequence
and final proof-bound issuer signature as mint and rotation, in addition to
the real note spending proof.

The maintained cryptographic entry uses one joined, fixed 3-input/7-output
relation and one trusted verifier for transfer, contribution, mint and burn.
Each such candidate therefore counts one instance of that same monetary proof
class, including a no-input mint or no-output burn. A signature and canonical
bytes still count on supply/control operations with fee0. This is finite
development accounting, not calibration of the changed relation. The common evaluator counts the shared current-registry read/write and digest
work with its checkpoint state work, plus the candidate-local asset query and
real note/outcome effects. This describes required public work; fresh checks at
separate enforcing boundaries remain necessary. Cryptographic verification
alone enables no supply admission. Contribution and native-reward dispatch remain refused.

The owner explicitly selected: **"Anyone can add to the fee to increase the
total transaction fee, making it more attractive to validators"**. Therefore
manual third-party contributions are unrestricted by any relationship to
the target's payer. Each contributor must independently prove ownership and
authorize the exact CEC funding it contributes. Knowing a target ID permits
offering one's own funds; it never authorizes spending the target's or anyone
else's funds, changing target effects, or increasing a retained offer without
the contributor's authorization.

Only an ordinary `Transfer` with a real input can be a target. A contribution
cannot target registration, mint, burn, rotation, native issuance or another
contribution. Its production proof binds the exact completed target ID,
ordered independently funded CEC effects, exact offer, current context and
exclusion evidence ID. The selected owner-secret knowledge relation supplies
funding authority; no target-payer relation, new key, extra spending signature
or stable public wallet identity is needed. The public link from addition to
target is intentional. S04 implements these proof bindings; S02's syntactic
helpers do not prove ownership or spending authorization. Automatic escalation
and delegated spending remain outside this manual path.

## Immutable identity and funding

`FeeContribution` binds `target` and `exclusion`
alongside its context, root, ordered funding nullifiers, change commitments
and positive `fee`. The contribution's own final operation ID covers its
canonical body/proof and applicable authorization exactly as other operation
IDs do. `target` is the original final ID. Adding a contribution never changes
the target's ID, proof, outputs, private PNDR frames or existing obligations.
Derivation is acyclic: the target proof/ID completes first; a contribution
then binds that completed ID. The target does not depend on additions.

The current finite canonical shape remains at most three real inputs and
seven real outputs per operation; proof bytes are bounded at 65,536. There
are at most **eight** effective contribution obligations per target over its
pending lifetime, including collected/included IDs when evaluating retries.
An exact duplicate occupies the same slot. There is no cancellation/expiry
or slot recycling while the target is pending. S05/S10 enforce this bound
before signing a new conditional obligation; a scheduler may allow fewer.
The bound is a finite consensus contract, not measured fee calibration.

Funding is independently real, CEC-only and confirmed before the proposal:
all input memberships and owner knowledge prove correctly; nullifiers are
unique within each operation; the union of target and contribution funding
is pairwise disjoint and unspent in the authenticated pre-checkpoint state.
The evaluator also checks active exclusions, recovery/FENCE conditions and
other selected spends. Target outputs, target unfinalized change and another
same-checkpoint operation's newly created notes cannot fund an addition.
Every contribution change output requires the same complete protection,
recipient authorization, opening/commitment association and recovery retention
as an ordinary output. A contribution with no change is permitted when all
its funding is the fee. S10 must extend the existing owner runtime/outbox to
retain the linked durable intent and exact candidate bytes; there is no
fee wallet or prover.

## Initial exclusion and eligibility

The selected initial-exclusion event is a **verified `Phase::Reserve` quorum
certificate for the exact target, still active under authenticated current
state**. It is not local `reserve()` intent, a timeout, a wallet status,
publication evidence, omission from a block or final checkpoint inclusion.

This choice follows the actual source boundary:

- `cec-core/src/certificate.rs::Certificate::verify` validates quorum shape,
  strict validator signatures, exact context and roster and returns an opaque
  `VerifiedCertificate`. That token authenticates a validator statement; it
  does not verify the monetary target or prove freshness.
- `cec-core/src/protocol.rs::LocalState::publish` checks `Phase::Reserve`,
  transaction, context and stored roster before establishing certified
  exclusions. Its `reserve()` path records only local intent/history.
- `cec-ledger/src/state_view.rs::Evaluator` verifies candidate reserve
  evidence and monetary effects separately and checks current spent state.
  These predecessor seams are references for S05 replacement, not an already
  implemented NAM eligibility verifier.

S05/S10 must verify target proof/authorization; certificate phase/target;
current network/bootstrap/genesis/proof/policy context; current authorized
roster/quorum; accepted root; and absence of finalized, invalidated, sealed,
recovered or otherwise conflicting target state. Evidence identity uses
`fees::exclusion_evidence_id(context.identity(), target_id, certificate_bytes)`:
the crate's framed SHA-256 digest under `b"NAM/exclusion"` of those three
ordered byte parts. Certificate bytes must be nonempty and at most 32,768
bytes. The helper checks only this byte bound and computes a syntactic digest;
it does not validate canonical certificate encoding or authenticate evidence.
S05 must enforce the current certificate codec, a finite roster and body
length fitting this bound, canonical re-encoding and actual certificate/state
verification before treating the digest as exclusion evidence.
Several encodings/signature subsets for the same certificate statement do
not create multiple targets or eligible fee credits. The contribution's
`exclusion` binds the exact selected evidence record. Evidence availability
and active-state freshness are checked again at signing, ranking and commit.

Only after these checks, the payer proof/funding checks, current conflict
checks and complete change protection may the offer affect priority. A
resource or fee quotation alone has no such effect. Higher fees cannot
override prior binding exclusions, protection or publication obligations.

## Conditional obligation, settlement and retirement

No ordinary unconditional Publish certificate may be reused as a
contribution obligation. Its semantics could require an orphan fee payment.
The required S05/S10 certificate statement is domain-separated conditional
publication: the crate's framed digest under
`b"CEC-NAM-conditional-publish"` of four ordered 32-byte parts
`(context.identity(), target ID, contribution ID, exclusion ID)`,
and the condition **collect only with this exact target in the same committed
checkpoint**. It may use the existing quorum mechanism, but not reinterpret
an existing `Phase::Publish` signature. No new unconditional promise or
additional wallet signing stage is selected. S02 supplies no constructor for
a verified conditional certificate.

| Authenticated situation | Monetary result and guards |
| --- | --- |
| Target pending; contribution eligible and protected | Retain exact intent, bounded conditional obligation and funding exclusions; no collection or change append yet. |
| Target and selected eligible contributions finalize together | Commit all target effects, selected funding nullifiers/change and collected CEC credit atomically once. |
| Target finalizes without an addition, including before that addition becomes eligible | No retroactive charge. Target terminal result makes every uncollected addition terminal; retire its effective conditional exclusions and permit future legitimate spending of still-unspent funding. |
| Target reaches authenticated terminal invalidation/conflicting committed spend under current recovery rules | No target/addition settlement fee. Retire uncollected conditional obligations using that committed result, without deleting signing history or releasing unrelated exclusions. |
| Malformed or unauthorized addition, no effective certificate | Reject; no quorum obligation, fee credit or priority credit is created. An existing local signing guard is not released merely because a certificate is not known locally. |
| A formerly pending addition cannot currently validate, or result/finality is unknown | Do not collect. Retain any existing obligation/guards until an authenticated target terminal result resolves them. Failure, elapsed time and one-checkpoint absence cannot unlock. |
| Exact retry, duplicate certificate or replay after terminal result | Same operation identity; no new slot, spend, credit or revived obligation. |
| Conflicting inputs/additions | Refuse conflicting package/signature; no arrival-order choice that double credits or spends. |

There is no selected expiration, arbitrary rejection certificate, cancellation
right or "release" RPC. Local rejection of a proposal is not a terminal
target result. A request to abandon an intent cannot cancel a quorum-backed
obligation. Terminal target status is sufficient even if a contribution
certificate is learned later: that old conditional authorization is permanently
ineffective. Durable contribution receipts/tombstones and target terminal
records distinguish collected from retired IDs; immutable signing history
remains. A later legitimate spend cannot revive the retired authorization.
S05/S09/S10 must persist and recover this relation before unlocking.

Checkpoint evaluation uses a target group: target first, then selected
contributions in strictly ascending contribution-ID order. All are evaluated
against the same authenticated pre-state, with the combined conflict set and
full group resource/protection requirements. A contribution listed without
its pending target, or after a previously finalized target, cannot collect.
The group either commits together or is rejected together; a builder cannot
count additions that do not fit. An eligible omitted addition earns no
priority credit and retires when the target's authenticated result commits.
Scheduling must still honor any binding inclusion obligations selected by
DPoS; this contract grants no power to discard them for fee ranking.

## Conserved holding and economics consumption

For one target group, collected CEC is exactly
`target.fee + sum(selected eligible contribution.fee)`. Every component
has one operation ID, occurs once and is debited from its own proved CEC
input/output difference. The helper `total_offered_fee` checks finite count,
positive additions and strict ID ordering; `check_cec_conservation` checks
only the integer equation. `check_group_shape` binds target-first transfer
and following contribution kinds, exact target/context, canonical
ID ordering and the public disjoint funding set. Its checks are syntactic;
they do not verify independent funding ownership, eligibility or settlement.

S05's single ledger evaluator must atomically write component settlement
receipts keyed by `(context digest, operation ID)` and credit one development
holding entitlement keyed by `(context digest, finalized engine block hash)`.
`HoldingKey::id` domain-separates that destination. The context digest covers
the complete canonical operation context. The checkpoint key is the
authenticated consensus `engine_block_hash` supplied before application-state
hashing: the current `cec-api::Replay::engine_block_hash` / ABCI FinalizeBlock
`request.hash` boundary. It is never the resulting application state hash,
which includes the holding entry and would make its key circular, or an
unauthenticated builder claim. A checkpoint
with several target groups accumulates one u128 entitlement with checked
arithmetic and each distinct component exactly once. Credits, spends, change
and replay markers commit in the same durable state transition.

The holder is protocol-owned, not a wallet and not an issuer. While economics
distribution is unimplemented, the exact collected amount stays in this
persisted authenticated holding destination. It is neither spendable genesis
money nor protocol issuance. DPoS later consumes a holding key exactly once
using the effective economics/validator state of that same finalized block.
One atomic consumption writes its durable consumed marker, debits that
entitlement and credits authorized recipients with an equal total. No
independent mint occurs. An unknown consumption result retains the intent;
retry cannot distribute twice. NAM defines no validator weighting, commissions,
selection or payout policy. Distribution remains **NOT_IMPLEMENTED**.

S05 removes the predecessor fee-burning counter, state hash field, serializers
and current reporting. Its actual holding path conserves the existing CEC;
S10 owns authorized distribution. Historical burned money never becomes a new
fee holding or validator reward. Issuer-held/returned token burns retain their
distinct supply semantics. Proof verification, certificate arrival, retry and
unfinalized work never collect an ordinary settlement fee.

## One deterministic resource interface

The shared `ResourceUsage` has seven non-overlapping work dimensions. Counts
are derived by the evaluator from canonical bytes, parsed shape and current
authenticated state, never accepted from sender assertions:

| Field | Exact meaning |
| --- | --- |
| `public_bytes` | Candidate's full canonical encoded length, including proof, signature and framing; enclosing checkpoint/certificate bytes are added once by their evaluator. |
| `decode_items` | One structured kind payload, each input/output record, and each signature record; fixed scalar/byte parsing is in the byte term. Enclosing structured records add their own count once. |
| `monetary_proofs` | One for each nonempty current-artifact monetary proof. The context's fixed artifact class includes all its membership and internal Poseidon work; input membership is not charged again as a second proof. |
| `auth_signatures` | Canonical issuer signatures plus enclosing quorum signatures actually required/validated. No phantom spending signature. |
| `state_queries` | Logical checks: operation replay (1), accepted root (1 when proof-bearing), current spend and exclusion per input (2 each), plus kind records: transfer 0; contribution target terminal/reserve-evidence/conditional-lifecycle 3; other kinds' asset or economics record 1. These are logical checks, independent of cache/backend IO batching. |
| `nullifier_writes` | One per real consumed input; enclosing terminal/holding/receipt writes add their own logical write work in the state term. |
| `output_appends` | One per actually appended real output; current canonical operations have no appended dummy slots. |

`candidate_resources` implements the candidate-local part; `group_resources`
checks the group shape and accumulates the target and additions once each.
S05's common
evaluator supplies the enclosing evidence and settlement-record work once,
from actual canonical records. For that overhead, `state_queries` includes
one unit per logical read **or write** not represented by the two dedicated
write terms; a read-modify-write record contributes two. Certificate signature
records contribute one decode item and one signature. Checkpoint fixed
framing contributes bytes; per-record counts contribute decode items. This
does not duplicate the target when several additions share its evidence.
If a cached verification avoids local CPU work, the deterministic counts
stay the same and fresh state/context checks still run. Failed candidate
processing may consume local resources but creates no fee entitlement.

`ResourcePolicy` binds positive u64 weights in the table's exact order,
`max_public_bytes: u64`, `max_work: u128` and the fixed u16 contribution bound.
Its canonical policy-ID preimage is seven little-endian u64 weights, the
little-endian byte limit, little-endian work limit and little-endian u16 bound,
under `CEC-NAM-resource-policy` using the crate's length-framed digest.
There are no default calibration numbers. All dimensions must receive a
positive weight. Work is checked `sum(count * weight)` in u128; arithmetic
overflow refuses. Independent physical byte and work limits both apply to
the complete group/checkpoint, including each addition's own bytes/work.
Policy IDs do not convert the authorized fee to a gas price or alter its
amount. Final measured weights/ranking and lower operational limits are S10.

The operation context contains the immutable policy ID. A policy change
requires draining all pending offers and binding obligations to authenticated
terminal results before activation, then new operations under the new
context. Old offers are never re-priced, rewritten, dropped or silently
grandfathered into a dual-policy evaluator. Unknown obligations block the
drain. Numeric policy values and activation are authenticated protocol
configuration, not a sender-selected fee formula.

## Evidence boundary and simplification

S02 provides bounded canonical representations, candidate-derived counts,
checked sums/capacities, holding-key identity and focused algebra tests. The
tests are conformance evidence, not a parallel ledger or demonstration of
conditional certificates, durable settlement/release, DPoS ranking, proof
enforcement of contribution funding ownership, or native payment. Existing S01
fee variants remain constraint-only evidence; no fee-variant real proof is
inferred. S04 owns production relations/artifacts; S05 owns ledger/core/state
transitions; S06-S09 own current owner/private/recovery paths; S10 owns the
full conditional fee and economics join. Default NAM network admission remains
disabled; the isolated checked development fixture is separately authorized.

Simplification: one immutable offer, one fee module, one existing outbox and
one conserved holding path; no separate fee wallet, extra spending signature,
expiry/cancellation mechanism, policy plug-in/multi-version engine, parallel
ledger simulator or burn-to-reward conversion. Predecessor runtime readers
remain assigned to their replacing slices; S02 cannot delete their current
callers merely by defining this contract.

## S05 conserved collection

The common evaluator applies the exact proof-bound ordinary fee once, in the
same finalized transition as all inputs and outputs. `FeeHolding {height, block,
amount}` is real protocol-owned CEC, keyed by authenticated engine block hash
within the pinned context. Memory and paged state expose read-only holdings;
the existing durable writer persists holdings and checked cumulative total/digest
in the same guarded atomic batch as monetary state. Existing applied identities
prevent duplicate spends/credits. No separate receipt registry or fee journal
was introduced. Preparation, reservation, certificates and publication collect
nothing. Provisional proposals with no engine hash cannot activate.

The outer configuration independently pins the roster, limits and this policy;
the inner operation context binds its immutable policy identity. The existing
`ResourceUsage` interface includes exact canonical receipt bytes, candidate
proof/decode/state effects, actual reserve/publish signature counts and enclosing
checkpoint work. Complete output membership reads/writes and applied writes
are counted once in common state work; root/holding work is counted once per
checkpoint. Cached verification produces the same consensus inputs. Byte/work
capacities and all sums are checked independently; fixture weights are bounded
synthetic configuration, not calibrated economics.

There is no compatible current DPoS consumer. Distribution is unimplemented;
held value has no unrestricted debit, payout, or consumed-claim API. Its later
consumer must join equal held-value debit and authorized destination credit
atomically once under the finalized effective economics/validator state. S08
future issuance cannot spend or mint these fees again. A genuine independently
funded S04 conditional proof still refuses at current receipt, admission,
verification and direct checkpoint boundaries until its complete lifecycle.
