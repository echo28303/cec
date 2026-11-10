# S07-P6 / PR01 — settle before promising power

**PR01-H approved as one complete amendment by the owner on 2026-11-10 UTC.**
The ten deltas below are the approved specification from `e0861cda212fc36db06fe9486770feb25a6442e0`.
Implementation applies only to the new matched S07 development format; retained
E-settlement stores and historical Z1/Z2 are unchanged. Settle
or refuse a move after H rewards, then derive its E=H+2 power update. Retain
source accountability through E−1 and the original E-based clearance/maturity.
Destination ownership earns from H+1. This removes a future move division, but
introduces explicit overlapping H+1 liability and requires a new matched format.
It is not current-policy safety PASS or whole-S07 acceptance.

## What the precedents actually establish

Inspected released Cosmos SDK v0.53.8, commit
`102db7cd8c9ade54b770e0f2eea1ca597fa97ed3` (tag object
`090f047ad9c17e84631a20978c3ea1397e21ba15`), and Ethereum consensus-specs v1.6.1,
commit `5fa6edcca8ab4cf548653e6680b17b9d3e04d225`. Exact refs and downloaded bytes
were checked. Other docs below were read on 2026-11-10 UTC. No upstream build,
dependency import or deployed-chain behavior was tested.

**Cosmos:** [`BeginRedelegation`, `Delegate`, `CompleteRedelegation`](https://github.com/cosmos/cosmos-sdk/blob/102db7cd8c9ade54b770e0f2eea1ca597fa97ed3/x/staking/keeper/delegation.go)
debit source shares and credit destination delegation during the message. A zero
returned amount refuses; a later delegation error aborts that message's state
changes. Completion removes mature, non-held tracking entries; it does not perform
a second exchange-rate conversion. Transitive redelegation and entry counts are
checked before settlement. [`InvalidExRate`, `AddTokensFromDel`, `TokensFromShares`](https://github.com/cosmos/cosmos-sdk/blob/102db7cd8c9ade54b770e0f2eea1ca597fa97ed3/x/staking/types/validator.go)
distinguish zero tokens with positive shares from a first delegation with no shares.
CEC cannot borrow the latter's at-par rule for an exhausted book with old rights.

[`BaseApp.runTx` / `runMsgs`](https://github.com/cosmos/cosmos-sdk/blob/102db7cd8c9ade54b770e0f2eea1ca597fa97ed3/baseapp/baseapp.go)
use a message cache written only after successful execution, including the post
handler. The successful ante cache is written earlier: message failure does not
generally reverse fees/authentication effects. Keeper calls alone are not an
independent rollback boundary. [`BlockValidatorUpdates` / `ApplyAndReturnValidatorSetUpdates`](https://github.com/cosmos/cosmos-sdk/blob/102db7cd8c9ade54b770e0f2eea1ca597fa97ed3/x/staking/keeper/val_state_change.go)
derive validator changes from already-updated staking state before returning
engine updates. Economic settlement therefore precedes delayed consensus power.

[`Slash`, `SlashUnbondingDelegation`, `SlashRedelegation`](https://github.com/cosmos/cosmos-sdk/blob/102db7cd8c9ade54b770e0f2eea1ca597fa97ed3/x/staking/keeper/slash.go)
retain source-history exposure after conversion, subject to creation height,
maturity/hold and available destination shares/unbonding balances. Collection
can be capped by available balances/shares; affected tokens are burned. CEC
instead protects immutable funding origins/later entrants, collects each
historical obligation once across its scoped descendants, and locks actual
Treasury receipts. Transparent Cosmos accounts and pool-level slashing do not
prove CEC's private-portion floors, debt coverage or zero-result policy.

**Ethereum:** [`process_consolidation_request`, `process_pending_consolidations`,
`process_epoch`, `process_effective_balance_updates`](https://github.com/ethereum/consensus-specs/blob/5fa6edcca8ab4cf548653e6680b17b9d3e04d225/specs/electra/beacon-chain.md)
specify the pending outcome. Admission authenticates the withdrawal address,
checks active source/target, queue/churn and exit/withdrawal constraints, then
schedules source exit and queues indices. Processing removes a slashed source's
item without transfer; a non-withdrawable front item waits. Otherwise it transfers
the minimum of source balance and effective balance, leaving excess withdrawable.
There is no promised positive destination pool-share quote. A zero current balance
can produce a zero transfer. Rewards/penalties and slashings precede consolidation
processing; effective balances are updated afterward with hysteresis. The modified
`slash_validator` marks slashed, initiates exit and applies a monetary penalty;
[`decrease_balance`](https://github.com/ethereum/consensus-specs/blob/5fa6edcca8ab4cf548653e6680b17b9d3e04d225/specs/phase0/beacon-chain.md)
prevents balance underflow. Skipping preserves the source's specified exit,
withdrawal and slashing consequences; it is not CEC's productive source return
after a promised E conversion.

Other contrasts are deliberately narrower:

| Reference | Relevant distinction; no imported rule |
| --- | --- |
| [Solana staking docs](https://solana.com/docs/references/staking), [stake accounts](https://solana.com/docs/references/staking/stake-accounts), [SIMD-0204 at ae7b00f3](https://github.com/solana-foundation/solana-improvement-documents/blob/ae7b00f3287a614c5aa5d0a7ceb7bad0cdc4e022/proposals/0204-slashable-event-verification.md) | Account authority and epoch activation/deactivation differ from pool conversion. The docs describe no current in-protocol monetary slashing; the proposal records evidence without changing stake/rewards. Proposal code is not deployment evidence. |
| [Sui security docs](https://www.docs.sui.io/develop/sui-architecture/sui-security), [staking_pool.move at a4f70b9e](https://github.com/MystenLabs/sui/blob/a4f70b9e6639587a2bac63a1684097b74bbdcefd/crates/sui-framework/packages/sui-system/sources/staking_pool.move) | Documented penalties reduce rewards, preserving principal. `process_pending_stakes_and_withdraws` uses epoch accounting; `get_sui_amount` / `get_token_amount` have explicit empty/dust at-par cases. That model does not justify reviving CEC's slashed principal or old debt. |
| [HyperCore ordinary staking docs](https://hyperliquid.gitbook.io/hyperliquid-docs/hypercore/staking) | Documented delegation lock, immediate staking-account undelegation and separate spot-withdrawal queue; no automatic slashing is documented there. This is not a source audit of HyperCore arithmetic or other application-specific penalties. |
| [Polkadot nomination pools at 126017c6](https://github.com/paritytech/polkadot-sdk/blob/126017c64858e318e800838deabdc79fe2232880/substrate/frame/nomination-pools/src/lib.rs) | `ok_to_be_open` / `ok_to_join` reject zero bonded balance or an excessive points ratio. `set_state` permits an unhealthy pool to enter Destroying; it is not automatic transfer completion. The source describes the ratio bound as heuristic. |

## CEC's actual commitment boundary

Current source reference: `30f88514e6f9de8b43d07aa8f4b64a2e1117f7d1`.

| Boundary | Current binding effect / maintained owner |
| --- | --- |
| Private preparation | `dpos_move::prepare_dpos_move_request` binds original owner, claim nullifier, amount, destination and full context. Preparation is not common-ledger acceptance; durable private intent/UNKNOWN guards remain separate. |
| Finalized request R | `accountant::apply_checked_at_position` checks opaque verified authorization, consumes the original claim nullifier, appends MoveReserved/source remainder and reserves continuation/monetary capacity atomically in the common prepared state. No public economic split yet. Accepted fees are not contingent on eventual movement. |
| Snapshot H after rewards | `scheduler::finish_finalized` projects entries, then `redelegation::projection` visits moves in request-ID order and checks ordinary exits/minima. Successful movement retains a positive projection and emits E power; it has no final economic result. Pre-emission NO_MOVE is already final at H. |
| H / H+1 | Selected assets remain source-bonded, earning source rewards and bearing authenticated historical liabilities. H+1 uses the already-promised authority, not a new H forecast. |
| Beginning E | `begin_finalized_checked` settles entries, then canonical moves before ordinary exits. `settle_move` / `economic_move` collect, value the original portion, extract it, then price/issue destination shares on the updated book. Earlier E requests matter. Scheduled power is installed; new E monetary evidence follows. |
| E rewards / realization | Destination economic ownership earns E even before private realization. `RealizeMove` materializes the immutable result; it does not reconvert or pay native money. Source exposure ends before E; deadlines/maturity use E time. |
| Durable reconstruction | `codec::reconstruct_checked` repeats historical H projection and E conversion from authenticated source state and rejects a retained positive projection paired with a quote-less result. Arithmetic return is not durable completion. |

## A versus B

**A — keep E conversion:** no short complete Z1/Z2 exclusion was found. A total
exceptional rule would need a distinct authorized E result, source zero/private
quantity rights and productive weights, old debts/lag rights, no automatic refund,
fees, original versus new maturity, protected successor and reservations. E power
would stay unchanged, with correction no earlier than E+2; rewards during that
lag still need beneficiaries. Reusing current quote-less arithmetic as cancellation
would silently decide these matters. A alters less timing but retains future
repricing, duplicate projection/result validation and exceptional correction work.

**B — recommended PR01-H:** use the current snapshot, rather than request R or
an additional boundary. It retains the existing batch, owner reservation and
five-block cadence; request-time settlement would create a different lag length
for each R and more interaction with already-promised updates. H can make one
actual conversion decision before its power update. Retaining source exposure
needs the bridge below; this is more than a code reorder and is not copied from
Cosmos. No new reward ledger, native note, pool cohort or funding source is added.

## Approved amendment: PR01-H

The owner approved these deltas together for a **fresh matched profile/format only**:

1. **Settle at H.** After the actual H reward/commission/debt phase, visit pending
   moves in original canonical order on a candidate current book. Do not price
   them using projected E entries. Collect, then either commit the existing QN01
   positive issuance or finalize a reasoned NO_MOVE for an economic/admission
   refusal. Malformed context/proof/state or insufficient reserved resources still
   refuses acceptance; do not mask corruption as NO_MOVE. An H refusal preserves
   source quantities, history, debt, lag rights and current productive weights,
   including zero-valued rights. It adds no exit clock, refund or retry payment.
2. **Stage economics and power atomically.** Retain the source/destination
   disjointness rule. Derive E power after these actual H decisions and the
   existing projection of ordinary E entries/exits. Ordinary entry/exit timing
   stays unchanged. If this final candidate selects H01's empty eligible set,
   discard its candidate move decisions and preserve pending requests and all
   earlier promises in the terminal H state. Do not commit half the amendment.
3. **Make lag admission explicit.** Preserve the existing operator minimum value,
   checked after known ordinary E exits for move-touched pools; establish its
   anchor from current post-H capital, without borrowing projected E entries.
   Keep the already-excluded-source exception only where no E source power is
   promised. A source with positive actual already-promised H+1 power must retain
   a positive book or an authenticated same-pool Bonded lag cohort after the final
   H batch. If a touched pool already has an armed lag marker, require a positive
   Bonded lag weight surviving the exit preview; do not assume another capture.
   These are new conservative **pre-emission** refusal conditions, not a larger
   monetary minimum or a post-emission escape. Recheck the final canonical book;
   moved, Held and paid weights cannot substitute for Bonded beneficiaries.
4. **Specify rewards.** Source owns/earns H. After H settlement the moved principal
   belongs to destination and participates in its ordinary H+1 and later funded
   allocations, even while private realization waits. A depleted book still pays
   only its existing authorized lag beneficiaries; a new H lot acquires no old
   lag weight merely by entering. Aggregate H+1 allocations still follow actual
   old authority. The moved owner receives no source H+1 allocation; remaining
   actual source interests or its existing authorized lag cohort receive it.
   Commission follows each pool's existing funded rate/carry rule. This changes
   S06-D01's source-through-E−1 / destination-from-E reward timing; there is no
   compensating reward, fee refund or duplicate gross issuance.
5. **Keep source accountability through E−1.** At beginning H+1, augment the
   source historical assessment snapshot, when it still has actual authority,
   with each successful H lot's fixed extracted X=C+R once. Union its physical
   destination and residual branch roots with actual source roots, canonically
   and without ancestor/descendant double coverage within an origin group. This
   one-height bridge is basis/scope metadata, never a branch, cash, reward weight
   or second copy of one debt. H-source offenses use the ordinary beginning-H
   snapshot; E and later source snapshots exclude the bridge. Old source
   liabilities still follow physical descendants. Destination H+1 uses its real
   current book: **both distinct validators' first events can assess the same
   moved origin during H+1**. Collect each event in canonical order against
   remaining real cash and credit Treasury only for actual debits. This overlapping
   exposure is a specific new attribution rule; it preserves source H+1 risk
   rather than releasing collateral behind still-effective source power.
6. **Separate keys, final economics and clock observation.** Derive the stable
   lot key from the authenticated binding, accepted request identity and H/E;
   exclude the quote, final vector, future timestamp and current post-H state root.
   Use that key for physical branch/domain IDs and canonical tie ordering. Perform
   H conversions and the exit preview first, derive the final E vector, then
   atomically commit an immutable lot body binding the key, source, destination,
   fixed quote, H/E and vector digest. Common state/realization proofs authenticate
   both key and body; a body digest must not feed back into branch IDs. This avoids
   a lot-ID/allocation/vector dependency cycle. E performs no move division, debit or issuance.
   Existing authenticated `blocks[E]` and authority history provide the immutable
   activation/time observation. Derive the original E-based six-day strict
   liability clearance, seven-day maturity/anti-chaining and residual maturity
   from it. Successful RealizeMove remains E-locked and outputs the original H
   v/R, with destination economics effective at H's close; no new residual claim
   type is needed. H NO_MOVE keeps its current earliest later-block realization
   and starts no new clock. Missing E never synthesizes maturity or unlocks inputs.
7. **Handle later losses as losses of settled ownership.** An H+1 slash can reduce
   the destination claim's backing to zero while its positive private v remains.
   Preserve that claim, its debts and lag rights; do not reconvert/cancel it at E.
   The already-emitted E vector remains; an H+1 security correction is effective
   no earlier than H+3. Existing zero-book lag rewards collect debt before recovery,
   without a new cohort. A positive-gross empty book lacking valid beneficiaries
   remains a correctness failure, not permission to drop its reward. The admission
   and surviving-cohort argument below must cover the move-touched books.
8. **Preserve pending and uncertainty rights.** Request and realization fees,
   protected owner continuation and all conservative existing reservations remain.
   Bind the new lot/clock split into request terms, proofs, profile and replay;
   never reinterpret a proof signed under E-settlement terms. Exact H retry reads
   the same committed lot, and E retry only observes the same activation. H01 at
   H+1 retains already-settled destination/residual ownership plus the unresolved
   E clock lock; that differs from old unconverted-source terminal ownership.
   It grants no post-halt spending, substitute date or automatic recovery.
9. **Budget the actual changes.** A successful direct lot contributes at most one
   source-origin bridge group and two physical root references. The current M01
   encoding gives a conservative 60+2*32=124 additional liability bytes per lot
   before coalescing, at most 507904 across 4096 lots. Integrate this with existing
   monetary overbounds; do not blindly double-reserve or claim capacity from this
   term alone. Derive the clock from retained E records instead of a new per-lot
   mutable clock row. New result/power fields, H write high-water and private
   continuation limits must fit the existing caps before admission. No cap raise.
10. **Cut over without migration.** Fresh identities/genesis/stores and matched
    profile/statement/metadata/codec versions; unsupported old inputs refuse.
    Existing accepted H→E promises stay under their original policy and retained
    signing state. Do not convert, cancel or restart them. Approval of this design
    would authorize its scoped implementation, not native/provider campaigns,
    public activation or a whole-S07 PASS.

The reward/slash bargain is deliberate: earn destination H+1, earn no source
H+1, remain accountable for source H+1, and potentially bear both distinct first
events. Approving earlier conversion without this bridge would weaken source
accountability; approving the bridge alone would not authorize earlier rewards.

## Bounds, remaining gates and implementation consequences

For one current collateral set, let q_i=d*a_i/C. The maintained Hamilton debit
is q_i rounded down or up, with error strictly below one quantum per positive row.
For a positive subset J of n branches and total B_J, integer survival is therefore

`B'_J >= max(0, floor((C-d)*B_J/C) - (n-1))`.

This is a single collection-boundary bound. In P6's existing 81920/4096/1/n=1
DATA example it is zero; exact ties establish the DATA extinction, not the bound.
No joint legal-history C,d,n,B_J satisfying H's operator minimum was newly derived.
Sequential assessments and later revaluation remain separate. Current Z1 still
needs `A_E*ceil(K*U_H/L_H)>=U_E` for each admissible u-independent prefix, or
authenticated contrary ingress. Current Z2 still needs the aggregate-minimum to
surviving-bonded-subset lemma. **Both remain UNRESOLVED under current policy.**

For the proposed touched-book lag guard, a pre-cut positive weight w over private
U leaves `w-floor(w*v/U)=ceil(w*(U-v)/U)>=1` for a proper partial exit. Full exits
of other branches cannot erase that retained branch. Ignoring future E capital
ensures the anchor existed before H+1 capture; the armed-marker check covers the
case where another capture is skipped. H+1 new active exits are not due at E.
This explains why an H+1 capture is insufficient by itself, and what must survive
ordinary E exits. Prove the complete candidate/mapping invariant in implementation;
do not generalize it to every unrelated pool or call a proposed guard executed.

The new profile can delete move-specific future reward-ceiling K admission,
`MoveRecord.projection` as a speculative economic quote, E move conversion and
its duplicate durable reconstruction. Keep actual H QN01 collection/issuance,
ordinary entry/exit projections, power schedules, origin lineage and private
reservations. Principal callers are `redelegation`, `scheduler`, `monetary_state`,
`codec`, `monetary_capacity`/`horizon`, NAM statement/metadata profile bindings and
wallet move preparation/realization. Add the derived source bridge and separate
settlement/power/clock identities. This is a structural tradeoff, not an assertion
that fewer lines or Cosmos code automatically make it safe.

Before a future implementation can pass, demonstrate an actual H decision plus
E observation/replay/realization, zero-before-H refusal, H+1 dual-event collection
without duplicate Treasury, partial/full E exits preserving the required lag
cohort, exact retry and H01 at H versus after H settlement, and admitted capacity.
No such amendment tests or activation occurred in PR01. The fresh checks were
three existing monetary DATA tests for lag/debt priority, partial-exit weight and
missing-beneficiary refusal, using verified unchanged source/lock/binary bytes.
They do not prove bridge ingress, the new guard or current general zero safety.

## PR01-H implementation continuation

`pr01::candidate` owns one canonical post-reward H trial. Each accepted trial is
checked against every previously touched pool after ordinary E exits, without E
entries. The final candidate is checked again. A later conflicting trial receives
its typed pre-emission refusal; an earlier accepted trial is never cancelled.
Ordinary entry projection and final power selection follow actual H economics.
H01 discards the complete candidate; later H01 preserves committed ownership and
its missing-E lock.

The minimum is the unchanged registration minimum. The armed-marker path requires
a surviving same-pool Bonded lag weight after the exit preview. For an unarmed
pool the post-exit positive anchor already exists before a possible H+1 capture.
A proper partial exit leaves `ceil(w*(U-v)/U)>=1`; full exits of other branches
cannot erase it. Incoming E principal is excluded from this argument. Disjoint
source/destination sets prevent a trial from spending a just-created incoming lot.
This is the touched-pool invariant; it is not an old-policy Z2 proof.

`MoveResult` retains stable key, request/statement/source/destination, H/E,
fixed quote, refusal reason and final vector. Physical domains use the key;
`body_identity` binds final economics. The common root encodes the complete body,
and chronological replay recomputes it. No timestamp/deadline is stored in the
lot. `State::move_activation` joins the retained E block and exact authority
vector; realization and clearance derive their original E-based clocks there.
Wallet observations distinguish settled/pending activation from realizable.
Store completion and horizon accounting retain unresolved wait/clock/carry work.

The H+1 snapshot adds fixed X once and normalizes physical coverage within each
origin. Current destination backing can differ from quoted C after canonical
Hamilton revaluation by another H lot; root origin/domain/private quantity,
not an equality to current C, authenticates coverage. The immutable H record and
replayed historical cut remain available for timely later evidence. Neither E
nor maturity deletes an assessed obligation.

The bridge's liability roots are already covered by every noncommission origin's
all-node/all-unassessed-validator reservation and prepaid descendants. Two
consumed parented-branch reservations become the same two retained children and
future roots. Removing the speculative quote and encoded clocks leaves the new
move record below the existing 1108-byte target-request bound, so the shared
720-byte claim-slot envelope and 16 MiB cap stay unchanged. The existing four-pool
initial layout reserves 11,012,205 bytes; actual admitted-path measurements and
focused results are recorded in the P6 implementation report.

Removed from the new S07 path: speculative move quotes, future move K admission,
E repricing, duplicate E reconstruction and their ledger E-policy-only tests.
Historical tests/findings remain at their original commits. Other maintained
non-S07 CORE profiles remain current consumers of their own E policy; their
projection code is explicitly barred from PR01-H. Their immutable result format
also derives E observation, without an old-format compatibility reader.

Matched formats are DPCM v7, DPCS v9, S07 CECSTK v17 (other current CORE CECSTK
v18), with the `S07-PR01-H/development/v1` local profile and the new source-bound
claim profile. Old/mismatched bytes refuse; no store migration or native permit
is introduced. Five-block/scripted one-second S07 fixtures remain specialized
component evidence; no new chain, provider or owner service is launched.

The exact local profile is
`f5570084872b5ef4f400ff6c7c31aa3c9f2a15c8b7b806eeebd89b939575226a`;
the claim profile is
`056d832a2a970214b542fc53d6db7014692315ce5e5f77501a56273a8b2cf552`.
The S07 observer now selects that local profile and rejects the prior QN01
binding. Its source/binary lock is rebuilt separately from retained helpers;
neither the original observer lock nor S06 permits change.

Focused implementation evidence passes: eight signed offline component blocks
and three genuine owner proofs cover H5 Stage/reopen/exact retry, H6 reward
ownership, E7 observation and H8 realization. The admitted H state encodes 8,813
bytes with a combined reservation of 11,012,205 under 16,777,216. Reducer DATA
checks cover canonical admission, retained bridge attribution, distinct first
events, H01 and unresolved-E resource locks; codec and helper cutover checks
reject prior bindings. The P6 report records exact commands/artifacts, corrected
failures, reused evidence and the bounded independent review. This is scoped
implementation evidence, not historical Z1/Z2 resolution or whole-S07 acceptance.
