# DPoS S01 exact accounting reference

Run from this source worktree:

```sh
python3 -m unittest discover -s experiments/dpos-accounting -p 'test_*.py'
```

Python standard library only. `model.py` is one in-memory reference, `test_model.py`
contains composed valid/refusal traces, and `vectors.json` holds public synthetic
expectations. No Cargo build, live service, real note, proof, database, wallet,
production configuration or FeeHolding consumer is involved.

## Authority and input baseline

S00 source: `0131d88b0e4f1464e4fbb8979bb6c97221d89858`. S00 support:
`890342b17cfde2eb21affbc9736ff0de34643334` (parent
`fbf1237e03298adfedac06af0b97b2241a8230c7`). Active brief:
`CEC-DPoS-S01-v0.1.0/S01.md`; design authority is the supplied owner-confirmed
decisions through31W. That approves native precision0, supply, prior reward
rights, historical rather than current-pool liability, and the lifetime event
cap. It does not approve the open constructions selected below.

Amounts follow `cec-nam/src/amount.rs`: positive u64 note/deposit/redemption
interfaces, zero-permitted u64 offered fees and checked u128 aggregate interfaces.
`uint` rejects bools, negatives, nonintegers and overflow; Fraction interfaces
reject floats. Native constants follow `cec-nam/src/supply.rs` **at precision0**:
genesis200T, reward4M, paying count200M, future issuance800T, lifetime1Q. Nonzero
native precision refuses. This does not change NAM's deployment configuration
or token precision; the named NAM precision amendment remains a later join.

Opening fixtures declare liquid issued value and leave the untouched supply
complement externally accounted. Near-exhaustion fixtures declare both prior
paid count and matching already-issued subsidy; they do not loop200M blocks or
pretend to have replayed them. Genesis plus permitted subsidy is the whole
issued amount. Fees move funded liquid CEC into synthetic block obligations;
cumulative collected fees are history, never another available holding.

## One reconciled model

The physical monetary partition is integer `external + liquid + escrow +
treasury = genesis + issued_subsidy`. The escrow has an exact beneficial partition:
bonded positions + segregated exit positions + funded pending deposits +
unconsumed fees + treasury's owned fractional carry. Their exact sum equals the
same integer escrow; claims/shares are not added again as assets. Pool backing
and exit backing are projections of those entitlements, not extra money.

The common integer escrow is a reference accounting device, not a proposed
production vault or authority. Fractional claims can co-own an integer atom;
no transition emits a fractional spendable coin. Deposits, fee funding, subsidy
and liquid redemptions use integers. A mature redemption consumes only the
authorized whole amount, retaining a named residual with its original owner,
maturity and proportional exposure. Compatible same-owner claims may combine;
different owners' fractions cannot be swept or merged. For an isolated residual
below one atom, ownership remains exact and backed; immediately redeeming that
fraction as a whole atom is refused. No new minimum or residual confiscation is
introduced. Future production storage must implement the same ownership without
counting a claim twice or promising fractional spendable CEC.

`check()` reconciles both partitions and counters after every successful public
transition. The small `transition` wrapper restores the entire prior model on
any refusal/error; tests compare full state. This is explicitly **in-memory**
atomicity, with no durable/crash/restart claim. Synthetic owner strings and
historical keys are fixture labels, not a public wallet identity or credentials.

## PROPOSED / model-tested constructions

1. **Separate reward sources.** One largest-remainder function allocates subsidy
   and fees independently using the held block's fixed effective powers, with
   ascending stable pool ID ties. Three equal pools receiving4M subsidy+fee1 get
   `(1,333,335;1,333,333;1,333,333)`. The same primitive's single arithmetic
   comparison for a joint4,000,001 gives `(1,333,334;1,333,334;1,333,333)`.
   There is one selected reference path, no runtime policy switch. Both sources
   retain exact attribution. An exhausted paying count permits fees but no
   additional subsidy. Exact finalized replay returns the prior result; changed
   context, block, authority, amount or commission assertion refuses.
2. **Exact commission ownership.** Net reward grows prior eligible value first;
   commission then becomes separately attributed, auto-bonded operator value
   with shares priced after that net growth. With B=S=100,R=10,C=1, old shares
   own109; commission shares100/109 own1; total backing110. Existing operator
   stake participates in net growth. Fractional commission is already backed
   operator entitlement, not an unpaid counter minted later. It compounds and
   survives splits/merges; later entrants cannot capture it. Rates are fixed
   fixture commitments, including0%/100%; OPEN-19 rate restoration is unselected.
3. **H+2 and deferred growth.** The H plan freezes deposited IDs, outgoing claims,
   claim shares, proposed backing and powers. Until activation, pending deposits
   earn nothing and outgoing claims retain H+1 rewards. H+2 converts at the
   post-H+1 price without rewriting the H power update. The required trace yields
   exit22, deposit shares300/11, total shares1180/11, backing118 and power110;
   the remaining8 is deferred power seen by the next snapshot. Direct moves
   obey the same rule. A candidate's separately funded proposed self-bond can
   activate, but pending value is not presently effective self-bond. Outgoing
   self-bond is removed from proposed eligibility. Final backing/eligibility
   failure refuses activation with the original update/pending state preserved;
   it grants no engine rewrite or recovery override. This is a fail-closed model
   boundary, not a production consensus disaster-recovery procedure.
4. **Historical principal by lineage.** A declared checkpoint captures the
   effective validator's bonded value/key at its height. Splits divide every
   basis, merges add compatible same-owner bases, and moves/exits retain them.
   A5% event debits the chosen offense-height principal, **excluding subsequent
   growth**. Later entrants and later-created commission positions are excluded.
   Different validators' obligations are additive using each recorded basis;
   source/destination overlap is not silently netted or forgiven. If a complete
   debit would exceed any accountable position, the whole collection refuses;
   no cap, negative balance, hidden collateral transfer or insolvency policy is
   invented. Fractional treasury liability is deducted exactly and remains
   backed; only its whole part becomes integer treasury, with residual carried.
   Position values are authoritative after targeted penalties. Shares remain
   claim-local split/conversion units; differently exposed lineages do not
   promise one fungible global value/share. Subsequent net rewards follow
   beneficial backing. A production claim relation must preserve that distinction.
5. **One serious reference.** The first eligible declared finalized evidence
   batch chooses the minimum `(offense height, category, evidence ID, key)` per
   stable validator. Batch identity/height/time, historical effective membership,
   context/key, deadline and explicit validity predicates are checked model
   inputs. Reordered gossip cannot change the reference. Later earlier evidence,
   categories or rotated keys stay attributable without replacing the reference
   or adding another monetary event. This cannot prevent a reporter withholding
   evidence before the first batch: selective-reporting economics and a genuine
   evidence verifier remain production requirements. Ordinary downtime has no
   monetary path here.
6. **Protected final claims.** A final bonded1000 can move only its own1000 to an
   exit, leaving the earlier owner's200 reserve untouched. Inactive exits start
   seven days at request finality; active exits/moves start their liability at
   effective activation. Existing source windows survive split/merge and prevent
   chained moves. Selected unpaid penalties and valid holds block final release.
   Zero backing with positive legacy shares refuses fresh conversion; an empty
   book is distinct, and an unrelated depleted book cannot block a safe deposit
   elsewhere. No recapitalization or stale-claim revival mechanism is added.

Block association freezes effective authority and entitlement phase. Registered
finalized rewards must settle before an ownership/history transition; blocks,
snapshots, activation and exposure checkpoints cannot move behind the finalized
height/time watermark. Rewards at H+2 require successful scheduled activation.
This prevents a later entrant/exit or a fabricated old checkpoint from changing
an earlier entitlement. The reference models declared historical inputs; it does
not authenticate blockchain timestamps, CometBFT commits, evidence or PNDR.
Seven/six-day checks use supplied finalized times, with no selected post-halt
clock semantics or block-cadence assumption.

The focused suite prints the maximum numerator/denominator bit lengths of
retained rational entitlement, share, exposure and rate fields reached by its
traces. Those observations are not production bounds on all intermediates or
approval of unbounded denominators. No 256-bit share scale is selected.

## Next consumer and stopping boundary

This adds no obsolete-format reader, fee engine, generic simulator or second
wallet. There was no prior DPoS model to delete. Necessary repetition is confined
to invariant/rollback checks and focused tests. The next slice is **S02**, current
staking-claim/operation relation and genuine proof feasibility, after explicit
authorization and a named writer for shared NAM proof/context files. Freeze
claim lineage, private owner continuity, public pool/amount/transition binding,
exposure/carry ownership and integer boundaries before circuit/schema choices.
These model proposals are not joint NAM acceptance.

Later production accounting should reuse these vectors in the single NAM
evaluator/state path and retire duplicate reference logic when equivalent
production coverage owns it. Real fee consumption, subsidy persistence,
weighted historical native/CEC rosters, calibrated resources, confidential
recovery and genuine valid/refusal/native evidence remain at their later joins.
Mainnet policy and treasury service payouts stay deferred. No S02 execution,
deployment or admission follows from this model.
