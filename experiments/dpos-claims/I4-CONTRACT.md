# I4 exact backing and whole-CEC voting power

Current fixed-cohort component contract under owner-approved S04-P01. It extends
the [retained I3 contract](I3-CONTRACT.md) by removing its whole-role-integrality
admission condition. I3's original 8/8/7 result and the I2 BLOCKED/continuation
history remain historical evidence. This component grants no native finality,
durable monetary authority, spendable payment or activation.

## One financial state, exact selection, one final projection

The authenticated I1 genesis and its actual 3T operator/1T delegator rights feed
the same I2 Harness and I3 Book. B is pool backing in quanta, S is existing
ownership supply, and U is operator ownership. Q remains4096 quanta per whole
native CEC. Role units sum to S; they are attribution, not extra assets.

`Book::funded` constructs a read-only `ExactStake` directly from that pool and
its operator/delegation units. Private fields and its checked constructor enforce
the pool domain and role sum before selection. It never computes rounded role
amounts. The current S03/genesis whole-atom `Funded` callers convert exactly into
the same selector; the retained historical Fraction accountant is not a second
joined financial representation.

For S>0, exact minimum compliance is `B*U >= M*Q*S`, where
`M=max(network minimum, operator minimum)`. A minimum above the native supply
cap is unattainable and returns false before multiplication. Empty B=S=0 and
depleted B=0/S>0 remain ineligible; B>0/S=0 and malformed role attribution refuse.
Capital does not clear pause, retirement, jail or tombstone. A positive minimum
of at least1 CEC, exact compliance and U<=S imply B>=Q, hence positive power.

The selector checks all supplied pool backing, including excluded pools, against
the global cap. It ranks eligible pools by exact B, applies current-incumbent
preference only on exact B ties, then stable pool ID, and retains at most32.
Only then does it emit `P=floor(B/Q)` for each selected pool. Every per-validator
i64 conversion and the pinned CometBFT v0.38.26 `i64::MAX/8` total bound are checked.
No per-role floor, global power budget or largest-remainder power allocation exists.

For CAP=10^15 and MAX=CAP*Q=4,096,000,000,000,000,000<2^62, validated B,U,S<=MAX
imply `B*U<=MAX^2<2^124`. For M<=CAP, `M*Q*S<=MAX^2`. Checked u128 products
suffice. Backing aggregation uses checked Units and cannot exceed MAX. The public
`role_value` display returns the exact unreduced ratio B*U/(S*Q), with denominator
<2^74; it is not an ownership encoding or selector input. Units remain the same
validated eight-byte value, with no new Q field or alternate decoder.

Projection is read-only. The shortfall is `0<=B/Q-P<1` CEC of voting weight per
selected pool, and `<n<=32` across n selected pools (strictly less than32 at the
maximum). This absolute bound does not promise a small relative error. B mod Q
remains owned bonded backing, with no burn, treasury transfer or second reserve.
Between-pool reward allocation continues to follow actual effective integer
powers; this component accepts separately selected, already-funded reward DATA.

## Effective exits and genuine fractional evidence

One existing Reducer owns current, projected, emitted and effective authority.
Its optional preflight still checks real funding/capacity/history/clock/nonempty
roster restrictions through the same accountant. Fractional role values no longer
veto a backed reward or an otherwise-supported owner exit.

The genuine I4 journey reuses the actual authenticated200T partition and retained
owner successors. With selected source3 and rewards1/1/1, the half-position exit
is requested at239, projected at240 and effective at242. The emitted power is
3,500,000,000,000. Reward1 at241 changes backing without changing that emission.
E settles before E rewards, without an owner proof or owner presence, reserving
2,048,000,000,001,024 quanta and original maturity9,604,800. Later realization
consumes the actual Reserved claim without repricing or moving money again.

The retained full successor exits at H480/E482 for2,048,000,000,001,609 quanta,
with original maturity10,604,800. Explicit approved zero-allocation settlement DATA
does not infer zero debt from a missing assessment. Whole redemption DATA releases
1T total; owner carry1024+1609=2633 quanta stays held for that owner. Operator
backing12,288,000,000,009,655 plus carry2633 plus release4,096,000,000,000,000
equals original backing16,384,000,000,000,000 plus funded rewards12,288 quanta.

A separate branch of the same genuine attached successor, with two exactly
divisible historical bases, requests one quantum. H/H+1 reward1 and H240/E242
complete without a wealth minimum, repeated deferral or changed historical-split
rules. Its one-quantum reserve realizes late with the original maturity and remains
owned; maturity still does not release unresolved historical liability.

For fixed reserved u and nonnegative growth, retained backing is
`B-floor(B*u/S)=ceil(B*(S-u)/S)`, monotone in B. Existing exact pricing and
financial residual retention remain unchanged. This claim does not cover negative
slashes, new cohorts, arbitrary history allocation or an empty validator set.

## Preserved boundaries and next native join

Owner proofs, source/profile/context binding, action-independent nullifiers,
competing-action reservations, current-state admission, original liabilities,
terminal append capacity, selected time, immutable emissions and S04-R01 committed
backing rules remain enforced. Canonical metadata/statements remain version3;
there is no new claim type, new ledger, new scheduler or compatibility reader.
Actual changed-source proof keys and proofs must be derived for the current profile.

Blocks, time, histories, funding and penalty allocations remain selected DATA.
They are not native consensus, subsidy, FeeHolding debit or penalty enforcement.
Q4096, fixed cohort, at most two selected histories, bounded terminal capacity,
selected clock and nonempty eligible roster remain component limits. The independent
all-validator-exit/clock/slash policy is a named next gate, not repaired here.

The smallest separately authorized native join needs authenticated finalized block,
time/history and reward/penalty authority, then atomic common-ledger/writer updates
for intent, nullifiers, pool units/backing, E reserves and later successor notes.
It also needs private delivery/recovery, dynamic weighted native/CEC historical
authority and durable cross-roster obligation transfer. Those shared file owners
are proposed, not acquired. No native service, main/NAM import or automatic next
slice is authorized by I4.

Simplification: remove the role-integrality helper and admission condition; adapt
the existing funding seam and comparator. Exact ownership, claim format and the
single scheduler survive unchanged. No further monetary abstraction was needed.
