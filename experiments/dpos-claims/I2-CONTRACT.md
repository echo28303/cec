# I2 bounded ownership units and authenticated genesis bridge

This records the executed I2 version2 boundary at source7df8e3c. The current
[I3 contract](I3-CONTRACT.md) extends the candidate with version3 reservation
metadata and scheduler-derived individual exits. The Q4096 economics below
remain applicable; the closed-pool ExitContext is retained I2 fixture coverage,
not authorization in the joined I3 path.

This is the current S04-I2 engineering candidate under the owner's continuation:
CEC staking uses bounded ownership units and deterministic finite precision,
with exact assets, recorded units, historical liability and safe exits. It
replaces the unrestricted rational candidate. The original contract is preserved
verbatim in [history/I2-RATIONAL-CONTRACT.md](history/I2-RATIONAL-CONTRACT.md);
its denominator counterexample and original BLOCKED execution remain historical
evidence, not an executable compatibility path. No native activation is granted.

## One representation and exact conservation

One native atomic unit is Q = 4096 internal asset quanta. MAX = 1Q native atomic
units times Q = 4,096,000,000,000,000,000, below 2^62. Units is a checked unsigned
u64 with range 0..MAX and one canonical eight-byte little-endian encoding.
This internal precision neither changes the native denomination nor creates
native assets or voting power. Native note amounts and offered fees remain u64;
aggregate accounting is checked u128. There is no alternate rational reader,
denominator whitelist, automatic conversion, fallback or second staking ledger.

For a pool, B is asset backing in quanta and S is issued ownership units.
Both lie in 0..MAX; S=0 requires B=0. B=0,S>0 is an admitted depleted pool.
Pool supply equals the sum of outstanding units. Admission is an authorized
creation of units against paid backing; exit is their authorized destruction.
Splits and recombination preserve units exactly; rewards never create units.
The genesis bridge initializes B=S=authenticated bonded amount times Q and
adoption converts an already reserved entitlement without adding B or S.

All asset holdings have a named owner: pool backing, owner exit/residual holdings,
independently funded reward source, released native-amount DATA, and the fixed
approved liability sink. Their global sum is conserved and at most MAX.
No remainder is silently swept to an operator, treasury, next entrant or sink.
The in-memory bridge verifies pool backing + held assets + released amount +
approved sink equals the original authenticated bonded backing after every
accepted proof effect. Released amount is accounting DATA, not a native note.

Voting remains a separate native authority calculation from actual bonded CEC.
Neither S nor Q-scaled amounts are passed to the maintained effective-power
component. No per-claim ceiling or sum of rounded-up votes is permitted. This
experiment does not install a precision multiplier in any consensus interface.

## Conversion and reward rounding

For optional entry requesting u>0 ownership units:

- Empty B=S=0: cost=u quanta.
- Positive B,S: cost=ceil(B*u/S) quanta.
- B=0,S>0: refuse optional entry unchanged until funded backing is restored.
- Require supplied>=cost, B+cost<=MAX and S+u<=MAX. All supplied excess remains
  an explicit holding of the supplying owner.

For full or partial exit of 0<u<=S, burn u units and transfer
q=floor(B*u/S) quanta to that owner's exit holding. Depleted backing yields q=0
and still permits full exit; the last unit holder receives exactly all B.
No reserve of another exited owner participates in this quotient. An owner-held
asset amount q decomposes exactly as Q*floor(q/Q) + (q mod Q).
The remainder is owned carry, not a spendable native note.

These are two distinct notions:

1. Recorded integer ownership units and owner-held residual quanta are exact
   property. They are never rounded away or reassigned.
2. B*u/S is an unrealized NAV quotation, not another recorded fractional asset.
   Entry ceiling and exit floor each differ from that quotation by less than
   one quantum, or 1/4096 of one native atomic unit. The rounding stays in pool
   backing for its remaining units; no additional residual entitlement is
   silently created and then confiscated.

For n nonexact conversions the sum of local absolute rounding discrepancies is
strictly below n/Q native atomic units (at most n/Q allowing exact operations).
There is no claim of a fixed lifetime error independent of operation count.
The final pool exit is exact, and converting/merging owned asset carry has zero
rounding error. A mature carry is free of staking, role, pool and exit locks;
same-owner carries from different origins/pools/roles can merge. Their sum pays
only the native quotient and preserves the exact new remainder. A lone carry
below one native atom is not promised an independently spendable native note.

A funded reward r has 0<=r<=source and B+source<=MAX. For S>0 move exactly r
from its independently owned source to B; S and all recorded owner units stay
unchanged. There is no per-owner reward division or rounding. Every funded
reward within the admitted global envelope succeeds, including depleted and
max-unit pools. For S=0, retain the complete source under its original owner;
there is no eligible holder and no future-entrant windfall. This explicit
empty-pool allocation rule does not choose a fee/subsidy source, rate, commission
or scheduler. Those policies remain separately selected.

## Bounds and resistance to extraction

Every B*u or basis*u product is below MAX^2 <2^124, so unsigned u128 arithmetic
is exact. Division is only by a checked positive S. A quotient used by exit is
at most B; remaining B and S are nonnegative. A reward result is bounded by
B+source. A successful optional entry explicitly checks the next B,S bounds.
Two historical due amounts total at most 2*MAX <2^63; actual paid is at most the
owner's held amount. Mature carry addition is at most 2*(Q-1), below MAX.
No checked failure is used as a rounding operation.

For entry cost c, c*S>=B*u, so (B+c)/(S+u)>=B/S. For exit q,
q*S<=B*u, so (B-q)/(S-u)>=B/S when S-u>0. Therefore entry/exit rounding never
lowers the price of remaining units. For an immediate self round trip,
floor((B+c)*u/(S+u))<=c: the actor receives no more than it supplied.
The inequality remains conservative for split exits; sequential floors pay no
more than one aggregate exit at the original state (two pieces differ by at
most one quantum). Splitting/recombining exact units and exact carry creates
no value. Any gains from funded rewards have that explicit source and are
not conversion extraction. The bounded tests exercise exhaustive small states,
interleaved owners/rewards, repeated cycles, residual merge and maximum products;
the inequalities establish the full numeric domain, not just those samples.

## Exposure, selected authority and safe terminal accounting

Each immutable history record names validator, start/end heights, a liability
end in seconds, and its B_h,S_h snapshot. An exposure holds positive integer
basis units in that snapshot. Its validator and snapshot are never replaced
with a later entrant's current pool. Split bases must divide exactly; an
indivisible optional split refuses unchanged rather than forgiving or rounding
liability. Whole exit copies each history/basis unchanged and needs no division.

History cardinality is an explicit admission boundary, not lifetime production
coverage. This adapter accepts at most two independently preselected immutable
records before any entitlement is consumed. One selected attachment to the
matching pending/committed metadata may install those records; there is no
operation that accepts an additional validator assignment requiring a third
record. Such a new assignment is optional and unsupported before exposure.
Once admitted, rewards, repeated assessment updates, whole exit, resolution
and redemption update these fixed records; none requires appending a third.
The actual two-history proof demonstrates this boundary, not unbounded
redelegation or approval of S01 overlap/source-allocation proposals.

A separately selected ExitContext certifies an ALREADY EFFECTIVE closed exit
epoch covering the pool's preexisting genesis-right cohort: effective power is
zero and no emitted backing commitment exists. It is not merely an old zero-power
observation and is not a newly requested owner exit. Its height must cover
initialization and selected histories. Appoint it once per pool; exact repeats
are no-ops and changed replacements refuse. All three share classes have a full
arithmetic exit under that existing authorization. This does not implement an
owner's ordinary effective exit while other owners in the pool keep voting;
that claim-specific scheduler authorization is an explicit later join.

No proof bypasses S04-R01. Height and elapsed seconds are separate fields.
Maturity is exactly the selected u64 effective-exit seconds + 604800, computed
in u128; history deadlines remain unchanged. The independently selected context
may be presented or consumed later without resetting that deadline or rewinding
observation. This adapter admits no later source funding/new assignment/new exit
epoch. Thus observation in 0..u64::MAX+604800 matures the fixed finite set of
already-effective events; it is not a native clock beyond u64::MAX, a saturated
timestamp, or authority to mature a fresh request early. Even an authorization
at u64::MAX has an exact deadline and leaves all remaining preexisting rights
exitable after another owner's maturity. Redemption still requires the complete
original notice interval, all history deadlines and resolved liability. The
production scheduler must authenticate that closed-epoch assertion; no native
clock-exhaustion policy is selected here.

A cumulative history assessment is monotone, at most that snapshot's S_h,
and stored in place. New assessments must arrive before its liability window
closes; idempotent readback remains allowed later. This selected DATA neither
proves misconduct nor chooses a penalty rate. It never debits current pool B.

For actual accounting resolution, the trusted application supplies Settlement
separately from owner-produced Evidence. It binds the exact network/genesis
binding, consumed claim nullifier and input metadata. Each per-history record
gives the current closed assessment marker and already-approved due/paid asset
quanta. Marker zero requires due=paid=0; paid<=due, and total paid must equal
min(owner-held assets,total due). All available backing up to approved debt is
transferred to the one preselected sink. No later entrant's backing is charged.

Resolved metadata commits the unchanged history/basis and assessment, paid,
unpaid debt for each record. Genuine private consumption binds that result to
this input owner; another claim cannot borrow its settlement status. The sink
is fixed at initialization and has one bounded total, not an unbounded map.
A fully paid owner can redeem after maturity. Insolvent residual debt remains
explicit and blocks redemption; it is not forgiven or represented as a
precision failure. External funding/debt policy is not invented here.
The synthetic approved allocation used in the genuine test is application DATA,
not authenticated native offense selection or native penalty enforcement.

## Capacity and mandatory-transition closure

MAX_CLAIMS=4096 bounds the append-only claim tree. Every admitted state satisfies
used commitments + reserved future commitments <=4096. Each unconverted
authenticated right reserves seven slots before adapter initialization succeeds.
A share claim reserves (2-history_count)+4; Exit reserves three; Resolved two;
Mature one. Whole exit uses one slot and reserves three. Resolution uses one
and reserves two; redemption uses one and reserves one. Merging two mature
carries uses one and retains one, consuming their combined reservation.
A selected two-history attachment uses one and reduces the history allowance.
Thus every mandatory terminal step leaves used+reserved nonincreasing, even
at exact capacity. No settlement map or receipt append can exhaust separately.

Optional splitting must pay for every output and its full future reservation
before admission; it cannot borrow the terminal budget. Arbitrarily many
optional transactions are not promised in this finite experiment. Existing
rights still have their exit/resolution/redemption/merge route when optional
capacity is exhausted. Unknown arbitrary history assignments, new deposits and
the H/H+1/H+2 pending activation conversion are not accepted by this proof
adapter; the integer Pool primitive separately checks optional entry/reward.
No existing right is first exposed to an unsupported transition.

## Provenance, proof boundary and privacy

The bridge uses maintained public build_partitioned and Genesis::authenticate,
with original independently retained artifact/proof/policy pins. The actual
200T partition has 151T liquid, 4T bonded, 45T locked and 800T future-unissued.
The chosen 3T self-bond right and registered financial owner are read from the
authenticated result. Genesis bytes, native rights and consumed flags stay
unchanged; the experiment's own exclusion set records conversion once.

Version2 metadata and statements have strict tags, counts, lengths, canonical
Fp bytes, full end-of-input and maximum lengths (201 metadata,1024 statement).
Metadata includes pool, role, class, checked units, height, maturity and histories.
The private relation binds canonical public metadata by its full 256-bit digest,
using independently range-constrained 128-bit limbs, never field reduction.
All monetary quotients and state-dependent accounting above are checked integer
host admission, not disguised field arithmetic or a private arithmetic circuit.
A coherent inflated witness may satisfy the ownership relation; admission must
and does reject its public accounting. Both boundaries are required.

The four generic shapes are 0->1 at K12, 1->1 and 1->2 at K14, 2->1 at K15.
Adoption proves the authenticated genesis owner's nonzero secret and exact
origin. Continuation proves hidden 32-level membership, same owner for every
input/output, origin continuity, fresh nonzero output randomness, and
Poseidon(NF_TAG,secret,consumed commitment), independent of action/successor.
Mature merge may consume different private origins, retaining the first only as
provenance; it cannot create extra value. Artifact keys are locally derived from
the source-bound profile; caller keys, extra proof bytes and key-shape aliases
are refused. Admission checks current checkpoint/root and conflict sets, stages
all changes, verifies the genuine proof, then commits atomically in memory.

Public metadata exposes amount, role, timing, histories and settlements; adoption
also exposes the preexisting public genesis owner/right. Continuations do not
publish the private owner, consumed commitment, tree position or secret.
These tiny synthetic fixtures provide no anonymity-set or unlinkability claim;
public amount/history/timing correlation is visible. No raw proof, witness,
secret, wallet state or signing material is exported.

## Execution and integration boundary

The support report appends this continuation to the unchanged original BLOCKED
history and records actual current A01-A04 outcomes, proof count/profile/timings,
refusals, independent review and separate source/support publication identities.
Old rational results are not reclassified as fresh bounded-unit evidence.

Native rewards/subsidies, fees, ledger penalty enforcement, spendable redemption,
signing power, native scheduling, finality, durability/recovery and PNDR remain
NOT_RUN. Full DPoS activation is NOT_READY. The smallest later join needs a
maintained authenticated claim-specific effective-exit/history/settlement input
and atomic ledger persistence of claim/nullifier/asset effects, plus native note
and PNDR delivery. That join requires separate scope; this slice starts no I3.

Simplification: remove the displaced rational implementation and its executable
compatibility tests; keep its original contract/counterexample/results as
history. Reuse one Units type, one private relation family and one source-bound
artifact derivation. No shared monetary initializer, scheduler or validator code
is copied or changed.
