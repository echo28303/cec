# I2 finite claims and authenticated genesis bridge

This is an initialization/proof experiment, not an approved runtime format.
**A01 finite economic closure is BLOCKED** by the executable reward example
below. The genuine bridge and refusal results are recorded separately in the
I2 support report. Native, durability and PNDR qualification are NOT_RUN;
full DPoS activation is NOT_READY.

## One candidate and its finite limits

`i2_value::Rational` represents a nonnegative exact beneficial value as reduced
`u128 numerator / u64 denominator`, with denominator positive and unique zero
`0/1`. Every value is bounded by NAM's precision-zero `TOTAL_CEC = 1Q`.
Thus an accepted numerator is at most `1Q * (2^64-1) < 2^114`. This covers
whole values above u32, including 1T, 3T, 45T, 200T and 1Q, and arbitrary reduced
denominators within u64; there is no example-denominator whitelist. Claims are
rights against existing backing, not additional issuance. Ordinary NAM amounts
and offered fees remain u64; native aggregate backing remains checked u128.

The rational wire is exactly24 little-endian bytes. Canonical metadata and
statements have explicit version1 tags, fixed field order, bounded framed
metadata, canonical Fp bytes, at most two histories and exact end-of-input.
Zero denominators, unreduced alternatives, invalid roles/classes/versions,
over-cap values, trailing bytes and overlarge counts refuse. There are no signed
amounts, conversion readers or alternate accepted encodings.

Addition/subtraction first cancel denominator gcds. Remaining denominator
products fit u128; every numerator multiplication/addition is separately checked.
Multiplication cancels numerator/denominator factors before checked products.
An intermediate that does not fit u128 refuses, even if an unbounded temporary
could eventually reduce the result. Comparison uses Euclidean division rather
than overflowing cross-products. Exposure proportions use exact factor
cancellation on both sides of the equality, with no product or field reduction.
Supported operations never truncate or round. The whole-atom quotient plus its
same-owner reduced remainder exactly reconstructs a value. This is arithmetic,
not a native withdrawal or spendability claim.

There is one representation, not a share engine plus a parallel carry balance:
the fractional part of each claim is its owned carry. Split value and each
historical basis are conserved exactly and in the same proportion. Different
historical records are not merged; identical numeric totals do not make distinct
exposures interchangeable. Rational recombination is checked arithmetic only;
the private relation currently consumes one claim into two positive successors.
General multi-input private recombination and native exits are not implemented.

The component tree has a4096-total-commitment test bound and32-level private
membership paths. It is deliberately an in-memory admission harness, not a
production storage policy. Reaching this append bound refuses before mutation;
it does not establish lifetime recovery. No historical bytes or old reports are
deleted to free capacity.

## Authentication, private relation and current state

The test-only fixture uses maintained `genesis::build_partitioned`, then
`Genesis::authenticate` against separately held artifact/proof/policy pins.
The monetary profile is derived once from the baseline compiled NAM artifact;
two genuine maintained initializer owner proofs select3T public self-bond and1T
PeerLync delegation. Actual initialized totals are151T liquid +4T bonded +45T
locked =200T issued, with800T unissued. No monetary prover, RocksDB campaign,
new initializer or production rights mutator is copied into this experiment.

`Harness` accepts an immutable `Genesis` plus independent expected pins. The
actual `partition().entitlements()` and accepted financial mapping supply the
selected identity, allocation, public original owner, role, pool and amount.
Liquid allocations and locked grants are not entitlement substitutes. The
component binding commits network, complete NAM context, the selected artifact,
and the complete protected-rights digest. Adoption replaces one authenticated3T
entitlement with exactly one claim of the same owner, amount, pool and self-bond
role. Bonded backing, issuance and all production consumed markers stay unchanged.

The compiled adoption K12 and continuation K14 Halo2 relations derive their own
parameters/VKs; callers cannot appoint a weaker verifier. The source profile
includes the relation, accounting/canonical types, arithmetic gadget, locks and
relevant maintained NAM source, including the supply-bound definition.
All256-bit identities are two range-constrained128-bit limbs, never values
reduced modulo a curve field. Poseidon uses NAM's existing owner relation.
Commitments bind context, profile, private origin, public metadata digest,
the actual owner and fresh nonzero randomness. Every successor owner and origin
equals the input's; successor randomness differs from input and each other.

Continuation proves membership of the consumed commitment in the selected
current component root without revealing its index or consumed commitment.
Its public nullifier is `Poseidon(I2_NF_TAG, owner_secret, input_commitment)`.
It excludes action, split size, successors and new randomness. Initial adoption
instead uses the existing exact public entitlement identity across all proofs.
This namespace concerns new backed claims only: it does not spend an ordinary
NAM note or replace NAM's native nullifier.

Metadata amounts, classes, roles, maturity and historical bases are public
facts. The consumer recomputes/checks canonical facts, integer conservation,
current root, provenance and selected history; the circuit proves their private
association. A private authorization proof alone does **not** prove these public
economic checks. Tests include coherent public inflation that passes the private
relation and is refused specifically by the consumer's Bounds check. Refusals
assert both their exact boundary error and complete unchanged component state.

Consumption stages all checks before mutation. The component records each
entitlement identity and claim nullifier once and appends checked successors.
A previously valid proof can remain cryptographically valid while current
admission refuses its second effect, including new proof randomness and a
different split. These records are not durable or consensus-authenticated.

## Historical references and class limits

Metadata can express Pending, Committed, Active and Exit, effective height,
fixed seconds for maturity, and up to two distinct history references. Each
reference resolves to the complete separately selected record: stable validator,
start/end heights, liability end in seconds and total basis. Each claim also
retains its own exact attributed basis. A digest alone is never treated as
proof of the record's validity.

The fixture first consumes the adopted3T claim into retained ownership plus1/13.
It then consumes the retained claim under an independently selected synthetic
checkpoint containing two separate historical records, with source basis10/11
of current value and destination basis equal to current value. The already
selected records are mandatory on consumption: a bare Split cannot evade their
attachment. This checkpoint changes the pending class to active only at or
after its selected effective height. The resulting two-exposure claim is itself
consumed into same-owner successors including1/17, preserving both histories,
their proportional bases, role and time data.

These are explicitly **synthetic application-selected histories**, not genuine
CometBFT evidence, verified misconduct, an implemented movement between pools,
financial-role authorization for another pool, or a production clock. The
10/11 versus1 bases exercise distinct accountability; they do not approve S01's
fixed-principal/additive-overlap proposals. There is no slash execution or
new authority to select histories. A later consumer must obtain these facts
from authenticated current/historical application state instead of the fixture.
The existing scheduler remains responsible for S04-R01 emitted commitments,
H+2 effects, effective-time rewards and seven-day exit start. I2 never releases
committed backing, changes selection, or fabricates a security removal.

## Finite closure blocker and recommendation

Let `D = 18,446,744,073,709,551,615 = u64::MAX`. Existing claims `1/D` and
`3 - 1/D` are both canonical, individually supported and sum exactly to a pool
backed by3 whole CEC. A mandatory net reward1 under the proportional
auto-compounding candidate requires the first owner to hold `4/(3D)`.
Since gcd(4,3D)=1, its denominator is55,340,232,221,128,654,845, beyond u64.
`s04_i2_value_existing_owner_reward_capacity_blocker` preserves and checks this
failure, unchanged original ownership and backing, and the exact owned carries.
Its test PASS means the counterexample reproduced; **A01 remains BLOCKED**.

Repeated arbitrary splits and independently exposed lineages can reach finite
precision or record capacity; maximum observed bit length is not closure proof.
Refusing an unsupported new request before it changes state is correct. Refusing
an already-binding reward or trapping an accepted claim is not an acceptable
production remedy. Existing fractional ownership cannot be discarded, swept,
rounded up, transferred to a different owner, forgiven or turned into an implied
minimum stake. The two-output-only relation also makes no claim to recover every
smallest representable fraction. No general native admission is enabled.

Before adopting a runtime format, select and prove a finite reward/share-index
and owned-residual construction closed under the required transitions, including
recovery at capacity. If that requires economic restrictions or a new rounding
beneficiary, obtain an explicit owner decision first. Increasing this denominator
width or adding more sample traces does not resolve the mathematical issue.

## Privacy, simplification and the later join

Genesis ownership is already public. Adoption discloses that existing owner and
entitlement; continuations reveal no new permanent owner key/hash, origin ID,
consumed commitment or private input index. Public amount, pool, role, time,
history references and nullifier timing can link activity. This is basic OptionB
privacy, not amount anonymity or a claim that conversion erases genesis history.
Only synthetic deterministic fixture seeds are committed; proof bytes, runtime
openings and verbose logs remain local.

The implementation reuses NAM's owner/hash/tree/initialization primitives and
the existing small arithmetic gadget. Public arithmetic stays outside ZK.
S02 remains honestly limited to its old u32/denominator1or3 relation because
its native-funding/registry adapter covers a different boundary; I2 adds no
fallback, production negotiation, second monetary ledger or fee consumer.

After the finite representation/rights blocker is resolved and shared ownership
renewed, join accepted effects to the maintained ledger/state/writer transition:
atomically consume the actual current genesis right or claim, commit its one-use
key and successor commitments/metadata/exposures, and preserve backing once.
Bind authenticated scheduling/time/history and provide private delivery plus
retained-data recovery. I1 exposes no rights mutator, so its immutable consumed
flags cannot be treated as the implemented runtime join. No shared-core changes,
later NAM import, native activation or automatic next slice are authorized here.
