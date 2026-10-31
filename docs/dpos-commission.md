# S05-P1 fixed commission in the maintained single pool

This is a core-only development construction, not native or mainnet admission.
The independently pinned genesis discloses rate r with denominator D=1,000,000,
financial owner, initial ceiling and maximum ceiling. Registration verifies
0 <= r <= min(initial,maximum) <= D. No rate editing is supported. Positive
commission requires commission_core_profile(), distinct from the enrolled I5
identity; I5 retains its zero-commission configuration restriction.

For gross funded reward G in Q4096 asset quanta, compute (C,k')=divmod(G*r+k,D).
The same carry k follows the combined subsidy and fee stream of this sole pool.
Block records retain both actual source amounts; fees are never new issuance.
k is a subquantum rate-division accumulator, not another asset balance: aggregate
assigned commission differs from ideal by k/D < one asset quantum. At terminal
history the accumulator remains recorded, nonspendable, never swept. This makes
no inter-pool rounding decision. Pure claim transformations create no rewards.

Let old pool be (B,S), owned uninvested commission reserve R. First A=B+G-C
credits existing holders, including old operator shares. Then V=R+C,
m=floor(V*S/A), cost=ceil(m*A/S), R'=V-cost. Use the existing conservative
entry rule; pool becomes (A+cost,S+m). Minted m belongs only to the financial
owner. Existing notes retain immutable units. New commission cannot capture this
block's net reward again. R' is owned, nonrewarding, and retried at later post-net
prices. It is neither lost nor swept. Materializing it freezes those exact asset
quanta as a nonspendable BondedReserve claim, removes them from R, and includes
them in held reserves. No penalty clearance or general operator exit is implied.

R' < ceil(A/S). Conservative conversion transfers less than one asset quantum
of entry rounding to prior shares per nonzero conversion: (cost*S-m*A)/(S+m)<1.
Relative to exact price at that operation, uninvested error is bounded by R'
and that less-than-one quantum; over n conversions entry errors sum to <n
quanta before subsequent returns. Rate division cumulative error is <1 quantum.
Nonrewarding residual has an explicit opportunity cost bounded by each recorded
reserve and subsequent net return, rather than a claim of exact rational NAV.
A split/recombine cannot create reward events or alter this accountant's stream.
Distinct reward partitions preserve rate carry, but generally change prices and
conversion/compounding; no false partition equivalence is claimed.

Initial B=S>0; net rewards, conservative conversion and existing floor exits
preserve B>=S>0. Thus m<=V and cost>=m. Total assets (pool+unmaterialized reserve
+held+paid) grow by G exactly, and supply stays <= pool backing <= the global
Q4096 cap. Products of bounded Units fit u128. No rational growth, new minimum,
per-block note or mandatory claim append occurs. Optional claims preflight the
existing finite append budget. Two final materializations are always reserved;
earlier optional materializations must leave room for successor credits. At the
last admitted block, AdoptCommission checks and materializes exact funded credits
after rewards within that SAME atomic block, releasing the two prepaid budgets.
No extra block, reward waiver or quota increase is needed. Capacity can defer
optional materialization to this boundary, never refuse a funded mandatory reward.

Lazy share and reserve entitlements use the existing genuine Adopt relation:
owner knowledge, complete instruction/metadata commitment and ordinary NAM
context are proved; the common reducer separately checks the exact current
credit ID, amount, financial owner and once-only consumption. IDs bind state,
kind, last materialization boundary, current finalized height and accrual
economics. Prior actual block hashes are bound; the through-height block hash is
excluded from the owner authorization digest to avoid a proof-containing block
hash cycle. Its actual hash remains in the committed source record. Each
materialization retains its boundary, phase and metadata. Share
exposure uses its own accrual history identity, never the genesis cohort. Reserve
exposure uses asset quanta. Block records retain source and conversion amounts
for public provenance and deterministic validation. Broader penalty allocation,
operator exits and new-cohort lifecycle remain unqualified. The metadata height
is the tranche boundary, not a declaration that every unit was bonded then; the
full economic prefix retains earlier carried-reserve origins. Unsupported claim
transforms refuse. Offline owners are unnecessary for accrual.

All fields use current CECSTK v2, bound by existing state hash, page records and
guarded Stage/Activate. No old-state reader, conversion or reset is provided.
Existing common subsidy, fee holding/debit, proof verification and writer own the
transition. E exits still precede E rewards; emitted powers remain immutable
until their existing H+2 boundary. S04-R01/P01 continue unchanged.

Ordinary Adopt materializes already-completed credits before this block's reward.
AdoptCommission uses the same genuine 0-input/1-output owner association relation
with its own action tag. The common reducer verifies it after actual funding,
against the original pre-block claim anchor and the exact resulting credit. Two
post-reward claims may share that anchor; live consumed IDs still prevent reuse.
An incorrect economic projection fails the entire prepared transition. Projection
is DATA, never finality. The core fixture uses explicit synthetic block inputs;
no native mempool, wallet quoting UX or network activation is qualified here.
The new descriptor is cec-network-dpos-s05-p1-core-v1. The ordinary I5 schema
requires its original capacity identity and its permit rejects this core profile.

For repeated operations at actual share prices P_t, each idle reserve interval
has opportunity cost R_(t-1)*(P_t/P_(t-1)-1); carry it forward at subsequent price
ratios to bound terminal foregone value. Entry rounding contributes less than one
quantum per conversion at that operation, likewise weighted by later price ratios.
The rate-division allocation error remains below one unweighted quantum; do not
confuse that with a promise of below-one-quantum final compounded economic error.
A uniform loose reserve bound is ceil(MAX/S_operator,0)-1 quanta, where S_operator,0 is the initial retained
operator self-bond units; supply never falls below that retained amount; actual per-operation bounds are much tighter.
Small pools at large prices can have material idle residuals. This is explicitly
bounded development arithmetic and does not select mainnet precision or claim
perfect ideal allocation. Every recorded residual remains the financial owner's.
