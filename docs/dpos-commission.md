# S05-P2 effective-power allocation and fixed commission

P2 established this development accountant through core inputs. P3 reuses it
in the separately authorized [fixed-member native reward-only profile](dpos-native-authority.md).
Public/default financial admission and mainnet activation remain closed.
P7 adds separately permitted [finalized-prefix SHARE materialization](dpos-commission-prefix.md)
through the protected original owner; native reserve capture stays closed.
The independently pinned genesis discloses rate r with denominator D=1,000,000,
financial owner, initial ceiling and maximum ceiling. Registration verifies
0 <= r <= min(initial,maximum) <= D. No rate editing is supported. Positive
commission uses an explicit commission-enabled core or separately admitted native
profile, distinct from enrolled I5; I5 retains its zero-commission restriction.

For gross funded reward G in Q4096 asset quanta, compute (C,k')=divmod(G*r+k,D).
Each pool has its own carry k, following only its allocated gross stream.
Block records retain both actual source amounts; fees are never new issuance.
k is a subquantum rate-division accumulator, not another asset balance: aggregate
assigned commission differs from ideal by k/D < one asset quantum. At terminal
history the accumulator remains recorded, nonspendable, never swept. The inter-pool allocation rule is specified below. Pure claim transformations create no rewards.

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
existing finite append budget. Two final materializations per configured pool are always reserved;
earlier optional materializations must leave room for successor credits. At the
last admitted block, AdoptCommission checks and materializes exact funded credits
after rewards within that SAME atomic block, releasing the two prepaid budgets.
No extra block, reward waiver or quota increase is needed. Capacity can defer
optional materialization to this boundary, never refuse a funded mandatory reward.

Lazy share and reserve entitlements use the existing genuine Adopt relation:
owner knowledge, complete instruction/metadata commitment and ordinary NAM
context are proved; the common reducer separately checks the exact selected
credit, amount, financial owner, live cursor and once-only consumption. Completed
SHARE selections bind an explicit predecessor/cutoff and the actual cutoff block;
later rewards preserve those selected units. All competing share selections from
one pool/predecessor share one financial exclusion lane, including the terminal
core action. Only that exact post-reward containing-block construction omits its
own block hash to avoid a proof/hash cycle. Historical reserve balances cannot be
selected as shares. Each materialization records its actual inclusion height,
selected boundary, phase and metadata. Share
exposure uses its own accrual history identity, never the genesis cohort. Reserve
exposure uses asset quanta. Block records retain source and conversion amounts
for public provenance and deterministic validation. Broader penalty allocation,
operator exits and new-cohort lifecycle remain unqualified. The metadata height
is the tranche boundary, not a declaration that every unit was bonded then; the
full economic prefix retains earlier carried-reserve origins. Unsupported claim
transforms refuse. Offline owners are unnecessary for accrual.

All fields use current CECSTK v4, bound by existing state hash, page records and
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
The new descriptor is cec-network-dpos-s05-p2-core-v1. The ordinary I5 schema
requires its original capacity identity and its permit rejects this core profile.

For repeated operations at actual share prices P_t, each idle reserve interval
has opportunity cost R_(t-1)*(P_t/P_(t-1)-1); carry it forward at subsequent price
ratios to bound terminal foregone value. Entry rounding contributes less than one
quantum per conversion at that operation, likewise weighted by later price ratios.
The rate-division allocation error remains below one unweighted quantum; do not
confuse that with a promise of below-one-quantum final compounded economic error.
A uniform loose reserve bound in the original no-operator-exit domain is
ceil(MAX/S_operator,0)-1 quanta, where S_operator,0 is the initial retained
operator self-bond units. That initial-supply lower bound does not apply after
S06-P5's closed-core SelfBond withdrawals; the actual current-supply per-operation
bound remains valid. Actual per-operation bounds are much tighter.
Small pools at large prices can have material idle residuals. This is explicitly
bounded development arithmetic and does not select mainnet precision or claim
perfect ideal allocation. Every recorded residual remains the financial owner's.


## Approved inter-pool allocation (S05-R01)

The owner approved S05-R01 for this slice: add the finalized block's actual subsidy
S and exact unconsumed fee holding F once, then allocate G=S+F in whole native atoms.
For each positive effective integer power p_i, compute divmod(G*p_i, sum(p_i)).
Distribute the remaining atoms by decreasing remainder, then ascending full stable
pool-ID bytes. There are 1–32 effective members. The exact sum is G; every pool's
error from its rational quota is strictly less than one atom. A zero gross still
validates the authority and records zero allocations without conversion. There is
no inter-block allocation dust/carry. Repeated tied IDs may repeatedly win; neither
long-run equality nor allocation monotonicity is promised.

One maintained State holds a canonical pool map, one global claim tree and conflict
namespace, one global source history, and one atomic prepared transition. Each
pool owns its backing, operator/delegator attribution, fixed-rate commission,
reserve, credit history and held exits. Apply the P1 operation above to a_i*Q
exactly once. Global S,F are not repeated as local income. Every global block
record retains actual block/evidence identities, S,F and effective snapshot; its
pool map retains a_i and complete conversion provenance. The fee source identity
is that same finalized engine block's holding, debited once by the common evaluator.
Credit origins bind pool ID, global source/authority and local accrual history.
The containing block hash is excluded only from its own owner authorization digest,
while its actual hash remains in committed state, preserving P1's cycle avoidance.

Initialize all candidate IDs, consensus keys, owners and rates from authenticated
genesis. The descriptor binds every configured candidate's consensus key, including
unselected candidates; CEC signer indices remain descriptor indices with zero
power for inactive members. Select at most 32 by exact eligible backing, incumbent
then stable-ID stake ties. P01 floors aggregate pool backing only once for power.
H's snapshot forms after reward and projected qualified delegation exits; it is
immutable through H+1 and becomes effective at E=H+2. E exits precede E reward.
Reward allocation uses that effective roster, never new backing or the prior commit.
Offline owners do not delay accrual or effective exit. Inactive candidates receive
no allocation and retain their own prior credit/reserve/carry. An already ineligible
or paused candidate's delegator may still request an otherwise valid exit. When
its pool is absent from current authority and every emitted future roster, settle
at that finalized request checkpoint before rewards and start the existing countdown
there. Otherwise preserve emitted backing and use the scheduled effective boundary.
Existing eligible operator guarantees and a nonempty supported roster remain checked.

## Bounded core admission and persistence

This fixed development domain retains funded operators and a nonempty eligible
roster; it does not add operator exits, new cohorts, deposits, rate changes or slash
adjudication. Unknown evidence remains an unresolved hold across all pools.

Initialization preflights the shared 4096-claim append/successor reservation budget:
8 per unadopted genesis right plus 16 per configured pool for two terminal credit
shapes. Optional materializations retain successor budgets; final AdoptCommission
releases the prepaid budgets in the same last admitted block. A conservative
complete-lifetime encoded-state bound must fit 16MiB. Requests plus materialized
credits cannot exceed their actual shared appended commitment count. Powers,
allocation/source history, counters and every pool account are canonically encoded
and replayed; replay reconstructs scheduled authority from economics instead of
trusting stored weights.

The core descriptor also reserves two terminal claim operations per configured
candidate, including inactive candidates with old rights. It checks transaction
count, full framed receipt bytes (bounded candidate/proof plus both weighted
certificates), checkpoint bytes and the actual seven-dimensional resource policy,
including shared checkpoint work. Configurations that cannot fit are refused before
obligations are accepted. The 3-pool joined fixture uses 16MiB public/checkpoint bytes,
32 MiB work with all weights 1, 64 transactions and 131072-byte frames. These are core
settings; signed/native/PNDR service quotas are unchanged. Arithmetic 32-member
coverage does not claim a reachable 32-pool funded network qualification.

Retained P2 evidence used CECSTK v3, cec-paged-ledger-dpos-p2-v1,
CEC-STORE-DPOS-P2-1 and native-input journal Stage tag 15 with a canonical bounded
update vector. Current P7 source requires CECSTK v4 and DPCS v2 for fresh state;
retained fixtures are not converted or reset. The core profile
binds all maintained staking reducer/allocator/codec/accountant sources and claim
proof profile. Native I5 adapters explicitly reject this core identity; default,
public and native admission remain disabled. This core result does not establish
native quorum handover, BFT/PNDR finality or mainnet economic qualification.

The later [P4 core handover contract](dpos-financial-handover.md) reuses these
economics with its own profile and guarded-store format. It adds no commission
owner change, fee change or network startup permission.
