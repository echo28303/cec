# R1 lifetime decision — proposed, not adopted

**Current-scope update, 2026-11-16 UTC:** the owner has adopted the complete
historical draft section at revision `25a1737e1cb881ab2deb426aa94eab0d44b22631`
and launched A1. **Path A APPROVED; A1 PASS for the scoped retained-history segment, including bounded current monetary accounting and genuine dormant commission payout.** See the
[actual decision and implementation state](dpos-b10-retained-history-segment.md).
The R1 text below remains historical, including its original UNAPPROVED heading
and NO-GO. It no longer describes the current A1 architecture-approval status.
Path B remains unselected; P7 remains PARTIAL.

2026-11-15 UTC. **R1 REVIEW_READY is a proposal-only label. All approval wording
below is UNAPPROVED. P7 remains PARTIAL; successor implementation/run NO-GO;
1 backend + 4 testnet outcomes remain.** D04, final public D05 and D07 stay OPEN.
B09 stays accepted at Choice 1 observation-only initial synthetic-testnet scope.

Recommend **A: exact-history, provisioned growth** for a future initial synthetic
testnet, conditional on an explicit narrower acceptance decision and implementation.
Keep **B: prospective bounded representation** as the sole unselected alternative.
Neither currently satisfies the unchanged whole-lifetime contract. A avoids the
new recursive-proof/private-compaction dependency by retaining the original data;
it does not solve constant total storage or assure completion after resources fail.
This review grants no authority to implement either path.

## Requirement ownership and interpretation

The controlling baseline is [B10 and T01–T04](dpos-completion-audit.md#b10), including
B10's no-stranding/no-unbounded-growth stop condition, with the dated
[P7 partial result](dpos-b10-lifetime-continuation.md). The original row texts and
owner-confirmation summaries are retained in support
[`coverage.json`](https://github.com/echo28303/cec-support/blob/a14c1b7c7adedc1f603972b341f5cb46804f84a5/reports/CEC-DPoS/COMPLETION-AUDIT-A01/coverage.json).
Those summaries are editorial records, not verbatim owner quotations. This table
separates their guarantees from the compact construction's additional assumptions.

| Requirement / class | Source, owner/status | Consequence for this decision |
| --- | --- | --- |
| Valid money, exact authorization, original clocks, durable reservations, private signing exclusions and anti-rewind | [AGENTS §§5–6](../AGENTS.md#5-preserve-the-guarantees-while-simplifying-the-implementation); ledger/core, Guard, native signer and protected wallet owners; retained security invariants | Both paths must retain these. Missing history/UNKNOWN never permits conflicting use, refund or a replacement original. |
| Bounded block bytes/work, local jobs/memory/rate; protect admitted duties | Confirmed decision:15B.1/31F, AT-34 and OPEN-16/17; B10/T01; numeric public settings still open | Keep per-call/block bounds and admission/backpressure. These do not imply bounded lifetime data or a finite all-right completion bank. |
| Bounded permanent state/history/claims/signing retention and safe continuation; no stranded accepted obligation at old limits | B10 acceptance/stop; [P7 retention inventory](dpos-b10-lifetime-continuation.md#whole-supported-state-inventory-and-pricing); engineer unassigned; PARTIAL | A requires an explicit scope amendment, not a relabeling of this row as PASS. B must still prove its proposed stronger compact bound. |
| Fixed total lifetime retention; finite prepaid bank covers every future right, including automatic economics | [Successor proposal](dpos-b10-successor-lifetime-proposal.md#financial-admission-and-completion-bank), [feasibility Gate 1/3](dpos-b10-successor-lifetime-feasibility.md); prospective design, unproved | A replaces this construction assumption with interval provisioning and admitted-work bounds. G1's conditional reward-work formula is not an all-family or fee-feedback proof. |
| Arbitrary supported completed Shares cutoff, current completed Reserve cutoff and distinct after-reward phase; no advance pin/online duty | [G1 exact contract](dpos-b10-successor-reward-sufficiency.md#exact-contract), [rewards.rs](../crates/cec-ledger/src/staking/rewards.rs) and [reserve.rs](../crates/cec-ledger/src/staking/reserve.rs); implemented consumer semantics | A preserves exact selections, identities and origins. B changes selection/identity only prospectively and needs explicit approval. |
| Claim remains valid / data remain available / conditional progress / physically reserved completion | Successor §§financial admission and physical storage; feasibility Gates 1–3; separate obligations | A preserves rights, conditions availability on retained copies, and conditions progress on resources plus owner/quorum/clock/evidence. Safe low-space refusal is not completion, exclusive reserve or payout. |
| Independent genesis validity | Successor recommendation and authorized feasibility scope; public observer/replay owners | Selected for BOTH paths. A keeps full replay. B cannot delete a prefix without a justified replacement validity route. |
| Recent trust and canonical chain authentication | [client_trust.rs](../crates/cec-abci/src/client_trust.rs), [observer.rs](../crates/cec-abci/src/observer.rs); live trust owners | Genesis validity alone does not select a recent canonical tip. Keep independent pins, authority/F+1 checks, five-day trust expiry and current rebootstrap/full-replay rules. An archive is not a trusted checkpoint. |
| Private same-key continuity | [Guard](../crates/cec-store/src/guard.rs), [writer](../crates/cec-store/src/writer.rs), feasibility Gate 2; mandatory | Full public replay cannot reconstruct private exclusions, nonce allocations, UNKNOWN or native H/R/S. No private prefix deletion in A. B's opener/equivalence remains unproved. Guard does not claim protection against coordinated rollback of every local copy. |
| Measured finite provisioning interval versus lifetime upper bound | T01, AT-46; prospective A operating model, not an existing approval | A finite projected peak can justify one interval only. It cannot establish constant-total lifetime storage or final public D05. |

G1 rejected **its scalar-plus-two-pins Q**: equal encodings produce different real
entitlement acceptance. It did not prove all successors impossible. Reuse its two
directed tests and the four feasibility checks only at their reported component/
backend scopes; no experiment or pin enlargement is needed here.

## A — exact history with provisioned growth (recommended for decision)

Retain shared canonical source records, not a separate prefix for every cutoff.
Keep every native block/commit, exact application input and required state object
from genesis; block hashes/times/authority, subsidy/fee amounts and all per-pool
allocation/quote/commission/carry rows; original claim/Reserve generations,
materialized IDs, requests, origin/lineage/liability events, effective E and clocks;
registry/supply/nonces/vesting consumed bits and latent rights. Retain all private
financial/native decisions and protected owner originals, proofs, approvals,
reservations, outboxes and UNKNOWN under their existing separate owners.

Initially those owners retain the data locally. Optional public archive replicas
contain exact public source records and witnesses, never private signing history.
Their availability/operator, copies and restore traffic must be funded and counted.
No archive service is selected here. A dormant owner retrieves the relevant public
range plus its own original protected data, authenticates against independently
validated history/current trust, and uses the unchanged claim consumer. Losing all
copies can make an unexpired right unavailable; the digest cannot restore it.
No requirement to stay online, preselect a cutoff, force exit or expire rights is
introduced. Private owner recovery still needs its retained data as well as keys.

`minted_through` scans the complete initial..cut range (including its completeness
count); `credit_identity` hashes the exact serialized prefix, including old rows
after materialization. `reserve_origin` also needs the prefix and prior generations.
`statement_credit` checks identity/selection, not amount alone. Later
[`economic_portions` / `commission_origin`](../crates/cec-ledger/src/staking/monetary_state.rs)
read each positive-minted origin and exact-split exposure, preserving lineage and
liability intervals. Full source retention supports these existing semantics.
It does not by itself make their execution bounded.

At elapsed H, an uncached prefix query has O(H) reads/hash input; processing a
credit's H-range can emit O(H) origin portions. Genesis replay costs grow with
history and operations. Today's whole-state encoding/audits add growing work to
ordinary transitions. A future implementation must use bounded resumable read/
verification work with exact-context receipts, shared immutable checked readers
and bounded resident pages. Yielding bounds each step, not total work or latency.
External decode and fresh signing/authority checks remain separate boundaries.
Consensus cannot trust a client-side cached answer: legacy v3 prefix verification
must actually be bounded/resumable at its owning validation path or supplied with
an adequately justified equivalent checked result. If this cannot be integrated
without violating bounded block work, stop; A is not ready for release. A mere
asynchronous GUI query or raised work limit is insufficient.

### Provisioning bill and resource-conditioned progress

For a declared planning interval ending at H, let P be retained pool population,
N public native/input records, A actual pool-allocation rows, C claims/branches,
E authority/liability/control events, O protected owner objects, and t durable
batches with encoded lengths b_i. Let R_x count **actual copies** of each class.
A conservative symbolic peak is:

```text
S_peak(H) = sum_x R_x * L_x(H)
          + DB_peak(H, schedule) + WAL_peak(H, schedule)
          + publication_temps + concurrent_snapshot/export_copies
          + failure/recovery_transients + bounded_logs + halt_headroom
L_public = L_native(N) + L_shared_block(H) + L_alloc(A)
         + L_claim_origin(C,E) + L_registry_supply_vesting + L_membership_receipts
L_private = L_native_signing + [80 + sum_i(b_i + 190)] per Guard journal
          + L_owner(O) + L_approvals_proofs_outbox_UNKNOWN
```

Charge DB/SST/index/manifest/live/obsolete files once under DB_peak (including
compaction overlap); WAL separately. Charge logical payload separately only when
it is an additional retained archive/page/journal copy, not again for the same
DB-resident bytes. RAM working pages and startup/query CPU are separate budgets.
Count every public archive/replica, local source copy, page-store temporary and
canonical object, snapshot, encrypted wallet generation/export, private custody
backup and retained failed/ambiguous publication. Pending journal Prepare adds
`b_pending + 113`, followed by a 77-byte Commit. Existing PageStore publication
prices 2B bytes/two names at peak and B/one after durable completion; it supplies
no whole-backend reserve. DB/WAL amplification and concurrent peaks are UNKNOWN,
not an invented RocksDB multiplier. No measured physical bound is claimed.

G1's per-pool identity input is 97 bytes for a row without allocation, 149 with
allocation; an after-reward final row omits only 32 hash bytes. Thus independently
expanded dense origin streams cost at most `149*P*H` input bytes (not a disk bill).
Shared exact encoding can factor the common fields rather than store those P
copies. It still retains at least a growing block term plus actual allocations.
At an **illustrative local** 12-second cadence, 30 days means 216,000 blocks:
32 expanded pool streams mean 1,029,888,000 bytes (982.177734375 MiB).
This is arithmetic on hash inputs, neither a backend measurement nor final D05.
Native/app/private copies and peaks are additional. Annual or million-block DATA
generation is unnecessary to establish that this term grows.

Before each operating interval, measure the supported shapes/peaks, declare
byte/inode/work and restore budgets, identify the provisioning operator, and admit
new exposure only within that allocation with checked completion/halt headroom.
Account for automatic subsidy/fees, latent Active/genesis/vesting rights, zero
captures and carry branches, not only explicit pending work. A paid completion
fee can itself create a commission right; subsidy exhaustion is not debt exhaustion.
There is no proved finite lifetime bank here. Provisioning must continue before
headroom runs out, even after discretionary admission closes. Any new global
admission allocation must be canonical; a writer's known-original union is not a
global cap. D07 public approval/fee-budget policy remains a separate open decision.

Low-space admission refusal, durable intent and halt reporting must be implemented
and demonstrated at each owning store. Free-space observation/quota is containment,
not exclusive ownership of future extents. A supports **conditional** progress if
owners participate, quorum and genuine heights/clocks/evidence progress, required
data remain available and operators provide resources. It promises no completion
with exhausted/lost storage, missing private history, unavailable owners, absent
quorum, stale trust or unavailable dependencies. A resource halt may be indefinite;
rights/locks remain. No forced payout, cancellation, refund, chain reset or clock
renewal follows. Isolated sub-atom carries retain their rules, not invented payout.

### New context continuation and actual implementation gaps

For a NEW inactive context, select repeatable retained-segment growth, bounded
incremental work and an explicit same-history signing/provisioning policy **before
any effects**. Storage segments are not finite protocol windows: filling one must
open an authenticated successor retaining its predecessor, without resetting
identities/counters or imposing a final supported height that expires dormant
rights. Checked coordinate exhaustion is still a hard refusal, not an infinite
integer claim; address it before that domain is consumed. Finite operator permits
still expire and require separately authorized continuation with original history,
current trust and honest clocks. They cannot silently extend used H32 or renew
old allowances. All existing contexts and permits remain immutable.

| Current bottleneck / owner | Required A engineering, not implemented by this review |
| --- | --- |
| [P6/P7 bindings](../crates/cec-core/src/pndr_dpos_b10_p7_binding.rs), staking `max_native_height`/`lifetime_native_height`, canonical marker gate | Replace finite H32 semantics only in a fresh versioned context. Separate bounded fresh admission from retained and latent-right continuation; canonical/private classification must agree. No larger constant masquerading as continuation. |
| [codec.rs](../crates/cec-ledger/src/staking/codec.rs) and [staking mod](../crates/cec-ledger/src/staking/mod.rs) | Current 16 MiB whole state, MAX_BLOCKS=4096 base domain, full contiguous block validation, u16 paid-height offsets/counts and complete-history audit cannot serve growing lifetime. Introduce authenticated segmented/paged canonical records and checked streaming validation; preserve exact legacy reward-identity input bytes in the new context. Changing state-root encoding requires explicit version/binding. |
| [claim capacity](../crates/cec-ledger/src/staking/monetary_capacity.rs), horizon/rewards/reserve/monetary consumers | Current MAX_CLAIMS=4096, two histories per claim, shared occupancy and many encoded u32 counts remain finite. Retain old rows outside bounded working pages, provision additional rows and all promised branches; distinguish fresh-work refusal from dormant completion. No silent family disabling, pruning or free extra slots. |
| [financial_handover.rs](../crates/cec-store/src/financial_handover.rs), [handover capacity](../crates/cec-core/src/handover.rs) | B03 has eight handovers, sixteen local facts, 512 dependencies, eight conditional slots; per-origin dependency ceiling 512 KiB and stable-slot local/global union ceiling 16 MiB (`handover.rs`/`handover_limits.rs`). `financial_headroom` multiplies finite remaining blocks by maximum whole-state/native copies. Replace that lifetime formula with interval accounting, retained exact records and repeatable authenticated handover; classify newly required safety facts without discarding exclusions. |
| [writer.rs](../crates/cec-store/src/writer.rs), [Guard/codec](../crates/cec-store/src/codec.rs) | Default 16 GiB journal ceiling (validated configurable range is not a lifetime solution), 64 MiB checked batch/one million items, full batches retained/replayed at open. Add bounded batches and authenticated retained journal segments with exact sequence/hash/DB reconciliation, no missing-prefix opener. Count retained private segments and open cost. |
| [state_view.rs](../crates/cec-ledger/src/state_view.rs), store, public observer, client trust, protected wallet stores | Join paged state/native replay, archives/membership witnesses, actual DB/WAL peaks, bounded owner generation admission and recovery. Whole-state cloning/hashing or cap enlargement alone does not provide bounded transition work. Preserve separate native/financial/owner state owners and fresh trust boundaries. |

No need to delete a public prefix in A, so no recursive verifier is required for
that purpose: independent genesis replay remains available from exact retained
bytes. No private compaction is proposed. A retained-segment opener still needs
real interrupted-write/reopen evidence; avoiding deletion does not prove it safe.

## B — prospective bounded representation (unselected alternative)

For a NEW context only, consider one concrete interface: versioned append-only
per-pool cumulative allocation commitments with Shares selections **only at
completed epoch ends**, plus the current after-reward phase and current-cutoff
Reserve capture. A leaf commits height/phase, original block/authority, exact
allocation/quote/units/rate carry and original economic-origin ID; roots and
cumulative units are public state. A selection binds new domain/version, context,
pool, kind, predecessor, cutoff/phase, units and a range commitment, rather than
v3's serialized full-prefix digest. A statement carries authenticated predecessor/
cutoff cumulative values and range evidence; zero/conflicting/predecessor rules
remain explicit. Legacy v3 statements/contexts must refuse, never alias to new IDs.
This restricts previously supported intra-epoch cutoffs and changes entitlement
acceptance. Amount, rounding, Reserve ordering and liability equivalence are
**unproved**; they must be separately approved if found to change economics.

A dormant owner asks a public witness keeper for exact leaves, paths and range
records under independently validated roots, and combines these with its retained
private ownership material. Initially keepers must retain all leaf/version data
and enough tree nodes to generate old paths; replicas/restore copies count toward
total storage. The owner does not need prior online witness updates. If every
keeper loses the data, this design has no witness recovery guarantee. Latest
balance/root alone cannot answer it. A fixed-depth coordinate tree bounds path
length within its selected namespace, not accumulated leaves or total retention.

The real downstream consumer must obtain the ordered positive-minted origin
vector, exact split basis and lineage, and relevant liability/effective-E intervals.
Carry that vector in authenticated bounded pages referenced by the materialized
credit; `economic_portions`, Request/Move/split, Reserve realization and later
assessment must check the same origins and sums. A range-sum proof alone cannot
replace this vector. Total pages/work still grow with the selected interval.
A claimed bounded replacement must prove a sufficient compact partition for all
future liability/branch operations, or retain and charge those pages. No such
sufficiency proof exists. Reserve generation/predecessor evidence and rounding
carry must have the same closure, not just a new hash.

Affected callers are reward selection/statement encoding and proof circuits,
accountant/materialization, `reserve_origin`, `economic_portions` and liability
assessment, canonical codec/root, native replay, owner planning/export/recovery,
public witness retrieval and private writer dependency checks. This is a coordinated
new-context semantic change, not a new proof API attached to today's verifier.
No existing money, entitlement, proof, signature or custody is migrated or rebound.

Both paths retain independent genesis validity. If B keeps all public history,
full replay supplies that route but fixed-total retention is still unmet. If it
later deletes a prefix, feasibility Gate 2 requires an actual recursive verifier
for the native/application/signature/Halo2 relation plus available dependencies;
today's native verifier has no such implementation. Recursion neither recreates
lost leaves nor provides private authority. Private baseline/suffix closure,
atomic generation selection, anti-rewind assumptions and same-key future-signing
equivalence remain separate unproved obligations before any private deletion.
Physical reserved completion space remains Gate 3 regardless of proof size.

## Decision comparison

Status here describes a design obligation, not new execution evidence.

| Dimension | A — recommended proposal | B — unselected alternative |
| --- | --- | --- |
| Economic rules | Preserved; original fees, supply, clocks, dust and liability | Intended preserved, equivalence unproved; any change needs separate approval |
| Identity/query | Preserved exact supported cutoffs/phases/v3 inputs | Changed epoch-only Shares cutoffs and versioned range identity |
| Genesis validity / recent trust | Preserved full replay / separate current pin and trust | Preserved full replay initially; deleted-prefix validity unproved / same recent trust |
| Dormant-owner data | Conditional on retained public and own private copies; no online/pin duty | Conditional on historical witness keepers plus private data; new witness interface |
| Private signer safety | Preserved full private retention; segmented opener unimplemented | Must preserve; compact opener/equivalence unproved |
| Current working data | Proposed bounded pages/steps; current whole-state path must change | Proposed roots/pages; partition sufficiency unproved |
| Total public/private/archive retention | Explicit growth, changed from constant-total aspiration | Fixed-total claim unproved; witness archives still grow |
| Query/replay work | O(history) total possible; bounded steps required | Path proof may shrink; origin partition/availability and replay work unresolved |
| Physical completion reserve | Unproved; narrower resource-conditioned progress proposed | Unproved; recursion supplies no physical reserve |
| Exhaustion | Safe refusal/halt must be shown; indefinite delay possible, rights retained | Same safety obligations; stronger lifetime completion not established |
| Implementation/dependency cost | Significant paging/segmentation/admission/recovery joins; existing cryptography | Those joins plus semantic/circuit/witness changes; recursion only if deleting prefix |
| Release acceptance | Explicit narrower first-testnet amendment required; T01–T04 outstanding | Explicit identity/query approval plus sufficiency, validity/private/physical gates |

A is the smaller viable direction to develop because it preserves the real
consumer's data and avoids deleting a prefix that would need new proofs. Its
present codec/work risks prevent declaring it implemented or ready. B adds a
semantic and proof burden before demonstrating bounded total storage; it is not
the initial choice. No trusted-checkpoint alternative is proposed by R1.

## Exact draft owner approval — UNAPPROVED

> For a future NEW inactive initial synthetic-testnet context, I select Path A's
> exact-history/provisioned-growth architecture for subsequent engineering. This
> is a narrower lifetime acceptance scope, not a finding that P7 already passed.
> Amend B10's bounded permanent state/history/claim/signing-retention and
> no-stranded-obligation acceptance, and the corresponding P7 whole-lifetime/
> total-retained-disk claims, to require bounded block/request steps and resident
> working data, explicit growing total retention, measured finite provisioning
> intervals, and safe resource refusal with original rights and locks retained.
> Lifetime completion is conditional on ongoing resource provisioning and data
> availability; it is not guaranteed from already reserved lifetime physical space.
>
> Preserve decision:31F and AT-34's bounded validation and protected-duty intent,
> with progress evaluated within the provisioned available-resource envelope;
> make the resource condition explicit in OPEN-17 permanent-growth acceptance
> and T01/AT-46 measurement. Keep 15B.1/OPEN-16 numerical calibration open.
> Preserve AT-39 signed deadlines/original duties and AT-45/31U isolation unchanged.
> No positive fee floor, reward cutoff, forced exit, rights expiry, cancellation,
> refund, economic-clock change or trusted-checkpoint initialization is approved.
> Independent genesis validation, recent canonical-chain trust, value/proof/
> authority checks, exact origin/liability accounting, same-original retry and
> private signing/recovery protections remain required. An archive adds an
> availability dependency and storage copies, not a trust substitute or total cap.
>
> Operators must keep exact public history and protected private/owner data,
> measure peak bytes/inodes/work/restore needs and provision before headroom runs
> out. Owner participation, quorum, genuine height/time/evidence progress, current
> trust and available dependencies remain necessary. Exhausted/lost resources,
> lost required data/private history or absent participants can halt indefinitely;
> no eventual payout or every-quantum conversion is promised in those cases.
>
> All used contexts, H32, keys, approvals, original payments/proofs, UNKNOWN,
> histories, clocks and operational permits remain untouched. Record this as a
> new explicit scope decision while preserving original failed/unproved claims.
> B stays unselected; no historic ID or custody migration is approved. D04, final
> D05 and D07 remain open, and B09 remains Choice 1 observation-only.
>
> New-context implementation, bounded-work/codec and retained-segment recovery,
> actual resource/failure behavior and applicable caller joins are still required.
> T01 measurement and T02 monetary/consensus, T03 trust/signer/recovery and T04
> readiness remain separate. This review and this architecture selection do not
> authorize implementation or a run: a later work order must expressly authorize
> the concrete code and execution scope. No main merge, public activation, release,
> deployment, real funds or automatic successor is authorized.

This is proposed wording for the owner to accept, amend or reject. It is not a
record of an owner decision. Approved policy/coverage tables remain unchanged.

## One gated next implementation work order (do not execute in R1)

**Gate:** actual owner acceptance of the wording above (or an explicitly reconciled
amendment), followed by express implementation/run authority. Do not infer either
from REVIEW_READY. Proposed work order: **one retained-history segment boundary
through the dormant commission consumer in a fresh inactive context**.

1. Add the smallest versioned authenticated history-segment owner using existing
   PageStore/Guard primitives. Wire staking `codec`/`mod`, `scheduler`, `rewards`,
   `reserve`, `monetary_state` and `state_view` to a checked immutable range reader;
   preserve exact origin bytes and current selection/refusal semantics. Join store
   `writer`/`guard`/`codec` and `financial_handover` for durable sequence/DB selection
   and interval headroom. A segment is a storage boundary, not a new financial
   context or a final height. Existing used formats remain isolated and unchanged;
   unsupported/cross-context inputs refuse without conversion or reset.
2. Wire a new inactive descriptor/binding and authenticated native replay/open
   path, current ClientTrust and original protected-owner plan path. In that new
   selection only, remove the semantic terminal-height assumption and use explicit
   finite execution authority plus checked resource intervals. Preserve original
   counters, permission H/D, latent rights, signing floors and full prefix data.
   Do not globally increase codec/claim/handover/journal constants. If whole-state
   validation, origin expansion or remaining finite ceilings obstruct this path,
   resolve the owning paged/incremental boundary or stop with that exact defect;
   do not claim a larger horizon implements it.
3. Smallest genuine evidence, under a separately fixed attempt/time budget: valid
   original Shares materialization spanning one retained segment, actual downstream
   Request/effective observation/liability/maturity/realization/settlement/Redeem as
   applicable, authenticated accounting once, and same-custody reopen across one
   interrupted segment selection. Include a prior original partial duty crossing
   that boundary with unchanged bytes/proof/approval/locks; exact retry must add
   no money or allocation. Reuse unchanged proof/clock rules; do not simulate
   elapsed maturity as a native timing result.
4. Relevant refusal/continuity evidence: missing/tampered predecessor segment,
   stale or mixed journal/DB selection, wrong context, conflicting or rewound
   cutoff, unavailable current authority/trust and fresh allocation exhaustion
   refuse before effects. Low-resource refusal must retain original UNKNOWN,
   reservations and promised headroom; recovery uses the same selected segment
   and originals. No automatic replacement payment or prefix deletion. Establish
   one block/one epoch/two epochs before expensive setup if a new chain is needed,
   reusing the same services and authenticated 12-second/five-block compatible
   profile. No new chain is authorized by this document.

**Stop:** do not broaden to a generic archive/proof framework or benchmark. Stop
on a missing sufficient dependency, unbounded per-block validation, lost private
exclusion, unpriced automatic obligation, unsafe exhaustion/reopen or unresolved
ownership; retain the failing original. Finish the increment once that end-to-end
path and its affected refusals/recovery work, then return ownership. Other paging/
claim/control/handover/owner/provider/X01 joins remain required for A as the table
above specifies; this increment cannot establish all-family lifetime support.
No fixed number of remaining parts or full B10 closure is promised.

T01 must later measure real storage amplification/peaks, query/replay/proof phases,
representative hardware and cadence before final D05. T02/T03 then qualify the
selected release's monetary/consensus and trust/signer/recovery claims, followed
by T04's readiness decision. They are not substitutes for missing implementation,
and this work order does not execute them.

Simplification: retain one shared exact dependency layer instead of duplicated
per-cutoff histories; defer recursive proofs/private compaction and another pin
cache. Nothing from retained P7/G1 evidence or active safeguards is removed.
