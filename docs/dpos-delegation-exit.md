# Delegation entry, exit and settlement

The new S07 development format implements the approved [PR01-H contract](dpos-s07-p6-pr01.md#pr01-h-implementation-continuation): actual post-reward H move settlement, H+1 destination rewards/source attribution, delayed E power and observed E clocks. Historical E-settlement sections below remain evidence for their original profiles; Z1/Z2 remain UNRESOLVED. Ordinary entries/exits and other current CORE profiles retain their stated timing.

## Funded entry and current formats

S06-P10 adds `Deposit`, `RealizeEntry` and `RefundEntry` to the maintained
claim path. One current NAM monetary proof removes exact liquid native principal
plus the separately authorized fee and retains exact change. Its intent binds
the claim proof, pool, role and pending ownership. Delegation uses a fresh
per-entry blinded owner binding; SelfBond must prove the registered financial
owner. Funding an entry creates neither issuance nor a commission on principal.

`PendingEntry` is owned asset quanta outside backing, rewards and effective
self-bond. At snapshot H, safe entries schedule E=H+2. Conversion uses the actual
pre-reward E backing B and supply S: `u=floor(A*S/B)`, `C=ceil(B*u/S)`,
`R=A-C`. Unsafe optional entries retain an owner-recoverable NO_ENTRY result
before power emission. No guessed H price, zero-share debit or rewritten emitted
vector is allowed. The bounded local construction schedules at most one
positive entry per pool at a boundary; another pending entry receives an owned
NO_ENTRY result. This grants no public timing or admission guarantee. Late
realization materializes the immutable result without repricing it or delaying
its E rewards. New Active exposure starts at that exact
entry result; it never inherits genesis exposure or earlier offenses.

Unbonded residuals remain outside backing. Their same-owner refund pays whole
native atoms immediately and transfers only fractional carry into the existing
held Mature-claim path. It creates no staking maturity or penalty waiver.
Fresh funding into an empty eligible book receives a new authenticated entry
identity; earlier held rights stay isolated. Positive-supply/zero-backing entry
refuses without debiting funds.

The single accountant retains pending/unbonded stock, effective deposits and
dated payout provenance. Lifetime funding and payout flows use wide integers;
current-stock limits exclude historical paid value, so payout/redeposit cannot
count the same money twice. Canonical replay processes the original payout
heights. Private plans and guarded writers reserve activation, refund, exit,
carry, native-output and byte/journal work before admission. The finite CORE
completion rule does not gate native block progress.

Current claim metadata is v7, statement v9 and staking state codec v17 for S07
(v18 for other current CORE profiles), with the
matched monetary/claim proof profiles. Earlier encodings refuse without migration
or reset. Retained historical runs keep their original software and evidence.
The new closed entry-core descriptor and exact local S06 native permit are
distinct from earlier profiles. Native execution, protected recovery and actual
recovered spending require their own executed evidence; source wiring alone
does not establish them. Public/default admission remains disabled.

An owner command uses authenticated local history, not merely its configured
history target. The S06 adapter synchronizes that selected owner before a fresh
state-dependent preparation or Confirm and never rewinds an already newer view.
Proof, Check, Submit and read-only queries reuse their exact selected plan/view;
submission still checks current protected publication and current node admission.
A lost Deposit reply
is resolved by read-only lookup of its exact retained terms and plan; it cannot
authorize another preparation. `RuntimeClient` has a separate explicit
continuation for an already attempted Confirm. It binds the original plan,
request and receipt, then uses the existing exact-witness, idempotent private
confirmation. It repeats no proof or submission and preserves the first receipt.
Generic original-operation queries remain read-only. Completed results can be
reused only after their original request bytes match.

The S06 native adapter can explicitly continue a Deposit whose original receipt
is an observed `HISTORY_NOT_READY` refusal. It first completes the normal selected
owner, graph, source and lock audit. A retained plan is reused; an explicit absence
response must bind the original owner, context and exact approved terms before
one child request can be retained. Its durable link includes the original request
and receipt hashes and precedes dispatch. Reopen observes that same child after
any uncertain delivery. Unknown original outcomes, guarded state and missing
history never authorize another preparation. Payload-free preparation stage tags
identify a failed witness, funding, advice, reservation or refresh boundary.

A diagnosed submission continuation uses the original queued Submit receipt and
the same retained plan and candidate. Read-only Status and Check bind its exact
transaction and candidate hash. A durable correction marker precedes one explicit
continuation; reopening that marker only queries the original operation. Unknown,
refused or deferred original IPC receipts cannot enter this narrow path. The
original approval and receipt remain unchanged, and no new plan, proof, funding
selection or command identity is created. The native controller keeps the owner
actor alive through the continuation's inclusion observation, then performs the
ordinary signed follow-on replay and exact private Confirm.

Detached staking submissions retain candidate-bound native error replies and
transport uncertainty instead of silently losing the worker result. Only a
canonical native `NOT_READY` reply permits an automatic retry: at most three
attempts send the same bytes through fresh publication/write guards, within the
unchanged original parent when one exists. Each attempt has at most30 seconds of
I/O, preserving the original90-second aggregate I/O ceiling. Fresh synchronous
authorization retains its existing separate transport allowance; no new wall
deadline is minted or renewed. Failed guards, malformed replies and transport errors remain
`UNKNOWN`; native error replies are `DEFERRED`. Neither releases inputs or proves
financial finality. The native harness captures either outcome and stops polling
for success. Signed inclusion and private Confirm remain separate checks.

General submission continuation refuses a missing submission reply.

## Earlier exit-family implementation and evidence

S06-P1/P2/P3/P4 join the existing owner, claim, accountant, scheduler and encrypted
archive paths from an adopted Delegation Active claim through Resolved, same-owner
native payout plus Mature carry, complete exit of the remaining delegation,
two-input Mature carry Merge and an exact ordinary spend. They reuse the source-bound
P8 core descriptor with network admission disabled. Public hashes, times and native
vectors in the component checks are synthetic DATA. No native replay capability,
new live permit, writable archive restoration or production activation is created.
S05-P1 through P12 retain their documented scopes; this is no additional S05 campaign.

## Ownership and lineage

The delegator proves the private consumed claim's owner. That owner can differ
from the pool operator and its financial owner. Commission adoption still requires
the financial owner and SelfBond metadata. Delegation adoption requires the exact
authenticated genesis entitlement, owner, pool, role and metadata. Neither role is
converted into the other.

The maintained owner preparation calls `continuation_witness`, shared with the
component test, to derive outputs from authenticated state and private inputs.
A partial RequestExit consumes one Active nullifier and creates an Active
remainder plus a Reserved claim. Both retain the same owner and exact partition
of the original exposure bases. The request ID is the consumed Active nullifier.
Plans, proofs, candidate bytes and locks are retained in the ordinary encrypted
wallet. An uncertain request keeps its exact candidate and locks; elapsed time
cannot release them or authorize a replacement.

A full RequestExit consumes all units of that owner's remaining Active claim.
It produces one Reserved output and no zero-unit Active claim. The same scheduler
and accountant retain a separate immutable result, original maturity and liability
deadline for each request. Existing operator eligibility and nonempty roster
checks still apply; full delegation exit does not withdraw operator assets or
erase the earlier held carry.

The shared inventory audit selects its supported actions from the authenticated
descriptor. Earlier commission-only wrappers keep their narrow policies and zero
ordinary-money inventories. The closed P8 core path established Delegation Adopt,
RequestExit, RealizeExit, no-observed-evidence Settle/Redeem, same-pool/role Mature
Merge and payout/ordinary Transfer provenance. The distinct S06 local profile adds
funded-entry and mixed-money ownership under its own exact permit.
It verifies retained candidate proofs and joins every private input encoding to
its accepted producer output and public nullifier successor. Consumed ancestors
remain `CONSUMED_HISTORY`, with the exact successor, and contribute no current
value. Unspent leaves are `CURRENT`. A missing later successor cannot pass Complete
even if the stale private subset passes the local row audit. Foreign public
activity never requires another owner's private opening. No stable delegator
identity is added to the public continuation statement.

## Effective accounting and late realization

A request captured at snapshot H schedules E=H+2. Epochs are 240 blocks for the
earlier profiles and five blocks for the selected S06v3 fast profile. H and
H+1 keep the original reward entitlements. E settlement happens before E rewards,
without an owner proof or callback. The existing inactive-pool/emitted-backing
rule remains unchanged. The already emitted voting vector stays fixed even when
H+1 rewards change backing relative to the snapshot.

For effective quote backing B, supply S and requested ownership units u, the
existing checked finite arithmetic records `x = floor(B*u/S)` asset quanta, removes
u from supply and delegation, subtracts x from backing and adds x to held. The
rounding remainder stays in pool backing. Units and asset quanta are different
dimensions. The Active remainder continues to share subsequent rewards; the
Reserved claim after E represents the fixed result, not additional bonded shares.

The retained scheduler owns the immutable result: request and statement binding,
quote, effective block/hash, seconds/nanos, asset amount, original exposures,
maturity and liability deadline. The archived public descriptor retains the complete canonical staking State,
including this result, time, quote, maturity and liabilities. The component
closure also retains and reopens the actual public payment/index pages used for
coverage; the private archive alone is not a standalone native-history backup.
Its Block/Commit envelope remains synthetic DATA. A hash alone is insufficient.
No duplicate exit-result balance or private result schema is introduced.

A later RealizeExit consumes the Reserved nullifier and installs the exact Exit
metadata. It neither exits economically again nor changes held, reprices assets,
restarts maturity, clears evidence or creates a native note. With ordinary windows,
maturity is effective seconds +604800, conservatively rounded up by one whole
second when effective nanos are nonzero. Exposure bases remain the original share
liability basis, rather than becoming x.

At each finalized state, asset conservation remains
`backing + live commission reserve + held + paid = initial backing + funded rewards`.
Held decomposes into pending/materialized commission Reserve and effective
Delegation exits, including both unrealized and realized exits exactly once.
Historical private claims and held decompositions are not added as more assets.

## Mature settlement without payout

S06-P2 reuses owner Close/continuation, `State::closure_metadata`, immutable
`ExitResult` and the existing Settle proof. It requires a genuinely realized,
unspent Delegation Exit, exact matching result and current cohort, original
maturity reached and liability deadline strictly passed under the common ledger's
consensus-state time. Ordinary windows remain trust/evidence/unbonding
432000/518400/604800 seconds. The whole-second maturity ceiling is unchanged:
an effective timestamp242s+37ns matures at605043s, not605042.999999999s. Late
realization does not restart either clock. Height, wallet time, RPC responses and
caller flags grant no settlement authority.

The selected development predicate requires **no retained evidence observations**.
Unknown attribution/kind, apparently unrelated and late evidence all block it.
Input exposure accounted/paid/debt must already be zero; settlement never resets
nonzero liability. No penalty allocation, hold expiry, administrative signature,
clearance ledger or exception list is added. The common finalized evaluator
ingests the containing block's evidence before Settle. A genuine proof prepared
on a clean state cannot bypass a later observation, including one in that block.

Settle consumes the Exit nullifier once and appends the same owner's Resolved
claim. Only its class changes: amount, pool, role, effective time/maturity and
exposure provenance remain exact. Held, backing, reserve, share supply, treasury,
payout, fees, burn and the ordinary note tree have zero operation delta. Normal
one-block subsidy/allocation is accounted separately. Current leaves are the
Active remainder and Resolved claim; consumed Active/Reserved/Exit ancestors stay
in history and are excluded from current rights.

Included settlement is audited at its retained canonical inclusion block using
`historical_closure_metadata` and exact public/private predecessor lineage.
Archived canonical time/evidence, real public position/index pages, candidates,
proofs and private openings are read back on import/reopen. A stale subset missing
the whole Settle closure cannot pass Complete despite complete public indexes.
Later observations do not erase accepted history or its private opening. They
remain relevant to future payout policy; Resolved is no unconditional redemption
waiver. Retain preserves an uncertain Settle and locks even after readiness is
blocked; Complete continues to guard unsupported uncertainty.

An empty observed set is not proof that all external evidence arrived or that no
misconduct occurred. Deliberately spaced contiguous block times and evidence in
these tests are **COMPONENT DATA**. Native evidence completeness, censorship,
halt-clock policy, serious-penalty settlement and mainnet suitability remain
unqualified. No signed-native finality or live recovery follows from this join.

## Persistence, archives and finite resources

The normal encrypted archive exporter, guarded importer and disk reopen retain
all plans, both partial outputs, consumed ancestors, candidate/proof bytes,
source/nullifier locks, inclusion indexes and result reconstruction dependencies.
Complete accepts a confirmed pending or effective-unrealized request. Retain keeps
prepared, uncertain and included-before-Confirm states; Complete refuses those
states as `RecoveryGuarded`. Import remains guarded after a successful audit.

The real serialized writer verifies certificates, persists Stage, then activates.
An interrupted Stage reopens the original identity and signing history; an exact
retry uses the same candidate and cannot append, burn, reserve or realize twice.
Contradictory retry retains its existing refusal/halt behavior. H01's all-four
DEVELOPMENT handover still gates changed financial authority while consensus and
rewards progress. No weighted recovery availability claim is made.

Existing claim-slot reservations prepay partial outputs and future terminal work.
The wallet's existing 32-plan limit holds three future slots for every planned
RequestExit until its exact RealizeExit is retained, then two until its exact
Settle is retained and one until its exact Redeem is retained. Exact encoded private predecessor/successor lineage, bound to
network/proof/context, discharges only the corresponding promise; uncertainty
does not release it. An exact plan retry adds no row or reservation. The same
prospective count includes each uncertain or confirmed-positive Reserve capture
lacking its exact realization plan. Only an authenticated confirmed
EMPTY capture needs no future realization slot. Optional work cannot consume a
previously promised completion slot. No global claim, plan, byte or journal quota
is raised. Proposal preparation keeps
ordered conflicts and capacity checks, but its transient economic fold cannot
encode, stage or activate as finalized state.

Focused S06-P2 evidence is the genuine joined wallet test
`wallet_store::dpos_mixed_tests::exit_tests::genuine_mature_delegation_settlement_archive_and_replay`,
the scheduler/codec test
`staking::tests::s06_p2_closure_preserves_maturity_liability_and_historical_authority`,
the mixed wallet plan-boundary test
`wallet_store::dpos_mixed_tests::exit_tests::mixed_plan_capacity_retains_each_pending_completion`
and the existing ledger capacity test
`staking::tests::s06_p1_genuine_partial_request_reserves_completion_and_refuses_overflow`.
The joined test explicitly selects its ignored component test; unselected native tests
are not evidence. The capacity check labels its occupancy counter synthetic and
uses real adoption/request proofs. Scope and executed results are recorded in the
S06-P1 and S06-P2 support reports at their actual scopes.

## Redemption and actual ordinary spend

Redeem converts the same owner's accepted Delegation Resolved claim using
`atoms, carry = divmod(asset_quanta, 4096)`. Current execution rechecks the exact
realized immutable ExitResult, original effective maturity and strict liability
deadline, current cohort, already-zero liabilities and no retained observations.
Accepted claim membership proves the Resolved input; only Settle produces that
class. Historical inventory additionally joins its exact earlier accepted Settle.
The containing block's observations are ingested before operations. Earlier
settlement, a prepared proof, greater height or a wallet clock cannot waive a
new observation. Missing/truncated retained context fails closed.

One common prepared transition consumes the staking nullifier, debits
`atoms*4096` from that pool's held assets, increments `paid_native` by that same
**asset-quanta** amount, appends the one native payout commitment if atoms is
positive, and appends the same owner's Mature carry. Zero atoms append no ordinary
note and incur no phantom append. Carry stays held, even when it is below one
native atom. Redemption has no issuance, burn or dust sweep. Ordinary one-block
subsidy remains separate. Competing claim randomness has the same staking
nullifier and is excluded by the original financial signing journals.

The shared `confirmed_payout_note` owner helper associates the retained witness's
opening with exact proof bytes, actual accepted inclusion, output position,
commitment and accepted state. Its normal encrypted confirmation batch stores
both carry and note association; exact retry rechecks those durable rows. A
Stage interruption reopens the original financial writer and retries the same
candidate. An encrypted confirmation interruption likewise reopens the original
wallet without resetting private signing or lock history.

The ordinary Transfer consumes that exact payout opening and ordinary nullifier
using the current accepted common-note-tree path. In the selected genuine fixture,
`2333762862885 = 569766323*4096 + 3877`; the payout is spent as recipient100,
owner change569766216 and fee7. The delegator has no liquid genesis CEC. Normal
intent/locks, outbox, proof, financial certificates, common evaluator, writer and
change completion are reused. Delivery fields in this component adapter are
explicit syntactic DATA; no protected delivery, recipient intake, native replay
capability or live release is established. The ordinary nullifier and staking
claim nullifier are distinct. Fee7 is allocated once by the existing effective
power and S05-R01 accountant, followed by normal commissions.

The closed core inventory explains every common-note append and public operation,
then joins payout and change openings to their actual notes, associations,
positions, ordinary spend and retained operation history. Current Active/Mature
rights and current change are distinct from consumed Resolved ancestors and the
spent payout. Foreign recipient commitments are common public outputs; this owner
need not copy a foreign private opening. Unknown/orphaned rows and stale snapshots
missing payout, carry, ancestor, accepted spend or change refuse. Imports reopen
actual archived descriptors and public payment/index pages. Per-height accepted
hashes used by component audits are retained component DATA, not a native block
history backup. Imported destinations stay guarded; P10/P11 live scopes do not
expand.

Historical redemption uses its actual retained inclusion-time result, time and
evidence. A later observation blocks new redemption without erasing an earlier
valid note or archive. There is no clawback, evidence exception list or new S07
clearance policy. Pool conservation includes historical paid flow:
`backing + live reserve + held + paid_quanta = initial pool + funded rewards`.
Whole-system current supply counts current liquid outputs, locked assets, backing,
reserve and held; it excludes the historical paid flow already represented by
those outputs. Spent payout and consumed claims are history, not extra assets.

This join removes the closed component audit's obsolete unchanged-note-root and
zero-money assumptions, while sharing existing proof, ordinary inventory and
confirmation primitives. No new monetary subsystem, schema migration, proof family
or quota is needed. Resource accounting includes the native payout append, proof,
bytes, common queries and writer journal. The existing 16KiB prepaid candidate
bound also covers RequestExit and all three continuations. Both common application
and financial signing preserve native note headroom from the existing claim
reservations; exact retained pending metadata deltas trade a Redeem reservation
for its actual output. Writer count/byte admission adds the three exit promises
to the existing Reserve/final-credit envelope without increasing its quotas. RequestExit preserves exact RealizeExit,
Settle and Redeem plan room together with pending Reserve realizations and existing
carry-merge headroom. Finite completion reservation does not
claim unlimited wallet lifetime.

## Complete delegation and two-input carry Merge

The two real redemptions retain separate same-owner Mature carries `a,b < 4096`.
The shared composer sorts their distinct action-independent nullifiers and proves
both private ownerships and actual accepted memberships with the existing two-input
relation. Matching pool, role and Mature metadata remain accountant requirements.
Mature has no active exposure or running maturity timer. Merge grants no evidence
clearance and does not restart either exit's seven-day wait.

The common atomic transition consumes both inputs, appends one Mature successor
and computes `atoms,remainder = divmod(a+b,4096)`. A positive payout debits exactly
`atoms*4096` held quanta, increases historical `paid_native` by those same quanta
and appends one same-owner ordinary native note. Zero payout has no native append;
a zero Mature successor keeps the existing canonical shape. Both consumed private
branches remain in the archive, including the one-output full request. The
successor's first-origin convention cannot replace the second ancestry branch.

The closed core inventory uses the shared payout association and ordinary spend
audit for Redeem and Merge. Retain preserves an uncertain Merge and both encrypted
locks; Complete refuses missing branches, successor, note association or accepted
spend, including a coherent stale view hiding the whole Merge/spend closure.
Actual imports reopen retained canonical descriptor and public pages and remain
guarded. P10/P11 and public/default/mixed live recovery scopes stay closed.
The component adapter retains bounded public page objects, initialization inputs
and per-height hashes in an existing synthetic public-source frame. Reopened
audits read that imported frame and its extracted immutable pages. Missing pages
refuse even while the original fixture remains available. Unselected PageStore
publication scratch is preserved at the source and excluded from this closure;
the obsolete live hash-file audit path is removed. This remains component DATA,
with unchanged production archive grammar and guard.

For two linked exits, prospective wallet and writer reservations include the six
exit continuations and one Merge alongside pending Reserve obligations. Only exact
retained lineage discharges its own promise. Each additional request carry reserves
one future Merge in its bounded pool/role group; public counting is conservative
across hidden owners. Both Mature inputs release their own append reservations,
and the successor retains one slot for future carry work. Local native signing
room trades only an exact unspent payout with a real local Reserve intent;
learned or Publish-only certificates release none. The existing 16KiB candidate,
32-plan, 64-local/256-global, byte and journal bounds remain unchanged. Proposal
folds including Merge cannot encode, stage or activate finalized money.

The S06-P4 joined component test is
`wallet_store::dpos_mixed_tests::exit_tests::merge_tests::genuine_full_delegation_carry_merge_and_exact_note_spend`.
It uses a fresh partial exit followed by the full remaining position, separate
original maturity checks, two actual redemptions, a real Merge Stage interruption
and original writer reopen/retry, actual encrypted archives and complete replay.
The exact Merge-created one-atom note is the only input of recipient1/change0/fee0;
there is no zero-valued ordinary change output. Component delivery DATA does not
establish recipient intake, PNDR delivery or native finality. Prospective arithmetic
is checked against the executed results; actual amounts and check scope are in the
S06-P4 support report.

## Operator initial and materialized commission SHARE exits (S06-P5)

The source-bound closed core profiles also accept financial-owner continuations
of authenticated initial SelfBond and already accepted commission SHARE claims.
The same owner proof, request, scheduler, result, maturity, settlement, redemption,
note and guarded writer paths apply. Role::SelfBond remains unchanged throughout;
administration and consensus keys confer no financial authority. A distinct
delegator's units and private ownership remain independent.

An initial claim retains its authenticated genesis cohort. A commission claim
retains the immutable identity, exposure history and finite basis of its accepted
SHARE prefix. Every split conserves basis and every continuation proves membership
and ownership of its actual predecessor. Neither an unmaterialized minted total,
a live commission reserve nor BondedReserve is a substitute source. A full claim
exit consumes only that claim; later rewards and disjoint prefixes remain owned.

Requests reserve the matching role's units once. Pending units remain in the
effective financial book and earn through H+1; projected snapshot eligibility
excludes them. At E, the existing deterministic request order uses each immediately
preceding funded pool quote, reduces that role and total supply, and moves the
exact floor-valued assets from backing to held. Emitted power remains immutable.
Canonical execution and replay share one role debit; no parallel balance or exit
ledger is added. Effective operator exit totals are derived from retained results:

`operator_units = initial_operator_units + cumulative_commission_minted_units
                  - effectively_exited_operator_units`.

`operator_units + delegation_units = pool_share_supply`.

Minted and claimed-prefix totals remain cumulative after withdrawal. Their
difference describes never-materialized units, not currently bonded operator
stake. An exited credit cannot be reissued. Current claims, consumed ancestry,
held carries and historical paid flow remain distinct inventory quantities.

Minimum eligibility compares exact cross-products before any whole-CEC rounding:
`backing_quanta * projected_operator_units >= minimum_atoms * Q * projected_supply`.
Equality is eligible. An otherwise authorized shortfall request schedules removal
at H+2 without slashing, forced delegator withdrawal or an operator capital lock.
Inactive uncommitted requests use their own finalized height; emitted commitments
retain backing until their scheduled reduction (S04-R01). This economic removal
does not qualify a changed-member financial signer set. H01 remains fixed-member
DEVELOPMENT; the payout journey retains all four original identities.

Each result retains its own original seven-day maturity, strict evidence deadline,
exposure and exact immutable result. Current evidence-first checks apply again to
Settle and Redeem. Observed or unknown evidence blocks new payout here; accepted
history and existing paid notes are retained. Redemption uses the same one-use
held debit, historical paid accounting, protected association and ordinary note
append. The commission-derived note can then fund recipient100, exact owner change
and fee7 through ordinary monetary composition; component delivery DATA grants no
PNDR qualification.

MixedCore inventory now includes both roles' initial/commission ancestors,
successors, notes, spends and change. Encrypted independent imports reopen retained
public pages with no live-source fallback, preserve uncertain locks and remain
guarded. Complete refuses a stale private subset hiding a whole withdrawal closure.
The existing 32-plan, claim/native append, candidate, query, byte and journal bounds
prepay both roles' RealizeExit/Settle/Redeem chains, same-role carry Merge promises
and outstanding Reserve realizations. There is no extra operator capacity lane.
Existing live profiles and owner wrappers retain their earlier action sets.

The joined test is
`wallet_store::dpos_mixed_tests::exit_tests::merge_tests::operator_tests::genuine_operator_initial_and_commission_exit_note_spend`.
Its blocks, times, evidence and archive public envelope are COMPONENT DATA. The
S06-P5 report records actual amounts, proof counts and the precise removal scope.

## Current development boundary

The maintained S06 families include the selected one-claim target, captured Reserve,
final-share closure, direct moves and funded entry. Each earlier component report
retains its original evidence scope. Native activation, subset financial handover,
protected recovery and recovered payout spending require the executed S06 reports;
compilation or an earlier component result does not establish those endpoints.
S07 owns positive-evidence penalties, bounded holds and real clock/halt security;
S08 owns general membership replacement and production handover availability.
S09 reviews remaining DPoS admission against the completed NAM fee contracts.
S10/S11 own broader platform/service integration, public-testnet breadth and external
assurance. Public activation, releases and real-fund use remain separately gated.

## Finalized-request Withdraw Above Target (S06-P6 / S06-T01)

The owner approved S06-T01 for maintained-core/guarded-archive DEVELOPMENT.
`RequestTarget` consumes one explicitly selected Active claim and authorizes an
exact whole-native-atom target T. It is a one-time per-claim instruction. Neither
a wallet-wide balance nor a balance at effectiveness, redemption or a later time
is promised. Earlier live profiles retain their original action refusals. The
distinct S06 local profile requires its own exact authorization and evidence.

At the request's actual finalized operation position, after beginning-of-block
transitions/evidence and earlier ordered operations but before current rewards,
the common accountant selects from current bonded backing B, supply S and owned
units U. For T=0 it withdraws U. For T>0 with no excess it retains U. Otherwise it
retains `k = ceil((T*4096)*S/B)` and withdraws `x = U-k`. If rounding leaves no whole
share to withdraw, the same no-exit ownership return applies. Supported exact
exposure partitions and checked finite arithmetic are mandatory. The retained
quote is at least T, with excess rounding bounded by one share's quote.

The explicit statement-v4/proof-profile extension constrains target64 alongside
the full context, owner continuity, membership and action. Different targets and
ordinary actions share the original action-independent claim nullifier. A saved
preview grants no result authority; reward-only drift does not require reproving.
The finalized selection retains h/index, B/S/U/T/k/x and original source metadata;
the existing effective exit independently retains E/time/block, conversion quote,
assets, maturity and liabilities. Proposal folds remain nonactivatable.

One `TargetReserved(U)` temporarily protects ownership. Only x is a pending
economic withdrawal; k stays bonded, eligible and reward-bearing while its owner
is offline. At E the existing role-aware scheduler moves only x's assets to held.
Late `RealizeTarget` creates exact same-owner Active(k), when positive, and the
frozen Exit, with original exposures and maturity. It does not reprice, credit
held twice, reset history or remint commission prefixes. NO_EXCESS returns only
Active(U), consumes its instruction once and creates no Exit, maturity or payout.
Full exit omits a zero Active output. A zero-valued effective exit still follows
the existing legitimate Exit lifecycle.

Metadata-v2 adds an explicit optional target lineage, set on the returned Active
branch and preserved by ordinary transforms. This public per-request provenance
lets the writer track prepaid rights even when two owners have otherwise equal
metadata. It introduces no stable owner identifier or public private-claim
commitment/future nullifier. The same-owner proof and exact reducer outputs
prevent arbitrary introduction; equal split leaves retain their multiplicity.
Canonical old formats refuse rather than convert. Existing count/byte limits do
not increase; unsupported large shapes refuse before reservation.

Before optional admission, wallet and financial writer reserve the temporary
return, both possible successors, the retained branch's ordinary future exit,
Settle/Redeem and same-role carry Merge, alongside mixed Reserve obligations.
Authenticated selections/realizations remove only nonexistent branches. Unknown
outcomes keep locks and worst-case promises. Finite-height admission leaves room
for effectiveness and the retained branch's later ordinary completion.

Inventory values the temporary right as retained SHARE NAV plus pending/effective
exit assets once, and audits selection and both private branches against imported
canonical state and independently retained public pages. Retain preserves uncertain
candidates; Complete refuses incomplete closure. All imports remain guarded.
The representative component test continues through original-maturity
Settle/Redeem and ordinary spending of ONLY the resulting payout note as
recipient100 + exact owner change + fee7. Blocks, clocks, evidence and delivery
remain COMPONENT DATA; genuine proofs/signatures and durable writer operations
establish component behavior only. Existing S04-R01/P01, S05-R01/H01 DEVELOPMENT,
C01, primary-four membership and no-observed-evidence restrictions remain.

Simplification: this extends the existing owner/claim/request/scheduler, encrypted
archive and ordinary spend implementations. There is no target balance ledger,
second scheduler, watcher or recurring withdrawal service. The later sections
describe captured Reserve, final-share closure and direct moves through these
same maintained paths. Their component evidence grants no native activation.

## Captured commission Reserve withdrawal (S06-P7 / S06-R01)

The owner approved S06-R01 for maintained-core/guarded-archive DEVELOPMENT.
Only the entire selected, already-realized captured `BondedReserve` can enter
`RequestReserve`. Its amount is fixed asset quanta. The accepted capture result,
its complete accrual origin and source predecessor, actual realization and private
owner continuation authenticate that source. Initial SelfBond and commission SHARE
histories keep their separate authority. Live and historical native profiles do
not gain this action.

A `ReserveReserved` claim temporarily locks ownership. Finalized execution records
an immediate-effective immutable result using the actual request height, block,
seconds and nanos, before rewards. Its dimension is explicitly Reserve with the
original capture identity; share quote fields are zero. Neither request nor late
`RealizeExit` changes backing, held, supply, either role's units or power. The
original capture already credited held once. A capture or materialization time
cannot start the seven-day withdrawal clock. Nonzero nanos retain the existing
maturity ceiling and strict evidence deadline.

The existing private continuation proof and Settle/Redeem path materialize and
close that exact Exit. Current clearance conservatively refuses every retained
observation and incompatible liability; historical inclusion audits use original
accepted state. Payout is `floor(q/4096)` native atoms and the exact remainder is
same-owner Mature carry, with no zero-valued native note for a sub-atom claim.
Only paid atoms debit held. Captured/materialized counters and SHARE prefixes
remain cumulative; they are historical flow, not additional current assets.

Completion admission reserves the entire captured Reserve chain alongside SHARE
and target obligations using existing claim, wallet, native append, writer and
journal limits. Exact accepted lineage trades its own prepaid work; unknown
outcomes retain locks and promises. The archive retains the capture, realization,
withdrawal result, consumed private predecessors, current successors and any
ordinary payout/spend association against its own retained public dependencies.
Imports remain guarded.

This reuses the common claim proof, accountant, writer and archive. No parallel
Reserve ledger or synthetic share-price adapter is introduced. Partial/target
Reserve requests, direct legacy reserve adoption, positive-evidence settlement,
whole-pool closure and new financial membership remain outside this slice.

The owner's continuation authorization resolves the initial completion-horizon
blocker by reserving blocks in the existing 4,096-block CORE lifetime. Admission
keeps enough blocks for every accepted positive capture's ownership transitions
through redemption, potential same-pool/role carry merges, accepted share-request
scheduler waits, and the future full exit of target-retained Active branches.
It also prepays the finalized clock-advance block needed before current-state
Settle preparation/signing. Before a Reserve request that clock is a future
allowance; afterward its immutable maturity controls the allowance, which clears
only when actual finalized time reaches maturity. Proposal-time previews affect
resource estimates and create no result or clearance authority.
Counters measure only completion work, never balances or spend authority. Exact
accepted continuations reduce their reserved work; waiting consumes its immutable
scheduled allowance. Unrelated blocks and optional new instructions must leave
that suffix available. Final credit allowances and unsubmitted ordinary instructions
do not create fictitious completion debt.

Financial writers additionally retain block room for exact unresolved signed or
imported candidates, including unknown capture/target outcomes. Only exact applied
transactions or authenticated conflicting consumption retire those promises.
An arbitrary transfer, timeout or learned signature cannot release another
candidate's room. Proposal checks and actual Stage/reopen use the same prospective
height and accepted effects. The resource rule applies only to this maintained
CORE profile; it neither raises a cap nor changes maturity or evidence clearance.

The prepaid staking endpoint is native-note creation and eventual carry Merge.
An ordinary payment acquires its own completion reservation when its exact
candidate is retained. Its private nullifier is not publicly linked to the payout
commitment to retire an invented promise for all future recipient/change spending.
The joined monetary case separately spends only the exact Reserve payout.

## Initially inactive pool: independent final-share exit (S06-P8)

The source-bound Reserve CORE descriptor can retain bounded funded, signed-paused
registrations in addition to its exactly four selected financial members. The
roster joins selected consensus keys explicitly; registration order never maps an
inactive account to a financial writer. Current and retained authority snapshots
keep those same four selected pool/key identities. Existing native/live profiles
still require their original registration/roster counts and permissions. The
additional accounts use the existing claim, state-byte and lifetime caps; account
inventory and authority size are counted separately in the encoded-state envelope.

A paused registration with no effective or emitted future power uses the existing
inactive request-finality rule. The delegator and operator independently authorize
full exits of their own claims. When the last owner exits all remaining units S
against backing B, the existing `floor(B*S/S)` conversion moves exactly B into held
and derives backing=0 and supply=0. Older exit assets already in held, commission
Reserve and other owners' rights are excluded. No new Closed flag, forced pool-wide
withdrawal, disposal authority, registration deletion or cohort reset is needed.
The pool remains readable with its sources, claims, results, liability history and
completion obligations intact. Empty backing does not grant payout clearance.

Each owner's immutable result starts its own maturity/deadline at that owner's
actual finalized request. Both owners can realize, Settle and Redeem after the
share book becomes empty, subject to current maturity, evidence and liability
checks. Held debits only the paid native atoms. A canonical zero Mature carry is
retained without creating a zero-valued ordinary note. Paid historical flow and
consumed claim ancestors remain separate from current stock. Accepted inclusion
can still be audited after later evidence makes current settlement refuse.

The genuine joined check uses five authenticated registrations/four original
writers, distinct D/O financial owners without liquid genesis funding, and a
paused book with D300/O100 atoms. D first leaves 300 held; O's last-share exit
moves only the remaining 100. Independent original-maturity payouts debit each
owner's amount. D's original encrypted wallet reopens and spends only that exact
post-closure note as recipient1 + D change299 + fee0; O's payout stays separate.
Stage interruption/exact retry covers both final-share closure and the older
payout. Common replay, original writer reopens and independently imported public
page closures preserve both histories. Missing archive dependencies or later
private successors refuse; imports remain guarded.

P7 completion-block and readiness-clock admission continues alongside private
plan/claim, native-note, byte and journal reservations. Resource-only exact-tail
checks cover both owners together; zero shares or power cancels no promise.
Block, time, evidence and delivery inputs remain COMPONENT DATA. This establishes
completion for a pool already paused at genesis, not live membership removal,
active commission cleanup, deposit/reopening, a new cohort or whole-network
termination. Direct redelegation is implemented below at its original core/archive
scope. Later native membership and protection joins require their own executed
evidence; the P8 result does not establish live removal.

## Direct delegation moves (S06-P9, CORE/archive only)

S06-D01 is implemented in the source-bound `reserve_core_profile` domain. The
existing four financial members and H01 release rules remain unchanged within
that profile. P9 grants no native, public, default or mixed live activation. The
later distinct S06 profile has separate exact permissions and evidence. P9
originally used metadata v4, statement v6 and staking codec v9.
The current matched formats are listed above; historical P9 results retain their
original source and component scope.

`RequestMove` consumes the original action-independent claim nullifier. Its proof
binds the exact source metadata, units, destination and full NAM/profile context.
It produces a `MoveReserved` owner claim and, for a partial request, a productive
source remainder. Destination and source must be distinct funded pools; the
destination must be active. S07 also permits a tombstoned source retaining owner
backing. Only Delegation is supported. `RealizeMove` later consumes the reserved claim.
It materializes the already effective destination shares and optional residual,
or returns productive source ownership after a terminal NO_MOVE. There is no
liquid withdrawal, deposit fee, principal commission or automatic retry.

At snapshot H, after ordinary operations and funded rewards, requests are visited
in nullifier order. Safe moves are projected first, then ordinary exits, and one
immutable update is emitted for E=H+2. Actual E applies that same order before E
rewards or new evidence. H+1 uses its already emitted authority, including a
security correction emitted at H-1. E prices need not equal H prices and do not
cause the emitted vector to be recomputed.

For pre-M01 pre-reward source/destination books, checked `Pool::exit` and
`Pool::deposit_units` implement:

```
X = floor(Bs*u/Ss)        v = floor(X*Sd/Bd)
C = ceil(Bd*v/Sd)         R = X-C
source:      backing -= X; supply/delegation -= u; held += R
destination: backing += C; supply/delegation += v
```

S07 instead computes X from the original source's net economic portion and
extracts it with `economic_take`; private u is not its economic supply debit.
The destination v/C and owned residual R equations remain the same.

Each pool's audited equation is `initial + funded + transfer_in = backing +
commission_reserve + held + historical_paid + transfer_out`. Transfer flows use
C, not X; they cancel globally. R is held exactly once at the source. Different
pools' share counts are not an asset-conservation equation. Destination shares
earn E rewards even while their owner is offline. Realization changes no book,
price, effective time, ordinary note tree or already earned reward.
S07 additionally accounts for actual penalty outflows and matching locked
Treasury; liabilities themselves are not cash and cumulative flows are not
additional current stock.

### Representability guard and its S07 limit

Scheduling and durable replay share `redelegation::projection`. In this bounded
CORE domain H+1 is not another snapshot. Its new active-pool exit requests cannot
change books before E; inactive-source exits retain their existing immediate
settlement rule. Emitted source and destination sets are disjoint: repeated
outgoing moves from one source and repeated incoming moves into a destination
are supported; an optional request that would make a pool serve both roles is
returned NO_MOVE before emission. Moves precede already due ordinary exits.

Let T be the current pool backing, commission reserves, held and pending stock,
plus locked Treasury in S07; cumulative paid or transferred flows are not added.
The existing finite accountant accepts at most `G=floor((MAX-T)/Q)` further gross
atoms. For destination power p and total power P in the **already promised H+1
authority**, any H+1 Hamilton allocation
is at most `ceil(G*p/P)` atoms (using a ceiling bound, not assuming monotonicity of
largest-remainder allocations). Define `K=ceil((Bd+Q*ceil(G*p/P))/Sd)` from H.
A request is emitted only if its source lower bound is at least K. Before M01
that bound is `floor(Bs*u/Ss)`; S07 uses `economic_lower_assets`, with nested
origin/branch/private-portion floors against the current net economic book.
This conservative rule derives
from remaining global headroom; it is not a new economic minimum or fee policy.
Small requests may return NO_MOVE even when one particular future quote would
have succeeded. Mandatory funded rewards are never refused to preserve a move.

In the pre-M01 reward-only argument, source price cannot decrease under funded rewards, ceiling-priced commission
entry or earlier source exits. Thus actual X is at least its H floor. On the
destination, `B<=K*S` survives commission minting and every prior incoming move:
`ceil(B*v/S)<=K*v`. Consequently actual `X*Sd>=Bd`, so v is positive and C<=X.
The maintained funded `B>=S` domain also ensures v<=C<=X and bounded supply.
Participating operators must meet their minimum even after subtracting all due
operator exits using the conservative H price; scheduling cannot rely on an exit
rounding windfall for continued eligibility. Unsafe requests become immutable
NO_MOVE outcomes at H, before emission, preserving the same owner's source units
through a new protected successor without an exit clock or resurrected input.

S07 also collects historical liabilities and rebases economic weights. The
reward-only argument does **not** prove its general emitted-move predicate.
S07-P4 corrects one reachable ordering defect: a queued H-1 removal can redistribute
H+1 rewards even while H still uses the old powers. Using H's powers understated
the destination ceiling and could emit a move that bought zero units at E.
Projection now reads the chronological pending schedule through H+1, both in
execution and durable reconstruction. It keeps H eligibility rules and never
rewrites an already emitted E vector; no post-emission cancellation or result
rewrite is authorized.

The general S07 emitted-move guarantee is **refuted by the reachable P4 follow-on
02 witness below**. The queued-authority correction remains necessary, but its
reward ceiling does not bound subsequent source assessments. Zero source value,
zero destination backing/economic supply and positive value buying zero units
are separate cases. An actual H01 terminal state preserves pending rights; it
does not repair a conversion on a nonempty chain.

The bounded P4 follow-on establishes a positive conversion bound for two fixed
reducer histories: a prior due move, and a funded entry followed by a due move
into a pool already repriced by ordinary rewards and commission. In each, the
smallest admitted second request actually emits before a first source event at
H+1. Every prior attribution height is covered (10 and 15, respectively); exact
net source value and destination backing/supply give at least 949 and 19 units.
For each fixed prefix and attribution, reserving a larger request does not change
the pre-E economic book, so conversion value is monotone in its selected shares.
This covers larger admitted amounts in those histories, not arbitrary prior
histories, outstanding debts, other intervening operations or insolvent/lag
pools. The regression is `s07_p4_prior_inflow_then_first_source_event`; funding,
owner appends and evidence ingress are explicitly reducer DATA. No policy or
trust boundary changed, and the prior genuine queued-authority evidence remains
unchanged rather than rerun.

### S07 emitted-move obstruction (P4 follow-on 02)

The required obligation for an actually emitted move is, immediately before its
E execution, `B>0`, `S>0`, `X*S>=B`, hence `v=floor(X*S/B)>=1`,
`C=ceil(B*v/S)<=X` and `R=X-C>=0`. Successful completion also needs checked
output bounds, the same owner, inherited source obligations exactly once,
owned residual, unchanged emitted authority and reserved completion resources.
An H01 empty-eligible-set terminal state is a different permitted outcome.

The current authenticated S07 configuration admits the following short prefix:
four initial members, five-block epochs, self-bonds of six atoms, one atom of
initial delegation, immutable commission rates 0/0/50%/100%, ordinary 4,000,000
atom subsidies, Q=4096 and unchanged MAX/clocks/capacity. An existing unlocked
PublicRecipient note of 149,999,599,999,999 atoms funds a 49T-atom entry at H2
and a 100T-atom ordinary fee from its change at H6. No supply or lock changes.
The entry projects at H5 and activates at H7 in the 100% commission source.
H6 fees reprice a zero-commission destination while H7 still installs H5's
projected powers. Owner RealizeEntry at H8 and partial RequestMove at H9 leave
the selected origin economically untouched until conversion.

At H10, `L=u=4,100,000,000,000 >= K=4,000,014,853,890` passes the actual guard.
The stored positive projection is `v=1, C=4,000,000,960,001,
R=99,999,039,999`, effective at E12. H11 accepts the source's first lifetime
DuplicateVote, genuinely attributed to H8, and collects its historical
assessment. Its removal becomes effective at H13, preserving the E12 vector.
The destination remains eligible; H01 does not apply.

`monetary_state::{economic_reward,economic_lower_assets,economic_source_assets}`
and `monetary::{assess_batch_with_lag,collect_inner}` give a particularly simple exact source
argument here. The funded origin has `U=A=200,704,000,000,000,000` quanta from
H7 through H10: 100% commission sends subsequent rewards to distinct commission
origins at unit price one. There are no earlier events or inherited debts in
this actual prefix. H8's historical origin basis is U, not an enlarged basis.
The total assessment basis is divisible by 20, and this origin's Hamilton
quota `U/20=10,035,200,000,000,000` is integral, so it receives no rounding
extra. Collection leaves `19U/20`; reserving a private portion has not split
that public branch. Thus **for this prefix only**, `X_E(u)=floor(19u/20)`.
This is not a 95% bound on arbitrary current collateral or an indebted lineage.

For the actual authorized u, E12 has `X=3,895,000,000,000`,
`B=98,304,023,592,984,576`, `S=24,576`, and
`X*S=95,723,520,000,000,000 < B`. One unit costs `4,000,000,960,001`, exceeding
X by `105,000,960,001`. Both books are positive; neither source exhaustion nor
destination insolvency is needed. Products fit u128 and `B+X<MAX`; overflow,
output capacity and rounding up C are not the failing conditions. `v=0` is.
`economic_move` produces a quote-less result, which `codec::replay_durable`
rejects because the retained projection promised positive conversion. The
signed E12 input therefore fails the common evaluator with `Staking(State)`;
H11 and the pending owner's rights remain the last durable state.

This is minimal in economic actions for this composition: one funded entry,
one fee, one realization, one request and one event; H10 is the first snapshot after
E7 at which this move can emit. No earlier E requests or additional H+1 owner
actions are required; their absence is permitted, not a universal exclusion.
Arithmetic further minimizes the amount without another payment: in this fixed
prefix all `K<=u<=4,210,527,326,316` pass the value guard and fail at E. At the
minimum K, `X_E=3,800,014,111,195`. The source's unit-price floors are exact,
the H11 authority is unchanged by u, every H projection has v=1 and positive
residual, and the same partial-move reservations suffice throughout that range.
The signed transaction remains the original 4.1T-quanta request.

`economic_reservation_count` reserves four economic branches for this single
partial-source move; `accountant`, the horizon check and `monetary_capacity`
remain enabled. The accepted H10/H11 state retains 121 completion slots. Every
successful prefix block checks conservation, Treasury and durable/paged joins.
The failed E input is empty and never commits a replacement result or authority.
The tests distinguish reducer DATA from funded proofs and pinned signed ingress:
`s07_p4_fee_repricing_post_emission_diagnostic`,
`genuine_fee_repricing_emitted_move_obstruction`, and its retained observation
test. Epochs are five blocks; offline timestamps retain the existing scripted
one-second increments. These are component results, not a live cadence run.

**Follow-on 02 disposition: REACHABLE_POLICY_REQUIRED.** A proven stricter pre-emission guard can remain
same-policy for future requests, but cannot complete this existing promise.
No approved post-emission construction represents its positive value as a
positive integral destination unit while preserving the quoted accounting.
The owner decision is which contract may change for such an already emitted
obligation: permit finer destination ownership representation (with its pricing,
authority and capacity rules), or authorize an explicit terminal source-retention
outcome and define its authority treatment. Neither alternative is implemented
or selected. A generic halt, refund, fabricated share or silent NO_MOVE is not
an existing repair. General old-debt/extinction, correlated source/destination
events and multiple-E-request preservation remain unproved; the positive-source
witness already disproves the current general implication `L_H>=K_H => X_E*S_E>=B_E`.

### S07-RS01 representation gate

The owner subsequently approved canonical uniform economic-weight normalization
for the positive-value, already-emitted v=0 case in closed CORE development.
This selects the lossless measuring-unit construction; the older failed signed
history remains unchanged and cannot be resumed under new rules.

For positive X,B,S with XS<B, k=ceil(B/S) gives B<=kS<B+S<2B. Multiplying every
bonded weight by k preserves both levels of Hamilton ratios and remainder ties,
all private quantities and all assets at that boundary. With S'=kS,
v=floor(XS'/B)>=1; vB/S'>X-1 and vB/S'<=X, so C=ceil(Bv/S')=X and R=0.
The local weight/supply bound S'+v<2(B+X)<=2M fits u64 and its pair products
fit u128. The reference obstruction gives k=4,000,000,960,001, S'=B and v=C=X.
These are proved local formulas, not an implemented or executed normalization.

**INCONCLUSIVE_AT_REPRESENTATION.** The local envelope is not an inductive
bound under the existing book transitions. The maintained-book regression
`rs01_local_weight_envelope_is_not_closed_under_full_departures` starts with
three independent 8Q-unit/8Q-asset origins and a Q reward: B=25Q,S=24Q.
Its test-only clone applies canonical k=2 and preserves all other branch fields.
Normal priced entry X=1 issues v=1,C=1; a further entry X=2 issues v=3,C=2.
Actual `revalue`/`apportion` gives weights (65536,65536,65536,1,3) and
assets (34134,34134,34134,0,1). Full relocation of the first four branches to
Held, as used by the full-portion `economic_take` path, leaves B=1,S=3.
Global stock is unchanged. A hypothetical amount X=M-102403 satisfies asset-cap arithmetic and would
quote 3X>2M; this does not prove available liquid funding.
The approved partial-split and penalty rebases are not invoked by these full
departures. Adding a new rounded-asset rebase would change the construction.

This is **book arithmetic DATA**, not an admitted scheduler or cryptographic
counterexample: tiny-trigger admission, self-bond eligibility, scheduling and
funding reachability for that prefix are not established. It falsifies the
proposed simple induction, not RS01 itself or every larger finite bound.
An additive S<=2B+cN also needs more justification: when S/B>2, a priced inflow
can add approximately (S/B-2)C excess while adding only one branch.

The precise outstanding obligation is a source-enforced reachable bound on
surviving positive-asset and zero-asset economic weights through full departures,
subsequent reward/commission and entry/move issuance, repeated normalization,
and the existing penalty/partial-split rebases. It must bound every live aggregate
and every mandatory mint floor(XS/B), not merely reject numerical overflow.
Alternatively an authenticated scheduler argument must exclude the problematic
book partitions. No such exclusion is assumed here.

Private quantities require a separate proof. Even conditional per-record <2M
weights do not bound immutable branch shares or lifetime commission totals by
2M: a count-times-record bound such as 4096*2M exceeds u64. Their asset-times-share
intermediates can also exceed u128. Any implementation must derive these bounds,
use justified bounded arithmetic and update role/class codecs and proof ranges
without raising asset MAX. The existing Units constructor is not widened.

Only the focused DATA regression is added. No runtime normalization, asset/share
range, codec, profile, proof interpretation or capacity rule changes before this
gate is resolved. The fresh signed E12/owner/archive join is NOT_RUN; it cannot
establish the missing general finite bound. This is an incomplete construction,
not PASS_POSITIVE_REPRESENTABILITY, a new policy-impossibility claim or whole-S07
acceptance. The accepted positive-value witness remains unrepaired in code.

### S07-QN01 quantized issuance and finite representation

QN01 supersedes the **unimplemented** RS01 proposal for the new closed S07
profile. The RS01 gate/regression and failed old-profile signed witness remain
historical evidence. This is a fresh-format cutover, not an upgrade or restart of
those stores. The owner explicitly approved changing future fractional reward
participation: this rule is **quantized, not lossless**.

Current disposition is **PASS in the approved positive-backed closed CORE,
genuine cryptographic and guarded-archive development scope**. The maintained
release, self-payment/intake and complete moved-owner archive gates below pass.
This does not close general emitted-move safety or whole-S07 acceptance.

For an actual funded issuance, `MonetaryBook::issuance_quote` reads bonded net
backing B (excluding incoming X) and economic supply S from the candidate book.
With X,B,S>0 it normalizes exactly when S>B or XS<B. `rebase_inner` changes only
each Bonded branch's economic weight to its current asset quanta. Thus S'=B;
private shares, origin/domain/parent IDs, assets, liabilities, lag weights,
Treasury, liquid supply, fees and already-emitted authority do not change.
The immediately paired normal issuance gives v=C=X and R=0. The subsequent
origin/branch valuation is exact: every old weight equals its old assets and the
new weight equals X. No old recorded asset is transferred by normalization.
A zero-asset interest can lose ordinary reward weight; its private claim,
historical obligations and separately authorized lag rights remain intact.

**Supported domain and inductive bound.** This argument uses the authenticated
QN01 S07 profile, existing funded global envelope, Q4096/MAX, at most 4096 blocks
and claims, the actual selected population, unchanged event/descendant scopes,
eligibility, scheduler and resource admission. The QN01 size argument proves
each pool's S<=M without bounding the sum of all pools' weights. P5 below separately
establishes S<=B at supported synchronized boundaries. The size argument covers
all maintained producers as follows:

- Genesis starts with economic weights equal to funded assets. Empty-book entry
  retains its existing at-par rule and yields S=X<=M; insolvent/unsupported empty
  cases retain their separate refusal/eligibility rules.
- For positive issuance without normalization, S<=B and v=floor(XS/B)>=1 imply
  v<=X, C=ceil(Bv/S)<=X, C>=v and R=X-C>=0. Hence S+v<=B+C<=M. Normalized issuance
  has S_after=B+X<=M. Assets/economic factors are <=M<2^62, so products are <2^124;
  integer quotient/remainder ceiling avoids an overflowing add-before-divide.
- Ordinary `reward` leaves economic weights unchanged. Historical collection
  and the existing public partial-departure rebase set weights to actual assets,
  whose sum is <=M. Partial branches partition a weight by floor and complement;
  full departures remove it. Neither can increase surviving S. Moving into a
  destination passes through the same issuance rule. Captured/Held/Pending and
  terminal branches do not enter bonded S. No other maintained writer increases
  bonded economic weight without these operations.
- The existing removal-lag path uses its separate authenticated beneficiary
  weights, collects debt from new reward and rebases the surviving funded estate.
  Its S is therefore its net asset sum <=M. Those lag weights are preserved by
  QN01, partitioned on departure and never reconstructed from private counters.
  No new zero-book commission policy is introduced.

`entry::apply_entry`, `economic_move` and `economic_accrue` share this quote.
A move first collects, values and extracts its actual selected source, then reads
D's price; source splitting/collection cannot intervene after the quote. Every
earlier request at E executes in canonical order on the updated book. Commission
first allocates the ordinary net reward and collects debt; X is old reserve plus
new commission, excluded from B and funded once. Zero quota/zero available amount
and the established lag path do not invoke normalization. Other unsupported
post-collection zero books refuse. Proposal, actual execution and canonical
historical replay call the same transitions. H+1 reward still uses the retained
chronological queued authority. No emitted authority is rewritten.

**Private quantities are a different dimension.** A single genesis, funded
entry or move issuance is <=M. One commission origin is <=M per pool/block;
`minted_through` and `credit_at` retain at most 4096 such rows, giving a per-claim
and exposure-prefix bound of 4096M<2^74. Supported share claims have one selected
history; splits partition it, moves issue a new <=M basis while retaining the
old source via immutable lineage, and the only merge is asset-bounded Mature
carry. Thus private claim units/bases need sixteen bytes, not an enlarged asset
constructor. Live role aggregates sum at most floor(16MiB/162) monetary branches,
each private branch <=M, giving <2^79. Commission minted/materialized counters
and cumulative captured-reserve totals each use their separate count-times-M
bound; they are not current assets. State replay recomputes these quantities
from authenticated rows; untrusted serialized totals cannot confer ownership.

`Shares(u128)` is separate from the unchanged eight-byte `Units`/asset MAX.
Private claims, role aggregates, commission prefixes and private target/exit
quotes use Shares; asset-valued classes explicitly narrow back to Units. Exact
private exposure selection cancels gcd(left,total), requires the remaining
denominator to divide the basis, then multiplies a result bounded by that basis.
Rounded target selection uses bounded binary quotient/remainder reduction with
part<=total and quotient<=input; it never forms a potentially >u128 product.
Nonasset JSON keeps numbers through u64 and uses canonical decimal strings above
that range, preserving exact retained-command comparison and inventory exports.

Metadata v6, statement v8, current state formats and the QN01 profile move
together. The existing owner proof binds the complete canonical metadata hash
as two 128-bit limbs, plus owner/nullifier/membership; it does not truncate a
private quantity to a field element or a 64-bit hidden amount. Public canonical
validation enforces each dimension before proof verification and the ledger
still checks issuance/cohort authority. Genuine wide-quantity proof and tamper
refusal exercise this boundary; old formats fail rather than convert/reset.
The exact new S07 profile is
`0a9eba0c778daede235681cb10439fbe4a9167146fd83c8444c5354fe5b6f2cb`.
The observer and guard recognize that current binding; the separate S07
development observer lock pins the matching helper. This is not native-engine
qualification or authorization to reopen an old writer.

**Atomicity and resources.** Candidate book/state clones contain normalization
and its funded issuance together; a failed quote/admission does not retain the
normalization. Existing reserved completion claims/branches and replay/horizon
checks remain in force. Target serialization removes duplicate original and
withdrawn quantities: decode derives them from original metadata and retained
units, then replay checks the selection. This offsets part of the wider fields.
Five private pool counters add 40 bytes/pool; the conservative shared slot grows
704->720. A one-history metadata is <=249 bytes, target record<=1108 and credit
<=319. The enforced 2R+D<=C occupancy gives
1108R+319(C-R)<=713.5C<=720C. The independent 32-member/240-epoch envelope becomes
16,657,560+32*40+4096*16=16,724,376 bytes, leaving 52,840 under the unchanged
16,777,216 cap. Its 32-member/five-epoch over-cap refusal remains. S07's monetary
reservations and smaller selected population retain their own existing checks.
This accounting maintenance is separate from the economic-supply argument.

The fresh component completed H10 emission, H11 genuine evidence, E12
normalization with Stage interruption/exact retry, owner RealizeMove, an
incumbent's unchanged claim and subsequent rewards/commission through H15.
Its moved-owner archive audit then refused: the direct-proof H6 test fee had
never retained a wallet sender operation or its random remaining-output opening.
Those records cannot be reconstructed from signed history. A separate observation
replays the original H15 history with no new proof/signature/writer and checks
the incumbent archive. The complete moved-owner archive remains an explicit
fixture gate; neither missing rows nor an opening are fabricated. Exact results
and timings belong to the appended P4 report.

The first authorized archive continuation stopped **before signing** because the
component store could not supply a protected private selection or authenticated
self-recipient intake. That published refusal and the original financial success,
full-test FAIL and incumbent observation retain their original identities.

The maintained in-process join now initializes and advances a genuine protected
joint head from independently authenticated genesis/history. Its byte transport
runs the existing provider Store and coordinator Driver synchronously, including
fresh audits, signed enrollments, two-copy protection, durable publication and
ESCAPE. A pinned separate-library ABI bridges the existing dependency graphs;
it creates no daemon, socket listener or provider-availability claim. Component
filesystem selection is only a private path boundary, never monetary authority.
The archive worker shares its normal enrollment and cryptographic validators.

The fixture's direct H6 proof shortcut is removed. It calls ordinary sender
preparation, capacity checks, proof retention, frame sealing, protected release
and native confirmation for the exact self-payment. Sender completion and recipient
intake remain distinct, use fresh private generations and reconcile the same
candidate on retry. The ordinary inventory audit joins each self-recipient note
to its real enrolled key, retained frame, authenticated inclusion and completed
intake. It does not classify the recipient output as change. Scalar protection
and capacity adapters reuse the maintained validators rather than introducing
fixture-issued permits. The archive check is wired to export ordinary sender,
recipient and staking history together, with independent initialization and no
source wallet/keyring/cache access.

The earlier authorized fresh history consumed its allowance at H1 and stopped after
H5, before H6 payment preparation: protected incremental replay froze the source
files while the S07 evidence verifier still selected the original directory.
The correction binds both verifiers to one complete frozen closure under the
same authenticated genesis and executable pin. Prior block/commit bytes must
match retained hashes; validator semantics remain signature/hash verified and
their selected originals remain retained. Existing height, byte, publication
budget and deadline limits apply. Retained H5 observation and H15 protected
suffix/selected-originals replay pass without new signatures or payments.

The next bounded continuation used its initial history and sole conditional
replacement. Both passed the real protected H5 advancement and saved its selected
head/input checkpoint. The initial attempt refused capacity before proving: its
1,200-second protection term was below the existing authenticated 3,600-second
completion window. Fresh terms now use `S28Local::COMPLETION_SECONDS`; a zero-block
check originally shared sender reservation/capacity only. The renewed completion
now extends it through genuine proof, retained candidate/opening/frame, two-copy
protection, fresh coverage, durable scalar ESCAPE and exact wallet release. Its
original-record reopen passes at height zero: **RELEASED/UNCONFIRMED**, with no
blockchain inclusion or settlement claim. Provider policy and scripted consensus
timing are unchanged.

The replacement retained the genuine candidate, opening, frame and two-copy
protection, then refused ESCAPE before H6 signing. I5 capacity had incorrectly
selected aggregate coverage for the scalar in-process transport, which cannot
register routes. The correction selects the existing scalar `coverage_digest`
inside the authenticated component scope; fresh evidence and signed ESCAPE checks
remain mandatory. Routed callers still require exact aggregate registration,
with no missing-registration fallback. Focused selector/strict-registration
checks remain valid, and the corrected scalar release is now genuinely exercised.

The ordinary inventory audit also removes its contradictory empty-delivery
assertion after validating the complete self-recipient delivery set. Exact
frame/key/inclusion/intake joins and all other inventory refusals remain.

The renewed diagnosis-driven continuation preserves the exhausted earlier
allowance and failures. Its first new history reached genuine H7 inclusion and
self-intake, then exposed a fixture assertion using the late-spent importer
namespace for ordinary sender consumption. The correct contract is exact retained
intent/operation inputs, authenticated spend to the original candidate,
`Checkpointed` sender state and retirement of that input lock, checked again on
protected reopen. No missing financial row is fabricated.

An observation-only import of that retained H7 publication archive then found a
separate accounting defect: frame keys contain command, output index and purpose,
not command alone. The inventory now shares the maintained sender's frame-key
codec and validates each existing typed frame against its outbox. Unknown
commands, invalid indices/purposes and orphan keys still refuse; required
self-delivery, missing dependency and complete delivery-set checks remain. The
same H7 archive passes guarded history/inventory verification and orphan-frame
refusal without reopening its enrolled writer or changing any retained file.

One corrected fresh history passes H5 protected selection, the exact 100T-atom
H6 self-payment, H7 authenticated intake/protected reopen/exact retry, H10 move
emission, H11 evidence, E12 normalization with its representative Stage/reopen
retry, H13 owner realization, incumbent claim compatibility and H15 rewards.
Stale generation, wrong/missing frame and duplicate-intake checks pass. The
financial result is saved before observation. Complete ordinary and staking
inventory then exports, independently imports and reopens at H15 with the same
selected financial data and persistent non-writable guard. Missing archive
closure refuses; the incumbent archive also passes. No record filtering or
source-wallet/keyring/cache borrowing establishes this final acceptance.

All earlier failures and uncertain obligations remain intact. Five-block epochs
and the existing scripted component timestamps are unchanged. Exact artifacts,
authenticated cuts, timings and separate capacity status are recorded in the P4
continuation. No further history or successor starts after this scoped PASS.

These checks support the source argument; they are not exhaustive histories or
formal verification. True zero source, destination insolvency/zero supply,
eligibility and H01 remain separate. QN01 does not prove universal emitted-move
completion or authorize downtime/censorship policy, native activation or whole-S07
acceptance. The previous failure and original private writer remain untouched.

### S07-P5 exceptional outcomes and eligibility chronology

P5 distinguishes economic backing B, economic supply S, private claim quantities,
selected asset value X and already-effective consensus power. Its positive-book
eligibility result does not close the zero-value or empty-book execution gates.

**An emitted move is an existing obligation.** S07-S01/P3 preserves already
emitted updates and accepted entry/move rights while excluding new admission.
For H=5, E=7, a first destination event finalized at H+1=6 excludes its identity
and key immediately from new requests/projections. The security correction takes
effect at 8. It cannot rewrite the vector already emitted for 7 or revoke the
earlier owner's conversion. With positive usable books, `settle_move` executes
that obligation at 7; its destination ownership remains economic ownership even
though the destination is tombstoned. The pool receives its promised height-7
reward and no new validator reward from 8. Owner realization is not an ordinary
money payout, a new admission, renewed operator eligibility or restored power.

Executable order is: validate the supplied evidence binding, prepare a clone,
settle due entries, settle due requests (moves before ordinary exits), install
the scheduled authority, ingest E01 and assess/collect M01, process owner
operations, allocate effective-authority rewards/commission and collect debt,
then project and emit future updates. The earlier `evidence_assessment` call
checks timing DATA; it does not create a tombstone or monetary assessment.
Consequently a *new* destination event in E runs after conversion. Its historical
cut and descendant scopes, rather than a retroactive admission rule, determine
any resulting liability. Ordinary inactivity/minimum/ranking is different from
permanent exclusion. This profile admits no dynamic pause, registration or key
mutation; same-E due exits follow moves and H projection checks net self-bond
after those exits. Financial signing availability remains a separate D2 limit.

`s07_p5_destination_exclusion_preserves_emitted_move_order` covers event heights
4, 6 and 7, prospective admission refusal, actual conversion, effective reward
records and codec reconstruction. The ignored
`s07_p5_genuine_destination_exclusion_after_emission` exercises the height-6 case
through genuine owner proofs, signed evidence/history, common memory/paged
evaluation, guarded Stage/reopen/exact retry and later owner realization.
These are offline components with five-block epochs/scripted timestamps.

**Supported QN01 book shape, not a positive-value theorem.** At synchronized
boundaries each bonded branch satisfies `0 <= economic_shares <= assets`, with
both zero or both positive. Initialization sets them equal. Funded entry, move
and commission issuance add units no greater than their cost, since S<=B;
When triggered, QN01 quantization sets weights to actual assets first. Each positive-supply
reward/revaluation apportions B>=S by integer weights: every origin's floor is
at least its weight, then every branch's floor is at least its weight; zero
weights receive zero. A collection rebases each debited bonded pool to assets.
A partial public departure rebases before partitioning both quantities; a full
departure removes its branch. Private metadata splits do not mutate the book.
Zero-net lag rewards rebase from actual surviving assets before returning.
Pending/Held/Reserve and terminal branches do not enter B or S. These are the
production mutation paths in `initial_monetary_book`, `economic_activate_entry`,
`economic_move`, `economic_accrue` and the shared monetary helpers; durable
reconstruction uses the same transitions from authenticated initialization.
Thus current supported states have `S<=B` and `B=0 iff S=0`.

This excludes B=0,S>0 and B>0,S=0 *as synchronized supported states*, not arbitrary
`MonetaryBook` arithmetic DATA or transient internal work. `Pool::new` and
`economic_sync` additionally refuse B>0,S=0. It does not imply private claim
units vanish with S, nor that B/S or any selected owner's X stays positive.
An old RS01 arithmetic fixture with manually enlarged economic weights is
outside this current transition domain.

**Remaining zero gates.** The selected value is a sum of private-portion floors
`floor(branch.assets * portion.shares / branch.shares)`. Positive pool B/S can
coexist with a zero selected portion; a positive rational entitlement below one
quantum differs from exhausted collateral. H's positive lower-bound admission
does not by itself cover later historical/descendant deductions. Likewise B=S=0
does not erase private rights, retained debt, origins or removal-lag rewards.
P5 establishes neither an admitted emitted prefix reaching these zero predicates
nor a complete exclusion lemma covering all historical assessments and rounding.
They remain UNRESOLVED, not REACHABLE or safe by finite examples.

Conditionally, `economic_move` returns a quote-less result for X=0 or B/S=0,
but the durable emitted-projection invariant requires a quoted E result.
`begin_finalized_checked` validates its clone before installing it, and the
common evaluator cannot activate this conflicting state. This is not an
approved post-emission NO_MOVE. A nonempty chain has no generic H01 escape;
an actual earlier H01 terminal halt preserves the pending request for recovery.
No cancellation, forced source retention, unbonding, recapitalization, new cohort,
debt erasure or precision amendment is selected. The P5 support report records
the consolidated missing witness/lemma and conditional owner decision.

### S07-P6 last-quantum and destination collateral gate

P6 narrows the two open gates; **Z1 (X_E=0) and Z2 (B_E=S_E=0) remain
UNRESOLVED for the full supported emitted-move domain**. No runtime policy
changes. Its new regressions are explicitly DATA, not genuine emitted-zero
witnesses, and do not reopen the completed positive QN01/eligibility campaigns.

**Actual collection, not a current-balance percentage.** `economic_assess`
uses the authenticated beginning-of-attribution-height snapshot. For event k,
let R[k,o] be origin o's historical assets in that snapshot and roots[k,o] its
then-bonded public branches. The event nominal is `floor(sum(R[k,o])/20)`;
`apportion` assigns that integer nominal once across origins. Collection takes
`d=min(assessed-collected,C)`, where C is the current cash in that origin's
Bonded/Held/Reserve descendants of those roots, across all pools. It apportions d
over their current assets, advances collected once, and credits actual Treasury
once. Pending, Paid, Terminal and released carries are not that collateral.
An origin's unrelated roots are not collateral for this event. Later independent
events use their own scopes and canonical event order; do not multiply one debt
by its number of descendants or add assessed debt to available money.

After a complete collection, an unpaid liability has **zero cash in every covered
collateral descendant**. Thus an already-positive H branch is not simultaneously
cash collateral for an unpaid old liability. This local result does not bound a
new H+1 assessment or the allocation effects of other roots/pools. A new debt
cannot be substituted by an assumed 5% of each current branch.

For one collection row with assets A and total covered cash C>0, its debit is
either `floor(d*A/C)` or its ceiling. Consequently the surviving assets are at
least `floor((C-d)*A/C)`. This is a per-collection conditional bound, not a proof
of C from historical R, and not a bound on subsequent integer revaluation.
Exit maturity/strict liability clearance and move anti-chaining retain their
original seven-/six-day clocks. For an attribution time at least the authenticated
reference time, a descendant exit after that cut cannot pay before a timely
event. That fact alone does not bound prior collections, rewards or allocations
over the remaining roots.

**Coverage alone does not preserve a bonded quantum.**
`s07_p6_rounding_and_covered_last_quantum_data` starts an independent SelfBond
origin at 20 native atoms (81920 quanta), snapshots that actual basis, and uses
public split helpers to leave one bonded quantum, eighteen held quanta and one
held branch of 81901. All 81920 remain collectible. The one 4096-quantum event
debits the large branch by 4095 and the bonded branch by one under canonical
remainder ties. Its B=S=0, private shares=1 and held assets=77824; debt=0 and
stock including Treasury remains 81920. Without the splits, the same assessment
leaves positive branch assets 77824 but a one-unit private portion floors to zero.
This disproves per-branch survival from full coverage, including an independent
operator origin. The split prefix is below H's operator minimum, contains no
owner/evidence verification or H emission, and is **not** Z1/Z2 reachability.

**Revaluation needs its own bound.** The same helper test funds six at-par roots
with native-atom weights (1500,1500,900,500,500,200). Increasing the total reward
from 25 to 26 quanta lowers a 500-atom root's allocation from `500*Q+3` to
`500*Q+2`. Private one-unit value stays one in this example. Positive reward
does not prove monotone rounded A. The guard uses nested origin/branch/private
floors, not this rounded award. Fixed economic weights and a nondecreasing B/S
preserve those floors; any quantization, new issuance, full departure or public
split requires the corresponding transition argument. A partial public take
rebases first and leaves `A-floor(A*v/U)` assets over `U-v` private units, so
that residual ratio cannot fall at the split itself. This does not equate H's
projected book with the actual E book.

**Exact Z1 obligation.** At valuation, `economic_portions`/`economic_branch`
map each valid portion to (A_i,u_i,U_i); X is exactly
`sum(floor(A_i*u_i/U_i))`, zero iff every `A_i*u_i<U_i`. Direct delegation moves
have one funding-origin portion; commission-prefix SelfBond cannot request a
move. For a fixed one-portion prefix independent of u, let L_H be the branch
nested floor and U_H its private denominator in the *evolving H projection*,
after earlier projected E work; K is the actual chronological H+1 reward-ceiling
guard. A necessary H interval starts at `ceil(K*U_H/L_H)` (L_H>0). Actual E has
its own (A_E,U_E) after collection, due entries and earlier canonical moves.
For A_E>0 its zero interval ends at `floor((U_E-1)/A_E)`; for A_E=0 it includes
every positive portion. Proving the intervals disjoint, or authenticating an
admitted point in their intersection, is the remaining discriminator. In
particular a general exclusion needs the transfer inequality
`A_E*ceil(K*U_H/L_H)>=U_E`, with the actual mapping and independence conditions,
not merely positive pool assets or an unrounded entitlement.

`s07_p6_exact_last_quantum_emission_interval_data` establishes this comparison
for one initialized prefix with ordinary funded reducer rewards and a first
source event: H=5, E=7, U=4096000000000000, L_H=4096081919999999, K=1000.
The actual guard refuses u=999 and emits u=1000. The actual ref-1 origin basis
is 4096000000000000; assessed=collected=204800000000000, debt=0. Before E,
A_E=3891298304000000 and U_E=U, so the entire zero interval u<=1 fails H's
necessary guard. X_E(1000)=950; E conversion and codec reconstruction succeed
with the promised vector. No book, historical basis or zero is injected.
This excludes all zero portions **for that fixed DATA prefix**, not all histories;
owner appends/evidence tokens are synthetic and no signed history is claimed.

**Exact Z2 obligation.** SelfBond roots cannot move or acquire foreign
delegator-origin debt, but their own first event still uses historical basis and
the two integer allocations above. H checks an aggregate minimum after projected
exits, not a per-root reserve at E. A destination admissible/current at H remains
current at H+1: that non-snapshot's previously queued security correction only
removes already-known tombstones from the promised H vector. New H+1 evidence
does not change current powers immediately. Hence new H+1 operator exits cannot
settle immediately; due ordinary E exits follow this move. Earlier E entries or
incoming moves can nevertheless revalue the book. A complete exclusion still
needs a retained-collateral/allocation lemma showing **at least one surviving
Bonded SelfBond quantum at this valuation**, starting from that aggregate H
minimum, covering its own first-event scopes/held siblings and preceding E work.
Independence of origin proves freedom from foreign debt, not that subset's
survival. The DATA counterexample above rules out using coverage alone as this
lemma. No admitted aggregate-minimum extinction witness is established.

New E assessment occurs after due conversion. If a first H+1 event empties the
eligible set and H01 terminates there, that prefix is outside these E goals.
Otherwise a conditional quote-less return still conflicts with the emitted
positive projection; it is no approved cancellation, source retention or halt.
No new successor, unbonding clock, refund, cohort, minimum, recapitalization,
debt erasure or corrective-power rule is implemented. Additional safe examples
cannot decide either remaining universal inequality. The P6 report records the
bounded result, checks and publication; it authorizes no policy implementation.

The owner-authorized [P6 / PR01 precedent comparison](dpos-s07-p6-pr01.md)
specified the snapshot-H settlement amendment with a source-exposure bridge.
The owner subsequently approved all ten PR01-H deltas for the fresh matched S07
format; its implementation is recorded in that maintained note. This does not
close the historical E-settlement Z1/Z2 questions.

### One source obligation, distinct destination entry (historical E format)

The immutable `MoveResult` stores source metadata/basis once, actual X/C/R,
both quotes, original nullifier, destination, E block/time and original deadlines.
The destination has a new entry-history identifier with its own v-unit basis;
it never receives the destination genesis cohort. The residual has a separate
asset-dimensional history with R basis. Both reference the same source lot via
`move_lineage`; neither contains a second independently collectible full source
basis. Splits retain that reference and split only their local unit basis.
Subsequent results retain their predecessor source metadata, so retired history
is still authenticated and independently reconstructible.

The source window begins at E and uses the existing whole-second ceiling when E
has nonzero nanoseconds. Before original maturity and strict evidence clearance,
any further direct move of these units or a split descendant refuses. Unrelated
source remainder units do not acquire that personal restriction. Ordinary FULL
unbonding remains available during the window; Settle/Redeem check their own exit
maturity and every original source obligation. Current unknown/observed evidence
continues to guard clearance. Successful historical inclusion is not a future
clearance certificate. This implements no positive-evidence penalty, overlap
allocation or hold-expiration policy.

### Completion and persistence

MoveReserved prepays realization, destination exit/realization/settlement/
redemption, residual settlement/redemption, source readiness, separate per-pool
carries and finite clock/block headroom. A partial source remainder keeps its own
future exit reservation. Actual confirmation alone releases absent NO_MOVE or
zero-residual branches. Unknown private plans, candidates and writer outcomes
retain their original debt and locks; proof observation cannot release them.
The existing 32-plan, 4096-claim/block, writer journal and 16 MiB state limits stay
unchanged. The shared request/claim occupancy proof bounds the conservative
32-authority lifetime encoding at 16,724,376 bytes under the current QN01 layout; four-member P9 uses a smaller
envelope. Earlier layout results remain in the P4 historical report. The additional record does not get an independent maximum occupancy.

Canonical pages contain both pool changes and the immutable result in one staged
writer transition. Exact retry/replay cannot debit or credit twice. Encrypted
archives retain pending/consumed ancestors, source remainder and both successors,
private locks/candidates and their own canonical public dependencies. Reopened
imports stay guarded. Missing or altered imported history cannot be satisfied
by the live fixture's files. All supplied block, clock, header and evidence inputs
in these tests are COMPONENT DATA, not native finality or PNDR qualification.
