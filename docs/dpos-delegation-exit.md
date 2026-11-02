# Delegation exit and settlement: maintained core and archive contract

S06-P1/P2 join the existing owner, claim, accountant, scheduler and encrypted archive
paths from an already adopted Delegation Active claim through Resolved, without
payout. They reuse the source-bound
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

The shared inventory audit selects its supported actions from the authenticated
descriptor. P10/P11 live wrappers keep their narrow commission policies. Only the
closed P8 core domain also accepts Delegation Adopt, RequestExit, RealizeExit and
the S06-P2 no-observed-evidence Settle case.
It verifies retained candidate proofs and joins every private input encoding to
its accepted producer output and public nullifier successor. Consumed ancestors
remain `CONSUMED_HISTORY`, with the exact successor, and contribute no current
value. Unspent leaves are `CURRENT`. A missing later successor cannot pass Complete
even if the stale private subset passes the local row audit. Foreign public
activity never requires another owner's private opening. No stable delegator
identity is added to the public continuation statement.

## Effective accounting and late realization

With 240-block epochs, a request captured at snapshot H schedules E=H+2. H and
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
The wallet's existing 32-plan limit holds two future slots for every planned
RequestExit until its exact RealizeExit is retained, then one until its exact
Settle is retained. Exact encoded private predecessor/successor lineage, bound to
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

## Remaining boundary

Stop at Resolved, before Redeem, payout, cash-out, operator/target withdrawal,
deposits, new cohorts, redelegation, penalty changes and native/live recovery.
The next separately authorized outcome is the held-debit/ordinary-note redemption
join with current liability checks, payout/native-note conservation and finite
redemption admission. General slashing and evidence/hold/halt policy remain S07;
native evidence authority and payout readiness must be established for their
actual scope. No successor is automatic.
