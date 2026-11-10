# Maintained native DPoS exit contract

The I5 integration selects one isolated development network explicitly. Public
and default admission remain disabled. A NAM development permit does not admit
DPoS: `cec-network-dpos-i5-local-v1` requires the separate
`cec-dpos-i5-local-network-authorization-v1` permit. Both bind the same exact
network, complete genesis, proof profile, resource policy, configuration,
roster, guarded native genesis and loopback endpoints.

The qualified I5 cohort has one retained operator/pool, zero commission and one
finite set of genesis entitlements. One-validator execution demonstrates native
engine integration; it supplies no Byzantine-resilience or disjoint-roster
handover evidence. Arbitrary deposits, redelegation, general commission and
negative-slash policy remain outside this profile.

The descriptor's `staking` object binds `initial_height`, `protocol_minimum`,
`trust_seconds`, `evidence_seconds`, `unbonding_seconds` and `local_profile_hex`.
Initial height is one; the epoch remains 240 blocks. Accelerated elapsed-time
windows must retain the exact 5:6:7 trust/evidence/unbonding ratio and use real
finalized native timestamps. The I5 capacity identity retains the S28 storage,
funding, transport and command bounds and changes only the native replay horizon
to 4096. Merely possessing that identity does not authorize admission.

Authenticated `NAMI2` initialization partitions 200T already-issued native CEC:
151T liquid, 3T operator self bond, 1T delegation and 45T locked; 800T remains
unissued authorization. Bonded entitlements and locked allocations are not
ordinary spendable notes. Token issuance retains its own precision and policy.
The finalizer signs the closed adopted input set. Each registration has real
administration and native consensus possession signatures, and each ownership
instruction has its genuine owner proof. Local construction supplies no finality
or authority to bypass these checks.

Owner claim operations pass the current compiled relation, common evaluator and
guarded writer. They reserve and consume actual entitlement/claim lineage.
Requests enter through ordinary native dispatch. At H the scheduler fixes the
H+2 update; H+1 rewards cannot rewrite it. At E the exit settles before E's
reward, fixes its protected reserve, residual ownership and original maturity,
and leaves the operator and a nonempty roster. Each eligible finalized block,
including an empty one, creates exactly 4M CEC subject to the confirmed supply
counters and caps. Existing issued fees are distributed once, without minting.

Native history authenticates current and next validator powers and the delayed
last-commit interpretation. Finalization obtains complete native evidence bound
to the actual block; an empty ABCI misbehavior list alone cannot establish that
history is complete. Realized assets and maturity come from the immutable E
result. Maturity and absence of unresolved timely liabilities come from the
supported finalized evidence history, never a caller-created cleared token.
Unknown or unsupported unresolved misconduct refuses closure.

Recovery in this fixed-key fixture verifies the complete signed history from
the independently pinned original genesis. The descriptor's trust duration is
not a saved-kit expiry rule in this path. Skipping light-client verification,
weak-subjectivity refresh and changed-key recovery are not qualified by I5.

The CEC liability deadline is offense to finalized evidence inclusion, independently
of native evidence retention. Comet's native expiry requires both its block-age
and time limits to expire; the local 4096-block retention does not extend CEC's
configured finalization deadline. Observed unsupported evidence retains a hold.
This profile does not qualify general slashing or recovery from a halted chain.

## S07: authenticated evidence at DEVELOPMENT scope

The separate `cec-network-dpos-s07-core-v1` profile uses five-block epochs and
the ordinary five/six/seven-day trust/evidence/unbonding windows. Production
and ordinary client financial admission remain closed; explicitly selected signed
offline component journeys exercise the closed financial path. A test-only S07-P3
application permits the separately bound fresh evidence-only native lane. The
original I5/S06/swaps profiles and frozen observer pins retain their existing
contracts. The retained S07-P1 result established immutable
references without monetary effects. S07-M01 separately approves the P2 closed
monetary construction described below; it grants no native activation.

`ApplicationGenesis::load_s07_component` selects the dedicated
`abci-observer-s07-evidence-lock.json` executable, built from pinned CometBFT
v0.38.26 (`94d77f9f51a72e2b7d832798859f6222f08028f8`). The existing bounded
process runner now lives in `cec-ledger::native_verifier`, shared with ABCI.
Every S07 ledger preparation, including an empty supplied evidence list, verifies
the exact retained signed history. Only that completed process can create the
nonserializable checked batch. `NativeBlockInput`, streamed verdict JSON and
decoded public state remain DATA. The Rust boundary joins genesis, chain,
parent application hash, containing block/time, full current/next powers,
evidence-root digest and every original observation. Reopen and journal replay
repeat this verification against the independently selected retained directory;
another directory cannot silently supply missing dependencies.

The Go boundary shares one proof checker between public replay and live-block
inspection, with complete canonical historical headers, effective validator sets,
commit signatures, original evidence bytes and native EvidenceHash inclusion.
Historical attribution uses the successor block's authenticated `LastCommit`;
an alternative valid RPC commit certificate cannot change the selected event.
It invokes the pinned `VerifyDuplicateVote` and `VerifyLightClientAttack`, checks
basic validity, reference time, native expiry and prior inclusion, and derives
offenders from cryptographic attribution. The dedicated live finalization verifier
binds the exact current block and authenticated historical RPC closure before
application Commit; it cannot require the current block's not-yet-created commit
export. Retained replay independently verifies the complete signed history.
Signed component fixtures remain separate from actual native consensus evidence.
Empty attribution remains distinct from unsupported or missing history: unsupported
objects and incomplete dependencies refuse without producing an accepted verdict.

For each stable pool/validator identity, eligible attributable evidence first
included at the earliest finalized height competes by ascending
`(reference_height, category_code, SHA256(canonical_evidence_bytes),
historical_consensus_key_bytes)`. Codes are 1 for DuplicateVote and 2 for
attributable LightClientAttack; fixed byte strings use unsigned lexicographic
order. Historical consensus key and exact power join to the historical stable
identity. The immutable reference binds genesis/configuration/rule, original
evidence and historical context, and containing block/height/root. The immutable
reference retains the offender's attribution height separately from the common
reference height. Monetary status is derived from its assessment and collection
records; selection alone means `ASSESSMENT_PENDING`. Later proofs, key aliases and repeated categories retain
audit history without replacing the first reference. No runtime rotation is added.

CEC eligibility is inclusive at `finalized_time <= reference_time + 6 days`,
including nanoseconds. Native expiry independently requires both block age and
duration to exceed the pinned thresholds at the prior committed context. Timely,
late, non-attributable and duplicate dispositions are terminal in the same accepted
transition. No speculative unresolved hold/administrator-clearance queue exists.
Locally unavailable history keeps that verifier guarded; it is neither innocence
nor a global financial hold. Claim clearance still requires complete history and
M01 obligations. Withholding evidence can influence the selected reference;
sorting offers no censorship guarantee.

S07 stores bounded verdicts and references in the existing staking state/pages
and atomic Stage/Activate writer. Original raw proofs remain in the retained
public block closure rather than being copied into every verdict. Immutable
historical headers/sets are reused within one authenticated batch, never across
requests as mutable authority. The component complete-closure request retains
the existing 2048-block and 64 MiB bounds and 128 KiB response metadata bound;
oversized or incomplete inputs refuse. This is not a new native stopping rule.

### S07-P2 monetary construction (S07-M01)

S07-M01 is approved for closed CORE, genuine cryptographic and guarded-archive
DEVELOPMENT only. Its economic reference is the sealed offender attribution
height's canonical beginning-of-height state, after scheduled activations and
before evidence deductions, owner operations and rewards. DuplicateVote uses its
verified voting height. LightClientAttack preserves common, conflicting, trusted
and attribution heights separately; a common height cannot replace the actual
offender attribution or select a fork's account values.

Accepted funding, genesis entitlements, commission accrual and public economic
lineage define the exposure partition. The partition owns actual net assets.
Genesis continuation now retains its already public entitlement origin instead
of the older common pool cohort. This adds economic-origin correlation to public
continuation metadata. Separate deposits remain distinct even for the same owner;
there is no owner-key registry, stable private-owner identifier or future-nullifier
index. Commission prefixes select their canonical dated accrual origins, so
materializing a prefix cannot change when its value became accountable.
S07 Exit/Resolved metadata also carries its accepted exit request in the existing
lineage field. This distinguishes equal-sized exits with different rounding
allocations; the retained request preserves their original ancestry.

An event fixes `N = floor(B / 20)` once from its liable whole-quanta estate B.
Q remains 4096 quanta per native atom. Exact integer largest-remainder allocation
uses historical origin-ID byte order for ties. Estate valuation and allocation
each have a separate error of less than one quantum per group. `B mod 20` is
uncharged theoretical fractional value retained by the original holdings, never
treasury cash. A private note split does not create another assessment or floor.

Immutable public branch ancestry limits collection to descendants that actually
participated at the reference cut. Earlier effective exits are exempt; later
exits and direct-move destination/residual branches retain one source obligation.
Different validators' events remain independent and run in finalized-inclusion,
then canonical event-ID order. Aggregate available attributable collateral before
allocation, collect at most the fixed remaining debt, and retain any shortfall.
New deposits, unrelated interests and prior lawful payouts cannot pay that debt.

Actual beneficial debit and equal locked Treasury credit belong to the common
Stage/Activate transition. Treasury is counted once in current stock. Assessed
but uncollected debt is not an asset. For penalty effects alone,
`accountable asset reduction = treasury increase`; issued, burned and fee totals
do not change. Pool conservation includes actual penalty outflows and the existing
cross-pool flows, which cancel globally. Surviving net assets govern rewards,
minimum compliance and claim values.

Original private claim shares remain immutable. The partition separately records
bounded economic-share weights for current beneficial value; these are rights,
not a second balance. A positive bonded deduction sets weights from the estate's
surviving net quanta. An actual mandatory partial exit or move also sets weights
from current owned quanta when necessary to represent the split; that boundary
transfers no value between holders. Subsequent rewards and priced entry use the
cumulative backing/economic-supply ratio between these economic boundaries.
Repeated small rewards therefore cannot compound independently rounded group
balances or starve a small interest. A pending partial completion retains every
rounding remainder in its original lineage and cannot become unrepresentable
merely because an intervening penalty changed those weights. Private note splits,
merges, reward blocks and commission accrual do not trigger this rebasing.

Supported closure rechecks the current claim-specific history and owned adjustment,
then its original maturity and carried source obligations. Reduced Settle/Redeem
does not rewrite an old claim commitment, restart unbonding or release UNKNOWN
reservations. A zero-value terminal right retains its history. Archive imports
remain guarded and authenticate their own complete public and private closure.
P2's original zero-backing refusal and four-solvent-validator evidence retain
their historical scope. The following S07-S01 choices are separately approved
for P3 DEVELOPMENT; they are not attributed to P2 or mainnet policy.

### S07-P3 security composition (S07-S01)

The first eligible serious E01 reference also permanently excludes its stable
identity and offending consensus key from subsequent eligible sets. Collection
shortfall cannot immunize it; a deposit or new key cannot revive it. The existing
historical reference owns this fact, avoiding a duplicate tombstone registry.
There is no admitted dynamic key/registration mutation in this profile.

At finalized H, scheduled beginning-of-height effects run first; E01/M01 then run
before owner operations and rewards. Nonterminal transitions retain authentic old
authority at H/H+1.
An expedited H+2 vector filters the latest already-emitted vector, preserving the
H-1 promise for H+1. At an epoch boundary the routine projection and exclusion
produce one combined update. Accepted owner rights and historical signatures
remain valid. New entry into an excluded pool is refused; old accepted entries
are reconstructed against acceptance-height eligibility and retain their actual
activation or protected refund. Positive-backed owner redelegation from an
excluded source is independent of operator consent; destination eligibility and
all original proof, lineage, maturity, liability and spent checks remain.

If a new penalty exhausts an effective pool, the accountant retains authenticated
still-bonded origin weights before collection. During the unavoidable authority
lag it allocates actual reward by the existing commission/carry rules, retains
unmintable commission as operator Reserve, apportions net reward by immutable
origin-ID largest remainder, and collects only actual funded debt into Treasury.
Exited, unrelated and pending entrant origins cannot receive this fallback.
Usable weights derive only from surviving actual assets. Removal stops new
allocations to that pool; a missing beneficial population is a refusal, never
an invented recipient. The finite reference shares existing bounded origin and
branch storage; mandatory future records are prepaid without reserving unrelated
optional branches twice.

Consensus timestamps are used unchanged. No finalized block creates no clock,
subsidy, maturity or missed-block transition. A resumed timestamp may make new
evidence late and satisfy stored maturity; this is not a censorship-safe grace
period or expired light-client anchor renewal. Read-only participation observes
commit, signed nil and absent slots separately over 1000 eligible blocks with a
950-signature provisional threshold, resets on inactivity/reactivation and never
jails from omission. Accountable downtime attribution remains a required S07 gate.

The [S07-P7 / L01 decision](dpos-s07-p7-liveness.md) now records a genuine signed
omission-versus-signing discriminator, the consecutive-history observation fix,
and one precisely specified prospective lifecycle. It recommends retaining
observation-only behavior under the accountability requirement; punitive use of
canonical certificate participation needs an explicit owner policy amendment.

The [S07-P8 client-trust boundary](dpos-s07-p8-client-trust.md) adds a closed
DEVELOPMENT current-observation reader with five-day expiry, still-valid renewal
and independently pinned recent-header rebootstrap. Historical replay retains its
inspection meaning. Operational pin authentication, protected clock/restart
semantics and wallet integration remain separate OPEN-10 work.

The [P9 continuity guard](dpos-s07-p9-client-continuity.md) now preserves accepted
anchor/state facts and a committed local-time floor for the explicitly guarded
reader across normal reopen. It requires fresh independent pin authentication and
genuine replay; restoring an older valid local frontier copy is outside its guarantee.

The [P10 late-evidence/redemption construction](dpos-s07-p10-late-evidence-redemption.md)
joins a first late proof with a genuine mature ordinary Exit Redeem in one signed
offline history. It preserves terminal adjudication and E-based owner rights;
finalized inclusion after the CEC cutoff does not create a new serious-event
penalty from that late-only proof. This is not live censorship qualification.

The [P11 source H+1 exposure journey](dpos-s07-p11-move-exposure.md) demonstrates
one genuine timely source proof finalized after E reaching already-moved
collateral, original owner realization/clocks, and four-to-three exclusion/duty
with independently authenticated F10/F11 history. It makes no wider verifier or
whole-S07 acceptance claim.

The [P12 subset and overlapping-exposure construction](dpos-s07-p12-subsets-and-exposure.md)
aligns the authenticated S07 observer with its existing nonempty original-key
subsets, preserving S06's three/four rule and the financial three-member gate.
Its selected two-event history is separate from native/public activation.

Current matched S07 uses DPCM v7, DPCS v9, CECSTK v17 and unchanged CECMON05,
with `S07-PR01-H/development/v1` local profile
`f5570084872b5ef4f400ff6c7c31aa3c9f2a15c8b7b806eeebd89b939575226a`.
Other current CORE consumers use CECSTK v18 and their own timing. Old/mismatched
bytes refuse without conversion; no retained-store migration is implied.
CECSTK v14 / S07-H01 describes the historical H01 native evidence below,
not qualification of current PR01-H bytes.

The approved [PR01-H amendment](dpos-s07-p6-pr01.md#approved-amendment-pr01-h)
settles or refuses moves atomically after H rewards, before promising E=H+2
power. Settled destination ownership participates in H+1 ordinary rewards. The
source's H+1 attribution bridge adds fixed extracted X once to historical basis
and descendant scope; it is neither cash nor reward weight. Its retained history
supports timely later collection, including both distinct validators' first
events. E observes actual activation/time and performs no move conversion,
debit or issuance. Original E-based clearance, maturity and anti-chaining remain;
missing E preserves completion reservations and the E lock. Ordinary Exit still
settles at E. H01 at H discards candidate moves; a later halt preserves settled
ownership and any unresolved E lock.

S07 observation accepts 1–4 active members of the original four-key cohort;
S06 retains 3–4. Original slots, no reentry, strict signatures/quorum and scheduler
comparison remain required. The separate financial gate still requires 3–4,
all-old reports and all-target acknowledgements. P12's two survivors are not
financially ready; no owner action or financial handover under two is established.
Monetary decode limits bind the immutable genesis population. Block/reward
progression does not require an offender financial handover; missing old reports
can close new financial signing without undoing exclusion.

The original P3 BLOCKED results and H01 failures remain recorded; the later
H01 continuation passed its separate DEVELOPMENT native/stopped-audit scope.
P4's emitted E-move/NO_MOVE refutation and blocked-policy result remain historical.
P6 Z1/Z2 belong to that E-settlement format and remain **UNRESOLVED**, not
retroactively passed by PR01-H.
Current H-settlement histories establish their selected cases, not general
zero-outcome safety. No Treasury payout or public activation is enabled and
whole S07 is not PASS. See the [development handoff](dpos-s07-handoff.md) for
source/evidence distinctions, remaining gates and the single [S08 entry
contract](dpos-s08-entry.md); that work order is not execution authority.

### S07-H01: terminal commit-and-halt

When a valid security transition leaves no eligible nonempty next set under the
already authorized rules, complete the triggering block H and its deterministic
economic effects once, then record `HALTED_NO_ELIGIBLE_VALIDATORS` in authenticated
staking state. The compact terminal tag refers to the existing H block record;
the enclosing state hash binds network/context, height, block identity and reason.
This is a terminal exception, not an empty Comet validator-set activation at H+2.
Ordinary nonempty transitions retain their H+2 semantics and no new minimum count.
Use an existing legitimately authorized replacement when one exists.

E01 assessment, actual M01 Treasury collection, tombstones, permitted ordered
operations, fees and H subsidy/rewards keep their normal ordering. No valid
evidence is rejected merely to protect the final validator. Existing claims,
entries/exits/moves, emitted schedules, maturity records, liabilities, consumption,
candidate bytes, uncertainty locks and private signing history remain retained.
Anything scheduled after H stays pending. There is no H+1 execution, later issuance,
wall-clock unlock, automatic refund, redemption or catch-up allocation.

Pinned Comet saves H and its signed commit before FinalizeBlock, saves its response,
checks validator updates, calls application Commit, then persists engine state.
The guarded client intercepts the exact terminal response and fsyncs a completion
fence in the existing private signing journal before returning it to Comet. The
response contains no invalid delete-all update. The fence denies further consensus
signing; the verified application Stage also fences new financial signing before
Activate/Commit. A fence alone does not establish committed application authority.
An interruption can reconcile the same H through retained Stage/Activate and
Comet's existing startup handshake, or remain guarded. Restart never clears the
fence or the authenticated terminal state. Last nonempty engine rosters are frozen
metadata, not authority for later execution or financial signing. Compliant
applications reject post-H blocks even if malicious keys sign them; remote
malicious signing cannot be forcibly prevented by this software.

Terminal history retains the signed H block/commit, independently authenticated
prior history and original deterministic execution inputs. Report H-1's application
state authenticated by H, the signed H block, and H's verified-execution-derived
terminal state separately. No H+1 is required or produced, and this is not ordinary
F/F+1 root authentication. RPC roots and local checkpoints alone are insufficient.
Light-wallet chain-dependent actions stay guarded without independent required
trust. Original-state reopen can reconcile H and serve safe read-only history.

Temporary quorum loss, offline peers, absent signatures or timeouts do not create
empty eligibility or a committed halt. If quorum disappears before H finalizes,
the result is the observed quorum-loss boundary. No replacement committee, emergency
key, tombstone reversal, signing-history reset, recovery genesis or automatic
recovery is authorized. A terminal halt does not repair pre-existing conflicting
finality. Accountable downtime/censorship and historical E-settlement Z1/Z2 remain
separate limitations; this historical H01 evidence does not qualify every
PR01-H zero-value case or activate S08 or public admission.

## Retained I5 owner recovery and exit contract

The following applies to the separately authorized I5 journey. It grants no
recovery or post-terminal signing authority under S07-H01.

A restart reopens the same guarded node, monetary state, original identities,
scheduled/history state and private signing history. Restoring the offline
owner uses its original saved recovery material, authenticated PNDR services and
verified native history in a clean environment. It does not copy the original
working wallet or a runner's claim openings. Missing protected data or
unverified history must refuse realization/redemption.

Before deliberate device loss, the controller stops its exact owned engine
through the maintained guarded lifecycle while retaining the same live node.
The stopped signer's highest exposed signing height S and local committed head
H must both remain below E. A queued earlier commit may advance H monotonically
up to S; fixed context, unchanged stopped signing state and equal state hashes
at equal heights remain required. This bounds native progress during the complete
inventory and inode-preserving device move without a timing margin or clock
change. Ordinary guarded restart follows a durable successful owner-loss record;
a failed boundary does not restart automatically. The distinct required full
interruption after E remains part of the journey.

The paused node observations are provisional. The final full signed native
replay must bind the observed post-move state hash at H to the signed header's
application hash at H+1 under the original context. No native RPC or checkpoint
is requested while its engine is stopped.

R1 protects the exact original public source graph under replay record v5 and
Joint export v3. Each selected H retains original blocks/commits 1..H and every
required transition-validator export, bound to the original context and evidence
root. Clean restore reconstructs the evidence pages with the existing verifier;
equivalent signed RPC contents are insufficient to replace original raw bytes.
Existing two-copy protection must cover the complete archive before selection.
See [the current source and size bounds](current-data-formats.md#protected-public-replay-sources).

The fresh isolated R1 fixture inventories complete protected dependencies before
each original kit export and before loss. Original admitted genesis, permit,
HistoryTrust and setup-input expectations are retained independently during
normal setup before the r kit exists. They are never inferred from imported kit
DATA or current RPC. Loss makes the entire original owner directory unavailable;
recovery receives only original saved materials, authenticated services and
permitted public initialization data. The original BLOCKED run is unchanged.

An interrupted R1 restoration can finish its already-published owner state only
under the saved FENCE's exact successor epoch and session, with the signed FENCE
and current PUBLISH in authenticated history. The maintained opener still checks
the selected head or exact retained WAL, replay, complete private state and fresh
provider currentness. The incomplete marker remains until discovery, import,
disk reopen and eligibility checks finish; resumption never creates another FENCE.
Imported receiving and change discovery capabilities remain the original kit's
bytes and are authenticated against their original service scopes before use.

Before the first kit export, I5 protects HistoryTrust v2 containing the original
genesis, compiled proof, policy and descriptor pins, plus the canonical original
local permit. Clean restore uses those protected independent pins. A v1 kit may
be inspected as retained evidence; missing current trust cannot be filled from
the current device or RPC response.

Same-key power changes retain every existing signing intent and obligation.
Incomplete prior-authority delivery remains held and is not emitted as a current
vote; cross-epoch completion of that unfinished delivery is not qualified here.

The native guard's operational STATUS accepts changing positive bounded powers
only for the original sole I5 consensus key. Selection requires the hash-bound
original genesis/profile and its completed mandatory PoP/BIND journal. Ordinary
NAM retains exact genesis power hashes and the existing signed catch-up checks.
STATUS supplies no financial authority: native finalization and signed replay
independently bind actual current/next validator hashes to authenticated staking
powers, and CEC receipts retain historical weighted quorum verification. Runtime
readiness separately requires the actual committed CEC height and app hash.

Redemption atomically consumes the actual exit lineage, debits its reserve,
appends the proof-bound ordinary native note and preserves any owner-controlled
carry. Required private outputs must be protected before financial release.
An onward ordinary payment must spend that exact redeemed note and independently
establish native inclusion, recipient import/spendability, change and exact fee
disposition. A released integer, manually imported opening or genesis-funded
replacement is insufficient evidence.

The maintained entry point is `python3 scripts/dpos-i5.py`. It owns one selected
root, `.local/CEC-DPoS/S04-I5/run-r3-01`, and coordinates maintained native, owner,
provider, replay and immutable-artifact interfaces. It does not implement a
second accountant, scheduler, writer, clock or wallet. Retained failures and
uncertain submissions stay attached to that original journey; a restart does
not grant another financial attempt. Functional acceptance and exact observed
height/time/accounting results belong in the single support summary. Production
activation and any successor slice require separate authority.

The current driver exposes `plan`, `preflight` and `run`. A run requires the
exact owner decision and reviewed source/runtime/worker gate, then durably
consumes one fixture allowance before creating identities or native state.
Coherent role sets pin the primary archive verifier from first enrollment.
Historical run-01, run-r1-01 and run-r2-01 retain their original artifacts, histories and
outcomes. The DPoS node readiness watchdog is 300 seconds; financial, service,
proof and consensus limits retain their existing contracts.

S05-P1 adds a separately pinned core-only fixed commission construction in
[the commission contract](dpos-commission.md). It does not broaden the retained
I5 permit or qualify a nonzero-commission native network. Current codecs require
fresh current-format test state; retained I5 stores and artifacts remain evidence.

The maintained claim relation and Q4096 arithmetic live in `cec-nam::dpos` and
the funded state machine in `cec-ledger::staking`. The historical experiment
reuses the promoted arithmetic; its retained I2/I3/I4 fixture models are not
imported by the native admission, owner or ledger paths.

A restored I5 claim owner retains its own original history cache. Claim Sync
retrieves only the requested missing suffix through the maintained runtime
history downloader and holds its cache lease through authenticated replay.
The requested height is never a finality assertion, and no controller cache
is copied into recovery. Rewind, failed retrieval and invalid replay refuse;
one absolute 1800-second invocation bound covers retrieval and selection.

Native archive retention uses the already declared capacity bound, including
archives above the inherited small reader ceiling. An exact unsealed I5 history
candidate remains quarantined as DATA until its unchanged durable wallet intent
is replayed and the ordinary publication completes. Its three-file prefix grants
no writer authority; full signed inventory, saved FENCE successor credentials,
fresh CURRENT and exact request bytes are required. Failed redemption Sync
retains the original proof, candidate and locks; only original Confirm can
record the redeemed note after exact pending-publication recovery.

For the retained R1 cold-node observation, one managed node may take up to
300 seconds to open its original ABCI socket while CPU/RSS/I/O counters are
recorded. The original 75-second startup failure remains retained. No engine
starts during observation; actual socket readiness precedes the unchanged frozen
Run.start guard and health checks. This explicit operational watchdog leaves
financial, service, proof and native-height limits unchanged.

Before quarantining an unsealed candidate, I5 startup may retain the exact
already signed settlement on B through the existing recovery API. It validates
the complete copy plan from fresh A and B reads before writing: A must match
the retained full certificate, and B must have that exact certificate or its
ordered four-record prefix. Fresh complete equality and unchanged CURRENT are
required afterward, before strict discovery. This creates no decision, grant,
publication or ledger effect; pending op32 remains read only.


S05-P2 generalizes that same maintained core accountant to authenticated pool maps
and effective authority vectors. It preserves E-before-reward pricing, original
exit results/maturity, P01 flooring and R01 immutable emitted powers. Its separate
P2 core profile is refused by native I5/ABCI/observer/node adapters; multipool native
handover and activation require a separately authorized successor. See
[dpos-commission.md](dpos-commission.md) for the approved allocation and current format.
