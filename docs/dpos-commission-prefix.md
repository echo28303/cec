# Commission SHARE prefixes and stable Reserve capture (S05-P7/P8)

P7 is a fixed-four loopback DEVELOPMENT profile. It materializes already-minted
commission SHARE units into their existing financial owner's private claim tree.
It does not add backing, issuance, share supply, operator attribution, voting
power, native notes or native payout. Native commission reserve claims, operator
withdrawals, weighted recovery and public/default admission remain disabled.

## Selection and exclusion

`State::commission_credit_through(pool, h)` reconstructs cumulative minted units
from the complete authenticated economic prefix through completed height `h`.
The current SHARE cursor `c` is the last consumed share cutoff, initially
`initial_height - 1`. Its claimed total must equal cumulative minted units at `c`.
The quote contains exactly `M(pool, h) - M(pool, c) > 0`, with `c < h` and no
future or missing prefix. It binds the pool, owner context, full prior economic
origins, cutoff block, authority, actual allocations and share metadata.

`CommissionSelection { predecessor: c, through_height: h }` is explicit public
proof data. The quote ID remains the statement entitlement; it commits the exact
selected amount and history. The financial `AuthorityClaim::Entitlement` instead
uses `H(domain, staking_binding, pool, SHARE, c)`. Different cutoffs, amounts,
proofs and output randomness from the same predecessor occupy one signing lane.
The verified candidate, payment-facts projection, guarded signing and H01 transfer
all use that lane. A quote alone neither consumes it nor advances the cursor.

Every existing share-credit action requires this selector, including the
core-only post-reward terminal action. There is no legacy share fallback with an
independent quote-ID lane. Reserve credits retain their separate core-only
economic lifecycle and cannot satisfy share metadata or share selection.

## Live application and persistence

At actual inclusion `k`, the common accountant checks the authenticated current
cursor, exact selected prefix, owner proof, context, accepted anchors and consumed
state. It atomically advances the existing credit lineage and installs the
proof-bound private claim. Inclusion records `k`; the selected cutoff remains
`h`. Outstanding minted units after `h` stay with the same owner. A second claim
uses the advanced predecessor and covers only a later disjoint prefix.

Proposal checking folds selected shares at the prospective inclusion height in
an incomplete, transient clone. It checks sequential source consumption and
capacity without inventing a native block, reward, timestamp or authority event.
Authority lookup still uses retained native records and already emitted updates.
This clone cannot be encoded, staged or activated; finalized application starts
independently from the committed state and authenticates the real native input.

Reward-only progress and authority changes do not change the claim checkpoint.
Existing claim-state/root checks remain in place; this does not promise survival
through arbitrary concurrent claim-tree mutation. Consumption and uncertainty
remain distinct: missing replies cannot release a reservation or replace a plan.

The post-reward core action uses `commission_credit_after_reward` in its exact
containing block. Only that construction omits the containing block hash to avoid
a proof/hash cycle. Completed historical selection includes its cutoff block and
cannot borrow the terminal exception. P7 native admission uses completed-prefix
`Adopt`, not this terminal action.

The statement codec is `DPCS` version 3, with bounded, action-specific SHARE and
Reserve selection trailers. The 1105-byte maximum is unchanged. All selector
fields are public proof inputs. Old formats fail closed; no retained fixture is
migrated or reinterpreted. Optional claims preserve prepaid terminal rights for
every pool and the unchanged finite domain. Staking uses `CECSTK` version 5.

## Original owner and local authority

The exact P7 permit binds the new private root, one original owner O, all four
validator mappings, immutable worker roles and distinct OPEN/SEAL ABIs. Older
I5/P3/P5/P6 or general NAM permits do not select it. The generic client, peer,
cached verifier, ABCI and common evaluator admit only a zero-fee, zero-payout
commission SHARE adoption. Nonfinancial history and H01 controls remain usable;
validator-admin controls cannot create an owner proof or submit a claim.

The maintained owner `commission` command takes only a pool and cutoff. It derives
the quote from its independently verified history and uses the wallet's actual
financial key. `prove`, `check`, `submit` and `confirm` reuse the retained plan and
candidate. Ordinary joint publication protects the complete private opening,
plan, candidate and public/private recovery dependencies through the existing
two-copy path before release. Submit rechecks current protection and authority.
Original setup declares O's own receive-key route so the existing key-protection
checks cover that dependency; this creates no recipient payment protocol.
Confirmation uses signed inclusion. Status and original-store reopening verify
the exact on-chain commitment and private owner; repeated confirmation adds no
credit. Original reopening does not qualify device-loss restoration.

`scripts/dpos-p7.py` and `cec-wallet dpos-p7-journey` compose one fresh synthetic
journey. C1 is prepared/protected before a prospectively selected epoch boundary,
retained unchanged through real rewards and all-four H01, and submitted afterward.
C2 follows normal reopening of the same owner. Four independent signed F/F+1
replays and the owner's view establish lineage and all-pool conservation. The
support report records actual execution, attempts, heights and remaining gates.
An exact P7 node-correction selection can appoint reviewed immutable node and
launcher artifacts for the stopped original fixture. It preserves the original
manifest, generator, native roles, owner command and signing history. A durable
receipt resumes through the existing backlog relay without another owner Submit.

## P8 core Reserve request and result

S05-C01 authorizes the distinct `cec-network-dpos-s05-p8-core-v1` fixed-four
DEVELOPMENT descriptor and `staking::reserve_core_profile()`. It has no native
startup permit. Earlier core and native profiles refuse the new actions and
Reserve selector; P7 remains SHARE-only, P6 Transfer-only and P3 reward-only.
Native Reserve delivery, protection, device-loss recovery, operator withdrawal,
weighted recovery and public activation require separate work and authority.

`Witness::reserve_capture` proves possession of the authenticated pool financial
owner's secret. `CaptureReserve` fixes ALL_CURRENT_AT_EXECUTION; its
`ReserveSelection { pool, predecessor }` and complete NAM/staking context are
proof-bound. It has no claim output, selected amount, predicted completion
height, beneficiary or future result hash. Administrator and consensus keys do
not substitute for the financial owner. An earlier display remains an estimate.

After due effective exits and at the request's canonical operation position,
before the containing block's reward, capture moves the entire actual live
reserve `q` into existing held accounting. It records the real block, timestamp,
source, owner statement and economic origin prefix. Backing, shares, eligible
self-bond, issuance and payouts do not change. Later normal rewards see the
remaining live reserve, initially zero; the frozen held amount never compounds.
Rate carry remains with the normal accountant and is not captured.

Positive results occupy one pending slot per pool. An optional capture refuses
while that slot is occupied; rewards, SHARE claims and authority progression
continue. EMPTY records consume the source once, add no held asset or claim and
occupy no positive slot. Exact retries resolve to the original committed result,
including EMPTY after subsequent rewards. Missing replies neither release a
financial reservation nor authorize replacement.

Every live Reserve consumer, including direct and exact post-reward terminal
claims, binds the same `ReserveSelection` predecessor and maps to one
`AuthorityClaim::Entitlement` source. Only committed consumption advances it;
rewards, quotes and proof construction do not. Realization uses the frozen
result's identity as its separate once-only source. Different output randomness
cannot realize it twice or consume later live reserve.

`Witness::reserve_realization` proves the same owner and binds the exact positive
result as the claim origin, amount, pool and BondedReserve metadata. It changes
pending ownership into a private nonspendable claim without crediting held value
again. Realization does not start unbonding, clear liability, add eligible
self-bond or produce a native note. Earlier economic provenance remains attached;
the later realization height does not reprice the result or restart its history.

The existing accountant, claim tree, consumed namespace, canonical pages,
Stage/Activate writer, signing journal and H01 carry these effects. There is no
second reserve ledger or per-reward private note. Proposal interfaces fold source
consumption and capacity only in a transient, nonencodable clone; they do not
fabricate a finalized result, engine hash, timestamp or reward. Historical results
bind their real inclusion hash; only the existing exact post-reward terminal
construction retains its limited containing-block hash-cycle exception.

Admission preserves the finite 4096-claim/block and eight-handover DEVELOPMENT
domains. Every capture, including EMPTY, consumes bounded history capacity;
positive capture also prepays its eventual claim append and retained claim slot.
The P8 descriptor reserves three terminal operations per pool: final SHARE, final
live Reserve and one earlier result realization. Shared candidate/framing, bytes,
proof work, state/pages and guarded journal limits remain in force; global quotas
are unchanged. No new deferred capture is admitted in the last block. An earlier
result may realize before rewards while final live credits materialize in their
established post-reward phase in that same block.

P8 additionally bounds its fixed K12 owner-association candidates to 16 KiB.
Every later optional signing admission preserves twelve local and forty-eight
global candidate/dependency envelopes, including three weighted certificates and
framing per candidate. The global count covers four signer-specific variants.
This preserves the existing 64/256 candidate and 512 KiB/2 MiB dependency caps;
the unchanged guarded-journal credit covers durable completion. Verified result
realization and final current-source credits consume their prepaid room. They
retain all readiness, certificate and conflict checks, and may complete after
the eighth handover without opening another transition or admitting new optional
work. The core completion API requires caller-authenticated completion; the
guarded writer derives that classification from the checked owner operation and
the current accountant. A public caller flag does not authorize capture or money.

The exact S06 native profile keeps these twelve local and forty-eight global
terminal envelopes and adds every accepted entry, move and exit dependency.
Its S06v2 mixed-state budget is 1 MiB per signer and 4 MiB globally, with
6.5 MiB reports and corresponding manifest, completion and journal reservations.
The replacement S06v2 identity selects eighteen handovers; earlier profiles keep
eight and retain their 512 KiB/2 MiB dependency and 4 MiB report limits. Money,
fees, maturity and candidate counts remain unchanged. Financial readiness remains
separate from native consensus progress. See [financial capacity](dpos-financial-handover.md#finite-capacity-and-versions).


## P9 original-owner native join

The separate `cec-network-dpos-s05-p9-local-v1` descriptor and exact P9 local
permit connect the P8 accountant to one original financial owner and four
loopback native validators. The permit binds the fresh root, complete monetary
context, validator mappings and immutable owner/provider workers. It admits only
zero-fee, zero-payout CaptureReserve and RealizeReserve. P3/P6/P7 retain their own
action restrictions; P8 remains a core profile. Default/public admission and
weighted recovery stay disabled.

The owner supplies only `capture_reserve(pool)`, derives the authenticated current
predecessor, and retains its genuine proof, exact candidate and financial source
lock in the sole encrypted wallet. The displayed reserve is nonbinding. Capture
has zero claim outputs and creates no placeholder opening. Its complete private
request state and original native history use the existing current publication
and two-copy archive checks before release. Additional ordinary reward blocks do
not invalidate that source merely because its live reserve changes.

Confirmation independently authenticates the exact candidate inclusion and the
accountant's immutable result, including source, owner statement, pool,
predecessor, real containing block/time, economic origin and amount. EMPTY consumes
the source with no claim. A positive result is retained and protected in the
original wallet, then survives normal published reopening and later rewards.
`realize_reserve(result)` derives one new genuine owner proof and private opening
from that frozen result. Its full state is protected before release. Confirmation
adds exactly one BondedReserve claim inside the existing held balance; repeated
confirmation is idempotent. The original result and raw history remain retained.

The P9 local owner path bounds its explicitly authorized fixture to three capture
commands and one realization; a learned positive result forbids another capture.
UNKNOWN retains the exact candidate and locks. This is bounded local test scope,
not a general automatic retry policy. Before optional capture release the real
original services check signed current grant usage, funding/horizon and room for
32 further publications. The existing encrypted archive additionally preserves
64 generations, 32,768 objects and 32MiB of remaining history within unchanged
quotas. Required realization has reserved plan space. Native admission retains
P8's 16KiB candidate and all-pool completion envelopes.

The thin P9 driver shares P7's original setup, owner commands, process ownership,
H01 transport and history collection. It prospectively accounts for all three
possible capture commands plus realization, result protection, confirmations and
normal reopen work. Native funding uses the maintained allocator and commission
arithmetic. Final four signed F/F+1 replays, original-owner state and signed
pre/post-capture boundaries establish exact q and all-pool conservation. Actual
stopped tip and signing highwater are reported separately. This path establishes
original-state protection/reopening; device loss, clean-device recovery,
operator cash-out, full-lifetime native closure and public activation remain
separate gates.

### S05-P10: earlier-kit pending Reserve recovery

The distinct `cec-network-dpos-s05-p10-local-v1` development permit binds the
original financial owner, four complete native mappings, immutable worker roles,
original provider pair and a separate prospective clean restore destination.
Earlier permits cannot authorize this path. Monetary admission still allows only
zero-fee/no-payout CaptureReserve and RealizeReserve; public admission, provider
replacement, validator-key recovery and weighted financial recovery remain closed.

The original software kit and public recovery card are saved and independently
checked before capture preparation. A positive signed result and its complete
pending source/plan/candidate/private state are protected by both original archive
copies before loss. The original wallet, keyring, backend and private history are
inaccessible to clean restoration. No realization opening or proof exists yet.

Restoration selects its native context and exact helper/worker identities from
the original kit, discovers the current provider archive independently and imports
its complete exact original raw-history prefix. It verifies that prefix before
fetching a newer authenticated public suffix; equivalent later RPC presentations
cannot replace archived bytes. A zero ordinary-note balance is valid: completion
also audits retained DPoS ownership, source consumption and pending results against
the authenticated native ledger.

The restored cache can contain complete, unselected suffix DATA from an earlier
download. P10 retains those exact block/certificate bytes when a fresh response
has the identical block, even if its later commit certificate has different signatures.
Partial or unsafe pairs and changed blocks refuse. The observed service tip must
cover the retained suffix; native replay still starts at the actual selected head
and authenticates every retained or new block before wallet advancement.

This P10 path requires the pinned owner to have no genesis liquid allocation,
an unchanged ordinary-note tree, exactly one positive retained Reserve result and
empty ordinary note, delivery, send, intent and swap state. Orphan rows refuse as
well as nonzero counters. Native inclusion-position rows also cover C01 operations;
each retained row must match its authenticated native candidate and exact position,
with zero ordinary outputs, nullifiers and fees. They cannot authorize a note.
The profile already forbids ordinary transfers and
native payouts, so this checked case omits ordinary incoming-payment discovery.
Original-pair grant/currentness checks, complete archive and native DPoS audits,
route registration and FENCE remain required. General received-note recovery is
outside this path.

The original pair accepts factor rebinding only from authenticated kit-imported
material and establishes successor writer authority through its maintained FENCE.
A P10-only interruption boundary can stop after the durable FENCE/context while
the incomplete guard remains. An interrupted archive import may also resume into
a fixed absent public cache after fresh original-kit and provider authentication;
its prior pages and private state remain retained. Resume uses that same destination, generation,
session and FENCE; it cannot repeat takeover or reset partial state. FENCE changes
PNDR publication authority and does not revoke a chain spending or validator key.
A published successor restart verifies the original pair, complete signed FENCE
ancestry and both retained successor grants before installing those already issued
credentials in memory. Missing provenance refuses; no new FENCE or credential mint
is inferred from local phase files.

Only the recovered owner may then derive the first genuine realization proof and
private BondedReserve opening for that same frozen positive result. Complete
successor protection precedes release. Once-only native inclusion and normal
successor reopen preserve q inside held accounting, with no new issuance,
self-bond, payout, fee, burn or spendable note. Four signed F/F+1 replays and owner
state establish the final accounting; actual H01 transitions and stopped tips are
reported separately. This bounded unavailable-device case does not establish
cash-out, provider loss/replacement, arbitrary offline recovery, full S05 or
mainnet qualification.

### S05-P11: recover an existing commission SHARE opening

The separate `cec-network-dpos-s05-p11-local-v1` descriptor and exact P11 local
permit reuse P7 completed-prefix SHARE adoption and P10 original-kit, history,
same-pair FENCE and successor publication. The permit binds one financial owner,
four full native mappings, immutable worker roles and the exact original and
prospective restored namespaces. Its chain action set is zero-fee, zero-payout
commission SHARE Adopt. Reserve operations and ordinary-money actions remain
closed. No economic, weighted-recovery or public-admission policy changes.

The original kit and independently retained public card precede C1 preparation.
After its genuine proof, protected release, authenticated inclusion and
confirmation, both original archives must contain the complete C1 opening,
plan/candidate/source lock, consumed prefix and exact post-confirm native history.
The kit is recovery authority; it is neither renewed nor treated as a snapshot of
later claims. Device loss hides the original wallet, keyring, backend and private
history. Restore receives no claim selector, amount, latest root or controller
history. It imports authenticated provider archives and the original public trust,
verifies exact raw history and discovers the original C1 rather than generating a
replacement opening.

The SHARE recovery audit joins the complete private inventory to native inclusion,
claim membership, unspentness and per-pool commission credit/cursor. It recomputes
the opening commitment and owner-derived nullifier, verifies owner, pool, units,
metadata, origin and source, and rejects missing, changed or orphaned rows. The
transfer-free guard still checks no liquid genesis allocation to the financial
owner, unchanged ordinary-note root/count and empty ordinary-money domains.
Native inclusion-position rows are verified zero-ordinary-output records; their
private staking claim is not an ordinary native note. Ordinary archive publication
also permits an authenticated pending next SHARE plan, while completed restore
requires the supported confirmed C1 (or confirmed C1/C2 after continuation).

Only after the recovered C1 and cursor h1 pass that audit may the restored owner
select a completed h2 > h1. C2 contains exactly M(h2)-M(h1), retains the normal
common financial source exclusion, and uses protected owner release. Reconfirmation
and a consumed retry cannot duplicate a claim. A normal successor reopen retains
both openings. Their units remain fixed while their asset value follows current
authenticated backing and supply; restoration or materialization creates no new
backing, issuance, self-bond, voting power, fee, payout or spendable note.

The bounded local journey is `scripts/dpos-p11.py`; it composes the existing P7
accountant and P10 recovery/loss boundary rather than maintaining another wallet or
ledger. Frozen-worker preflight covers exact namespaces/ABIs, original publication,
genuine same-pair FENCE, successor publication and cold provider reopening under
the original signed grants. Four native histories independently authenticate the
common F with F+1. Actual epoch transitions require the unchanged H01 process;
the journey does not deliberately wait for another epoch. This scope does not
qualify redemption, provider replacement, validator recovery, arbitrary mixed
staking-state restoration or mainnet availability.

## P12 mixed commission inventory (maintained core/archive only)

`cec-wallet`'s `pndr_recovery::audit_commission_inventory` joins the existing
private owner audit to the selected common public state. Its private typed domain
comes from the original descriptor: P11 SHARE, P10 Reserve, or the source-bound
P8 core descriptor with network admission disabled. Archive rows cannot select a
broader policy. The audit returns ownership DATA, never a replay token, provider
FENCE authorization, recovery completion or a writable wallet. Existing P10/P11
wrappers retain their original permit, selected-context and ordinary-state gates;
P11 still allows at most two SHARE plans, no Reserve results and only its
original single-owner global claim shape. Live Reserve
commands retain their single-realization limit; the core store instead excludes
reuse by the exact frozen-result source lock, allowing distinct R1 and R2.

The supported complete inventory consists of confirmed commission SHARE claims,
confirmed positive pending CaptureReserve results, confirmed realized
BondedReserve claims and confirmed EMPTY capture history. All are bonded and
nonspendable. Every retained plan, candidate, status, source lock, result and claim
must have its exact dependency; orphan and duplicate aliases fail closed. The
shared audit checks owner/context, genuine retained candidate proofs, exact public
inclusions, output openings, owner nullifiers, metadata/exposures, consumed sources,
Reserve predecessors and contiguous SHARE cutoffs. It traverses the complete
bounded private indexes, retaining the existing plan, capture and archive limits.

Public operation coverage and private ownership coverage are different counts.
A CaptureReserve has no claim output. A foreign owner's valid public claim needs
no opening in this wallet. Conversely, every materialized credit and frozen result
belonging to this owner requires its complete private representation, so an
internally consistent stale subset fails. Missing credits cannot be repaired by
taking the greatest locally retained cutoff. Outstanding unmaterialized SHARE
units require no invented opening. The unchanged ordinary-note tree, empty
ordinary/swap domains and absence of a liquid genesis allocation to this owner
remain necessary for this transfer-free contract.

SHARE quantities are ownership units; current NAV is derived from backing and
supply. Reserve quantities are fixed asset quanta. A positive capture is already
in `held`; realization replaces its pending representation with BondedReserve,
without increasing `held`. In the supported no-exit history:

- `backing + live_reserve + held + paid = initial + funded` (asset quanta);
- `held = pending_positive_reserve + materialized_reserve` (a decomposition);
- `materialized_share_units + outstanding_share_units = cumulative_minted_units`.

S06-P5's [closed-core SelfBond withdrawal join](dpos-delegation-exit.md#operator-initial-and-materialized-commission-share-exits-s06-p5)
extends this inventory to consumed initial/commission share ancestry, effective
operator exits, held exit claims, ordinary payouts and spends. `materialized_share_units`
is cumulative claimed-prefix issuance even when descendants have exited; it is
not current bonded units. Prefix identities and claimed totals never decrease or
become reissuable. Current operator units equal initial units plus cumulative
minted commission minus effective operator share exits. Outstanding units remain
minted minus claimed, and the full asset conservation equation above still holds.
Held additionally includes unpaid exit assets/carries. Existing P7/P11 live action
sets and recovery guards are unchanged; BondedReserve withdrawal remains gated.

Rate carry is arithmetic state, not another asset. Import and audit create no
backing, supply, power, fee, payout, burn or ordinary note and clear no liability.
Normal archive retention preserves uncertain and included-but-unconfirmed plans
with their exact candidates and locks. `InventoryCompletion::Complete` classifies
those states as `RecoveryGuarded`; `HistoryBoundJointRecovery::into_authorized`
requires this check before activating publication authority. Absence of a reply
is no cancellation authority.

The P12 joined test uses fresh authenticated genesis, real proofs/signatures,
common reward accounting, guarded writers and encrypted archive import/reopen.
Its public block/time/evidence inputs are `COMPONENT_PUBLIC_INPUTS`. A private
`cfg(test)` view reads the executed ledger/pages without manufacturing native
verification authority. Its DATA storage adapters grant no production writer
permission. Mixed native recovery, service availability, device-loss restoration,
weighted recovery and public/default activation remain disabled and `NOT_RUN`.
Their revisit trigger is a separately authorized broader wallet/testnet
integration, not an automatic successor S05 campaign. The separately scoped [S06-P1 delegation join](dpos-delegation-exit.md) extends
only the closed core inventory to consumed ancestry and delegation exits. It
does not enlarge any live commission recovery permit.
