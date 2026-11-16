# G1 reward-history sufficiency

2026-11-15 UTC. Test-only construction study under `CEC-DPoS-B10-P7-G1-v0.1.0`.
Entry source `b70d3e40bce7c62bca074bed51471baea111d07c` and support
`12205e05370f332c0d5ef783697c3beb3a346808` are compatible merge descendants of
the packet baselines, with identical respective trees. These actual mains remain
protected. No used context, custody, proof profile or executable is rebound.

## Exact contract

Let S be an unchanged production staking state with authenticated construction,
completed native coordinates and valid pool accounting. Queries include Shares
at **any** supported completed cutoff strictly after the last materialized Shares
cutoff, Reserve at the current completed cutoff, and the distinct after-reward
phase. Supported historical queries do not require an owner to have pinned them
earlier or remained online. After materialization, cutoffs at/before its predecessor
conflict; a zero credit is unauthorized. This is not an unlimited-height claim:
the concrete counterexample must occur inside the unchanged fixture's domain.

Observations O include refusal class; units; complete credit metadata/identity;
from/through/applied height and phase; predecessor; statement acceptance; and the
later origin/exposure partition, effective E, liability and original clocks.
Pool/registry/authority/evidence/fee/claim state outside the reward projection stays
an explicit unchanged dependency. It is not a replacement history oracle for Q.

The intended obligations are `Q(Step(S,i)) = StepQ(Q(S),i)` and
`O(S,q) = OQ(Q(S),q)`. A small test cannot prove either universally. A single
supported query answered differently disproves the claimed domain.

`minted_through` checks a complete initial..cut range and sums minted shares.
`credit_at` compares the last materialized cutoff and claimed totals before
computing a new credit. `credit_identity` hashes the original binding, pool, kind,
range, units, phase, Reserve predecessor and **serialized block/allocation prefix**.
Even a Shares range beginning after a materialization commits earlier blocks.
`after_reward` omits only the containing block hash to avoid a self-reference;
earlier block hashes remain committed. `statement_credit` recomputes this exact
identity and selection; matching an amount does not authorize a statement.

## Candidate and available information

The leading candidate is a current reward/accounting summary with a bounded set
of explicitly pinned credit objects. StepQ receives current authenticated reducer
outputs and updates its scalars; it may retain only selected pins, not an implicit
copy of S. Pin verification at creation is a test construction assumption, not a
new production trust root. Missing history is reported explicitly rather than
calling the reference state, wallet, archive or witness service.

The reference S is present only as the differential test oracle and is not counted
as deployed Q. If it is needed to answer a query after projection, its full data
must instead be charged to the proposed replacement. A digest of unavailable bytes
does not make those bytes retrievable.

The executable Q covers one unchanged pool. Its scalar encoding is 188 bytes,
conservatively reserved as 256; it allows two pins with four origin rows each.
A pin reserves `391 + 4 + 4*(4+149) = 1007` bytes, including full bounded
credit metadata and every stored origin byte. Total encoding is checked against
`256 + 4 + 2*1007 = 2274` bytes. No archive or reference-state pointer is retained. Complete
pins need their current predecessor/phase guards; caching a previously valid
credit does not keep it valid after materialization. This is an encoded-data
claim, not allocator or physical-backend space. It fails as a whole replacement
if a valid unselected cutoff needs unretained data.

The direct information repair is to retain prefix dependencies for every
supported future cutoff. The current per-pool `credit_identity` origin encoding
uses at most 149 bytes per block (97 when no allocation), with an after-reward
omission of 32 bytes only at its final block. A dense exact dependency layer thus
has an explicit `O(P*H)` term, not a bound independent of elapsed H. Keeping a
separate full prefix for each cutoff would duplicate it quadratically; sharing
the exact records avoids duplication but not linear growth. Storing only final
digests cannot reconstruct arbitrary prefix bytes under the current digest API.
No hash-domain, old entitlement meaning or advance-pin requirement is changed.

## First downstream dependencies

The unchanged accountant recomputes `statement_credit`, checks financial owner and
exact output metadata, then materializes the credit and consumes its identity.
Shares becomes Active, Reserve becomes BondedReserve/held value; neither is an
ordinary-note payout. Reserve capture additionally commits the original prefix
and ordered previous Reserve generations/IDs through `reserve_origin`.

Even an exact cached materialized Shares credit is insufficient for later monetary
execution. `monetary_state::economic_portions` walks its from..through allocations,
skips zero minted rows, derives a per-height `commission_origin`, and exact-splits
the exposure basis across those origins. The sum must match the exposure or fail.
Those origin/amount/lineage dependencies must remain available. Liability events,
effective E and original maturity clocks remain external required state; this
study does not compact them or prove a different representation equivalent.

## Conservative latent-right accounting

For the native PR01 accrual path, define independently bounded parameters:

- m: selected pool count; S: remaining positive-subsidy blocks (at most 200 million).
- F: **all** future positive-fee blocks, including completion fees; U: already
  retained unmaterialized positive-minted pool origins; V: pools with live Reserve.
- A: other admitted branch/valuation/control operations; E: liability/evidence
  events and their supported descendants; Z: zero-amount captures/generation changes.

Under PR01's explicit zero-gross/no-issuance rule, future Shares materializations
consume disjoint cutoff intervals containing a positive minted origin, giving
`M_shares <= U + m*(S+F)` for that restricted source domain. Positive Reserve
captures and legacy Reserve credits jointly consume live Reserve to zero, giving
`M_reserve_positive <= V + m*(S+F)` when all other refills are excluded or charged
separately to A/E. These are event-source bounds, not an unexplained count of
positive atoms. They must not be generalized to arbitrary generic accrue/price
changes. If A/E can introduce additional sources, include those explicitly.

F cannot be derived circularly from claims funded by the very fees creating new
commission rights. Zero-payout actions may still pay fees. Subsidy exhaustion
does not exhaust those effects. Zero CaptureReserve can advance a predecessor and
retain a result without a positive claim; Z requires its own finite operation
slots. No bound on positive issued atoms bounds Z or arbitrary Split/Move cycles.

A prospective work envelope can use structural path costs k_s/k_r for each new
Shares/Reserve materialization plus costs for A/E/Z and existing requests/carries.
These costs must include materialization, Request, actual effective observation,
maturity/liability wait, realization and Redeem, with all permitted descendant
branches. For the selected full-exit Shares and captured-Reserve routes, a
conservative allowance is seven actions each: materialization/capture, an extra
history attachment or Reserve realization, Request, exit realization, Settle,
Redeem and amortized carry Merge. This bound excludes legacy direct BondedReserve
credits outside the captured withdrawal lane. With existing lots Cs/Cr, C existing
carries and separately priced A/E descendants, one conditional interface is
`W <= 7*(Cs+U+m*(S+F)) + 7*(Cr+V+m*(S+F)) + (1+2*k)*A + k_e*E + Z + C`.
Here k/k_e bound the explicitly admitted nonreward paths; these are not proved
for all families by this study. They are not new numerical protocol constants
selected here. Each
positive automatic source transfers reserved future work into live debt; an
economic block need not strictly decrease the live component. Exact retry adds
no source or allocation. Waiting alone changes neither rights nor economic clocks.

Rounding remains owned. Mature carries are below Q; a compatible Merge reduces
two carries to at most one even with zero payout, so a fixed collection permits
at most C-1 such merges. An isolated sub-atom carry can remain without a compatible
later carry: bounded logical work is not a guarantee that every quantum becomes
an ordinary atom. Deleting that residue, forcing an exit, cutting rewards or adding
a claim fee is not an allowed repair. This conditional reward-slice accounting
does not establish the whole ten-family completion graph or reserved physical space.

## Result and scope

**CONSTRUCTION_BLOCKED:** a concrete equal-Q discriminator rejects this candidate.
Two four-block histories from the same independently validated fixture genesis
differ only in synthetic block hash 2. Both retain the same cutoff-1 pin and have
identical encoded Q, current amounts, carry, binding and head. Their production
cutoff-2 credit units agree but exact entitlement IDs differ. A statement made for
the first is accepted by its `statement_credit` and refused with Authorization
by the second. No function of that Q can reproduce both observations. This is
a lost-information result, not merely an absent cache method.

The other four-block trace pins cutoffs 1/2, retains all three charged origin rows,
and delays the owner until head 4. Production accepts cutoff 3, whose row is absent
from Q; the candidate reports MissingDependency. Cached oldest/later credits match
exact metadata/identity bytes. A materialization seam exercises the production
credit-cache routine as DATA, updates the candidate predecessor, and checks exact
rewind/conflict refusals; it is not a proof-accepted ownership transition. Zero-funded
block 4 preserves the amount but changes the prefix identity. This last coordinate
is constructed funding DATA, not a claim of subsidy exhaustion from this genesis.
The equal-Q counterexample uses positive funding throughout and does not depend
on that boundary construction. Three directed traces use 12 reducer steps total.

These histories are reached through the ordinary component block reducers and
encode as valid State; block identities and timestamps are synthetic. No native
signature, full statement proof verification or live-chain reachability is claimed.
Reserve, zero-rate, pending-control and liability cases were inspected as contract
dependencies; they are not advertised as differential-tested extensions. The Shares
subdomain failure already rejects the whole proposed reward replacement, so no
refinement or larger trace search is needed. The smallest next requirement is
available exact prefix/origin dependencies for every supported cutoff, with their
linear retention charged, or a separately approved identity/query representation
amendment. Neither is adopted here.

Two new directed tests PASS (three traces, 12 reducer steps); compilation took
12.24s and the bounded invocation 15.53s including cleanup. The 600-second absolute
budget reserved 60 seconds for cleanup; no force was needed and the group is empty.
The executed frozen Rust 1.98.1 release test binary SHA-256 is
`cf924dd39a77f5e341a2c6c8048da8f7a4872a649c8944d40d6a7f9ab73c0bc0`.
It was compiled from the entry revision plus the retained test/module delta, with
`pndr-local-network-candidate`, 16 Cargo jobs and two proof threads; no fault
features were selected. The post-run source correction changes only a pin-budget
comment, not the executed model. Scoped formatting/link/diff checks and one bounded
independent read-only review pass. The reviewed pin1/2 row count is three; the
review correction and the executed source snapshot are retained privately. Existing four feasibility tests are reused
only at their recorded scopes; no old primary is reopened and no financial run,
live native history, new proof campaign, prefix deletion or other gate is selected.

P7 remains PARTIAL; successor implementation/run NO-GO; 1 backend + 4 testnet
outcomes remain. Gate 2 and Gate 3, D04, final D05 and D07 remain open. Stop after
this reward subconstruction and topic publication, before production or P8.
