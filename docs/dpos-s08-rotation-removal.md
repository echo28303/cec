# S08-P4: one rotation followed by same-pool emergency removal

This closed construction composes one original-operator routine rotation,
sequence1, with one same-pool emergency removal, sequence2. It extends the
[rotation](dpos-s08-rotation.md) and [removal](dpos-s08-emergency-removal.md)
mechanics within a fresh instance. Original registration, operator authority,
economic ownership and all four CEC financial keys/slots remain immutable.

## Authentication and canonical order

Rotation retains its original administrator signature and genuine successor PoP.
`RemoveAfterRotation` is a distinct canonical 337-byte `CECRRM01` control, action
three, sequence two, with separate signature/request identity domains. It binds
network, genesis artifact, descriptor configuration, proof and semantic/state
context, stable pool, expected current consensus key and client request identity.
The immutable original operator verifies the signature. The mutable common fold
checks fresh current-key eligibility at canonical acceptance; neither a synthetic
registration nor pre-block key equality supplies authority.

The predecessor must already be accepted for the same pool/context and precede
removal in canonical operation order. There are at most two receipts and five
retained native keys, including a reserved successor that never activates. Missing
or reversed predecessor, another pool, repeated rotation, gaps, conflicts and a
third administrative action refuse. P1/P2/P3 contracts remain separately gated.

Exact retries of either accepted receipt retain their original bytes, acceptance
height/order, emission and actual effectiveness even after the other action,
key change, exclusion or tombstone. Parsing, canonical bytes, full context,
original operator authentication and rotation PoP remain mandatory. Only fresh
eligibility gates are skipped. Neither receipt erases the other.

## Promises and actual authority

| Removal window | Result |
| --- | --- |
| Before first routine rotation emission | Accepted rotation/reserved key remain; disabled pool prevents emission without invented H/E or later restart. |
| Same routine H, after canonical rotation acceptance | Compose one H+2 vector excluding the pool; no successor emission/effectiveness. |
| H5 already promised E7, removal R6/E8 | Preserve exact E7 vector and economic promise; successor actually serves H7 and pool is absent H8. |
| After actual rotation E | Fresh removal must name the successor. A correctly signed unaccepted bootstrap-key request is stale. |

Nonroutine removal starts from the latest promised vector and emits exclusion at
R+2. R+1 and prior PR01-H promises remain exact. Routine composition runs once.
Each authenticated snapshot authorizes at most one key for a stable pool.
Rotation effectiveness requires its successor in the intended authenticated E
snapshot; removal effectiveness requires its matching R+2 exclusion snapshot.
Elapsed height, unrelated later history or arbitrary absence cannot establish E.
A briefly effective successor remains recorded after removal.

Previous/current/next keyed sets retain LastCommit's one-height lag at both
boundaries. Strict signatures, weighted quorum and current/next hashes remain;
the Rust evaluator independently compares exact scheduler-derived sets. The
bounded observer also permits legitimate later security subsets without opening
two-member financial operation.

## Economics, liability and financial continuity

Controls create no serious event, tombstone, penalty, Treasury collection, forced
exit or exit-clock reset. Original owner claims, units/shares, self-bond,
commission, reward/carry, debt, source exposure, spent facts, reservations and
uncertainty keep their existing rules. Removal closes fresh entry/move-target
admission at its canonical operation position. Earlier admitted records, including
earlier same-block rights, retain their original reconstruction and settlement
rules. Existing independent owner exits remain available under their own clocks.

Evidence finalized after removal can assess a pre-rotation offense signed by a
key actually authorized at its historical attribution height. A post-exclusion
signature alone does not establish an authorized-height offense. Stable-pool
liability and the lifetime one-event rule survive both controls. Nominal equals
collection plus debt; locked Treasury collection equals paid plus held penalty
outflows. Genuine later evidence remains authoritative even if two members remain.

Stable pools map through immutable original registration to original financial
slots. Successor key bytes and native sort order never select financial identity.
All four slots remain after removal; count positive powers for active membership.
The first actual handover needs four old reports and four target ACKs. The second
needs four old reports, including the removed native member's, and three target
ACKs. Missing participation keeps readiness closed. Native progress cannot replace
an unfinished earlier cut/root/projection; existing predecessor completion rules
must finish it before another seal/financial continuation.

The joined fixture carries one original candidate/proof/reservation and original
certificate across both verified completions. Authority-bound continuations use
the existing chain and exact stored-signature retries. Inclusion and fee occur
once. No capacity limit, deadline or financial quorum changes to make it fit.

## Closed formats and verification

| Binding | Value |
| --- | --- |
| Descriptor | `cec-network-dpos-s08-rotation-removal-core-v1` |
| Semantic profile | `f9fccc8600a9d6c7cf08527e833b385c4eaaca3e4fcdc178265473cd4ff9c4db` |
| State format | `CECSTK\x16\x00`; crossed formats refuse without migration |
| Matched helper lock | [abci-observer-s08-rotation-removal-lock.json](../artifacts/abci-observer-s08-rotation-removal-lock.json) |
| Observer capability | `cec-dpos-s08-rotation-v1`, strict keyed lane |
| Semantic bundle | Five-block epochs, funded entry, M01, PR01-H, genuine evidence, applicable terminal handling and stable original financial slots |

Common checked dispatch, memory/pages, guarded Stage/Activate and independent
codec reconstruction retain both receipts and operation order. Only matching
canonical control/context/profile and committed receipt can skip financial receipt
indexing; authenticated checkpoint records retain raw controls. No generic
lifecycle framework, nonce registry or redundant predecessor-hash field is added.
The matched loader remains closed to live inspection, protected ordinary-wallet
prefix loading and generic client-trust admission. Existing custody/component
routing remains intact.

Five focused groups cover genuine authority/refusals, DATA composition and
reconstruction, one joined genuine history with both financial cuts, an unfinished
cut component check, and one same-writer Stage/reopen at the second control plus
public-only F/F+1 authentication. Public replay compares exact saved F staking
bytes/hash in full/paged state, separately verifies F+1 post-state, and refuses
missing authority references and altered controls. Ordinary reopen proves this
selected boundary, not physical power loss or operational signer recovery.
Actual results, artifacts, capacity, accounting and failures are in support
`reports/CEC-DPoS/S08-P4/SUMMARY.md`. The original joined attempt completed both
financial cuts and F/F+1 authentication, then failed an assertion demanding a
redundant H6 validator file. Its FAIL remains retained. The corrected test-only
public continuation reads the completed history and saved F into fresh pages;
it opens no writer or signer and repeats no proof or financial action. P3's original FAIL and same-instance
continuation remain unchanged; its private instance is never reopened here.

The existing scripted one-second S07 offline fixture is deliberately retained
with authenticated five-block epochs. New compatible isolated local chains still
authenticate 12-second blocks and five-block epochs. No live/native/provider
campaign, operational signer handoff, recovery/reentry, repeated rotation,
retirement composition, financial expansion/quorum/key change, Treasury payout
or public activation is included. OPEN-07 is addressed only for this bounded
pair; OPEN-10/20/21 stay open, L01 observation-only, Z1/Z2 UNRESOLVED. Whole S07/S08
and full AT-29 are not PASS. Stop before P5 or S09; no further main merge/push.
