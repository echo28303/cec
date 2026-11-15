# B10-P3 supply and vesting admission continuity

P3 extends the [P1 admission contract](dpos-b10-admission-deadline.md) and
[P2 owner contract](dpos-b10-owner-admission.md) to token Register, Mint, Burn,
issuer Rotate and native Vesting. This is a bounded local backend selection.
**P3 is PARTIAL:** all five kinds and six financial originals settled, but the
retained signed F+1 fails the required authority check. The corrected fresh
fixture has not been executed. Full B10 remains incomplete:
**1 backend + 4 testnet outcomes remain**.

## Current requests and authority

Each current `SupplyRequest` requires `admission`, encoded using the existing
`WalletAdmissionPolicy`: `{"policy":"no_expiration"}` or
`{"policy":"through_height","height":D}`. D is a positive u64 native height,
inclusive. Missing, zero, malformed, unknown and overflowing choices refuse.
Local quote, proof-job, transport and provider lifetimes remain separate.

The real supply confirmation retains the request, signer, nonce and delivery
quote in encrypted `SupplyApproval` format1. The quote retains the selected wire
grammar: NAM3 for P3; supported historical profiles produce NAM2 only from an
explicit NoExpiration choice. Old records without the required current fields
refuse; no custody migration, defaulting or conversion is provided. The supply
intent commitment uses its explicit v2 domain. Exact command lookup and reopen
select the original approval, candidate, proof and ordered outputs.

The normal native consent binds the complete semantic supply request. An IPC
command ID, estimate or quote cannot approve another policy. The producer selects
policy before proving/signing; there is no post-proof candidate patch.

| Kind | Required authority and preserved effects |
| --- | --- |
| Register | Existing independently selected development admission signature; zero-fee controls need no fabricated note proof. No issuer self-registration or native CEC registration. |
| Mint | Current issuer signature, nonce, supply policy/cap and genuine monetary output relation. Positive CEC fees have independent native funding/change. |
| Burn | Current issuer authorization plus actual consumed issuer-held/returned note secrets. Lifetime headroom is not replenished; tokens cannot pay a CEC fee. |
| Rotate | Current issuer signature over the new issuer and next nonce. Token identity, policy, cap and cumulative counters remain. This is not a consensus/operator-key rotation. |
| Vesting | Original locked owner's genuine owner/output proof, exact source/tranche/schedule and zero fee. Delivery consumes already-issued value once, appends the owner's ordinary note and creates no automatic stake or issuance. |

The maintained vesting producer and encrypted intent API now receive policy
explicitly before proof generation. The existing archive retains the original
owner material, body, output opening and candidate for inclusion/recovery checks.
Historical B08 callers explicitly retain HistoricalNam2.

## Permission is distinct from operation

Before a finite private Reserve intent/signature, the exact candidate's native
admission entry must have committed at H <= D. Stage, CheckTx, proposal, queued
broadcast and peer assertions grant no permission. At head h >= D without that
permission, a timely next marker is impossible. NoExpiration retains ordinary
direct admission and all other guards.

The existing staking permission map owns immutable candidate ID/H records. A
marker changes no token registry/issuer/nonce/counters, note/spend, fee, financial
receipt or consumed vesting source. Its native work and storage remain accounted.
There is no second registry, financial engine, expiry daemon or cancellation key.

Dry validation checks real current registry authorization, economics, unspent
inputs, appendable outputs and vesting eligibility. Ordered marker validation
also sees earlier actual financial effects in that checkpoint. Markers do not
install hypothetical registrations, rotate an issuer, consume inputs or reserve
outputs. Actual execution repeats its current-state checks. An admitted candidate
can become ineligible after another lawful registry transition; permission does
not freeze an issuer or nonce.

After admission, partial Reserve, late writer participation, complete certificates,
Publish, settlement and reopen preserve the same original after D. UNKNOWN and
private locks remain guarded. Local absence proves no global absence. Expiry
cannot cancel an old duty, release an input, reset a nonce, consume a right or
authorize a replacement proof/output. Independently expired eligible rights remain
undelivered; no replacement is executed automatically.

## Isolated selection

The distinct P3 descriptor is
`cec-network-dpos-b10-supply-vesting-admission-local-v1`, profile
`d70bf1498b6ff7041a9db9ed421ba380d9fc5ab3ca2eb4dde9ef560523f58542`.
Its exact-root permit and normal observer/producer selectors are separate from
P1/P2. It authenticates 12,000-ms blocks, five-block epochs, four initial validators,
weighted quorum three, a 32-height ceiling, at most12 originals and eight markers.
These are local envelopes, not public parameter choices. Existing B03 per-origin,
completion, frame and 16-GiB journal limits remain; no B04/B08 exception is inherited.
P3 removes the older blanket twelve-local/forty-eight-global future-operation
padding for these five kinds: they create no future owner-claim branch. Real
Reserve/Publish facts, typed completion debt, dependency bytes, certificates,
journal credit and the existing sixteen-originals-per-writer ceiling remain counted. The exact
checked descriptor selects this correction; older profiles retain their padding.

The sole primary is the retained topic source's
`.local/dpos-b10-p3/supply-vesting-01`. Original P1/P2/B01-B09 custody and reports
remain historical and unopened. Each finite invocation has its own absolute
900-second bound including120 seconds for cleanup. Diagnosed continuations must
stop old owners and authenticate the same original custody and complete signing
decisions; public replay alone cannot restore signing authority.

## Retained result and exact stopping boundary

The one primary passed the basic H1/H5/H10 committed gates before family proofs.
Register admitted11/settled12; Mint admitted at equality14, partially reserved14,
completed with distinct late writers15 and settled16; Burn admitted18/settled19;
issuer Rotate admitted21/settled22; Vesting admitted at equality23/settled24.
A direct NoExpiration Register settled25. An alternative Rotate marker at21
retains its permission but refuses after the actual issuer/nonce transition.
Otherwise-valid independent expired Register and Vesting refuse at15; the early
tranche45 refuses without consuming its right.

At F25 the four ordinary guarded writers agree with production replay on
`c8ffc2693d3ec43aea3299025f9684f54e7058c029b654d30c827fbb7b93074c`.
There are six financial receipts, six permissions, two consumed inputs and four
new outputs. The capped token has lifetime issued80, burned20, outstanding60,
nonce3 and remaining issuance headroom20. The fee is two independently funded
CEC atoms. Only the original first vesting source is consumed; delivery adds zero
issuance and no stake. Other native issuance is exactly ordinary subsidies.

The final fixture incorrectly selected H26's next validator set from H24 instead
of the epoch update effective at H27. The normal Go helper verifies its actual
signatures and hashes, but Rust correctly rejects that next authority when joining
the signed H26 to replayed F25. **The required F25/F26 follow-on is FAIL**, not a
passing header-only substitute. The maintained fixture now selects H27 explicitly;
no replacement H26, repeated financial effect, new primary or fresh custody was
created. The original signed history and all failed attempts remain retained.
Final owner confirmation through H25 remains NOT_RUN at this guard.

The failed F+1 is immutable signing history. Continuing qualification requires a
separately authorized fresh selection/custody; this packet stops after publishing
the precise partial boundary. It does not enlarge the existing horizon, reset
private decisions or weaken normal replay. P1/P2/B08 evidence remains historical.

Execution results, actual role origins and retained failures are recorded in the
[P3 support summary](https://github.com/echo28303/cec-support/blob/codex/dpos/reports/CEC-DPoS/B10/P3/SUMMARY.md).

Simplification: reuse the existing quote's wire-policy selection, one protected
supply approval, common proof/body binding, permission map, collector and serialized
writer. The signed-offline P2/P3 fixture plumbing is shared instead of copied.

## Remaining B10

| Boundary | P3 contribution | Remaining requirement |
| --- | --- | --- |
| Signed admission/callers | Supply and vesting join retained P1 Transfer/admin and P2 owner claims. | Complete corrected P3 F+1 acceptance under fresh authority; Native Swap and conditional FeeContribution integrations; X01 GUI defaults/choice. |
| Coherent inactive profile | One bounded local P3 selection. | Consolidate supported normal roles/interfaces without broadening historical profiles or activating public admission. |
| Lifetime/continuation | Existing completion credit and exact bounded original continuity. | Near-capacity refusal plus obligation-preserving continuation with bounded permanent supply/rights/claims/history/private decisions. Larger constants alone are insufficient. |
| Conditional fees | Existing exact fee engine and protection guards preserved. | D07 and durable cumulative/rate/concurrent authorization ceilings across still-collectible combinations. |
| Public configuration | Explicit synthetic local selection only. | T01 measurements, final D05, T04 release identities and separate activation. |

D04, final public D05 and D07 stay OPEN. B09 remains closed under Choice1's
observation-only synthetic-testnet amendment. No P4, swaps packet, qualification,
exceptional repair, release, main merge, deployment or activation is selected here.
