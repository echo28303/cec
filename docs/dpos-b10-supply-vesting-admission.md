# B10-P3 supply and vesting admission continuity

P3 extends the [P1 admission contract](dpos-b10-admission-deadline.md) and
[P2 owner contract](dpos-b10-owner-admission.md) to token Register, Mint, Burn,
issuer Rotate and native Vesting. This is a bounded local backend selection.
**B10-P3 PASS at demonstrated supply/vesting admission-continuity scope,** using
the explicitly authorized fresh F1 selection below. Original `supply-vesting-01`
remains PARTIAL with its failed F+1 and complete history preserved. Full B10
remains incomplete: **1 backend + 4 testnet outcomes remain**.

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

The original primary is the retained topic source's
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
[P3 support summary](https://github.com/echo28303/cec-support/blob/codex/dpos/reports/CEC-DPoS/B10/P3/SUMMARY.md#f1-pass-on-2026-11-15).

Simplification: reuse the existing quote's wire-policy selection, one protected
supply approval, common proof/body binding, permission map, collector and serialized
writer. The signed-offline P2/P3 fixture plumbing is shared instead of copied.

## Remaining B10

| Boundary | P3 contribution | Remaining requirement |
| --- | --- | --- |
| Signed admission/callers | Supply and vesting join retained P1 Transfer/admin and P2 owner claims. | Native Swap and conditional FeeContribution integrations; X01 GUI defaults/choice. |
| Coherent inactive profile | One bounded local P3 selection. | Consolidate supported normal roles/interfaces without broadening historical profiles or activating public admission. |
| Lifetime/continuation | Existing completion credit and exact bounded original continuity. | Near-capacity refusal plus obligation-preserving continuation with bounded permanent supply/rights/claims/history/private decisions. Larger constants alone are insufficient. |
| Conditional fees | Existing exact fee engine and protection guards preserved. | D07 and durable cumulative/rate/concurrent authorization ceilings across still-collectible combinations. |
| Public configuration | Explicit synthetic local selection only. | T01 measurements, final D05, T04 release identities and separate activation. |

D04, final public D05 and D07 stay OPEN. B09 remains closed under Choice1's
observation-only synthetic-testnet amendment. No P4, swaps packet, qualification,
exceptional repair, release, main merge, deployment or activation is selected here.


## 2026-11-15 — authorized fresh F1 selection

After publication of the retained partial boundary, the owner explicitly
selected one fresh signed-offline integration at
`.local/dpos-b10-p3/supply-vesting-02`, with fresh synthetic custody and a distinct
checked profile/permit. Original `supply-vesting-01`, its keys, decisions, signed
H26, original binding and observer lock remain unchanged. This supersedes the
old no-new-root boundary only for this one fresh selection.

F1 profile `e1982513c1c04796e5f75860ab25e1a55c4457ffa359f82593081bf3cafdd146`
uses descriptor `cec-network-dpos-b10-supply-vesting-admission-local-f1-v1` and
its distinct exact-root authorization. It reuses P3's five operation rules and
existing limits: four validators and actual weighted quorum, 12,000-ms blocks,
five-block epochs, horizon32, at most12 originals/eight markers and900 seconds
including120 seconds for cleanup. No old profile is repinned and no bounds grow.
The fixture derives the F+1 previous/current/next rosters from F+1's actual height,
so an epoch-emitted H27 roster is used rather than an earlier historical roster.

F1 passed the full unchanged P3 integration in one invocation,57.801 seconds,
within its original900-second bound. H1/H5/H10 basic gates passed before family
proofs. The same full trace settled Register12, Mint16, Burn19, Rotate22,
Vesting24 and direct NoExpiration Register25. Equality admission, omitted Mint
response/UNKNOWN/input locks, exact encrypted lookup/reopen, partial Reserve14,
distinct late writers15, current issuer/cap checks and expired eligible refusals
all passed. Six markers have no financial effects; all six operations settle once.

Production replay at F25 matches all four guarded writers:
`859399b40866bb3b68fdc07f5e61de5799b86ba8bd7c5543d0fb884c2f5b0a07`.
Signed F26 now authenticates that state with the correct H27 next authority.
Altered signed-marker data refuses; final owner confirmation through25 and
ordinary encrypted owner/writer reopen pass. Token issued80/burned20/outstanding60,
nonce3, CEC fee2 and four new outputs reconcile. Exactly one original vesting right
is consumed, with zero delivery issuance and no automatic staking. Replay/follow-on
took0.760 seconds and measured cleanup1.243 seconds; these are not prover timings.

The normal F1 observer and exact producer passed create/restore and crossed-
selection checks. The bounded review found no material delta defect. Unchanged
NAM/proof, supply grammar, external parser and ordered-state checks from the
original execution are reused at their actual scopes. The first run's2,867
retained metadata identities remain unchanged; no journal re-audit or private
state copying was used. All owned F1 processes/helpers/workers are stopped and
the actual API/proxy addresses are free. No main merge or activation occurred.

Simplification in F1: share P3 family logic and bounds, retain distinct exact
profile/permit/pin selectors, and derive F+1 roster heights arithmetically. The
original PARTIAL report and failed signed history remain evidence, not relabeled
as a passing run. The appended support F1 result records fresh actual roles.

## B10-P4 conditional-fee successor

The separately selected [P4 conditional-fee integration](dpos-b10-conditional-admission.md)
addresses independently funded manual additions. Its own note records implementation
and actual acceptance; the P3 original and F1 results above remain unchanged.
