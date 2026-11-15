# B10-P5 native Swap admission and protected resolution

P5 extends the [signed admission contract](dpos-b10-admission-deadline.md) to
CEC-side protected Funding, Claim and Refund. It uses the existing
[Swap relation and owner contract](swaps/nam-swap-contract.md), monetary engine,
canonical permission map and financial handover. This is a distinct inactive
native-only local capability; it does not authorize an external-chain operation.

2026-11-15 UTC — **B10-P5 PASS at local native-Swap admission and
protected-resolution continuity scope.** Full B10 remains incomplete:
**1 backend + 4 testnet outcomes remain**.

## Policy, permission and money

Each current owner command selects `{"policy":"no_expiration"}` or
`{"policy":"through_height","height":D}` before semantic consent, encrypted
approval, plan and proof. D is a positive inclusive native committed height.
The exact policy joins the existing complete body intent in both circuit and
public inputs, including a zero-fee resolution. Changing or removing policy
invalidates the proof. Escrow terms, beneficiaries, C/N domains and statement
grammar retain their existing meaning.

Historical NAM2 is explicitly profile selected. Missing historical policy does
not select NAM3 NoExpiration. Current missing, invalid or crossed choices refuse;
Continue recovers the original policy, proof and outputs.

A finite candidate requires its own exact permission committed at H <= D before
the first private Reserve intent or signature. Queue, CheckTx, proposal and Stage
are insufficient. The existing admission envelope checks genuine proof, native
binding, accepted root, ordered backing/unspentness and branch eligibility.
Commit adds only the permission row and real native resource charges. It does
not fund an escrow, consume C/N, pay a beneficiary, collect a fee, create a
financial receipt or choose a winning branch. Owner input locks and disclosure
intent remain separate effects.

Actual Reserve and application recheck economics and current authority. A marker
cannot freeze escrow state or defeat an earlier lawful competing reservation.
Refund maturity uses the prior committed native timestamp. Claim has no new
intrinsic expiry; the admission cutoff neither cancels a timely admitted Claim
nor grants a refund. Principal remains whole and fees use separately owned CEC.

## First Claim release and exact continuation

The Claim statement contains its preimage. Sending an admission candidate is
already disclosure, including a failed or uncertain send. The selected owner
route checks semantic authorization, exact retained approval/plan/candidate,
current native context and branch, real local encrypted frames, current input
restrictions and the original reveal window before release. Durable exposure
intent precedes an outward attempt. Retained uncertainty never refreshes a
first-release window or authorizes another original.

The existing encrypted outbox conservatively records potential external exposure;
the normal activity projection remains OutcomeUncertain until authenticated
inclusion. A missing response preserves the exact request, proof, C/N, outputs,
permission and locks. Original query precedes Continue. Late continuation retains
the ordinary current-authority, complete private history, all-old/all-target
handover and conflict checks.

## Capability and caller boundary

| Caller | P5 support |
| --- | --- |
| Native-only owner Fund, Claim, Refund, query and Continue | Exact P5 descriptor/permit, actual selected funder or claimant key and canonical owner namespace; normal semantic and encrypted-original path. |
| Native inspector, ABCI callbacks/replay, writer, peer and API/collector | Exact selected context and real proof/state checks; no permission from an uncommitted marker. |
| Provider-backed owner transport | Closed for P5 before provider preparation or disclosure. The selected native-only guarded callback and separate node calls do not establish provider publication or a complete provider-backed actor journey. |
| Existing historical NAM2 Swap/S09 callers | Explicit historical policy and original controls; compilation does not claim fresh S09 execution. |
| External adapters, ProtectiveClaim and protective monitors on NAM3 | Unsupported by P5. Existing historical recovery provenance and external reveal rules remain binding. |
| Other local roots, public callers and activation | P5 permit refuses; a caller's test boolean grants no capability. |

The fresh root is `.local/dpos-b10-p5/native-swap-01`, with authenticated
12,000-ms blocks, five-block epochs, four initial validators and actual weighted
quorum. Bounds stay H32, twelve originals, eight permission rows and sixteen
originals per writer. The selected workload has two independent escrows, four
monetary effects and four independently selected refusal controls.

Funding prepays the real future resolution in the existing completion accounting.
Derived C/N debt covers committed, imported and staged funding, full future
candidate bytes and payout-note room. An exact retained resolution occupies its
own prepaid slot; another escrow's debt remains. Terminal Claim/Refund avoid
redundant blanket padding under P5 only. Funding keeps that padding. No registry,
permission database, cancellation service, new financial engine or larger cap is
introduced.

Both finite admission envelopes share the existing common prequeue checker.
It verifies real proof/current eligibility before broadcasting, then rechecks
exact committed permission, current head and next-height eligibility. An expired
fresh original cannot cause a new marker broadcast through the normal collector.
Queue replies remain distinct from committed permission.

## Verification and remaining scope

One fresh primary retains all original custody and failed attempts. H1/H5/H10
completed before family proof work. Two independently approved 80-atom escrows
fund at H12: one ThroughHeight11, the other explicit NoExpiration. Each Funding
pays 2 from its separate CEC fee input. Their principal stays whole.

The first guarded Claim release occurs at H12/time232. Its selected exposure
budget includes the extra 12-second marker round: native-claim budget13,
external-refund metadata256, reveal cutoff252 and native refund280. These are
native-only synthetic terms; no external observation or timing guarantee follows.
Claim permission and partial Reserve commit at equality H13=D. Same-writer
guarded reopen preserves the original duty; complete all-old/all-target H15/H16
handover retains it, and a distinct writer joins at H17 after D. A real successful
HTTP response is withheld. Ordinary activity remains OutcomeUncertain, with
exact encrypted bytes and locks. Original query precedes normal shared Continue
and an actual guarded exact-original retry returning the same receipt.

Claim settles once at H18. The other escrow's zero-fee Refund obtains its own
ThroughHeight17 permission at genuine prior committed time280 and settles once
at H19. Early Refund is proof-valid but time-ineligible; it becomes independently
eligible at H16 and refuses after competing consumption. Expired otherwise-valid
Funding, Claim and Refund controls create no financial duty or marker. Actual
Submit reports PENDING_UNKNOWN; its bounded collector currently folds failed
Reserve phases into Unavailable. The direct writer reports AdmissionExpired and
the peer InvalidAuthorization. These outcomes are not relabelled.

All three finite positives traverse the actual API/admitted collector, ordinary
CheckTx/Prepare/Process, inspector, Finalize/Stage/reopen and Commit. Queued marker
copies confer no permission. Marker-only comparisons preserve monetary state;
saved-byte marker/proof/context/policy mutations refuse. Six genuine producer
paths cover both policies on all branches, including zero-fee resolutions, with
33 genuine policy-mutation refusals. Unchanged beneficiary/backing/hostile-witness
constraints reuse the source-checked S03 evidence rather than another campaign.

Strict normal replay at F20 and genuine signed F21 authenticate the same state,
including actual current/next authority and the roster promised for H22. Four
monetary effects append eight outputs at positions12–19 and consume six distinct
ordinary/protected inputs. Fees total4 once; subsidy is80000000; native issuance
increases only by subsidy and pool assets by subsidy plus fees. Duplicate Commit
does not advance sequence. Both 80-atom payout openings are imported through the
ordinary supported owner path and match their exact origin and tree position.
Guarded four-writer reopen agrees at state
`0d77de5003a9489c0f9e33aa7fac259f038f83529c6a933f352c6b1030b753b4`.

The successful continuation took106.616s including cleanup. Earlier failures
remain preserved: the legacy tokenless-genesis gate, unsigned native-Ether fee
metadata, and a negative-control helper incorrectly using the Prepared-only
input rebuilder after originals were Proved. Corrections retained the exact
genesis, H1–H10 decisions, wallets, keys, proofs and outputs. The production
rebuild guard remains unchanged; the independent negative control uses a checked
read-only witness projection. Each financial invocation had900s including120s
cleanup. No settled money or original proof was repeated.

Normal node/wallet builds exclude fault-test features; actual normal CLI parsing
retains policy. Historical affected callers compile without executing S09.
One bounded independent sensitive-path review completed; subsequent diagnosed
corrections received focused checks. The
[support summary](https://github.com/echo28303/cec-support/blob/codex/dpos/reports/CEC-DPoS/B10/P5/SUMMARY.md)
records actual selectors, compilation origins, failures and publication. All owned
groups/helpers/listeners are stopped; private custody and evidence remain local.

Signed-offline history is component evidence, not elapsed live consensus or
external timing assurance. Local encrypted frames do not establish provider
protection or publication. Provider-backed P5 actor submission, external adapters,
resident GUI and onward spending are NOT_RUN/unsupported at their stated boundary.

Full B10 remains incomplete: **1 backend + 4 testnet outcomes remain**. Required
later work includes X01 trusted GUI choice, coherent inactive profile/caller
integration, bounded-lifetime completion and D07's durable public fee-budget policy.
D04, final public D05 and D07 remain OPEN. P6, T01–T04, main merge, release,
deployment and activation require their own authorization.
