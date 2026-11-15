# B10-P1 signed first-reservation admission

The current [P6 unified inactive configuration](dpos-b10-integrated-profile.md)
composes the family selections; this page retains P1's original scope.

2026-11-14 UTC — **B10-P1 PASS at the demonstrated signed admission/continuity
scope.** The connected original trace and final read-only collector establish this
component contract. Full B10 remains incomplete; public activation stays disabled.

The independent [P2 owner-claim/caller extension](dpos-b10-owner-admission.md)
has its own capability, retained instance and verification scope. The P1 trace
and limits below remain the original P1 evidence.

The separate [P5 native Swap extension](dpos-b10-native-swap-admission.md) covers
protected Funding, Claim and Refund at its exact native-only local scope.

## First admission and authenticated coordinate

NAM3 authenticates an explicit `NoExpiration` or `ThroughHeight(D)` choice in
the canonical body intent, monetary proof and applicable control authorization.
The deadline is a positive unsigned 64-bit native chain height, inclusive at D.
At committed head h without permission, h < D means admission is still possible;
h >= D means the next block is too late. A marker in block D itself is timely.
NAM2 remains a distinct historical grammar only for its supported old profiles;
absence in NAM2 never grants NAM3 admission. Finite P1 policies support ordinary
Transfer and DPoS administration. The fresh B10 capability admits only those two
kinds. Other current-format operation shapes have explicit NoExpiration encoding
checks; their caller/profile integrations are outside this qualification. Finite
combinations outside Transfer/admin refuse. Automatic native economics never
acquire a user deadline.

For a finite candidate, **successful canonical commitment of its exact admission
entry at height H <= D is first financial admission permission**. It is irreversible
permission to attempt the original reservation, not settlement or a guarantee of
capacity or input availability. It charges no separate fee, spends no note, and
creates no private Reserve signature. A queued candidate, a proof, a proposal,
CheckTx acceptance or a staged checkpoint is insufficient. The common evaluator
checks the actual owner-authorized candidate and deadline before accepting this
entry. The existing canonical staking state/history records the exact candidate ID
and permission height; there is no separate status database or second payment. Its new B10-only state
grammar is explicit; existing financial payment indexes retain their meaning.
Normal native commitment and authenticated signed replay establish this state.
Offline evidence authenticates terminal state F with a genuine signed F+1.

The serialized private financial writer requires this already committed permission
before creating any finite Reserve intent. Every genuine partial financial Reserve
therefore already has portable authenticated admission evidence. A distinct writer
must obtain the same validated committed history, not trust a peer's timestamp.
Subsequent Reserve, Publish, handover and settlement preserve the exact original
candidate and all existing current-authority, history, capacity and conflict guards.
NoExpiration retains the direct reservation path with those same guards.

An empty local database says nothing about hidden earlier remote duties. Without
the required committed permission a late node refuses new Reserve and leaves
original lookup/locks unresolved; it does not infer cancellation or global absence.
With permission, new local participation completes the previously admitted original.

Height is not elapsed time: a stalled chain stalls the cutoff. A lagging head must
still satisfy the existing native trust, readiness and anti-rewind safeguards;
the policy adds no wall-clock freshness oracle. Unknown, future, rewound or foreign
context cannot manufacture a committed entry. A single faulty signer cannot add
a new entry to an already committed old-height block without violating existing
consensus safety. Merely signing a claim referring to an old valid head cannot
prove that this candidate was admitted at that head.

## State distinctions

| State at the writer | Treatment |
| --- | --- |
| Fresh finite candidate without permission at committed head h < D | Normal caller proposes for a next height <= D; no Reserve intent until actual commitment. |
| Fresh finite candidate without permission at committed head h >= D | Refuse new financial duty; no Reserve, signature, fee or pending-candidate lock. A refusal does not prove global absence. |
| Exact committed permission, before or after cutoff | Normal current validation may originate local Reserve for that admitted original. |
| Exact local earlier partial intent/vote | Preserve and finish the original with its committed permission and complete private signing history. |
| Hidden remote earlier partial Reserve | Obtain authenticated committed admission state, then complete the same original under current authority. Local absence is not a release instruction. |
| Imported duty/authority transition | Require all existing installed private-history/all-old/all-target checks plus the original committed permission; never retime it. |
| Complete Reserve certificate arriving late | Verify exact candidate/certificate and committed permission; Publish, inclusion and replay do not compare today's clock to D. |
| Lost reply or uncertain completion | Query/reconcile the same original; retain candidate, approvals, exclusions and UNKNOWN. |
| Already settled original | Return/verify the original result; no second fee, spend or output. |
| Explicit NoExpiration | Direct normal path; no admission cutoff, with unchanged service/trust/capacity limits. |

## Why the additional entry is necessary

A local pre-cutoff intent is not a portable proof of its time: one faulty signer
can mint the same asserted old coordinate after cutoff. A detached quorum ticket
also cannot prove timely quorum formation: q-1 timely endorsements plus a withheld
faulty final endorsement can first form the ticket late. Requiring the original
Reserve quorum before cutoff instead strands a hidden honest partial duty.

The committed entry uses existing native consensus rather than a new clock,
committee, quorum rule or attester. It creates the admission permission atomically
at an authenticated coordinate before any private financial Reserve duty. This is
the necessary additional step; parsing or queueing cannot substitute for it.
The compact [state model](../scripts/test_dpos_b10_admission_model.py) checks these
counterexamples and the selected predicate. It is logical model evidence, not
cryptographic verification, live consensus or a payment test.

No existing financial engine, cancellation path, expiration daemon or private
store migration is added. Existing fees, conditional contributions, rewards,
B09 observation-only scope and owner recovery rights remain governed by their
maintained contracts. GUI default/choice integration remains X01, unclaimed here.

## Caller, encoding and native boundaries

`WalletAdmissionPolicy` and `with_admission_policy` on the normal quote/payment
request carry the exact explicit choice through approval, persisted plan, proof
and dispatch. The retained owner command is checked against its native command;
the independently allocated IPC command is not owner consent. A missing historical
JSON field remains historical NAM2 and is refused by the B10 descriptor. It never
selects current NoExpiration. No universal GUI duration is selected.

NAM3 puts a mandatory policy byte after the fee: `0` for NoExpiration, or `1`
followed by a positive little-endian u64 height. Unknown, absent, overlong, zero
or trailing representations refuse. The body intent enters the existing monetary
proof public inputs and control authorization; the complete candidate ID also
changes. Shielded spending still uses the actual ownership proof.

The normal collector first submits the exact `CECADM01` framed admission entry,
then returns NotReady until its native commitment is visible. The writer repeats
the decisive proof/context/permission check under its serialized lock. A hint,
queued broadcast or cached response cannot grant permission. The same guard is
retained for current-authority continuation and durable intent replay.

CheckTx, proposal selection and ProcessProposal use common entry validation.
Mixed B10 proposals use the existing read-only authority-continuity fold, reusing
the batch's checked immutable entries and discarding hypothetical effects. They
return no checkpoint or admission authority. Finalize independently verifies native
evidence; Stage is private until Commit. Marker activation checks the exact
canonical permission before excluding it from financial receipt indexes.

The new state magic is `CECSTK\x1c\0`, selected only by the B10 capability. Old
profile/state readers retain their original bindings. Direct B10 writer effects
also require its dedicated local permit, including on the inherited B03 path.

## Demonstrated trace and limits

The single fresh primary context uses profile
`e990aa8ffb9173fc7f967ff5888f504f5bc75aa90c93d853fc674c439982569e`:
12,000 ms blocks, five-block epochs, four validators/quorum three, maximum native
height 32 and two committed permission rows. Four originals are the selected trace
envelope, not a replacement financial capacity limit. Existing B03 completion
credit and the ordinary 16 GiB private-journal envelope remain in force. No B04 or
B08 capacity override is inherited.

| Original | Genuine boundary evidence |
| --- | --- |
| Native Transfer, ThroughHeight(2) | Permission committed at equality H2; one private Reserve at H2, hidden from the other writers; distinct writers join at H3, exact v0 vote survives reopen, late certificate/Publish and H4 settlement. |
| DPoS Metadata admin, ThroughHeight(2) | Genuine operator authorization; permission H2, Reserve/Publish H3, settlement H4. |
| Native Transfer, explicit NoExpiration | Direct genuine Reserve/Publish; original receipt commits at H2. |
| Otherwise valid token Transfer, ThroughHeight(1) | Queued at H0; actual writer/peer/collector reaches it at H3 and refuses without a new durable duty or fee; query remains UNKNOWN. |

All three accepted originals retain their exact candidate/proof, input/output
order, policy and certificates. H4 exercises Stage, guarded reopen and Commit;
an exact duplicate Commit changes neither sequence nor fee. Two inputs and two
native outputs apply once; transfer outputs total 29,999,999,999,998 atoms, two
fee atoms enter staking funding, and the expired token input stays unspent.
Native supply/reward accounting and unchanged token records are checked separately.
The same writers reach H5 and H10; genuine signed H11 authenticates replayed F10,
whose state and accounting match the committed state. No financial signing occurs
after H3; the selected total is 18 private phase votes.

Changed/extended/removed policy, old-grammar stripping, crossed context, forged or
crossed certificates, malformed permission height and altered signed-block data
refuse. The native diagnostic rejects the altered H2 `Header.DataHash`. An early
native child refusal can surface as Incomplete before a frame is emitted; the
negative control checks the native diagnostic as well as refusing the replay.

This is genuine **signed-offline component integration**, not elapsed consensus,
live validator operation or production FilePV recovery qualification. The existing
scripted producer creates canonical predecessor LastCommit timestamp variants for
the same BlockID; original block/header and standalone commit files are retained.
Each correction restores complete original private decisions with zero signatures;
it never reconstructs signing authority from public replay alone.

Three observed production integration defects were corrected in the same original
context: the Rust native-staking allowlist, admission-marker receipt indexing, and
the mixed admin proposal route. A dedicated-permit gap found during review was
also fixed and genuinely checked without a permit. Original failed exits and all
custody/decisions remain private. The final error-label correction is read-only:
it does not repeat financial work or native signing.

Focused evidence comprises 11 logical model cases, four NAM codec/proof-input
checks, one staking codec check, one normal Go capability check, the genuine
encrypted wallet plan/consent test, normal node builds and the connected original
integration. One independent affected-path review and bounded correction reviews
found no remaining material issue. Historical B05/B07/B09 results are reused only
at their unchanged scope. No live validator, provider, full-wallet recovery or
public-profile campaign is claimed. Detailed commands, actual roles, failures and
publication are recorded in the
[P1 summary](https://github.com/echo28303/cec-support/blob/codex/dpos/reports/CEC-DPoS/B10/P1/SUMMARY.md).

The simplification is to reuse one native commitment and the existing staking
state, evaluator, writer and recovery guards. Consumed one-use restoration and
collector code is removed; its executed sources/binaries remain private evidence.
The maintained fresh regression is compiled after pruning without another
monetary execution on the used primary context.

## Remaining B10

| Boundary | P1 scope | Remaining full-B10 work |
| --- | --- | --- |
| Signed admission / NoExpiration | Transfer/admin implementation and selected component verification. | Explicit unsupported caller/operation integrations. |
| Coherent profile and bounded lifetime | Minimal fresh isolated P1 capability only. | Integrated testnet-capable profile, bounded retention and obligation-preserving continuation near capacity. |
| Conditional-fee approval budgets | Preserve exact existing fees and contributions. | D07 selection and required cumulative/rate/concurrent durable authorization. |
| Numerical public configuration / freeze | Explicit test-only inputs. | T01 measurements, D05 owner values and T04 release identities; activation separately authorized. |

B10 remains incomplete: **1 backend + 4 testnet outcomes remain**. P1 does not
decrement that count. D04, final public D05 and unresolved D07 remain OPEN.
B09 is not reopened. Stop after P1 publication/handback, before B10-P2.
