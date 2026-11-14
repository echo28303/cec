# B09-P1: a weighted delivery-duty construction and its blocker

2026-11-14 UTC. **CONSTRUCTION_BLOCKED. B09 not implemented; D01 not adopted
by P1; 2 backend + 4 testnet remain.** L01 remains observation-only. This is
one bounded construction investigation, not B09 PASS or a release waiver.

**Recommendation: reject QDT-1 as satisfying original B09 and preserve the
accountability requirement.** Its signed timeout quorum cannot distinguish a
silent target from a correct, partitioned target. A fixed, known delivery bound
valid throughout each challenged episode would justify a conditional inference;
the transcript cannot establish that premise. A new response duty would also
require explicit owner adoption rather than retroactive reinterpretation of
consensus votes. No second mechanism is selected or implemented here.

Source facts below are pinned to `1385ff7e9ff324622de55802eebcd09e2bfffc20`;
support facts to `9d54f72aad4a32b11ac28e6d9edf58831c8c044d`. Both accepted
commits were the clean local, fetched and remote `codex/dpos` tips at entry.
Construction rules are labelled PROPOSED; model results are DATA.

## What the existing evidence establishes

Original [B09 and D01](dpos-completion-audit.md#b09) require accountable downtime
or an explicitly owner-amended rule. These are separate propositions:

| Proposition | Authenticated fact, or missing fact |
| --- | --- |
| Effective consensus duty | Historical stable pool, key and positive power at h, exact network/genesis/profile and canonical h/round mapping. Current key or an arbitrary slot does not supply this. |
| A vote was signed | Full verification of the historical key's exact Commit or Nil precommit, including chain, type, height, round, BlockID and timestamp. Nil proves signing and does not contribute Commit quorum power. |
| Timely delivery to a recipient | Needs that recipient's authenticated observation plus a justified deadline/time model. A vote timestamp proves neither sending nor receipt time. |
| Canonical inclusion | The verified successor h+1 LastCommit contains that vote. A different valid RPC certificate cannot replace the canonical historical selection. |
| Individual fault | Needs an agreed duty and evidence implying its violation under explicit assumptions. None of the preceding facts makes canonical absence proof of downtime. |

[P7's retained discriminator](dpos-s07-p7-liveness.md#smallest-signed-discriminator-and-focused-result)
and its [published result](https://github.com/echo28303/cec-support/blob/9d54f72aad4a32b11ac28e6d9edf58831c8c044d/reports/CEC-DPoS/S07-P7/SUMMARY.md)
already establish a valid three-of-four canonical omission alongside the omitted
validator's separately valid same-duty vote. The current maintained
[`TestS07OmittedSignerAndCanonicalReplayDiscriminator`](../tools/engine-observer/s07_evidence_test.go)
still checks that witness, altered-context controls, missing-history refusal and
historical rosters. Its specialized scripted one-second COMPONENT timing is
preserved. P1 inspected and reused this published cryptographic evidence; it did
not rerun the fixture or read its private files. The witness does not prove timely
delivery, actual censorship, or impossibility of every future accountable protocol.

Current [`ParticipationWindow`](../crates/cec-ledger/src/staking/participation.rs)
is explicitly read-only: 1000 consecutive eligible observations, Commit+Nil >=950;
949 fails, 950 succeeds. Explicit authenticated inactivity resets. Unknown history
refuses, not Absent or inactivity. Without an authenticated successor there is no
new sample. Its actual consumer remains the stopped diagnostic in
[`s07_native_tests.rs`](../crates/cec-abci/src/s07_native_tests.rs), not a selector,
reward reducer or authoritative jail path.

## PROPOSED QDT-1: canonical challenge and weighted timed nonreceipt

This is the simplest candidate considered: reuse the exact historical validator
roster as delivery witnesses, with no extra committee or identity-count assumption.
Their proposed time/nonreceipt attestation role is an **unapproved extension** of
their current role. It requires new domain-separated messages and guarded signing
rules; no receipt mechanism of this kind exists in the inspected CEC path.

The prospective duty is: after learning a canonical challenge, create its exact
nonvoting response promptly and multicast it to the historical witnesses. This
tests later responsiveness. It does not establish whether the earlier native vote
was created or delivered. Even a synchronous implementation would need an explicit
owner amendment naming this duty as the liveness guarantee. It must never demand
a new historical precommit that could violate the signer's locks or H/R/S history.
Existing registrations do not retrospectively consent to this new duty.

### Canonical objects and suppliers

All objects below are proposed encodings, not additions to public CEC formats.
IDs/hashes are 32 bytes; integers are fixed-width little-endian, checked for
overflow; no optional/trailing fields. Hashes are domain-separated over framed
canonical bytes. The full chain identifier is bound by its length-framed hash
and must match the authenticated native genesis. No current key substitutes for
a historical one.

`K` consists of seven hashes: network, ledger genesis, native genesis,
configuration, proposed profile, staking state binding and chain identifier.

`OpenBody = tag[8] || K || pool || key_h || authority_h || block_h ||
successor_h1 || request_id || activation_segment || h:u64 || round:u32 ||
c:u64 || duty_ordinal:u64 || L_ns:u64`.

The seven fields following K are hashes/IDs. A future adopted rule would create
at most one challenge per effective pool-duty at c=h+2, after h+1 is authenticated.
The h+1 certificate supplies the native round and historical slot; it is not
evidence of target fault. `request_id` is derived from K, pool, h/round, block_h,
successor and activation segment. Exact retry therefore cannot create a second
duty. `OpenRecord` adds the actual containing block hash C after finalization;
it does not put its own containing hash into the block body. `duty_id` hashes
that complete record. Missing C or ancestry creates no challenge authority.

The historical roster `authority_h` supplies all witness keys/powers and total W.
The target's key_h cannot witness its own response. The denominator still includes
its power. A proposer may withhold the challenge; an omitted challenge creates
UNKNOWN, never a fictional nonresponse. All duty membership and context joins
come from checked immutable history, not the submitting reporter.

`Response = response_tag[8] || duty_id || key_h || signature[64]`.
Only the target's historical key signs this exact NOT-A-VOTE domain. Everyone
can relay the object. A separately disclosed original native vote is verified
independently; neither object proves the other's creation or delivery time.

`Attestation = attestation_tag[8] || duty_id || witness_key || kind:u8 ||
elapsed_ns:u64 || response_hash || signature[64]`.
Kinds are RECEIVED and NO_RESPONSE. An honest witness starts its monotonic timer
when it first authenticates C and immediately broadcasts C. It signs RECEIVED
only after verifying Response by local elapsed L, with that response's hash.
It processes arrivals at the deadline before signing NO_RESPONSE after reaching L;
that statement encodes elapsed floor L and a zero response hash. It signs at most
one kind per duty and gossips response/evidence immediately. A withheld receipt
is not NO_RESPONSE. These statements attest local observations, not a universal
absence or a globally synchronized timestamp.

Anyone may collect or censor these objects. A final evidence bundle references
the same checked canonical history, OpenRecord and signed statements. It includes
Response when presenting RECEIVED statements, rejects foreign context/keys,
duplicates and malformed fields, and retains contradictory statements as disputed
evidence rather than choosing the preferred subset. Cryptographic contradiction
would be a separate proposed offense; today's serious-event classifier is not
silently extended to accept it.

### Exact disputed predicate

```text
classify(bundle, checked_history):
    if missing canonical duty, C, roster or evidence-finalization D: UNKNOWN
    if wrong context, unauthorized signer, duplicate or malformed object: REFUSE
    verify each signature and every historical identity/power join
    if any supplied witness signed both kinds: UNKNOWN_CONTRADICTION
    received = distinct non-target RECEIVED power with valid Response
    timeout  = distinct non-target NO_RESPONSE power
    if 3*received > 2*W and 3*timeout > 2*W: UNKNOWN_CONTRADICTION
    if 3*received > 2*W: DELIVERED_CONDITIONALLY
    if 3*timeout > 2*W: FAULT_CONDITIONALLY
    otherwise: UNKNOWN
```

Every replica with identical complete evidence computes the same result. A hidden
object is not part of its input; deterministic serialization cannot prove input
completeness. In particular, FAULT_CONDITIONALLY must **not** become an accepted
accountability verdict without the following premises.

### Conditional safety, detection and the missing premise

Assume, throughout the whole challenge episode, a known maximum one-way delivery
delay delta for correct broadcasts, target processing bound rho, and a maximum
honest monotonic timer rate 1+epsilon. Choose L with
`L/(1+epsilon) > 2*delta + rho`. This needs no common wall-clock epoch, but does
need the rate bound and delivery bound before any timer expires. An honest
witness rebroadcasts C; a correct target receives it within delta, responds
within rho and that witness receives Response within another delta. It cannot
honestly sign NO_RESPONSE. If Byzantine/faulty historical witness power is <W/3,
it alone cannot form >2W/3 timeouts. This gives conditional no-false-accusation
for a **new response duty**, not a proof of earlier downtime.

Detection is useful only if >2W/3 non-target witness power remains available,
keeps the required historical custody/history and publishes truthful timeouts
for a genuinely nonresponding target, with timers that eventually progress.
No identity-diversity assumption replaces
this power condition. A target with >=W/3 power cannot be detected by the other
witnesses alone. Finalized detection also needs eventual challenge/evidence
inclusion and continuing consensus; no bounded inclusion delay is established.
One actor withholding cannot fabricate others' signatures, but can prevent a
certificate if remaining available power is insufficient. Honest receipt holders
withholding publication reduce delivery observability; under synchrony their
refusal to sign timeouts still prevents a false timeout quorum. A collector's
suppression of all evidence prevents detection. No withholding is reclassified
as target fault.

The current canonical history proves no per-episode delta/rho/timer-rate bound,
nor fair evidence inclusion. Increasing block time or L, signer timestamps,
B07 health freshness and a quorum of local clocks do not supply it. A partition
can last beyond any fixed finite L while the other three validators continue
finalizing. An unknown stabilization time also supplies no certificate that this
particular earlier episode met the bound. An unverifiable Boolean saying
"synchronous now" would appoint a new authority. Without accepting the premise
as a changed threat model, the justified result for the timeout transcript is
UNKNOWN. That safe restriction loses the required silent-target detection.

## Decisive check: identical evidence, different conduct

Run the standalone, standard-library
[`test_dpos_b09_accountability_model.py`](../scripts/test_dpos_b09_accountability_model.py):

```sh
python3 scripts/test_dpos_b09_accountability_model.py
```

This is finite deterministic **DATA with ideal authentication**, no generated
keys, signatures, service, native block or elapsed-time measurement. Synthetic
times are milliseconds: delta=5, rho=1, epsilon=0.01, L=12; these satisfy the
conditional inequality and select no production/profile setting. Each witness
learns C at model t=0 and uses a perfect timer. Powers A=B=C=T=10. Both worlds
can have the same P7-compatible canonical omission and the same finalized C/D.

| World | Private conduct | Complete common verifier evidence at closure |
| --- | --- | --- |
| Silent target | T creates/sends no Response. | C plus A/B/C's truthful NO_RESPONSE(duty_id, elapsed_floor=12), 30/40 power; no receipt or disclosed response. |
| Correct target, delayed delivery | T sends Response at t=1; all three witness deliveries occur at t=13. T's response/any disclosure is unavailable until after the same D. | Exactly the same C and three signed assertions; each witness truthfully lacked Response at its deadline. |

The model compares the full canonical DATA transcripts byte for byte. Both
return FAULT_CONDITIONALLY. Witnesses need not lie, collude, forge a signature
or control a proposer. Only the second world's network schedule violates the
unapproved delta premise. Later delivery cannot retroactively justify an earlier
punishment; no finite challenge/appeal extension resolves unbounded delay.

The same check covers timely responses despite canonical omission, silent-target
conditional detection, withheld receipt/timeout evidence, an empty evidence set,
missing history, absent finalization during a halt, duplicate/context/historical
key refusals, contradictory statements and unequal weighted power. Withheld
receipts yield UNKNOWN, not a synthetic timeout. Fresh crypto would not resolve
the identical-transcript inference, so P1 reuses P7 and adds no signed fixture.

## CURRENT interfaces and PROPOSED lifecycle only

| Current owner/callers | Reuse and boundary for a future adopted design |
| --- | --- |
| [`live.rs`](../crates/cec-ledger/src/staking/live.rs): LiveCandidate, registry_at, check_live_control, accept_live_control | Immutable origin/operator, accepted key/commission, per-pool sequence, retained full candidate and acceptance position already exist. Exact retries retain the original receipt without another sequence or duty. Reuse these; no second registry. |
| [`admin_control.rs`](../crates/cec-nam/src/dpos/admin_control.rs): ControlRequest::verify_candidate | Complete context, request ID, sequence and original operator sign the proof-bearing NAM candidate. Separate possession domains exist for registration, financial enrollment and rotation. Pause/Return affect only pause; Retire is permanent. There is no Unjail action. The old CECRET01 single-action sequence in admin.rs is a different interface. |
| [`state_view.rs`](../crates/cec-ledger/src/state_view.rs): verify and ordered execution of DposAdmin | Common cryptographic/payment/fee checks precede check_live_control and accept_live_control; native-authenticated or bounded proposal gates remain. A future Unjail must join this path, not accept a consensus-key signature or stake-funded fee. |
| [`scheduler.rs`](../crates/cec-ledger/src/staking/scheduler.rs): historical, authority_snapshot, finish_finalized | Historical effective roster differs from accepted/current metadata. Existing epoch updates and off-epoch security/removal corrections preserve earlier promises; latest pending vector is the correction base. No liveness branch exists. |
| [`registry.rs`](../crates/cec-ledger/src/staking/registry.rs) and [`evidence.rs`](../crates/cec-ledger/src/staking/evidence.rs) | Selection ranks eligible backing with incumbency/stable-ID ties, max32; pause/retirement and serious pool/key tombstones remain distinct. Rewards use actual effective powers. Ordinary liveness must not enter the serious monetary penalty allocator. |
| [`authority_continuity.go`](../tools/engine-guard/authority_continuity.go), [`lifecycle_entry.go`](../tools/engine-guard/lifecycle_entry.go) | B03 already folds live controls, stable original operators, sequences and historical keys; effective exclusion is joined to native/application/private signing state. P7's original-key-only monotonic subset route is not the whole current interface. New response/attestation domains and lawful return require explicit matched capability; no generic private-history reset or new signer journal. |
| [B03 financial continuity](dpos-b03-authority-continuity.md), [B07 service](dpos-b07-operator-service.md), [B08](dpos-b08-genesis-vesting-continuity.md) | Financial mapping, every-old-report/every-target-ACK handover and volatile service observations already exist. They do not attest global delivery or appoint a clock authority. B08's finalizer adopts its receipt set, not global timely receipt. |

If a future owner-amended accountable-duty rule survived review, its prospective
lifecycle would have to satisfy all of these boundaries:

1. Authenticate consecutive h/round/stable-pool/key observations once; retain a
   checked immutable history view. Commit/Nil remain signed native participation.
   A response receipt is a separate delivery fact. QDT-1 cannot reuse the existing
   reducer by converting Absent to fault. A proposed 1000-duty/950-delivery window
   would be a new, explicitly amended metric: use delivery certificates as
   successes, justified duty-breach certificates as failures, and stop at UNKNOWN.
   Never skip unknown heights to assemble a convenient window. Current 1000/950
   native observation semantics remain unchanged.
2. Authenticated no-duty resets the observation segment; actual reactivation
   begins warm-up. Rotation preserves stable identity, sequences and existing
   duties; historical key_h resolves each response/evidence signature. Rotation
   does not erase samples or grant a new warm-up by itself. Retain old custody and
   its guarded history for outstanding nonvoting duties; unavailable/forbidden
   signing remains UNKNOWN, never a guard bypass. Pausing before 1000 eligible
   duties retains the inherited reset-gaming limitation. No new penalty fixes it.
3. At first **finalized** D containing a fully justified failing window, derive
   one episode ID from K, stable pool, prior episode sequence, D/block and the
   window/evidence commitment. Retries use the identical episode/receipt. A
   future removal is E=D+2; preserve vectors already emitted for D and D+1 and
   their financial promises. Compose once with epoch/security/admin work at D;
   off-epoch corrections use the latest promised vector without repricing it.
4. Observe the actual finalized E exclusion before recording E/block/consensus
   time. Only that time starts the proposed 3600-second cooldown, compared as
   checked (seconds,nanos). A schedule, wall-time passage, missing E or terminal
   tip cannot start it. During a halt no new canonical sample, D or E is invented.
   A resumed authenticated timestamp jump can satisfy a consensus-time hour;
   that is not proof of a wall-clock hour or timely vote delivery.
5. A future Unjail requires original-operator consent over K/pool/episode/request/
   next live sequence and the complete normally funded NAM candidate. Exact
   retry returns its prior result. Reuse the [current fee rule](nam-fees.md):
   zero minimum grants no guaranteed lane; a positive offer needs separately
   authorized owned CEC funding bound to that intent. Clear only ordinary jail;
   preserve voluntary pause, permanent retirement, serious tombstones, minimum
   self-bond and prior controls. Loss of the original admin key retains D03's
   unsupported-recovery limitation. No replacement administrator is appointed.
6. Authorized unjail restores candidacy only; ordinary selection and its actual
   H+2 effectiveness govern power return. No automatic seat or reward restoration.
   No liveness slash or Treasury collection, retrospective rewards, forced exit,
   cleared reservation, refunded UNKNOWN or altered ownership/liability. The
   independently owned financial handover must still finish every original duty.
   Empty eligible sets preserve H01; quorum loss creates no new authority, and
   D04 repair is not supplied by a timeout, tombstone reset or observation quorum.

These are integration constraints, not a tested or implemented jail lifecycle.

## Finite resources and currently missing admission

Let H be an owner-selected finite supported block horizon, N<=32 the historical
roster bound, P<=128 the current live-candidate bound, M<=NH issued challenges,
and d_p the eligible duties of each stable pool. These are symbolic bounds,
not permission to change a profile. A finite retain-all layout would need:

| Retained work | Conservative bound for the specified layout |
| --- | --- |
| OpenRecord / Response / Attestation | 524 / 136 / 177 bytes from the fields above; signatures included, existing shared canonical history not copied. |
| Per-duty evidence | One opening, one fixed response, at most two opposing statements per witness, 16 bytes framing: `676+354N` bytes; <=12004 at N=32. Reject duplicate/flood objects before retention. |
| Lifetime evidence / verification | <=`NH*(676+354N)` bytes and O(N^2 H) statement verifications, authenticated once per scope. Working open debt also cannot exceed M; it is not erased by timeouts, rotations or inactivity. |
| Rings and cursors | <=32000 one-byte eligible slots for active rings plus bounded cursors for <=P stable identities. Pending historic evidence remains owed after a ring reset. No growth per rejected retry. |
| Episodes / additional histories | <=sum_p floor(d_p/1000) <=floor(NH/1000); <=floor(H/1000) per pool, with full warm-up after a completed episode. At most one extra off-epoch exclusion row per episode, each at least the existing `8+4+72N` snapshot footprint; ordinary return uses epoch selection. |
| Operator receipts / completion debt | Unjails consume the shared current <=64 accepted-control budget with all other controls, not 64 new slots. Full proof-bearing candidates, existing immutable episode records, pending vectors and financial completions must be prepaid in the common state/journal envelopes. No new receipt-size allowance is established. |

Current [`max_native_height`](../crates/cec-ledger/src/staking/mod.rs) selects
B08's 64-block horizon before the live-registry 128-block horizon. Neither can
contain a fresh 1000-duty window. The old P7 4096-height arithmetic is not their
capacity contract. At H128/N32 the conservative evidence layout alone needs
49,168,384 bytes, exceeding the current 16-MiB staking cap before other state.
This shows this **retain-all layout is not admitted**; it is not a proof that
every compressed design must exceed the cap. The DATA model checks this arithmetic.

[`codec.rs::authority_history_slots/maximum_encoded_bytes`](../crates/cec-ledger/src/staking/codec.rs)
reserves epoch history, named removal history and bounded first serious-event
corrections, not repeated liveness corrections. Existing
[`horizon.rs`](../crates/cec-ledger/src/staking/horizon.rs) and B03's financial
completion reservations remain independent. A longer lifetime, closed episode
record encoding, publication/appeal retention policy and combined worst-case
state/authority/journal/completion admission are still missing. No capacity or
duration increase, forgotten pending duty or compression implementation is
authorized. Attribution already fails, so P1 stops before optimizing this layout.

No finite block budget alone promises completion of a consensus-time cooldown
or censorship-delayed unjail. Outstanding completion debt remains retained at the
end of a finite domain; neither expiry nor lack of room is authority to erase it.

## Decision and scope of the result

**CONSTRUCTION_BLOCKED** by the concrete identical-transcript pair. The smallest
policy question is whether B09 may assume a fixed delivery/processing/timer bound
for every punishable episode, and replace the earlier-downtime claim with the
specific future response duty. Those assumptions cannot be inferred from the
receipt quorum itself. P1 grants neither. A trusted synchrony/clock issuer would
be a different, unapproved authority; none is recommended or appointed.

**One recommendation:** reject this candidate for original B09, retain the
accountability requirement and current observation-only behavior. The exact next
owner decision text recommended is:

> I reject QDT-1 as satisfying original B09. I retain the requirement for justified
> individual accountable duty, without treating delayed or omitted delivery as
> individual fault. Keep L01 observation-only and B09 blocked. I do not adopt
> L01-C, a fixed network-delay guarantee, a per-episode synchrony/time attester,
> a punishment rule or a release waiver. Do not implement QDT-1 or begin a
> successor from this decision.

Todd's original A01 choices remain his: approve a concrete accountable
construction, explicitly adopt the reviewed weaker L01-C guarantee, or expressly
authorize a narrowly named observation-only release waiver with its dependencies
amended. The latter two change scope; neither is original B09 implementation.
This P1 investigation chooses none on his behalf.

One independent bounded adversarial review covers the predicate, strongest
transcript, assumptions and current-interface mapping; actual findings and
corrections are recorded in the
[P1 summary](https://github.com/echo28303/cec-support/blob/codex/dpos/reports/CEC-DPoS/B09/P1/SUMMARY.md).
No external research was necessary. Question/delete/simplify: reuse P7 and the
current registry/guard/financial owners, add one standalone model, and stop at
the falsified inference; no replacement registry, receipt service, signing
framework, campaign or prospective implementation package.

**B09 not implemented; D01 not adopted by P1; 2 backend + 4 testnet remain.**
B10, runtime changes, qualification, deployment and activation remain outside P1.

## 2026-11-14 UTC — D01 actual owner decision

Todd explicitly rejected QDT-1 as satisfying original B09 and retained the
requirement for justified individual accountable duty, without treating delayed
or omitted delivery as individual fault. L01 remains observation-only; B09
remains blocked and unimplemented. He did not adopt L01-C, a fixed network-delay
guarantee, a per-episode synchrony/time attester, a punishment rule or an
observation-only release waiver. This is the actual owner decision, separately
from P1's historical recommendation; an accountable construction remains unresolved.

Only this concise decision record and its dated audit link are authorized.
Original P1 findings, model, SUMMARY, coverage and historical acceptance
requirements remain unchanged. No model rerun, build, service, QDT-1
implementation, new mechanism or B09-P2/B10 follows from this decision.
**2 backend + 4 testnet remain; D04 and final public D05 remain OPEN.**

[2026-11-14 UTC — newer Choice 1 initial synthetic-testnet amendment and active B09-P2 contract](dpos-b09-observation-only.md)
([current-scope audit override](dpos-completion-audit.md#2026-11-14-utc--current-scope-override-b09-p2-choice-1)).
