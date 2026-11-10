# S07-P7 / L01: accountable liveness decision

**Recommendation — retain observation-only L01 under the accountable-downtime
requirement.** A canonical Absent slot cannot establish an individual failure to
sign, timely delivery failure, or downtime. The concrete policy decision needed
for the smallest jail construction is **L01-C: accept canonical-certificate
participation instead of accountable downtime**, including possible jail of a
validator that signed correctly but whose vote was omitted. This note specifies
that single prospective construction completely enough to review the tradeoff;
it does not recommend silently weakening accountability or adding an unproved
receipt service. **L01-C is PROPOSED, not adopted or implemented.**

The owner decision recommended here is to retain the accountability requirement
and leave automatic jail/unjail disabled. If the owner explicitly adopts L01-C's
weaker attribution guarantee, the lifecycle and implementation gates below are
the concrete next authorization. There is no unranked mechanism menu or implicit
punitive approval. PR01-H remains complete at its approved scope; historical
E-settlement Z1/Z2 are untouched. AT-24/AT-25 and whole-S07 acceptance are separate.

## Inspected identities and actual source boundary

Baseline CEC source `aec3e811ccc5e90b5d661bd39bc3bd6ed0b4d874`; support
`d92d61f188a14798bc24bd94e027173c9b0d16fe`. Pinned engine is CometBFT v0.38.26,
commit `94d77f9f51a72e2b7d832798859f6222f08028f8`, with only the retained locked
module repairs named in [the engine lock](../artifacts/abci-engine-lock.json).
The S07 helper lock is [separate](../artifacts/abci-observer-s07-evidence-lock.json).
No upstream dependency or runtime-helper code changed in P7.

| Boundary | Exact source and authenticated meaning |
| --- | --- |
| Native commit verification | Pinned [`types/validation.go::VerifyCommit`](https://github.com/cometbft/cometbft/blob/94d77f9f51a72e2b7d832798859f6222f08028f8/types/validation.go#L28) checks slot count, expected height/BlockID, address-to-historical-index and every included signature. Both batch and single paths use `countAllSignatures=true`, ignore only Absent, and count only Commit power toward strict >2/3. It is not `VerifyCommitLight`; even LightAllSignatures excludes Nil from its verification set. |
| Exact signed message | [`types/block.go::Commit.GetVote/VoteSignBytes`](https://github.com/cometbft/cometbft/blob/94d77f9f51a72e2b7d832798859f6222f08028f8/types/block.go#L873), `vote.go::Verify` and `canonical.go::CanonicalizeVote` bind chain, precommit type, height, round, BlockID and timestamp. Address/index are joined separately to the historical roster. Nil signs zero BlockID; it proves signing, not support for the block. Signer timestamps are not receipt deadlines. |
| Canonical historical certificate | [observer `runFromModeHistory`](../tools/engine-observer/main.go) authenticates genesis, header/hash/part-set links, historical validator exports, every current certificate and each successor LastCommit. At successor height h+1 it replaces the retained h certificate with those exact LastCommit bytes. `commit-h.json` can certify the tip but cannot substitute for this historical choice. Complete basic validation rejects malformed/unknown flags; Absent has no address, timestamp or signature. |
| Live evidence/history adapter | `inspectFinalizedBlockOutput` joins the ABCI-pinned containing block to the historical prior roster; `finalizedEvidenceHistory` walks hash-linked ancestry and calls full VerifyCommit. The latter is an evidence-triggered closure builder, not a live participation collector. Missing ancestry/roster refuses. Local seen-commit/arrival logs and RPC agreement do not confer canonical observation authority. |
| Rust replay | [`observer.rs::replay_batch_controlled`, `VerifiedReplay::replay_until`](../crates/cec-abci/src/observer.rs) require consecutive frames, bound context/authority, successful completion and helper exit, then replay the real evaluator. Signature-byte verification is the pinned Go helper's responsibility. H+2's LastCommit uses H+1's old duty roster; H+3 first carries the H+2 roster's signatures. |
| Actual window caller | [`s07_native_tests.rs`](../crates/cec-abci/src/s07_native_tests.rs), the stopped diagnostic at the `ParticipationWindow` loop, first completes replay plus F+1 verification, then maps h+1 LastCommit index through validators-h and `State::historical(h)`. This is a test diagnostic, not a production extractor, persisted staking field, selector or reward path. It rereads retained files, so its extraction assumes those files stay immutable during that stopped audit. A future authoritative extractor must consume verifier-returned slots or exact hash-matched verified bytes. |
| Terminal tip | `verify_follow_on_until` requires the actual successor. `VerifiedTerminalReplay` explicitly has no follow-on authentication after H01. A tip certificate or scheduled future vector cannot fabricate its absent successor or a new participation sample. |
| Read-only reducer | [`participation.rs`](../crates/cec-ledger/src/staking/participation.rs) stores exactly the latest 1000 eligible slots, counts Commit+Nil, and reports no threshold until full. 949 fails, 950/951 pass. `None` means authenticated no duty and resets; it never means missing history. After its first contextual observation, every height must be supplied consecutively. P7 fixes the previous silent gap acceptance; rejection is atomic. |

No caller-supplied `ParticipationSlot` authenticates itself. Valid signatures,
complete canonical context and stable identity mapping must precede reduction.
No finalized successor means no new observed duty: passage of wall time is not an
Absent sample. A valid Nil vote cannot be called offline. Moreover, pinned
[`VoteSet.MakeExtendedCommit`](https://github.com/cometbft/cometbft/blob/94d77f9f51a72e2b7d832798859f6222f08028f8/types/vote_set.go#L629)
can encode a vote for a different block as Absent when selecting the majority
block; the flag's colloquial name is not a proof of complete signing history.

## Smallest signed discriminator and focused result

`TestS07OmittedSignerAndCanonicalReplayDiscriminator` uses the maintained fresh-key
four-equal-power fixture. Three of four (30/40) is a strict >2/3 quorum; two of
three equal powers would not be. Height 1 retains a valid four-signature RPC
certificate and the omitted validator's matching precommit. Height 2 commits a
three-signature LastCommit with that validator Absent. Both verify. The first two
blocks are the decisive witness; a third checks the same fixture's scripted H+2
roster removal and complete/suffix replay. H1/H2 duty uses four validators; H3 uses
three. This is an authenticated native-format COMPONENT history, not a live CEC
removal, delivery measurement or new financial operation.

The separate vote verifies with the actual historical Ed25519 key and exact
chain/height/round/type/BlockID. Changes to chain, key, height, round, type or block
refuse. Full replay uses the successor's omission despite the valid alternative
RPC certificate. Missing canonical history refuses. A corrupt last Commit
signature after the other three already supply quorum refuses. The existing
`TestS07CanonicalCommitNilAbsentAndHistoricalDuty` separately verifies genuine Nil,
rejects corrupt Nil after quorum, and rejects wrong-height/inactive-key mapping.

**Inference limit proved by the witness:** the retained canonical bytes are
compatible with no vote, a vote produced but not delivered, late delivery, and
selective omission. The separate valid signature disproves the implication
“Absent => did not sign”; it does not prove timely delivery to any proposer or
prove an actual censor. A proposer controlling over 5% of observations could in
principle omit a target on 51 of 1000 samples while other power still supplies
quorum. The 95% statistic is therefore no individual-failure certificate, even
without a >1/3 Byzantine coalition. Probability and live-network behavior were
not measured.

Fresh focused checks: **2/2 Go PASS (0.107s)** and **3/3 Rust PASS (0.00s runtime,
8.43s compile)**. Rust reuses the existing 949/950/951 and bootstrap/Nil/halt/reset
cases plus one gap/retry/rewind/overflow regression. These are reducer DATA, not
1000 signed blocks. No separate lifecycle simulator or punitive test hook was
needed. Private logs/artifact receipts are under `.local/s07-p7/`; the P7 support
report records exact execution and publication identities. Specialized scripted
one-second S07 COMPONENT timing is retained; no native chain was launched.

## One prospective L01-C lifecycle — all choices here are PROPOSED

These rules make the named guarantee change reviewable. Under the recommendation
above, detection remains advisory and none of the following punitive transitions
executes. Adoption would mean accepting omission/delivery sensitivity explicitly;
calling it accountable downtime would remain incorrect.

| Transition | Exact proposed rule |
| --- | --- |
| Observe/warm up | Key by immutable pool identity and map its consensus key at duty h. On finalized successor D=h+1, consume one verified canonical slot if active at h; otherwise explicit None clears the rolling window. Require complete consecutive input, retain the observation cursor, reject duplicates/gaps without mutation. No default for unknown history; fail the authoritative observation step. |
| Trigger | At a full 1000-duty window only, Commit+Nil <950 (at least 51 Absent) creates one episode at D. Include the final active duty even if the identity is already inactive at D. Bind pool, episode number, D/block, observed duty range, canonical-history/window commitment and the failing counts. Never create multiple episodes from the same jailed segment. This proves only the adopted certificate statistic. |
| Removal scheduled | Mark ordinary jail/candidacy exclusion at D and compose one existing-style authority update for E=D+2 with the latest already-promised vector and any same-D ordinary/security changes. Preserve D/D+1 authority and all earlier emitted promises. On epoch D use final epoch selection; off-epoch remove the jailed identity from the latest promised vector without repricing stake. No financial slash, refund, forced exit, PR01-H repricing or delegator authorization by the operator. |
| Removal/rewards effective | Stop this pool's new allocations only when removal is actually effective at E. Allocate D/D+1 by their actual powers and existing commission/debt/lag rules. No per-signature reward forfeiture, compensation or retrospective power/reward edits. Honor all accepted owner obligations, reservations and uncertainty locks. Jail and removal from selection do not extinguish private ownership. |
| Effective clock | Record authenticated E block/time only when that block is finalized and shows the identity excluded. For an already inactive identity, still require this scheduled E observation. No E record means no cooldown origin. Compare exact `(seconds,nanos)` at a later accepted request R against `time(E)+(3600 seconds,0 nanos)`; equality suffices, checked arithmetic only. This is one consensus-time hour, not a guaranteed wall-clock duration. |
| Halt/jump | No finalized block advances the jail/cooldown state. A nonterminal stall followed by a valid consensus timestamp jump can satisfy cooldown immediately on resumption; do not clamp time or invent extra blocks. H01 is terminal under current rules, not an automatic restart/unjail opportunity. Missing E preserves the lock. Five-day client trust expiry and six-/seven-day financial obligations retain their separate rules. |
| Operator unjail | No automatic unjail. At R after cooldown, accept a new strict Ed25519 operator request bound to network/genesis, L01 profile, stable pool, episode, monotonic admin sequence and complete request digest. Authenticate the registered operator, not the consensus key or a delegator spend key. Invalid signature/context, stale episode/sequence, unknown E, early time, tombstone, pause/retirement or unmet existing self-bond/eligibility checks refuse atomically. An exact committed retry returns its prior result; it never increments twice. Reuse the [current zero-minimum/exact-offer fee rule](nam-fees.md) and bounded common admission; fee0 grants no guaranteed free lane and any positive offer needs independently owned CEC funding bound to the complete intent. No stake-funded fee or new penalty. |
| Candidate/reactivation | Successful unjail clears only the ordinary jail flag and restores candidacy. It grants no immediate power or guaranteed seat. Next ordinary epoch selection and H+2 activation govern return. Recheck eligibility then. Reset observations on actual effective reactivation, not merely on the request. No stale pre-jail samples become a new trigger. |
| Repeats/history | Every episode has the same one-hour minimum; no escalation, confiscation, automatic revival or automatic permanent ban. Retain public stable-identity episode history and admin sequence across inactivity, unjail and future key changes. Serious E01 pool/key tombstones remain permanent and always dominate. General key rotation stays S08. |

The existing inactivity reset permits repeated departures before 1000 eligible
duties to avoid a full-window trigger. L01-C explicitly accepts that warm-up/reset
limit; it does not accumulate across inactive episodes or smuggle in an anti-reset
penalty. Stable identity preserves completed offense history, not unrecorded
accusations. A future change to warm-up/reset would need its own policy amendment.

If the finalized adopted rule leaves no eligible set at D, use the existing H01
terminal decision at D; do not emit an invalid empty consensus set. There may then
be no E and hence no cooldown origin or unjail. If quorum is lost before detection,
there is no finalized D, no new missed-duty sample and no automatic recovery.
These are availability limitations, not powers to cancel earlier promises. P7
never applies H01 to raw omissions under today's unapproved rule.

Pinned native time validation (`state/validation.go`, `state.MedianTime`) requires
increasing median time. The node supports configurable future wall-clock tolerance
(default 60s, `config/config.go` and `node/node.go`); historical CEC replay neither
re-proves wall-clock receipt time nor imposes a maximum inter-block jump. A signed
Nil timestamp contributes under the pinned median algorithm. None supplies an
independent real-time-hour or delivery guarantee. L01-C's exact consensus-time
semantics above make that tradeoff explicit.

## Interfaces, bounded state and implementation gate

Current [`genesis_partition.rs`](../crates/cec-nam/src/genesis_partition.rs) binds
stable pool identity to network/initial operator and verifies distinct operator
and consensus keys. Registration revisions are bootstrap-only (`sequence=0`);
there is **no runtime operator Unjail action/nonce** to reuse as though implemented.
The proposal reuses the strict signature primitive and introduces one bounded
operator message/receipt, not a monetary ledger or general signer subsystem.

Minimal future changes: verified canonical-slot export at the existing observer
boundary; stable-identity reduction and episode state in staking; an eligibility
filter in `registry`, composition in `scheduler`, explicit zero updates through
ABCI, the bounded operator request/receipt, and codec/capacity/replay bindings.
The present `knownSubsetTransition` capability permits only original-key removal
and forbids readdition. Any implementation must explicitly add a fresh matched
liveness capability for authorized return of the same untombstoned key; it must
not weaken E01 exclusions or reinterpret retained S07 histories. No new committee,
reporter, PeerLync dependency or receipt-voting round is proposed or presumed.

For the existing finite B=4096-height domain, at most 32 active identities give
at most 32B eligible duties. With one trigger per segment and a fresh full 1000
duties before a repeat, total episodes are bounded by floor(32B/1000)=131, and by
floor(B/1000)=4 per stable identity. One accepted unjail per episode suffices;
rejected/replayed requests create no additional persistent receipts. A simple
one-byte-per-slot ring for at most 32 active identities costs 32,000 slot bytes
plus bounded cursors/counts/identity keys. Specify at most 512 serialized bytes
per episode including its accepted operator receipt: <=67,072 additional bytes.
Inactive untriggered rings can be dropped after authenticated reset; completed
history/sequence remains. No production-scale/unbounded-history claim follows.

The consequential extra cost is authority history: current
`codec::authority_history_slots` reserves epoch snapshots plus at most one E01
correction per pool (capped at 32). L01-C can require up to 131 additional
non-epoch removal corrections; return selection uses existing epoch slots.
Each correction must prepay its scheduled/effective vector, native history and
write high-water. Existing 16 MiB and completion/journal limits remain unchanged.
**P7 does not claim this complete added layout fits.** The precise implementation
gate is a real combined admission/serialization calculation for rings + <=131
512-byte episode/receipt records + <=131 extra correction histories, including
accepted completion/high-water. Reserve at fresh-profile admission, not after a
trigger has created an underfunded obligation. If it does not fit current caps,
return that exact blocker; no cap increase or skipped jail follows implicitly.
The PR01-H 11,012,205-byte measurement is not an L01 reservation grant.

Question/delete/simplify: no new extractor/service for this investigation, no
1000-block network, and no repeated financial campaign. Reuse the maintained
full signature verifier, window and scheduling primitives. The only runtime-library
edit is refusing unknown observation gaps; no power/reward/clock path uses it.

## Decision handoff

**Recommended owner decision: retain accountable-downtime as the requirement and
keep L01 observation-only.** The exact alternative authorization needed to proceed
with the specified L01-C implementation is an explicit policy amendment accepting
that a correctly signing validator may be jailed because its vote is absent from
canonical certificates, plus the lifecycle and unchanged-cap admission gate above.
There is no claim that current finalized evidence meets the stronger requirement.
P7 completes evidence/construction/decision preparation; jail/unjail activation,
native AT-24/AT-25, public acceptance and a successor remain unapproved.
