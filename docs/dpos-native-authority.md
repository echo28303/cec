# Local fixed-member native authority (S05-P3)

P3 connects four native validators and four authenticated genesis pools to the
existing P2 accountant. This is an isolated reward-only development profile.
It does not qualify financial quorum handover, membership replacement, Byzantine
resilience, PNDR recovery, public admission or mainnet operation.

## Identity and admission

`cec-network-dpos-s05-p3-local-v1` binds
`DposP3Local::identity()`, the complete current initializer artifact, proof and
resource-policy pins, and the independently selected descriptor digest.
`cec-dpos-s05-p3-local-network-authorization-v1` additionally binds that profile,
the native genesis SHA, all four CEC/native/transport keys, pool IDs, operator
keys, initial powers, loopback endpoints and exact engine configurations.
Pool mappings resolve by the full authenticated consensus key. Descriptor order
is the CEC signer-index order; stable pool-ID order is the accounting order.

The permit enables local node startup and empty native blocks. It never grants
client financial admission. API, peer, collector, signing, ABCI CheckTx,
ProcessProposal, FinalizeBlock and the common evaluator refuse client work.
PrepareProposal discards offered client transactions. Proof dispatch and durable
financial reservation cannot precede this refusal. Direct invocation outside a
wallet does not acquire authority. NAM, I5 and P2-core permits cannot substitute.
Joining, removal, key rotation, deposits, withdrawals, claims, slashing and an
empty authority transition are unavailable in this fixed positive-member profile.
These local restrictions do not amend permanent CEC economics.

## Native vectors and time

Bootstrap compares every native key and initial effective power against verified
genesis. Native vectors are complete snapshots, represented in ascending full
consensus-key order at the Rust/Go boundary. Native validator hashes use the
pinned CometBFT v0.38.26 `ValidatorSet` representation and its own ordering,
never the application's roster digest. Native vote arrays and descriptor indices
are resolved by authenticated address/key rather than zipped across orderings.
Counts, key uniqueness, positive powers and the exact native total bound are
checked before constructing a set. ABCI update deltas remain distinct from full
snapshots; an absent delta preserves a member.

One common scheduler retains current, next, scheduled and historical authorities.
An update emitted at H becomes effective at H+2. H and H+1 use the old reward
weights. H+2 uses the new weights while its last commit still authenticates H+1
under the old authority. H+3 first carries the new last-commit authority. Live
inspection checks both actual block identities and the previous commit against
its historical powers; signed replay independently carries the previous, current
and next native sets. Header application hashes retain the actual predecessor
state relationship.

The guard retains each original consensus key, PoP, native state and private
H/R/S journal. P3 allows its authenticated address to move among four native
array indices when powers reorder the set. It never relaxes address identity,
H/R/S anti-rewind or private-history validation. Missing, corrupt or stale
history remains a signing refusal; public replay cannot replace it.

## Rewards and durable state

P3 uses the existing 200T precision-zero genesis partition: 151T liquid, 4T
bonded and 45T locked, with 800T initially unissued. Four genuine authorized
pools have unequal 4:3:2:1 backing and distinct financial owners. Fixed disclosed
rates are 0%, 25%, 50% and 100%. No bonded value is duplicated as a liquid note.
Every eligible block obtains its actual 4M subsidy from the common native supply
counter. User fees and burns are zero. S05-R01 allocates each block once by
effective integer powers and stable-ID largest remainder; P1 commission then
operates separately on each pool's real allocation. Commission is not another
mint. Carries, reserves, owner rights and source provenance remain pool-bound.

There is one state hash, guarded writer, Stage/Activate path, subsidy counter,
fee holding/debit and accountant. P3 qualification used CECSTK v3,
the P2 paged/store formats and complete vector Stage tag15. Current
[P7 source](dpos-commission-prefix.md) requires CECSTK v4 for fresh state;
retained P3 evidence is not migrated, reset or reinterpreted.

## Bounded maintained journey

`scripts/dpos-p3.py` uses the existing lab initializer, immutable artifact store
and owned supervisor. It does not start PNDR, providers or wallet actors. Its
fresh exact root is `.local/CEC-DPoS/S05-P3/run-01`, disjoint from retained runs.
The pinned upstream engine is unchanged; the P3 guard has its own reviewed lock
in `artifacts/dpos-s05-p3-guard-lock.json`. Observer source/binary identity remains
in `artifacts/abci-observer-lock.json`. Eight runtime roles are frozen through
`scripts/cec_artifacts.py` into the canonical shared artifact store. A startup
review record binds the exact source, runtime build, controller and normalized
plan. No automatic retry or replacement fixture exists.

The prospective fixture selects a 500ms checkpoint interval, 240-block epoch,
initial height1 and existing 4096-block/history/work limits. The loopback
supervisor retains its supported 300s application startup and 120s readiness
budgets; each progress wait has a finite 1800s parent. Setup commands have finite
300s/1800s watchdogs. Signed replay retains bounded native batches and one shared
1800s parent including its follow-on header. These are fixture inputs and
operational deadlines, not benchmark results or changes to financial quotas.

The journey captures genuine H239/H240/H241/H242/H243 input, stops every owned
signer, then authenticates H243 and its signed H244 follow-on before restarting
the original databases, keys and journals. It requires further actual progress,
captures a common observed checkpoint F and F+1, stops again, replays every node
and reconciles all pools and supply. Accounting F and the stopped signing heights
are reported separately. Raw RPC presentation bytes remain intact; a changed
non-first native power is rejected in a disposable copy. Cleanup uses the
supervisor's retained process identities and pidfds, not PID files alone.

Example after building and publishing an exact local immutable runtime bundle:

```sh
python3 -B scripts/dpos-p3.py preflight --artifact-build BUILD \
  --engine-guard-candidate artifacts/dpos-s05-p3-guard-lock.json
python3 -B scripts/dpos-p3.py run --artifact-build BUILD \
  --engine-guard-candidate artifacts/dpos-s05-p3-guard-lock.json \
  --review /absolute/private/review.json
```

## Financial handover boundary

Weighted certificates retain their original authority and purpose. At
70/10/10/10, one signer can be an old quorum; after a same-key shift to
10/70/10/10, a different single signer can be a new quorum. Fixed keys and an
old certificate alone cannot transfer outstanding reservations or publication
obligations. P3's genuine weighted/cache tests and real Store/Guard journal tests
show their stated component properties, not arbitrary live financial handover.

The owner subsequently approved S05-H01's all-four seal/install barrier for the
separate [P4 maintained core contract](dpos-financial-handover.md). It preserves
original authority tags, conflicts and private signing history while permitting
explicit epoch-scoped continuation of an unchanged carried payment. Its
core-only descriptor is distinct from P3's native reward-only permit and cannot
enable live financial admission. Count-based weighted recovery remains refused.
Timeouts and public replay cannot unlock inputs or reconstruct missing decisions.
P3's native result remains separate from P4's core evidence.


## S06 known-member removal

The current isolated S06 profile uses its own reviewed observer lock,
`artifacts/abci-observer-s06-subset-lock.json`. Its actual helper is declared
in the original manifest and permit before enrollment. Other profiles retain
`artifacts/abci-observer-lock.json`. Normal S06 loads select the reviewed subset
mode and retain the inspected executable inode for every verifier invocation.

Native transport vectors retain the original sorted genesis-key positions; an
inactive member has zero power in its original slot. Verification permits the
approved four-to-three removal and later reweighting of those same three keys.
Compacted vectors, unknown or duplicate keys, reactivation, a second removal
and insufficient membership refuse. Signed full history, continuation and live
inspection authenticate the same mapping and validator hashes. Protected replay
metadata preserves these slots; parsing alone does not authenticate history.

ABCI validator updates are partial changes. FinalizeBlock therefore returns the
positive projected powers plus an explicit zero for each newly removed key.
The predecessor is authenticated authority at H+1 and the change applies at H+2;
repeating H produces the same response after later commits. Later three-member
updates omit the already removed key. Stored economic projections and historical
checkpoint records retain their existing positive-only representation.

The current exact fresh S06v3 roots are S06-FAST/v1/preflight-01 and run-01
beneath the retained DPoS source checkout. The profile binds a 12,000ms target
block cadence and five-block epochs. The path's v1 names the fresh run series;
the descriptor, authorization and history profile select S06v3. Earlier
runs remain preserved and unavailable for restart, migration or rebinding. Run02
signed the wrong next-validator hash because its response omitted deletion.
Run03 exhausted the useful range of its frozen eight-handover capacity before
the required payout-note spend. Neither immutable binding can be repaired by
reinterpreting retained state under the replacement profile.
These implementation checks do not establish the required fresh native removal,
financial handover or recovered payout-spend endpoint. The part reports retain
the actual execution scope.
