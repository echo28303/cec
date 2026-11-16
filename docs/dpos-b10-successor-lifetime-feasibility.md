# Successor lifetime feasibility — bounded results

2026-11-15 UTC. The owner authorized continuation of the recommended feasibility
work in the [successor proposal](dpos-b10-successor-lifetime-proposal.md), preserving
independent genesis validity. Entry source is
`50cc0dd8414f92d88579fe6ca40f185c6b44d1d7` plus the scoped component tests below.
The original P7 publication, context, custody, approvals, UNKNOWN and failures are
unchanged. This work creates no new signed primary or financial effect.

**Result: the proposed successor is not ready for implementation.** Three finite
results identify the actual gates. Component tests pass; they do not establish
bounded lifetime, safe prefix deletion or protected physical completion space.

| Gate | Established result | Remaining obligation |
| --- | --- | --- |
| 1 — sufficient state and completion debt | A two-block production-reducer counterexample disproves `explicit completion work == 0` as a terminal predicate. Subsidy is finite, not infinite. | Future-transition equivalence for every retained state class and a completion graph that includes later automatic economics. |
| 2 — public/private checkpoint | Exact public proof relation and private state closure below; a core counterexample rejects public-only reconstruction. | Recursive verifier for the actual native/application relation, a sufficient compact state, dependency availability and an atomic baseline/suffix opener. Current prefix deletion is NO-GO. |
| 3 — physical completion space | Exact Guard framing envelope and a real unchanged-row growth counterexample. | A backend peak bound and exclusive blocks/inodes for remaining completion under every supported write/recovery schedule. |

## 1. Automatic economics and sufficient-state relation

`NativeSupply::finalize_subsidy` issues 4,000,000 CEC for each of 200,000,000
eligible blocks, then returns zero without restarting issuance after burns.
The existing cap/exhaustion test passes for all supported precisions. There is
no infinite-subsidy counterexample. A bound on positive atoms is also not a
practical bound on retained rows, zero-payout transitions, certificates or native
history; those still need their own checked budgets.

The new ledger case uses unchanged authenticated genesis and the production
supply/scheduler reducers for only two synthetic finalized block coordinates.
There is no optional original, owner request, fee or claim commitment. Explicit
`completion_block_reserve()` stays zero, while positive operator Shares credit
has class `Active`, increases, and changes identity after the second block.
The state encoder accepts the resulting state; genesis/configuration are unchanged.
This is DATA/component evidence, not native acceptance or elapsed cadence.

The existing genuine `s05_p1_terminal_post_reward_owner_claims_without_extra_block`
case materializes commission into Active and BondedReserve claims. It does not
deliver ordinary native notes; their Request/effective observation/maturity/
settlement/redemption remains. Its correctness is reused at that narrower scope,
without rerunning its proofs. A terminal rank must include these rights, all
remaining subsidy-funded rights, permitted fee receipts and typed continuations.
Neither an empty queue nor materializing the last commission proves a drain.

For a proposed compact state `Q(S)`, the necessary relation is:

`for every permitted future input sequence x: Run(S,x) and RunQ(Q(S),x)`
`have identical accept/refuse decisions, monetary effects, authority and clocks.`

Equal current roots alone are insufficient. The field closure from the current
canonical states is as follows; replacement entries are proof obligations, not
already implemented summaries.

| Current fields / owner | Required retained information or equivalence |
| --- | --- |
| Ledger registry, native supply, issued/burned counters, genesis rights/digest | Preserve exact policies, sequences, consumed entitlements, all 45 vesting sources and backing. No reissue or cap renewal. |
| Common tree, commitments/membership, spends, applied/payments, fee holdings/digest, roots/history | Exact financial facts and needed membership/dependency data. A finite global allocation plus finite successors must bound these objects before they are advertised as finite. An accumulator root alone does not provide unavailable owner witnesses. |
| Staking genesis/config/binding, lifetime selection, operational extension | Original authenticated construction and limits; a new profile must declare different representation/signing rules before effects. No P7 reinterpretation. |
| Pools: balances, shares, held/unbonded, paid totals/by-height, funded rewards/deposits, commission and carries | Preserve price, allocation, dimensional conservation and every later claim calculation. Replacing per-height reward/payment history requires a sufficient aggregate and finite dependency pins for old owners. |
| Live registry, controls, retirement/rotation/removal receipts, tombstones | Stable identities, all effective sequences, historical keys and already promised authority. No compacted-away conflict or administrative right. |
| Permissions, staking commitments/spent/consumed, reserved slots and completion counters | Immutable admission H and signing dependencies; complete conservative latent-right debt. Public metadata counts cannot pretend to expose private commitment/nullifier linkage. |
| Requests, entries, monetary origins/branches/events/liabilities, Treasury, penalties, released carries and audit markers | Exact outstanding and historical economic dependencies, lineage, effective E and original clock origins. Bound the allowed successor graph and prove old liability/capture queries remain correct. |
| Blocks, authority history/schedules, evidence/verdicts/serious events, native context/time/tip | Validity proof plus bounded future-relevant authority/evidence/clock data and available pinned dependencies. Current codec requires every block from the initial height; simply deleting a row is invalid. |
| Height, scalar counters, halt flags | Keep checked progress and halt/refusal behavior. Fixed-width namespaces are not storage budgets. |
| Proposal transients, checked-reader caches and in-progress fields | Not authoritative checkpoint material. Reconstruct only through their normal checked phase; never serialize a trusted flag or mutable authorization. |

The same completion classification must own canonical admission and private
Reserve: the current canonical finite-marker gate closes even where the writer
recognizes a retained completion. All ten P6 kinds retain their existing economics
and proof rules; the proposal's per-family table remains the prospective route,
not demonstrated caller coverage. In particular, new Mint/admin/Transfer work
does not become prepaid merely because a native window or checkpoint changed.

## 2. Exact public relation and private checkpoint closure

Proposed public inputs are immutable relation/verifier identity; original
network, NAM/native genesis, config, proof and resource IDs; predecessor checkpoint;
F and state commitment; native prefix/tip; current/next authority and scheduled/
dependency commitments; consumed admission counters; and an availability manifest
for all required state objects. A witness contains the previous proof or exact
genesis base, a bounded native block/commit/entry/evidence suffix and state witnesses.

The relation must prove the previous proof under that same fixed verifier; normal
native continuity, weighted signatures, median-time and evidence checks; each
header AppHash against the previous application state; `check_staking_authority`;
actual `prepare_with_native_context` and `activate` semantics including existing
NAM proofs, authorization, accounting and resource checks; canonical complete
resulting state; and independently authenticated F+1 with the correct future
authority. The sufficient-state relation above is part of this requirement.
Changing the state encoding/hash requires a prospective semantic selection, not
an assertion that a shorter legacy encoding has the same hash.

The locked backend is Halo2 proofs 0.4.0, gadgets 0.6.0 and Pasta. Current NAM,
DPoS and swap proofs call native `SingleVerifier` with `Blake2bRead`/`Challenge255`.
No recursive verifier circuit or IVC implementation for this complete relation
was found in the repository or locked gadget exports. Native `BatchVerifier`
does not provide recursion. **The unresolved lemma is an actual recursive verifier
for the existing Halo2/native-signature/hash/parser/ledger relation**, together
with a bounded sufficient state. A commitment or generic proof API cannot fill it.
No trusted-prefix initialization or new proof framework was added to evade it.

The core test supplies a concrete private counterexample without signing. A
retained `LocalState` reserves X and refuses another tx Y with X's nullifiers,
without changing state on refusal. `LocalState::new` with the same public context,
roster and genesis leaf count forgets X and accepts Y. This deliberately inadequate
reconstruction is not a supported recovery API. Public validity and highest
native H/R/S alone therefore cannot authorize the old private writer.

A private checkpoint must close over:

- Original initialization/key/nonce/context, signer identity, local roster and
  financial authority, signing floors, spent/authority exclusions, facts,
  conditional slots, lifetime budgets, handover state and learned dependencies.
- Writer intents/votes/outbox, unsigned/pending state derived from them, unfinished
  Stages, checkpoints, financial cuts/readiness, UNKNOWN and all halt conditions.
- Exact owner originals, approvals, proofs, reservations and outboxes under their
  separate protected wallet owner; original native H/R/S history under its owner.
- A checked DB baseline, durable sequence/hash, complete state digest, selected
  generation and exact suffix. Public checkpoint material supplies no missing key
  or private history.

The prospective atomic protocol must retain the old selected baseline while the
new generation is prepared and synced; reconcile the exact new DB/generation
after ambiguous selection; and only retire the old generation after durable
selection and consistency checks. Reopen must reject new-DB/old-floor mixtures,
crossed/missing generations and dependencies. Exact retry consumes no new slot.
Current `check_initialization`, full-batch replay, `recover` and `compare_database`
do not implement a compacted baseline opener.

Guard detects a stale/missing DB relative to retained private history. Its current
contract explicitly does not detect coordinated rollback of every local copy.
A successor must preserve that protection and state its private/external pin
assumptions, rather than claim new rollback immunity. Prefix removal remains
NO-GO until the new opener and future-signing equivalence are proved.

## 3. Exact journal envelope and missing physical owner

For encoded checked-batch lengths `b_i`, the real Guard format gives:

`committed journal J = 80 + sum(b_i + 190)`

`one pending Prepare = b_pending + 113; its Commit = 77 bytes`.

The storage test uses a legal 26-byte batch and synchronous RocksDB write. The
application row is the same after both writes. Journal length is 296 after the
first commit, 435 after the second DB write with its Prepare pending, and 512
after reopening and completing that Prepare. This is low-level storage evidence,
not permission to admit duplicate financial events. It disproves a journal bound
based solely on current application rows or original count.

Finite semantic event slots and encoded batch bounds can supply `sum(b_i)`.
Exact/semantically equivalent retries must not allocate more history; genuinely
new safety facts need priced slots. Alternate valid certificate representations,
owner generations, failed publications and operational records remain distinct
growth sources unless their owning guards suppress or budget them.

PageStore already offers conservative per-publication `2B bytes / 2 names`,
retaining `B / 1` after durable publication. Lifetime accounting still needs finite
publication/failure slots and persistent aggregate ownership. The selected wallet
format supplies a conservative ciphertext envelope of
`4 MiB + 385 × 256 KiB = 100.25 MiB` and
`16,384 + 385 × 512 = 213,504` object allowance; strict generation admission may
permit less. These are encoded-format bounds, not total physical wallet/export
storage or reserved free space.

RocksDB options currently set LZ4, two background jobs and two 16 MiB write buffers;
`Store::write` keeps synchronous WAL. Those settings provide no total DB/WAL/SST/
manifest/log/temporary peak envelope. Wallet `fstatvfs` admission and maintenance
checks observe free space under a wallet lock; they do not reserve extents against
other writers. A fixed volume/quota provides containment only.

**Exact remaining physical lemma:** for every supported foreground, background
and recovery schedule, the total backend peak fits its declared allocation while
leaving exclusively usable blocks and inodes for every remaining completion.
The selected backend needs a proven peak and protected reserve, or a bounded
layout with that ownership. No empirical small run or spare file proves it.

## Checks, simplification and stopping result

Four focused tests PASS: the new core/private exclusion counterexample; the
two-block ledger/commission case; the real Guard+Store framing case; and the
existing exact subsidy precision/cap/exhaustion case. One coordinated Cargo owner
used 16 jobs, the compatible release cache, and at most two proof workers.
The three new cases compiled in 24.47s and ran in 0.00s / 14.10s / 0.21s.
No financial/signed-history invocation, P7 reopen, new key custody or large chain
was run. Prior P7/P1–P6 evidence keeps its original scope and executable identities.

The selected new-test command is `cargo test -j 16 --release --locked --offline
-p cec-core -p cec-ledger -p cec-store --features
cec-ledger/pndr-local-network-candidate,cec-store/pndr-local-network-candidate
--lib feasibility -- --test-threads=1`, with `CARGO_BUILD_JOBS=16`, the existing
absolute Clang/libclang paths and shared target. Individual selectors are in
[protocol.rs](../crates/cec-core/src/protocol.rs),
[ledger feasibility](../crates/cec-ledger/src/staking/lifetime_feasibility_tests.rs),
[storage feasibility](../crates/cec-store/src/lifetime_storage_feasibility_tests.rs)
and [supply.rs](../crates/cec-nam/src/supply.rs).

This deletes no historical evidence and adds no parallel selector, storage engine,
generic recursive-proof framework or second financial evaluator. It replaces a
speculative lifetime claim with concrete counterexamples and exact unresolved
relations. The bounded feasibility work is finished; **P7 remains PARTIAL** and
the successor remains NO-GO at the stated gates. A new primary, changed economic
rule, public trust relaxation, D04/D07 decision or activation is not selected.

## 2026-11-15 UTC — G1 reward subconstruction

The separately authorized [reward-history construction and discriminator](dpos-b10-successor-reward-sufficiency.md)
rejects a concrete bounded-pin candidate with equal encoded Q and different
production entitlement acceptance. This finishes that negative construction
study; it does not close whole Gate 1 or either other gate. P7 remains PARTIAL.
