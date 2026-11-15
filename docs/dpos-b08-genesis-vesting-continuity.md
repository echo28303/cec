# B08 genesis, vesting and continuity

Todd explicitly approved the preliminary D05/D06 scope in
`CEC-DPoS-B08-v0.1.0/OWNER-DECISIONS.md` in the initiating B08 message on
2026-11-14. This approval authorizes this parameterized synthetic local backend
implementation, focused verification and separate `codex/dpos` publication.
The packet's proposal alone and the earlier B07 completion did not authorize it.

D06 selects synthetic test allocations only for the initial public testnet.
Test balances and participation create no mainnet allocation or claim rights.
Release recipients, release details and activation remain separately gated.
Final public D05 numerical configuration remains OPEN for B10/T01/T04; D04,
D01/B09 and D07/B10 remain separate gates. No real distribution is selected.

The accepted source/support pins are
`a2dd45d6b6d5498c75777d62fc3ff1c1e3d24516` and
`e3b21766de6bb4a8a92beda775db323c628b1008`. The verified retained topic worktrees
already contain their later main adoption at source
`6e2075d210030da9c3c9e9e0607e7846d25315fd` and support
`c9af2f28b82ea8e5b6976efae6b999437b8aaa94`. B08 preserves that delta and both
mains; no new merge, sync or historical custody conversion is selected.

## Implementation and verification contract

The complete selected outcome has three parts: reproducible genesis publication,
once-only owner-authorized delivery of already-issued locked value, and one
explicit obligation-preserving current-format snapshot boundary. A partial or
component-only result leaves **3 backend + 4 testnet**. Only a full selected B08
PASS changes the remaining count to **2 + 4**.

Reuse the existing partition, supply, monetary evaluator, durable writer,
protected wallet material and B07 runtime/drain. A tranche delivery must consume
an original right and append the owner's native output atomically. It must not
increase issuance or acquire a new administrator. No separate vesting service,
mint authority, signing journal or generic migration framework is selected.

The implementation and selected results below bind the exact fixture parameters,
publication/reconstruction procedure, supported format pair and actual evidence.
The original primary root is exclusively `.local/dpos-b08/native-01`. Its exact
parameters and prospective resource calculation were durable before its first
proof or signature.

## Frozen synthetic fixture

The B08-only profile is
`ffe42213be2fae2797a55b6e165cb07c4fc0ce4a328c058c68ca0b6de51f7de3`.
Its height and schedule coordinates are authenticated independently of wall time.

| Parameter | Selected local value |
| --- | --- |
| Block interval / epoch | 12,000 ms / 5 blocks |
| Initial height / schedule origin / interval | 1 / 0 / 1 block |
| Tranche 1 / tranche 45 eligibility | Heights 1 / 45, inclusive |
| Positive self-bond floor | 10 CEC at fixture precision 0 |
| Native height horizon | Strictly below 64 |
| Financial transition domain | 16; at most 12 epoch cuts through height 60, plus four reserved slots |
| Payments | 16 per origin, 512 globally; two selected deliveries, no new claim/exit branch |
| Writer journal envelope | 64 GiB per original writer, retaining the existing resource guard |
| Service bounds | At most three SAME-fixture invocations; 1,200 s each, 180 s cleanup reserve; 3,600 s aggregate |

The compressed schedule is synthetic; it is not monthly. Initial issuance remains
200T CEC, with 150T public and 50T PeerLync. PeerLync has 5T initially unlocked
and 45T locked in 45 separate 1T rights. Future issuance remains 800T. Precision 0
means one atom per CEC in this fixture; the owning supply conversion remains
checked at other supported precisions. Delivering rights 1 and 45 leaves the
other 43 rights unconsumed. Delivery adds no subsidy or newly issued value.

The B08-only capacity derives maximum intent/projection/transition/ACK/report/
manifest/completion byte bounds of 26,112 / 4,517,944 / 2,803 / 2,931 /
21,300,122 / 21,700,538 / 21,794,488 respectively. Two retained completions occupy
at most 43,588,976 bytes within the existing 64-MiB control upload envelope.
These finite bounds are selected before primary fixture signing. Existing B03,
B04, B07 and production/global profiles keep their original meanings and limits.

## Receipt and cutoff trust

A finalizer signature proves adoption of a particular instruction set. It does
not prove globally timely receipt, completeness of submissions or censorship
resistance. The selected receipt recorder and finalizer are trusted for the
published receipt ordering and freeze. Owners must inspect the complete proposed
bundle before freeze, check their allocation and exact selected revision, retain
their old signed revisions and receipt evidence, and challenge omissions or a
wrong selection with those roles before adoption. A missing old valid revision
does not prove it never existed. B08 selects no real cutoff date, global clock
attester, new issuer, committee or override authority.

## Bounded execution

After focused preflight and one independent affected-path review, at most three
invocations may use the SAME primary fixture. Each lasts at most 1,200 seconds
including 180 seconds reserved for cleanup; aggregate elapsed is at most 3,600
seconds. Enrolled height, financial, byte and operation bounds remain binding.
A failure requires stopped diagnosis and reconciliation of all original effects
and private histories before a compatible continuation. Completed payments are
never repeated to repair collection. Collector corrections are observation-only.
B07's PENDING_UNKNOWN and all earlier evidence remain retained and unopened.

Public state sync never restores private signing history, owner openings or
writer authority. Any signing resume requires the SAME complete retained private
histories and ordinary exclusive-custody guards. The selected boundary grants no
D04 exceptional repair, reset, custody clone or historical legacy conversion.

## Published inputs and reconstruction

`cec_nam::genesis_publication::Draft` records canonical signed instructions in
contiguous local receipt order. A valid higher revision supersedes the prior
selection; old signed revisions remain in the receipt archive. Duplicate, stale,
wrong-owner and crossed-context submissions receive their actual disposition.
Changing an instruction's destination requires its owner's new authorization.
The existing finalizer freezes and adopts the selected set; post-freeze updates
refuse. Owners can inspect `Draft::receipts()`, verify their signed instruction
against `instruction_context()`, compare the selected revision and retained
receipt, and challenge an omission before the finalizer freezes/adopts it. A
finalizer must resolve that challenge before signing, or leave the campaign
unadopted. No signature proves that an unrecorded submission never existed.

The complete `CECGP1` network publication contains the signed `NAMPB1` input bundle
and the full canonical network descriptor. It carries allocation source/class/
precision, registrations, instruction revisions/dispositions, campaign/rules/
cutoff policy, finalizer, schedule, profile and initial-height bindings. The inner
finalizer adopts that instruction publication. The existing independent
`InitializationTrust` selects the actual descriptor, proof, policy and genesis;
the bundle cannot select its own trust pins or consensus roster.

`cec_ledger::genesis_publication::reconstruct` authenticates the inner genesis
once and reuses that checked immutable result in the ordinary initializer. The
ordinary descriptor, staking, tree, accounting and state checks remain. The
standalone read-only verifier consumes the complete bundle and separately chosen
trust JSON; it accepts no producer ledger or previous success report:

```sh
CARGO_BUILD_JOBS=16 cargo run --release --locked --offline -j 16 \
  -p cec-ledger --features pndr-local-network-candidate \
  --example verify_genesis_publication -- \
  docs/examples/dpos-b08-genesis.bundle \
  docs/examples/dpos-b08-genesis-trust.json
```

The example is synthetic public input. Independently obtain/check the expected
trust selectors before using the same interface for another campaign. The
lower-level `cec-nam` example can also generate a separate synthetic receipt/
revision demonstration; it alone does not select a full network descriptor.

## Delivery and protected material

`Kind::Vesting` binds the original locked allocation, tranche, eligible height,
native genesis/config/profile, exact native output and zero fee to a genuine
owner-knowledge/output proof and its exact body intent. The shared evaluator
atomically consumes that original source and appends the owner's note. Each of
the 45 rights has a distinct source digest in the existing durable consumed set;
claiming tranche 45 does not consume tranches 2–44. There is no new mutable vesting
counter, note database, issuer or financial engine. Existing stored genesis
counter fields keep their original meaning; current delivered facts derive from
the checked consumed rights and committed outputs.

Cryptographic validity is separate from current admission. Eligibility comes
from authenticated committed native state; proposal preview cannot persist it or
create a note. Early or consumed rights refuse at admission/evaluation. Exact
committed retries return the retained result where supported; changed outputs
need a new valid owner proof and still cannot consume an already used right.

The existing protected archive API retains the exact intent before proving and
the exact candidate/opening afterward. Its owning consumer checks the delivery
identity, source, amount, commitment and actual inclusion, then borrows the checked
ledger's note witness to demonstrate ordinary spending. Public replay cannot
recover the seed/opening. Missing, partial, wrong-key or inconsistent protected
material refuses. The one spendability proof is selected once under fixed private
custody; later stopped collectors only verify those same saved bytes.

## Specific snapshot boundary

The supported fresh-B08 pair is `cec-paged-ledger-dpos-p2-v2` JSON to positional
binary `CECDPS03/dpos-p2-v3`. `PagedLedger::open_b08_snapshot` requires an explicit
version and exact B08 profile. This is an encoding change, not an assertion that
the encoded descriptor hashes stay equal. Subsequent descriptor export retains
the selected encoding. Other versions and historical fixture conversion refuse.

`cec_abci::b08_snapshot` derives an in-memory anchor only from the pinned native
verifier's complete replay and genuine signed F+1. It checks every selected index
row/tree witness and complete registry/staking/rights state against that replay,
including consumed sources, monetary counters, claims and liability clocks.
Snapshots and file hashes supply data integrity, not independent chain trust.

The offline selector holds an exclusive lock, retains synced `ORIGINAL-p2-v2`
and `PREPARED-p2-v3`, checks the deterministic round trip, and atomically replaces
`CURRENT`. An interruption before selection leaves the original selected state.
An importer can observe public state; it receives no financial or native signer.
`B08WriterContinuity` joins a normally reopened original writer to its SAME full
private journal, key/nonce/sequence/hash and original database/journal inodes.
It is an expected private continuity value, not a recovery authorization token.

The compact regression carries a consumed first tranche and an actual pending
original transfer through interrupted selection, cutover and reopen, then completes
that same financial original once. Its clock and starting coordinates are signed
offline component DATA. The separate near-exhaustion and nondefault-initial-height
checks do not claim a fabricated live subsidy history. Snapshot import does not
resume native consensus signing.

## Simplification and source identity

Delivery reuses the consumed-source set and native note path; publication reuses
the owning partition checks; snapshot selection reuses the existing page and
private writer guards. No separate vesting service, mutable bitmap format or
generic legacy converter was added. Checked genesis data is reused across the
publication/ordinary initializer boundary rather than proving it twice.

NAM proof provenance includes exact source bytes. During stopped preparation,
formatting reordered the new `vesting` module declaration and correctly changed
the derived profile. Restoring its exact original declaration order reproduced
the original proof identity without changing state, keys, genesis or consent.
The retained B08 source uses that order. Check that file with
`rustfmt --check --edition 2024 --config skip_children=true,reorder_modules=false crates/cec-nam/src/lib.rs`;
format before deriving any future immutable fixture. The retained failure and
exact source-profile reconciliation remain private evidence.


## Final selected result — 2026-11-14 UTC

**FULL SELECTED LOCAL B08 PASS; 2 backend + 4 testnet remain. D04 OPEN.**
Actual native tranche1 delivery committed at15 and tranche45 at49, each once.
Their inclusive eligibility heights remain1/45; delivery is a separate event.
F53 authenticated by signedH54 proves both outputs, exactly43 undelivered rights
(43T CEC) and zero issuance from delivery. Issued value is200,000,212,000,000 CEC:
200T initial plus53 ordinary4M subsidies. The final consumed bitmap contains
only bits1/45. Normal historical keys/powers, claims, liabilities and records
remain in the owning state.

Invocation1 lasted622.253149s and preserved a known NOT_READY at the epoch45
admission boundary. First delivery15 remains accepted; no last-tranche duty or
output existed. All owned processes exited0/reaped/no force; emergency reaper
signalling remains FAIL_CLEANUP rather than an explicit clean-drain PASS.
Stopped F44/signed45 and all four normal writer audits established the exact
unchanged original, full signing custody and zero hidden last-candidate duty.
The corrected continuation waited for actual ready/native/financial/sync facts
away from a boundary and submitted only that original45. No proof, output,
genesis, schedule, key, used envelope or completed money was replaced.

Invocation2 lasted180.009411s with explicit financial drain, native exit while
ABCI remained available, then application join. Aggregate802.262560s is below3600;
no third invocation was used. Final original writer/native heads are54, all
financial-ready. All owned processes and24 TCP endpoints closed; stopped readers
acquired/released original locks. No post-barrier writer sequence change occurred.

Encrypted archive-only recovery verified both output/opening/receipt associations;
one fixed owning ordinary-spend proof passed without submission. Missing/wrong/
partial material refuses, and collection corrections use only its retained bytes.
Unsigned intents, unsigned continuations, pending outboxes and active reservation
rows are zero for both originals at exit. Historical local-reservation and
financial-dependency records are retained; they were not erased to report closure.
The other43 rights and normal reward obligations remain accounted.

The public genesis example independently reconstructed the full ledger. The
nonempty snapshot pair passed with an original pending transfer, same complete
financial history and interrupted selection. Its scripted clock/nondefault height
and subsidy-exhaustion boundary checks remain component evidence. The prior
failures and one bounded independent review/corrections are retained privately.
No broad wallet/provider campaign, public configuration qualification, physical
fault qualification, real distribution, D04 repair, main merge, release/deployment
or activation is claimed. D01/B09, final D05, D07/B10 and T01–T04 remain separate.

## B10-P3 explicit delivery admission

The independent [P3 supply/vesting extension](dpos-b10-supply-vesting-admission.md)
passes explicit NoExpiration/ThroughHeight into the maintained vesting producer
and protected intent. Exact pending archive reopening authenticates original
material without granting inclusion or spendability; the existing committed
archive/spend-witness checks still require actual delivery. Historical B08 calls
explicitly select HistoricalNam2. B08's used rights, schedule, capacity and original
report above are unchanged; P3 uses its own synthetic context and private root.

P3 remains PARTIAL at its retained F25/F26 authority boundary; see its linked note
for the exact demonstrated scope and corrected-fixture NOT_RUN limitation.

The separately owner-authorized fresh P3 F1 selection now passes the complete
supply/vesting admission-continuity component contract, including F25/F26 and
final reopen. The original partial run above remains retained; see the P3 note.
