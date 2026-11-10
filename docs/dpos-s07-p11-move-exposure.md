# S07-P11: genuine source H+1 exposure after E

**PASS at genuine offline PR01-H source-exposure integration scope.** One fresh
signed history proves that the first source H+1 misconduct proof, finalized after
E, reaches collateral already moved to the destination. It preserves the original
result, power observation and E clocks through genuine owner realization.
This is one source event on the existing four-to-three verifier path. Multiple
incoming/two-event and nonzero-residual checks retain their earlier DATA scopes;
general native acceptance and whole S07 are not PASS.

## Actual trace and authenticated context

The existing S07-P3 four-operator fixture supplies one genesis delegator, moved in
full to the existing eligible destination. Source operator collateral remains
adequate. The existing genuine PR01-H test now shares its funded setup through E;
its old format/reopen checks and H-stage selector retain their scope. P11 uses that
same owner/proof path, puts its only Stage at the first assessment, and adds no
second move implementation or synthetic accepted/cleared claim.

| Actual boundary | Height | Signed seconds.nanoseconds |
| --- | --- | --- |
| Adopt / RequestMove | 2 / 3 | `101.000000123` / `102.000000123` |
| H post-reward economic settlement | 5 | `104.000000123` |
| Source duty; destination reward ownership | 6 = H+1 | `105.000000123` |
| Original E power and clock observation | 7 = H+2 | `106.000000123` |
| First source DuplicateVote inclusion; Stage/reopen | 8 = R | `107.000000123` |
| Genuine RealizeMove after the loss | 9 | `108.000000123` |
| Source removal; saved final state | 10 = R+2 = F | `109.000000123` |
| Signed authentication of F / changed LastCommit10 | 11 = F+1 | `110.000000123` |

The original source key's signed H6 duty has power 110,000,000. The test-only
single-proof driver creates two genuine conflicting precommit signatures; complete
native/CEC verification derives `VerifiedTimely`, `engine_expired=false`, one
offender with reference/attribution H6 and first finalization H8. No supplied
verdict/offender flag creates authority. There is no early-availability claim.
Native evidence identity/SHA256: `776595b8c9838f74588f42e08188900144c92c934b22d3c47888923836236ed2`.

Generated genesis keeps native evidence bounds 100,000 blocks, 48 hours
(`172800000000000` ns) and 1,048,576 bytes. Native age uses predecessor H7/time
`106.000000123` versus H6/time `105.000000123`: one block and one second. CEC uses
containing H8/time `107.000000123`, within the inclusive six-day H6 cutoff.
CEC's 4096 retained-block capacity is not the native age bound.

The specialized five-block/scripted-second S07 component is preserved. Fresh keys,
owner proofs, signatures, common evaluation, writer application and replay are
genuine. Cooperating isolated signers, scripted time and chosen inclusion are
COMPONENT assumptions, not live gossip, censorship or financial-availability proof.

## Fixed basis, actual coverage and money

The immutable H result has:

| Quantity | Actual quanta / private units |
| --- | --- |
| Extracted historical X | 42,958,047,418 |
| Destination conversion cost C | 42,958,047,418 |
| Residual quantity | 0 |
| Private destination v | 41,944,748,771 |
| Source remaining operator basis O, end H5 | 429,580,474,182 |
| Complete beginning-H6 source basis B=O+X | 472,538,521,600 |
| Nominal assessment N=floor(B/20) | 23,626,926,080 |
| Moved-origin obligation M | 2,147,902,371 |
| Operator obligation N−M | 21,479,023,709 |

The selected moved origin has no remaining source Bonded portion. Ordinary source
snapshot basis is O; the retained bridge contributes fixed X exactly once. Its
canonical physical scope reaches the original origin branch now at the destination.
With a nonzero residual the existing child-root IDs would control collection ties;
this genuine quote produced zero, and no extra proof was added to force one.

The independent expectation apportions N between the authenticated origin IDs
using largest remainders, with ascending raw IDs for ties. M is **floor(X/20)+1**
here, not a separate floor(X/20) assessment. Collection then apportions the actual
origin obligation over covered physical branch cash, using physical branch IDs,
not exposure-domain IDs. Actual H7 collateral covers both obligations fully.

R8 debits exactly **2,147,902,371 quanta at the destination** and
**21,479,023,709 at the source**. Held/residual outflow is zero. Other pools have
no penalty outflow. Locked Treasury increases by exactly 23,626,926,080 and retained
debt is zero. One complete source event and assessment remain; the destination has
no serious event. Thus this checks actual money, not just an event or balance drop.

Current moved cash before R is 43,338,655,417, already different from fixed C.
Its actual post-R value is reconciled exactly:

```text
43,338,655,417 − 2,147,902,371 + 189,086,444 ordinary R reward
= 41,379,839,490 quanta.
```

R's destination funding quote starts at H7 backing minus that exact debit. Event
quantization rebases economic shares to the remaining cash; actual reward,
commission and reserve/cost entries explain the final backing/reserve. The source
operator's result equals pre-R backing minus its obligation plus its normal R
allocation. The unrelated destination genesis operator increases in value under
normal R rewards; it is not assigned the source-origin obligation. Exact origin
M, destination outflow M, absence of other source-exposed destination origins and
the funding reconciliation isolate that debit from unrelated destination interests.

At H+1, the moved lot earns destination rewards. All source H+1 allocation reaches
its remaining operator interest, whose increase equals the actual source funded
allocation. The bridge adds no cash, shares or reward weight. Hamilton allocations
are separately checked against actual current authority at H6, R8 and F10.

At saved F10, pool/held/reserve stock **1,819,573,073,920** plus locked Treasury
**23,626,926,080** equals **1,843,200,000,000 quanta**: initial bonded stock
1,679,360,000,000 plus 40,000,000 actual reward atoms ×4096. Per-pool conservation
includes genuine move transfers and penalty outflows. Fees and native payouts are
zero; the ordinary note tree remains at two leaves. Basis is not extra cash, and
Treasury is counted once.

## Immutable ownership, clocks, retry and exclusion

The result key/body/vector, private v, source/destination and output metadata remain
unchanged through R8 loss, H9 owner realization and F10 reconstruction. E performs
no second move conversion/debit/issuance. The original E observation remains
`(7,106,123)`; strict liability deadline is 518506 seconds and upward-rounded
seven-day maturity/anti-chaining is 604907 seconds. Evidence time, realization and
reopen do not restart them. Ordinary Exits retain their separate E settlement rule.

The original MoveReserved claim feeds a genuine RealizeMove proof after the loss.
It confirms the original v/output lineage, with current backing reflecting the
collection. Exact confirmation is idempotent and the spent candidate refuses.
The existing E7 financial handover supplies all four old reports and four target
acknowledgements; fixture cooperation does not prove general old-validator availability.

At R8 the original writer is closed and reopened with the SAME fresh identity,
database, guard and private journal. Its exact input/native context/staged record
retries unchanged and commits once. The committed exact retry and later heights
leave one evidence record/event/assessment/debit/Treasury receipt. This is in-process
reopen, not power-cut qualification. No uncertainty lock, old signing history, debt
or pending right is reset.

The source is tombstoned by its first event at R8 but retains original already
promised power through R9. R10 filters it from the original vector, leaving three
members and zero source reward allocation. H10's authenticated LastCommit9 still
has four old-duty signers including source. Signed H11 carries three-member
LastCommit10 with no source duty. Rewards use current authority, so the old valid
H9 signature does not create an H10 source reward or an H10 absent-slot offense.
L01 remains observation-only.

## Independent final cut and focused evidence

F10 ledger/state, exact staking bytes and accounting are saved **before H11**.
Only the new public genesis/blocks/commits/rosters are copied. A fresh independent
loader/full native replay and fresh paged application reproduce the exact F10
state, roots, applied/spent maps, issuance/fees, staking bytes, original result/E
activation, event, accounting and three-member authority. `verify_follow_on_until`
then genuinely authenticates F10 through signed H11 and its changed last commit.
H11's newer post-state is checked separately, never compared as though it were F10.

A separately bound public copy missing the required H6 canonical reference block
refuses with `Observed { source: Native(Incomplete), ... }`. Optional validator
exports are not treated as required authority. No private owner/writer store is
copied, restored or opened by the independent replay.

The owning selector in
[`dpos_s07_p11_tests.rs`](../crates/cec-wallet/src/dpos_s07_p11_tests.rs) passed
**1/1 in 46.43s**, after a 45.04s compatible-cache build. It executed one fresh
journey: three owner action proofs, two unchanged genesis owner-instruction proofs,
nine registration/PoP/finalizer signatures, 42 native precommits plus two misconduct
signatures, 24 owner Reserve/Publish votes, and one four-report/four-ack handover.
Only R8 uses Stage/reopen. The first compile-only attempt failed at the JSON macro
recursion limit; splitting the test report into objects fixed it without changing
global limits. That failure is retained and created no runtime signatures/stores.

P6 early/missing-E/format, boundary snapshot and multiple-event DATA are reused at
their accepted scopes; the original PR01-H selector remains compiled and retains
its checks, but its separate financial journey was not repeated. P10's accepted
composite and both recorded collector failures remain unchanged and were not rerun.

One bounded independent Sol/High review compared the sensitive diff, actual root
run/result, accounting and duty/final-cut claims and found no material issue.
The reviewer performed no builds, tests, signing, services or writes and returned
ownership. Scoped formatting, whitespace, relative links/Bash syntax, compiled
source-input hashes and retained prior-report hashes were checked.

Root alone owns Rust builds with `CARGO_BUILD_JOBS=16` and Cargo `-j 16`, release,
locked/offline, canonical clang18 and the compatible DPoS target; runtime test thread
one, `RAYON_NUM_THREADS=4`, `GOMAXPROCS=2`. Matching observer/fixture bytes and source
pins were freshly verified, so no Go helper rebuild or cutover campaign was needed.

```sh
CARGO_BUILD_JOBS=16 cargo test -j 16 --release --locked --offline -p cec-wallet \
  --features pndr-local-network-candidate,local-fault-tests --lib \
  wallet_store::dpos_mixed_tests::exit_tests::s07::p11::genuine_source_h1_exposure_after_e \
  -- --exact --ignored --nocapture --test-threads=1
```

Select the verified `CEC_S07_OBSERVER` and `CEC_S07_FIXTURE_BIN` from the matching
private helper receipt before running. Artifact/source hashes and the actual result
are retained privately under `.local/s07-p11`; maintained publication reports bind
the source commit. No keys, witnesses, private stores or raw logs are published.

Selected baseline source `eaf39a978b84b63f5a1a9dc9a0a507a94967f0d2`; S07 profile
`f5570084872b5ef4f400ff6c7c31aa3c9f2a15c8b7b806eeebd89b939575226a`; engine
`94d77f9f51a72e2b7d832798859f6222f08028f8`. Rust 1.98.1 and pinned Go 1.27.1
remain selected. Ordinary Cargo outputs are mutable test binaries, not frozen
qualification artifacts; this executable and its exact source inputs were hashed.

| Actual selected artifact | SHA256 |
| --- | --- |
| Unchanged observer | `d12e2d255a4c3a799a4298bba0d7ef27e68a43d1e99b047b8235a4d7487c2825` |
| Reused matching test fixture | `6b95104da30ac72cd5ac901e0197497315f5715e28c2e01162b9c520a49c5dde` |
| P11 test executable | `8f3074ddaf1a241b5e81be1a91ec56da58398535ffe53b412ab7cd85f958c218` |
| Unchanged Cargo.lock | `7bd79841339c7f433dfe4044b681e19573923f73daa88bdb14fec31228b2668e` |

Executed source consensus key:
`a836450a405d3569f9105c482039ea9dd6697290bb807ac2daeec9d59ddff0b7`.
Original owner funding origin:
`80a23abe9be87b151d49276eefe054021e7eea2ca49a76291d2d4724dffeeb98`.
Original request:
`cfa9a6390ab7ac41718c8441574126d7074b07b39e9bf81f91b1b4cfddb5453a`.
Stable result key:
`ad5264ebe93edcd6cfad37eb677a3f6e90c9098d5dffd9cf584ce6dfec7a9f33`;
immutable body:
`c92cafeae3cb85ce0552f27033806a8127effc6b849537f1737af439873e93df`.
Saved F10 state hash:
`08ffbf2694f1c621eee34385ce5e812291aba70c0390c2731e354d4a161f9fab`;
H11's separately derived post-state:
`87c7af41a707594298c1009f9a4a33335bd0bde220ee3adcdffb57707150c786`.

## Remaining boundary

No economic amendment, verifier-set widening, native/provider/owner-service run,
old-store restart/migration, Treasury payout, real funds, public/default or wallet
activation, dependency/cap change, main merge or P12/S08 is included. OPEN-10
pin/clock/rollback/wallet integration and native qualification remain open. This
historical replay is not P8/P9 current-client authority or live censorship evidence.
Historical Z1/Z2 remain UNRESOLVED; punitive L01 and whole-S07 acceptance stay separate.
