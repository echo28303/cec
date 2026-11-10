# S07-P12: authenticated subsets and overlapping move exposure

This bounded change aligns the closed S07 observer with the ledger's existing
one-to-four active original-key rule. S06 retains three/four; fixed-set consumers,
original four-key genesis, weighted quorum/signatures, no reentry, complete history
and the staking scheduler's current/next comparison remain required. A count or
RPC vector cannot choose its own acceptance policy. H01 remains separate from
ordinary nonempty continuation.

The selected genuine history uses one full PR01-H move: Adopt H2, RequestMove H3,
H5 economic settlement, H6 source/destination duty, E7 clock/power observation,
source H6 evidence R8, destination H6 evidence R9, H10 realization through the
existing four-to-three financial handover, F11 two-member authority and signed
H12 authentication. Only R9 uses same-writer Stage/reopen/exact retry. F11 is saved
before H12 and independently reconstructed from copied public history and fresh
pages; H12's newer post-state is a separate result.

Each first event uses its beginning-H6 basis. The source adds fixed X through its
retained bridge; destination uses its actual post-H book before H6 rewards. Each
nominal assessment is apportioned by historical origin weights/IDs, then collected
from remaining physical cash with branch-ID ties. Two obligations do not create
another copy of collateral. Immutable H key/body/vector, private v/residual and
original E-based clocks survive both collections. Treasury receives actual debits
only; genuine debt is retained. No payout or forced residual/shortfall is added.

Financial handover remains unchanged. H10 requires every old report, including the
excluded source's report, and three target acknowledgements. H11/H12 create no new
owner operation; two-member financial readiness remains false. Cooperating test
signers do not establish general financial availability.

Scripted time/inclusion and cooperating fresh signers are COMPONENT assumptions.
Signatures, owner proofs, common evaluation, persistence/retry and signed replay
are genuine. This is historical inspection, not P8/P9 current-client admission,
live censorship, native/provider qualification or power-cut qualification.

P10/P11 evidence retains its recorded scope without another financial journey.
OPEN-10 remains open, L01 observation-only, Z1/Z2 UNRESOLVED and whole S07 not PASS.
No old-store restart/migration, economic amendment, financial-quorum change, real
funds, Treasury payout, public/default activation, dependency/cap change, main merge,
P13 or S08 is included.


## Executed result and exact accounting

**PASS at closed-profile observer implementation and genuine offline PR01-H
two-event integration scope. Financial operations below three remain refused.**

| Event | Historical H6 basis | Nominal/collected quanta | Moved-origin debit | Cumulative Treasury | Debt |
| --- | --- | --- | --- | --- | --- |
| R8 | 472,538,521,600 | 23,626,926,080 | 2,147,902,371 | 23,626,926,080 | 0 |
| R9 | 472,538,540,218 | 23,626,927,010 | 2,147,902,371 | 47,253,853,090 | 0 |

The source has two historical origins. Destination's seven H6 origins include its
genesis operator, five funded commission origins and the moved origin. The
independent test book uses authenticated genesis/funding/commission identities,
shares, costs and Hamilton revaluation, and is checked against real H5 backing,
supply and owner values before H6 rewards. Source fixed X is 42,958,047,418 quanta;
destination H6 moved cash is 42,958,047,417 (one quantum of lawful revaluation).
They are not interchangeable bases. Actual C=X, residual=0, private v=41,944,748,771.
No extra proof forces a residual or scarce collateral.

Moved cash follows actual collection and normal rewards:

```text
R8: 43,338,655,417 - 2,147,902,371 + 189,086,444 = 41,379,839,490
R9: 41,379,839,490 - 2,147,902,371 + 187,631,048 = 39,419,568,167
```

R8 charges the source operator 21,479,023,709 and the moved origin 2,147,902,371;
no other destination origin owes source misconduct. R9 charges the destination's
actual H6 origins, including its operator's 20,974,754,572 and moved-origin
2,147,902,371. Later commission origins owe neither historical event. Exact
largest remainders, physical branch debits, funding/rebase/commission/reserve and
per-pool conservation are checked; this is not two uniform floor(X/20) charges.
Both nonoffending pools have zero penalty outflow. Source collection is unchanged
by R9 and the exact committed retry; both events remain distinct and fully collected.

At saved F11, stock 1,812,330,146,910 + locked Treasury 47,253,853,090
=1,859,584,000,000 quanta = initial bonded1,679,360,000,000 +44,000,000 actual reward
atoms*4096. Fees/payouts0; ordinary tree remains2. Neither basis nor debt is extra
cash. Immutable result key/body/vector/private outputs and E=(7,106,123) survive;
strict deadline518506 and rounded seven-day maturity604907 do not restart.

Source/destination proofs are distinct genuine DuplicateVotes for H6/time105.000000123,
first included at H8/time107 and H9/time108, both VerifiedTimely/not engine-expired.
Actual native predecessor ages are1 block/1 second and2 blocks/2 seconds. Genesis
bounds remain100000 blocks/48h/1048576bytes; CEC six-day inclusion rule is separate.
No early-availability/censorship claim is made.

At H10 financial handover actually supplies4 old reports and3 target acks; the
source report is retained. Genuine RealizeMove uses the original pending claim,
confirms immutable outputs idempotently and refuses spent reuse. Source exclusion
is H10, destination H11. H11 LastCommit10 has3, H12 LastCommit11 has2; rewards use
current authority. Both surviving writers' actual status.ready=false with retained
financial tag10 and effective target12. No two-member handover/owner proof/action
is attempted and cec-core financial rules are unchanged.

F11 state `19cbee87967d76ca581ddc943e78e5df429cc53a921937143aa37548932e23c9` was saved before H12. Copied public-only history,
fresh full/paged replay and signed follow-on verification match that exact cut.
H12's separate post-state is `7dbccacb0a8404dc6e586b4af3cfdfba11da4b7724b40c8b10d513f71003260c`. A separately bound copy
missing blockH6 refuses Native(Incomplete); optional validator exports are not
falsely required. No private owner/writer history is reconstructed or reset.

## Checks, source binding and review

The first focused Go invocation retained10 other top-level passing groups but
failed the singleton fixture's tip+1 export lookup. The correction authenticates
that promised export against signed tip.NextValidatorsHash, while historical sets
use their own signed ValidatorsHash. The affected singleton rerun passed; its
history covers4->3->2->1, full/all suffixes, closure/finalized/live evidence,
original slots/no reentry/foreign/duplicate/zero/width/overflow refusals and strict
signature/quorum checks including exact two-thirds refusal. S06 remains3/4.
Passing unchanged groups are reused, not relabeled as fresh execution.

Rust **5/5 PASS in10.71s**, after1m49s build: DATA mode/vector/refusal checks plus a
genuine signed small-set history accepted by the native reader and rejected by
unchanged Rust scheduler comparison for unauthorized current/next power updates.
The wallet journey **1/1 PASS in72.25s**, build1m20s, with3 owner action proofs,
2 genesis owner-instruction proofs,9 registration/PoP/finalizer signatures,
43 native precommits,4 misconduct signatures,22 Reserve/Publish votes (8+8+6),
one4-report/3-ack handover and R9-only Stage/reopen. No financial rerun occurred.

Root is sole build owner, Cargo16/environment16, locked/offline release,
compatible retained target/canonical clang18; runtime thread1/Rayon4/GOMAXPROCS2.
Go uses the maintained isolated builder and its pinned module/toolchain caches.
The source economic profile, codecs, engine, dependencies and all other artifact
locks retain their identities. Only the S07 helper lock is rebound to actual bytes.

| Selected artifact | SHA256 |
| --- | --- |
| Updated S07 observer | `5d134357ec9e130bc0d3d619d3bd453b35174e9c8a1862996723752a029f5588` |
| Updated test fixture | `3a65aea9e20d46d1d7d8627cc320c94dc28e9c9c483040210f9183d7a8c8ea1e` |
| Rust observer test executable | `4a2034f43bba51cf18576e1722a4eda64089e962925acdd12b55c1be86aab869` |
| Wallet test executable | `03e6febf63ee67727b3ae55e72fb34b62a9f3242eafce838ad62bbb4914a2cc6` |
| Unchanged Cargo.lock | `7bd79841339c7f433dfe4044b681e19573923f73daa88bdb14fec31228b2668e` |

Engine `94d77f9f51a72e2b7d832798859f6222f08028f8`, profile `f5570084872b5ef4f400ff6c7c31aa3c9f2a15c8b7b806eeebd89b939575226a`;
matched baseline source fedb0b73a7be7ccbdf33847d61b16dea6406203d. Ordinary mutable
Cargo outputs are identified by actual hashes, not called frozen qualification
artifacts. Source/input/result hashes, failed/passing logs and publication/cleanup
receipts remain private under.local/s07-p12. No keys/witnesses/raw stores/logs are
published. One bounded independent review compared the sensitive diff, actual logs/result
and final claims; no material defects were found. Reviewer performed no builds,
tests, signing, services or writes and returned ownership. P10/P11 and old DATA scopes are unchanged.


The owning wallet selector is in
[dpos_s07_p12_tests.rs](../crates/cec-wallet/src/dpos_s07_p12_tests.rs):

```sh
CARGO_BUILD_JOBS=16 cargo test -j 16 --release --locked --offline -p cec-wallet \
  --features pndr-local-network-candidate,local-fault-tests --lib \
  wallet_store::dpos_mixed_tests::exit_tests::s07::p12::genuine_two_h1_events_and_successive_exclusions \
  -- --exact --ignored --nocapture --test-threads=1
```

Select matching CEC_S07_OBSERVER/CEC_S07_FIXTURE_BIN from the private verified
helper receipt. Rust observer selectors are observer::dpos_native_input_tests and
observer::s07_p12_observer_tests (include ignored signed component). The isolated
helper builder used a fresh candidate lock under.local/s07-p12; default/S06/swaps
locks and historical executables were not replaced. No standalone public-tail or
P10/P11 financial selector was rerun.
