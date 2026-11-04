# Efficiency03 offline callback measurements

Historical implementation/evidence note. [NAM-S11](../../cec-support/reports/CEC-NAM/S11/SUMMARY.md)
removes superseded monetary, recovery, swap and archive paths described here.
Retained results keep their original source/scope; use [current formats](current-data-formats.md)
and the [NAM contract](nam-contract.md) for supported execution.


This report compares a frozen prechange runtime at
`23750dd3a8c6ef2c4cbf0a9f567f89f514dd7413` plus test-only instrumentation
against the candidate. It is an offline CEC callback component measurement over
one exact genuine PNDR payment. It does not establish network throughput,
engine mempool-lock duration, activation or payment delivery.

The baseline is not the Efficiency02 selection reference: that reference shares
candidate crypto and is retained only as a selection/effects oracle. The public
fixture is the retained Efficiency02 `pndr-public` fixture, manifest SHA-256
`0ff988d54b382a7c6904eb2689b6454b8b12c1706d3a3487390462910c43d71f`.
Its checkpoint entry is 8,420 bytes. Loading verifies every manifest-bound file.
No retained private S23 data, signing state or native network was opened.

## Method and evidence

Both arms use release profile, locked dependencies, `pndr-local-network-candidate`,
`CARGO_BUILD_JOBS=4`, `RAYON_NUM_THREADS=2`, and worker widths 1 and 2.
Each of six cold/warm serial samples executes actual `CheckTx(New)` then
`CheckTx(Recheck)` then `PrepareProposal`. Setup, fixture loading, checked native
startup and a fresh independent native oracle are outside timing. CheckTx timing
includes identical request construction; PrepareProposal requests are constructed
before its clock starts. The warmed
regime first executes the same callback sequence. Each measured sequence checks
one offered/selected exact payment, three service requests and three current-root
checks. CheckTx instrumentation independently counts its two state checks.
Current-root counters are not an exhaustive count of ledger validity predicates.

A fresh checked crypto instance independently verifies the selected payment for
every serial sample. The prepared comparison covers all public checkpoint fields,
every delta field and activated ordinary ledger state. The app parent is unchanged.
A stale-parent test activates the genuine payment, then demonstrates rejection by
New/Recheck, empty PrepareProposal selection, candidate-parent miss and unchanged
committed state. Existing Efficiency02 tests continue to check offer ordering,
byte/count limits, exact selected bytes/effects and absence of selected-entry
second-pass verification.

The bounded concurrent case starts four actual CheckTx callers at a barrier for
cold/warm regimes at both worker widths. It records all call wall durations,
proof/authorization counts, hits/misses/joins/evictions, CPU-budget waits and
retained charges; acceptance, unchanged parent and zero active/queued/flight/waiter
state are asserted. Concurrent waiter durations may overlap.

The host continued running browser, VM and other Codex processes. Our heavy builds
and these measured runs were serialized; no cargo/rustc process was observed near
the baseline timed run. This does not claim exclusive host CPU use. Wall timings
are monotonic elapsed time, not CPU time. Retained bytes are service accounting,
not process RSS or peak allocation measurements.

All exact commands, exits, fixture/source hashes, original owner dirty filenames
and bounded process observation are under `.local/efficiency-03/`. The detached
baseline worktree is `../efficiency-03-baseline-20261022`; it retains only test
instrumentation and is uncommitted. Its executable provenance includes touched
source hashes and Cargo.lock/toolchain/configuration identity. Complete patches
are retained separately, including untracked harness source.

The first immutable serial baseline build is
`29919276e98aca8473a9124aacf4d140b97d87f676aab194e50d5fa74ff1441a`,
role `efficiency03-baseline`, object SHA-256
`c70bc3034061a87eaf7fb9960fd411516c38d59bf5f4c3ce5987b198fb778009`.
The additional concurrent baseline build is
`775af201db3fb4bd2cd9f779aca4de86924e247ae76df534bac8cee090b61fee`,
role `efficiency03-baseline-concurrent`. Both are verified independent objects in
the canonical artifact store, not links to mutable compiler outputs.

## Prechange results

PASS: serial callback measurement and stale-parent rejection (2/2 tests),
24 serial samples. PASS: concurrent callback measurement (1/1 test), four regimes
and 16 measured concurrent calls. Every serial sequence uses 3 native proofs and
9 native authorizations, with 3 current-root checks. Every four-call concurrent
case uses 4 native proofs and 12 native authorizations, with 4 current-root checks.

| Workers | Regime | Serial median callback sum, ms (6 samples) | Four-call maximum wall, ms (1 case) | CPU-budget waits |
| --- | --- | ---: | ---: | ---: |
| 1 | cold | 35.955391 | 50.022536 | 3 |
| 1 | warm | 35.874264 | 50.926843 | 3 |
| 2 | cold | 35.795321 | 43.639896 | 2 |
| 2 | warm | 35.934227 | 40.984251 | 2 |

## Candidate results

PASS: Efficiency02 genuine callback/selection/boundary regressions 3/3, including
Legacy and PNDR exact prepared/state equivalence and no selected-entry second pass.
PASS: 3/3 Efficiency03 genuine callback tests, 24 serial samples and four concurrent regimes
(16 calls), including independent-native prepared/state equivalence and stale
committed-parent rejection. The immutable candidate build is
`ca0a7cf4b1217a490cc3bd0a8f82bbcd51b110b4f7d2908a56301943d918130a`,
role `efficiency03-candidate`, object SHA-256
`56aba8ca812de660e0fa99d7a0b0431fb30cced3a29cb6a8bd24fe877a31fa99`.

| Workers | Regime | Baseline serial median, ms | Candidate serial median, ms | Baseline four-call maximum, ms | Candidate four-call maximum, ms |
| --- | --- | ---: | ---: | ---: | ---: |
| 1 | cold | 35.955391 | 13.439627 | 50.022536 | 11.958303 |
| 1 | warm | 35.874264 | 2.025160 | 50.926843 | 0.129852 |
| 2 | cold | 35.795321 | 13.398833 | 43.639896 | 14.025722 |
| 2 | warm | 35.934227 | 1.977291 | 40.984251 | 0.136034 |

Each candidate cold serial sequence performs 1 proof and 3 payment
authorizations, then reuses evidence twice; each warm sequence performs zero
proofs/authorizations and has three hits. Every sequence still has 3 requests,
3 parses and 3 current-root checks. Cold concurrent calls perform 1 proof and
3 authorizations, with 1 miss and 3 joins; warm calls have 4 hits and no native
jobs. Both concurrent regimes have zero CPU-budget queue waits. Each candidate
scenario retains one charged 16,896-byte service entry; baseline PNDR retention
is zero. All final active/queued/in-flight/waiter counts are zero. These charges
are retained service accounting and exclude caller-owned data.

Receipt certificate verification remains separate: both arms have 6 cold serial
signature calls and zero warm calls. Four cold concurrent baseline callers have
24 certificate signature calls; candidate observations have 24 at width 1 and
21 at width 2 due concurrent certificate-cache timing. Warm cases have zero.
There is no claimed deterministic certificate signature reduction.

`.local/efficiency-03/matched-measurements.json` retains all 48 serial samples
and eight concurrent cases. `matched-summary.json` includes per-callback medians,
min/max serial ranges, actual counts, waits and retention. Full cache eviction and
retention-limit correctness are covered separately by the crypto service tests;
the four-call case is a bounded concurrency comparison.

The single-flight count assertions describe these normal-load cases. Consensus
priority and capacity fallback can legitimately perform an independent cold
verification and duplicate work under overload; the implementation does not
promise exactly one proof for every duplicate under every load. CheckTx scheduling
policy is unchanged. Controlled crypto eviction tests use reduced test-only
item/byte limits and are not a production 2,048-item occupancy benchmark.

## Controlled service pressure

The separate genuine crypto test `genuine_pndr_warm_cold_invalid_context_roots_and_eviction`
sets a one-item limit, inserts Legacy evidence to evict PNDR, then replays PNDR.
It asserts one additional native proof after eviction, two cumulative evictions
and one retained item. Its published item-counter snapshot also includes preceding
negative-context/signature cases, so that cumulative snapshot is not an isolated
three-call workload. The independent byte-limit window resets the service and
sets one-entry charge (16,896 bytes for this crypto vector): original PNDR,
different PNDR, original PNDR uses 3 proofs, 9 authorizations, 3 misses, 2 evictions
and retains one 16,896-byte item. Zero-item retention forces two identical calls
to do two proofs and six authorizations while retaining zero bytes. These are
controlled correctness/work comparisons.

A separate test-only followup measures one paired direct verifier call after
eviction against independent cold verification of the same vector, with native
work asserted at 1 proof and 3 authorizations on each path. Item limit 1, width 2:
evicted call 11.392115 ms, independent cold 11.352892 ms. Byte limit 16,896, width 1:
evicted call 11.407454 ms, independent cold 11.468437 ms. Each path has exactly
one observation per case, so this establishes bounded direct-call behavior and
latency rather than a performance distribution. Artifact SHA-256 is
`5d06c54bc1d2ac2adc0b9807d461eafacb83ea2499873f0b1244d2b718f21731`;
`.local/efficiency-03/crypto/eviction-latency.json` retains the actual paired
observations. ABCI eviction latency and full production occupancy are NOT_RUN.
Counters and exact assertions are in
`.local/efficiency-03/crypto/native-counters.json` and
`crates/cec-crypto/src/verification_pndr_tests.rs`.
