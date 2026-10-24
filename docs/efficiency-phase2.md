# CEC Efficiency Phase 2

Package: CEC-Efficiency-Phase2-v1.0.0. Frozen predecessor:
`5ed02f11e8f1e4dea4586127919ca17391fd74ef`, tree
`11dd16682e0db96c192d775c96976de4b2fe2950`. Isolated branch
`codex/efficiency-phase2-20261024`; evidence remains under its private
`.local/efficiency-phase2/` directory. Phase 1 and active S28 are preserved.
P2-BASE / P2-ISO: PASS; see `BASE-AND-ISOLATION.json` for exact retained
source/lock, ancestry, package, log and patch verification.

One dedicated release target, locked dependencies, Rust 1.98.1, four Cargo jobs,
two Rayon threads and one test thread. No network campaign or numerical
speedup claim. Implementation, tests, review and commit proceed sequentially.

## P2.1 — per-instance lazy proving key

P2.1-C / P2.1-P / P2.1-E: PASS.
NativeCrypto eagerly constructs the fixed Ironwood V3 VK. Its private OnceLock
initializes the PK only when common native or swap builders reach proof creation;
the PNDR test builder uses the same getter. No API, profile, dependency, verifier
service lock, cache, permit or genuine startup gate changes.

First proving use pays deferred PK setup, which repeats VK construction inside
Orchard. `ProofStarted` follows initialization; the proof span excludes setup,
while total build time and its preceding gap include it. Upstream construction
can still panic, now at first proving use. This does not claim faster proving.

Inspected node runtime/genesis loading uses checked verification. Lab and ABCI
genesis/payment generators deliberately prove. The PNDR S14 test suite builds
proof fixtures before even its named startup check. No intentional proving gate
was removed, and no whole-service prover-free claim is made.

Eight selected test executions passed, zero failures/ignored in successful
invocations. Checked startup used default features; profile rejection,
Send/Sync, shared first-use, genuine five-proof roundtrip (59 negative checks),
legacy warm verification, PNDR public verification, and checked-base refusal
used `pndr-ledger-candidate`. Ignored genuine cases were explicitly selected.
See `p2.1-{profile-fixed,send-sync,startup,sharing,roundtrip,verifier,pndr,checked-marker}`
JSON/log pairs. These are focused component checks, not a campaign or matched
performance measurement. Full swap scenario and broad suites were NOT_RUN.

Initial `p2.1-profile` failed compilation because unchanged predecessor
`swap_tests.rs` (blob `207bc62202da386a3e9567ae19a12787f8bff10a`) omitted the
rand_core 0.6 `RngCore` trait for existing OsRng calls. One test-only import
repairs that prerequisite. No production RNG or dependency change was needed.
Failure retained. Changed-file rustfmt and `git diff --check` passed.
Independent read-only review found no material issue, including the compile
prerequisite (requested gpt-6.1-sol/High; actual unexposed routing UNKNOWN).

## P2.2 — shared journal records and direct live acceptance

P2.2-C / P2.2-D / P2.2-E: PASS. CheckedRecords moves final record headers
into Arc storage without copying key/value buffers; checked size stays bound to
those immutable records. Returned/pending/committed preparations and recovery
batch clones share this owner. DB writes borrow the same records. One actual
record encoding remains; live append no longer reparses/decodes its own frame
or constructs a separate returned payload list. The encoded-to-frame copy
remains ephemeral. No second encoded history is retained.

Pending refusal, real encoding, sequence checks, post-sync typed transitions,
prepare/DB/commit sync order, fault hooks, poisoning and state publication remain
at their existing boundaries. Disk reopening independently validates actual
frames and decodes records; authenticated replay still regenerates and compares
the complete ordered list. Limits, +190 accounting, initialization, emergency
headroom and completion credits remain unchanged.

Seventeen selected test executions passed across seven invocations:
3 Phase 1 codec oracles, 2 new Guard tests (payload ownership, independent exact
frame/hash oracle, no live decode, disk reconstruction, 10 corruptions),
2 recovery-journal encoding/growth checks, owner/codec, 7 startup identity/tail
recovery checks, the new four-boundary genuine publication fault test, and
Phase 1's genuine ABCI durable initialization/live/credit/report/replay extension.
All use locked release `pndr-local-network-candidate`; required ignored tests
were explicitly included. See `p2.2-{codec,guard,growth,owner,startup,faults,durable}`
JSON/logs. The codec run's initial source inventory is supplemented by
`P2.2-CANDIDATE-SOURCE.json` for the new test files; later inventories include them.

Four fresh distinct signers share one newly generated public fixture, each with
its own original private history: Publish AfterPrepare/AfterDatabase/AfterCommit
occurrence 1, and Signed AfterPrepare occurrence 2. Each child reached SIGKILL;
these are four required fault boundaries inside one passing parent test, not
four ordinary passing child tests or a power-loss experiment. Recovery resumes
its own intent, verifies exact outbox/vote and DB image, preserves delivery on
reopen, then completes two exact retries with zero durable growth.

Independent read-only review PASS with no material findings. Formatting and
diff checks passed. Existing ledger/ABCI warnings remain. No unrelated native
writer/recovery/swap campaign was run. Private histories remain in this
worktree's `.local/p2-runs/`, `.local/store-startup-runs/`,
`.local/efficiency-phase2/guards/`, and `.local/efficiency-phase1/`; the latter is
new owned test output, not the retained Phase 1 worktree.

## P2.3 — exact completed-publication index

P2.3-C / P2.3-D / P2.3-E: PASS. Only the historical search is replaced.
The private BTreeMap stores a domain-separated digest and ordered compact
locations (batch index, record index, full u64 sequence). It borrows original
immutable event bytes for exact comparison, checks location/family/sequence-key
integrity, and scans complete collision buckets backwards for the latest exact
match. No payment/RC payload copy or persisted index is retained.

Creation starts empty. Live insertion follows successful prepare/DB/commit and
the AfterCommit fault boundary; failures remain poisoned. Startup recovers
pending history first and indexes only after authenticated replay regenerates
the identical ordered records. All current planning, vote/intent/outbox,
continuity, payment/event/RC row, delivery and return fences remain intact.

Seven selected test executions passed (five distinct tests, five invocations):
`p2.3-index` and `p2.3-index-final` each pass the two algorithm tests; the latter
also compiles removal of an unused variable left by extracting the historical
measurement helper. `p2.3-genuine` covers real receipt-only alternate RC knowledge,
first exact alternate Publish adding one event/no signature, no-growth retries,
eight concurrent retries, delivery, original-state index reconstruction, full
pending allowance, and poisoned return. It also verifies a post-commit failure
leaves the live index empty/failed while original reopen reconstructs it.
`p2.3-faults` reruns all four genuine boundaries with rebuilt-index assertions;
`p2.3-durable` reruns the affected Phase 1 durable initialization/live/credit
integration. Locked release, `pndr-local-network-candidate`, ignored genuine
selectors explicitly run, `CEC_P1_METRICS=1` for durable checks.

The deterministic mixed-history case visits 1 candidate instead of 101 batches
and 303 records, with identical selected sequence. Three locators occupy 72
represented bytes on this host; this excludes Vec capacities, digest keys,
BTreeMap allocation and RSS. Metadata grows with actual retained authenticated
Publish history, not a newly configured quota; collisions retain all locations.
This is structural search evidence, not a measured speedup. Historical timing
loops remain available but were NOT_RUN. Independent review PASS, no material
findings; formatting/diff checks passed.

## P2.4 — shared local EVM guards and claim recognition

P2.4-C / P2.4-T / P2.4-E: PASS. Base's existing engine-boundary feature
exports one small `evm_guards` module. Base and ETH pair wrappers use its funding
and disclosure checks, actual-body-write predicates, and one-transaction claim
recognizer. Missing/binding/time error precedence and exact public evidence
bytes/digest are unchanged. Each caller retains its own fixture feature gate,
repeated exposure checks, signing, gas/token accounting, RPC ordering and bounds.
Base commits at scan completion; ETH commits discoveries immediately and retains
its final current/poison check with unchanged-payload append coalescing.

Eleven selected executions passed across six successful invocations:
`p2.4-guards-corrected` (2), `p2.4-base-rpc` (1), `p2.4-base-pair` (3),
`p2.4-base-fault` (1), `p2.4-eth-pair` (3), `p2.4-eth-fault` (1).
Locked release; Base default/engine-boundary/local-fault-tests and ETH
normal/local-fault-tests are separate configurations. ETH's fault feature does
not enable Base's fault feature; caller-local bypass assertions pass in both.
No all-features invocation was used.

Tests obtain genuine opaque permits through durable SwapEngine accept/execute
using synthetic core observations and existing disposable test identities;
no permit constructor/bypass is added. They cover missing/wrong action, intent,
agreement and hashlock, actual deadline/freshness expiration and mixed-error
precedence. The existing socket test verifies the post-connection body boundary.
Real encrypted journals and bounded loopback mock RPCs distinguish both scan
commit cadences on a later malformed result, original reopening and successful
completion; ETH unchanged-payload and poisoning regressions also pass. These
are helper/orchestration checks, not external-chain or native-swap qualification.

Three failed development invocations are retained: `p2.4-guards` shortened the
wrong synthetic funding cutoff; `p2.4-guards-fixed` caught an incomplete tuple
edit at compile time; `p2.4-guards-final` used a freshness window that refused
before the intended callback. The corrected case uses actual FundExternal
latest_new_exposure and the existing four-second freshness fixture pattern.
Production deadlines/limits were never changed. Independent review found the
cutoff fixture mistake; correction and final source review PASS with no remaining
material finding. Formatting/diff checks passed.

## Pending units

P2.5-C/P/E, P2-FINAL and P2-HANDOFF: NOT_RUN. P2.5 implementation has not begun.
