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

## Pending units

P2.3-C/D/E, P2.4-C/T/E, P2.5-C/P/E, P2-FINAL and P2-HANDOFF:
NOT_RUN. No implementation of later units has begun.
