# CEC Efficiency Phase 2

Historical implementation/evidence note. [NAM-S11](../../cec-support/reports/CEC-NAM/S11/SUMMARY.md)
removes superseded monetary, recovery, swap and archive paths described here.
Retained results keep their original source/scope; use [current formats](current-data-formats.md)
and the [NAM contract](nam-contract.md) for supported execution.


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

## P2.5 — shared private reads and bounded Age plaintext

P2.5-C / P2.5-P / P2.5-E: PASS. Existing dependency cec-swap-core now
exports the small private_io helper. EncryptedJournal, wallet secret_store and
indexed_store delegate their equivalent leaf reads and generic bounded Age
decryption. Four explicit error classes map exhaustively into the existing core
and wallet errors. Opened-FD regular-file/owner/mode checks, O_NOFOLLOW and
O_NONBLOCK, metadata refusal, limit+1 reads, post-read refusal, authenticated Age
errors and Zeroizing plaintext ownership remain. The generic helper checks
limit+1 overflow; no ciphertext-wide precheck is imposed on other callers.

Secret-store retains its ciphertext precheck and 64/65 MiB plaintext/ciphertext
limits; journal limits remain 16/17 MiB. Indexed generic bounds remain at their
call sites. Its specialized object/job decoders and counter update points remain
local and unchanged, including the 2 MiB object and 128/192 KiB job limits.
Wallet ancestor checks, exact 0400/0600 readers, PID-aware locks, atomic writes,
fsync, encrypted envelopes, restore/export and retention rules are unchanged.
Indexed generic reading now obtains the size observation after the common
opened-FD permission check, matching the other two readers; the post-read bound
still handles concurrent growth. No format or storage migration occurs.

Twelve selected executions passed across six invocations, locked release with
default features: `p2.5-io` (2), `p2.5-journal` (1),
`p2.5-wallet-enrollment-fixed` (6), and `p2.5-indexed-{stage,lock,read}` (1 each).
Tests cover real Age authentication/limits, permission/error precedence,
controlled post-metadata growth, FIFO refusal without blocking, stronger wallet
ancestor policy, enrollment retry/refusal, journal single-writer persistence,
encrypted restore-stage refusal on changed archive/head, lock error classes and
real ciphertext reachability/deduplication accounting. The S28-named indexed
case uses fresh small synthetic state here; it does not run active S28.

The first enrollment invocation retained five passing existing tests and one
failed new test: setup omitted the required parent for the deliberately
nonrecursive directory API. Corrected test setup passed; production was unchanged.
Independent review PASS, no material findings. Changed-file formatting and diff
checks passed. The extraction removes three duplicate generic read/decrypt
implementations in favor of one; it claims no new I/O reduction or measured
latency improvement. Specialized indexed decoders intentionally remain local.

## Combined acceptance and integration handoff

The 19 required criteria are P2-BASE, P2-ISO, P2.1-C/P/E, P2.2-C/D/E,
P2.3-C/D/E, P2.4-C/T/E, P2.5-C/P/E, P2-FINAL and P2-HANDOFF. Exact statuses,
commands, exits, source hashes, counts, failures, ordered commit IDs, final tree,
patch hashes and replay result are retained in `.local/efficiency-phase2/HANDOFF.json`.
This report and per-unit review records explain what each composed result proves.

P2-FINAL: PASS. Final independent integrated source review PASS with no unresolved material
finding. P2.1 crypto sources remain unchanged by later units. P2.2 codec, guard
and recovery-size checks still apply; P2.3 reran the affected real faults and
durable ABCI case after adding index recovery. P2.5 changes the encrypted journal
dependency used by P2.4, so final guard and Base/ETH pair checks are rerun under
normal and caller-local fault configurations (`p2.final-*`). These checks cover
ten selected executions, not a full swap campaign. All final execution outcomes
and exact source applicability are recorded in the handoff.

Inherited Phase 1 API decoder, proposal cache/callback and Node sizing/paging
source are unchanged. Retained Phase 1 hashes/logs/patches were verified, rather
than rerunning all prior tests. Its pure byte/size/cache oracles remain applicable;
changed crypto construction and durable store paths have the focused Phase 2
evidence above. Phase 1 journal size/credit and durable-before-cache behavior were
explicitly exercised again. This is composed applicability, not a claim that the
entire Phase 1 suite ran on this head.

The original Phase 1 base is `197d8e691264fcc03143591c452f653e427427ad`.
Phase 2 starts at the exact completed Phase 1 head stated above. Five local
unit commits and Phase-2-only `patches/` with `SHA256SUMS` remain in the handoff
directory; applying their deltas to a separate temporary index must reproduce
the exact final tree. The original branches, public fixture evidence and private
test histories remain intact. No owned daemon is intended to remain running;
the final process observation is recorded with the handoff.

Likely S28 overlap includes `cec-wallet/src/{indexed_store,secret_store,lib}.rs`,
`cec-swap-core/src/{store,lib}.rs`, `cec-store/src/{writer,guard,codec}.rs`, and
`cec-crypto/src/{lib,pndr_public,swap}.rs`, plus their tests. Phase 1 additionally
touches API, ABCI and Node paths listed in its handoff. This is an integration
risk list, not an assertion about S28's accepted final diff. S28 progress was not
re-audited, and no S28 workspace/runtime object was modified by this work.

After S28 finishes, integration must start from its actual accepted final main
HEAD in a separate workspace. Replay Phase 1 then Phase 2 exactly once, resolve
overlaps preserving both behaviors, and rerun checks invalidated by integration.
A clean replay alone is not compatibility evidence. S28/main integration,
push/PR/publication, protocol activation, Phase 3, broad campaigns, matched
latency/throughput and peak RSS measurements remain NOT_RUN.
