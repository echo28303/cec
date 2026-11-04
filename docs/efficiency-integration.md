# Efficiency Phases 1–4 integration

Historical implementation/evidence note. [NAM-S11](../../cec-support/reports/CEC-NAM/S11/SUMMARY.md)
removes superseded monetary, recovery, swap and archive paths described here.
Retained results keep their original source/scope; use [current formats](current-data-formats.md)
and the [NAM contract](nam-contract.md) for supported execution.


Integrated on the accepted S28 main base
`cb3e39179cdfab6caa47d376031522a11286c932`, in the separate
`codex/efficiency-phases-integration-20261024` workspace. The 16 completed phase
commits were replayed once in order: four Phase 1, five Phase 2, four Phase 3
including C01, and three Phase 4. Each replay commit records its original ID.
Original phase branches, reports and evidence are retained.

The HTTP conflicts preserve S28's explicitly admitted guarded local TCP/Unix
transport, original parent deadlines, native readiness and fresh write guards.
Both listener profiles now return Phase 4's sole binary checkpoint response;
ordinary API operations retain JSON. The node runtime is byte-identical to
accepted S28. Wallet storage retains S28's exact export projection together with
shared private I/O and strict v4 archive ingress. Lab selection, original-driver
identity checks and pidfd lifecycle controls coexist with the pinned checkpoint
helper. No compatibility layer or new migration policy was added.

The latest main engineering guidance remains, with the explicit experimental
no-backward-compatibility rule added. Updated launcher source hashes and their
14-file dependent pin closure; these are current source pins, not a claim that
historical qualification artifacts now match new code. Rebuilt the all-Go fixture
image because S28 changed its compiled source. The production observer's six
inputs are unchanged, so its verified immutable object is reused.

## Focused integration checks

| Check | Result |
| --- | --- |
| API HTTP boundary group | PASS 31, including binary success/errors and ordinary JSON through both standard and guarded listeners, private transport and S28 readiness/deadline/write guards |
| S28 launcher selection and lifecycle | PASS 12 disposable component tests |
| Indexed store | PASS 11, including S28 ancestry/ciphertext accounting and restore cancellation/resume |
| Wallet local selection | PASS 2: original parent expiry and exact member/context binding |
| Genuine node serialization | PASS 1: 37 response bodies and actual application checkpoint; no live HTTP/native network claim |
| Genuine current checkpoint download | PASS 1: both consumers, three signed heights, six exact files, three native replays and authenticated tamper refusal |
| Genuine current wallet recovery | PASS 1: ordinary/swap, six signed heights, four payments, four repairs and four full recoveries, exact heads/private floors and 20 unsupported-descriptor refusals |
| Genuine archived current recovery | PASS 1: two PNDR payments, retained publication before selection, exact target/head/metadata recovery and scope refusals, real rebuilt archive verifier |
| Python codec, frozen helper, updated-pin component | PASS 5 + 1 + 1; no native campaign |
| Current node, wallet and archive verifier | Release builds PASS with `pndr-local-network-candidate`; admission remains explicitly gated |

API tests use `local-fault-tests`; wallet tests use
`local-fault-tests,pndr-local-network-candidate`; the node fixture uses
`pndr-local-network-candidate`. Rust 1.98.1 and Go 1.27.1, dependency/crypto locks
and feature defaults are unchanged. Builds reuse the existing Phase 4 target,
with Cargo 4 jobs, Rayon/Go 2 and one Rust test thread. Prior unchanged-component
results remain prior evidence, not new executions.

The initial API compile exposed one additional S28 test handler needing the new
response wrapper; corrected before the passing run. A Python module-path error,
two rejected scratch paths and a zero-test selector were corrected without
loosening fixture rules. Their original records remain. No unresolved material
integration failure remains. Formatting and diff checks cover the changed Rust
files; Python pin changes were checked against actual source hashes.

Current executable/tool set is retained in immutable build
`d844c50c6f896200945a551abe23ccfda315e1627cc3e78bed574647733e75d2`.
These are the actual reviewed integration build inputs, including their dirty
source manifests; later documentation/commit metadata does not relabel them.
Detailed commands, hashes, commit mapping and merge readback are in the integration
worktree's `.local/efficiency-integration/`. Independent review covers the conflict
resolutions, source-pin closure and affected test evidence.

Five successful archive-verifier scratch restorations and their identity-bearing
stdout files were retired after owned children exited. All 237 original fixture
files, histories, archives and private failure evidence remain unchanged. No
retained S28 private state or process was used. The two pre-existing main smoke
files remain untracked and unchanged.

Broad S28 network requalification, performance benchmarks, deployment, activation,
old-state conversion and a coordinated runtime cutover are NOT_RUN. Old checkpoint
clients and v1/v2/v3 paged stores remain unsupported. Keep retained S28 runs with
their compatible pinned executables; replacing binaries does not upgrade stores.
The authorized operation here is a local source merge and commit, without a push.
