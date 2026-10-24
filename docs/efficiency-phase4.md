# CEC Efficiency Phase 4

This work follows `CEC-Efficiency-Phase4-v1.0.0` on the fixed Phase 3 C01 base
`4d9fd0521edb9403849c771fdcec374729c592cb` (tree
`7393ccfa8e64f1a2399af711b236573b6308b3f2`). The owned branch is
`codex/efficiency-phase4-20261024`, in the corresponding `cec_subagents` worktree.
No main merge, push, activation, old-state conversion or private-history reset is
part of this work. The owner's subsequent S28 PASS notification and main commit
`cb3e39179cdfab6caa47d376031522a11286c932` are integration references only.

Detailed commands, exits, source maps, failures and private test evidence remain
in `.local/efficiency-phase4/`. `BASE-AND-ISOLATION.json` records predecessor
verification; `STATUS.json` tracks the 20 package criteria. Historical Phase 1–3
reports remain unchanged. Required P4.2/P4.3 and final integration criteria are
NOT_RUN until their own implementation and qualification finish.

## P4.1 — sole current checkpoint response

Recognized checkpoint operations now produce only CECCHK1, with the current
media type, raw original block/commit files and mandatory replay metadata.
Requests retain the `/v0` JSON envelope. Other API operations retain their own
JSON responses. Request-schema rejection precedes operation dispatch; it remains
a separate JSON rejection path, never a checkpoint fallback.

Removed representation negotiation, optional binary flags, JSON checkpoint
facades/decoders, outer base64 copies, virtual JSON sizing and old-format response
counters. Both wallet consumers use the same typed page. Admission is exactly
`32 + sum(120 + block_bytes + commit_bytes)`, with 64 MiB pages, 48 MiB blocks
and 4 MiB commits. Actual native RPC base64 budgeting remains. Later invalid
files and fetch errors propagate; aggregate overflow leaves the next height
unconsumed. Durable node checkpoint metadata still gates publication.

Current Rust fixtures and Python consumers use this contract. The Python helper
is loaded from explicitly hash-verified bytes, frozen beside the driver and
included in the source census; missing, changed or symlinked helpers refuse.
Reports project metadata and file digests without recreating a JSON checkpoint
payload. Existing scenario-specific request limits, deadlines and retry policies
remain. Retained-history manifests now require v3 with exact native file format
and committed metadata for every height; v1/v2 manifests refuse.

The unused `signed_scan.py`, `funded_restore.py` and `ironwood_pending_restore.py`
executables were deleted: they require the already retired wallet.age and
scan/status/export/restore interfaces and have no remaining current callers.
The structural transport example moved into actual wallet module tests.

The Go test decoder's old equivalence encoder, schema rewriting and transaction
hex reconstruction were removed before its first affected execution. The
maintained builder passed 16 top-level tests, skipped two explicit fixture jobs,
and retained the current schema/kind mismatch checks. Its reviewed lock changed;
the production observer remained byte-identical:
`89f3cd466167a38caacb5a7fa78183136fd61c98b3a6a76197dddb27c1dfcf51`.

### Focused validation

All Rust commands use release, `--locked`, Cargo jobs 4, Rayon 2 and one test
thread. Wallet checks use `local-fault-tests,pndr-ledger-candidate`; node checks
use `pndr-ledger-candidate`; API checks use `local-fault-tests`. Swap checks use
`local-fault-tests,cec-wallet/pndr-ledger-candidate`. Actual compiler/profile/lock
identities and selected/filtered counts are retained per command.

| Evidence stem | Result and scope |
| --- | --- |
| `p4.1-api-checkpoints` | PASS 11: golden frame, limits, media refusal, error codes, TCP/Unix/private transport |
| `p4.1-api-private-deadline` | PASS 5: private transport guards and bounded lifecycle |
| `p4.1-node-checkpoints-reviewed` | PASS 7; 1 unrelated ignored fixture: RPC bounds, exact paging and errors |
| `p4.1-retained-history-bin` | PASS 4: sole manifest, exact files, binary service and refusal |
| `p4.1-wallet-history-reviewed` | PASS 36; 2 ignored: both consumers, cache ownership, contention, cancellation and Busy-only retries |
| `p4.1-wallet-checkpoint-integrations` | PASS 9; 2 ignored: signed route, aggregation and existing terminal progress |
| `p4.1-wallet-admission-diagnostics-selected` | PASS 3: bounded diagnostic projection |
| `p4.1-m4-age-current` | PASS 10; 1 ignored genuine long fixture: current age-reader contract |
| `p4.1-wallet-snapshot-caller` | PASS 1: changed snapshot caller compiles and preserves failure reporting |
| `p4.1-swap-checkpoint-service-bin` | PASS 1: exact raw service, metadata prefix and frontier rules |
| `p4.1-node-private-output-pinned` | PASS 1 genuine local Node.api serialization fixture; no native network |
| `p4.1-genuine-checkpoint-final` | PASS 1 genuine signed three-height scenario: both wallet paths, six exact files, three native/common replays and authenticated tamper refusal |
| `p4.1-python-caller-components` | PASS 198 selected components; not a native campaign or complete script qualification |
| `p4.1-python-metadata-current`, `p4.1-python-nsr-capture` | PASS 14 + 11: actual typed metadata paths, guarded projections and capture accounting |
| Python codec, frozen-helper, loopback, payment100 and guarded coordinator records | Focused PASS records and literal failures are indexed in `P4.1-COMMAND-INDEX.json` |

The final signed scenario reuses genuine public fixture bytes from the completed
Phase 3 fixture, verifies their bindings and writes fresh owned caches. It copies
no S28 wallet or signing state. Current fixture setup authenticates each height
before constructing its metadata; a final-tip summary never supplies earlier
roots. Structural fixture tests make no native authenticity claim.

Retained failures include initial missing/misnamed target or feature selectors,
unconverted fixture call sites, transport-class assertions and the missing local
observer path. Corrections are followed by the specific passing records above.
Zero-test invocations are not coverage. The observer path was supplied by the
verified immutable object, without rebuilding or replacing S28 executables.
Unrelated optional qualification paths still require an external plan or have
pre-existing RAM-guard/exporter source pins and resource-policy fixtures; their
literal failed broad selections remain recorded and were not repaired here.
The convergence test module's import-name collision was corrected, and its
affected positive and negative paths were then selected explicitly.

Independent read-only reviews covered API/paging, raw metadata construction,
swap frontier rules and the current Python callgraph. All material findings
were resolved; `P4.1-REVIEW.json` records scope and final source hashes. Actual
child model/effort/service-tier metadata was not exposed and is UNKNOWN.

`P4.1-ARTIFACTS.json` retains the genuine wallet/node test executables and reused
observer in shared immutable build
`3a936fa45351ffac2a41f7317d70876fe8ae332ee9e75a16e38239438bd8d95d`.
Other evidence remains bound to its exact per-run source map. Structural work
reduction is removal of JSON/base64 production/parsing and projection accounting;
no latency, TPS, RSS or build-time improvement is claimed.

P4.1 criteria ONE, SIZE, ERR, CALLERS and GENUINE are PASS. Full Phase 4 acceptance
and compatibility with accepted S28 require the remaining sequential units and
the later separate integration workspace. Old checkpoint clients are unsupported.
