# CEC Efficiency Phase 4

Historical implementation/evidence note. [NAM-S11](../../cec-support/reports/CEC-NAM/S11/SUMMARY.md)
removes superseded monetary, recovery, swap and archive paths described here.
Retained results keep their original source/scope; use [current formats](current-data-formats.md)
and the [NAM contract](nam-contract.md) for supported execution.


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
reports remain unchanged. The three sequential units are implemented and locally
qualified. `HANDOFF.json` records final commits, all 20 acceptance results,
artifact/source identities and exact-tree patch replay. S28 integration remains
NOT_RUN and requires a separate workspace and its own affected qualification.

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

P4.1 criteria ONE, SIZE, ERR, CALLERS and GENUINE are PASS. Old checkpoint clients
are unsupported. Compatibility with accepted S28 remains a separate integration
claim, outside this phase's qualification.

## P4.2 — sole payment row and paged descriptor

CECPAY02 is the only payment row codec: the unchanged 60-byte header followed
by the complete profile-sized payment, with a 1 MiB row cap. Removed the JSON
row encoder/decoder, virtual JSON size calculation, binary flags, cutoff fields,
write policy and target-layout import/reconstruction APIs. The sole strict
canonical descriptor is `cec-paged-ledger-v4`, with complete-or-absent swap
fields and no cutoff. Unsupported v1/v2/v3/unknown descriptors and removed fields
refuse; they are never converted or installed.

All bootstrap, repair and historical replay use the same writer. Protected
current targets are checked before reconstruction; context/genesis/swap/source
bindings, advancing height and nondecreasing payment count remain. Head and
prospective-publication validation decode current paged descriptors before
issuing capabilities. Archive restore calls that same bounded DATA validator in
its first pass, before creating a live destination or resume sidecar. Other
current public-kind records retain their distinct semantics. Exact repair and
historical finish comparisons remain, including the generation-only root
exception and restoration of the original selected descriptor/head.

### Focused current-format evidence

| Evidence stem | Result and scope |
| --- | --- |
| `p4.2-ledger-codec` | PASS 2: independent golden, little-endian fields, big-endian key, exact length, numeric/profile bounds, 1 MiB limit and malformed/old JSON refusal |
| `p4.2-ledger-descriptor` | PASS 1 genuine default fixture: strict v4 swap/nonswap shapes, old/unknown/cutoff refusal, exact full rows, semantic corruption, current empty successors and retained descriptor reopen |
| `p4.2-ledger-default-replay` | PASS 1 genuine memory/paged differential: payments, state/history, commitments, positions, witnesses, duplicate refusal and empty suffixes |
| `p4.2-ledger-resolve` | PASS 1 genuine Seal/Resolve: zero-payment Seal and one Resolve entry producing two complete payment rows with indices 0/1 |
| `p4.2-ledger-swap` | PASS 1 genuine swap fencing, claim/refund, paged replay and ordinary re-spend |
| `p4.2-genuine-pndr-paged` | PASS 1 genuine public candidate fixture: two complete rows, positions/witnesses/audit and default-admission refusal |
| `p4.2-abci-repair-release` | PASS 4: unchanged generation-only exception and immutable root/evidence checks |
| `p4.2-abci-head-ingress-corrected` | PASS 32: head/open/publication boundaries, rehashed unsupported descriptors, exact bindings and no selection/write on refusal |
| `p4.2-wallet-restore-candidate` | PASS 11: existing indexed-store persistence and restore checks; compiles the genuine current wallet/history fixtures |
| `p4.2-genuine-wallet-current` | PASS 1 composed fixture: ordinary + swap, six signed heights, four payments, four repairs and four full recoveries; nonzero scan cursor, cancellation/resume, source binding, nonempty private floors, notes/balances and exact original selected head/metadata |
| `p4.2-archive-protocol-tests` | PASS 6: bounded real verifier parser/protocol refusals, truncation and same-length digest substitution |
| `p4.2-history-source-bindings` | PASS 1: exact historical successor/source/session/generation fences |
| `p4.2-genuine-current-history` | PASS 1 genuine archived v4 parent/successor composition: protected publication before selection, authenticated target reopen, exact replay/head/metadata, wrong wallet/context and signed stale-scope refusals; provider publications stay exactly two |

The wallet composition additionally tests five unsupported descriptor variants
against each of four genuine exports (20 refusal cases). Outer descriptor,
record and head hashes are recomputed while preserving canonical field order.
The real restore entry uses a fresh unrelated disposable identity and refuses
before destination/sidecar creation. It copies no source wrapping key and leaves
the original selected wallet intact. Historical qualification uses genuine
signed in-memory provider components, not a durable-provider/network campaign;
its two PNDR payments have zero owned receive outputs. Ordinary/swap fixtures
separately establish notes, balances and private scan floors.

Ledger checks use release/default features. ABCI candidate checks use
`local-fault-tests,pndr-local-network-candidate`; wallet qualification uses
`local-fault-tests,pndr-send-candidate`. The real archive verifier is rebuilt
with `pndr-send-candidate`, without the local fault feature. These are explicit
qualification configurations, not protocol activation. Toolchains, dependency
versions, Cargo.lock, cryptographic profiles and feature defaults are unchanged.

The current default row measured 9,317 bytes for a 9,257-byte payment; its
unchanged PageStore outer object measured 19,150 bytes. No comparable throughput,
latency, RSS or build-time measurement was made. Actual work removed is the old
row JSON/hex encoding/decoding, virtual-size serialization and layout dispatch.

### Review, retained failures and artifacts

Independent read-only review found no material production issue. Its archive
integration coverage finding was resolved by the executed 20-case restore
regression above. Current wallet/history negative assertions received a further
independent review. Actual model/effort/service-tier metadata remains UNKNOWN.

Retained failures: the first ABCI command selected an uncached debug profile and
was terminated only within its owned process subtree before switching to the
existing release target; three new head fixtures initially called PageStore
with an empty change set, then passed after using the empty root directly.
The initial wallet configuration exposed the baseline `pndr-recovery-candidate`
without `pndr-send-candidate` gating mismatch; the required existing feature
composition was selected without editing that unrelated gate. A test call to a
private head method was corrected to the existing checked public read. Original
command exits and logs remain; these failures are not relabeled PASS.

Pinned immutable qualification inputs:

- Wallet test image: `b8b9f921042c1444672a3541fd04039f360f70d44ec5fa241b82e12f6588936c`.
- Current Go fixture image: `1bf0d07090e2eaf637f1b6d8b0bfca94c1bdee816232f623a06beb639be08f10`.
- Real archive verifier: `45b6f995c77bd04177175475b7d559b0c8ef1966fb2e694c0321b9d6c02c0ef6`.
- Production observer: the reused P4.1 hash above.

The historical run's logged `TERMINAL_STAGE_PERSISTENCE` is the deliberately
injected publication-before-selection failure asserted by the scenario; the
subsequent exact recovery and final test command pass.

All five real verifier invocations succeeded. The established scoped retention
procedure inventoried and removed five guarded scratch directories and five
identity-bearing stdout files after owned children exited. It verified all
links stayed within each scratch tree and preserved all 237 original fixture
files, their content/metadata, archives and status/stderr evidence. No secure
erasure is claimed. `P4.2-QUARANTINE-{INVENTORY,RETIREMENT}.json` records the
checks, including unrelated host processes whose file descriptors were not
inspectable. P4.2's six criteria are PASS.

## P4.3 — tooling deletion and final current-format qualification

Removed the optional `CEC_PHASE3_OLD_OBSERVER` executable role. The current
genuine replay fixture now requires only the current pinned observer. P4.1 had
already deleted the Go v1-equivalent oracle before its first affected execution;
the current schema/kind mismatch check, bounded frame walker, raw counts,
native time/quorum/continuity and process lifecycle remain. Final caller review
found one active Python sync component still authoring the old checkpoint JSON
fixture; it now uses the shared binary helper and its selected component passes.

`DELETION-INVENTORY.json` records eight removed groups across runtime, tooling
and fixtures, with explicit current survivors. Current Comet RPC/native files,
public schedule input, prefix inspection and observer frames-v2 remain distinct
contracts. Minimal invalid-version bytes test refusal only. Historical source
captures remain inert DATA, without compile/import/execute callers. General
base64, JSON and existing feature gates still serve current operations; no
dependency has become unused solely through these deletions. All Cargo
manifests, Cargo.lock, cryptographic profiles and feature defaults are unchanged.

`AGENTS.md`, the README, the wallet current-format guide and
[`current-data-formats.md`](current-data-formats.md) now state the authorized
experimental replacement policy: remove obsolete readers, writers, migration,
fallback and compatibility-only tooling unless the owner explicitly authorizes
compatibility. Current recovery and monetary/privacy protections still apply.

### Final validation and applicability

| Evidence stem | Result and scope |
| --- | --- |
| `p4.3-python-checkpoint-caller` | PASS 1 current sync component under its existing RAM wrapper; no native children |
| `p4.3-wallet-current-checkpoints` | PASS 36; 2 ignored: current wallet checkpoint module, release `local-fault-tests,pndr-send-candidate` |
| `p4.3-native-protocol` | PASS 10: current frame/bounds/schema, wrong pins, deadlines, cancellation, exit and reaping |
| `p4.3-genuine-native-current` | PASS 1: three signed heights, full/suffix memory and current paged replay, exact roots/state/native evidence, no old observer dependency |
| `p4.3-node-current-build`, `p4.3-archive-verifier-build` | PASS targeted final builds: node `pndr-ledger-candidate`; real verifier `pndr-send-candidate` without local faults |
| `p4.3-final-node` | PASS 1 using final immutable node test image: actual Node.api serialization, 37 response bodies and application checkpoint; no live HTTP/network claim |
| `p4.3-final-checkpoint` | PASS 1 using final immutable wallet/observer: both consumers, three signed heights, six exact files, three native/common replays and authenticated tamper refusal |
| `p4.3-final-history` | PASS 1 using final immutable wallet, Go fixture, observer and real archive verifier: exact archived v4 recovery and current refusal assertions |

Native/ABCI checks use release `local-fault-tests,pndr-local-network-candidate`.
Rust is 1.98.1; the maintained observer build uses Go 1.27.1. Cargo jobs 4,
Rayon 2, Go workers 2 and one Rust test thread bound resource use. Per-command
records include exact argv, environment, source maps, locks, exits and counts.
P4.3's production Rust change is only an API module documentation line; its
ABCI change removes the old-observer test branch. The P4.2 genuine selected-head
repair, full recovery, payment/descriptor and default/swap/PNDR evidence therefore
remains applicable to byte-identical runtime implementations. The final rebuilt
node/wallet/verifier images additionally ran the selected checks above. Evidence
is a composition of these focused runs, not a new complete network campaign.

Final immutable artifact build:
`d48e3c78389705bd6e86ab7b49e873c8ee9c3bb7f0453713e1b267fa0b354e23`.

| Role | SHA-256 |
| --- | --- |
| Wallet test executable | `6a561954812f060d1028240f5ab0d001796911d5d9767d4ba6c7299cdd415eef` |
| Node test executable | `825e831cd00c63d5560e39d103fae0a99e20365da3a70ac509b4d4456f3f591a` |
| Real archive verifier | `3b38c286021c9e120c0523af39cba3ae052b109032280495248e282d678e2e0a` |
| Production Go observer | `89f3cd466167a38caacb5a7fa78183136fd61c98b3a6a76197dddb27c1dfcf51` |
| Current Go fixture test executable | `1bf0d07090e2eaf637f1b6d8b0bfca94c1bdee816232f623a06beb639be08f10` |

`FINAL-PAIR-{PROVENANCE,ARTIFACTS,PINS}.json` binds these objects, source maps and
build configurations. The observer object is reused byte-for-byte, not relabeled
as a new executable. The node and wallet entries are qualification test images,
not a deployment bundle. Required release integration must build a matched
deployable node/wallet/observer/archive-verifier/tool set from its accepted tree.

The final historical scenario made five successful real verifier invocations.
`P4.3-QUARANTINE-{INVENTORY,RETIREMENT}.json` records retirement of their five
guarded scratch directories and five identity-bearing stdout files, with all
237 original fixture files and their content/metadata unchanged. Both P4.2 and
P4.3 scratch sets have zero remaining copied verifier identities. Original test
wallets, signing/history, archives, status/stderr and failed evidence remain
private and intact. Owned qualification children exited; no host or S28 process
was stopped. Uninspectable unrelated host file descriptors are recorded.

Independent final read-only reviews accepted current callers, removal inventory,
strict ingress, exact recovery, policy and evidence applicability. The Python
fixture finding was corrected and its selected path rerun. Routing was preserved;
unexposed actual model/effort/service tier is UNKNOWN. Per-unit review records
retain reviewer scopes and reviewed hashes.

The two ignored wallet module cases are reported literally: the genuine case was
selected explicitly; the greater-than-1-GiB structural stress fixture was not run.
The long M4 fixture, unrelated optional resource-policy qualification, broad fuzz
or network campaigns, matched performance benchmarks, S28 integration, deployment
and activation are NOT_RUN. Earlier failed selectors and baseline limitations
remain in the command indexes. No unresolved failure blocks the 20 required
Phase 4 criteria. Removed copies/encoders/dispatch and actual current byte counts
are structural evidence; no latency, TPS, RSS or build-time improvement is claimed.
The changed Rust test passes formatting and the patch passes whitespace checks.
The API module's whole-file formatting check reports the same two pre-existing
assertion layouts at C01 and the final source; this unit changes only its module
documentation. That scoped baseline formatting failure is retained and left
unchanged in `P4.3-SOURCE-GATE.json`.

## Integration handoff

The local sequence is P4.1 `c02565225752a007c42c7698914706369f088f75`, P4.2
`c0a0e956d318111fa3af2ff6dc39526bfad1b79b`, then the P4.3 commit identified in
`HANDOFF.json`. The three Phase-4-only format patches and `SHA256SUMS` are under
`.local/efficiency-phase4/patches/`. `PATCH-REPLAY.json` binds each patch and
verifies ordered replay from C01 to the exact final tree using a separate Git
index, without changing any checkout. Keep this clean branch, private evidence
and immutable artifacts intact.

Later integration starts from S28's actual accepted final main HEAD in a separate
workspace and replays Phase 1, Phase 2, Phase 3 C01 and Phase 4 exactly once.
`HANDOFF.json` includes every ordered predecessor commit. The observed accepted
S28 reference is `cb3e39179cdfab6caa47d376031522a11286c932`; it does not move this
phase's fixed base. Textual overlaps include `AGENTS.md`, `crates/cec-api/src/http.rs`,
`crates/cec-wallet/src/indexed_store.rs` and `scripts/cec-lab`.

Preserve S28 monetary, privacy and recovery behavior while retaining these
authorized current formats. Rerun checks invalidated by integration; a clean
merge is not compatibility evidence. Old checkpoint clients and v1/v2/v3 paged
stores are unsupported. Replacing binaries does not upgrade old stores; plan a
coordinated experimental cutover using suitable current-format state. No merge,
push, PR, deployment, activation or later phase is performed by this handoff.
