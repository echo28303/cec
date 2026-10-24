# CEC Efficiency Phase 3

Package: CEC-Efficiency-Phase3-v1.0.0. Frozen predecessor:
`f1009f2d699306abdb596926d4bc9737f9bb038c`, tree
`7416f00bb867139421e46bbf172b46f11efd303c`. Isolated branch
`codex/efficiency-phase3-20261024`; retained evidence is its owner-only
`.local/efficiency-phase3/` directory. Phase 1, Phase 2, main and active S28
remain separate. `BASE-AND-ISOLATION.json` records actual checkout/worktree,
resource, package-manifest and predecessor source/evidence/patch verification.

Implementation, focused validation, independent review and local commits proceed
P3.1 then P3.2 then P3.3. No phase is integrated with S28 here. Locked release
builds use Rust 1.98.1, four Cargo jobs, Rayon two, Go two and one Rust test thread
in a single owned target. Dependency/profile/feature defaults remain unchanged.
Concurrent load makes latency, throughput and RSS comparisons NOT_RUN.

## P3.1: negotiated checkpoint DATA

The checkpoint-specific raw page owns original block/commit bytes and small
replay metadata. Node has one durable-record/admission/engine-validation path
and one page-selection loop. Its exact Phase 1 legacy JSON projection continues
to govern both formats: raw-pair/pre-replay/post-replay gates, 64 KiB reserve,
conservative +1, partial/empty pages, unconsumed cursor and late errors remain.
The public Engine JSON facade and generic HTTP helpers use adapters.

Only GetCheckpoint and StreamCheckpoints on JSON POST /v0 negotiate binary via
`Accept: application/vnd.cec.checkpoints.v1+octet-stream, application/json;q=0.5`.
Wildcard alone does not opt in; explicit q=0 refuses binary. The binary header
is CECCHK1\0, 32 bytes; each record has a 120-byte big-endian prefix and original
raw files. API errors are exact 32-byte frames. Total body cap remains 64 MiB;
client block/commit limits remain 48/4 MiB independently. Native authentication
and the common evaluator remain authoritative; replay fields are DATA.

TCP, Unix and private SOCKS reuse the bounded HTTP implementation. Typed clients
validate one Content-Type and select one decoder; the same response may be
legacy JSON. Unknown/duplicate media types, unsupported parameters/encoding,
malformed bytes or redirects never select another parser/request/destination.
The optional binary-required mode rejects JSON. Signed PublicHistory operations
17/18, selected endpoint, /v0 checks, guards, parent deadline and SOCKS budget
remain. Only decoded Busy follows the existing retry policy; S23's independently
bounded same-read reconnect behavior is preserved.

Both suffix and snapshot consumers use the normalized raw page and preserve
finite tips, cache leases, publication order, budgets and cancellation. Legacy
response_json_bytes still counts re-encoded successful DATA even when subsequent
page validation refuses it; API errors add zero. The new binary_responses,
binary_response_body_bytes and legacy_json_responses count successfully decoded
representations, including API errors, excluding malformed/incomplete bodies.
Checked aggregation and existing emitted projections include all three.

Binary serving removes block/commit base64 strings and large JSON response
construction; binary decoding slices bounded Bytes storage without raw-file
copies. Original RPC parsing and actual bounded final-body construction remain.
Legacy callers intentionally keep JSON/base64. No latency claim follows.

P3.1-F/C/A/R/I/E pass for this unit's predecessor observer pair. The final
Phase 3 P3.1-I disposition still requires replay after P3.2 changes that pair.
The executed source-scoped checks are:

| Evidence JSON/log prefix | Selected result | Scope |
| --- | --- | --- |
| p3.1-http-negotiated, p3.1-binary-cap | 9 + 1 PASS | Five codec goldens/bounds, four negotiated transport cases, final 64 MiB ceiling |
| p3.1-http-existing-fixed, p3.1-private-existing, p3.1-unix-guard | 1 + 13 + 5 PASS | Generic wrappers, private routes/guards/cancellation/deadlines, actual Unix listeners |
| p3.1-node-checkpoints, p3.1-node-engine-final | 6 + 3 PASS | Exact projected sizes, original errors, shared paging and raw-byte binary parity; candidate feature |
| p3.1-wallet-history-selected, p3.1-candidate-history | 20 + 20 PASS | Default/candidate finite history, cache/budgets, tip, cancellation/reconnect and Busy semantics |
| p3.1-wallet-route, p3.1-wallet-operation-ids, p3.1-wallet-counters | 1 + 1 + 1 PASS | Signed selection, parent budget, operation IDs and checked aggregation |
| p3.1-wallet-projection-selected, p3.1-candidate-diagnostic | 1 + 1 PASS | Emitted counter preservation, bounded diagnostics |
| p3.1-busy-counters-final | 1 PASS | Final exact API-error/malformed response counters and Busy-only retry assertions |
| p3.1-prefix-driver, p3.1-prefix-generate-immutable | build + 1 PASS | Existing maintained fresh three-height ordinary public fixture author |
| p3.1-genuine-prefix-history | 1 PASS | Four genuine native/common replays, both consumers/formats, six byte-identical raw files, signed tamper refusal |

Successful test invocations have zero failures and no ignored selected tests;
filtered unrelated tests remain unrun. The ignored genuine case was explicitly
selected. Compilation warnings remain at their reported baseline scope.
Independent read-only production/test review resolved two findings (API-error
validation precedence; legacy rejected-page byte observations) and found no
remaining material issue. Requested child routing was gpt-6.1-sol/High;
actual unexposed model/effort/service metadata is UNKNOWN.

The final P3.1 fixture is `.local/efficiency-phase3/public-prefix-immutable`.
Current maintained lab/Go helpers generated fresh identities and nine native
signers held only in memory. Three empty checkpoints underwent genuine common
CEC evaluation and pinned native signature verification. No payment/proof
workload or network campaign is claimed. `PUBLIC-PREFIX-INPUTS.json` binds all
public inputs. `history/3558327-1792864620426701322/results.json` retains actual
sizes and counters for the same lexical raw files (18,162 raw bytes total):

| Consumer | Legacy response body bytes | Binary response body bytes | Requests per representation |
| --- | ---: | ---: | ---: |
| Suffix | 25,457 | 18,618 | 3 |
| Snapshot | 25,299 | 18,554 | 1 |

These are actual encoded body lengths, excluding HTTP headers; legacy
response_json_bytes is separately 25,364 / 25,268. Every case writes six files
and makes six file/directory sync attempts. Binary cases report zero legacy
JSON bytes. Exact sizes establish work reduction, not latency or throughput.

Retained failures: initial HTTP test call needed the new internal flag; wallet
test literals needed three counter fields; the new replay test used an incorrect
ApplicationGenesis import. Each was corrected and compiled in subsequent passing
checks. Two incorrect test module filters selected zero tests and remain NOT_RUN
coverage; corrected selectors executed 20 history and one projection cases.
The first genuine replay invocation failed at genesis Ledger(Descriptor): its
historical public S2 fixture uses frozen swap contract v1 while this predecessor
requires v1.1. The historical bytes and failed invocation remain unchanged.
No production admission rule was weakened to accept that fixture. The first
fresh-prefix author invocation refused the mutable compiler output because it
requires an immutable mode-0500 driver. The maintained artifact store published
an independent verified object; a new fixture directory then passed. No failed
run or public roster was overwritten. Its exact build manifest is
`14d688611fc86c5635ff181cdf7e1b1ae5b85cba0029c92bf175dde7053be61d`.

## P3.2: raw native replay frames

The helper requires `--stream-v2` for every full/suffix replay. Missing, old,
mixed and inspection-plus-replay flags refuse before stdout or suffix stdin.
Small JSON inspection and bounded prefix input retain their existing contracts.
The only replay protocol is `cec-native-observer-frames-v2`: a 16-byte big-endian
CECOBS2\0 header, strictly typed bounded JSON metadata, and ordered raw entries.
Metadata is capped at 128 KiB; block frames at 64 MiB plus the existing
profile count/byte bounds. Empty entry, no entries, duplicates and arbitrary
JSON-looking transaction bytes remain distinct DATA. Native signatures, quorum,
continuity, exact nanosecond time and hashes still precede independent CEC work.

Go writes lengths and existing transaction slices directly; its replay `[]string`
hex materialization is removed. Rust reads directly into final bounded entry
vectors with at most 64 KiB per controlled read. It has no whole-block payload
buffer or replay string/hex decoding. Deadline/cancellation, descriptor-pinned
open-file execution, child kill/reap, Complete + EOF + successful exit, and
unselected replay/evidence publication boundaries remain. Schedule fixture input
hex and small metadata hash strings remain intentionally unchanged.

The isolated maintained builder includes consensus_time_test.go, retains exact
module/toolchain bindings, and writes a new build-v1 lock with required protocol.
Its immutable helper SHA-256 is
`89f3cd466167a38caacb5a7fa78183136fd61c98b3a6a76197dddb27c1dfcf51`;
artifact build `a8c9d0c0db25c2597cf57074c5c86c3d892cd18e1d0a6c0097b378a05ee621dc`.
Rust tests rebuild with this lock. Wrong/missing/old lock fields and the actual
predecessor executable are refused; no fallback or implicit rebuild occurs.
Prior helpers and S28 pins remain intact. Diagnostic age and S16 consumers and
candidate cache fixture callers now walk frames structurally and retain their
independent exit, input-pin and native-validation checks.

| Evidence JSON/log prefix | Selected result | Scope |
| --- | --- | --- |
| p3.2-go-structural | 8 PASS | Signed short/full/suffix/competing history, removed old files, every-signature quorum, exact nonmedian/nanosecond time |
| p3.2-go-reviewed-golden | 4 PASS | Independent writer bytes, short writes, bounds, maximum roster metadata, mode refusal, raw schema-looking entry |
| p3.2-observer-build | build PASS; 15 PASS, 2 SKIP | Maintained pinned build and selected explicit Go files; environment-gated history/release exporters skipped |
| p3.2-go-affected-fixtures | 5 PASS | All top-level Go fixture files compile; bounded timestamp, workload, strict job codec and native certificate variations |
| p3.2-native-io-corrected | 10 PASS | Independent reader bytes, framing/allocation bounds, actual stalled/cancelled/truncated child cleanup, EOF/exit and lock refusal |
| p3.2-wallet-age-parsers | 12 PASS, 1 ignored | Changed captured-stream parser and existing related bounds/transport/cleanup; full native age campaign not run |
| p3.2-checkpoint-final-pair | 1 PASS | P3.1's four genuine consumer/format replays and tampering on the new observer pair |
| p3.2-candidate-audit-parser | 1 PASS | pndr-note-import-candidate diagnostic frame boundaries; raw JSON-like payload stays data |
| p3.2-genuine-memory-paged-final | 1 PASS | Real pinned full/suffix memory and paged replay of the same three-height public fixture |

On the maintained genuine signed short fixture, one entry contains three raw
bytes across two heights. V1-equivalent output is 4,108 bytes; V2 is 4,149 bytes.
The 41-byte increase for this tiny stream is framing overhead, not a speedup.
The maximum 1,024-validator Start metadata is 69,721 bytes, below 131,072.
Structural removal of payload hex/strings is the performance evidence; no
whole-stream percentage, latency, throughput or RSS improvement is claimed.

Read-only independent P3.2 source review passed. Resolved findings cover
explicit default-valued inspection replay flags, JSON-looking raw entry tests,
a stale backend fixture JSON decoder, and the obsolete age evidence mode label.
`P3.2-REVIEW.json` retains routing, scope and dispositions. The corrected genuine replay gate also passed. P3.2-F/P/L/V/E pass;
P3.1-I is renewed for this observer/Rust pair.

Retained failed development invocations include a new-test spawn API mismatch
and an accidentally changed include path while extracting lock validation; the
corrected native test invocation passed. Initial paged replay test setup used a
noncanonical `..` path, rejected by the unchanged tree-store path guard. An
intermediate directory-only correction remained a failure. The canonical path
then passed replay but exposed an overstrict test comparison: the evidence
publication generation is one for a full batch and two for prefix plus suffix.
The corrected test requires those exact values and compares every other evidence
descriptor field, every record, the complete paged descriptor, native prefix,
app hash, Orchard root and tree size. No storage or recovery rule changed.
The initial formatting check found one changed match arm; final scoped formatting
passes. All failed logs and public fixture outputs remain retained.

## Remaining sequential unit

P3.3 is NOT_RUN. Final acceptance, exact historical reconstruction, replayable
patches and integration handoff remain pending all 22 package criteria.
