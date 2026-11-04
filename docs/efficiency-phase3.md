# CEC Efficiency Phase 3

Historical implementation/evidence note. [NAM-S11](../../cec-support/reports/CEC-NAM/S11/SUMMARY.md)
removes superseded monetary, recovery, swap and archive paths described here.
Retained results keep their original source/scope; use [current formats](current-data-formats.md)
and the [NAM contract](nam-contract.md) for supported execution.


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

## P3.3: binary payments and exact target reconstruction

New payment rows use CECPAY02 with the specified 60-byte little-endian header
and the complete profile-sized payment. The ordered index key remains big-endian.
Legacy rows decode and encode exactly. A small canonical metadata skeleton plus
twice the payment length preserves the old 1 MiB row domain, including CJ integer
limits, without building a large inner hex string or JSON value for binary rows.
The outer page-store JSON/hex, namespaces, object limits and hashes remain.

The descriptor gains the strict cec-paged-ledger-v3 shape and
payment_binary_from. Fresh state uses zero. A normally opened legacy state
records its selected applied_count at its next genuine checkpoint, including an
empty checkpoint. It leaves older rows untouched and never moves the cutoff.
The descriptor selects the row codec by global applied index; readers do not
sniff or retry another codec. Existing complete-payment verification, transaction
IDs, checkpoint positions and commitment positions remain required.

A private layout policy carries exact selected-target DATA through common
genesis import and full replay, cache repair, selected-head recovery, and
historical prospective recovery. It keeps future cutoffs ephemeral and rejects
straddling payment intervals. The historical path obtains the authenticated
target through a scope-checked crate-private OpenedHistoryRecovery accessor.
It rejects a binary parent reverting to legacy or changing cutoff. No descriptor
grants replay authority. The existing root-generation exception, all other root,
shape, schema, cutoff and evidence comparisons, and exact historical finish
comparisons remain unchanged. Repair restores the original selected descriptor.

The local-fault-tests helpers author fresh legacy DATA and exercise genuine
replay with deliberately wrong layout choices. The continuation adds fixed
legacy-suffix and historical-negative choices; no helper accepts an operational
cutoff, manufactures completion or selects an unverified target. Wallet-only
initialization and negative-finish adapters are additionally cfg(test). Ordinary
repair tests retain original keyrings, metadata and notes throughout. Feature defaults, Cargo.lock, crypto
lock/profile, engine lock and Go modules remain unchanged. Only the existing
wallet local-fault-tests feature forwards the ABCI local-fault-tests feature.

| Evidence prefix | Selected result | Actual scope |
| --- | --- | --- |
| p3.3-ledger-layout-final | 13 PASS | Independent row goldens, exact limit/one-over, strict descriptor shapes, wrong-side/semantic row rejection, cross-policy activation, old-head reopen, genuine ordinary/recovery memory-paged differential, publication fault and owner-read-only behavior |
| p3.3-control-multiple-payments | 1 PASS | Genuine seal emits zero payments; resolve emits two payments with complete bytes and distinct positions; cutoff straddle refuses |
| p3.3-wallet-prefix-stable | 1 PASS, three scenarios | Legacy ordinary v1, legacy swap v2 and fresh binary v3; nine signed heights, six payments, six selected-head repairs and six full recoveries; wrong-layout refusal, exact selected metadata/notes, cursor, balances and source binding |
| p3.3-pndr-paged-final | 1 PASS | Actual PNDR public profile, two genuine payments over two heights, exact memory/paged hashes, complete rows/positions/witnesses, reopen/storage audit and default admission refusal |
| p3.3-final-native-paged | 1 PASS | Final native pair: genuine full/suffix memory/paged replay, removed old suffix files, exact state/prefix/records |
| p3.3-final-checkpoint-pair | 1 PASS | Final pair: two consumers times two response formats, exact files and authenticated tamper refusal |
| p3.2-go-role-preserved-p3.3 | 1 PASS | Go fixture retains strict swap-role refusal and adds the distinct ordinary-role entry point |
| p3.3-format-check, p3.3-go-format | PASS | Scoped formatting; separate from test counts |

The explicitly selected ignored cases ran. Unrelated filtered tests did not.
The final PNDR fixture is the retained Efficiency02 public manifest
0ff988d54b382a7c6904eb2689b6454b8b12c1706d3a3487390462910c43d71f;
its six file hashes and current profile/crypto/dependency compatibility were
verified before reuse. It exports no private material and starts no service.
P3.3-PNDR-PUBLIC-INPUT.json records that applicability. Wallet qualification uses
fresh owned state under wallet-qualification-03 and immutable test image
e81b07a1e383c6fc1cb6fa57114ed800abec50d64709f2513155d26d6418d38f.
All three wallet cases retain original keyrings; keyring copies are zero.
No provider or network campaign is claimed.

For the same complete 9,257-byte ordinary payment, measured inner rows are
18,673 bytes legacy and 9,317 bytes binary. Actual page-store record objects are
37,862 and 19,150 bytes respectively. These are row/object byte measurements,
not whole-store, latency, TPS or RSS measurements. The legacy writer remains
necessary for exact historical reconstruction.

Retained P3.3 failures and corrections: the first golden literal contained one
extra tx-ID byte; an initial layout assertion and candidate assertion compared
an array with a reference. Corrected focused checks pass. The first wallet run
used a swap-only signed fixture entry point on an ordinary network and refused
before replay. A separate strict ordinary-role entry point fixed the fixture.
The second wallet run's suffix repair correctly refused changed historical
commit bytes: independently extending the fixture had changed prior terminal
commit timestamps. The corrected sequence advances one nanosecond per height
and asserts exact prior block/commit bytes at every extension. No recovery
comparison was weakened. Failed wallet states and both failed images remain
retained without reset. Candidate public pages initially landed under Cargo's
crate working directory; those pages were retained under the ignored evidence
root, and the maintained test now derives its workspace root explicitly.

## Historical continuation and final disposition

The original handoff at `d649cff54e5a1cd5d38026fa3f29f59c712deb60` recorded
20/22 PASS and P3.3-H/P3-FINAL BLOCKED by the former private-key-duplication
prohibition. `HANDOFF.json`, `P3.3-H-PREREQUISITE.json`, original results, patches
and checksums remain unchanged. The retained continuation instruction explicitly
authorizes the real pinned verifier's guarded scratch restoration for fresh
owned Phase 3 fixtures. `C01-BASE.json` binds that authorization and predecessor.
No active, S28, production or real-fund material is used.

P3.3-H now passes a separate genuine archived prospective recovery test. Three
fresh actual PNDR public-profile scenarios use two payments at two signed heights
each: legacy parent/legacy target, legacy parent/mixed target with cutoff one,
and binary parent/binary target with cutoff zero. The same original protected
wallet remains selected at height one while the actual provider publication
commits height two and the injected fault occurs before local selection.
Recovery replays genuine native history, stages through the maintained PNDR
public-effects importer, and reproduces exact authenticated target head and all
metadata bytes, canonical app hash, complete payment rows, positions and cursor.
It reuses the original retained publication without appending a third certificate.

Six negative cases cover normal parent policy incorrectly upgrading a legacy
target, legacy layout for a mixed target, earlier and moved cutoffs, and prohibited
binary-parent-to-legacy or moved-cutoff transitions. Three reject before replay
on parent/target inconsistency; three perform genuine replay with matching
canonical state/native prefix and fail the unchanged exact historical finish.
Every negative preserves the selected parent and original target publication.
Fresh external recipients ensure this public-effects history does not require
new private receive records. The earlier self-payment scan/repair tests remain
separate evidence. Providers are two fresh Ed25519-signed in-memory component
fixtures; durable provider and network campaigns are NOT_RUN.

| Continuation evidence | Actual result |
| --- | --- |
| p3.3-h-pndr-complete | 1 explicitly selected ignored test PASS; 3 scenarios, 6 genuine PNDR payments, 6 negative cases; 0 failures, 0 ignored selected, 516 filtered |
| p3.3-h-pndr-helper-roles | 2 PASS: strict candidate descriptor/profile and receipt framing role checks |
| p3.3-h-verifier-build, p3.3-h-pndr-wallet-bound, p3.3-h-pndr-wrapper-build-fixed | Locked native verifier, candidate libtest and fixture-author builds PASS |
| p3.3-h-format and final scoped diff/Go format | PASS |
| C01-QUARANTINE-INVENTORY / C01-QUARANTINE-RETIREMENT | Real copies audited and exact disposable scratch retired; original state retained |
| C01-REVIEW | Independent Rust, Go, historical evidence and cleanup review PASS; no remaining material finding |

The final historical libtest image is
`2e5812c22944691362f1879305e6e5f9abc3881d819640180d529b8679582d94`;
the distinct strict PNDR fixture-author image is
`143f13a3f403fb62249e23611ad974fd4547f4b53175ab9f82e3b3ab2322ec22`.
The real archive verifier is
`082db5222d8458075867578758290b55bfbe72e64ada87fe5017ea09c87bd9ec`.
All are independent immutable artifact-store objects with build/source manifests.
The observer remains
`89f3cd466167a38caacb5a7fa78183136fd61c98b3a6a76197dddb27c1dfcf51`,
paired with lock
`de1c1d07144c2391e299653db3cd3ffcc31a739b9586ca25cd06d552888f8044`.
The verifier was built from d649cff production sources. Later additions are
cfg(test), local-fault-tests-only, or Go test roles and are excluded from that
verifier build. Cargo, cryptographic profile/lock, engine lock, module locks,
production runtime and observer sources are unchanged. Prior applicable evidence
is reused; no broad campaign was repeated.

Retained continuation failures: the first fresh history test's provider used a
domain-separated digest where the native binding requires raw SHA256. The second
used an ordinary/recovery-v2 fixture with the PNDR-only history importer; the
unchanged candidate gate correctly refused it. Fresh actual PNDR proofs, candidate
genesis/native history and the maintained candidate initialization/advance path
corrected the fixture. Both failed original wallet histories remain intact.
Two earlier test compile errors and one Go build with the wrong module directory
also remain recorded. The corrected build uses the existing reviewed module and
caches with GOPROXY off. No validation/admission/recovery check was weakened.

There were 26 real verifier invocations: 5 in retained failed fixture attempts
and 21 in the passing test. All children exited successfully and were reaped.
Each wrote one guarded scratch keyring and one identity-bearing descriptor
stdout file: 26 plus 26 private identity copies, not zero. All matched their
original fresh fixture identity. Exact retirement removed those 26 scratch trees
and 26 stdout files after ownership, permission, inode/link, guard and owned
process checks. Native restore's internal temporary hard links were fully
accounted for within each disposable tree; no link reached original state.
Original wallets, archives, private history, failed attempts, status/stderr and
command logs remain. Four unrelated host processes deny fd inspection; that
limitation is recorded, and no claim of a complete system-wide fd census is made.
Whole-run lab cleanup requires a managed run manifest and does not apply to these
scratch-only paths; the scoped retention check follows AGENTS.md section 7 and
reuses maintained ownership checks without fabricating a manifest.

| Criteria | Status |
| --- | --- |
| P3-ISO | PASS |
| P3.1-F, P3.1-C, P3.1-A, P3.1-R, P3.1-I, P3.1-E | PASS |
| P3.2-F, P3.2-P, P3.2-L, P3.2-V, P3.2-E | PASS |
| P3.3-F, P3.3-D, P3.3-C, P3.3-R, P3.3-W, P3.3-H, P3.3-E | PASS |
| P3-REVIEW, P3-FINAL, P3-HANDOFF | PASS |

All 22 required criteria pass for this isolated candidate. The new versioned
`HANDOFF-C01.json`, `P3.3-RESULTS-C01.json`, `PATCH-REPLAY-C01.json`,
`patches-C01/` and `SHA256SUMS-C01` bind the appended commit, preserved three
predecessors, exact final tree and separate-index patch replay from Phase 2.
The prior blocked artifacts stay intact. Reviewer routing is preserved;
actual unexposed model/effort/service metadata remains UNKNOWN. Qualification
execution time is not a speedup measurement; prior measured byte reductions
and structural work-removal claims remain the performance evidence.

The branch and evidence remain local and intact. Integration is a separate
step after S28 is accepted: start a new integration workspace at its actual
final main, replay completed Phase 1, Phase 2 and Phase 3 exactly once, preserve
both behaviors, build the matching observer/Rust pair and rerun invalidated
checks. A clean merge alone does not establish compatibility. Likely overlap
areas include application/incremental replay, protected history, paged storage,
wallet history/PNDR callers, HTTP/node checkpoints and observer fixtures/lock.
The machine handoff records observed overlap paths. No push, PR, merge,
activation or further efficiency phase is authorized here.
