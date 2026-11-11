# DPoS S12 entry: one stopped-native-history exporter

**S12-P1 implemented, 2026-11-11**, under the subsequently selected bounded
implementation instruction. The interface and limits below remain the S11-P5
contract. Accepted synced implementation baselines are source
`9570354146a6b469a4d8e74d90f436e475cb73b6`, support
`0ebcd581679c09e22ed3b19905a90a196c17790c`. Current results and the separate
historical scopes are recorded in
[the S12-P1 report](https://github.com/echo28303/cec-support/blob/1353100cb000c54b7365fd10280ddde3fc3c4590/reports/CEC-DPoS/S12-P1/SUMMARY.md).

The exporter has a separate explicit-file build and CLI; signing-guard production
dispatch, build lists, libraries and artifact locks receive no S12 changes.
During the accepted main sync, `guard.go`, `genesis_pop.go` and `dpos_p3.go` gained
SWAPS support. "Unchanged libraries" below means no further S12 edits to those
accepted current inputs. The exporter freezes their actual current hashes.
The historical guard remains an older build and is never relabeled as current.

The [S11 current map](dpos-s11-entry.md) and [implemented service contract](dpos-s11-local-service-entry.md#current-interface-and-source-map)
record the separate audits and bounded P4 PASS across original startup, F1 repair
and F2 completion. Signed H3 authenticates S(2), H4 authenticates named S(3), and
final private S4 came from retained Stage replay. Neither that result nor this
contract qualifies whole S07–S11/testnet.

## Implemented build and usage

From the selected source checkout, build only this exporter and affected DATA
tests with the pinned Go toolchain and compatible caches:

```sh
python3 -B scripts/stopped-native-history-build.py --name FRESH_BUILD_NAME \
  --support /absolute/cec-support --shared-build-root /reviewed/cec
```

The private receipt is `.local/stopped-native-history-builds/FRESH_BUILD_NAME/evidence/exporter-receipt.json`.
It identifies the new immutable exporter object/build and explicit frozen inputs.
Use that object as the executable with all eleven options below and independent
original pins; retain a fresh private output for every invocation. Apply the
130-second outer export stop/reap bound. The internal 120-second clock reserves
its final 15 seconds for closing and unchanged-source checks. The unchanged
observer has its separate 120-second bound including ten seconds for cleanup.

`reader.go` and `encoding.go` now own the substantive bounded fingerprint,
read-only open, native pair, RPC and checked-output code shared with stopped
NSR/S11 test wrappers. Historical wrappers retain their campaign limits and
protected-state behavior, and their test staging excludes the exporter main.
The exporter has no three-home/selection-file/six-height campaign dependency,
key/FilePV open, or whole-journal/tail read. It requires genuine seen-tip and
original-cohort history independently of `verifyView`'s canonical fallback.

The selected genuine stopped F4 export and unchanged observer consumption passed.
This establishes bounded single-home native closure only; whole S07–S12/testnet
remain unqualified. The subsequent S12-P2 instruction selects documentation
reconciliation and exactly one prospective [S13-P1 effective-rotation mode](dpos-s13-entry.md).
All S13 implementation/executable checks remain NOT_RUN; a new Codex session and
subsequent instruction are required. P2 stops before S12-P3/S13 execution.

P1's fourteen closure files totaled 38,888 bytes, plus the report. Its selected
export/observer elapsed times were 0.040724s / 0.010398s, not development or network
performance measurements. The original report preserves build01's compile failure,
build02, review fixes before build03 (F+2 scheduled equality and pre-open timeout
identity), and corrected retained-output post-processing errors. No second genuine
export/observer execution was needed. Preliminary process visibility had six
unavailable entries; the command's actual lease/DB/source checks own the bounded
result. Artifact compilation provenance remains separate from final Git HEAD.

The report is closed twenty-field DATA. Its sorted file manifest digest covers
every emitted closure file. The observer's framed `cec-s07-evidence-v1` result
has a different ordered-content/protobuf digest. Its authenticated consumed
history can omit redundant next-validator files when the next hash is unchanged;
whole exported inventory/manifest checks remain separate.

## Selected gap and existing owners

An ordinary writer already accepts an explicit public closure through
`--reopen-native-history ABS_DIR`. S12-P1 replaces the test-only producer dependency
for this selected path with one separate finite executable,
**`cec-dpos-export-native-history`**, for one existing stopped original home.
It writes the existing public encoding; it introduces no verifier or signing
guard command, backup service, new chain or recovery framework.

| Existing source / symbols | Reuse and boundary |
| --- | --- |
| [cli.rs](../crates/cec-abci/src/cli.rs): `NodeOptions::load_writer`; [writer.rs](../crates/cec-store/src/writer.rs): `open_nam_with_limits_and_replay_history` | Existing consumer; explicit history is retained-Stage-only. Live ledgers and prepared checkpoints retain RPC. No fallback or writer change. |
| [evidence_verifier.rs](../crates/cec-ledger/src/evidence_verifier.rs): `EvidenceVerifier::verify`; [lib.rs](../crates/cec-ledger/src/lib.rs): `replay_history_verifier` | The same pinned observer authenticates supplied history under independently checked genesis/profile/configuration. Export reports do not appoint pins. |
| [main.go](../tools/engine-observer/main.go): `runFromSelectedHistory`, `evidenceHistory`, `writeCheckedEvidenceBatch`, `maxReplayBatch` | Existing keyed `--verify-evidence` consumes complete RPC-shaped history from genesis, with a 2,048-height span and 64 MiB aggregate closure including genesis. Public replay batching is a separate interface. |
| [reader.go](../tools/stopped-native-history/reader.go): `s12CaptureOpen`, `captureVerifiedPair`, `s12CaptureReadDB`; [S11 wrapper](../tools/engine-guard/s11_stopped_history_capture_test.go) | Read-only state/block stores, bounded decoding, same-tip operational join, retained response/ancestry/real-quorum checks. Remove three-slot, selection-file, F2/L2/C3/H4 and six-height campaign requirements from the new entry. |
| [reader.go](../tools/stopped-native-history/reader.go), [encoding.go](../tools/stopped-native-history/encoding.go): shared `nsrCaptureFingerprint`, `nsrCapturePair`, `nsrCaptureRPC`, `nsrCaptureWrite`; [NSR wrapper](../tools/engine-guard/nsr_stopped_history_capture_test.go) | Existing source fingerprints, native block/meta/parts checks, genuine tip seen commit and exclusive RPC-shaped output. Its nine-member/NSR campaign is not selected. |
| [rotation_custody.go](../tools/engine-guard/rotation_custody.go): `readRotationOriginalBinding`; [provider.go](../tools/engine-guard/provider.go): `validatedGenesis` | Read immutable original CREATE/PoP/BIND prefix, join original home/guard/lease identity, independently pinned native genesis/configuration and original public identity. Do not open the guard for writing. |
| [operational_entry.go](../tools/engine-guard/operational_entry.go): `readOperationalProjection`, `matchContext`, `verifyView`, `operationalVerifyCommit`, `operationalKeys.set` | Preserve exact operational context, persisted projection/native same-tip and real authority checks. Genesis has four original keys; later original-cohort sets may have one to four members with their real powers. |
| [engine-guard-build.py](../scripts/engine-guard-build.py): `SOURCE_FILES`; [main.go](../tools/engine-guard/main.go): `run` | Production list excludes stopped test readers; dispatch has no exporter. Keep both unchanged. The observer reads supplied history/RPC and does not open stopped databases. |

## Exact CLI and supported inputs

The sole operational entry is the executable itself, with these **eleven required
valued options**, each exactly once, in any order using separate option/value
tokens. No positional arguments, `--name=value`, duplicate/unknown/mixed options,
environment defaults or omitted values. Standalone `--help` may print bounded
usage and exit zero without touching inputs; it cannot mix with export options.

```text
cec-dpos-export-native-history --home ABS_HOME --guard-dir ABS_GUARD
  --output ABS_NEW_DIRECTORY --height F
  --run-id LOWERCASE_16_BYTE_HEX
  --genesis-sha256 LOWERCASE_32_BYTE_HEX
  --config-hash LOWERCASE_32_BYTE_HEX
  --profile-hash LOWERCASE_32_BYTE_HEX
  --native-config-sha256 LOWERCASE_32_BYTE_HEX
  --provision-receipt ABS_PUBLIC_RECEIPT
  --provision-receipt-sha256 LOWERCASE_32_BYTE_HEX
```

`F` is canonical decimal **1..2048**, with no sign or leading zero. Paths are
nonempty absolute clean canonical paths without symlink components. Home/guard
are existing, separate private directories; output is nonexistent under an
existing private parent, outside both source trees and outside the receipt path.
No source path may be under output. Native genesis/configuration/projection have
their existing fixed locations under home, rather than independently selectable
substitutes. Receipt is the original public `cec-native-guard-provision-v0` JSON;
use the maintained bounded reader, including the historical public-receipt mode
handling, rather than chmodding retained inputs. Its independently retained hash
and public key/node ID must match the immutable original identity. No extra raw
identity/key input is needed.

Every expected hash/run identifier comes from the operator's already authenticated
original context/provenance, independently of the candidate home/export. Never
derive an expected pin from the candidate or accept the output report as a pin.
`--profile-hash` must equal the existing closed S08 operational profile
`c2e56a2695836bb25757fbcefd557ee0b62bbad1f32b9e3348054736772a911c`;
the native descriptor must be
`cec-network-dpos-s08-operational-entry-local-v1`, with the existing proof,
network/genesis/configuration/state bindings, four genesis associations,
authenticated 12,000 ms/five-block profile and 2 MiB native block maximum.
Validate the actual native configuration against its independent SHA256 and
original BIND record, retaining `checkConfiguration`/`checkOperationalConfig`.

Initially support one **original, unrotated, nonterminal, unpruned** home:
native initial height 1, block-store base 1, all needed state/validator/parameter/
FinalizeBlock-response records available, and
`F == state.LastBlockHeight == blockstore.Height() == projection.Height`.
There is no lower historical selection or tip chase. Refuse rotation/successor
custody, any projection rotation/terminal state, missing/pruned records, unsupported
profile, wrong context or unequal native/projection tips. Original-cohort subset
and power changes are supported through the existing one-to-four-member checks;
do not copy the campaign helper's invariant four-row authority assertion.

These initial limits select the smallest existing producer/consumer path, not
permanent architecture. Rotation/terminal support needs a later specific contract.
The operational signing domain remains 4096; this exporter stops at 2048 because
the unchanged retained-evidence observer verifies one complete genesis closure
with `maxReplayBatch=2048`. Rust public replay continuation does not lift that
evidence-mode bound. Height six was an S11 campaign stop, not this export domain.

## Finite reads, ownership and validation order

All sizes below are binary units. Limits are refusal ceilings, not a promise
that every otherwise valid home fits this first exporter.

| Resource | Fixed ceiling and source rationale |
| --- | --- |
| Native source inventory | At most 128 regular entries per DB directory, 256 MiB per file, 1 GiB aggregate across `state.db` and `blockstore.db` per fingerprint pass, retaining NSR reader bounds. Include directory metadata and existing zero-byte `LOCK` files. |
| Public context | Genesis 64 MiB, config 1 MiB, projection 32 KiB, provision receipt 64 KiB, using existing readers/metadata rules. Genesis also counts toward the smaller complete-output closure ceiling. |
| Immutable journal prefix | Journal metadata at most existing 64 MiB; read only CREATE, GENESIS_POP_INTENT, GENESIS_POP_RESULT, BIND: at most four 64 KiB records plus four 36-byte frames/checksums (262,288 bytes). Preserve checksums, canonical encoding, sequence, PoP acceptance and original binding checks. No later signing records are read or exported. |
| DB decoding/reads | At most 2 MiB per returned record, 262,144 Get calls and 256 MiB cumulative returned bytes across both DBs; no unbounded iterator. Retain S11 state/validator/parameter predecode checks that prevent fatal native decode paths. Use existing read-only caches: eight open files and 1 MiB block cache per DB. |
| Native/public records | Native block at most 2 MiB; encoded block JSON at most 48 MiB, commit JSON at most 4 MiB (NSR encoding ceilings), each validator JSON at most 64 KiB for at most four original-cohort rows. The aggregate ceiling below always applies first. |
| Output closure | At most 64 MiB **including genesis and every emitted block/commit/validator file**. At most `3F+2` closure files (maximum 6,146), plus one report at most 64 KiB; no other outputs. This fits the unchanged observer's aggregate closure budget. |
| Command | Fixed 120-second internal wall-clock deadline beginning at dispatch, with final 15 seconds reserved for close/unchanged-source checks. A 130-second outer bound must stop/reap the owned process if it cannot finish. No deadline reset, spawned helper/service or network access. |

The enlarged Get/count budget replaces S11's six-height 512-Get/64 MiB budget.
At 2 MiB a block can have 32 parts; existing pair/join paths can load those more
than once. 262,144 calls provides finite headroom across 2048 heights; the separate
256 MiB returned-byte and 64 MiB encoded-closure limits still refuse oversized
work. Do not multiply an unbounded cache or output by the supported height.

1. Parse/validate the complete CLI, finite limits and independently supplied
   context syntax before opening sources or creating output. Check canonical
   separation and existing private directory ownership/modes; never repair them.
2. Open the **existing** `<guard>/owner.lock` read-only and acquire its existing
   exclusive nonblocking lease. Refuse absence, active ownership or replaced
   identity. Keep the lease through all source checks, DB closing and final
   fingerprints. Match its device/inode to the original BIND record.
3. Fingerprint both complete DB inventories **before any DB open**. Require each
   existing LOCK to be an owned regular zero-byte file. Open only with
   `dbm.NewGoLevelDBWithOpts(ReadOnly:true, ErrorIfMissing:true)` and the normal
   library locking; no create, recovery/repair, compaction or retry fallback.
   Guard every read/decoded record with the stated counters and deadline.
4. Read bounded original journal prefix/public receipt/genesis/config/projection.
   Join all independent pins, original home/guard/public identity/lease, exact
   descriptor and configuration. Keep no private key, FilePV state or whole-journal
   hashing step from `s11CaptureProtected`. Track unchanged prefix bytes and journal
   metadata, not the later signing-history contents.
5. Require exact selected same-tip state/projection and original profile. Reuse
   `operationalAuthority.verifyView` and context matching. For every height 1..F
   preserve block/meta/parts/full BlockID, current/next authority hashes and real
   powers, consensus parameters, retained responses/results/AppHash ancestry,
   parent time/linkage/commits, complete evidence dependencies and actual quorum
   verification. Read scheduled authority through F+2 for the same-tip join;
   export validator dependencies only through F+1. Do not synthesize missing data.
6. Emit bounded public output as described below. Close **all** DB handles, check
   close errors, then repeat source inventory/fingerprints and context/prefix
   unchanged checks while still holding the owner lease. Compare path identity,
   device/inode, owner, mode, link count, size, mtime/ctime and content digests;
   include directory metadata. Attempt these close/check steps on every refusal
   after acquisition as well, including partial opens. Failed cleanup/checks
   forbid success. Release the lease only after these checks.
7. Finish/report only within the original deadline. There is no retry using RPC,
   another home, a DB repair/reset or a writer/application open.

The lease excludes cooperating guard owners; normal DB locks and before/after
fingerprints detect the supported contention/change cases. They do not prove
that arbitrary processes honor the lease, reconstruct private signing history,
protect against whole-image rollback or establish an atomic input snapshot or
physical-fault tolerance. No same-FD/atomic-snapshot claim is added for separately
opened source paths. Concurrent replacement or unavailable checks fail closed.

## Exact output and bounded report

Create the previously nonexistent output directory exclusively with mode 0700;
use exclusive no-follow regular-file creation, mode 0600, with no overwrite or
reuse of an existing/partially populated destination. Write exactly:

- `genesis.json`: exact independently pinned source bytes.
- `block-h.json` and `commit-h.json` for each decimal h in 1..F.
- `validators-h.json` for each decimal h in 1..F+1.
- `export.json`: the success report, written **last** after handles close and all
  unchanged-source/lease checks succeed. The report file and directory must be
  successfully flushed/closed before zero exit.

Every genesis/block/commit/validator file must complete its full write, sync and
close successfully before the report gate, preserving `nsrCaptureWrite` error
handling. Any write/sync/close failure retains incomplete output and refuses.

Use existing Comet JSON-RPC result envelopes/encoding, full block and validator
responses, with their existing height/count/total semantics. Historical h<F
commits are the actual canonical stored commits (`canonical=true`); h=F requires
the genuine `LoadSeenCommit(F)` (`canonical=false`), verified against that block,
full BlockID and actual authority. A missing seen tip is a refusal, with no
canonical-commit substitution. The extra F+1 validator file supplies the existing
consumer's next-set dependency; F+2 is a local join check, not another output.

The closed report schema is `cec-dpos-stopped-native-history-export-v1`. It is one
JSON object, no optional/additional fields, these keys:

```text
schema, status, scope, run_id, profile_hash, config_hash,
genesis_sha256, native_config_sha256, provision_receipt_sha256,
chain_id, public_key_hex, node_id, height, tip_block_hash_hex,
tip_commit_canonical, closure_files, closure_bytes, closure_sha256,
source_unchanged, exporter_sha256
```

`status` is exactly `DATA`; `scope` is exactly
`native closure only; tip header does not authenticate its post-state`.
Hashes are 32-byte lowercase hex; run ID is 16-byte, public key 32-byte and node
ID 20-byte lowercase hex. Height/count/bytes are nonnegative JSON integers,
height positive; chain ID retains the existing native validation.
`tip_commit_canonical=false`, `source_unchanged=true`. Closure counts exclude the
report. Define `closure_sha256` over lexicographically sorted closure filenames:
for each file append its UTF-8 name length as u32 big-endian, name bytes, file
length as u64 big-endian, then its raw 32-byte SHA256, and hash that stream.
`exporter_sha256` identifies the actual executable (bounded 256 MiB read), checked
separately against frozen build provenance by the caller; it is not self-appointed
trust. No source DB inventories, private paths/records or key hashes are exported.

Exit zero writes exactly the same report bytes plus their terminating newline
to stdout, at most 64 KiB including newline. Usage/refusal exits 2, timeout exits
124, with bounded stderr at most 16 KiB and no success stdout. An output/flush/
stdout error is a nonzero failure; a possibly completed report after a late
failure never overrides the exit status. Partial output is retained as incomplete,
without a success report before the completion gate; do not delete sources or
silently resume/reuse the destination. A killed process similarly grants no
success. A consumer must still authenticate all candidate files.

All output/report bytes remain **untrusted public DATA** until the unchanged
pinned observer authenticates the native closure under independent pins. The
report is not an initialization pin, signing credential, private CEC history,
launch authorization or proof that signed header F authenticates S(F). The native
header authenticates its prior application hash; retained Stage/private state
requires its existing separate verification. No CEC writer open, projection
publication, wallet/witness export, key creation or service start belongs here.

## Source and build ownership for S12-P1

Own new non-test files `tools/stopped-native-history/{main,reader,encoding}.go`,
focused tests in that directory, and `scripts/stopped-native-history-build.py`.
Factor the substantive bounded NSR/S11 fingerprint/open/pair/encoding primitives
into `reader.go`/`encoding.go`. Existing stopped-reader tests may stage those core
files (excluding the new main), retaining their campaign wrappers and historical
evidence. Only their test-source staging list needs the shared files; do not add
them to signing-guard production `SOURCE_FILES`.

For direct reuse of context/join verification, the **new exporter build list**
freezes the exact unchanged sixteen guard library files below, followed by the
three new exporter files. Stage all as package `main` in a fresh build directory
and build an explicit file list against the existing pinned native module. Exclude
`tools/engine-guard/main.go`, every `_test.go` and all campaign drivers from the
new production executable.

```text
files.go journal.go guard.go provider.go genesis_pop.go
sync_protocol.go sync_control.go sync_socket.go sync_lifecycle.go sync_native.go
native_storage.go native_storage_protocol.go dpos_p3.go terminal.go
operational_entry.go rotation_custody.go
```

This is source-only feasible: existing guard `main.go` contains only its option
parser/dispatch/main; no other production file calls that dispatch. The new main
calls only the read-only export core, which invokes existing original-prefix,
genesis/configuration, projection, same-tip and quorum checks. Linking library
definitions does not authorize their signing/writer/service functions. There is
no route to them from the exporter CLI; compilation and executable reachability
checks are implemented through the separate build and focused tests. Do not replace those verifiers with copied
weaker checks or extend guard dispatch to avoid the separate build.

Use [abci-engine-lock.json](../artifacts/abci-engine-lock.json)'s Go 1.27.1 and
CometBFT commit `94d77f9f51a72e2b7d832798859f6222f08028f8`, exact existing
dependency patch/go.mod/go.sum and verified toolchain/cache. Build offline,
`-mod=readonly -trimpath`, Go package/CPU budget 2 under the existing resource
policy, one build owner. The new build script freezes/hashes its explicit sources,
script, source commit, lock/toolchain/native dependency identities, flags and
actual executable into a **new exporter-specific immutable receipt/object**;
use finite build commands (600 seconds each, owned cleanup) and the existing
artifact guide's freeze/provenance rules. Do not relabel a test binary, overwrite
old frozen outputs or infer per-role compilation from current HEAD.

Keep accepted guard production source set/bytes/pin
`95fc939ab2cf54b33e006f47b0e995bc372c6ceaa21db200a3c64cf857894351`
and observer production source/bytes/pin
`2f94330386657511e1bf07ecbbce17726f3cbf947db7161cc6b42dc4e179d878`
unchanged. No profile/proof/ledger/store format, external dependency version,
protocol/economic rule, observer or application change is selected. Follow
[test-efficiency.md](test-efficiency.md); reuse compatible artifacts/reader and
cryptographic coverage. No Rust build is expected; any later required authorized
Rust build defaults to `CARGO_BUILD_JOBS=16` and Cargo `-j 16`.

## S12-P1 verification and historical P5 boundary

**P1 completed:** the owning report above records the actual checks and bounded
F4 result. The work-order language below describes that selected P1 verification;
it does not grant another invocation in P2.

S12-P1 selects focused new-command dispatch/input/report and
fresh-output checks, plus relevant active/missing/replaced lease/LOCK, source
mutation, wrong independent context, unsupported rotation/terminal/pruning/tip,
missing seen commit, bounds/deadline/partial-output refusals. Reuse adequate
existing genuine reader/quorum/encoding evidence; do not repeat a native campaign
or all old S11 test matrices. Targeted temporary/synthetic inputs establish only
their filesystem/dispatch DATA scope.

Then perform **one actual new-command export from one existing genuine stopped
home**, consumed by the unchanged pinned observer:

```text
cec-engine-observer --cec-dpos-s08-operational-entry --verify-evidence
  --genesis ABS_EXPORT/genesis.json --genesis-sha256 INDEPENDENT_SHA256
  --blocks ABS_EXPORT --height F
```

Use the fixed export bound above and a separate 120-second observer bound with
10 seconds for owned stop/reap. Verify actual executable/source provenance first;
compare unchanged source fingerprints/closed handles and the observer's checked
native result under original pins. The report alone is insufficient. Do not add
a Rust writer reopen or claim private-state recovery/payment completion. Broader
public replay is not selected; absent separate replay, report native closure only.

**Historical P5 candidate selection (before P1 execution).** The original P4 home was
**reported** stopped at F4 in
[F2](https://github.com/echo28303/cec-support/blob/b38e933f8e20c5c3fd6ba72faf3ab288806e38ad/reports/CEC-DPoS/S11-P4/FOLLOWUP-02.md).
It is a future candidate, not inspected in P5. The later instruction must first
establish current availability/ownership/state/original pins/provenance. If
missing or inconsistent, report BLOCKED; do not generate a proof/fixture/key,
provision/bind, reopen a writer or restart services to manufacture evidence.
No old P4/F1/F2 or S06 allowance is renewed or carried forward.

S12-P1 publishes its focused implementation/result with separate source/
support commits and honest PASS/FAIL/BLOCKED/NOT_RUN scopes. Its original stop
before S12-P2/S13 and P5's earlier stop before S11-P6/S12 execution are historical. S12-P2 now selects only documentation and the one
[S13-P1 contract](dpos-s13-entry.md), not S13 execution. OPEN-10/20/21 remain
open, L01 observation-only, Z1/Z2 UNRESOLVED; jail/unjail and Treasury payout stay
disabled; OPEN-22 partial and OPEN-23 real distribution policy separate. No public
activation, trust distribution, recovery-root, rollback/physical-fault or
whole-slice/testnet qualification claim is added.
