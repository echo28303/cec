# DPoS S13-P1: effective single-rotation native-history export

**Implemented and demonstrated 2026-11-11: S13-P1 PASS at bounded native-closure scope.**
The explicit effective-single-rotation mode of `cec-dpos-export-native-history`
exported the historical P7 original stopped home at actual **F10**, A2/M5/E7.
The unchanged pinned observer verified that closure, consumed the required
`validators-7.json`, and refused both a missing transition response and altered
key/power membership on disposable public copies. The original eleven-option
v1 lane remains intact. No successor private custody, writer or validator was
opened or started. This is native closure, not authenticated private S(F),
signing recovery, financial completion or testnet qualification.

This contract was constructed by S12-P2 and executed in the new S13 session
from accepted source `ea56f697df648c78677c7600b9f1f4dc516772d9` / support
`9be9b10efff68727a980429c039480e6b38fb7bc`. See the
[S13-P1 report](https://github.com/echo28303/cec-support/blob/codex/dpos/reports/CEC-DPoS/S13-P1/SUMMARY.md)
for exact evidence, provenance, retained checker failures and remaining gates.
There is no new executable, verifier, service, custody reader or recovery framework.

## Demonstrated build and usage

The CLI below remains the maintained invocation. Its expected pins must come
from the original independently retained run/acceptance records. Omitting
`--effective-rotation-id` selects only the original unrotated v1 lane.

```sh
python3 -B scripts/stopped-native-history-build.py --name NEW_BUILD_NAME --support /absolute/cec-support --shared-build-root /reviewed/cec --test-filter '^TestS1[23]' --timeout-seconds 600
```

Use a fresh build name. The completed `s13-p1-exporter-01` receipt selects build
`16692a644166f6edf8e68b2e4c84233f8dfbcf95d783c8cb53465e7003dd2634`, exporter
SHA256 `e6d268eb24d79ec4d9a6ff11eef8ca15dac1bdd0e95dd8da16f01231a14a179f`.
It freezes actual current inputs, not the historical guard/observer build.
Seventeen focused exporter DATA groups and the existing legacy-reader DATA
check passed; one bounded independent review completed before native export.
The one genuine export produced 32 closure files / 72,213 bytes. Its 1,510-byte
observer frame was decoded separately from the complete export manifest.
The original P1 cryptographic/protection coverage was reused; no S12 campaign
was repeated. Owned processes are stopped and original ownership returned.
**Stop before S13-P2/S14, public activation or a testnet campaign.**

Construction baselines are source `14c169c5127744a422295064e872d5561f96bf03` and
support `1353100cb000c54b7365fd10280ddde3fc3c4590`. The
[S12 contract](dpos-s12-entry.md) and
[P1 result](https://github.com/echo28303/cec-support/blob/1353100cb000c54b7365fd10280ddde3fc3c4590/reports/CEC-DPoS/S12-P1/SUMMARY.md)
establish original-home implementation and genuine stopped F4 native-history
verification PASS. That unchanged-authority case did not exercise a required
external transition-validator response, changed-authority export, private S(F),
signing recovery, writer reopening or fresh consensus. Its failures, review
corrections and actual artifact provenance remain in the owning report.

## Exact mode and independent request selection

Preserve the original eleven required valued options, spelling, separate-token
syntax and semantics. With no new option, exactly 22 tokens select the existing
original-only lane: any rotation receipt still refuses, and success retains the
exact twenty-field `cec-dpos-stopped-native-history-export-v1` report.

The sole extension is one additional **valued** option:

```text
cec-dpos-export-native-history --home ABS_ORIGINAL_HOME
  --guard-dir ABS_ORIGINAL_GUARD --output ABS_NEW_DIRECTORY --height F
  --run-id LOWERCASE_16_BYTE_HEX
  --genesis-sha256 LOWERCASE_32_BYTE_HEX
  --config-hash LOWERCASE_32_BYTE_HEX
  --profile-hash LOWERCASE_32_BYTE_HEX
  --native-config-sha256 LOWERCASE_32_BYTE_HEX
  --provision-receipt ABS_ORIGINAL_PUBLIC_RECEIPT
  --provision-receipt-sha256 LOWERCASE_32_BYTE_HEX
  --effective-rotation-id EXPECTED_LOWERCASE_32_BYTE_HEX
```

`--effective-rotation-id` both selects the new mode and pins the expected existing
request identity; it is not a boolean flag. Exactly twelve valued options/24
tokens are required, each once, in any order. The new value is nonzero lowercase
32-byte hex. Refuse missing/empty/malformed values, duplicates, unknown/positional
or mixed options, `--name=value`, a second mode selector, environment defaults,
and any new-mode invocation omitting an original option. Standalone `--help`
may describe both lanes without input access and cannot mix with either lane.
All CLI and independent-pin syntax checks precede input opens/output creation.
Source-context equality checks retain the inherited locked read order and complete
before output emission.

Use the existing request identity, not a new receipt digest:
`namGenesisDigest("CEC/DPoS/rotation-request/v1", canonical_request_bytes)`, as
checked by `operationalProjection.keys` against `rotation.id_hex`. The caller's
expected ID comes from independently retained authenticated original request/
acceptance provenance, before reading the candidate home/projection/export.
For the historical P7 candidate, its published request ID is
`f1d6fdbae3a51b15fc64fb0b026ecc8da16209a97534d16987efa590b8c5f890`.
That historical value supplies no default or fresh eligibility claim. All eleven
original run/hash/receipt pins retain their independent original provenance;
neither candidate nor success report appoints expected identity or trust. No
new request file, successor path/key option, registry or pin-distribution system.

## One original slot and one already effective rotation

Keep the original `--home`, **original** `--guard-dir`, original public provision
receipt and original CREATE/GENESIS_POP_INTENT/GENESIS_POP_RESULT/BIND prefix.
The original native DBs, transport, application and writer are shared across the
[operational handoff](dpos-s08-operational-entry.md). The separate successor
runtime takes the original owner-lock inode through `successorLease`; the
exporter takes that same original lease read-only. A live successor therefore
conflicts without inspecting its private custody. Do not call `openGuard`,
`loadRotationOriginal`'s private-file checks, signer provisioning/binding/start,
or successor key/FilePV/journal-tail readers from the exporter.

Retain independently pinned genesis/config/profile/run/receipt, exact descriptor
`cec-network-dpos-s08-operational-entry-local-v1`, operational profile
`c2e56a2695836bb25757fbcefd557ee0b62bbad1f32b9e3348054736772a911c`,
authenticated 12,000ms/five-block timing, four original genesis/financial
associations, 2 MiB native block maximum and original BIND lease identity.
Keep `validatedGenesis`, original PoP validation, `matchContext`,
`checkConfiguration` and `checkOperationalConfig`; no format or profile change.

The new mode requires exactly one non-null checked rotation receipt, nonterminal
projection, and no successor-custody identity in the original prefix. Reuse
`operationalProjection.keys` for the canonical CECROT01 sequence-1 request,
existing context bindings, stable pool/original operator mapping, operator
signature, successor possession signature and role-collision checks. Require:

- Receipt ID equals the independent `--effective-rotation-id` and recomputed
  existing request identity. Its old consensus key equals the original prefix/
  receipt `public_key_hex`; its pool is that original slot's roster pool. The
  successor is distinct from every original consensus/operator/financial key.
- Accepted height A is positive; accepted operation is the receipt's uint32
  operation index (zero is valid). Emitted M and effective E are both non-null
  positive heights. Retain checked chronology `A <= M`, `M % 5 == 0`,
  `E == M + 2`, and `E <= F`; arithmetic is checked, within the supported height
  dependency domain. These fields come from the writer's checked projection,
  not a reimplemented financial acceptance/economic evaluator.
- Actual native V(E) contains the authorized successor at positive real power
  and excludes the replaced key. Thus an effective receipt alone is insufficient.
  No pending/unemitted/merely scheduled rotation, second request/foreign
  successor, terminal, recovery extension or signing resumption is supported.

These are bounded initial producer limits, not new protocol rules or permanent
architecture. The export neither inspects private signing eligibility nor
completes financial handover; no financial-readiness gate is added.

## Complete height-dependent native history

Retain canonical F in **1..2048**, initial native height/base 1, no pruning, all
required state/validator/parameter/FinalizeBlock-response records, and exact
`F == state.LastBlockHeight == blockstore.Height() == projection.Height`.
Require the effective E at or below this actual same tip; no lower historical
selection, tip chase or synthesized missing record.

Extend the existing authority walk rather than bypassing `s12OriginalSets`:
obtain checked `operationalKeys` from the selected receipt and apply its `set`
validation to **every native authority dependency 1..F+2**, with canonical keys,
one to four members, positive actual powers and native total-power limits.
For h<E only original-cohort keys are eligible; for h>=E the authorized successor
replaces the old key, which is excluded. Other eligible keys remain the original
cohort. No unpinned successor before/after E, old-key return, or second successor.
Require the native V(E) transition above; preserve actual subset/power changes
rather than assuming four rows or equal powers. Missing rows never become zero
power or synthesized validators.

Keep `s12ScheduledSets` equality of persisted V(F+1)/V(F+2) with native
`Validators`/`NextValidators`, and `operationalAuthority.verifyView`'s same-tip
projection/state/full-BlockID/current/next joins. Independently require genuine
`LoadSeenCommit(F)` verified under V(F), even though `verifyView` permits a
canonical fallback. Historical commits h<F are canonical=true; tip F is
canonical=false. No missing-seen substitution.

Retain each height's block/meta/parts/full BlockID, current/next authority hashes,
parameters, retained responses/results/AppHash ancestry, parent time/linkage/
LastCommit, evidence dependencies and real quorum checks in `captureVerifiedPair`.
In particular LastCommit at h authenticates h-1 under V(h-1), not V(h); the E
transition does not relabel historical votes. The unchanged observer authenticates
the consumed closure; exporter mode/context restrictions remain separate duties.

## Unchanged source protection, ceilings and output

Inherit the [S12 ownership and validation order](dpos-s12-entry.md#finite-reads-ownership-and-validation-order)
and [output contract](dpos-s12-entry.md#exact-output-and-bounded-report) without
relaxation. Canonical disjoint original home/guard/output paths and original
receipt handling remain; no retained input is created, chmodded, repaired,
migrated, relocated or reopened for writing.

| Resource | Fixed ceiling retained for this mode |
| --- | --- |
| DB inventories | 128 regular entries per DB directory; 256 MiB/file; 1 GiB aggregate across both DBs per fingerprint pass, including directory metadata/existing zero-byte LOCKs |
| Public context | Genesis 64 MiB, config 1 MiB, projection 32 KiB, original receipt 64 KiB; exact original pins |
| Original journal | Metadata at most 64 MiB; only four immutable records, each at most 64 KiB plus 36-byte framing/checksum, total 262,288 bytes; no later signing contents or whole-journal hash |
| DB reads/decoding | Shared 262,144 Gets/256 MiB returned bytes across both DBs; 2 MiB/record; predecode guards through F+2; eight open files/1 MiB block cache per DB, no unbounded iterator |
| Encodings | Native block 2 MiB; block JSON 48 MiB; commit JSON 4 MiB; validator JSON 64 KiB with one to four real keyed rows; aggregate ceiling applies |
| Complete output | 64 MiB including genesis and every closure file; exactly 3F+2 closure files (at most 6,146), plus one report at most 64 KiB; no extra files |
| Export invocation | 120s from dispatch, work cutoff 105s and final 15s reserved for closing/unchanged checks; 130s outer stop/reap bound; no clock reset/helper/network/service |
| Observer invocation | Separate 120s bound for each selected invocation, including 10s for owned stop/reap |

Existing exclusive nonblocking original owner lease remains held through both
complete DB fingerprints **before either DB opens**, read-only/error-if-missing
normal-lock opens, closing every acquired handle and final source/context/prefix/
lease checks. Attempt all close/unchanged checks under the lease on success and
refusal, including partial opens; retain timeout identity and close failures.
Compare path/device/inode/owner/mode/link-count/size/mtime/ctime/digests, including
DB directory metadata. Release ownership only after checks. Preserve the bounded
cooperating-owner/pathname claim, without atomic-snapshot, arbitrary-process,
whole-image rollback or physical-power-loss claims.

Use fresh exclusive output 0700 and regular no-follow files 0600. Preserve the
existing Comet JSON-RPC encoding: exact genesis bytes, block/commit 1..F and
validators 1..F+1; V(F+2) is a source join, never an extra output. Check each full
write/sync/close. Close DBs/check unchanged inputs before writing `export.json`
last; flush/close the report and directory before zero exit. Preserve incomplete
outputs, collision refusal, late output/stdout failure and no silent resumption.

## Exact new-mode report

Only the explicit new mode emits
`schema="cec-dpos-stopped-native-history-export-v2"`. It is one closed object
with exactly **28 required fields**, no additional/optional/null fields:

```text
schema, status, scope, run_id, profile_hash, config_hash,
genesis_sha256, native_config_sha256, provision_receipt_sha256,
chain_id, public_key_hex, node_id, height, tip_block_hash_hex,
tip_commit_canonical, closure_files, closure_bytes, closure_sha256,
source_unchanged, exporter_sha256,
mode, rotation_id_hex, rotation_pool_hex, successor_consensus_key_hex,
rotation_accepted_height, rotation_accepted_operation,
rotation_emitted_height, rotation_effective_height
```

All twenty original fields retain their existing types and meanings except the
explicit schema version: status DATA; scope exactly
`native closure only; tip header does not authenticate its post-state`;
`public_key_hex` and `node_id` always identify the **original slot** from its
original provision receipt/prefix, never the successor. `mode` is exactly
`effective-single-rotation`. The three new `*_hex` fields are lowercase 32-byte
hex, copied only from the checked expected request/pool/successor. New heights
are positive JSON integers with the checked A/M/E chronology; operation is a
JSON integer 0..4294967295. `height=F`, `source_unchanged=true`,
`tip_commit_canonical=false`. No private paths, key-file hashes, successor custody
metadata, signing records or request bytes are exported.

Keep the existing sorted filename/u32-name-length/u64-file-length/raw-SHA256
`closure_sha256` definition covering **all** closure files, excluding report.
`exporter_sha256` identifies the actual selected executable, with the existing
256 MiB self-image read bound, independently checked against new frozen provenance.
Zero exit writes identical report/newline bytes to file and stdout, at most
64 KiB including newline. Usage/refusal exits 2, timeout 124; bounded stderr at
most 16 KiB, no success stdout on normal refusal. Late stdout/flush/cleanup errors
remain nonzero even if a report exists. A report remains public DATA, not a pin,
credential, launch grant, private-state/recovery or S(F) proof.

## Implementation and build ownership

| Existing owner | Selected change/reuse |
| --- | --- |
| [main.go](../tools/stopped-native-history/main.go): `s12Parse`, `s12Snapshot`, `s12Prefix`, `s12Validate`, `s12Export`, `s12Finish` | Explicit twelve-option mode and versioned report; retain eleven-option original-only branch and bounded original context. Separate mode-specific rotation checks; no guard/service dispatch. |
| [reader.go](../tools/stopped-native-history/reader.go): `s12OriginalSets`, `captureOriginalSet`, `s12ScheduledSets`, `captureVerifiedPair`, `s12CaptureOpen`, `Close` | Reuse the checked per-height set primitive with the selected rotation's keys, preserve default refusal and shared protections/joins. No duplicate reader. |
| [encoding.go](../tools/stopped-native-history/encoding.go), focused tests in the exporter directory | Same RPC/write/manifest primitives and output bounds; focused new mode/report/refusal coverage only. |
| [operational_entry.go](../tools/engine-guard/operational_entry.go): `keys`, `set`, `matchContext`, `verifyView`, `operationalVerifyCommit`; [rotation_custody.go](../tools/engine-guard/rotation_custody.go): original prefix/lease semantics | Reuse checked request context/signatures, chronology, eligibility and joins; no edits to these library inputs or successor private-state reads. |
| [build script](../scripts/stopped-native-history-build.py) | Same explicit sixteen guard library files plus three exporter files; exclude old guard main, tests and campaign drivers from production. Update only if needed for affected focused tests/provenance. |
| [observer](../tools/engine-observer/main.go): `runFromSelectedHistory`, `loadRotationValidators`, `verifyEvidenceClosure`, `writeCheckedEvidenceBatch` | Consume the new public closure in unchanged operational keyed mode; preserve production source/list/locks/object. |

Own only necessary exporter files/tests, this contract/maintained usage, and any
strictly needed exporter build-script adjustment. Preserve ordinary writer,
guard/observer production inputs/source lists/locks, native dependencies,
proof/profile/store formats and all old objects/evidence. Freeze a **new**
exporter-specific immutable object/receipt from actual selected inputs using the
existing builder/artifact rules; P1's object/build remain historical and are not
relabelled. Use pinned Go 1.27.1/native commit
`94d77f9f51a72e2b7d832798859f6222f08028f8`, existing module/patch locks,
offline `-mod=readonly -trimpath`, package/CPU budget 2, one build owner and at
most 600s per command including owned cleanup. Follow
[test-efficiency.md](test-efficiency.md); reuse compatible caches and P1 coverage.
No Rust/native campaign or new role is needed. The dated execution above records the selected checks; a new build is not
authority for another retained-home invocation or campaign.

## Bounded evidence and precise stop

Use focused disposable DATA to cover new-mode parsing/mixing, independent ID/
context/signature mismatch, absent/pending/unemitted/future/invalid chronology,
wrong original slot versus successor, early successor/late replaced key/foreign
or second successor, V(E) absence, real subset/power handling and F+1/F+2 equality.
Prove the original eleven-option lane still refuses rotation and retains its
v1 report. Reuse adequate P1 protection/seen-tip/crypto/output checks rather than
repeating its full campaign; recheck an affected protection only if changed.
Complete one bounded independent review before a genuine invocation.

Then establish current original-source availability, stopped ownership, original
independent pins, expected request ID and exact final same tip/seen commit. The
[S08-P7 report](https://github.com/echo28303/cec-support/blob/1353100cb000c54b7365fd10280ddde3fc3c4590/reports/CEC-DPoS/S08-P7/SUMMARY.md)
provides **historical candidate** `joined-p7-01`: A2/M5/E7, intermediate restart
F8/L8, then C9/signed H10. Neither 8 nor 10 is a freshly verified final store/
state/projection tip. P2 performs no candidate census or private-state access.
If required original source/pins/provenance are unavailable or ineligible,
finish independent implementation and report genuine integration BLOCKED. Do not
create a replacement rotation/chain/key/proof, repair/migrate state, reopen a
writer or start services to manufacture evidence. P7's first financial handover
remains incomplete and `financial_ready=false`; export neither completes it nor
requires a new financial-readiness experiment.

S13-P1 selected one successful genuine export and unchanged observer consumption
from that original stopped home, plus the two required public-copy refusals below. Use a fresh private export and the fixed
invocation bounds; preserve any failed attempt. Corrected read-only rechecks need
a diagnosed cause, fresh output and the same ceilings under the current task's
authority; no unbounded retry or new campaign follows from this document.

```text
cec-engine-observer --cec-dpos-s08-operational-entry --verify-evidence
  --genesis ABS_EXPORT/genesis.json --genesis-sha256 INDEPENDENT_SHA256
  --blocks ABS_EXPORT --height F
```

Check the entire inventory/manifest separately. Decode the observer's complete
binary metadata frame: eight-byte `CECOBS2\0` magic, 16-byte header, kind 1,
zero reserved bytes, declared JSON body at most 128 KiB, exact consumption/no
trailing bytes, successful exit and `cec-s07-evidence-v1`.
Join independent genesis/chain/F/tip hash, native time/evidence, real current/next
authorities and header AppHash to the selected native result. Its
`closure_digest_hex` hashes ordered consumed content and reconstructed validator
protobufs; it has a different definition from export `closure_sha256`.

The selected transition must exercise a **required** external response:
V(E) includes the successor and V(E-1) does not, so at block E-1 the unchanged
observer's next-hash comparison must load `validators-E.json`. Check that file's
exact-height/count/total/key/power response against the authenticated
`NextValidatorsHash` of E-1 and `ValidatorsHash` of E. Do not assume every other
exported validator file is consumed. After the one successful original output
consumption, make two fresh disposable **public-output copies**: remove that
required file in one; alter its key/power membership in the other so the signed
hash no longer matches. Invoke the same pinned observer once per copy with the
same independent genesis/F and separate 120s/10s-cleanup bounds; both must refuse
nonzero with no successful authenticated result. Preserve success/failures and
leave the native source and original exported output unchanged. These two DATA
refusals exercise consumer dependency checking, not a new native attempt.

Completion means this one mode implemented, focused checks passing and the
one genuine rotated original-home closure/observer integration plus required
transition-response refusals demonstrated. The completed S13-P1 proves native closure
only: header F authenticates its prior AppHash, not private S(F), signing-custody
health, financial completion or fresh consensus. The S13-P1 report and separate source/support topic commits record that bounded
result; they grant no successor execution.

S12-P2 historically stopped before S13 execution. S13-P1 now stops before
S13-P2/S14 or any activation/qualification campaign. OPEN-10/20/21 remain open;
L01 observation-only; Z1/Z2 UNRESOLVED; jail/unjail and Treasury payout disabled;
OPEN-22 partial; OPEN-23 real-distribution policy separate. Whole S07–S13/testnet
remain unqualified. No rollout, recovery-root, economic, trust-distribution or
public-activation decision is selected. The dated result above applies only to S13-P1; broader qualification remains
NOT_RUN/unqualified.
