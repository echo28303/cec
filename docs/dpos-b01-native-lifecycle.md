# B01 closed native lifecycle

2026-11-11 (America/Chicago; native execution 2026-11-12 UTC).
**B01 PASS across original B01 + B01-F1.** F1 observed the corrected production
excluded-signer refusal on the original slot-3 state. Both original allowances and
the separate F1 window/start allowance are consumed. The original failed invocation
remains FAIL. See the [F1 follow-up](https://github.com/echo28303/cec-support/blob/codex/dpos/reports/CEC-DPoS/B01/FOLLOWUP-01.md).
See the [B01 result](https://github.com/echo28303/cec-support/blob/codex/dpos/reports/CEC-DPoS/B01/SUMMARY.md)
and the unchanged [A01 outcome inventory](dpos-completion-audit.md#b01).

## Capability and interfaces

This connects existing administration reducers to the ordinary `cec-abci-node`
path, committed writer projection, native observer and guarded signer. It is a
fresh closed local capability; public network admission remains disabled.

| Binding | Exact value |
| --- | --- |
| Descriptor | `cec-network-dpos-b01-native-lifecycle-local-v1` |
| Semantic profile | `91694d0e6b5a4fc1a0d616b36b705376fab7c1b0538ea5a33573bb4af9511a31` |
| Semantic domain | `CEC/DPoS/B01-native-lifecycle/local/v1` |
| Staking codec | `CECSTK\x18\x00` |
| Committed projection | `cec-native-authority-b01-lifecycle-v1` |
| Observer capability / flag | `cec-dpos-b01-native-lifecycle-v1` / `--cec-dpos-b01-native-lifecycle` |
| Node selector | `--dpos-native-lifecycle` |
| Guard genesis possession request | `cec-dpos-b01-native-lifecycle-genesis-pop-v1` |
| Authenticated cadence | 12,000 ms blocks; five-block epochs |

The semantic digest is derived in
[`native_lifecycle.rs`](../crates/cec-ledger/src/staking/native_lifecycle.rs).
Old descriptor/profile IDs, state tags, historical binaries and custody retain
their meanings. Unsupported crossed formats refuse; no conversion or reset exists.

| Allowed history in a fresh instance | Timing and bound |
| --- | --- |
| One Retire | Original operator, sequence one; routine snapshot H, exclusion H+2. |
| One EmergencyRemove | Original operator, sequence one; finalized R emits exclusion R+2. |
| One Rotate, optionally followed by same-pool RemoveAfterRotation | Genuine successor possession, sequence one then two; rotation H+2, removal R+2. |

Four original pools and financial slots remain fixed. The composed family allows
only the existing single successor. No mixed families, different second pool,
third action, repeated rotation, generic registration, reentry or new quorum is
admitted. Original operator, pool and owner authority remain immutable.

The bounded `framed_control` gate reuses canonical request codecs. Common checked
folds authenticate proposal/finalization, canonical entry-ID order, current key,
context, signatures/PoP and atomic failure; CheckTx is advisory. Genesis CheckTx
uses the independently pinned genesis time when no prior block time exists.
Exact accepted retries retain their bytes, identity and original R/operation/
emission/effectiveness after later state changes. Only an exact committed
administrative receipt bypasses financial receipt indexing.

The simplification is one typed frame, one control fold and the existing reducers,
projection publisher and native verifiers. No second admin journal, exporter,
financial engine or lifecycle framework was introduced. Historical specializations
remain necessary for retained evidence and their distinct admitted action sets.

## Projection and signing

The locked committed writer projection adds explicit `retirement`,
`emergency_removal` and `removal_after_rotation` receipts beside `rotation`.
Each carries the original signed request, request ID, accepted height and operation,
and nullable emission/effectiveness. Operation zero is valid; absent, null-required,
duplicate and unknown fields refuse. Durable activation, held directory identity,
owner-only paths and synced atomic replacement precede publication.

The guard joins exact context, full previous/current/next/F+2 keyed power sets,
native stores, full parent BlockID and signed historical authority. Header h
authenticates S(h−1), V(h) and V(h+1); its LastCommit belongs to h−1. An excluded
key can legitimately appear in E's LastCommit for E−1, but cannot contribute at E.
No known-key/count shortcut substitutes for membership or weighted quorum.

For B01, signing startup checks complete retained private history and the joined
native/application state, then refuses an actually excluded identity before
`native.Start`. Fresh authorization still precedes PREPARE; exact retained response
reconciliation does not grant fresh signing. No new tombstone, suspicion bit,
custody deletion, recovery root or public reader daemon is introduced.

The native attempt exposed an existing diagnostic boundary: `sync_native.go`
discarded the provider's specific error. The corrected wrapper passes only the
typed `errLifecycleExcluded` classification, rendered as
`B01_INELIGIBLE_IDENTITY: authenticated effective lifecycle exclusion`.
Other errors remain sanitized, including a different error with identical text.
This correction had focused tests at the original handoff, when corrected native
execution was **NOT_RUN**. F1 below now supplies the actual production observation.
The original failed attempt and its offline diagnosis keep their original scopes.

## Financial and timing boundaries

Retirement remains routine H+2; emergency removal remains R+2. The genuine
composed handler case retains the H5/E7 rotation promise under R6/E8 removal:
the successor can serve H7 and the pool is absent at H8. Its unfinished predecessor
financial cut survives. A fresh removal after effective rotation must name the
successor; earlier accepted retries retain their original key.

Native authority never remaps the original four financial slots. All four old
reports and all three target ACKs remain required for the four-to-three handover.
No B01 action completes a cut, signs a financial handover, unlocks uncertainty,
forces an owner exit, resets an exit clock, creates a serious event/penalty or
collects Treasury funds. Ordinary issuance/rewards remain real ledger changes.
Existing ownership, backing, carries, commissions, debts, exposure and protected
prior obligations continue through the established reducers.

## Maintained use and verification

[`dpos-b01-native-lifecycle.py`](../scripts/dpos-b01-native-lifecycle.py) has
separate `--phase prepare`, `run` and `collect` operations with an explicit
`--artifact-build` and absolute private `--root`; `run` also requires `--review`.
Preparation requires an absent root and creates writer zero exactly once; the
actual service reopens it, while the other three original writers use `--create`.
It checks exact source/role/lock pins, 12-second/five-block genesis, genuine powers
and credit before launch. Do not rerun preparation against retained state.

The actual node command selects `--dpos-native-lifecycle` with independently pinned
`--genesis`, `--genesis-sha256`, `--config-hash`, matched `--native-helper`, NAM
`--profile`, original `--store`/`--identity`, loopback `--listen` and `--engine-rpc`.
The new selector is mutually exclusive with old lifecycle selectors. Retained
opens preserve the maintained replay-history/live-RPC distinction.

Use [the artifact guide](../crates/cec-lab/ARTIFACTS.md) and
[test-efficiency](test-efficiency.md), with one build/signing owner. Rust builds
use `CARGO_BUILD_JOBS=16`, Cargo `-j 16`, release/locked/offline and compatible
caches. The node uses `pndr-local-network-candidate`; the test role also uses
`local-fault-tests`. Observer and guard builds select `--b01-native-lifecycle`
and the pinned Go toolchain; their separate Go budget remains two.

The current controller also retains the group-reaping wrapper used by the original
run: Linux subreaper adoption and the existing S11 `reap_owned_group` helper.
Its exact source-role set now includes `reap_driver`. Finite commands reserve
cleanup within their own budgets; live application/child cleanup shares 45 seconds.
Group residue, forced cleanup and an elapsed live window over 600 seconds cannot
be reported as PASS. The original frozen controller and its outer wrapper are
retained separately; this consolidation has syntax/diff checks and no new native
execution.

Focused selectors are `cec-ledger`'s `native_lifecycle` tests,
`b01_native_lifecycle_tests::signed_handler_paths`, Go `TestB01*`, and affected old
`operational_entry` checks. The Rust fixture selector is ignored by default and
has distinct init/preflight/replay/financial phases. The Go stopped capture and
excluded-startup diagnosis are test-only finite adapters over existing readers;
the latter has no FilePV, provider, node or signing execution.

## Observed result and remaining boundary

All four ordinary native services started. Each original key had power 10; actual
commits at heights 1–4 carried 40/40 power. One exact request was admitted and
included at **R3, operation 0**, with unchanged R+1 membership, **E5** exclusion
and signed **H6**. Actual E5 and H6 commits carried 30/30 surviving power. Named
S(5) is `98fc80ad8bc2c570ac00ee4448634ef8549af0ed7a92541ad0ee44749b7653d4`,
matching H6 AppHash and every original writer's committed E checkpoint.

The removed engine stopped at application/native floor 6 with highest private
decision 4. Its one same-home/history start exited 1 with
`native guard failed closed: guarded native provider failed`. The outer controller
therefore retained **FAIL / EXACT_AUTHENTICATED_EXCLUSION_REFUSAL**. No further
native start occurred under that original allowance; F1 is recorded separately below. A stopped reconstruction through the shared join verifies
the exclusion classification and unchanged pre-restart projection, journal,
FilePV, custody and config, but is separately labeled offline diagnosis.

All four original native processes exited zero; the four idle ABCI applications
exited by SIGTERM. The rejected start is a separate ninth group. All groups and
helper descendants were reaped without force in **88.510 seconds** including
descendant cleanup. No Rust graceful-drain or physical-fault claim is made.

Separate stopped commands passed: strict named-E replay 12.945s, native history
capture 0.130s, all four financial opens 54.614s and exclusion diagnosis 0.049s,
each under a separate 300-second bound including cleanup. Every stopped floor was
6. Financial readiness was legitimately true at genesis and false after the cuts;
all four original slots/keys remained, sealed=false, installed=null, effective
tag height=7 and financial tag height=1. Each retained 48,292,240,605 bytes of
credit under the unchanged 68,719,476,736-byte ceiling. The later effective tag
reflects the existing routine H5/E7 reward reweighting, not completed finance.

The original handoff left B01 open because its restart did not expose the explicit
authenticated reason. The separately authorized F1 below closes that one missing
boundary. A01's original **10 backend + 4 additional testnet** inventory remains
unchanged; current remaining work is **9 backend + 4 additional testnet** outcomes.
S08-P1/P3/P4 owner-rights/financial evidence and S08/S11 service/journal evidence
are reused only at their unchanged historical scopes. Whole S07–S13, AT-09/AT-29,
OPEN-07/OPEN-21, DPoS and testnet remain unqualified; B02, S14 and activation are
not started.


## B01-F1 retained production refusal

F1 continued the same session and original `.local/dpos-b01/run-01`. It added
only the retained `verify-excluded-restart` phase, its narrow independent
supervisor and five disposable controller checks. No Rust/Go rebuild was needed.
The phase shares the existing process owner, subreaper and group reaper, original
argument constructor, exact source/role checks and maintained native verifier.
The simplification is reuse of the already corrected guard and complete original
closure; no new signer mode, tracing framework or financial observer was added.

New immutable selection:
`299dc6cc716f3b55a9bed0503d66c495171023fa47e86bc86dd267f0dc29c337`.
Corrected guard/inspector retain correction build
`3c9cd746d5bec6b8a86f4943e450a3ef0fa4b042cebd84919a6504ac0687d085`;
node/observer retain original build
`5a76cecec6c82a6c3fcb450749acd3d1f9e861f01cfb626b4af4adf0ad9d09ae`.
The current Python sources have their own exact pins. No compilation from the
final publication HEAD is inferred, and original `run-01/bin` is unchanged.

The executed invocation, from the source worktree with the original artifact
store selected, was:

```sh
python3 scripts/dpos-b01-f1-supervise.py \
  --phase verify-excluded-restart \
  --artifact-build 299dc6cc716f3b55a9bed0503d66c495171023fa47e86bc86dd267f0dc29c337 \
  --root "$PWD/.local/dpos-b01/run-01" \
  --output "$PWD/.local/dpos-b01-f1/attempt-01" \
  --readiness "$PWD/.local/dpos-b01-f1/attempt-01/readiness.json" \
  --review "$PWD/.local/dpos-b01-f1/attempt-01/review.json"
```

This is a consumed invocation. Fixed exclusive `b01-f1-window.json` and
`b01-f1-start-use.json` markers live under the original root, independently of the
output path. Partial/existing markers and failed spawns consume authority; they
cannot be deleted or renewed. Original prepare/run/collect were never invoked.

One original slot-3 `cec-abci-node --dpos-native-lifecycle` reopened without
`--create`, using original store/identity, profile, all nine required values and
`--reopen-native-history .../stopped-history/slot-3`. History supplied only retained
Stage replay; production live-RPC verification remained configured. Survivors
stayed stopped. Actual Info and `/cec/state` served F6 after 13.239s, with S(6)
`82c2428a5a72864795d909d20d780169fdef9a5113ee49e76b0e4dce67731766`.
This is retained private S6, distinct from the original H6 authentication of S5.

The sole corrected ordinary guard start used original home/guard/run/config/
genesis, with 286.218s remaining, and naturally exited **1** with exactly:

```text
native guard failed closed: B01_INELIGIBLE_IDENTITY: authenticated effective lifecycle exclusion
```

Its real height-6 ABCI handshake, exact compiled provenance and typed production
path establish authenticated refusal before `native.Start`. The guard/proxy group
was reaped while the app remained available; then the idle app exited SIGTERM and
its helper group was reaped. Both service groups were empty without force. The
300s window including cleanup/final comparison took **15.028111s**, preserving the
90s reserve; the independent supervisor completed in **16.883112s**, without
intervention or residue. The guard's invocation had an absolute 45s cap. No
successful native startup, fresh signature or new consensus progress occurred.

Before readiness, after app readiness, after refusal and after cleanup, F6/L4,
sequence **26**, **25,404** journal bytes, complete native private history,
FilePV/custody/binding/config and all original protected bytes matched. All
**369** historical/protected files, original failed result, diagnosis, closure,
selection and old clocks remain unchanged. The complete original writer continuity
journal/key bytes and lease identities also match; production retained opening
replays and checks the full DB image against those batches. Thus the original
financial sequence 13/authority/reservations remain unchanged; the all-four
financial results are reused, not freshly rerun.

The normal projection publication replaced inode 50606860 with 50606717 while
preserving exact bytes and authenticated meaning. Ordinary writable database
opening changed 38 raw paths across native LevelDB and writer RocksDB, including
WAL/log/manifest/options files and a native state SST. These are recorded privately;
logical state and signing history remain unchanged. A separately bounded stopped
command (0.034s) reverified the original full private journal and authenticated
native F6 join with the corrected inspector. Its full stopped comparison took
0.602s, including source comparisons and released lease/port probes.

One bounded independent review identified and resolved interruption cleanup,
post-shutdown comparison and guard-launch timing gaps before the clock. Five
disposable tests passed for consumed/partial markers, failed spawn, exact natural
exit/budget, malformed transport, interrupted owner/orphan cleanup and timeout
cleanup. Existing sanitizer evidence was reused with unchanged exact inputs.

B01 is now complete at its selected boundary across the original implementation,
R3/E5/H6/replay/financial evidence and this F1 runtime result. Original SUMMARY and
runtime FAIL remain historical. No B02, S14, public qualification or activation
follows; other decisions, gates, whole-program limitations and original coverage
are unchanged.
