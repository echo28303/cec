# CEC finite logical models

These are executable, independent TLA+/TLC models of CEC-v0's exclusion and durability rules. They are model-only targets; they are not linked into any Rust binary. They do not generate a native proof, implement signature cryptography, exercise RocksDB or simulate physical power loss.

The original specification documents 02, 03, 06, 07 and 11 define these finite model abstractions. Current implementation authority is the [NAM contract](../docs/nam-contract.md) and [shared fee contract](../docs/nam-fees.md). These models cover ordinary exclusion/durable-history properties only; their historical fixed-output capacity parameters do not qualify current NAM cardinalities, conditional groups, H01 or DPoS. The model preserves non-expiring reservation history, atomic multi-input reservation, valid-RC publication supersession without history rewriting, certificate subset equivalence, signed-record provenance, and deliberately unsupported contention recovery. No liveness/fairness assertion forces contended payments to finish.

## Reproduce

From the application root, using the recorded local Java installation:

```sh
python3 scripts/run-model-setup.py
python3 scripts/run-model-suite.py
```

The setup verifies the existing tool or downloads the pinned official release. It refuses an existing mismatched file. `tool-lock.json` records the exact official URL/tag/commit, published SHA-1 comparison, and SHA-256 of the downloaded bytes. The executable jar remains ignored under `.local/tools/`; no arbitrary or rolling nightly jar is accepted.

Run one configuration:

```sh
python3 scripts/run-models.py --model CECExclusion --config CECExclusionCrash.cfg --seconds 180
```

Run a deliberate reachability query:

```sh
python3 scripts/run-models.py --model CECExclusion --config CECExclusion-NeverSupersession.cfg --expect-witness NeverSupersession --seconds 180
```

The configured `Never*` predicate is the negation of a desired reachable state. The expected TLC invariant violation is a witness trace, **not** a safety counterexample or a complete safety exploration. All regular safety invariants remain configured ahead of that predicate. The runner can classify only an explicitly configured `Never*` name as an expected witness; an unexpected safety invariant failure remains FAIL. Normal exhaustive checks require exit zero and TLC's explicit completed-with-no-error result.

The standalone runner resolves `../cec-support/config/resource-policy.json` and uses its `test_workers` ceiling for TLC workers and JVM active-processor count. `--workers` selects a lower width and `--resource-config` selects an explicit policy file. It records the selected policy snapshot in each new run manifest. The suite explicitly passes the two-worker setting pinned by `run-plan.json`; it runs sequentially, with a 180-second per-run limit and a 600-second suite budget. Java `-Xmx4g`, seed `20260916`, and fingerprint polynomial zero remain pinned. A timeout is not PASS. No state constraint, symmetry quotient or random simulation truncates the safety models.

Every run creates a new timestamped directory under `../cec-support/evidence/p1-model/` containing source/config copies, exact command, tool/source/config/runner hashes, Java version, available Git identity/dirty state, raw output and outcome. No failed or prior run is overwritten or removed. These files are public model data, not wallet/private runtime data.

## Model boundaries

| Model | Finite bounds and abstraction | Checked behavior |
|---|---|---|
| `CECExclusion` | Four identities, three honest and one Byzantine; q=3; two native-valid abstract transactions T(A,B) and U(A,C); M=4 and B=1; all quorum subsets | Atomic reserve intents, durable signature/outbox and send ordering, symbolic issued signatures, conflicting-RC/finality exclusion, certificate-subset-equivalent publication, partial-history supersession, durable availability, withheld certificates, checkpoint exclusion/capacity, and no history rewriting |
| `CECExclusionCrash` configuration | Same model; any honest participant may crash/restart repeatedly, retaining durable state | All preceding checks over volatile online/offline states; no restart-based forgetting |
| `CECDurable` | One honest serialized writer plus an explicit reachable valid RC prefix issued by the other two honest identities and the Byzantine identity; two overlapping transactions; budget one | Separate durable intent, volatile signature computation, durable signature/outbox, send, failure-before-batch/atomic write failure, crash and storage repair/restart; history and required data survive |
| `CECCapacity` | Four identities/q=3; four independent abstract transactions; model-only leaf capacity16/genesis2 => M7/B1 | Lifetime distinct-vote budget, persisted counters and outboxes across crash/restart, arbitrary Byzantine issued records, withheld publication, and total certified output pairs within capacity |
| `CECCapacityZeroBudget` configuration | Model-only leaf capacity4/genesis0 => M2/B0 | No honest reservation can be issued despite Byzantine messages; residual capacity does not authorize exceeding the conservative vote budget |

The small leaf counts are **model-only capacity variables**. The application cryptographic tree remains native depth 32. They are not alternate circuits, a production option, or a native-proof capacity test.

In the distributed model an honest reserve signature can enter the sent-record set only after a durable intent and outbox. Byzantine actions add only records for their own identity. RCs and PCs are reconstructed from actual issued signer records and cardinality checks; no arbitrary Boolean may assert certificate validity. The detailed writer model starts from a fixed, explicitly described valid peer-signature prefix for T, isolating the losing U reservation followed by T publication.

`CECExclusion` retains one concrete valid RC subset per local transaction. Every possible valid first subset is explored independently; later equivalent variants are abstracted because publication signs the same transaction/context and never the subset. Both T and U are assumed already validated genuine payments with the committed genesis anchor. This model does not prove native monetary soundness, parser validity, historical-root witness arithmetic or SHA-256 collision resistance.

Checkpointing is a single atomic committed-effect transition over a fully available logical receipt. It ignores local partial histories and preserves final receipts. ABCI staging/Commit response boundaries, native signed-block verification, exact app-hash bytes, database crash reconciliation, full observer replay and missing-history startup are separate required implementation tests. Complete coordinated rollback of all key/history/continuity state is outside the honest-storage model and cannot be detected from that same restored snapshot alone.

Finite exhaustive exploration remains bounded evidence. TLC fingerprints can collide; logs retain the tool's reported collision estimates. No model result is a general proof, cryptographic audit, network benchmark, A2 storage result or evidence of CEC superiority.
