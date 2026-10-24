# CEC P1: owner-approved Orchard 0.16.0 amendment

Approved 2026-10-01. This amendment updates the active P1 v1.1 goal. It takes precedence over the original pack where dependency identity or the comparison reference differs. The original specification pack, source snapshots, qualification artifacts and measurements remain historical evidence.

The owner instructed: “I would like to use 0.16.0 and its updates to improve CEC. Please update the goal and any documentation to move forward with Orchard 0.16.0 now in this goal.”

## Required implementation

Use `orchard = "=0.16.0"` now, with the required compatible dependencies and explicit `zeroize` support. Preserve OS entropy, Ironwood V3/PostNu6_3 selection, fixed action shape, strict individual Ed25519, proof/action/binding checks, canonical encodings, fee and supply rules, authenticated history, witnesses, durable signing authority and existing persistence formats.

The original implementation used upstream `ProvingKey::verifying_key()` to reuse the key produced during proving-key construction. The approved Efficiency Phase 2 P2.1 supersedes that construction policy: `NativeCrypto` eagerly builds the same fixed verifying key directly and initializes its own proving key on first proving use. Verifier-only use therefore avoids proving-key generation; a later prover may repeat VK setup. The fixed circuit, profile, dependencies and genuine startup gate remain unchanged. See [Efficiency Phase 2](efficiency-phase2.md).

Integrate `MerkleHashOrchard::combine_batch` into bounded same-level checkpoint tree updates where multiple pairs are available. Use scalar hashing for singleton work when appropriate. Keep root bytes, positions, atomic append behavior, retained snapshots and witness semantics equal to the scalar reference. This Merkle hash API does not authorize a new proof/signature batch-verification acceptance path.

Adapt the native RNG, ciphertext wrapper and non-`Copy` spending-key APIs without logging or exposing key material. Review exact resolved dependencies and enabled features; do not introduce unrelated dependency upgrades. Keep all four P1 optimizations and their current node/writer/ABCI integration.

## New qualification boundary

The canonical crypto descriptor binds exact dependency versions, checksums and features, so this upgrade creates a new profile identity. Generate authentic native facts/vectors, the canonical exported verifying key, profile/lock/provenance and source-bound evidence for the final 0.16 source through maintained tooling. Rebuild compatible frozen binaries and run checked startup/KATs before signing or native testing.

Establish whether canonical VK bytes, roots and proof/authorization encodings remain equal to 0.15.5 through actual comparisons and genuine tests. Any intentional rule, encoding, circuit or persistent-schema change beyond dependency/API migration remains outside this amendment and needs owner approval. Do not edit recorded historical hashes, bypass profile/source checks, or relabel 0.15.5 results as 0.16 acceptance.

Use fresh network/genesis identities, keys and complete durable state for new signing experiments. Recovery tests retain their own original complete state. Do not reopen A4/A5/W07/W08 campaigns.

## Matched comparison

The required matched comparison is now the **0.16-adapted reference versus the integrated 0.16 candidate**. Both use identical approved upstream crypto versions/features and resource settings. The reference retains the original full-history tree/state/record algorithms and uncached verification behavior, with identified compatibility changes, common key reuse and matched instrumentation. The candidate includes P1 caches/parallelism, bounded batched incremental trees, structural state sharing, ordered deltas and exact-parent preparation reuse.

Identify compatibility/common-upstream changes separately from candidate optimizations. Preserve the original 0.15.5 reference/candidate source and results as a labeled historical component comparison. They do not substitute for final-source 0.16 tests or the matched native experiment.

## Unchanged completion requirements

Complete P0–P7 and T01–T40, including genuine differential crypto/tree/state/record tests, worker/cache/pressure/failure behavior, durable crash/replay and private-event isolation, socket/FIFO/Flush compatibility, independent review and privacy/export checks.

Keep nine actual equal-weight validators, quorum seven, the pinned unmodified CometBFT engine and dependency-only patch, existing transport and native mempool/rechecks, and configured 15-second checkpoint/native commit timers. The finite native schedule remains one successful smoke plus three measured repetitions per arm, with at most two diagnosed retained replacements across the experiment. No native network had been launched when this amendment was approved.

Report actual denominators, elapsed/CPU/resource measurements, unavailable metrics, source/build/configuration pins, retained failures and residual bottlenecks. Finish the authorized local implementation and validation, stop/reap owned processes, and preserve owner work. Pushes, PRs, merges, public publication/deployment and real funds remain unauthorized.

## Authoritative task sources

The original task body is `../../CEC-P1-Validator-Optimization-v1.1/CODEX_GOAL.md` from the main checkout's `docs` directory. The original pack remains intact. Apply this amendment alongside that task and the current `AGENTS.md`.

Upstream release and APIs: [Orchard 0.16.0](https://docs.rs/orchard/0.16.0/orchard/), [Merkle tree API](https://docs.rs/orchard/0.16.0/orchard/tree/struct.MerkleHashOrchard.html), [proving-key API](https://docs.rs/orchard/0.16.0/orchard/circuit/struct.ProvingKey.html).
