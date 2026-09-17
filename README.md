> **Active goal amended to CEC-IRONWOOD-V3 (2026-09-17).** Migration and A0–A3 requalification are in progress, followed by all required A4/A5 work. Historical Orchard A0–A3 passes remain preserved; no old proof or benchmark result is an Ironwood pass. Current artifacts are not yet migrated. Follow [current implementation status](../cec-support/reports/IMPLEMENTATION_STATUS.md) and the [normative revision](../cec-support/decisions/IRONWOOD-V3-PROFILE-REVISION.md). Do not open old run/wallet state with revised binaries. Remaining README content describes the pre-migration implementation until its commands are reverified.

# CEC-v0 local reference implementation

Experimental local implementation of the original [specification](../CEC-v0-Specification-Pack/README.md), under the [full-build contract](../IMPLEMENTATION_PROMPT.md). P0-P6 and gates A0-A5 remain the objective. This checkout is in active development; it is not a complete network or a production currency.

Current gates: A0 (native compatibility), A1 (finite models and encoding) and A2 (durable storage) passed their recorded checks. A3-A5 remain unmet. Required fuzz execution is blocked by a service filter; other local integration work continues. See the [current evidence ledger](../cec-support/reports/IMPLEMENTATION_STATUS.md) for exact scope and remaining work.

`cec-core` supplies canonical encoding, strict individual Ed25519 certificates and pure state transitions. `cec-crypto` supplies the corrected native Orchard V2 adapter; `cec-ledger` supplies deterministic committed state and genuine genesis. `cec-store` implements the serialized RocksDB writer and durable signing history. `cec-abci` joins the ledger to the pinned native engine and independently verifies signed replay. `cec-network`, `cec-api` and `cec-node` supply fixed peers, loopback APIs and the collector. The [encrypted wallet](crates/cec-wallet/README.md) and [adjustable local lab](crates/cec-lab/README.md) provide operator commands. Each component's tests provide evidence only for the scope exercised.

Use the project-selected Rust toolchain and lock:

```sh
cargo test -p cec-core --locked
cargo clippy -p cec-core --all-targets --locked -- -D warnings
python3 -B scripts/check_wire_vectors.py
cargo build --workspace --release --locked
```

Expensive real crypto, native engine, models and integration checks have separate invocations in the implementation status. A default `cargo test` may skip an explicitly ignored expensive crypto test. Build all release binaries with the same lock/profile before generating a run; each run then retains its own immutable binaries and public profile artifacts.

Private run data and isolated tools belong in ignored `.local/`. Generated reports and evidence belong in `../cec-support/`; original specification files remain unchanged. Do not use real funds. Static membership, no contention unlock, and checkpoint-only re-spending are intentional protocol limitations.
