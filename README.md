# CEC-v0 local reference implementation

Experimental local implementation of the original [specification](../CEC-v0-Specification-Pack/README.md), under the [full-build contract](../IMPLEMENTATION_PROMPT.md). P0-P6 and gates A0-A5 remain the objective. This checkout is in active development; it is not a complete network or a production currency.

Current components: `cec-core` implements canonical encoding, strict individual Ed25519 certificates, and pure reservation/publication transitions. `cec-crypto` implements the corrected native Orchard V2 adapter. `cec-abci` contains native engine compatibility tooling. Each component's tests provide evidence only for the scope exercised.

Use the project-selected Rust toolchain and lock:

```sh
cargo test -p cec-core --locked
cargo clippy -p cec-core --all-targets --locked -- -D warnings
python3 -B scripts/check_wire_vectors.py
```

Expensive real crypto, native engine, models, and later integration checks have separate invocations in the [implementation status](../cec-support/reports/IMPLEMENTATION_STATUS.md). A default `cargo test` may skip an explicitly ignored expensive crypto test.

Private run data and isolated tools belong in ignored `.local/`. Generated reports and evidence belong in `../cec-support/`; original specification files remain unchanged. Do not use real funds. Static membership, no contention unlock, and checkpoint-only re-spending are intentional protocol limitations.
