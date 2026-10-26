# NAM S01 monetary experiment

A standalone, unpublished executable experiment. Nothing in the CEC workspace
imports it; it has no admission, descriptor, network, wallet, or service mode.
The [S01 support report](../../../cec-support/reports/CEC-NAM/S01/SUMMARY.md)
records the executed evidence, measurements, assumptions and S02 handoff.

From the `cec/` checkout, reuse its normal Cargo target:

```sh
CARGO_TARGET_DIR="$PWD/target" CARGO_BUILD_JOBS=6 cargo build --release --locked --manifest-path experiments/nam-s01/Cargo.toml
mkdir -p .local/nam-s01
chmod 700 .local/nam-s01
umask 077
RAYON_NUM_THREADS=4 timeout --signal=TERM --kill-after=10s 600s target/release/cec-nam-s01 constraints .local/nam-s01/cases.json
python3 experiments/nam-s01/oracle.py .local/nam-s01/cases.json
RAYON_NUM_THREADS=4 /usr/bin/time -v -o .local/nam-s01/prove-memory.txt timeout --signal=TERM --kill-after=10s 600s target/release/cec-nam-s01 prove
```

`constraints` submits 39 valid/adversarial witnesses directly to Halo2's
constraint diagnostics and checks the duplicate-nullifier and public-shape
guards. It exports only synthetic arithmetic cases for the independent Python
integer oracle. Oracle acceptance says nothing about ownership or membership;
a binding-only attack can pass arithmetic while failing the circuit.

`prove` creates fresh parameters/keys in memory, produces one genuine mixed
CEC/two-token proof, verifies it, and requires actual verifier rejection under
changed root, fee, nullifier and output commitment. It uses the backend's normal
randomized zero-knowledge proving mode. Public fields are serialized with
`PrimeField::to_repr` for the reported instance-byte count. No proof/key files
are written. Keep logs and generated cases under ignored `.local/`.

The selected relation has a fixed three-input/seven-output capacity with
private boolean real/dummy selectors, depth-32 Poseidon membership, two
128-bit asset limbs, positive 64-bit real amounts, and a 64-bit public CEC fee.
All note asset IDs, amounts, owner hashes, note randomness, spending secrets
and membership paths are witnesses. Root, fee, three nullifiers and seven
output commitments form the public statement; zero effects identify padding.
The same circuit/key layout supports fragmented zero-fee token-only payments
and independent CEC funding/change, checked by `constraints`. Those two
variants are **constraint-only**, not additional real proof samples.

S02 promotes native note/hash helpers to [cec-nam](../../crates/cec-nam/src/note.rs),
which this runner now imports. The circuit relation and original evidence scope
are unchanged; new current context/fee/supply bindings remain S04 work. See the
[maintained contract](../../docs/nam-contract.md).

The code is split only by purpose: [relation/native primitives](src/lib.rs),
[fresh synthetic fixtures and direct attacks](src/fixtures.rs),
[backend runner](src/main.rs), and [independent integer oracle](oracle.py).
Fixture identity secrets are deliberately public small synthetic values;
note randomness comes from the system RNG. Real deployments require fresh
high-entropy secrets/randomness and later reviewed authorization, canonical
context, admission, ledger and PNDR integration. S01 implements none of those
runtime paths and does not select permanent protocol maxima or fee weights.
