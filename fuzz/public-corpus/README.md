# Public synthetic fuzz seeds

`scripts/cec-fuzz-suite.py --prepare` derives one seed for each mandatory
target from committed public CEC conformance artifacts or explicit synthetic
literals. It never reads a runtime directory, wallet, keyring, journal, DB, or
log. `manifest.json` records every source and generated seed hash.

After an approved profile or conformance-vector migration, run
`scripts/cec-fuzz-suite.py --refresh-public-corpus` to replace the generated seeds
and manifest, then review their diff. Ordinary `--prepare` rejects conflicts
without changing the corpus. Refresh preserves additional regression inputs;
dated campaign evidence retains its original source and corpus bindings.
Builds and runs check the current corpus and resolve `fuzz/Cargo.lock` with
`cargo +nightly metadata --locked --offline` before invoking cargo-fuzz.

The wallet seed contains only an all-zero synthetic seed and identifiers from
the public profile; the fuzz target encrypts it with a fresh process-local test
key before invoking the production wallet decoder.
