# Public synthetic fuzz seeds

`scripts/cec-fuzz-suite.py --prepare` derives one seed for each mandatory
target from committed public CEC conformance artifacts or explicit synthetic
literals. It never reads a runtime directory, wallet, keyring, journal, DB, or
log. `manifest.json` records every source and generated seed hash.

The wallet seed contains only an all-zero synthetic seed and identifiers from
the public profile; the fuzz target encrypts it with a fresh process-local test
key before invoking the production wallet decoder.
