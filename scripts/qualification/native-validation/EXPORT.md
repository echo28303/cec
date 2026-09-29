# W07/W08 stopped-run export and wallet privacy closeout

This is the operator path after the fixed nineteen-stage source qualification
and the current-source W07/W08 artifact freeze. It uses the existing `cec-lab
report` and `cec-concurrent-export.py prepare|combine` commands. The supplemental
wallet test image is an explicit export prerequisite and is not a twentieth
build-graph stage. No command here initializes or starts a native run.

Set `CEC`, `SUPPORT`, `ROUTE`, and `ROUTE_SHA256` to the explicit reviewed
checkout, support checkout, and route created by `route.py`. Set `RUN` to the
successful W07 or W08 run after it is stopped, and set `RUN_ID` to the
`run_id` in `$RUN/manifest.json`. Run the commands below from `$CEC` (`cd
"$CEC"` first). `NAME` must equal `basename "$RUN"`, which is the supervisor's
existing evidence directory name. Choose a fresh lower-case `CANDIDATE` and
`ATTEMPT` for each new export attempt. Set `CORE` to a new directory directly
under `$SUPPORT/evidence/lab/$RUN_ID/`; `cec-lab report` writes
`$CORE/report.json` inside it. Keep all generated artifacts in their
established private `.local` and `cec-support/evidence` locations.

## Qualify and freeze the scanner image

Run this once for the exact route source. The helper checks the route source
before and after the command, calls the existing route Cargo environment, and
loads `cec-dev.bounded_command` only when its source hash matches the route.
That runner bounds output to 64 MiB, enforces the timeout, and owns/reaps the
Cargo process group on timeout or cancellation:

```sh
python3 -B scripts/qualification/native-validation/export.py scanner-build \
  --support "$SUPPORT" \
  --route "$ROUTE" --route-sha256 "$ROUTE_SHA256" \
  --attempt scanner-01 \
  --label wallet-lib-tests
```

It runs
`cargo test --release --locked --offline --message-format=json-render-diagnostics
-p cec-wallet --lib -- --test-threads=1` with the selected route toolchain and
target directory. The public wallet library tests must pass; the exact actual
privacy scan entry must appear once as ignored. The command supplies no scan
plan and does not run the ignored scanner. Cargo's actual `fresh` boolean,
artifact row, executed test image, output log and runner record are retained.
The exact image is copied to a new owner-only `.local` path at mode `0500`; a
separate `cec-native-validation-wallet-scanner-freeze-v1` descriptor is written
beside the route. It binds the image and test evidence to the route's commit,
tree and source map. The descriptor status explicitly says that no wallet scan
has run.

The owner-only runner record and log are kept beside the copied image under
`.local/native-validation-wallet-scanners/<commit>-<attempt>/`. The descriptor
binds both files by path, size and SHA-256, and records the runner schema,
command, exit status, elapsed time, timeout and output-cap result. The executed
Cargo `Running unittests` path must resolve to the exact full path in the single
selected `cec_wallet` library compiler-artifact row; a same-basename image in a
different target directory is rejected.

This extra qualification does not modify `build.STAGES`, its nineteen-stage
order, or the W07/W08 candidate descriptors. The final source route must
include `export.py`, its public tests and this operator recipe before the
nineteen-stage graph is frozen.

## Verify the stopped supervisor result

Before generating the core report or preparing the export, run the supervisor's
non-launching `--verify-stopped` check. `cec-concurrent-export.py prepare`
requires the existing supervisor `result.json` and its `closeout.json`; this
check creates the latter after verifying the service/cgroup is stopped and
checking every available PID/start-time identity. Failed runs can contain
reaped children without a recorded start identity; the closeout preserves those
explicit identity limitations. Export separately requires supervisor PASS and
complete lifecycle accounting. The check does not start or signal the service
or change the supervisor's recorded run status. Preserve any earlier failed
prepare evidence; a later successful prepare does not relabel that attempt.

Set `PREPARED` to the matching preparation record under
`$SUPPORT/evidence/<run-preparation>/prepared.json`. Its `benchmark` and
`benchmark_sha256` fields name and hash the exact benchmark JSON. Verify that
hash, then take `name`, `kind`, `workload`, `driver`, `driver_sha256`,
`driver_freeze`, `driver_freeze_sha256`, `network_freeze`,
`network_freeze_sha256`, and `cgroup_io_mode` from that benchmark JSON. Confirm
that the prepared record's `run_id` matches `RUN_ID`, its `execution` is
`concurrent`, and the benchmark's `name` equals `NAME`.

Pass every required argument from those recorded values; the stopped verifier
still requires workload, driver, kind and resource-mode arguments even though it
does not launch them:

```sh
NAME="$(basename "$RUN")"
python3 -B scripts/cec-bench-concurrent.py \
  --run-dir "$RUN" \
  --workload "$WORKLOAD" \
  --driver "$DRIVER" --driver-sha256 "$DRIVER_SHA256" \
  --driver-freeze "$DRIVER_FREEZE" --driver-freeze-sha256 "$DRIVER_FREEZE_SHA256" \
  --network-freeze "$NETWORK_FREEZE" --network-freeze-sha256 "$NETWORK_FREEZE_SHA256" \
  --name "$NAME" --kind "$KIND" --cgroup-io-mode "$CGROUP_IO_MODE" \
  --verify-stopped --execution concurrent
```

Continue only after the command reports `STOPPED_VERIFIED` and creates
`$RUN/evidence/concurrent-$NAME/closeout.json`. This output is create-only; if
the closeout already exists, preserve it and do not rerun this command. Then
run `cec-lab report`, `prepare`, and `combine` below with a fresh `CANDIDATE`.

## Produce the core and combined export

Use the exact explicit descriptor paths selected for this run. The existing
exporter validates them against the run supervisor's recorded freeze refs.
These commands do not accept a weaker metadata-only replay substitute:
`prepare` and `combine` validate the original benchmark-result schema through
`jsonschema`, so invoke them with the checkout's schema environment rather than
assuming system `python3` has that dependency. Set and check its interpreter
once:

```sh
NAME="$(basename "$RUN")"
CORE="$SUPPORT/evidence/lab/$RUN_ID/core-$CANDIDATE"
SCHEMA_PYTHON="$CEC/.local/schema-venv/bin/python"
test -x "$SCHEMA_PYTHON"

scripts/cec-lab report --run-dir "$RUN" --output "$CORE"

"$SCHEMA_PYTHON" -B scripts/cec-concurrent-export.py prepare \
  --run-dir "$RUN" \
  --driver-freeze "$DRIVER_FREEZE" \
  --network-freeze "$NETWORK_FREEZE" \
  --name "$NAME" --candidate-name "$CANDIDATE" --execution concurrent

"$SCHEMA_PYTHON" -B scripts/cec-concurrent-export.py combine \
  --run-dir "$RUN" \
  --driver-freeze "$DRIVER_FREEZE" \
  --network-freeze "$NETWORK_FREEZE" \
  --name "$NAME" --candidate-name "$CANDIDATE" --execution concurrent \
  --base-report "$CORE"
```

`prepare` writes the private candidate below
`$RUN/evidence/concurrent-$NAME/candidate-summary-$CANDIDATE`. `combine` prints
the new combined export path; retain that exact path as `EXPORT`. The core scan
and combine must both report `PASS`. The combined report deliberately retains
`wallet_derived_scan: NOT_RUN_FOR_THIS_EXPORT` and declares every required scan
group. The export helper below never rewrites that immutable report.
If an alternate interpreter is used without `jsonschema`, the exporter fails
before reading run evidence and prints the fixed
`EXPORT_SCHEMA_VALIDATOR_UNAVAILABLE` code.

## Scan every wallet-derived group

Pass the scanner descriptor created above, its exact file SHA-256, the same
route, run, core report, candidate, combined export, and both matching build
descriptors. Example shape:

```sh
python3 -B scripts/qualification/native-validation/export.py privacy-scan \
  --support "$SUPPORT" \
  --route "$ROUTE" --route-sha256 "$ROUTE_SHA256" \
  --scanner-descriptor "$SCANNER_DESCRIPTOR" \
  --scanner-descriptor-sha256 "$SCANNER_DESCRIPTOR_SHA256" \
  --run-dir "$RUN" --core-report "$CORE" \
  --candidate-dir "$RUN/evidence/concurrent-$NAME/candidate-summary-$CANDIDATE" \
  --export-dir "$EXPORT" \
  --driver-freeze "$DRIVER_FREEZE" --driver-freeze-sha256 "$DRIVER_FREEZE_SHA256" \
  --network-freeze "$NETWORK_FREEZE" --network-freeze-sha256 "$NETWORK_FREEZE_SHA256" \
  --attempt "$ATTEMPT"
```

The helper holds the run's shared operation lock and verifies no recorded run
process remains. It checks the core `private_key_scan` result, candidate and
combined report hashes, exact descriptor hashes from the candidate identity,
the candidate payload manifest, and the exported identity/payload hashes. It
then compares the exported `verified-history/result.json` byte identity to the
supervisor's retained replay: four validators, `PASS`, and
`VERIFIED_SIGNED_FULL_REPLAY` at the exact signed height. All required observer
logs and every validator's block/commit prefix through that height must remain
in the report allowlist and match their hashes.

Wallet names come only from the manifest-pinned `generated-public.json` roster.
W07 uses its complete declared roster group; W08 runs separate sender and
recipient groups as declared by the exact candidate identity. The helper writes
strict `cec-wallet-privacy-scan-plan-v1` plans with mode `0600` under the run's
private evidence directory and invokes only
`privacy_scan_tests::actual_stopped_synthetic_run_wallet_privacy_scan` with
`--ignored --exact --test-threads=1`. The frozen Rust scanner opens wallet and
keyring state; the Python source/evidence checks do not read wallet files.

Each group's command record, private log, plan hash and public result hash are
retained under its mode-`0700` aggregate directory. The same source-pinned
64-MiB bounded runner captures the exact scanner command and reaps its process
group on timeout or cancellation. A group failure does not suppress the
remaining declared groups. The
result contract requires a nonzero unique-matcher count and exact coverage for
each group's ZIP32 seed, spending key, full viewing key, and both incoming
viewing-key scopes per wallet. Note and witness canary classes remain dependent
on the retained signed history and are not forced when absent. The
create-only aggregate
`cec-native-validation-wallet-privacy-export-v1` is written below
`$SUPPORT/evidence/p5-wallet-privacy/native-validation-$RUN_ID-$ATTEMPT/` with
mode `0400`. It contains the nonwallet scan result, exact signed replay height,
the complete preserved `verified-history/` path-to-hash map and its digest,
scanner image/descriptor hashes and the exact descriptor reference, each group's
private plan reference, size and result, and
`private_values_exported: false`. It contains no wallet names, wallet paths,
key material, canaries, matcher bytes, or history contents. A `PASS` applies
only to this stopped-run export privacy scope; it does not promote A0–A5 or
change native acceptance status.

The W07 closeout reader privately verifies the referenced scan plan against the
manifest-pinned roster, run, export report and signed height. It also reads the
retained scanner result and bounded command/log evidence. These checks do not
open wallet files or rerun the scan.

If a command fails, preserve its evidence directory and use a new attempt name.
Do not rerun over an existing plan, result, command record, descriptor, or
aggregate.
