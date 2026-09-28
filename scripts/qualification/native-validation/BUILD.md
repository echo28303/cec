# Native qualification build tools

These tools retain the current W07/W08 qualification producer: the fixed 19
stage graph, its source, profile and toolchain checks, all 19 receipt joins, and
the distinct production W07 node and instrumented W08 test node. Cargo decides
whether compatible outputs in the explicitly selected target directory are
fresh. A cache hit does not reuse a prior source's stage receipt or qualification.

The CEC tools are reusable. Every invocation names the CEC checkout, its sibling
`cec-support` repository, a fresh evidence directory, a compatible Cargo target,
and separate W07/W08 artifact and candidate paths. They do not select a checkout,
run, route, or binary by recency.

## Create and review a route

Replace `/path/to` and uppercase placeholders in these examples with the
selected canonical paths, unique identifier and reviewed SHA-256 values.

Choose an existing Cargo target whose toolchain, profile, target triple and build
flags are compatible. Use new artifact roots under the checkout's private
`.local/` directory. The output directory must be a new direct child of
`cec-support/evidence`; it becomes private mode `0700`. Candidate roots are its
`w07-candidate/` and `w08-candidate/` children. Keep the route, source archives,
stage receipts and candidates together under that directory.

Create the route only after the final source review exists. The review must use
`cec-current-source-review-v1` and bind the current commit, tree and canonical
full source-map digest. Both `review_result` and `primary_review` must begin with
`PASS:`. Pass exact SHA-256 values for the review, external-image manifest and
guard candidate; the tool reads each file and checks its joins. The selected CEC
worktree must be clean, including untracked and submodule state, and its
committed, index and working files must agree.

If `--cargo` is supplied to select a specific Cargo binary, pass that same
absolute executable path to every later `run_stages.py`, `build.py`, and
`cec-dev.py` invocation for this route. Otherwise each command resolves the
checkout's configured Rust toolchain in the same way.

```sh
python3 -B scripts/qualification/native-validation/route.py create \
  --checkout /path/to/cec \
  --support /path/to/cec-support \
  --output /path/to/cec-support/evidence/native-validation-UNIQUE_ID \
  --target-dir /path/to/cec/.local/compatible-cargo-target/target \
  --artifact-w07 /path/to/cec/.local/native-validation-UNIQUE_ID-w07 \
  --artifact-w08 /path/to/cec/.local/native-validation-UNIQUE_ID-w08 \
  --candidate-w07 /path/to/cec-support/evidence/native-validation-UNIQUE_ID/w07-candidate \
  --candidate-w08 /path/to/cec-support/evidence/native-validation-UNIQUE_ID/w08-candidate \
  --source-review /path/to/cec-support/evidence/SOURCE_REVIEW_INPUT/SOURCE-REVIEW.json \
  --source-review-sha256 REVIEW_FILE_SHA256 \
  --external-manifest /path/to/cec-support/evidence/EXTERNAL_INPUT/CANDIDATE-MANIFEST.json \
  --external-manifest-sha256 EXTERNAL_MANIFEST_SHA256 \
  --guard-candidate /path/to/cec-support/evidence/GUARD_INPUT/candidate-lock.json \
  --guard-candidate-sha256 GUARD_CANDIDATE_SHA256
```

The command creates `ROUTE.json`, `source-committed.tar` and
`source-operational.tar`. Review their identities and the route contents, then
record the route file's SHA-256 for the later commands. The route schema remains
`cec-w07-w08-successor-route-v1` for compatibility with the existing producer
and publisher joins; source, toolchain, evidence and artifact paths are supplied
for this run rather than embedded in the code.

## Run all 19 producer stages

Run the following stage command from the selected CEC checkout. The orchestrator
resolves that explicit checkout and rechecks the route and source before every stage. It
stops on the first failure and retains that stage's command, exit, log and
resource evidence. Do not resume a failed stage set as a qualification result;
preserve it and choose a new output root for a later candidate.

```sh
python3 -B scripts/qualification/native-validation/run_stages.py \
  --checkout /path/to/cec \
  --support /path/to/cec-support \
  --route /path/to/cec-support/evidence/native-validation-UNIQUE_ID/ROUTE.json \
  --route-sha256 REVIEWED_ROUTE_SHA256 \
  --output /path/to/cec-support/evidence/native-validation-UNIQUE_ID \
  --target-dir /path/to/cec/.local/compatible-cargo-target/target \
  --artifact-w07 /path/to/cec/.local/native-validation-UNIQUE_ID-w07 \
  --artifact-w08 /path/to/cec/.local/native-validation-UNIQUE_ID-w08 \
  --candidate-w07 /path/to/cec-support/evidence/native-validation-UNIQUE_ID/w07-candidate \
  --candidate-w08 /path/to/cec-support/evidence/native-validation-UNIQUE_ID/w08-candidate
```

Each stage retains the existing formal guard: a bounded user service with a
16 GiB memory maximum, CPUs 0–3, zero swap, finite stage timeout, process-tree
cleanup and source/tool observations before and after the Cargo command. The
stage's inner guard checks the actual cgroup and swap observations. The
`cec-ram-only.py` caller is scoped to this formal acceptance requirement; the
ordinary `doctor` and focused `check` paths run directly and do not need that
wrapper. `run_stages.py` itself is not placed inside a second RAM-only service.

The `examples-public` stage hash-checks the tracked `fixtures.py` source against
the selected route before compiling and executing those exact verified bytes.
It creates or verifies the public signed-history descriptor at
`.local/native-validation-public-fixtures/<source-commit>/w07-snapshot.json`,
using the route-pinned helper image only as a hash-pinned observer input. The
descriptor binds tracked public genesis, profile, lock, verification key, and
history files; it does not use wallet state. The fixture file, generator, helper,
input hashes, and ignored-test census are recorded in both stage observations
and rechecked when qualification and freeze read the stage receipt.

Only `examples-public` receives a nonempty `CEC_W07_SNAPSHOT_FIXTURE` value and
the Cargo `--include-ignored` flag. Before the command runs, the builder hashes
the tracked Rust example-source census and requires exactly one ignored test
declaration: the reviewed W07 snapshot lifecycle test. Its two compiled names
are pinned, including the `reference::` prefix used by `concurrent_load`. Both
example summaries must show that exact test passing and still report zero
ignored tests; a future unrelated ignored test stops the stage before execution.

The unchanged ordered stages are `format`, `check`, `node-check`, `clippy`,
`node-clippy`, `release`, `node-no-run`, `node-public`, `examples-public`,
`python-release`, `python-namespace`, and the eight `w07-*` public suites in
`build.py:W07_PUBLIC`.

## Qualify and freeze

The development entry point records the canonical guarded commands for both
operations. From the selected checkout, use the same route and paths as the
stage invocation above. For example, after setting these explicit Bash values:

```sh
CEC_EVIDENCE="/path/to/cec-support/evidence/native-validation-UNIQUE_ID"
CEC_ROUTE_SHA="REVIEWED_ROUTE_SHA256"
CEC_QUALIFY_ARGS=(
  --route "$CEC_EVIDENCE/ROUTE.json" --route-sha256 "$CEC_ROUTE_SHA"
  --output "$CEC_EVIDENCE"
  --target-dir /path/to/cec/.local/compatible-cargo-target/target
  --artifact-w07 "/path/to/cec/.local/native-validation-UNIQUE_ID-w07"
  --artifact-w08 "/path/to/cec/.local/native-validation-UNIQUE_ID-w08"
  --candidate-w07 "$CEC_EVIDENCE/w07-candidate"
  --candidate-w08 "$CEC_EVIDENCE/w08-candidate"
)
python3 -B scripts/cec-dev.py --support /path/to/cec-support \
  qualify qualify "${CEC_QUALIFY_ARGS[@]}"
```

After reviewing the resulting qualification, calculate its digest and freeze:

```sh
CEC_QUALIFICATION_SHA=$(sha256sum "$CEC_EVIDENCE/stages/QUALIFICATION.json" | cut -d' ' -f1)
python3 -B scripts/cec-dev.py --support /path/to/cec-support \
  qualify freeze "${CEC_QUALIFY_ARGS[@]}" \
  --qualification "$CEC_EVIDENCE/stages/QUALIFICATION.json" \
  --qualification-sha256 "$CEC_QUALIFICATION_SHA"
```

The entry point emits `qualify.json`/`.log` and `freeze.json`/`.log` under the
selected evidence directory. Existing labels are refused. These are formal
command receipts; keep the complete JSON and log pair together.

The formal operations retain their scoped service because their own source and
resource guards require it. Call `build.operation_argv('qualify')` to obtain the
canonical guarded command, and capture it with `scripts/evidence.py` under a new
label in the selected output directory. On success, qualification writes
`stages/QUALIFICATION.json`, bound to all 19 actual stage receipts and the
reviewed route digest.

After independently reviewing that qualification file, call
`build.operation_argv('freeze', qualification_path, qualification_sha256)` and
capture that command in another new evidence label. This helper verifies the
route and qualification file digests before returning the guarded command.
`freeze` rechecks the source, external manifest and guard input, all stage
receipts, tool versions, compiler artifact origins, actual Cargo freshness
flags, public test counts, role separation and create-only destinations.

The freeze writes each candidate root's `CANDIDATE-MANIFEST.json`, descriptors
and retained artifacts. W07 selects the production node binary from `release`;
W08 selects the separate library test binary from `node-no-run` with
`w08_gate::native_entry`. Both include the same reviewed source/profile joins.
Freeze outputs remain local candidates with native execution and adoption marked
`NOT_RUN`; a freeze does not publish descriptors or start a smoke.

The canonical CLI flags for the build module are the common explicit path flags
shown by `python3 -B scripts/qualification/native-validation/build.py --help`,
followed by `stage NAME`, `qualify`, or `freeze --qualification PATH
--qualification-sha256 HASH`. Use the exported `operation_argv` helper for the
formal `qualify` and `freeze` service commands so their exact arguments remain
reviewable and source-bound.
