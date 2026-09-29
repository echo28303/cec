# Bounded W07 and W08 native smokes

Run these commands from the exact selected CEC checkout. Complete the
[development fixtures](FIXTURES.md), [19-stage qualification and freeze](BUILD.md),
and separate [wallet-scanner qualification](EXPORT.md) first. A candidate requires
an independent review of source, profile, toolchain, image origins and roles.
W07 uses the production node; W08 uses the separate instrumented test-node image.

The native budget belongs to the task. The runner defaults to two fresh
initializations per case. An explicitly authorized continuation may pass
`--attempt-limit 6` for W07 and `--attempt-limit 4` for W08; these are the maximum
supported ceilings, not permission to retry. Partial initialization consumes an
attempt. Keep one fixed attempt directory across candidates. Each case's first
marker fixes its limit; the runner rejects changed limits, skipped slots and
consumed slots. Historical markers without a limit retain their two-attempt
budget. A separately authorized goal uses a new task directory and preserves
the old one; changing directories within a goal does not reset its budget.

Before another initialization, retain the failed attempt and diagnosis, verify
physical teardown, make a meaningful repair or identify a materially new
hypothesis, review downstream producer/consumer impact, and pass focused
regressions. Requalify and independently review changed source, then regenerate
matching descriptors. Use fresh identities, wallets and paths; never initialize
or execute a consumed run again. Stop after complete acceptance or the authorized
ceiling, preserving every failure and any unresolved prerequisite.

Before native work, run the deterministic public evidence-processing contract:

```sh
.local/schema-venv/bin/python -B -m unittest discover \
  -s scripts/qualification/native-validation -p 'test_harness_contract.py' -v
.local/schema-venv/bin/python -B crates/cec-lab/tests/w08_namespace_contract.py -v
```

This checks producer/reader/serialization, fixed-cutoff timing, stopped-run and
export joins without initializing a network. Use the existing schema-qualified
Python environment, which supplies `jsonschema`. It does not establish native PASS.
The W08 tests connect the actual descriptor producer, persisted JSON, publisher,
runtime validator and export projection. They require the contract digest to
follow the exact reviewed source map; an older fixed digest cannot authorize a
new source revision.

## Review and publish the descriptors

The final source must be clean and match `ROUTE.json`. The route and frozen
candidates bind the complete source map. A later change invalidates those joins;
do not edit descriptors, rewrite hashes or claim cross-source equivalence.

Record the independent artifact review in a new JSON file in the candidate's
evidence directory. Required fields are:

- `schema`: `cec-current-source-artifact-review-v1`; `state`: `ACCEPT` only after
  actual independent acceptance; `review_result` beginning with `PASS:`.
- Exact `source_commit`, `source_tree`, and references for `route`, `producer`,
  `qualification` and `actual_freeze`. Keep the actual freeze receipt and log.
- `qualification_stage_count: 19` and `qualification_stages` equal to the
  ordered `build.STAGES` list.
- `bundles.w07` and `bundles.w08`, each containing the exact `candidate` reference
  and `retained_images` map from the respective frozen candidate manifest.

The primary then records a new `cec-current-source-artifact-adoption-v1` JSON
object in the same directory. It binds those same source, route, producer,
qualification, actual-freeze and bundle fields, plus the hash-pinned
`independent_artifact_review`. Its state is
`APPROVED_BUILD_FOR_TWO_FRESH_SMOKES`, `native` is `NOT_RUN`, and
`requirements_promoted` is an empty list. Copy reference objects exactly from
their producing records, including `bytes` where present; do not convert a
candidate manifest into an approval merely by changing its state.

Use explicit canonical paths and the reviewed hashes below. Replace uppercase
placeholder values before execution:

```sh
CEC_CHECKOUT=/path/to/cec
CEC_SUPPORT=/path/to/cec-support
CEC_EVIDENCE="$CEC_SUPPORT/evidence/native-validation-UNIQUE_ID"
CEC_ROUTE_SHA=REVIEWED_ROUTE_SHA256
CEC_ADOPTION="$CEC_EVIDENCE/ARTIFACT-ADOPTION.json"
CEC_ADOPTION_SHA=REVIEWED_ADOPTION_SHA256

python3 -B scripts/cec-dev.py --support "$CEC_SUPPORT" qualify publish \
  --route "$CEC_EVIDENCE/ROUTE.json" --route-sha256 "$CEC_ROUTE_SHA" \
  --adoption "$CEC_ADOPTION" --adoption-sha256 "$CEC_ADOPTION_SHA" \
  --output "$CEC_EVIDENCE/descriptors"
```

This records the canonical scoped command as `descriptor-freeze.json` and
`.log`, and creates `descriptors/w07` and `descriptors/w08`. Each directory has a
`PUBLICATION.json` binding its exact descriptor set. Publication here means local
descriptor generation; it neither starts a network nor publishes to a provider.

## Preflight and run W07

Keep the task's private parent directory mode 0700. Every run, destination,
output and raw-log leaf below must be absent. The sanitized output belongs under
support evidence; raw command logs and native state stay under CEC `.local`.
Pass the **parent** `descriptors` directory to `--descriptors`; the case selects
its own `w07` or `w08` child.

```sh
CEC_TASK_PRIVATE="$CEC_CHECKOUT/.local/native-validation-UNIQUE_ID"
install -d -m 700 "$CEC_TASK_PRIVATE"
CEC_ATTEMPTS="$CEC_TASK_PRIVATE/attempts"
CEC_SMOKE_ARGS=(
  --descriptors "$CEC_EVIDENCE/descriptors"
  --route "$CEC_EVIDENCE/ROUTE.json" --route-sha256 "$CEC_ROUTE_SHA"
  --adoption "$CEC_ADOPTION" --adoption-sha256 "$CEC_ADOPTION_SHA"
  --publish-receipt "$CEC_EVIDENCE/descriptor-freeze.json"
  --run "$CEC_CHECKOUT/.local/runs/nv-w07-UNIQUE_ID-a01"
  --destination "$CEC_CHECKOUT/.local/nv-w07-UNIQUE_ID-a01-input"
  --output "$CEC_SUPPORT/evidence/nv-w07-UNIQUE_ID-a01"
  --private-output "$CEC_TASK_PRIVATE/w07-a01-logs"
  --attempt-dir "$CEC_ATTEMPTS" --attempt-number 1
)
# For the separately authorized 6/4 continuation, append to each case's array:
# CEC_SMOKE_ARGS+=(--attempt-limit 6)
python3 -B scripts/cec-dev.py --support "$CEC_SUPPORT" \
  smoke w07 "${CEC_SMOKE_ARGS[@]}" --preflight-only
python3 -B scripts/cec-dev.py --support "$CEC_SUPPORT" \
  smoke w07 "${CEC_SMOKE_ARGS[@]}"
```

Choose a lowercase identifier that keeps the run name plus `-prepare` within
39 characters. Static preflight reads source, image, declaration, descriptor and
command joins and checks namespace/service prerequisites. It creates no network,
attempt marker or output, and never calls wallet status. The runner marks the
attempt consumed immediately before initialization.

The W07 declaration remains one warmup and six measured actions, seven
before-warmup and six after-warmup recipient checks, a 30-second offered interval
and 120-second drain. Complete acceptance includes the authenticated barrier,
intended outage and recovery, all declared payment outcomes, independent signed
replay, collection, export and physical cleanup. Preserve unknown outcomes as
unknown. The runner's `PASS_NATIVE_PRE_EXPORT` is an intermediate result.

W07 measured sends and W08 preparation scans opt into bounded retries of explicit
API `BUSY` responses while reading public checkpoint history. Only the same
read-only `StreamCheckpoints` page is retried: at most eight retries across the
command, with the original per-page 90-second timeout and action deadline still
bounding requests. Wallet preparation and submission are not repeated by this
mechanism. Default CLI commands retain their existing behavior. Timing-v2
records preserve every BUSY response, its page height and request clocks, and
the next invocation clock only when a retry actually starts. Exports validate
and retain that public metadata; these reads do not count as payment retries.

## Export, close out, then run W08

Follow [EXPORT.md](EXPORT.md) on the stopped run, including every required wallet
group. Inspect both the functional record and physical teardown. Retain separate
functional, collection, replay, export and physical-cleanup results even when
one fails. An empty or missing process census does not prove physical cleanup.

Only after all five results pass, write the hash-bound W07 closeout with:

- `schema: cec-native-validation-smoke-closeout-v1`, `case: W07`, `state: PASS`.
- `functional_status`, `collection_status`, `replay_status`, `export_status` and
  `physical_cleanup_status`, each `PASS` based on actual evidence.
- The exact source commit/tree, route reference and W07 `PUBLICATION.json`
  reference as `publication`, plus the actual `run_id` and `run_name`.
- `evidence` containing five exact references named `functional`, `collection`,
  `replay`, `export` and `physical_cleanup`.

These references have concrete producer contracts. `functional` names the smoke
runner's `RESULT.json`; `collection` and `replay` both name the retained native
supervisor `result.json`; `export` names the successful
`wallet-privacy-export.json` aggregate; and `physical_cleanup` names the physical
audit record. The W08 prerequisite reader checks their schemas, outcomes,
run/source/artifact joins, stopped verifier, privacy groups and cleanup checks.
It rechecks the persisted W07 functional evidence through the smoke reader.
The privacy join also reads the exact scanner descriptor, checks its current
image, source and qualification fields, and requires the complete group result,
private plan binding, command/log hashes and signed-history map emitted by the
privacy producer. It joins the physical auditor's source hash to the route.
Hashing an unrelated file or writing `PASS` into an attestation cannot satisfy
these joins. Collection and replay intentionally share the same native result.

Produce the physical audit after the native controller and stopped verification
have finished. The command reads retained launch/terminal/wait4 records and
current PID/start/boot, service and cgroup identities; it never starts or signals
processes. Use a new output path for every readback:

```sh
CEC_RUN_NAME=nv-w07-UNIQUE_ID-a01
python3 -B scripts/qualification/native-validation/physical.py \
  --checkout "$CEC_CHECKOUT" --support "$CEC_SUPPORT" --run-name "$CEC_RUN_NAME" \
  --output "$CEC_SUPPORT/evidence/$CEC_RUN_NAME/PHYSICAL-CLEANUP.json"
```

Require every applicable check to pass. The report preserves unavailable
terminal process-I/O measurements as unknown; they are not zero measurements.
W08 additionally checks the retained instrumented-node gate closeout.

For W08, construct a new argument array using fresh W08 paths and its own
attempt number, while retaining the same candidate and task attempt directory.
Both preflight and execution require the accepted W07 closeout:

```sh
CEC_W07_CLOSEOUT="$CEC_SUPPORT/evidence/nv-w07-UNIQUE_ID-a01/CLOSEOUT.json"
CEC_W07_CLOSEOUT_SHA=REVIEWED_W07_CLOSEOUT_SHA256
CEC_W08_ARGS=(
  --descriptors "$CEC_EVIDENCE/descriptors"
  --route "$CEC_EVIDENCE/ROUTE.json" --route-sha256 "$CEC_ROUTE_SHA"
  --adoption "$CEC_ADOPTION" --adoption-sha256 "$CEC_ADOPTION_SHA"
  --publish-receipt "$CEC_EVIDENCE/descriptor-freeze.json"
  --run "$CEC_CHECKOUT/.local/runs/nv-w08-UNIQUE_ID-a01"
  --destination "$CEC_CHECKOUT/.local/nv-w08-UNIQUE_ID-a01-input"
  --output "$CEC_SUPPORT/evidence/nv-w08-UNIQUE_ID-a01"
  --private-output "$CEC_TASK_PRIVATE/w08-a01-logs"
  --attempt-dir "$CEC_ATTEMPTS" --attempt-number 1
)
# For that same continuation: CEC_W08_ARGS+=(--attempt-limit 4)
python3 -B scripts/cec-dev.py --support "$CEC_SUPPORT" smoke w08 \
  "${CEC_W08_ARGS[@]}" --w07-closeout "$CEC_W07_CLOSEOUT" \
  --w07-closeout-sha256 "$CEC_W07_CLOSEOUT_SHA" --preflight-only
python3 -B scripts/cec-dev.py --support "$CEC_SUPPORT" smoke w08 \
  "${CEC_W08_ARGS[@]}" --w07-closeout "$CEC_W07_CLOSEOUT" \
  --w07-closeout-sha256 "$CEC_W07_CLOSEOUT_SHA"
```

W08 keeps one warmup and six measured actions, 10,000 ms spacing, a 60,000 ms
offered interval and 120-second drain. Its unchanged release policy has capacity
3, a 30,000 ms hold, a 120-second action cutoff and action-index release order;
retries retain their original bytes and target. Its v4 setup records seven
initial independent-recipient checks. The separately pinned W08 initializer uses
three collector workers to serve its three held acquisition slots; the W07
initializer retains one worker. Preflight and preparation check the selected
initializer and the resulting manifest and node configurations. The selected
W08 runtime requires those same three workers; ordinary and W07 runtime resource
checks retain one. Require actual
hold/release observations,
complete declared outcomes, recipient/signed-history verification, export and
teardown. This instrumented-node smoke makes no production-performance claim.

W08 preparation writes `private/reference-plan.json` and `private/request-*.json`
at the native evidence root; driver observations remain under `driver/`. The v4
trace includes the emitted artifact timeout and initial shared-history metadata.
Warmup accounting records an attempt at the guarded first prepared-retry dispatch;
preparation alone remains unattempted. Export preserves the validated v8 periodic
telemetry sequence and scheduled-clock fields.

Forwarder teardown reads each retained child's authenticated terminal frame,
including a fixed failure code and actual counters after an early exit. It still
signals and reaps the other owned roles and preserves an earlier primary error.
A retained `FAIL` frame is diagnostic evidence; successful smoke and physical
closeout still require every forwarder to report `STOPPED` with no error. Missing,
foreign, malformed or incomplete terminal evidence cannot establish acceptance.

Final W08 closeout uses the same `cec-native-validation-smoke-closeout-v1`
schema and five status/reference fields, with `case: W08`, its actual run
identity, and its own source-matched W08 publication. Retain the functional
runner result, native collection/replay, passing two-group wallet privacy
aggregate and physical audit. Mark `state: PASS` only after primary verification
and independent review of that complete chain; the pre-export runner result is
not final acceptance. Preserve each failed attempt's separate closeout.

The initializer and preparer retain their scoped 600-second services. The native
service retains its approved 32 GiB, zero-swap, 12-CPU, 1,250-second contract with
45 seconds for stopping and cleanup. These explicit formal/native requirements
do not impose the retired blanket policy on ordinary development commands.

Keep the per-attempt records and command logs together. Successful bounded
smokes do not complete the original A4/A5 requirements or replace repeated,
matched benchmark evidence.
