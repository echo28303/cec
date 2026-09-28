# Bounded W07 and W08 native smokes

Run these commands from the exact selected CEC checkout. Complete the
[development fixtures](FIXTURES.md), [19-stage qualification and freeze](BUILD.md),
and separate [wallet-scanner qualification](EXPORT.md) first. A candidate requires
an independent review of source, profile, toolchain, image origins and roles.
W07 uses the production node; W08 uses the separate instrumented test-node image.

The native budget belongs to the task: at most two fresh W07 initializations and
two fresh W08 initializations. Partial initialization consumes an attempt. Keep
one fixed attempt directory across candidates; choosing another directory does
not reset the budget. Retain failures and use a new hypothesis or correction
before a successor. A consumed run is never initialized or executed again.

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
  reference as `publication`.
- `evidence` containing five exact references named `functional`, `collection`,
  `replay`, `export` and `physical_cleanup`.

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
initial independent-recipient checks. Require actual hold/release observations,
complete declared outcomes, recipient/signed-history verification, export and
teardown. This instrumented-node smoke makes no production-performance claim.

The initializer and preparer retain their scoped 600-second services. The native
service retains its approved 32 GiB, zero-swap, 12-CPU, 1,250-second contract with
45 seconds for stopping and cleanup. These explicit formal/native requirements
do not impose the retired blanket policy on ordinary development commands.

Keep the per-attempt records and command logs together. Successful bounded
smokes do not complete the original A4/A5 requirements or replace repeated,
matched benchmark evidence.
