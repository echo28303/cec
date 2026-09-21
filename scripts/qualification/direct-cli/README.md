# Ordinary direct CLI qualification source

`direct_cli.py` and `fixture_cli.py` preserve the exact independently reviewed
source bytes. `test_direct_cli.py` changes only its evidence-directory selection.
`PROVENANCE.json` records the original paths, hashes, source-only review, and this
preservation check. The referenced historical records remain outside the source
checkout; their presence or old source census does not qualify a current run.

The production controller calls the fresh run's matching compiled `bin/cec-lab`
for doctor, stopped status, start, ready status, optional ordinary vertical
scenario, verify and ready report. After any start attempt it performs run-owned
stop, stopped status and stopped report. Initialization is a separate operation.
The closed plan and existing compiled launcher retain source/image/run and driver
pin checks, finite resource/output/time limits, original failures and cleanup
failures. The public fixture is selected only by a test subclass; the production
controller exposes no arbitrary command or fixture switch.

## Public tests

Use the canonical checkout's `scripts/cec-ram-only.py` wrapper. Set
`CEC_DIRECT_CLI_TEST_EVIDENCE` inside the guarded command with `/usr/bin/env`:
custom environment variables are not inherited by the outer wrapper. The value
must be a preexisting absolute directory. Tests create and remove only their own
unique fixture subdirectories beneath it. If unset, a new isolated temporary base
is created and cleaned up with the test module's lifetime. An empty, relative or
missing selected directory is rejected. Keep all three Python files together so
the sibling imports and fixture path resolve after relocation. No previous
author's evidence folder is a runtime default.

The actual preservation command, run from the canonical checkout, was:

```sh
python3 -B scripts/evidence.py --label a4-direct-cli-source-integration-astra-20260921/public-tests-01 --timeout 660 -- python3 -B scripts/cec-ram-only.py --label a4-direct-cli-source-public-01 --timeout 600 --memory-gib 3 --cpus 20-21 -- /usr/bin/env CEC_DIRECT_CLI_TEST_EVIDENCE=/media/echo/WD4TB1/privacy_coin/cec-support/evidence/a4-direct-cli-source-integration-astra-20260921/test-fixtures python3 -B /media/echo/WD4TB1/privacy_coin/cec_subagents/a4-direct-cli-source-integration-astra-20260921/scripts/qualification/direct-cli/test_direct_cli.py
```

For a later integrated check, select a new evidence label, a new preexisting test
evidence directory and this checkout's `scripts/qualification/direct-cli/test_direct_cli.py`
path. Retain the RAM-only guard and a primary-assigned resource budget.

All 19 existing public tests passed in 1.952 seconds with CPUs 20–21, MemoryMax
3 GiB and a 600-second service bound. Before/after swap maxima, current usage,
peak usage and events were zero. Thirteen synthetic subprocess tests cover
lifecycle ordering, partial start, failure retention, timeout/interruption,
cleanup, output limits, create-only results and pre-start rejection. Six public
metadata tests cover complete binding, changed resources, driver drift,
initialization-log mismatch, used-run history and rejection of arbitrary commands.
They use Python fixtures, synthetic nonexecuted ELF headers and mocked Git.
Neither this pass nor the earlier `APPROVE_CONTROLLER_SOURCE_ONLY` review is
native CEC runtime acceptance. Native initialization and execution are NOT_RUN.

## Fresh runtime prerequisites

The primary must first qualify and freeze matching current runtime images and
source/build receipts, then separately initialize a genuinely fresh ordinary run
with new identities. Review the exact closed plan's current source map, image
roles, manifest/sentinel, actual terminal initialization record and adjacent log,
unique INITIALIZED result, empty process history, output paths and finite bounds.
The primary must explicitly adopt the exact plan body through its source/run/image/
resource-bound review document. Historical manifests must not be repinned to make
an old run appear fresh. There is no fixed historical file-count acceptance rule.

Only after those prerequisites, invoke `python3 -B direct_cli.py --plan
<reviewed-public-plan> --plan-sha256 <exact-sha256>` within one exclusive canonical
RAM-only service with matching affinity/memory and sufficient preflight, live,
cleanup and outer-closeout time. Do not nest per-command service wrappers. This
ordinary controller does not supply native-peer-proxy listener descriptors.

Retain actual direct child exits, reports, errors and descendant observations.
The process census is sampled, not exhaustive. The primary must independently
verify final wrapper/unit/cgroup closure and inspect the actual result before
acceptance. Source preservation adds no runtime bypass or gate promotion.
