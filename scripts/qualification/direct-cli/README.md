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

Run the synthetic public tests directly from the canonical checkout through the
finite `scripts/evidence.py` recorder. Set `umask 077` before making either
evidence path. The fixture base selected by `CEC_DIRECT_CLI_TEST_EVIDENCE` must be
a new, preexisting absolute directory with mode 0700; the test creates and removes
only its own unique fixture subdirectories beneath it. If the variable is unset,
the test module creates and cleans up a temporary base. An empty, relative or
missing selected directory is rejected. Keep all three Python files together so
the sibling imports and fixture path resolve after relocation. No previous
author's evidence folder is a runtime default.

The following is the exact historical preservation command. Keep it as evidence
of that run; it used the then-required wrapper and is not the current recipe:

```sh
python3 -B scripts/evidence.py --label a4-direct-cli-source-integration-astra-20260921/public-tests-01 --timeout 660 -- python3 -B scripts/cec-ram-only.py --label a4-direct-cli-source-public-01 --timeout 600 --memory-gib 3 --cpus 20-21 -- /usr/bin/env CEC_DIRECT_CLI_TEST_EVIDENCE=/media/echo/WD4TB1/privacy_coin/cec-support/evidence/a4-direct-cli-source-integration-astra-20260921/test-fixtures python3 -B /media/echo/WD4TB1/privacy_coin/cec_subagents/a4-direct-cli-source-integration-astra-20260921/scripts/qualification/direct-cli/test_direct_cli.py
```

For a new synthetic public-test run, use a fresh timestamped evidence label and a
fresh private fixture directory. `scripts/evidence.py` records the command and
combined output from this checkout, imposes the 660-second timeout, and on timeout
sends TERM to the child process group, then KILLs and reaps it after five seconds
if needed. The test-specific evidence variable is injected into the direct child
with `/usr/bin/env`:

```sh
set -eu
cd /media/echo/WD4TB1/privacy_coin/cec
umask 077
run_id="$(date -u +%Y%m%dT%H%M%SZ)-$$"
fixture_dir="$PWD/.local/direct-cli-public-tests-$run_id"
mkdir -p .local
mkdir -m 0700 -- "$fixture_dir"
/usr/bin/env -i "PATH=$PATH" "LANG=${LANG-}" "LC_ALL=${LC_ALL-}" \
  python3 -B scripts/evidence.py --label "direct-cli/public-tests-$run_id" --timeout 660 -- \
  /usr/bin/env -i "PATH=$PATH" "LANG=${LANG-}" "LC_ALL=${LC_ALL-}" \
  "CEC_DIRECT_CLI_TEST_EVIDENCE=$fixture_dir" \
  python3 -B scripts/qualification/direct-cli/test_direct_cli.py
```

The clean environments retain only the interpreter search path, locale settings
and the test-specific fixture path; no ambient secret or unrelated project
setting is forwarded. `umask 077` keeps the recorder's new files private, while
the explicitly created fixture base is owner-only.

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
