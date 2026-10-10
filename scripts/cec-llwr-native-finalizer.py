#!/usr/bin/env python3
"""Reserved offline replay of complete LLWR controllers' captured evidence.

No initializer, native API, wallet or signing-history operation is available.
Missing captures remain failures. Process fixtures never enter native recipes.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import sys
import time
from types import SimpleNamespace

ROOT = Path(os.environ.get("CEC_LAB_REPOSITORY", str(Path(__file__).resolve().parents[1]))).resolve()
RECIPES = {
    "two_payment_pilot": ("cec-llwr-two-payment-pilot.py", "cec-llwr-two-payment-native-result-v1", "PASS", 9),
    "healthy_b1": ("cec-llwr-benchmark-candidate.py", "cec-llwr-runtime-healthy-result-v1", "PASS", 9),
    "recovery_b1": ("cec-llwr-recovery-candidate.py", "cec-llwr-b1-runtime-recovery-result-v1", "CANDIDATE_RUNTIME_RECOVERY_OBSERVED", 4),
    "t13_additional": ("cec-llwr-v2-additional.py", "cec-llwr-v2-additional-result-v1", "PASS", 4),
    "submit_loss": ("cec-llwr-submit-loss.py", "cec-llwr-submit-loss-result-v1", "NATIVE_T06_OBSERVED", 4),
    "child_submit_loss": ("cec-llwr-child-submit-loss.py", "cec-llwr-child-submit-loss-result-v1", "NATIVE_T06_OBSERVED", 4),
}
HELPERS = ("scripts/cec-lab", "scripts/cec_artifacts.py", "scripts/cec-contention-recovery.py",
           "scripts/cec-net-exec.py", "scripts/cec-llwr-runner.py",
           "scripts/cec-llwr-native-finalizer.py", "scripts/cec-llwr-owned-supervisor.py",
           "scripts/cec_llwr_m4_observation.py", "scripts/cec_llwr_m4_completion.py")


class Refused(RuntimeError):
    pass


def need(ok, code):
    if not ok:
        raise Refused(code)


def load(path, name):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    loader.exec_module(module)
    return module


def configuration_pins(c):
    return [c["controller"], c["scenario"], c["attempt_ledger"],
            *c["auxiliary_inputs"].values(), *c["immutable_roles"].values(), *c["source_pins"],
            c["historical_runtime"], c["replay_applicability"],
            *([] if c["namespace_launcher"] is None else [c["namespace_launcher"]])]


def check_pin(S, row, immutable=False):
    need(type(row) is dict and set(row) == {"path", "sha256"}
         and type(row["path"]) is str and type(row["sha256"]) is str
         and re.fullmatch(r"[0-9a-f]{64}", row["sha256"]), "NATIVE_PIN_SCHEMA")
    path = Path(row["path"])
    if path == Path("/usr/bin/unshare"):
        runner = load(ROOT / "scripts/cec-llwr-runner.py", "llwr_native_system_tool")
        runner.pin(S, row)
    else:
        S.observe(path, row["sha256"], bound=1024**3)
    if immutable:
        need(path.is_relative_to(ROOT / ".local") and path.stat().st_mode & 0o222 == 0,
             "NATIVE_IMMUTABLE_ROLE")
    return path


def local(value):
    need(type(value) is str, "NATIVE_PATH_SCHEMA")
    p = Path(value)
    need(p.is_absolute() and p.is_relative_to(ROOT / ".local")
         and p.resolve(strict=False) == p and ".." not in p.parts, "NATIVE_PATH_SCOPE")
    return p


def replay_applicability(c, S, runtime, runtime_sources, manifest_hash):
    """Historical oracle applicability; current wallet identity stays separate.

    cec-lab __replay dispatches to cec_lab::replay, which loads committed genesis
    and calls cec_abci::observer::VerifiedReplay. It does not call the wallet
    preparation/runtime routines. Preserve original whole-bundle provenance and
    exact compiled replay-role/Cargo/build inputs. Disclose changed wallet source
    and explicitly allowed Python controls with historical/current hashes; retained
    stage controls have a separate healthy-only scope. The old bundle stays historical.
    """
    check_pin(S, c["historical_runtime"], True)
    check_pin(S, c["replay_applicability"], True)
    historical = S.read_json(Path(c["historical_runtime"]["path"]))[0]
    need(historical == runtime, "NATIVE_HISTORICAL_BUILD_BINDING")
    receipt = S.read_json(Path(c["replay_applicability"]["path"]))[0]
    keys = {"schema", "status", "runtime_build", "historical_runtime_sha256", "run_manifest_sha256",
            "roles", "unchanged_source_sha256", "changed_source_sha256"}
    need(type(receipt) is dict and set(receipt) == keys
         and receipt["schema"] == "cec-llwr-offline-replay-applicability-v1"
         and receipt["status"] == "ROLE_CLOSURE_MATCH"
         and receipt["runtime_build"] == c["runtime_build"]
         and receipt["historical_runtime_sha256"] == c["historical_runtime"]["sha256"]
         and receipt["run_manifest_sha256"] == manifest_hash,
         "NATIVE_REPLAY_APPLICABILITY")
    need(receipt["roles"] == {name: {key: runtime["roles"][name][key] for key in ("sha256", "bytes")}
                              for name in ("generator", "helper")}, "NATIVE_APPLICABILITY_ROLES")
    unchanged, changed = receipt["unchanged_source_sha256"], receipt["changed_source_sha256"]
    need(type(unchanged) is dict and type(changed) is dict and not unchanged.keys() & changed.keys()
         and unchanged.keys() | changed.keys() == runtime_sources.keys(), "NATIVE_HISTORICAL_SOURCE_PARTITION")
    for relative, historical_hash in runtime_sources.items():
        need(type(relative) is str and not Path(relative).is_absolute() and ".." not in Path(relative).parts
             and type(historical_hash) is str and re.fullmatch(r"[0-9a-f]{64}", historical_hash),
             "NATIVE_HISTORICAL_SOURCE_SHAPE")
        path = ROOT / relative
        if relative in unchanged:
            need(unchanged[relative] == historical_hash, "NATIVE_HISTORICAL_SOURCE_BINDING")
            S.observe(path, historical_hash, bound=1024**3)
        else:
            row = changed[relative]
            # Rust __replay dispatches directly to cec_lab::replay and the
            # pinned Go observer; these two Python accounting/control sources
            # cannot execute in that role. Their changed bytes remain explicit
            # historical/current pins, restricted to this healthy recipe.
            wallet_source = (relative.startswith("crates/cec-wallet/")
                             and not relative.endswith(("Cargo.toml", "build.rs")))
            accounting_control = (c.get("recipe") == "healthy_b1" and relative in
                                  {"scripts/cec-llwr-benchmark-candidate.py",
                                   "scripts/cec-llwr-native-finalizer.py"})
            retained_control = (c.get("recipe") == "healthy_b1" and c.get("retained_m4") is True
                                and relative == "scripts/cec-lab")
            # main.rs handles __replay before Python-driver dispatch. The runner
            # is not embedded in the generator/helper; cec_resource_policy is
            # imported only inside cec-lab.initialize, which replay never calls.
            # Allow only these exact noncompiled controls for the already
            # validated retained healthy scenario, with both byte hashes pinned.
            retained_noncompiled_control = (c.get("recipe") == "healthy_b1" and c.get("retained_m4") is True
                                            and relative in {"scripts/cec-llwr-runner.py", "scripts/cec_resource_policy.py"})
            if retained_control:
                run = Path(c["run_directory"])
                manifest = S.read_json(run/"manifest.json")[0]
                driver = manifest["binaries"]["driver"]
                need(driver["sha256"] == historical_hash == manifest["driver_sha256"],
                     "NATIVE_RETAINED_FROZEN_DRIVER_SOURCE")
                S.observe(run/driver["file"],historical_hash,bound=1024**3)
            need((wallet_source or accounting_control or retained_control or retained_noncompiled_control)
                 and type(row) is dict and set(row) == {"historical", "current"}
                 and row["historical"] == historical_hash
                 and type(row["current"]) is str and re.fullmatch(r"[0-9a-f]{64}", row["current"])
                 and row["current"] != historical_hash, "NATIVE_REPLAY_ROLE_SOURCE_CHANGED")
            S.observe(path, row["current"], bound=1024**3)


def observation_contract(c, S):
    """Bind an optional policy to the exact pinned healthy scenario and source."""
    scenario, pin = S.read_json(Path(c["scenario"]["path"]), mode=0o600)
    need(pin == c["scenario"]["sha256"], "NATIVE_TIMING_SCENARIO_PIN")
    selected = scenario.get("timing_policy")
    need(c.get("timing_policy") == selected, "NATIVE_TIMING_POLICY_BINDING")
    if selected is None:
        return None
    need(c.get("recipe") == "healthy_b1" and selected == "completion-observation-v1",
         "NATIVE_TIMING_POLICY_SCOPE")
    controller = ROOT / "scripts/cec-llwr-benchmark-candidate.py"
    need(S.observe(controller, c["controller"]["sha256"])[0] == c["controller"]["sha256"], "NATIVE_TIMING_CONTROLLER_PIN")
    module = load(controller, "llwr_completion_observation_contract")
    if scenario.get("schema") == module.RETAINED_SCHEMA:
        contract = module.retained_closure(scenario)
        if module.selected_completion(scenario):
            return module.completion_module().durations()
        if module.observation_module().selected(scenario):
            return module.observation_module().durations()
        return contract["original"]["completion_observation_durations"]
    need(module.declared_timing_policy(scenario) == selected, "NATIVE_TIMING_POLICY_SCENARIO")
    expected = module.shape(scenario)
    need(all(scenario.get(key) == value for key, value in expected.items()), "NATIVE_OBSERVATION_CANONICAL_SCENARIO")
    need(scenario["completion_observation_durations"] == module.completion_observation_durations(),
         "NATIVE_OBSERVATION_DURATIONS")
    return scenario["completion_observation_durations"]


def configuration(path, S):
    c = S.read_json(path, mode=0o600)[0]
    keys = {"schema", "recipe", "context", "run_directory", "run_id", "controller", "scenario",
            "attempt_ledger", "auxiliary_inputs", "namespace_parent", "controller_output_directory",
            "expected_validators", "immutable_roles", "source_pins", "replay_seconds",
            "historical_runtime", "replay_applicability"}
    keys.add("namespace_launcher")
    if isinstance(c, dict) and "timing_policy" in c:
        keys.add("timing_policy")
        need(c["timing_policy"] == "completion-observation-v1" and c.get("recipe") == "healthy_b1", "NATIVE_TIMING_POLICY_SCOPE")
    need(type(c) is dict and set(c) == keys
         and c["schema"] == "cec-llwr-complete-native-config-v1" and c["recipe"] in RECIPES,
         "NATIVE_CONFIGURATION_SCHEMA")
    name, _, _, validators = RECIPES[c["recipe"]]
    need(type(c["context"]) is str and re.fullmatch(r"[A-Za-z0-9-]{1,96}", c["context"])
         and type(c["run_id"]) is str and 1 <= len(c["run_id"]) <= 128
         and c["expected_validators"] == validators, "NATIVE_CONFIGURATION_IDENTITY")
    need(type(c["replay_seconds"]) in (int, float) and 0 < c["replay_seconds"] <= 7200,
         "NATIVE_REPLAY_DEADLINE")
    run = local(c["run_directory"])
    output = local(c["controller_output_directory"])
    need(output.is_relative_to(run / "evidence"), "NATIVE_CONTROLLER_OUTPUT")
    inputs = c["auxiliary_inputs"]
    expected = {"descriptor_preflight"} if c["recipe"] == "healthy_b1" else (
        {"driver_plan"} if c["recipe"] in ("recovery_b1", "submit_loss", "child_submit_loss", "two_payment_pilot") else set())
    need(type(inputs) is dict and set(inputs) == expected, "NATIVE_AUXILIARY_ROLES")
    parent = c["namespace_parent"]
    need(parent is None if c["recipe"] in ("healthy_b1", "t13_additional", "two_payment_pilot") else
         type(parent) is str and re.fullmatch(r"[0-9]+:[0-9]+", parent), "NATIVE_NAMESPACE_BINDING")
    if parent is None:
        need(c["namespace_launcher"] is None, "NATIVE_NAMESPACE_LAUNCHER")
    else:
        need(type(c["namespace_launcher"]) is dict
             and c["namespace_launcher"].get("path") == "/usr/bin/unshare", "NATIVE_NAMESPACE_LAUNCHER")
        current = Path("/proc/self/ns/net").stat()
        need(parent == f"{current.st_dev}:{current.st_ino}", "NATIVE_ORIGINAL_PARENT_NAMESPACE")
    need(type(c["immutable_roles"]) is dict
         and set(c["immutable_roles"]) == {"generator", "helper", "controller", "finalizer"},
         "NATIVE_IMMUTABLE_ROLES")
    need(type(c["source_pins"]) is list and 1 <= len(c["source_pins"]) <= 16384,
         "NATIVE_SOURCE_CLOSURE")
    for row in configuration_pins(c):
        check_pin(S, row)
    controller_source = ROOT / "scripts" / name
    need(c["controller"] == c["immutable_roles"]["controller"]
         and S.observe(controller_source)[0] == c["controller"]["sha256"], "NATIVE_CONTROLLER_ROLE")
    source_paths = {Path(row["path"]) for row in c["source_pins"]}
    need(len(source_paths) == len(c["source_pins"])
         and all(p.is_relative_to(ROOT) and not p.is_relative_to(ROOT / ".local") for p in source_paths)
         and {ROOT / p for p in HELPERS} | {ROOT / "scripts" / name} <= source_paths,
         "NATIVE_SOURCE_HELPERS")
    for row in c["immutable_roles"].values():
        check_pin(S, row, True)
    need(c["immutable_roles"]["finalizer"]["sha256"]
         == S.observe(ROOT / "scripts/cec-llwr-native-finalizer.py")[0], "NATIVE_HELPER_OBJECT_BINDING")
    scenario = S.read_json(Path(c["scenario"]["path"]), mode=0o600)[0]
    need(scenario.get("run_directory") == str(run)
         and scenario.get("output_directory") == str(output)
         and scenario.get("attempt_id") == c["context"], "NATIVE_SCENARIO_BINDING")
    observation_contract(c, S)
    manifest = S.read_json(run / "manifest.json", mode=0o400)[0]
    sentinel = S.read_json(run / "RUN-SENTINEL.json", mode=0o400)[0]
    need(manifest.get("run_id") == sentinel.get("run_id") == c["run_id"]
         and sentinel.get("canonical_path") == str(run)
         and manifest.get("sentinel_sha256") == S.observe(run / "RUN-SENTINEL.json")[0]
         and len(manifest.get("validators", [])) == validators, "NATIVE_RUN_SENTINEL")
    need([row.get("operator_id") for row in manifest["validators"]]
         == [f"v{i:03}" for i in range(validators)], "NATIVE_EXACT_ORIGINAL_ROSTER")
    source_map = {row["path"]: row["sha256"] for row in c["source_pins"]}
    claims = dict(scenario.get("source_sha256", {}))
    binding = scenario.get("source_binding", {})
    for field in ("compiled_source_sha256", "helper_sha256", "frozen_helpers_sha256"):
        claims.update(binding.get(field, {}))
    need(claims, "NATIVE_SOURCE_CLAIMS_REQUIRED")
    for relative, digest in claims.items():
        need(type(relative) is str and not Path(relative).is_absolute()
             and ".." not in Path(relative).parts
             and source_map.get(str(ROOT / relative)) == digest, "NATIVE_SCENARIO_SOURCE_CLOSURE")
    artifacts = load(ROOT / "scripts/cec_artifacts.py", "llwr_finalizer_artifacts")
    _, runtime = artifacts.Store(ROOT / ".local/artifact-store").select(scenario["runtime_build"])
    provenance = runtime.get("provenance", {})
    runtime_sources = provenance.get("source_manifest", provenance.get("source_files_sha256"))
    need(type(runtime_sources) is dict and 1 <= len(runtime_sources) <= 16384,
         "NATIVE_RUNTIME_SOURCE_PROVENANCE")
    applicability = dict(c, runtime_build=scenario["runtime_build"],
                         retained_m4=scenario.get("schema") == "cec-llwr-retained-m4-controller-plan-v1")
    if c["recipe"] == "two_payment_pilot":
        pilot = load(ROOT / "scripts/cec-llwr-two-payment-pilot.py", "llwr_pilot_prospective_replay")
        pilot.replay_applicability(c, S, runtime, runtime_sources, scenario, manifest, source_map)
    else:
        replay_applicability(applicability, S, runtime, runtime_sources, S.observe(run / "manifest.json")[0])
    for role in ("generator", "helper"):
        row = manifest["binaries"][role]
        if c["recipe"] == "two_payment_pilot" and role == "generator":
            # Only the offline __replay invocations use the current candidate.
            # The retained launcher and every original run/bin role stay pinned.
            S.observe(run / row["file"], row["sha256"], bound=1024**3)
            need(row["sha256"] == runtime["roles"][role]["sha256"], "NATIVE_RETAINED_GENERATOR_BINDING")
        else:
            need(run / row["file"] == Path(c["immutable_roles"][role]["path"])
                 and row["sha256"] == c["immutable_roles"][role]["sha256"]
                 == runtime["roles"][role]["sha256"]
                 and Path(c["immutable_roles"][role]["path"]).stat().st_size
                 == runtime["roles"][role]["bytes"], "NATIVE_REPLAY_ROLE_BINDING")
    return c


def workload_argv(c, interpreter):
    argv = [str(interpreter), "-B", c["controller"]["path"], "execute",
            "--plan", c["scenario"]["path"], "--attempt-ledger", c["attempt_ledger"]["path"]]
    for name, row in c["auxiliary_inputs"].items():
        argv += ["--" + name.replace("_", "-"), row["path"]]
    if c["namespace_parent"] is not None:
        argv += ["--parent-netns", c["namespace_parent"]]
        argv = [c["namespace_launcher"]["path"], "--user", "--map-root-user", "--keep-caps", "--net", *argv]
    return argv


def captured(S, run, verified, validators):
    need(type(verified) is dict and verified.get("status") == "PASS"
         and verified.get("validators") == validators
         and type(verified.get("height")) is int and 1 <= verified["height"] <= 4096
         and type(verified.get("verified")) is dict, "NATIVE_CAPTURE_REQUIRED")
    evidence = verified.get("evidence")
    need(type(evidence) is str and not Path(evidence).is_absolute()
         and ".." not in Path(evidence).parts, "NATIVE_CAPTURE_PATH")
    root = run / evidence
    need(root.resolve(strict=True) == root and root.is_relative_to(run / "evidence"),
         "NATIVE_CAPTURE_SCOPE")
    need(S.read_json(root / "result.json", mode=0o600)[0] == verified, "NATIVE_CAPTURE_RESULT_BINDING")
    return root


def census(c, S, module, scenario, native, run, verified, authentication=None):
    output = Path(c["controller_output_directory"])
    if c["recipe"] == "two_payment_pilot":
        got = module.census(scenario, native, run, verified, authentication)
        need(got == native.get("monetary_census"), "NATIVE_PILOT_CENSUS_DISAGREEMENT")
        return got
    if c["recipe"] == "healthy_b1":
        ids = {}
        root = run.path / verified["evidence"] / "v000"
        for height in range(1, verified["height"] + 1):
            envelope = module.read(root / f"block-{height}.json", 48*1024**2)
            block = envelope.get("result", envelope)
            for encoded in block["block"]["data"].get("txs") or []:
                tx = module.k.native_entry_id(base64.b64decode(encoded, validate=True))
                need(tx not in ids, "NATIVE_DUPLICATE_EFFECT")
                ids[tx] = height
        if scenario.get("schema") == module.RETAINED_SCHEMA:
            return retained_m4_census(c,S,module,scenario,native,run,verified,ids,authentication)
        observed = [(cell, module.read(output / cell["id"] / "private-observations.json", 128*1024**2))
                    for cell in module.cells(scenario)]
        got, _ = module.monetary_census(scenario, observed, verified, ids,
                                       module.read(run.path / "generated-public.json"))
        original = native["monetary_census"]
        need(all(original.get(k) == v for k, v in got.items()), "NATIVE_CENSUS_DISAGREEMENT")
        if scenario.get("measurement_profile") != "LLWR-HEALTHY-M1M5-COMPLETION":
            need(got["unique_effects"] == module.shape(scenario)["expected_full_effects"]
                 and got["unknown_monetary_outcomes"] == 0,
                 "NATIVE_HEALTHY_POPULATION")
        aggregate = S.read_json(output / "aggregate.json", mode=0o600)[0]
        need(aggregate == module.export_result(native), "NATIVE_EXPORT_DISAGREEMENT")
        if scenario.get("timing_policy") == "completion-observation-v1":
            need(c.get("timing_policy") == scenario["timing_policy"]
                 and native.get("timing_policy") == scenario["timing_policy"]
                 and native.get("target_status") in ("PASS", "FAIL")
                 and native.get("completion_status") in ("COMPLETE", "INCOMPLETE")
                 and native.get("execution_status") in ("COMPLETE", "SAFETY_LIMIT", "FAILED"),
                 "NATIVE_COMPLETION_DIMENSIONS")
            if native["completion_status"] == "COMPLETE":
                expected_ids = {cell["id"] for cell in module.cells(scenario)}
                need(type(native["cells"]) is list and all(type(row) is dict and type(row.get("id")) is str for row in native["cells"]),
                     "NATIVE_COMPLETION_CELL_ROSTER")
                summaries = {row["id"]:row for row in native["cells"]}
                need(len(native["cells"]) == len(summaries) == len(expected_ids) and set(summaries) == expected_ids,
                     "NATIVE_COMPLETION_CELL_ROSTER")
                for cell, rows in observed:
                    trace_path = output / cell["id"] / "plans/trace/trace.json"
                    summary = summaries[cell["id"]]
                    trace = module.read(trace_path,128*1024**2)
                    trace_pin = S.observe(trace_path, bound=128*1024**2)[0]
                    plans = trace_path.parent.parent
                    concurrent = plans / "concurrent-plan.selected.json"
                    if not concurrent.exists(): concurrent = plans / "concurrent-plan.json"
                    adapter_sha = S.observe(output / "bin" / module.ROLE, bound=1024**3)[0]
                    module.validate_trace(cell, trace, S.observe(plans / "reference-plan.json")[0],
                        S.observe(concurrent)[0] if concurrent.exists() else None, run.manifest_hash, adapter_sha)
                    need(summary.get("completion_status") == summary.get("execution_status") == "COMPLETE"
                         and all(summary.get(key) == trace.get(key) for key in ("target_status", "completion_status", "execution_status"))
                         and summary.get("timing_policy") == trace["binding"].get("timing_policy") == scenario["timing_policy"]
                         and trace_pin == summary["trace_sha256"] and trace["observations"] == rows
                         and trace["binding"]["manifest_sha256"] == run.manifest_hash
                         and trace["binding"]["execution_deadline_monotonic_ns"] == summary["execution_deadline_monotonic_ns"]
                         and module.trace_completed(trace), "NATIVE_AUTHENTICATED_COMPLETION_TRACE")
                need(got["unique_effects"] == got["expected_full_effects"] == 1203
                     and got["planned_partitions"] == got["partitions"] == dict(measured=1122, warmup=6, readiness=10, release_control=65)
                     and got["unknown_monetary_outcomes"] == 0,
                     "NATIVE_OBSERVATION_COMPLETE_CENSUS")
        for name, field in (("signed-input-closure.json", "signed_input_closure_sha256"),
                            ("census-inputs-sha256.json", "census_inputs_sha256")):
            need(S.observe(output / name)[0] == original[field], "NATIVE_CENSUS_CLOSURE_BINDING")
            closure = S.read_json(output / name, mode=0o600)[0]
            need(closure.get("status") == "PASS" and closure.get("before_after_equal") is True,
                 "NATIVE_CENSUS_CLOSURE_REQUIRED")
            for relative, digest in closure["input_files_sha256"].items():
                p = run.path / relative
                need(p.resolve(strict=True) == p and p.is_relative_to(run.path), "NATIVE_CLOSURE_SCOPE")
                S.observe(p, digest, bound=1024**3)
        return got
    if c["recipe"] == "t13_additional":
        before = native["before_signed_replay"]
        closures = [S.read_json(output / "logs" / (label + "-closed-inputs.json"), mode=0o600)[0]
                    for label in ("before-four-signed-replays", "after-four-signed-replays")]
        prefix = module.authenticated_retained_prefix(run, before, verified, *closures)
        need(prefix == native["authenticated_retained_prefix"], "NATIVE_PREFIX_DISAGREEMENT")
        got = module.episode_census(run, before, verified, native["episodes"])
        need(got == native["independent_native_census"], "NATIVE_CENSUS_DISAGREEMENT")
        closure = S.read_json(output / "phase-input-closure.json", mode=0o600)[0]
        need(closure.get("manifest_sha256") == run.manifest_hash
             and closure.get("scenario_sha256") == c["scenario"]["sha256"]
             and closure.get("consumer_plans") == scenario["consumer_plans"], "NATIVE_PHASE_CLOSURE_BINDING")
        for relative, digest in closure["files_sha256"].items():
            p = run.path / relative
            need(p.resolve(strict=True) == p and p.is_relative_to(run.path), "NATIVE_CLOSURE_SCOPE")
            S.observe(p, digest, bound=1024**3)
        return got
    handoff = native.get("finalization_handoff")
    need(type(handoff) is dict, "NATIVE_CENSUS_HANDOFF_REQUIRED")
    def evidence(name):
        row = handoff[name]
        p = check_pin(S, row)
        need(p.is_relative_to(run.path / "evidence"), "NATIVE_HANDOFF_SCOPE")
        return S.read_json(p, mode=0o600)[0]
    if c["recipe"] == "recovery_b1":
        got = module.signed_census(run, verified, evidence("wallet"), handoff["seal_id_hex"],
                                   evidence("context"), evidence("selection"), scenario["funded_atomic"])
    else:
        arguments = [run, native["before_signed_replay"], verified, evidence("wallet"),
                     evidence("context_before"), evidence("context_after"), evidence("boundary")]
        if c["recipe"] == "child_submit_loss":
            arguments.append(evidence("selection"))
        got = module.census(*arguments)
    need(got == native["monetary_census"], "NATIVE_CENSUS_DISAGREEMENT")
    return got


def retained_m4_census(c,S,module,scenario,native,run,verified,ids,authentication):
    contract = module.retained_closure(scenario)
    need(authentication is not None, "NATIVE_RETAINED_AUTHENTICATION_REQUIRED")
    pilot = sys.modules["llwr_m4_prefix"]
    prefix = pilot.retained_prefix(run,contract["old_capture"],verified,authentication)
    need(prefix == native.get("authenticated_retained_prefix"), "NATIVE_RETAINED_PREFIX_DISAGREEMENT")
    output = Path(c["controller_output_directory"])
    trace_path = output/"M4/plans/trace/trace.json"
    trace = module.read(trace_path,128*1024**2)
    rows = module.validate_retained_trace(contract,trace,S.observe(output/"bin"/module.ROLE,bound=1024**3)[0])
    need(rows == S.read_json(output/"M4/private-observations.json",mode=0o600)[0], "NATIVE_RETAINED_ROWS_CHANGED")
    need(len(native["cells"]) == 1 and native["cells"][0].get("id") == "M4"
         and S.observe(trace_path)[0] == native["cells"][0].get("trace_sha256"), "NATIVE_RETAINED_CELL_BINDING")
    journal = module.event_population(trace_path.parent/"events.jsonl",trace=trace)
    need(journal == native["cells"][0].get("late_and_offer_events"), "NATIVE_RETAINED_JOURNAL_DISAGREEMENT")
    if contract.get("prior_stage") is not None:
        summary = native["cells"][0]
        need(summary.get("new_offer_population") == 99 and summary.get("prior_offer_observation_population") == (0 if module.selected_completion(scenario) else 1)
             and summary.get("newly_offered_selected") == sum(row.get("offered") is True for row in rows)
             and summary.get("previously_offered_selected_observed") == sum(type(row.get("resumed_observation_started_ns")) is int for row in rows)
             and summary.get("prior_stage") == contract["prior_stage"]
             and summary.get("fixed_offer_ms") == trace["binding"]["offered_interval_ms"] == 24750,
             "NATIVE_RETAINED_PRIOR_STAGE_DISAGREEMENT")
        cell = next(cell for cell in module.cells(contract["original"]) if cell["cell"] == "M4")
        measured = module.sample_populations(dict(cell,actions=cell["actions"][1:101]),rows,trace.get("execution_safety_end_ns"))["measured"]
        stats = measured["authenticated_completion_elapsed_ns"]
        need(summary.get("measured") == measured
             and summary.get("selected_completion_count") == stats["completed_count"]
             and summary.get("current_offer_completion_latency_samples") == stats["sample_count"]
             and stats["sample_count"] <= 99,
             "NATIVE_RETAINED_RESUMED_LATENCY_DISAGREEMENT")
        if native.get("retained_stage_status") == "PASS":
            need(stats["completed_count"] == 100 and stats["latency_unavailable_completed_count"] >= 1,
                 "NATIVE_RETAINED_RESUMED_LATENCY_DISAGREEMENT")
    got,_ = module.monetary_census(contract["original"],module.retained_observed(contract,rows),verified,ids,
                                  module.read(run.path/"generated-public.json"))
    got.update(module.retained_effects(contract,rows,ids))
    need(all(native.get("monetary_census",{}).get(k) == v for k,v in got.items()), "NATIVE_RETAINED_CENSUS_DISAGREEMENT")
    if native.get("retained_stage_status") == "PASS":
        need(module.trace_completed(trace) and native["cells"][0].get("status") == "PASS"
             and got["unique_effects"] == 303 and got["new_m4_effects"] == 100
             and got["unknown_monetary_outcomes"] == 0
             and got["partitions"] == dict(measured=222,warmup=6,readiness=10,release_control=65),
             "NATIVE_RETAINED_STAGE100_FALSE_PASS")
    need(native.get("status") in ("PARTIAL","FAIL") and native.get("original_status") == "FAIL"
         and native.get("full_m4_status") == "INCOMPLETE" and native.get("stage_payment_count") == 100
         and native.get("out_of_stage_payments") == 900 and native.get("owner_decision_required") is True
         and native.get("automatic_continuation_allowed") is False, "NATIVE_RETAINED_STOP_REQUIRED")
    need(S.read_json(output/"aggregate.json",mode=0o600)[0] == module.export_result(native), "NATIVE_EXPORT_DISAGREEMENT")
    for name,field in (("signed-input-closure.json","signed_input_closure_sha256"),
                       ("census-inputs-sha256.json","census_inputs_sha256")):
        need(S.observe(output/name)[0] == native["monetary_census"][field], "NATIVE_CENSUS_CLOSURE_BINDING")
        closure = S.read_json(output/name,mode=0o600)[0]
        need(closure.get("status") == "PASS" and closure.get("before_after_equal") is True, "NATIVE_CENSUS_CLOSURE_REQUIRED")
        if name == "census-inputs-sha256.json" and trace.get("release_capacity_observation",{}).get("public_age",{}).get("status") == "PASS_NATIVE_ANCESTRY_AGE_ONLY":
            sidecar = trace_path.parent/"m4-public-age-driver-receipt.json"
            need(str(sidecar.relative_to(run.path)) in closure["input_files_sha256"], "NATIVE_RETAINED_AGE_RECEIPT_CLOSURE_REQUIRED")
        for relative,digest in closure["input_files_sha256"].items():
            path = run.path/relative
            need(path.resolve(strict=True) == path and path.is_relative_to(run.path), "NATIVE_CLOSURE_SCOPE")
            S.observe(path,digest,bound=1024**3)
    return got


def retained_m4_m5(contract,S):
    final = S.read_json(Path(contract["input"]["original_finalizer_result"]["path"]),mode=0o600)[0]
    receipt = final["healthy_m5_independent_verification"]
    need(receipt.get("status") == "PASS" and receipt.get("payments") == 16
         and receipt.get("dependent_edges") == 14, "NATIVE_RETAINED_M5_POPULATION")
    for path,digest in receipt["input_files_sha256"].items():
        S.observe(Path(path),digest,bound=128*1024**2)
    return dict(status="PASS",payments=16,dependent_edges=14,
                original_finalizer_result=contract["input"]["original_finalizer_result"],
                scope="UNCHANGED_ORIGINAL_M5_PINS_IN_AUTHENTICATED_H509_PREFIX_NO_RERUN")


def offline_replay(S, argv, env, logs, seconds, expected, summary_path, deadline=None):
    result = S.isolated_supervise(argv, env, ROOT, logs, seconds, 2, publication_seconds=.5,
        whole_deadline=time.monotonic()+seconds,
        final_deadline=time.monotonic()+seconds+3 if deadline is None else deadline)
    need(result["failure"] is None and result["exit_code"] == 0
         and result["resources_closed"] is True and result["cleanup"]["remaining_owned"] == 0
         and result["cleanup"]["census_complete"] is True, "NATIVE_OFFLINE_REPLAY_FAILED")
    def pairs(rows):
        value = {}
        for k, v in rows:
            need(k not in value, "NATIVE_REPLAY_DUPLICATE")
            value[k] = v
        return value
    actual = json.loads(result["stdout"], object_pairs_hook=pairs,
        parse_constant=lambda _: (_ for _ in ()).throw(Refused("NATIVE_REPLAY_NONFINITE")))
    S.publish(summary_path, actual)
    need(S.read_json(summary_path, mode=0o600)[0] == expected, "NATIVE_OFFLINE_REPLAY_DISAGREEMENT")


def healthy_m5_required(scenario, native):
    observing = scenario.get("timing_policy") == "completion-observation-v1"
    return any(row.get("id") == "M5" and (row.get("completion_status") == "COMPLETE"
        if observing else row.get("status") == "PASS") for row in native["cells"])


def verify_healthy_m5(c, S, module, scenario, native, run, verified, output, deadline):
    if not healthy_m5_required(scenario, native):
        return None
    receipt = healthy_m5_inspections(c, S, module, scenario, run, verified, output, deadline)
    need(receipt.get("status") == "PASS" and receipt.get("payments") == 16
         and receipt.get("dependent_edges") == 14, "HEALTHY_M5_FULL_INDEPENDENT_VERIFICATION")
    return receipt


def healthy_m5_inspections(c, S, module, scenario, run, verified, output, deadline):
    """Bind the sixteen owner projections to the independently replayed prefix.

    Reuse one replay per distinct recipient cursor, including the final summary
    when its height matches. No wallet or private signing state is opened here.
    """
    pilot_path = ROOT / "scripts/cec-llwr-two-payment-pilot.py"
    need(any(row["path"] == str(pilot_path) and row["sha256"] == S.observe(pilot_path)[0]
             for row in c["source_pins"]), "HEALTHY_PAYMENT_PROJECTION_SOURCE_PIN")
    pilot = load(pilot_path, "llwr_healthy_payment_projection")
    public = pilot.payloads(SimpleNamespace(path=run), verified)
    directory = Path(scenario["output_directory"]) / "M5/plans/trace/m5-independent"
    observations = module.read(Path(scenario["output_directory"]) / "M5/private-observations.json")
    need(len(observations) == 16, "HEALTHY_M5_FULL_POPULATION")
    pins, states, received = {}, {}, {}
    for index, observation in enumerate(observations):
        rows = []
        for kind in ("command", "recipient"):
            path = directory / f"{index}-{kind}.json"
            row, pin = S.read_json(path, mode=0o600)
            pins[str(path)] = pin
            rows.append(row)
        command, recipient = rows
        tx = observation.get("tx_id_hex")
        need(tx in public and command["transaction_id_hex"] == tx,
             "HEALTHY_M5_SIGNED_COMMAND_REQUIRED")
        payment = public[tx]
        amount = 100 - index % 8
        need(command["outbox_sha256"] == payment["payment_sha256"]
             and command["owned_input_count"] == command["authenticated_spent_count"] == 1
             and command["input_spenders_hex"] == [tx]
             and len(command["input_nullifiers_hex"]) == 1
             and set(command["input_nullifiers_hex"]) <= set(payment["nullifiers"])
             and command["payment_amount_atomic"] == amount
             and command["change_amount_atomic"] == 0
             and command["fee_atomic"] == payment["fee_atomic"] == 1
             and int(command["owned_input_value_atomic"]) == amount + 1,
             "HEALTHY_M5_SIGNED_CONSERVATION")
        if index % 8:
            parent = received[index - 1]
            need(command["input_origins_hex"] == [observations[index - 1]["tx_id_hex"]]
                 and command["input_nullifiers_hex"] == [parent["nullifier_hex"]],
                 "HEALTHY_M5_EXACT_SUCCESSOR_INPUT")
        notes = [note for note in recipient["notes"]
                 if note["origin_hex"] == tx and note["value_atomic"] > 0]
        need(len(notes) == 1 and notes[0]["value_atomic"] == amount
             and notes[0]["commitment_hex"] in payment["commitments"]
             and notes[0]["witness_verified"] is True and notes[0]["spent_by_hex"] is None
             and notes[0]["reserved"] is False and notes[0]["sealed"] is False,
             "HEALTHY_M5_SIGNED_RECIPIENT_SPENDABILITY")
        height = recipient["verified_height"]
        need(type(height) is int and payment["height"] <= height <= verified["height"]
             and recipient["private_scan_height"] == height,
             "HEALTHY_M5_RECIPIENT_CURSOR_SCOPE")
        states.setdefault(height, set()).add(recipient["state_hash_hex"])
        received[index] = notes[0]
    env = {k: v for k, v in os.environ.items()
           if k in {"PATH", "HOME", "USER", "LOGNAME", "LANG", "LC_ALL", "TMPDIR"}}
    env.update(CEC_ARTIFACT_STORE=str(ROOT / ".local/artifact-store"), RAYON_NUM_THREADS="2", GOMAXPROCS="1")
    for height, expected in states.items():
        if height == verified["height"]:
            summary = verified["verified"]
        else:
            logs = output / f"m5-cursor-{height}"
            logs.mkdir(mode=0o700)
            seconds = min(120, deadline - time.monotonic() - 6)
            need(seconds > 0, "HEALTHY_M5_CURSOR_RESERVE")
            observed = S.isolated_supervise(
                [c["immutable_roles"]["generator"]["path"], "__replay", str(run),
                 str(run / verified["evidence"] / "v000"), str(height)],
                env, ROOT, logs, seconds, 5, publication_seconds=1,
                whole_deadline=time.monotonic() + seconds, final_deadline=deadline)
            need(observed["exit_code"] == 0 and observed["failure"] is None
                 and observed["resources_closed"] is True
                 and observed["cleanup"]["remaining_owned"] == 0
                 and observed["cleanup"]["census_complete"] is True,
                 "HEALTHY_M5_CURSOR_REPLAY")
            summary = json.loads(observed["stdout"], object_pairs_hook=module.b.pairs)
            S.publish(output / f"m5-cursor-{height}.json", summary)
        need(expected == {summary["state_hash_hex"]}, "HEALTHY_M5_SIGNED_CURSOR_DISAGREEMENT")
    need(pins == {p: S.observe(Path(p))[0] for p in pins}, "HEALTHY_M5_INSPECTION_CHANGED")
    receipt = dict(status="PASS", payments=16, dependent_edges=14,
                   distinct_cursor_heights=sorted(states), input_files_sha256=pins,
                   scope="signed payment bytes, actual predecessor consumption, recipient spendability")
    S.publish(output / "m5-independent-verification.json", receipt)
    return receipt


def process_fixture(c, S, output):
    """Exercise the real reserved finalizer with an explicitly nonnative oracle."""
    need(c.get("profile") == "CEC-IRONWOOD-V3" and c.get("validators") == 0
         and str(output) == c["output_directory"], "FIXTURE_CONFIGURATION")
    for row in c["fixture_pins"]:
        check_pin(S, row)
    need(output.is_dir() and not (output / "result.json").exists(), "FIXTURE_FINALIZATION_ONCE")
    # A fixture workload supplies only a synthetic captured effect count.
    workload = S.read_json(output / "workload.json", mode=0o600)[0]
    logs = output / "actual-adapter-replay"
    logs.mkdir(mode=0o700)
    argv = c["fixture_argv"]
    need(type(argv) is list and len(argv) == 5 and argv[1] == "-B"
         and argv[3:] == ["replay", c["mode"]]
         and argv[2] == c["fixture_pins"][0]["path"], "FIXTURE_REPLAY_COMMAND")
    offline_replay(S, argv, dict(os.environ), logs, .4,
                   {"kind": "PROCESS_FIXTURE", "complete": 1}, output / "adapter-summary.json")
    need(workload == {"status": "PASS", "planned": 1, "complete": 1}, "FIXTURE_ACCOUNTING")
    result = dict(schema="cec-llwr-process-fixture-result-v1", status="PASS", context=c["context"],
        cleanup="STOPPED_REAPED", workload_status="PASS", export_status="PASS",
        signed_replay=dict(status="PASS", kind="PROCESS_FIXTURE", validators=0),
        monetary_census=dict(status="PASS", planned=1, complete=1, failed=0, unknown=0, undispatched=0))
    S.publish(output / "result.json", result)
    return 0


def finalize(config_path, output):
    S = load(ROOT / "scripts/cec-llwr-owned-supervisor.py", "llwr_finalizer_supervisor")
    preliminary = S.read_json(config_path, mode=0o600)[0]
    if preliminary.get("schema") == "cec-llwr-finalizer-process-fixture-config-v1":
        return process_fixture(preliminary, S, local(str(output)))
    c = configuration(config_path, S)
    scenario = S.read_json(Path(c["scenario"]["path"]), mode=0o600)[0]
    if scenario.get("execution_phase") in ("observe_prior_action1", "deliver_prior_action1"):
        module = load(Path(c["controller"]["path"]), "llwr_complete_native_controller")
        need(module.observation_module().selected(scenario), "M4_B_FINALIZER_SCOPE")
        return module.observation_module().finalize(module, sys.modules[__name__], c, S, output, config_path)
    output = local(str(output))
    need(not output.exists(), "NATIVE_FINALIZATION_ONCE")
    output.mkdir(mode=0o700)
    started = time.monotonic()
    deadline = started + c["replay_seconds"]
    run = Path(c["run_directory"])
    native_path = Path(c["controller_output_directory"]) / "result.json"
    native, native_hash = S.read_json(native_path, mode=0o600)
    _, schema, status, validators = RECIPES[c["recipe"]]
    scenario = S.read_json(Path(c["scenario"]["path"]), mode=0o600)[0]
    retained = scenario.get("schema") == "cec-llwr-retained-m4-controller-plan-v1"
    need(native.get("schema") == schema and native.get("status") in ((status, "FAIL", "RUNNING", "PARTIAL") if retained else (status, "FAIL", "RUNNING"))
         and native.get("attempt_id") == c["context"],
         "NATIVE_CONTROLLER_RESULT_REQUIRED")
    positive = native.get("status") == status and native.get("cleanup") == "STOPPED_REAPED" and not any(
        native.get(k) for k in ("failure_code", "census_failure_code", "cleanup_details",
                               "cleanup_failure_codes", "cleanup_failure_stages"))
    if retained:
        need(c["recipe"] == "healthy_b1", "NATIVE_RETAINED_RECIPE_SCOPE")
        positive = native.get("status") == "PARTIAL" and native.get("retained_stage_status") == "PASS" and native.get("cleanup") == "STOPPED_REAPED" and not any(native.get(k) for k in ("failure_code","census_failure_code","cleanup_details"))
    elif scenario.get("timing_policy") == "completion-observation-v1":
        positive = positive and native.get("completion_status") == native.get("execution_status") == "COMPLETE"
    need(native.get("manifest_sha256") == S.observe(run / "manifest.json")[0]
         and native.get("plan_sha256", native.get("scenario_sha256")) == c["scenario"]["sha256"],
         "NATIVE_CONTROLLER_INPUT_BINDING")
    verified = native.get("signed_replay", native.get("after_signed_replay"))
    # Healthy public summary omits the captured evidence path. Use the exact
    # complete summary its controller publishes, and bind the shared fields.
    if c["recipe"] == "healthy_b1":
        full = S.read_json(Path(c["controller_output_directory"]) / "signed-replay.json", mode=0o600)[0]
        if verified is not None:
            need(type(verified) is dict and all(full.get(k) == v for k, v in verified.items()),
                 "NATIVE_CAPTURE_SUMMARY_BINDING")
        else:
            positive = False
        verified = full
    captures = [] if verified is None else [verified]
    if "before_signed_replay" in native:
        captures.insert(0, native["before_signed_replay"])
    need(captures, "NATIVE_CAPTURE_REQUIRED")
    manifest = S.read_json(run / "manifest.json", mode=0o400)[0]
    paths = {run / name for name in ("manifest.json", "RUN-SENTINEL.json", "engine-genesis.json",
             "generated-public.json", "network-descriptor.json", "app-state.json", "profile/crypto-profile.json",
             "profile/crypto-lock.json", "profile/verification-key.bin", "profile/Cargo.lock")}
    paths.add(native_path)
    for index, capture in enumerate(captures):
        root = captured(S, run, capture, validators)
        paths.add(root / "result.json")
        for operator in manifest["validators"]:
            name = operator["operator_id"]
            need(type(name) is str and re.fullmatch(r"v[0-9]{3}", name), "NATIVE_OPERATOR_ID")
            for height in range(1, capture["height"] + 1):
                paths.update(root / name / f"{kind}-{height}.json" for kind in ("block", "commit"))
    need(len(paths) <= 147540, "NATIVE_CAPTURE_FILE_BOUND")
    before = {str(p): S.observe(p, bound=64*1024**2)[0] for p in paths}
    need(sum(p.stat().st_size for p in paths) <= 18*1024**3, "NATIVE_CAPTURE_BYTE_BOUND")
    env = {k: v for k, v in os.environ.items() if k in {"PATH", "HOME", "USER", "LOGNAME", "LANG", "LC_ALL", "TMPDIR"}}
    env.update(CEC_ARTIFACT_STORE=str(ROOT / ".local/artifact-store"), RAYON_NUM_THREADS="2", GOMAXPROCS="1")
    module = load(Path(c["controller"]["path"]), "llwr_complete_native_controller")
    authentication = None
    retained_contract = module.retained_closure(scenario) if retained else None
    if retained:
        captures.insert(0,retained_contract["old_capture"])
        logs = output/"retained-prefix-authentication"; logs.mkdir(mode=0o700)
        pilot,authentication = module.retained_authentication(retained_contract,
            SimpleNamespace(path=run,manifest=manifest,manifest_hash=S.observe(run/"manifest.json")[0],
                            binary=lambda role:str(run/manifest["binaries"][role]["file"])),S,logs,deadline)
        pilot.retained_prefix(SimpleNamespace(path=run),retained_contract["old_capture"],verified,authentication)
        if module.selected_completion(scenario):
            b2 = module.retained_document(retained_contract["input"]["completed_action1"]["signed_capture"])
            b2_final = pilot.retained_prefix(SimpleNamespace(path=run),b2,verified,authentication)
            before_capture = native["before_signed_replay"]
            need(b2_final == native.get("b2_to_final")
                and pilot.retained_prefix(SimpleNamespace(path=run),b2,before_capture,authentication) == native.get("b2_to_before")
                and pilot.retained_prefix(SimpleNamespace(path=run),before_capture,verified,authentication) == native.get("before_to_final"),
                "M4_C_PREFIX_DISAGREEMENT")
    if c["recipe"] == "two_payment_pilot":
        logs = output / "prefix-authentication"
        logs.mkdir(mode=0o700)
        authentication = module.prefix_session(SimpleNamespace(path=run, manifest_hash=S.observe(run / "manifest.json")[0]),
            c["immutable_roles"]["generator"], S, logs, deadline,
            {row["path"]: row["sha256"] for row in c["source_pins"]})
        for capture in captures:
            authentication.authenticate(capture)
        # All three independently authenticated corpora are reused by census;
        # no wallet inspection or successful monetary census precedes this gate.
        need("before_signed_replay" in native and verified is not None, "NATIVE_FINAL_CAPTURE_REQUIRED")
        module.retained_prefix(SimpleNamespace(path=run), scenario["historical_capture"],
                               native["before_signed_replay"], authentication)
        module.retained_prefix(SimpleNamespace(path=run), native["before_signed_replay"], verified, authentication)
    for index, capture in enumerate([] if authentication is not None else captures):
        root = run / capture["evidence"]
        for operator in manifest["validators"]:
            name = operator["operator_id"]
            logs = output / f"replay-{index}-{name}"
            logs.mkdir(mode=0o700)
            seconds = min(300, deadline - time.monotonic() - 3)
            need(seconds > 0, "NATIVE_REPLAY_DEADLINE")
            offline_replay(S, [c["immutable_roles"]["generator"]["path"], "__replay", str(run),
                str(root / name), str(capture["height"])], env, logs, seconds, capture["verified"],
                output / f"summary-{index}-{name}.json", deadline)
    replay = dict(status="PASS", kind="ACTUAL_SIGNED_OFFLINE", validators=validators,
                  height=captures[-1]["height"], before_after_equal=True, captures=len(captures),
                  final_capture_present=verified is not None,
                  capture_roles=(["before"] if "before_signed_replay" in native else [])
                                + (["final"] if verified is not None else []))
    need(before == {str(p): S.observe(p, bound=64*1024**2)[0] for p in paths}, "NATIVE_CAPTURE_CHANGED")
    S.publish(output / "signed-replay-complete.json", replay)
    need(verified is not None, "NATIVE_FINAL_CAPTURE_REQUIRED")
    if c["recipe"] == "two_payment_pilot":
        pilot_pins = module.census_input_pins(scenario)
        module.verify_wallet_cursors(c, S, run, verified, output, deadline)
    monetary = census(c, S, module, scenario, native,
                     SimpleNamespace(path=run, manifest=manifest, manifest_hash=S.observe(run / "manifest.json")[0]), verified,
                     authentication)
    need(monetary.get("status") == "PASS", "NATIVE_ACCOUNTING_REQUIRED")
    selected_payments = None
    if retained and module.selected_completion(scenario):
        selected_payments = module.completion_module().verify_payments(module,sys.modules[__name__],c,S,
            retained_contract,native,SimpleNamespace(path=run),verified,output,deadline,authentication)
        positive = positive and selected_payments["complete"] == 100
    healthy_m5 = retained_m4_m5(retained_contract,S) if retained else None
    if not retained and c["recipe"] == "healthy_b1" and scenario.get("measurement_profile") == "LLWR-HEALTHY-M1M5-COMPLETION":
        positive = positive and monetary["unique_effects"] == module.shape(scenario)["expected_full_effects"] \
            and monetary["unknown_monetary_outcomes"] == 0
        # A later large-cell failure must not prevent independent authentication
        # of already completed dependent chains in this same signed final prefix.
        healthy_m5 = verify_healthy_m5(c, S, module, scenario, native, run, verified, output, deadline)
    if c["recipe"] == "two_payment_pilot":
        need(pilot_pins == module.census_input_pins(scenario), "NATIVE_PILOT_EVIDENCE_CHANGED")
    need(before == {str(p): S.observe(p, bound=64*1024**2)[0] for p in paths}, "NATIVE_CAPTURE_CHANGED")
    configuration(config_path, S)
    need(time.monotonic() < deadline, "NATIVE_FINALIZATION_DEADLINE")
    result = dict(schema="cec-llwr-complete-native-result-v1", status="PASS" if positive else "FAIL",
        context=c["context"], recipe=c["recipe"],
        run_id=c["run_id"], native_result_sha256=native_hash, cleanup="STOPPED_REAPED", cleanup_errors=[],
        controller_status="PASS" if positive else "FAIL", source_closure="MATCH", export_status="PASS",
        signed_replay=replay,
        monetary_census=monetary)
    if scenario.get("timing_policy") == "completion-observation-v1":
        need(c.get("timing_policy") == scenario["timing_policy"] and c["recipe"] == "healthy_b1", "NATIVE_TIMING_POLICY_BINDING")
        result.update(timing_policy=scenario["timing_policy"], target_status=native.get("target_status"),
            completion_status=native.get("completion_status"), execution_status=native.get("execution_status"))
        need(result["target_status"] in ("PASS", "FAIL") and result["completion_status"] in ("COMPLETE", "INCOMPLETE")
             and result["execution_status"] in ("COMPLETE", "SAFETY_LIMIT", "FAILED"), "NATIVE_COMPLETION_DIMENSIONS")
        if positive and not retained:
            need(result["completion_status"] == result["execution_status"] == "COMPLETE", "NATIVE_FALSE_COMPLETION")
    if retained:
        result["authenticated_retained_prefix"] = native["authenticated_retained_prefix"]
        result.update(scope="RETAINED_M4_STAGE100_ONLY",controller_status="PARTIAL" if positive else "FAIL",
                      retained_stage_status="PASS" if positive else "FAIL",stage_payment_count=100,
                      original_status="FAIL",full_m4_status="INCOMPLETE",out_of_stage_payments=900,
                      owner_decision_required=True,automatic_continuation_allowed=False)
    if selected_payments is not None:
        # Payment accounting survives a separate workload/wrapper failure.
        # The outer runner still requires its own successful exit and cleanup.
        result.update(disposition="PASS_M4_C_SELECTED100" if selected_payments["status"] == "PASS" else "PARTIAL_M4_C",
            selected100_accounting=selected_payments,completed_before_c_count=1,new_offer_population=99,
            b2_to_final=native["b2_to_final"],selected100_status="COMPLETE" if selected_payments["complete"] == 100 else "INCOMPLETE")
    if healthy_m5 is not None:
        result["healthy_m5_independent_verification"] = healthy_m5
    S.publish(output / "result.json", result)
    return 0 if positive else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("finalize",))
    parser.add_argument("--config", required=True, type=Path)
    parser.add_argument("--output-dir", required=True, type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    try:
        return finalize(args.config, args.output_dir)
    except BaseException as error:
        # Original failed/partial controller evidence is retained. A safe
        # disposition records whatever real replay completed; absent accounting
        # remains UNKNOWN, never inferred from zero exits or unsigned hints.
        try:
            trusted = [Refused]
            for name in ("llwr_finalizer_supervisor", "llwr_complete_native_controller"):
                module = sys.modules.get(name)
                for owner in (module, getattr(module, "C", None), getattr(module, "PREFIX", None)):
                    for typename in ("Refused", "DeadlineExpired"):
                        kind = getattr(owner, typename, None)
                        if isinstance(kind, type):
                            trusted.append(kind)
            code = str(error) if isinstance(error, tuple(trusted)) else "NATIVE_FINALIZATION_REFUSED"
            if re.fullmatch(r"[A-Z][A-Z0-9_]{0,79}", code) is None:
                code = "NATIVE_FINALIZATION_REFUSED"
            S = load(ROOT / "scripts/cec-llwr-owned-supervisor.py", "llwr_failed_finalizer_supervisor")
            output = local(str(args.output_dir))
            if output.is_dir() and not (output / "result.json").exists():
                replay = {"status": "UNKNOWN"}
                marker = output / "signed-replay-complete.json"
                if marker.is_file():
                    replay = S.read_json(marker, mode=0o600)[0]
                preliminary = S.read_json(args.config, mode=0o600)[0]
                fixture = preliminary.get("schema") == "cec-llwr-finalizer-process-fixture-config-v1"
                schema = "cec-llwr-process-fixture-result-v1" if fixture else "cec-llwr-complete-native-result-v1"
                S.publish(output / "result.json", dict(schema=schema,
                    status="FAIL", failure_code=code, cleanup="UNKNOWN",
                    signed_replay=replay, monetary_census={"status": "UNKNOWN"}, export_status="UNKNOWN"))
        except BaseException:
            pass
        print("NATIVE_FINALIZATION_REFUSED", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
