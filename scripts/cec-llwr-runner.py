#!/usr/bin/env python3
"""Maintained successor of the LLWR owner-local native-watchdog-v1 runner.

Two fixed phases: workload, then final replay/accounting/report handling. Plans
pin their commands and the existing owned supervisor. This runner supplies no
native-budget authority, initializes no state, and never resumes an old run.
Historical v1 plans/receipts remain evidence; new execution requires a v2 plan.
Success requires the outer owner's observed exit zero AND the complete receipt.
The receipt keeps exit confirmation pending; publication cannot observe its own
future process exit, and an abrupt death must not leave an authoritative PASS.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import math
import os
from pathlib import Path
import re
import signal
import stat
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
SUPERVISOR = ROOT / "scripts/cec-llwr-owned-supervisor.py"
FINALIZER = ROOT / "scripts/cec-llwr-native-finalizer.py"
SCHEMA = "cec-llwr-native-watchdog-plan-v2"
OBSERVATION_SCHEMA = "cec-llwr-native-watchdog-plan-v3"
TIMING_POLICY = "completion-observation-v1"
MAX_JSON = 4 * 1024 * 1024


class Refused(RuntimeError):
    pass


def need(ok, code):
    if not ok:
        raise Refused(code)


def supervisor():
    spec = importlib.util.spec_from_file_location("llwr_owned_supervisor", SUPERVISOR)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


def private(path, directory=False):
    path = Path(path)
    info = path.lstat()
    need(path.is_absolute() and path.resolve(strict=True) == path
         and info.st_uid == os.getuid() and info.st_mode & 0o077 == 0
         and (stat.S_ISDIR(info.st_mode) if directory else
              stat.S_ISREG(info.st_mode) and info.st_nlink == 1), "PRIVATE_PATH")
    return path


def local_path(value):
    need(type(value) is str, "PATH_SHAPE")
    path = Path(value)
    need(path.is_absolute() and path.is_relative_to(ROOT / ".local")
         and ".." not in path.parts and path.resolve(strict=False) == path,
         "CANONICAL_LOCAL_PATH")
    return path


def pin(S, row):
    need(type(row) is dict and set(row) == {"path", "sha256"}
         and type(row["path"]) is str and type(row["sha256"]) is str
         and re.fullmatch(r"[0-9a-f]{64}", row["sha256"]), "PIN_SCHEMA")
    path = Path(row["path"])
    if ((path == Path(sys.executable).resolve() and path.parent == Path("/usr/bin"))
            or path == Path("/usr/bin/unshare")):
        # Distribution Python and unshare are root-owned, unlike CEC objects.
        # Verify that explicit system role in place; never copy the binary to
        # evade the immutable store's owner requirement.
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        with os.fdopen(fd, "rb") as stream:
            before = os.fstat(stream.fileno())
            need(stat.S_ISREG(before.st_mode) and before.st_uid == 0
                 and before.st_mode & 0o022 == 0 and before.st_mode & 0o111 != 0
                 and before.st_size <= 1024 ** 3,
                 "SYSTEM_INTERPRETER_METADATA")
            data = stream.read(before.st_size + 1)
            need(len(data) == before.st_size and S.signature(before)
                 == S.signature(os.fstat(stream.fileno())) == S.signature(path.stat()),
                 "SYSTEM_INTERPRETER_CHANGED")
        need(hashlib.sha256(data).hexdigest() == row["sha256"], "SYSTEM_INTERPRETER_PIN")
    else:
        S.observe(path, row["sha256"], bound=1024 ** 3)
    return path


def document(S, path):
    private(path)
    return S.read_json(Path(path), mode=0o600)[0]


def load_finalizer():
    spec = importlib.util.spec_from_file_location("llwr_native_finalizer", FINALIZER)
    adapter = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(adapter)
    return adapter


def observation_plan(value):
    need(type(value) is dict, "PLAN_SCHEMA_REQUIRES_PROSPECTIVE_V2")
    selected = value.get("schema") == OBSERVATION_SCHEMA
    need(not selected or value.get("timing_policy") == TIMING_POLICY
         and (value.get("attempt_kind") == "fresh_initialization" or
              value.get("attempt_kind") == "retained_continuation" and value.get("retained_mode") in
              ("M4_RELEASE_ONLY_V1", "M4_ACTION1_OBSERVATION_ONLY_V1", "M4_ACTION1_ORIGINAL_DELIVERY_V1", "M4_COMPLETED1_REMAINING99_V1")), "WATCHDOG_OBSERVATION_SCOPE")
    return selected


def deadline_ceiling(value):
    # Preliminary parsing is bounded; full validation authenticates the scenario
    # and exact duration dictionary before any workload can start.
    return 46334 if observation_plan(value) else 43200


def retained_action_mode(scenario):
    return {"complete_prior1_release_remaining99":"M4_COMPLETED1_REMAINING99_V1",
            "observe_prior_action1":"M4_ACTION1_OBSERVATION_ONLY_V1",
            "deliver_prior_action1":"M4_ACTION1_ORIGINAL_DELIVERY_V1"}.get(
                scenario.get("execution_phase"), "M4_RELEASE_ONLY_V1")


def validate(plan, S, *, executing=False):
    """Metadata, role, command and compatibility checks; no process launch."""
    value = document(S, plan)
    required = {"schema", "id", "attempt_kind", "run_directory", "run_id",
                "argv", "finalization_argv", "whole_seconds", "workload_seconds",
                "finalization_seconds", "cleanup_seconds", "publication_seconds",
                "max_log_bytes", "output_directory", "required_result",
                "helper_pins", "pins", "artifact_roles", "configuration",
                "command_schema"}
    observing = observation_plan(value)
    if observing:
        required.add("timing_policy")
        if value.get("attempt_kind") == "retained_continuation":
            required.add("retained_mode")
    need(type(value) is dict and set(value) == required and value["schema"] in (SCHEMA, OBSERVATION_SCHEMA),
         "PLAN_SCHEMA_REQUIRES_PROSPECTIVE_V2")
    need(type(value["id"]) is str and re.fullmatch(r"[A-Za-z0-9-]{1,96}", value["id"])
         and value["attempt_kind"] in ("component_fixture", "fresh_initialization",
                                      "retained_continuation", "execution"), "ATTEMPT_SCOPE")
    for name in ("whole_seconds", "workload_seconds", "finalization_seconds",
                 "cleanup_seconds", "publication_seconds"):
        seconds = value[name]
        need(type(seconds) in (int, float) and 0 < seconds <= deadline_ceiling(value), "DEADLINE_SCHEMA")
    # Reserve cleanup for BOTH commands, plus final validation/publication. A
    # workload timeout does not consume the final replay/accounting allowance.
    need(value["cleanup_seconds"] > value["publication_seconds"]
         and value["workload_seconds"] + value["finalization_seconds"]
         + 2 * value["cleanup_seconds"] + value["publication_seconds"]
         <= value["whole_seconds"], "PHASE_RESERVES")
    need(type(value["max_log_bytes"]) is int
         and 1024 <= value["max_log_bytes"] <= 64 * 1024 ** 2, "LOG_BOUND")
    output = private(local_path(value["output_directory"]), True)
    need(not any(output.iterdir()), "FRESH_OUTPUT_REQUIRED")
    result = value["required_result"]
    need(type(result) is dict and set(result) == {"path", "schema", "status"}, "RESULT_CONTRACT")
    result_path = local_path(result["path"])
    need(result_path == output / "consumer/result.json" and not result_path.exists()
         and not result_path.is_symlink(), "RESULT_OUTPUT_PATH")
    pairs = {"cec-llwr-process-fixture-result-v1": "PASS",
             "cec-llwr-complete-native-result-v1": "PASS",
             "cec-llwr-b1-runtime-recovery-result-v1": "CANDIDATE_RUNTIME_RECOVERY_OBSERVED",
             "cec-llwr-runtime-healthy-result-v1": "PASS"}
    need(result.get("schema") in pairs and result.get("status") == pairs[result["schema"]],
         "RESULT_SCHEMA_STATUS")
    need(type(value["helper_pins"]) is dict
         and set(value["helper_pins"]) == {"owned_supervisor"}
         and pin(S, value["helper_pins"]["owned_supervisor"]) == SUPERVISOR,
         "SUPERVISOR_ROLE")
    need(type(value["pins"]) is list and 1 <= len(value["pins"]) <= 1024,
         "PIN_COUNT")
    paths = [pin(S, row) for row in value["pins"]]
    need(len(paths) == len(set(paths)), "UNIQUE_PINS")
    rows = value["artifact_roles"]
    need(type(rows) is dict and set(rows) == {"interpreter", "workload", "finalizer"},
         "ARTIFACT_ROLES")
    roles = {name: pin(S, row) for name, row in rows.items()}
    need(all(path in paths for path in roles.values())
         and roles["workload"] != roles["finalizer"], "ARTIFACT_ROLE_BINDING")
    need(os.access(roles["interpreter"], os.X_OK), "INTERPRETER_ROLE_EXECUTABLE")
    config = pin(S, value["configuration"])
    need(config in paths, "CONFIGURATION_PIN_REQUIRED")
    for key, role in (("argv", "workload"), ("finalization_argv", "finalizer")):
        argv = value[key]
        need(type(argv) is list and 1 <= len(argv) <= 128
             and all(type(x) is str and 0 < len(x) <= 4096 and "\0" not in x for x in argv)
             and sum(map(len, argv)) <= 65536, "COMMAND_BOUND")
        if value["attempt_kind"] == "component_fixture" or role == "finalizer":
            need(len(argv) >= 4 and argv[:3] == [str(roles["interpreter"]), "-B", str(roles[role])],
                 "COMMAND_ARTIFACT_ROLE")
    if value["attempt_kind"] == "component_fixture":
        need(not observing, "WATCHDOG_OBSERVATION_SCOPE")
        need(value["run_directory"] is None and value["run_id"] is None
             and result["schema"] == "cec-llwr-process-fixture-result-v1"
             and value["command_schema"] == "cec-llwr-process-fixture-command-v1",
             "COMPONENT_SCOPE")
        configuration = document(S, config)
        need(type(configuration) is dict
             and configuration.get("schema") in ("cec-llwr-process-fixture-config-v1",
                    "cec-llwr-finalizer-process-fixture-config-v1")
             and configuration.get("profile") == "CEC-IRONWOOD-V3"
             and configuration.get("validators") == 0
             and configuration.get("output_directory") == str(output / "consumer")
             and configuration.get("context") == value["id"], "CONFIGURATION_COMPATIBILITY")
        if configuration["schema"] == "cec-llwr-finalizer-process-fixture-config-v1":
            need(roles["finalizer"] == FINALIZER, "FIXTURE_FINALIZER_ROLE")
            for row in configuration["fixture_pins"]:
                need(row in value["pins"], "FIXTURE_REPLAY_PIN_REQUIRED")
                pin(S, row)
        for key, command in (("argv", "workload"), ("finalization_argv", "finalize")):
            need(value[key][3:] == [command, "--config", str(config),
                                    "--output-dir", str(output / "consumer")],
                 "COMMAND_SCHEMA")
    else:
        need(value["command_schema"] == "cec-llwr-complete-native-command-v1",
             "NATIVE_SPLIT_RECIPE_NOT_QUALIFIED")
        need(result["schema"] == "cec-llwr-complete-native-result-v1", "NATIVE_FINALIZER_ROLE")
        adapter = load_finalizer()
        configuration = adapter.configuration(config, S)
        need(roles["finalizer"] == Path(configuration["immutable_roles"]["finalizer"]["path"])
             and rows["finalizer"]["sha256"] == S.observe(FINALIZER)[0], "NATIVE_FINALIZER_ROLE")
        need(rows["workload"] == configuration["controller"], "NATIVE_WORKLOAD_ROLE")
        need(value["run_directory"] == configuration["run_directory"]
             and value["run_id"] == configuration["run_id"]
             and value["id"] == configuration["context"], "NATIVE_RUN_BINDING")
        need(value["argv"] == adapter.workload_argv(configuration, roles["interpreter"])
             and value["finalization_argv"] == [str(roles["interpreter"]), "-B", str(roles["finalizer"]),
                 "finalize", "--config", str(config), "--output-dir", str(output / "consumer")],
             "NATIVE_COMMAND_SCHEMA")
        required_pins = adapter.configuration_pins(configuration)
        need(all(row in value["pins"] for row in required_pins), "NATIVE_CLOSURE_PINS")
        # Self-namespacing controllers also launch this exact system executable.
        # It remains a verified role even when there is no outer namespace argv.
        need(Path("/usr/bin/unshare") in paths, "NATIVE_NAMESPACE_EXECUTABLE_PIN")
        need(value["finalization_seconds"] >= configuration["replay_seconds"],
             "NATIVE_REPLAY_RESERVE")
        scenario = document(S,Path(configuration["scenario"]["path"]))
        retained = scenario.get("schema") == "cec-llwr-retained-m4-controller-plan-v1"
        need((value["attempt_kind"] == "retained_continuation" and scenario.get("attempt_kind") == "retained_continuation"
              and scenario.get("network_attempt_id") == "B1-N9-11" and value.get("retained_mode") ==
              retained_action_mode(scenario)) if retained else
             not observing or value["attempt_kind"] == "fresh_initialization", "WATCHDOG_RETAINED_STAGE_SCOPE")
        duration = adapter.observation_contract(configuration, S)
        need(observing == (duration is not None), "WATCHDOG_TIMING_POLICY_BINDING")
        if observing:
            need(configuration["recipe"] == "healthy_b1" and configuration.get("timing_policy") == value["timing_policy"], "WATCHDOG_OBSERVATION_SCOPE")
            need(configuration["replay_seconds"] == duration["finalization_seconds"], "WATCHDOG_OBSERVATION_DURATIONS")
            for field, key in (("whole_seconds", "runner_seconds"), ("workload_seconds", "workload_seconds"),
                               ("finalization_seconds", "finalization_seconds"), ("cleanup_seconds", "cleanup_seconds"),
                               ("publication_seconds", "publication_seconds")):
                need(type(value[field]) is int and value[field] == duration[key], "WATCHDOG_OBSERVATION_DURATIONS")
    return value


def result_contract(S, value):
    """Check final evidence, never infer success from a child exit or exporter."""
    required = value["required_result"]
    try:
        result = document(S, required["path"])
    except FileNotFoundError:
        raise Refused("FINAL_RESULT_MISSING") from None
    except (ValueError, S.Refused):
        raise Refused("FINAL_RESULT_MALFORMED") from None
    need(type(result) is dict and result.get("schema") == required["schema"]
         and result.get("status") == required["status"], "FINAL_RESULT_REQUIRED")
    need(result.get("cleanup") == "STOPPED_REAPED", "CONSUMER_CLEANUP_REQUIRED")
    replay = result.get("signed_replay")
    census = result.get("monetary_census")
    need(type(replay) is dict and replay.get("status") == "PASS", "FINAL_REPLAY_REQUIRED")
    need(type(census) is dict and census.get("status") == "PASS", "FINAL_ACCOUNTING_REQUIRED")
    if value["attempt_kind"] == "component_fixture":
        need(result.get("context") == value["id"] and replay.get("kind") == "PROCESS_FIXTURE"
             and replay.get("validators") == 0, "RESULT_CONTEXT")
        names = ("planned", "complete", "failed", "unknown", "undispatched")
        need(all(type(census.get(k)) is int and census[k] >= 0 for k in names)
             and census["planned"] == sum(census[k] for k in names[1:]), "ACCOUNTING_PARTITION")
        need(result.get("workload_status") == "PASS" and census["failed"] == 0
             and census["unknown"] == 0 and census["undispatched"] == 0,
             "CONTRADICTORY_SUCCESS")
        need(result.get("export_status") == "PASS", "EXPORT_REQUIRED")
    else:
        configuration = document(S, Path(value["configuration"]["path"]))
        need(result.get("context") == value["id"] and result.get("run_id") == value["run_id"]
             and replay.get("kind") == "ACTUAL_SIGNED_OFFLINE"
             and type(replay.get("validators")) is int
             and replay["validators"] == configuration["expected_validators"]
             and result.get("recipe") == configuration["recipe"]
             and replay.get("before_after_equal") is True
             and replay.get("final_capture_present") is True
             and type(replay.get("capture_roles")) is list and "final" in replay["capture_roles"]
             and type(replay.get("height")) is int and 1 <= replay["height"] <= 4096,
             "NATIVE_RESULT_CONTEXT")
        scenario = document(S,Path(configuration["scenario"]["path"]))
        retained = configuration["recipe"] == "healthy_b1" and scenario.get("schema") == "cec-llwr-retained-m4-controller-plan-v1"
        need(result.get("export_status") == "PASS"
             and result.get("controller_status") == ("PARTIAL" if retained else "PASS")
             and result.get("cleanup_errors") == []
             and result.get("source_closure") == "MATCH", "NATIVE_FINAL_EVIDENCE")
        need(type(result.get("native_result_sha256")) is str
             and re.fullmatch(r"[0-9a-f]{64}", result["native_result_sha256"]),
             "NATIVE_RESULT_BINDING")
        recipe = result["recipe"]
        if recipe == "two_payment_pilot":
            need(census.get("planned") == census.get("complete") == census.get("pilot_effects") == 2
                 and census.get("pilot_fees_atomic") == "2"
                 and census.get("unexplained_new_effects") == census.get("unknown") == 0
                 and census.get("retained_signed_prefix") is True
                 and census.get("successor_consumes_actual_P1_output") is True
                 and census.get("final_receiver_spendability") is True, "NATIVE_PILOT_ACCOUNTING")
        elif recipe == "healthy_b1":
            if retained:
                need(observation_plan(value) and value.get("attempt_kind") == "retained_continuation"
                     and value.get("retained_mode") ==
                     retained_action_mode(scenario), "NATIVE_RETAINED_RUNNER_SCOPE")
                adapter = load_finalizer()
                configuration = adapter.configuration(Path(value["configuration"]["path"]),S)
                need(adapter.observation_contract(configuration,S) is not None
                     and result.get("timing_policy") == value.get("timing_policy") == configuration["timing_policy"],
                     "NATIVE_RETAINED_TIMING_BINDING")
                if scenario.get("execution_phase") in ("observe_prior_action1", "deliver_prior_action1"):
                    module = adapter.load(ROOT / "scripts/cec-llwr-benchmark-candidate.py", "llwr_m4_b_runner_contract")
                    module.observation_module().result_contract(result,scenario)
                else:
                    retained_m4_result_contract(result,scenario)
                    if scenario.get("execution_phase") == "complete_prior1_release_remaining99":
                        module = adapter.load(ROOT / "scripts/cec-llwr-benchmark-candidate.py", "llwr_m4_c_runner_contract")
                        module.completion_module().result_contract(module,result,scenario)
            elif observation_plan(value):
                adapter = load_finalizer()
                configuration = adapter.configuration(Path(value["configuration"]["path"]), S)
                need(adapter.observation_contract(configuration, S) is not None
                     and result.get("timing_policy") == value["timing_policy"] == configuration["timing_policy"]
                     and result.get("target_status") in ("PASS", "FAIL")
                     and result.get("completion_status") == result.get("execution_status") == "COMPLETE",
                     "NATIVE_OBSERVATION_RESULT_BINDING")
                need(census.get("unique_effects") == census.get("expected_full_effects") == 1203
                     and census.get("planned_partitions") == census.get("partitions") == dict(measured=1122, warmup=6, readiness=10, release_control=65)
                     and census.get("known_producer_ids") == 1203
                     and census.get("unknown_monetary_outcomes") == 0, "NATIVE_ACCOUNTING_POPULATION")
                m5 = result.get("healthy_m5_independent_verification", {})
                need(m5.get("status") == "PASS" and m5.get("payments") == 16
                     and m5.get("dependent_edges") == 14, "NATIVE_M5_INDEPENDENT_VERIFICATION")
            else:
                need(result.get("timing_policy") is None and configuration.get("timing_policy") is None, "WATCHDOG_TIMING_POLICY_BINDING")
                need(census.get("unique_effects") == census.get("expected_full_effects") == 1129
                     and census.get("planned_partitions") == dict(measured=1122, warmup=5, pilot=2)
                     and census.get("unknown_monetary_outcomes") == 0, "NATIVE_ACCOUNTING_POPULATION")
        elif recipe == "recovery_b1":
            need(census.get("actual_unique_monetary_effects") == 2 and census.get("fees_atomic") == "2"
                 and census.get("four_signed_replays") is True, "NATIVE_ACCOUNTING_POPULATION")
        elif recipe == "t13_additional":
            need(census.get("planned_episodes") == census.get("completed_episodes") == 3
                 and census.get("monetary_effects") == 9 and census.get("fees_atomic") == "9"
                 and census.get("forbidden_effects") == 0, "NATIVE_ACCOUNTING_POPULATION")
        elif recipe == "submit_loss":
            need(census.get("new_effects") == 2 and census.get("new_fees_atomic") == "2"
                 and census.get("recovery_children") == 0
                 and census.get("retained_signed_prefix") is True, "NATIVE_ACCOUNTING_POPULATION")
        elif recipe == "child_submit_loss":
            need(census.get("new_effects") == 2 and census.get("new_fees_atomic") == "2"
                 and census.get("child_unique_effects") == 1
                 and census.get("original_held_not_committed") is True
                 and census.get("retained_signed_prefix") is True, "NATIVE_ACCOUNTING_POPULATION")
        else:
            raise Refused("NATIVE_RESULT_RECIPE")
    return result


def retained_m4_result_contract(result,scenario):
    need(scenario.get("schema") == "cec-llwr-retained-m4-controller-plan-v1"
         and scenario.get("attempt_kind") == "retained_continuation"
         and result.get("scope") == "RETAINED_M4_STAGE100_ONLY"
         and result.get("retained_stage_status") == "PASS" and result.get("controller_status") == "PARTIAL"
         and result.get("original_status") == "FAIL" and result.get("full_m4_status") == "INCOMPLETE"
         and result.get("completion_status") == "INCOMPLETE" and result.get("execution_status") == "COMPLETE"
         and result.get("stage_payment_count") == 100 and result.get("out_of_stage_payments") == 900
         and result.get("owner_decision_required") is True and result.get("automatic_continuation_allowed") is False,
         "NATIVE_RETAINED_STAGE100_SCOPE")
    census = result.get("monetary_census",{})
    need(census.get("unique_effects") == census.get("expected_stage_effects") == 303
         and census.get("expected_full_effects") == 1203 and census.get("prior_effects") == 203
         and census.get("new_m4_effects") == 100 and census.get("known_producer_ids") == 1203
         and census.get("partitions") == dict(measured=222,warmup=6,readiness=10,release_control=65)
         and census.get("planned_partitions") == dict(measured=1122,warmup=6,readiness=10,release_control=65)
         and census.get("unknown_monetary_outcomes") == 0
         and census.get("issued_atomic") == "120089" and census.get("burned_atomic") == "303"
         and census.get("conserved_unburned_atomic") == "119786", "NATIVE_RETAINED_STAGE100_CENSUS")
    prefix = result.get("authenticated_retained_prefix",{})
    need(prefix.get("status") == "PASS" and prefix.get("validators") == 9
         and prefix.get("retained_height") == 509 and type(prefix.get("final_height")) is int
         and prefix["final_height"] >= 509 and prefix.get("compared_heights") == 4581
         and prefix.get("compared_files") == 9162
         and prefix.get("contract") == "INDEPENDENT_AUTHENTICATION_COMMON_PREFIX", "NATIVE_RETAINED_PREFIX_REQUIRED")
    m5 = result.get("healthy_m5_independent_verification",{})
    need(m5.get("status") == "PASS" and m5.get("payments") == 16 and m5.get("dependent_edges") == 14,
         "NATIVE_M5_INDEPENDENT_VERIFICATION")


def summary(result):
    # Logs retain original child bytes privately. Receipts contain fixed error
    # classes and observed counts, without unrestricted output or exceptions.
    return {key: result.get(key) for key in
            ("failure", "primary_failure", "cleanup_failure", "finalization_failure",
             "finalization_errors", "exit_code", "elapsed_seconds", "cleanup",
             "resources_closed", "whole_deadline_monotonic", "cleanup_deadline_monotonic",
             "publication_deadline_monotonic")}


def observed_dimensions(value, observed):
    if value.get("retained_mode") in ("M4_ACTION1_OBSERVATION_ONLY_V1", "M4_ACTION1_ORIGINAL_DELIVERY_V1"):
        return dict(disposition=observed["disposition"],
                    action1_payment_completion=observed["action1"]["payment_completion"],
                    action1_recipient_spendability=observed["action1"]["recipient_spendability"])
    return {key:observed[key] for key in ("target_status", "completion_status", "execution_status")}


def execute(plan, absolute_deadline=None):
    S = supervisor()
    started = time.monotonic()
    if absolute_deadline is not None:
        need(type(absolute_deadline) in (int,float) and math.isfinite(absolute_deadline)
             and absolute_deadline > started, "RUNNER_ABSOLUTE_DEADLINE")
    # A short preflight bound is included in the overall cap. The initial read
    # is bounded and does not run native commands or inspect private history.
    need(signal.getitimer(signal.ITIMER_REAL) == (0.0, 0.0), "TIMER_NOT_FRESH")
    saved = {sig: signal.getsignal(sig) for sig in (signal.SIGALRM, signal.SIGTERM, signal.SIGINT)}
    phase = "PREFLIGHT_TIMEOUT"
    def interrupted(sig, _frame):
        raise S.DeadlineExpired(phase if sig == signal.SIGALRM else "CONTROLLER_INTERRUPTED")
    for sig in saved:
        signal.signal(sig, interrupted)
    output = None
    receipt = {"schema": "cec-llwr-native-watchdog-receipt-v2", "status": "FAIL",
               "failure_code": None, "primary_failure": None, "finalization_errors": [],
               "required_result": "NOT_OBSERVED", "phases": {},
               "budget_authority": "ROOT_LEDGER_ONLY", "native_started": False,
               "owned_remaining": None, "census_complete": False}
    overall_end = min(started + 30, absolute_deadline) if absolute_deadline is not None else started + 30
    terminal_end = overall_end
    try:
        signal.setitimer(signal.ITIMER_REAL, max(.001, overall_end-time.monotonic()))
        # Establish a safe fresh receipt directory before validating the rest,
        # so deterministic configuration failures remain recorded too.
        preliminary = document(S, plan)
        fresh_output = private(local_path(preliminary["output_directory"]), True)
        need(not any(fresh_output.iterdir()), "FRESH_OUTPUT_REQUIRED")
        output = fresh_output
        if type(preliminary.get("whole_seconds")) in (int, float):
            need(0 < preliminary["whole_seconds"] <= deadline_ceiling(preliminary), "DEADLINE_SCHEMA")
            overall_end = started + preliminary["whole_seconds"]
            if absolute_deadline is not None:
                overall_end = min(overall_end, absolute_deadline)
            terminal_end = overall_end
            signal.setitimer(signal.ITIMER_REAL, max(.001, min(30, overall_end - time.monotonic())))
        value = validate(plan, S, executing=True)
        receipt.update(id=value["id"], attempt_kind=value["attempt_kind"],
                       plan_sha256=S.observe(Path(plan))[0],
                       supervisor_sha256=S.observe(SUPERVISOR)[0],
                       runner_sha256=S.observe(Path(__file__))[0],
                       overall_deadline_monotonic=overall_end)
        if observation_plan(value):
            receipt["timing_policy"] = value["timing_policy"]
            receipt["completion_observation_durations"] = load_finalizer().observation_contract(
                load_finalizer().configuration(Path(value["configuration"]["path"]), S), S)
        S.publish(output / "launch.json", dict(receipt, status="LAUNCH_RECORDED"))
        signal.setitimer(signal.ITIMER_REAL, 0)
        env = {k: v for k, v in os.environ.items() if k in
               {"PATH", "HOME", "USER", "LOGNAME", "LANG", "LC_ALL", "TMPDIR"}}
        env.update(CEC_LAB_REPOSITORY=str(ROOT), CEC_ARTIFACT_STORE=str(ROOT / ".local/artifact-store"))
        for name, command, seconds in (("workload", value["argv"], value["workload_seconds"]),
                                      ("finalization", value["finalization_argv"], value["finalization_seconds"])):
            phase = name.upper() + "_TIMEOUT"
            if name == "workload" and value["attempt_kind"] != "component_fixture":
                receipt.update(native_controller_invoked=True, native_started=None)
            # Workload receives no access to the finalization reserve. Failed
            # workload cleanup may proceed to final accounting only if all owned
            # children are known reaped and resources really closed.
            reserve = value["publication_seconds"] + value["cleanup_seconds"]
            if name == "workload":
                reserve += value["finalization_seconds"] + value["cleanup_seconds"]
            run_end = min(time.monotonic() + seconds, overall_end - reserve)
            phase_final_end = run_end + value["cleanup_seconds"]
            need(run_end > time.monotonic(), "PHASE_RESERVE_EXHAUSTED")
            signal.setitimer(signal.ITIMER_REAL, max(.001, run_end - time.monotonic()))
            S.check_deadline(run_end, phase)
            phase_out = output / name
            phase_out.mkdir(mode=0o700)
            S.check_deadline(run_end, phase)
            signal.setitimer(signal.ITIMER_REAL, 0)
            result = S.supervise(command, env, ROOT, phase_out, seconds,
                                 value["cleanup_seconds"], limit=value["max_log_bytes"],
                                 publication_seconds=value["publication_seconds"],
                                 whole_deadline=run_end, final_deadline=phase_final_end)
            terminal_end = min(overall_end, result["publication_deadline_monotonic"])
            receipt["phases"][name] = summary(result)
            if result["failure"] or result["exit_code"] != 0:
                code = result["failure"] or name.upper() + "_EXIT_FAILED"
                if receipt["primary_failure"] is None:
                    receipt["primary_failure"] = code
            cleanup = result["cleanup"] or {}
            receipt["owned_remaining"] = cleanup.get("remaining_owned")
            receipt["census_complete"] = cleanup.get("census_complete", False)
            need(cleanup.get("remaining_owned") == 0 and cleanup.get("census_complete") is True
                 and result["resources_closed"] is True, "PHASE_CLEANUP_UNKNOWN")
            need(result.get("finalization_failure") is None, "PHASE_FINALIZATION_FAILED")
            phase = "REPORT_PUBLICATION_TIMEOUT"
            phase_publication_end = min(overall_end, result["publication_deadline_monotonic"])
            terminal_end = phase_publication_end
            signal.setitimer(signal.ITIMER_REAL, max(.001, phase_publication_end - time.monotonic()))
            S.check_deadline(phase_publication_end, phase)
            S.publish(output / (name + "-complete.json"), dict(receipt, status="PENDING_FINAL_EVIDENCE"))
            S.check_deadline(phase_publication_end, phase)
            signal.setitimer(signal.ITIMER_REAL, 0)
            if name == "workload":
                terminal_end = overall_end
        phase = "FINAL_EVIDENCE_TIMEOUT"
        signal.setitimer(signal.ITIMER_REAL, max(.001, terminal_end - time.monotonic()))
        S.check_deadline(terminal_end, phase)
        observed = result_contract(S, value)
        receipt["required_result"] = "POSITIVE_OBSERVED"
        receipt["required_result_sha256"] = S.observe(Path(value["required_result"]["path"]))[0]
        receipt["observed_result_status"] = observed["status"]
        if observation_plan(value):
            receipt.update(observed_dimensions(value,observed))
        if value["attempt_kind"] != "component_fixture":
            receipt["native_started"] = True
        for row in [*value["pins"], *value["helper_pins"].values()]:
            pin(S, row)
        need(S.observe(Path(plan))[0] == receipt["plan_sha256"], "PLAN_CHANGED")
        receipt["post_pins"] = "MATCH"
        need(receipt["primary_failure"] is None, receipt["primary_failure"] or "WORKLOAD_FAILED")
        receipt["status"] = "PASS"
    except BaseException as error:
        code = str(error) if isinstance(error, (Refused, S.Refused, S.DeadlineExpired)) else "RUNNER_EXECUTION_FAILED"
        if not re.fullmatch(r"[A-Z0-9_]{1,80}", code):
            code = "RUNNER_EXECUTION_FAILED"
        receipt["failure_code"] = code
        if receipt["primary_failure"] is None:
            receipt["primary_failure"] = code
        elif code != receipt["primary_failure"] and code not in receipt["finalization_errors"]:
            receipt["finalization_errors"].append(code)
        receipt["status"] = "FAIL"
    finally:
        phase = "REPORT_PUBLICATION_TIMEOUT"
        for sig in (signal.SIGTERM, signal.SIGINT):
            signal.signal(sig, signal.SIG_IGN)
        try:
            S.check_deadline(terminal_end, phase)
            signal.setitimer(signal.ITIMER_REAL, max(.001, terminal_end - time.monotonic()))
            if output is not None:
                receipt["elapsed_seconds"] = time.monotonic() - started
                published = dict(receipt)
                if receipt["status"] == "PASS":
                    published.update(status="PENDING_EXIT_CONFIRMATION",
                                     observed_evidence_status="PASS", runner_exit_observed=None)
                S.publish(output / "receipt.json", published)
                S.check_deadline(terminal_end, phase)
        except BaseException:
            # A missing/partial final receipt is UNKNOWN. Never begin unbounded
            # fsync/output after expiry, and never modify original consumer data.
            receipt["status"] = "FAIL"
            receipt["finalization_errors"].append("REPORT_PUBLICATION_UNKNOWN")
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
            for sig, handler in saved.items():
                signal.signal(sig, handler)
    return 0 if receipt["status"] == "PASS" else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("preflight", "execute"))
    parser.add_argument("--plan", required=True, type=Path)
    parser.add_argument("--absolute-deadline",type=float)
    args = parser.parse_args()
    try:
        if args.command == "execute":
            return execute(args.plan,args.absolute_deadline)
        validate(args.plan, supervisor())
        print("PREFLIGHT_PASS_NATIVE_NOT_STARTED")
        return 0
    except BaseException:
        print("RUNNER_PREFLIGHT_OR_RESULT_REFUSED", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
