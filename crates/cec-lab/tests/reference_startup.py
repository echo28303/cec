#!/usr/bin/env python3
"""Fresh n=1 CEC positive smoke after default guarded initialization.

The caller performs bounded current-driver init WITHOUT the candidate flag.
This then exercises frozen current Run.start/verify/stop. The previously tested
NH ownership helper retains each Popen for cleanup, including record failures.
No key/history reset, checkpoint fabrication or native fallback is available.
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import signal
import sys
import time

ROOT = Path(__file__).resolve().parents[3]
os.environ["CEC_LAB_REPOSITORY"] = str(ROOT)
sys.dont_write_bytecode = True
DRIVER_SHA256 = "4b55462a253d83d660c7767a71303ed878db57ffbb69a952f5b09c11aaeee560"
OWNERSHIP_SHA256 = "fe154c72a155595d13bd7331ff58c5b95b442192cf74eb9f6ea37e95feeecd1c"
CANDIDATE_SHA256 = "401978c9eae149cd52ac4d6b41235198ae1a0844691798ba45f4d2a4158ee961"


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def original_identity_absent(record):
    if record["boot_id"] != Path("/proc/sys/kernel/random/boot_id").read_text().strip():
        return True
    try:
        fields = Path(f"/proc/{record['pid']}/stat").read_text().rsplit(")", 1)[1].split()
        return fields[19] != record["start_ticks"]
    except FileNotFoundError:
        return True


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", type=Path, required=True)
    parser.add_argument("--init-command", type=Path, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    allowed = sorted(os.sched_getaffinity(0))
    if len(allowed) < 2:
        raise ValueError("TWO_ALLOWED_LOGICAL_CPUS_REQUIRED")
    # Bound the whole descendant tree, including the verifier while services
    # remain live, to two logical CPUs. Each component also has one worker.
    os.sched_setaffinity(0, allowed[:2])
    path = args.run.resolve(strict=True)
    if not path.is_relative_to((ROOT / ".local").resolve()):
        raise ValueError("PRIVATE_RUN_REQUIRED")
    driver_path = path / "bin/cec-lab-driver.py"
    if driver_path.is_symlink() or digest(driver_path) != DRIVER_SHA256 or digest(ROOT / "scripts/cec-lab") != DRIVER_SHA256:
        raise ValueError("REVIEWED_CURRENT_DRIVER_REQUIRED")
    ownership_path = ROOT / "crates/cec-lab/tests/native_history_faults.py"
    if digest(ownership_path) != OWNERSHIP_SHA256:
        raise ValueError("REVIEWED_OWNERSHIP_HELPER_REQUIRED")
    lab = load("reference_startup_frozen_driver", driver_path)
    ownership = load("reference_startup_owned_processes", ownership_path)
    run = lab.Run(path)
    run.lab = lab
    require = lab.require
    require(run.manifest["mode"] == "cec" and len(run.manifest["validators"]) == 1
            and run.manifest.get("guarded_engine", {}).get("candidate_lock_sha256") == CANDIDATE_SHA256,
            "FRESH_GUARDED_N1_CEC_ONLY")
    require(all(run.manifest["resources"][key] == 1 for key in
                ["proof_workers", "engine_workers", "node_proof_threads", "verification_workers"]), "ONE_WORKER_PER_COMPONENT")
    require(not run.processes() and not (path / "LOCAL-APP-TEST.json").exists(), "NEVER_STARTED_LINEAGE_REQUIRED")
    init = lab.read_json(args.init_command.resolve(strict=True), 65536)
    require(init.get("state") == "TERMINAL" and init.get("exit_code") == 0 and not init.get("timed_out"), "SUCCESSFUL_BOUNDED_INIT_REQUIRED")
    argv = init["command"]
    require(argv[:3] == ["python3", "scripts/cec-lab", "init"] and "--engine-guard-candidate" not in argv
            and argv[argv.index("--run-dir")+1] == str(path), "ACTUAL_DEFAULT_INIT_COMMAND_REQUIRED")
    operator = run.manifest["validators"][0]
    initial = run.native_preflight(operator)
    require(initial["height"] == 0, "PRISTINE_NATIVE_HISTORY_REQUIRED")
    evidence = path / "evidence/reference-default-startup"
    lab.new_directory(evidence)
    result = {"schema":"cec-reference-default-native-smoke-v0", "status":"RUNNING", "run_id":run.manifest["run_id"],
              "manifest_sha256":run.manifest_hash, "driver_sha256":DRIVER_SHA256, "ownership_helper_sha256":OWNERSHIP_SHA256,
              "init_command_sha256":digest(args.init_command), "guarded_engine":run.manifest["guarded_engine"],
              "scope":"fresh n1 CEC default selection, real native checkpoint/full replay, preserved stopped history; no payment, cold backup or physical power loss",
              "checks":[], "error":None, "deferred_cleanup_signals":[]}
    result["cpu_affinity"] = sorted(os.sched_getaffinity(0))
    owned = ownership.OwnedProcesses(run)
    cleaning = False

    def stop_signal(number, _frame):
        if cleaning:
            result["deferred_cleanup_signals"].append(number)
            result["status"] = "FAIL"
            return
        raise lab.LabError("BOUNDED_SMOKE_INTERRUPTED")

    def retained_spawn(node, kind, records):
        # Keep the actual current start state machine/readiness and launch policy.
        # Only child-handle retention is supplied by the existing test utility.
        owned.records = records
        return owned.spawn(node, kind)[1]

    def check(name, condition):
        require(condition, name)
        result["checks"].append({"name":name,"status":"PASS"})

    for signum in [signal.SIGTERM, signal.SIGINT, signal.SIGALRM]:
        signal.signal(signum, stop_signal)
    signal.alarm(300)
    started = time.monotonic()
    run.spawn = retained_spawn
    try:
        status = run.start()
        check("DEFAULT_GUARDED_NATIVE_READY", status["ready"] and 1 <= status["nodes"][0]["health"]["height"] <= 16)
        result["initial_health"] = status["nodes"][0]["health"]
        check("EXACT_GUARDED_ENGINE_PROCESS", len(owned.records)==2 and all(run.check_process(r) for r in owned.records)
              and next(r for r in owned.records if r["kind"] == "engine")["argv"] == run.launch_arguments(operator,"engine")
              and next(r for r in owned.records if r["kind"] == "engine")["executable"] == run.binary("engine_guard"))
        verification = run.verify()
        check("ACTUAL_NATIVE_FULL_SIGNED_REPLAY", verification["status"] == "PASS" and 1 <= verification["height"] <= 16)
        result["verification"] = verification
        stopped = run.stop()
        check("CURRENT_DRIVER_STOP_RETAINS_HISTORY", stopped["status"] == "STOPPED" and stopped["history_preserved"])
        owned.cleanup()
        check("BOTH_CHILDREN_REAPED_WITH_ZERO_EXIT", len(owned.children)==2 and all(p.returncode == 0 for p,_ in owned.children))
        check("KERNEL_ORIGINAL_IDENTITIES_ABSENT", all(original_identity_absent(r) for r in owned.records))
        retained = run.native_preflight(operator)
        check("NONZERO_NATIVE_STATE_AND_PRIVATE_JOURNAL_RETAINED", retained["height"] >= verification["height"]
              and retained["private_journal"]["bytes"] > initial["private_journal"]["bytes"])
        result["retained_native_observation"] = retained
        check("FROZEN_MANIFEST_AND_BINARIES_UNCHANGED", lab.Run(path).manifest_hash == run.manifest_hash)
        result["status"] = "PASS"
    except BaseException as error:
        result["status"] = "FAIL"
        result["error"] = str(error) if isinstance(error, lab.LabError) else type(error).__name__
    finally:
        cleaning = True
        signal.alarm(0)
        try:
            owned.cleanup()
            require(all(original_identity_absent(r) for r in owned.records), "FINAL_ORIGINAL_IDENTITY_REMAINS")
        except BaseException as error:
            result["status"] = "FAIL"
            result["cleanup_error"] = type(error).__name__
        result["processes"] = owned.records
        result["duration_seconds"] = time.monotonic()-started
        result["active_owned_processes"] = sum(not original_identity_absent(r) for r in owned.records)
        lab.write_new(evidence / "result.json", lab.encoded(result))
    print(json.dumps({"status":result["status"], "run_id":result["run_id"], "checks":len(result["checks"]),
                      "evidence":str(evidence / "result.json"), "active_owned_processes":result["active_owned_processes"]},sort_keys=True))
    return 0 if result["status"] == "PASS" else 1


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as error:
        print(json.dumps({"status":"FAIL", "error":type(error).__name__, "stage":"preflight"}), file=sys.stderr)
        raise SystemExit(1)
