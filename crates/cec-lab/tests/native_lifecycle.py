#!/usr/bin/env python3
"""Bounded n=1 real-process lifecycle test using a run's frozen driver.

No key changes, reinitialization, copied state, or native signing fallback.
SIGKILL models process loss only; it does not establish power-loss durability.
"""
import argparse
import importlib.util
import os
from pathlib import Path
import signal
import time
import uuid

ROOT = Path(__file__).resolve().parents[3]
os.environ["CEC_LAB_REPOSITORY"] = str(ROOT)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", type=Path, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    path = args.run.resolve(strict=True)
    spec = importlib.util.spec_from_file_location("frozen_cec_lab_lifecycle", path / "bin/cec-lab-driver.py")
    lab = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(lab)
    run = lab.Run(path)
    lab.require(len(run.manifest["validators"]) == 1, "SINGLE_VALIDATOR_LIFECYCLE_ONLY")
    operator = run.manifest["validators"][0]
    evidence = path / "evidence" / ("lifecycle-" + uuid.uuid4().hex)
    lab.new_directory(evidence)
    result = {"schema": "cec-lab-native-lifecycle-v0", "status": "RUNNING", "run_id": run.manifest["run_id"],
              "manifest_sha256": run.manifest_hash, "mode": run.manifest["mode"], "checks": [],
              "scope": "n=1 signed empty-history replay, normal restart and SIGKILL process loss; no power-loss or payment-flow claim"}
    guarded = run.manifest.get("guarded_engine") is not None
    if guarded:
        result["guarded_engine"] = run.manifest["guarded_engine"]
        result["guard_scope"] = ("retained private journal and guarded process identity across this lifecycle; "
                                 "signing-boundary crash cases are separate component evidence")
        result["incomplete_intent_policy"] = ("an incomplete private intent refuses restart; this lifecycle retains "
                                               "that failure and never repairs, resets or substitutes a signer")

    def checked(name, condition):
        lab.require(condition, name)
        result["checks"].append({"name": name, "status": "PASS"})

    def advanced_checkpoint(name, previous_height):
        deadline = time.monotonic() + 120
        while time.monotonic() < deadline:
            status = run.status()
            if status["ready"]:
                height = status["nodes"][0]["health"]["height"]
                if height > previous_height:
                    checked(name, True)
                    return height
            time.sleep(0.25)
        lab.require(False, name)

    started = time.monotonic()
    try:
        checked("INITIAL_NETWORK_READY", run.status()["ready"])
        result["initial_verify"] = run.verify()
        checked("INITIAL_SIGNED_REPLAY", result["initial_verify"]["status"] == "PASS")
        run.stop()
        stopped = run.native_state(operator)
        checked("NONZERO_NATIVE_SIGNING_STATE_RETAINED", stopped["height"] > 0)
        if guarded:
            checked("PRIVATE_SIGNING_JOURNAL_RETAINED", stopped["private_journal"]["bytes"] > 0)
        checked("NORMAL_RESTART_READY", run.start()["ready"])
        normal = run.latest(run.processes(), operator["operator_id"], "engine")
        checked("NORMAL_RESTART_EXACT_NATIVE_STATE", normal["native_signing_state_before"] == stopped)
        if guarded:
            checked("NORMAL_RESTART_REVIEWED_GUARDED_PROCESS", normal["executable"] == run.binary("engine_guard")
                    and normal["argv"] == run.launch_arguments(operator, "engine"))
        result["normal_restart_native_state"] = stopped
        result["normal_restart_new_checkpoint_height"] = advanced_checkpoint("NORMAL_RESTART_SIGNED_HEIGHT_ADVANCES", stopped["height"])
        with run.lock():
            records = run.processes()
            selected = [run.latest(records, operator["operator_id"], kind) for kind in ["engine", "node"]]
            checked("FAULT_TARGETS_EXACT_OWNED_PROCESSES", all(r and run.check_process(r) for r in selected))
            for record in selected:
                descriptor = os.pidfd_open(record["pid"])
                try:
                    lab.require(run.check_process(record), "FAULT_PROCESS_CHANGED")
                    signal.pidfd_send_signal(descriptor, signal.SIGKILL)
                finally:
                    os.close(descriptor)
                deadline = time.monotonic() + 10
                while run.check_process(record) and time.monotonic() < deadline:
                    time.sleep(0.05)
                lab.require(not run.check_process(record), "FAULT_PROCESS_DID_NOT_EXIT")
                record["terminal"] = "FAULT_SIGKILL_EXIT_UNOBSERVED"
                record["termination_signal"] = "SIGKILL_LOCAL_PROCESS_FAULT"
                run.save_processes(records)
            crashed = run.native_state(operator)
            selected[0]["native_signing_state_after_fault"] = crashed
            run.save_processes(records)
            result["crash_retained_native_state"] = crashed
        checked("CRASH_RESTART_READY", run.start()["ready"])
        recovered = run.latest(run.processes(), operator["operator_id"], "engine")
        checked("CRASH_RESTART_EXACT_NATIVE_STATE", recovered["native_signing_state_before"] == crashed)
        if guarded:
            checked("CRASH_RESTART_REVIEWED_GUARDED_PROCESS", recovered["executable"] == run.binary("engine_guard")
                    and recovered["argv"] == run.launch_arguments(operator, "engine"))
        result["crash_restart_new_checkpoint_height"] = advanced_checkpoint("CRASH_RESTART_SIGNED_HEIGHT_ADVANCES", crashed["height"])
        result["recovered_verify"] = run.verify()
        checked("RECOVERED_SIGNED_REPLAY", result["recovered_verify"]["status"] == "PASS"
                and result["recovered_verify"]["height"] >= result["initial_verify"]["height"])
        run.stop()
        checked("ALL_OWNED_PROCESSES_STOPPED", not any(run.check_process(r) for r in run.processes()))
        result["report"] = lab.report(run, None)
        checked("SANITIZED_REPORT", result["report"]["private_key_scan"] == "PASS")
        result["status"] = "PASS"
    except Exception as error:
        result["status"] = "FAIL"
        result["error"] = str(error) if isinstance(error, lab.LabError) else type(error).__name__
    finally:
        try:
            run.stop()
        except Exception as error:
            result["status"] = "FAIL"
            result["cleanup_error"] = type(error).__name__
    result["duration_seconds"] = time.monotonic() - started
    lab.write_new(evidence / "result.json", lab.encoded(result))
    print(lab.encoded(result).decode(), end="")
    return 0 if result["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
