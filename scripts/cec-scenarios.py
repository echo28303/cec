#!/usr/bin/env python3
"""Bounded real-wallet scenarios against one sentinel-verified local CEC run.

Private addresses, expected values and balance output stay inside the ignored
run directory or this process. Public evidence contains checks, IDs and times.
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
import stat
import subprocess
import sys
import time
import uuid


class ScenarioError(Exception):
    pass


def require(condition, code):
    if not condition:
        raise ScenarioError(code)


def driver(run):
    if "CEC_LAB_REPOSITORY" not in os.environ:
        source = Path(__file__).resolve()
        require(source.parent.name == "scripts", "FROZEN_SCENARIO_REQUIRES_REPOSITORY_CONTEXT")
        os.environ["CEC_LAB_REPOSITORY"] = str(source.parents[1])
    root = Path(os.environ["CEC_LAB_REPOSITORY"]).resolve(strict=True)
    require(run == run.resolve(strict=True) and run.is_relative_to((root / ".local").resolve(strict=True)), "CEC_RUN_BOUNDARY")
    info = run.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid() and info.st_mode & 0o077 == 0, "PRIVATE_RUN_REQUIRED")
    for relative in ["RUN-SENTINEL.json", "manifest.json", "manifest.sha256", "bin/cec-lab-driver.py"]:
        path = run / relative
        info = path.lstat()
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and info.st_mode & 0o077 == 0
                and path.resolve(strict=True).is_relative_to(run) and info.st_size <= 4 * 1024 * 1024,
                "PRIVATE_REGULAR_RUN_INPUT_REQUIRED")
    sentinel = json.loads((run / "RUN-SENTINEL.json").read_bytes())
    require(sentinel.get("schema") == "cec-lab-run-v0" and sentinel.get("canonical_path") == str(run), "SENTINEL_IDENTITY")
    manifest = json.loads((run / "manifest.json").read_bytes())
    require(manifest.get("schema") == "cec-lab-manifest-v0" and manifest.get("run_id") == sentinel.get("run_id")
            and manifest.get("canonical_path") == str(run)
            and (run / "manifest.sha256").read_text().strip() == hashlib.sha256((run / "manifest.json").read_bytes()).hexdigest()
            and manifest.get("sentinel_sha256") == hashlib.sha256((run / "RUN-SENTINEL.json").read_bytes()).hexdigest(),
            "MANIFEST_IDENTITY")
    path = run / "bin/cec-lab-driver.py"
    require(hashlib.sha256(path.read_bytes()).hexdigest() == manifest["binaries"]["driver"]["sha256"],
            "DRIVER_HASH_CHANGED")
    loader = importlib.machinery.SourceFileLoader("cec_lab_frozen_driver", str(path))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


class Scenario:
    def __init__(self, lab, run, name):
        self.lab, self.run = lab, run
        self.name = name
        self.restart_required = False
        self.started = time.monotonic_ns()
        self.directory = run.path / "evidence" / (name + "-" + uuid.uuid4().hex)
        lab.new_directory(self.directory)
        self.private = self.directory / "private"
        lab.new_directory(self.private)
        self.events = []
        self.checks = []
        self.api = [v["api_address"] for v in run.manifest["validators"]]
        self.wallet_configs = {}
        self.result = {"schema": "cec-scenario-result-v0", "scenario": name, "status": "RUNNING",
                       "run_id": run.manifest["run_id"], "manifest_sha256": run.manifest_hash,
                       "mode": run.manifest["mode"], "events": self.events, "checks": self.checks,
                       "scope": "real wallet processes, native proofs, fixed peers and signed checkpoint scanning; no benchmark claim"}

    def event(self, name, **public):
        self.events.append({"name": name, "elapsed_ns": time.monotonic_ns() - self.started, **public})

    def checked(self, name, condition):
        require(condition, name)
        self.checks.append({"name": name, "status": "PASS"})

    def config(self, wallet, api_index=0):
        key = (wallet, api_index)
        if key not in self.wallet_configs:
            original = self.run.path / "wallet-configs" / (wallet + ".json")
            value = self.lab.read_json(original)
            value["api_address"] = self.api[api_index]
            path = self.private / (wallet + f"-api{api_index}.json")
            self.lab.write_new(path, self.lab.encoded(value))
            self.wallet_configs[key] = path
        return self.wallet_configs[key]

    def wallet(self, name, command, *options, api_index=0, expected_error=None):
        argv = [self.run.binary("wallet"), command, "--config", str(self.config(name, api_index)), *map(str, options)]
        start = time.monotonic_ns()
        completed = subprocess.run(argv, cwd=self.run.path, capture_output=True, timeout=120,
                                   env={**os.environ, "RAYON_NUM_THREADS": "2", "GOMAXPROCS": "1"}, check=False)
        duration = time.monotonic_ns() - start
        require(len(completed.stdout) + len(completed.stderr) <= 65536, "WALLET_OUTPUT_LIMIT")
        # Never export this raw output: status explicitly contains private data.
        if expected_error is not None:
            require(completed.returncode != 0 and completed.stderr.strip() == expected_error.encode(),
                    "EXPECTED_WALLET_ERROR_NOT_OBSERVED")
            self.event("wallet_expected_rejection", code=expected_error, duration_ns=duration)
            return None
        require(completed.returncode == 0, "WALLET_" + command.upper() + "_FAILED")
        value = json.loads(completed.stdout)
        public = {"state": value.get("state")} if command in ["send", "receive", "retry", "scan"] else {}
        self.event("wallet_command", command=command, duration_ns=duration, **public)
        return value

    def payment_request(self, wallet, amount, label):
        address = self.wallet(wallet, "address")["address"]
        path = self.private / (label + "-request.json")
        self.lab.write_new(path, self.lab.encoded({"address": address, "amount": amount}))
        return path

    def request(self, index, operation, **parameters):
        return self.lab.request(self.api[index], {"operation": operation, **parameters}, timeout=5)

    def wait(self, action, predicate, code, seconds=90):
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            try:
                value = action()
                if predicate(value):
                    return value
            except (OSError, self.lab.LabError):
                pass
            time.sleep(0.04)
        raise ScenarioError(code)

    def status(self, index, tx):
        return self.request(index, "get_payment_status", tx_id_hex=tx)

    def run_vertical(self):
        self.checked("FAULT_TOLERANT_N4_ROSTER", len(self.api) >= 4)
        self.checked("CEC_MODE", self.run.manifest["mode"] == "cec")
        for i in range(len(self.api)):
            health = self.request(i, "get_health")
            self.checked(f"NODE_{i}_READY_WITH_PROVENANCE", health["ready"] and not health["signing_halted"]
                         and health["config_hash_hex"] == self.run.manifest["config_hash_hex"]
                         and health["version_hashes"]["node_binary_sha256"] == self.run.manifest["binaries"]["node"]["sha256"]
                         and health["disk"]["available_bytes"] > 100 * 1024**3)
        before = self.wallet("recipient", "status", api_index=1)
        self.checked("RECIPIENT_INITIALLY_UNFUNDED", all(int(v) == 0 for v in before["balances_atomic"].values()))
        first = self.payment_request("recipient", 40, "first")
        second = self.payment_request("bob", 17, "second")
        # Start immediately after a committed block; the editable fifteen-second
        # local timer leaves time to observe the receipt before next checkpoint.
        height = self.request(0, "get_health")["height"]
        self.wait(lambda: self.request(0, "get_health"), lambda x: x["height"] > height,
                  "CHECKPOINT_CLOCK_DID_NOT_ADVANCE", seconds=90)
        sent = self.wallet("alice", "send", "--request", first)
        tx = sent["tx_id_hex"]
        self.checked("SUBMISSION_IS_PENDING_ONLY", sent["state"] == "PENDING_UNKNOWN" and sent["admission_reported"])
        self.event("sender_process_exited", tx_id_hex=tx)
        final = self.wait(lambda: self.status(1, tx), lambda x: x["status"] in ["FINAL_NOT_YET_SPENDABLE", "CHECKPOINTED"],
                          "OTHER_VALIDATOR_RECEIPT_UNAVAILABLE")
        receipt = self.request(1, "get_artifact", tx_id_hex=tx, kind="receipt")
        raw = base64.b64decode(receipt["artifact_b64"], validate=True)
        self.event("other_validator_receipt", tx_id_hex=tx, bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())
        self.checked("OTHER_VALIDATOR_PRECHECKPOINT_RECEIPT", final["status"] == "FINAL_NOT_YET_SPENDABLE")
        received = self.wallet("recipient", "receive", "--request", first, "--tx-id", tx, api_index=1)
        self.checked("RECIPIENT_NATIVE_DECRYPT_VERIFY_FINAL", received["receipt_independently_verified"]
                     and received["state"] == "FINAL_NOT_YET_SPENDABLE")
        self.wallet("recipient", "send", "--request", second, api_index=1,
                    expected_error="INSUFFICIENT_SPENDABLE_NOTES")
        self.checked("NO_PRECHECKPOINT_RESPEND", True)
        checkpoint = self.wait(lambda: self.status(1, tx), lambda x: x["status"] == "CHECKPOINTED",
                               "FIRST_CHECKPOINT_UNAVAILABLE")
        self.event("checkpoint_inclusion", tx_id_hex=tx, height=checkpoint["checkpoint_height"])
        scan = self.wallet("recipient", "scan", api_index=1)
        balance = self.wallet("recipient", "status", api_index=1)
        self.checked("SIGNED_HISTORY_WITNESS_SPENDABLE", scan["state"] == "INDEPENDENT_SCAN_COMPLETE"
                     and int(balance["balances_atomic"]["SPENDABLE"]) == 40
                     and int(balance["balances_atomic"]["FINAL_NOT_YET_SPENDABLE"]) == 0)
        resent = self.wallet("alice", "retry", "--tx-id", tx)
        self.checked("ORIGINAL_EXACT_RETRY_AFTER_CHECKPOINT", resent["tx_id_hex"] == tx and resent["admission_reported"])
        spent = self.wallet("recipient", "send", "--request", second, api_index=1)
        second_tx = spent["tx_id_hex"]
        self.checked("GENUINE_RECIPIENT_RESPEND_SUBMITTED", second_tx != tx and spent["admission_reported"])
        self.wait(lambda: self.status(2, second_tx), lambda x: x["status"] in ["FINAL_NOT_YET_SPENDABLE", "CHECKPOINTED"],
                  "RESPEND_RECEIPT_UNAVAILABLE")
        received_again = self.wallet("bob", "receive", "--request", second, "--tx-id", second_tx, api_index=2)
        self.checked("SECOND_RECIPIENT_NATIVE_VERIFICATION", received_again["receipt_independently_verified"])
        committed_again = self.wait(lambda: self.status(2, second_tx), lambda x: x["status"] == "CHECKPOINTED",
                                    "RESPEND_CHECKPOINT_UNAVAILABLE")
        for name, i in [("alice", 0), ("recipient", 1), ("bob", 2)]:
            self.wallet(name, "scan", api_index=i)
        self.event("respend_checkpoint", tx_id_hex=second_tx, height=committed_again["checkpoint_height"])
        self.checked("ALL_NODES_COMMITTED_SAME_PAYMENT_HEIGHT", all(
            self.wait(lambda i=i: self.status(i, second_tx), lambda x: x["status"] == "CHECKPOINTED",
                      "VALIDATOR_CHECKPOINT_DID_NOT_CONVERGE")["checkpoint_height"] == committed_again["checkpoint_height"]
            for i in range(len(self.api))))

    def run_outage(self):
        self.checked("ONE_OUTAGE_WITHIN_F_N4", len(self.api) == 4 and self.run.manifest["mode"] == "cec")
        request = self.payment_request("bob", 30, "collector-loss")
        initial_height = self.request(0, "get_health")["height"]
        self.wait(lambda: self.request(0, "get_health"), lambda x: x["height"] > initial_height,
                  "CHECKPOINT_CLOCK_DID_NOT_ADVANCE")
        submitted = self.wallet("alice", "send", "--request", request)
        tx = submitted["tx_id_hex"]
        self.checked("SENDER_EXITED_WITH_RETAINED_PENDING_BYTES", submitted["admission_reported"])
        found = self.wait(lambda: self.status(1, tx), lambda x: x["status"] in ["FINAL_NOT_YET_SPENDABLE", "CHECKPOINTED"],
                          "RECEIPT_NOT_REPLICATED_BEFORE_COLLECTOR_LOSS")
        self.checked("COLLECTOR_LOSS_BEFORE_CHECKPOINT", found["status"] == "FINAL_NOT_YET_SPENDABLE")
        records = self.run.processes()
        victim = self.run.manifest["validators"][0]["operator_id"]
        selected = [self.run.latest(records, victim, kind) for kind in ["engine", "node"]]
        self.checked("EXACT_OWNED_COLLECTOR_PROCESSES", all(r and self.run.check_process(r) for r in selected))
        self.restart_required = True
        try:
            for record in selected:
                self.run.terminate(record)
            self.run.guard_stopped(selected[0])
        finally:
            self.run.save_processes(records)
        self.checked("COLLECTOR_AND_ONE_NATIVE_VALIDATOR_STOPPED", all(not self.run.check_process(r) for r in selected))
        after_stop = self.status(1, tx)
        self.checked("RECEIPT_STILL_PRECHECKPOINT_AFTER_CONFIRMED_COLLECTOR_STOP", after_stop["status"] == "FINAL_NOT_YET_SPENDABLE")
        self.event("one_validator_stopped", operator_id=victim, tx_id_hex=tx)
        self.event("surviving_committed_head_after_stop", height=self.request(1, "get_health")["height"])
        received = self.wallet("bob", "receive", "--request", request, "--tx-id", tx, api_index=1)
        self.checked("RECEIPT_AVAILABLE_AFTER_SENDER_AND_COLLECTOR_EXIT", received["receipt_independently_verified"])
        committed = self.wait(lambda: self.status(1, tx), lambda x: x["status"] == "CHECKPOINTED",
                              "RETAINED_RECEIPT_DID_NOT_CHECKPOINT_AFTER_LOSS")
        self.event("receipt_checkpoint_with_collector_absent", tx_id_hex=tx, height=committed["checkpoint_height"])
        retry = self.wallet("alice", "retry", "--tx-id", tx, api_index=1)
        self.checked("EXACT_BYTES_RETRY_THROUGH_ANOTHER_COLLECTOR", retry["tx_id_hex"] == tx and retry["admission_reported"])
        second = self.payment_request("recipient", 13, "one-down")
        sent = self.wallet("alice", "send", "--request", second, api_index=1)
        next_tx = sent["tx_id_hex"]
        self.checked("NEW_PAYMENT_ADMITTED_WITH_F_OFFLINE", sent["admission_reported"])
        self.wait(lambda: self.status(2, next_tx), lambda x: x["status"] in ["FINAL_NOT_YET_SPENDABLE", "CHECKPOINTED"],
                  "NEW_QUORUM_RECEIPT_WITH_F_OFFLINE_UNAVAILABLE")
        accepted = self.wallet("recipient", "receive", "--request", second, "--tx-id", next_tx, api_index=2)
        self.checked("NEW_QUORUM_RECEIPT_NATIVE_VALIDATION_WITH_F_OFFLINE", accepted["receipt_independently_verified"])
        checkpoint = self.wait(lambda: self.status(2, next_tx), lambda x: x["status"] == "CHECKPOINTED",
                               "NEW_PAYMENT_DID_NOT_CHECKPOINT_WITH_F_OFFLINE")
        self.wallet("recipient", "scan", api_index=2)
        self.event("new_payment_checkpoint_with_f_offline", tx_id_hex=next_tx, height=checkpoint["checkpoint_height"])

    def finish(self, status, error=None):
        self.result.update(status=status, duration_ns=time.monotonic_ns() - self.started)
        if error:
            self.result["error"] = error
        self.lab.write_new(self.directory / "result.json", self.lab.encoded(self.result))
        return {"status": status, "scenario": self.name, "evidence": str(self.directory / "result.json"),
                "checks_passed": len(self.checks), "error": error}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", "--run-dir", dest="run", required=True, type=Path)
    parser.add_argument("--name", choices=["vertical", "outage"], required=True)
    args = parser.parse_args()
    os.umask(0o077)
    scenario = None
    failure = None
    try:
        path = args.run.resolve(strict=True)
        lab = driver(path)
        run = lab.Run(path)
        with run.lock():
            scenario = Scenario(lab, run, args.name)
            if args.name == "vertical":
                scenario.run_vertical()
            else:
                scenario.run_outage()
    except Exception as error:
        failure = str(error) if isinstance(error, ScenarioError) else type(error).__name__
    if scenario and scenario.restart_required:
        try:
            # Run.start owns its own lock; never call it while the scenario's
            # lock is held. Recovery also runs after a failed outage assertion.
            restarted = scenario.run.start()
            scenario.checked("OWNED_VALIDATOR_RESTARTED_FROM_RETAINED_HISTORY", restarted["ready"])
            scenario.event("validator_rejoined")
        except Exception as error:
            scenario.result["restart_error"] = type(error).__name__
            failure = failure or "OWNED_VALIDATOR_RESTART_FAILED"
    result = scenario.finish("FAIL" if failure else "PASS", failure) if scenario else {"status": "FAIL", "error": failure}
    print(json.dumps(result, sort_keys=True))
    return 0 if result["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
