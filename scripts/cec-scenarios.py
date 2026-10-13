#!/usr/bin/env python3
"""Bounded real-wallet scenarios against one sentinel-verified local CEC run.

Private addresses, expected values and balance output stay inside the ignored
run directory or this process. Public evidence contains checks, IDs and times.
"""
from __future__ import annotations
import argparse
import base64
import binascii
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


# Only commands used by these maintained scenarios, never caller-supplied argv.
WALLET_COMMANDS = frozenset({"address", "status", "send", "receive", "retry", "scan"})
WALLET_ERRORS = frozenset({
    "INVALID_CEC_ADDRESS", "WRONG_NETWORK_OR_PROFILE", "INVALID_WALLET_ARTIFACT",
    "WALLET_NOT_SYNCHRONIZED", "UNVERIFIED_OR_REWOUND_HISTORY", "INVALID_RECEIPT",
    "RECIPIENT_OR_AMOUNT_MISMATCH", "NATIVE_CRYPTOGRAPHY_FAILED",
    "INVALID_NOTE_COMMITMENT_OR_OWNERSHIP", "INSUFFICIENT_SPENDABLE_NOTES",
    "CHECKPOINTED_CONSOLIDATION_REQUIRED", "ARITHMETIC_OVERFLOW",
    "LOCAL_WALLET_RESOURCE_LIMIT", "WALLET_IO_ERROR", "PRIVATE_FILE_PERMISSIONS_REQUIRED",
    "WALLET_ALREADY_OPEN", "AGE_ENCRYPTION_ERROR", "MISSING_OR_STALE_OPERATION_JOURNAL",
    "PERSISTENCE_UNCERTAIN_REOPEN_REQUIRED", "OS_ENTROPY_UNAVAILABLE",
    "UNKNOWN_OUTGOING_OPERATION", "RECOVERY_NOT_AUTHORIZED_OR_GUARDED",
    "TERMINAL_OR_SUPERSEDED_OPERATION", "INVALID_WALLET_COMMAND",
    "INVALID_WALLET_CONFIGURATION", "INVALID_TRUSTED_GENESIS_OR_PROFILE",
    "INVALID_SIGNED_CHECKPOINT_HISTORY", "INVALID_REMOTE_EVIDENCE",
    "HISTORY_SYNC_DEADLINE_REACHED",
})
WALLET_STATES = {
    "send": frozenset({"PENDING_UNKNOWN"}),
    "retry": frozenset({"PENDING_UNKNOWN"}),
    "receive": frozenset({"FINAL_NOT_YET_SPENDABLE", "CHECKPOINTED"}),
    "scan": frozenset({"INDEPENDENT_SCAN_COMPLETE"}),
}
WALLET_OUTPUT_LIMIT = 65536


def wallet_error_code(stderr):
    for code in WALLET_ERRORS:
        if stderr in (code.encode("ascii"), code.encode("ascii") + b"\n"):
            return code
    return "WALLET_STDERR_UNCLASSIFIED" if stderr else "WALLET_STDERR_EMPTY"


def payment_transaction_id(payment):
    """cec-crypto::transaction_id framing; byte identity, not proof verification.

    Keep this tiny helper local: other Python oracles are not frozen bundle roles.
    """
    return hashlib.sha256(b"CEC\0" + (5).to_bytes(2, "little") + b"TX-ID"
                          + (1).to_bytes(2, "little")
                          + len(payment).to_bytes(8, "little") + payment).hexdigest()


def transaction_id_shape(value):
    return (type(value) is str and len(value) == 64
            and all(c in "0123456789abcdef" for c in value))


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
        self.wallet_sequence = 0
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

    def retain_wallet_output(self, sequence, stdout, stderr):
        # The existing aggregate limit remains unchanged. Give each stream room
        # before distributing spare capacity; record every truncation explicitly.
        out_length = min(len(stdout), WALLET_OUTPUT_LIMIT // 2)
        err_length = min(len(stderr), WALLET_OUTPUT_LIMIT - out_length)
        out_length = min(len(stdout), WALLET_OUTPUT_LIMIT - err_length)
        self.lab.private(self.directory, directory=True)
        self.lab.private(self.private, directory=True)
        directory = os.open(self.private, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            info = os.fstat(directory)
            require(info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o700,
                    "WALLET_DIAGNOSTICS_PERMISSIONS")
            for suffix, data in (("stdout", stdout[:out_length]), ("stderr", stderr[:err_length])):
                descriptor = os.open(f"wallet-{sequence:04d}.{suffix}",
                                     os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                                     0o600, dir_fd=directory)
                with os.fdopen(descriptor, "wb") as stream:
                    os.fchmod(stream.fileno(), 0o600)
                    stream.write(data)
                    stream.flush()
                    os.fsync(stream.fileno())
            os.fsync(directory)
        finally:
            os.close(directory)
        return out_length < len(stdout), err_length < len(stderr)

    def wallet(self, name, command, *options, api_index=0, expected_error=None):
        require(command in WALLET_COMMANDS, "UNSUPPORTED_SCENARIO_WALLET_COMMAND")
        require(expected_error is None or expected_error in WALLET_ERRORS,
                "UNSUPPORTED_EXPECTED_WALLET_ERROR")
        argv = [self.run.binary("wallet"), command, "--config", str(self.config(name, api_index)), *map(str, options)]
        self.wallet_sequence += 1
        start = time.monotonic_ns()
        returncode, stdout, stderr = None, b"", b""
        try:
            completed = subprocess.run(argv, cwd=self.run.path, capture_output=True, timeout=120,
                                       env={**os.environ, "RAYON_NUM_THREADS": "2", "GOMAXPROCS": "1"}, check=False)
            returncode, stdout, stderr = completed.returncode, completed.stdout, completed.stderr
            classification = "signal" if returncode < 0 else "normal_exit"
        except subprocess.TimeoutExpired as error:
            stdout, stderr = error.output or b"", error.stderr or b""
            classification = "timeout"
        except OSError:
            classification = "spawn_error"
        duration = time.monotonic_ns() - start
        code = wallet_error_code(stderr)
        refusal = (classification == "normal_exit" and returncode > 0 and code == expected_error)
        failure = ({"signal": "WALLET_SIGNAL", "timeout": "WALLET_TIMEOUT",
                    "spawn_error": "WALLET_SPAWN_ERROR"}.get(classification))
        if failure is None:
            if expected_error is not None and not refusal:
                failure = "EXPECTED_WALLET_ERROR_NOT_OBSERVED"
            elif expected_error is None and returncode != 0:
                failure = "WALLET_" + command.upper() + "_FAILED"
        # Append the observed child outcome before retention or assertions can
        # fail. Never export raw bytes, argv, arbitrary text, or stream hashes.
        self.event("wallet_child", sequence=self.wallet_sequence, command=command,
                   duration_ns=duration, returncode=returncode, classification=classification,
                   code=code, wrapper_failure=failure, diagnostics="pending",
                   capture_complete=False, stdout_truncated=None, stderr_truncated=None)
        observation = self.events[-1]
        try:
            out_cut, err_cut = self.retain_wallet_output(self.wallet_sequence, stdout, stderr)
        except Exception:
            observation["diagnostics"] = "failed"
            raise ScenarioError("WALLET_DIAGNOSTICS_FAILED") from None
        observation.update(diagnostics="retained", stdout_truncated=out_cut, stderr_truncated=err_cut,
                           capture_complete=classification in {"normal_exit", "signal"} and not (out_cut or err_cut))
        require(len(stdout) + len(stderr) <= WALLET_OUTPUT_LIMIT, "WALLET_OUTPUT_LIMIT")
        require(failure is None, failure)
        if expected_error is not None:
            self.event("wallet_expected_rejection", code=code, returncode=returncode,
                       sequence=self.wallet_sequence, duration_ns=duration)
            return None
        try:
            value = json.loads(stdout)
        except (ValueError, UnicodeError):
            raise ScenarioError("WALLET_JSON_INVALID") from None
        require(type(value) is dict, "WALLET_JSON_INVALID")
        public = {}
        if command in WALLET_STATES:
            state = value.get("state")
            require(type(state) is str and state in WALLET_STATES[command], "WALLET_STATE_UNCLASSIFIED")
            public["state"] = state
        if command in {"send", "receive", "retry"}:
            require(transaction_id_shape(value.get("tx_id_hex")), "WALLET_TX_ID_INVALID")
        self.event("wallet_command", command=command, duration_ns=duration, **public)
        return value

    def replay_checkpointed_payment(self, index, tx, checkpoint):
        """Observe duplicate admission only; native recipients/replay verify money."""
        require(transaction_id_shape(tx) and type(checkpoint) is dict
                and checkpoint.get("tx_id_hex") == tx and checkpoint.get("status") == "CHECKPOINTED"
                and type(checkpoint.get("checkpoint_height")) is int
                and 0 < checkpoint["checkpoint_height"] < 2**64, "REPLAY_CHECKPOINT_IDENTITY")
        # Read only the manifest-bound public capacity report, never wallet state.
        path = self.lab.immutable_file(self.run.path, "capacity-report.json")
        require(self.lab.digest(path) == self.run.manifest["immutable_files_sha256"].get("capacity-report.json"),
                "REPLAY_CAPACITY_BINDING")
        capacity = self.lab.read_json(path)
        limit = capacity.get("max_transaction_bytes")
        require(type(limit) is int and 0 < limit <= 1048576
                and capacity.get("max_api_response_bytes") == self.lab.MAX_RESPONSE,
                "REPLAY_CAPACITY_BOUND")
        artifact = self.request(index, "get_artifact", tx_id_hex=tx, kind="payment")
        require(type(artifact) is dict and artifact.get("tx_id_hex") == tx
                and artifact.get("kind") == "payment", "REPLAY_ARTIFACT_IDENTITY")
        encoded = artifact.get("artifact_b64")
        require(type(encoded) is str and 0 < len(encoded) <= 4 * ((limit + 2) // 3)
                and len(encoded) < self.lab.MAX_RESPONSE, "REPLAY_ARTIFACT_BOUND")
        try:
            payment = base64.b64decode(encoded, validate=True)
        except (ValueError, binascii.Error):
            raise ScenarioError("REPLAY_ARTIFACT_ENCODING") from None
        require(0 < len(payment) <= limit, "REPLAY_PAYMENT_BOUND")
        require(base64.b64encode(payment).decode("ascii") == encoded, "REPLAY_ARTIFACT_ENCODING")
        require(payment_transaction_id(payment) == tx, "REPLAY_PAYMENT_ID_MISMATCH")
        duplicate = self.request(index, "submit_payment", payment_b64=encoded)
        id_matches = type(duplicate) is dict and duplicate.get("tx_id_hex") == tx
        checkpointed = type(duplicate) is dict and duplicate.get("status") == "CHECKPOINTED"
        height_matches = (type(duplicate) is dict and type(duplicate.get("checkpoint_height")) is int
                          and duplicate["checkpoint_height"] == checkpoint["checkpoint_height"])
        self.event("checkpointed_duplicate_transport", tx_id_hex=tx,
                   height=checkpoint["checkpoint_height"], submissions=1,
                   response_id_matches=id_matches, response_checkpointed=checkpointed,
                   response_height_matches=height_matches)
        require(id_matches and checkpointed and height_matches, "REPLAY_DUPLICATE_MISMATCH")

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
        self.wallet("alice", "retry", "--tx-id", tx,
                    expected_error="TERMINAL_OR_SUPERSEDED_OPERATION")
        self.checked("CHECKPOINTED_WALLET_RETRY_REFUSED", True)
        self.replay_checkpointed_payment(1, tx, checkpoint)
        self.checked("ORIGINAL_EXACT_BYTES_NETWORK_REPLAY", True)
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
        return {"status": status, "scenario": self.name,
                "evidence": str((self.directory / "result.json").relative_to(self.run.path)),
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
        failure = str(error) if isinstance(error, ScenarioError) else "SCENARIO_UNCLASSIFIED_FAILURE"
    if scenario and scenario.restart_required:
        try:
            # Run.start owns its own lock; never call it while the scenario's
            # lock is held. Recovery also runs after a failed outage assertion.
            restarted = scenario.run.start()
            scenario.checked("OWNED_VALIDATOR_RESTARTED_FROM_RETAINED_HISTORY", restarted["ready"])
            scenario.event("validator_rejoined")
        except Exception as error:
            scenario.result["restart_error"] = "OWNED_VALIDATOR_RESTART_FAILED"
            failure = failure or "OWNED_VALIDATOR_RESTART_FAILED"
    result = scenario.finish("FAIL" if failure else "PASS", failure) if scenario else {"status": "FAIL", "error": failure}
    print(json.dumps(result, sort_keys=True))
    return 0 if result["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
