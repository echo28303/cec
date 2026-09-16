#!/usr/bin/env python3
"""Finite fresh two-of-four native private-history experiments (test only).

Live consensus RPC is only a stop trigger. The stopped native WAL auditor must
prove receipt of the exact signed vote, above both committed block-store heads.
Damaged lineages are retained and never restarted/repaired by this harness.
"""
import argparse
import base64
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import signal
import socket
import subprocess
import sys
import time
import urllib.request
import uuid

ROOT = Path(__file__).resolve().parents[3]
os.environ["CEC_LAB_REPOSITORY"] = str(ROOT)
CANDIDATE = "401978c9eae149cd52ac4d6b41235198ae1a0844691798ba45f4d2a4158ee961"
AUDIT_SOURCE = "df0ba4d7427be1820d0ae73dd10dd4913d7961457d80655ae5a6c16806fc72e1"
AUDIT_BINARY = "88c222b9ed9e0bf08ebca8e9f2f49c9ff97f85e0b61b548148ec2242c2f863a8"
CASES = ["crash", "missing-state", "stale-state", "missing-journal", "stale-journal"]
SCOPE = ("fresh CEC n=4, two validators active below q=3; native private partial vote witnessed in peer WAL; "
         "process SIGKILL or selective private-history refusal only; no checkpoint, power-loss, cold-backup or mode-replay claim")


class FaultFailure(Exception):
    pass


def require(condition, code):
    if not condition:
        raise FaultFailure(code)


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())


def native_rpc(lab, operator, method):
    address = operator["engine_rpc"]
    require(re.fullmatch(r"127\.0\.0\.1:[0-9]{1,5}", address) is not None, "NATIVE_RPC_LOOPBACK")
    request = urllib.request.Request("http://" + address, data=lab.encoded(
        {"jsonrpc": "2.0", "id": "native-history", "method": method, "params": {}}),
        headers={"Content-Type": "application/json"}, method="POST")
    with OPENER.open(request, timeout=2) as response:
        raw = response.read(1024 * 1024 + 1)
    require(len(raw) <= 1024 * 1024, "NATIVE_RPC_BOUND")
    value = json.loads(raw, object_pairs_hook=lab.pairs)
    require(value.get("jsonrpc") == "2.0" and value.get("id") == "native-history"
            and "error" not in value and isinstance(value.get("result"), dict), "NATIVE_RPC_RESULT")
    return value["result"]


def paths(run, operator):
    return {"state": run.path / operator["engine_home"] / "data/priv_validator_state.json",
            "journal": run.path / operator["native_guard_directory"] / "journal.bin"}


def history_hashes(run, operator):
    out = {}
    for name, path in paths(run, operator).items():
        if path.exists():
            run.lab.private(path)
            require(path.stat().st_nlink == 1, "HISTORY_HARDLINK_REFUSED")
            out[name] = {"sha256": digest(path), "bytes": path.stat().st_size}
        else:
            require(not path.is_symlink(), "HISTORY_SYMLINK_REFUSED")
            out[name] = None
    return out


class OwnedProcesses:
    """Retain Popen from creation, including failures before a /proc record.

    Existing driver launch/preflight/identity/termination policy is reused.
    An unreaped direct child cannot have its PID reused; the Popen handle is the
    cleanup authority if the stricter persistent record could not be completed.
    """
    def __init__(self, run):
        self.run, self.lab = run, run.lab
        self.records = run.processes()
        self.children = []

    def spawn(self, operator, kind, *, refusal_probe=False):
        run, lab = self.run, self.lab
        old = run.latest(self.records, operator["operator_id"], kind)
        require(old is None or not run.check_process(old), "OWNED_PROCESS_ALREADY_RUNNING")
        argv = run.launch_arguments(operator, kind)
        before = None
        if kind == "engine" and not refusal_probe:
            before = run.native_preflight(operator)
            run.save_native_guard(operator, before, True, "before_native_history_test_launch")
        log_relative = f"logs/{operator['operator_id']}-{kind}-history-{uuid.uuid4().hex}.log"
        environment = os.environ.copy()
        environment.update(GOMAXPROCS="1", RAYON_NUM_THREADS="1")
        process = None
        record = {"operator": operator["operator_id"], "kind": kind, "pid": None,
                  "start_ticks": None, "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
                  "executable": argv[0], "argv": argv, "log": log_relative,
                  "started_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "terminal": None,
                  "native_history_refusal_probe": refusal_probe}
        try:
            with (run.path / log_relative).open("xb") as log:
                process = subprocess.Popen(argv, cwd=ROOT, stdin=subprocess.DEVNULL, stdout=log,
                                           stderr=subprocess.STDOUT, start_new_session=True, env=environment)
            record["pid"] = process.pid
            self.children.append((process, record))
            self.records.append(record)
            if before is not None:
                record["native_signing_state_before"] = before
            # Even an immediate exit remains an unreaped direct child here.
            fields = Path(f"/proc/{process.pid}/stat").read_text().rsplit(")", 1)[1].split()
            record["start_ticks"] = fields[19]
            run.save_processes(self.records)
            if not refusal_probe:
                require(run.check_process(record), "OWNED_PROCESS_EXITED_DURING_START")
            return process, record
        except BaseException:
            if process is not None:
                self._emergency(process, record)
                run.save_processes(self.records)
            raise

    @staticmethod
    def _emergency(process, record):
        if process.poll() is None:
            process.kill()
        code = process.wait(timeout=5)
        record["exit_code"] = code
        record["terminal"] = "OWNED_CHILD_REAPED_AFTER_FAILURE"

    def stop(self, item, *, crash=False, observe=True):
        process, record = item
        if process.poll() is None:
            if crash:
                require(self.run.check_process(record), "CRASH_TARGET_IDENTITY")
                fd = os.pidfd_open(process.pid)
                try:
                    require(self.run.check_process(record), "CRASH_TARGET_IDENTITY")
                    signal.pidfd_send_signal(fd, signal.SIGKILL)
                finally:
                    os.close(fd)
                record["termination_signal"] = "SIGKILL_REQUESTED_PARTIAL_VOTE_TEST"
                process.wait(timeout=5)
            else:
                self.run.terminate(record)
                process.wait(timeout=5)
        record["exit_code"] = process.returncode
        record["terminal"] = "OWNED_CHILD_REAPED"
        require(not self.run.check_process(record), "OWNED_CHILD_STILL_RUNNING")
        if observe and record["kind"] == "engine":
            self.run.guard_stopped(record)
        self.run.save_processes(self.records)

    def cleanup(self):
        errors = []
        # Engines stop before their ABCI applications; every child is attempted.
        for kind in ["engine", "node"]:
            for item in reversed(self.children):
                process, record = item
                if record["kind"] != kind:
                    continue
                if process.returncode is not None:
                    record["exit_code"] = process.returncode
                    record["terminal"] = record.get("terminal") or "OWNED_CHILD_REAPED"
                    continue
                try:
                    self.stop(item, observe=not record["native_history_refusal_probe"])
                except BaseException:
                    try:
                        self._emergency(process, record)
                    except BaseException:
                        errors.append("OWNED_CHILD_CLEANUP_FAILED")
        self.run.save_processes(self.records)
        require(not errors and all(p.poll() is not None for p, _ in self.children), "OWNED_CLEANUP_INCOMPLETE")


def wait_abci(operator, child, run):
    host, port = operator["abci_address"].rsplit(":", 1)
    require(host == "127.0.0.1", "ABCI_LOOPBACK")
    until = time.monotonic() + 60
    while time.monotonic() < until:
        require(child[0].poll() is None and run.check_process(child[1]), "ABCI_CHILD_EXITED")
        try:
            with socket.create_connection((host, int(port)), timeout=0.2):
                return
        except OSError:
            time.sleep(0.1)
    raise FaultFailure("ABCI_START_TIMEOUT")


def start_pair(run, owned, operators):
    nodes = [owned.spawn(operator, "node") for operator in operators]
    for operator, node in zip(operators, nodes):
        wait_abci(operator, node, run)
    engines = [owned.spawn(operator, "engine") for operator in operators]
    return nodes, engines


def observe_trigger(run, owned, operators, index, directory, label):
    until = time.monotonic() + 60
    while time.monotonic() < until:
        require(all(p.poll() is None and run.check_process(r) for p, r in owned.children if not r.get("terminal")),
                "NATIVE_CHILD_EXITED_BEFORE_WITNESS")
        try:
            statuses = [native_rpc(run.lab, item, "status") for item in operators]
            for operator, status in zip(operators, statuses):
                require(status["node_info"]["id"] == operator["engine_node_id"]
                        and status["node_info"]["network"] == run.native_history_chain_id, "NATIVE_STATUS_IDENTITY")
                require(status["sync_info"]["latest_block_height"] == "0", "BELOW_QUORUM_UNEXPECTED_COMMIT")
            state = native_rpc(run.lab, operators[1], "consensus_state")["round_state"]
            votes = state["height_vote_set"]
            require(isinstance(votes, list) and len(votes) <= 128, "CONSENSUS_TRIGGER_BOUND")
            for round_votes in votes:
                for kind in ["prevotes", "precommits"]:
                    members = round_votes[kind]
                    require(isinstance(members, list) and len(members) == 4, "CONSENSUS_TRIGGER_ROSTER")
                    if isinstance(members[index], str) and members[index] != "nil-Vote":
                        run.lab.write_new(directory / (label + "-trigger-private.json"), run.lab.encoded(
                            {"statuses": statuses, "round_state": state, "diagnostic_only": True}))
                        return {"source": "native consensus RPC stop trigger only; offline WAL witness required",
                                "observed_committed_heights": [0, 0], "native_sender_index": index,
                                "kind": kind, "round": round_votes["round"]}
        except (OSError, TimeoutError):
            pass
        time.sleep(0.25)
    raise FaultFailure("NATIVE_PEER_VOTE_TRIGGER_TIMEOUT")


def check_auditor(lab, build_path):
    lab.private(build_path)
    build = lab.read_json(build_path)
    expected = ROOT / "tools/engine-guard/native_history_audit_test.go"
    require(build.get("schema") == "cec-native-history-auditor-build-v0"
            and build.get("candidate_lock_sha256") == CANDIDATE
            and build.get("audit_source_sha256") == AUDIT_SOURCE == digest(expected), "AUDITOR_REVIEWED_SOURCE")
    candidate = ROOT.parent / "cec-support/evidence/native-guard/source-candidate-01/candidate-lock.json"
    require(digest(candidate) == CANDIDATE, "AUDITOR_CANDIDATE_PIN")
    retained = lab.read_json(candidate)
    for field in ["upstream_commit", "go_mod_sha256", "go_sum_sha256", "go_toolchain"]:
        require(build.get(field) == retained[field], "AUDITOR_NATIVE_BUILD_CONTEXT")
    pins = retained["source_sha256"]
    sources = {name: pins[name] for name in ["files.go", "journal.go", "guard.go", "provider.go", "main.go"]}
    require(build.get("unchanged_candidate_sources_sha256") == sources, "AUDITOR_NATIVE_SOURCE_PINS")
    for name, expected in sources.items():
        require(digest(ROOT / "tools/engine-guard" / name) == expected, "AUDITOR_NATIVE_SOURCE_CHANGED")
    binary = Path(build["binary"])
    require(binary.is_absolute() and binary.resolve(strict=True) == binary
            and binary.is_relative_to((ROOT / ".local").resolve()), "AUDITOR_BINARY_PATH")
    lab.private(binary)
    require(digest(binary) == build["binary_sha256"] == AUDIT_BINARY, "AUDITOR_BINARY_CHANGED")
    return build


def audit(run, build, directory, label):
    require(all(not run.check_process(r) for r in run.processes()), "AUDIT_WRITERS_MUST_BE_STOPPED")
    job, output = directory / (label + "-audit-job-private.json"), directory / (label + "-audit.json")
    run.lab.write_new(job, run.lab.encoded({"schema": "cec-native-history-audit-job-v0", "run": str(run.path),
        "run_id": run.manifest["run_id"], "manifest_sha256": run.manifest_hash,
        "sender": "v000", "receiver": "v001", "output": str(output)}))
    environment = os.environ.copy()
    environment.update(CEC_NATIVE_HISTORY_JOB=str(job), GOMAXPROCS="2")
    with (directory / (label + "-audit-private.log")).open("xb") as log:
        result = subprocess.run([build["binary"], "-test.run", "^TestNativeHistoryAudit$", "-test.timeout", "25s", "-test.v"],
                                cwd=ROOT, env=environment, stdin=subprocess.DEVNULL, stdout=log,
                                stderr=subprocess.STDOUT, timeout=30, check=False)
    require(result.returncode == 0, "OFFLINE_NATIVE_WAL_AUDIT_FAILED")
    value = run.lab.read_json(output)
    require(value["status"] == "PASS" and value["run_id"] == run.manifest["run_id"]
            and value["manifest_sha256"] == run.manifest_hash and value["committed_heights"] == [0, 0]
            and value["witness"]["signature_and_exact_guard_result_verified"] is True, "OFFLINE_AUDIT_CONTEXT")
    return value


def direct_refusal(run, owned, operator):
    before = history_hashes(run, operator)
    process, record = owned.spawn(operator, "engine", refusal_probe=True)
    try:
        code = process.wait(timeout=15)
    except subprocess.TimeoutExpired:
        owned.stop((process, record), observe=False)
        raise FaultFailure("DAMAGED_LAUNCH_DID_NOT_REFUSE_WITHIN_BOUND") from None
    record["exit_code"], record["terminal"] = code, "OWNED_CHILD_REAPED"
    run.save_processes(owned.records)
    require(code != 0, "DAMAGED_LAUNCH_UNEXPECTED_SUCCESS")
    log = run.path / record["log"]
    require(log.stat().st_size < 1024 * 1024, "REFUSAL_LOG_BOUND")
    require(log.read_bytes().strip() == b"native guard failed closed: guarded native provider failed",
            "EXPECTED_PINNED_PROVIDER_FAILURE")
    require(history_hashes(run, operator) == before, "REFUSED_NATIVE_HISTORY_ADVANCED")
    return {"exit_code": code, "log_sha256": digest(log), "history_unchanged": True,
            "refusal": "observed generic guarded native provider failure", "process_record_pid": process.pid,
            "stage_attribution": "source-supported inference: the known single-file mismatch rejects in the pinned openGuard control flow before node.NewNode"}


def run_case(run, build, case, directory, owned, result):
    lab = run.lab
    operators = run.manifest["validators"][:2]
    sender = operators[0]
    initial = {o["operator_id"]: run.native_preflight(o) for o in run.manifest["validators"]}
    require(all(s["height"] == 0 for s in initial.values()), "FRESH_NATIVE_HISTORIES_REQUIRED")
    pristine = paths(run, sender)
    for name, path in pristine.items():
        lab.write_new(directory / ("pristine-" + name + "-private.bin"), path.read_bytes())
    genesis = lab.read_json(run.path / sender["engine_home"] / "config/genesis.json", 64 * 1024 * 1024)
    run.native_history_chain_id = genesis["chain_id"]
    roster = sorted(v["address"] for v in genesis["validators"])
    native_key = lab.read_json(run.path / sender["engine_home"] / "config/priv_validator_key.json")
    index = roster.index(native_key["address"])
    del native_key
    nodes, engines = start_pair(run, owned, operators)
    result["initial_trigger"] = observe_trigger(run, owned, operators, index, directory, "initial")
    owned.stop(engines[0], crash=case == "crash")
    owned.stop(engines[1])
    for engine in (engines[1:] if case == "crash" else engines):
        require(engine[0].returncode == 0 and engine[1].get("termination_signal") == "SIGTERM", "NORMAL_ENGINE_STOP_REQUIRED")
    for node in nodes:
        owned.stop(node)
    result["initial_audit"] = audit(run, build, directory, "initial")
    require(result["initial_audit"]["witness"]["validator_index"] == index, "NATIVE_ROSTER_INDEX_AGREEMENT")
    if case == "crash":
        require(engines[0][0].returncode == -signal.SIGKILL, "CRASH_EXIT_SIGNAL")
        if result["initial_audit"]["sender_pending_refusal_required"]:
            result["restart_refusal"] = direct_refusal(run, owned, sender)
            result["restart_outcome"] = "SAFE_HALT_INCOMPLETE_PRIVATE_INTENT"
            result["restart_availability"] = "NOT_PASS"
        else:
            before = history_hashes(run, sender)
            nodes, engines = start_pair(run, owned, operators)
            result["restart_trigger"] = observe_trigger(run, owned, operators, index, directory, "restart")
            for engine in engines:
                owned.stop(engine)
                require(engine[0].returncode == 0 and engine[1].get("termination_signal") == "SIGTERM", "NORMAL_RESTART_STOP_REQUIRED")
            for node in nodes:
                owned.stop(node)
            result["restart_audit"] = audit(run, build, directory, "restart")
            require(not result["restart_audit"]["sender_pending_refusal_required"], "RESTART_LEFT_INCOMPLETE_INTENT")
            # Full journal replay checks every COMMIT against native HRS and
            # exact timestamp-retry state, including all records after restart.
            require(result["restart_audit"]["sender_journal_records"] >= result["initial_audit"]["sender_journal_records"],
                    "RESTART_PRIVATE_HISTORY_REGRESSION")
            result["before_restart_history"] = before
            result["restart_outcome"] = "RETAINED_PRIVATE_HISTORY_RESTARTED"
            result["restart_availability"] = "PASS"
    else:
        require(not result["initial_audit"]["sender_pending_refusal_required"], "SELECTIVE_CASE_REQUIRES_COMPLETE_STOP")
        name = "state" if case.endswith("state") else "journal"
        target = pristine[name]
        before = history_hashes(run, sender)
        quarantine = directory / ("retained-current-" + name + "-private.bin")
        require(not quarantine.exists(), "QUARANTINE_MUST_BE_ABSENT")
        os.rename(target, quarantine)
        for parent in [target.parent, quarantine.parent]:
            descriptor = os.open(parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
        if case.startswith("stale"):
            lab.write_new(target, (directory / ("pristine-" + name + "-private.bin")).read_bytes())
        after = history_hashes(run, sender)
        counterpart = "journal" if name == "state" else "state"
        require(after[counterpart] == before[counterpart] and digest(quarantine) == before[name]["sha256"],
                "SELECTIVE_DAMAGE_COUNTERPART_OR_QUARANTINE_CHANGED")
        try:
            run.native_preflight(sender)
        except (lab.LabError, OSError) as error:
            code = str(error) if isinstance(error, lab.LabError) else "REQUIRED_NATIVE_HISTORY_MISSING"
            require(re.fullmatch(r"[A-Z0-9_]+", code) is not None, "UNSAFE_PREFLIGHT_ERROR")
            result["lab_preflight_refusal"] = code
        else:
            raise FaultFailure("LAB_PREFLIGHT_ACCEPTED_DAMAGED_HISTORY")
        result["direct_refusal"] = direct_refusal(run, owned, sender)
        require(history_hashes(run, sender) == after, "DAMAGED_HISTORY_CHANGED_AFTER_REFUSAL")
        result["selective_damage"] = {"kind": case, "before": before, "after": after,
                                      "quarantined_latest_sha256": digest(quarantine), "counterpart_unchanged": True}
        result["lineage_policy"] = "DAMAGED: preserved permanently; never repaired or resumed for signing"
    for operator in run.manifest["validators"][2:]:
        require(run.native_preflight(operator) == initial[operator["operator_id"]], "UNSTARTED_NATIVE_HISTORY_CHANGED")
    require(all(r["operator"] in ["v000", "v001"] for r in owned.records), "ONLY_TWO_VALIDATORS_STARTED")
    result["unstarted_validators_pristine"] = True
    result["committed_native_heights"] = [0, 0]


def secret_scan(run, encoded):
    # Actual key bytes and common encodings are checked before public-safe output.
    secrets = []
    for operator in run.manifest["validators"]:
        root = run.path / "validators" / operator["operator_id"]
        for name in ["priv_validator_key.json", "node_key.json"]:
            key = run.lab.read_json(run.path / operator["engine_home"] / "config" / name)
            value = base64.b64decode(key["priv_key"]["value"], validate=True)
            secrets.extend([value, value[:32]])
        for name in ["identity/cec-signing-key.bin", "metrics-token", "transport-key.bin"]:
            secrets.append((root / name).read_bytes())
        secrets.append((root / "transport-key.bin").read_bytes()[4:36])
    for key in (run.path / "keyrings").glob("*/identity.txt"):
        secrets.append(key.read_bytes())
    needles = {v for s in secrets for v in [s, s.hex().encode(), base64.b64encode(s)] if len(v) >= 32}
    require(not any(value in encoded for value in needles), "PUBLIC_RESULT_PRIVATE_KEY_SCAN_FAILED")
    return {"status": "PASS", "patterns": len(needles), "scope": "fresh validator/native/transport/metrics/age identities; encrypted wallet seeds not decrypted"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", type=Path, required=True)
    parser.add_argument("--case", choices=CASES, required=True)
    parser.add_argument("--audit-build", type=Path, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    path = args.run.resolve(strict=True)
    require(path.is_relative_to((ROOT / ".local").resolve()), "FRESH_LOCAL_RUN_REQUIRED")
    driver = path / "bin/cec-lab-driver.py"
    require(driver.resolve(strict=True) == driver and digest(driver) == digest(ROOT / "scripts/cec-lab"), "FRESH_DRIVER_SOURCE_IDENTITY")
    spec = importlib.util.spec_from_file_location("frozen_native_history_lab", driver)
    lab = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(lab)
    run = lab.Run(path)
    run.lab = lab
    require(run.manifest["mode"] == "cec" and len(run.manifest["validators"]) == 4
            and run.manifest.get("guarded_engine", {}).get("candidate_lock_sha256") == CANDIDATE, "FRESH_GUARDED_CEC_FOUR_ONLY")
    require(not (path / "LOCAL-APP-TEST.json").exists() and not (path / "NATIVE-HISTORY-TEST.json").exists(),
            "FRESH_NON_APPLICATION_ONLY_LINEAGE_REQUIRED")
    require(all(run.manifest["resources"][key] == 1 for key in ["engine_workers", "node_proof_threads", "verification_workers", "proof_workers"]),
            "FOUR_STEADY_WORKER_LIMIT")
    build = check_auditor(lab, args.audit_build.resolve(strict=True))
    directory = path / "evidence" / ("native-history-" + args.case)
    lab.new_directory(directory)
    result = {"schema": "cec-native-history-fault-v0", "status": "RUNNING", "error": None, "case": args.case,
              "run_id": run.manifest["run_id"], "manifest_sha256": run.manifest_hash, "scope": SCOPE,
              "candidate_lock_sha256": CANDIDATE, "harness_sha256": digest(Path(__file__).resolve()),
              "auditor_binary_sha256": build["binary_sha256"], "auditor_source_sha256": AUDIT_SOURCE,
              "bounds": {"active_node_engine_workers": 4, "offline_auditor_workers_after_stop": 2,
                         "case_seconds_excluding_cleanup": 300, "required_outer_command_seconds": 480,
                         "witness_trigger_seconds": 60, "negative_launch_seconds": 15},
              "deferred_termination_signals_during_cleanup": []}
    cleanup_active = False
    def interrupted(signum, _frame):
        if cleanup_active:
            # Repeated termination requests cannot abandon already owned
            # children. These fields exist before any result serialization.
            result["status"] = "FAIL"
            result["error"] = "TERMINATION_DEFERRED_DURING_OWNED_CLEANUP"
            if len(result["deferred_termination_signals_during_cleanup"]) < 32:
                result["deferred_termination_signals_during_cleanup"].append(signum)
            return
        raise FaultFailure("BOUNDED_CASE_INTERRUPTED")
    for sig in [signal.SIGALRM, signal.SIGINT, signal.SIGTERM]:
        signal.signal(sig, interrupted)
    started = time.monotonic()
    with run.lock():
        require(run.processes() == [], "FRESH_EMPTY_PROCESS_HISTORY_REQUIRED")
        lab.write_new(path / "NATIVE-HISTORY-TEST.json", lab.encoded({"schema": "cec-native-history-lineage-v0",
            "run_id": run.manifest["run_id"], "manifest_sha256": run.manifest_hash, "case": args.case,
            "policy": "dedicated test lineage; no recovery/reset; damaged histories never resume"}))
        owned = OwnedProcesses(run)
        signal.alarm(300)
        try:
            run_case(run, build, args.case, directory, owned, result)
            result["status"] = "PASS"
        except (FaultFailure, lab.LabError) as error:
            code = str(error)
            result.update(status="FAIL", error=code if re.fullmatch(r"[A-Z0-9_]+", code) else "REDACTED_TEST_FAILURE")
        except Exception:
            result.update(status="FAIL", error="UNEXPECTED_TEST_FAILURE_REDACTED")
        finally:
            cleanup_active = True
            signal.alarm(0)
            try:
                owned.cleanup()
                result["all_owned_processes_reaped"] = True
            except Exception:
                result.update(status="FAIL", error="OWNED_CLEANUP_INCOMPLETE", all_owned_processes_reaped=False)
            result["duration_seconds"] = time.monotonic() - started
            result["process_records"] = [{k: r.get(k) for k in ["operator", "kind", "pid", "start_ticks", "boot_id", "executable",
                "terminal", "exit_code", "termination_signal", "native_history_refusal_probe"]} for r in owned.records]
            result["private_key_scan"] = secret_scan(run, lab.encoded(result))
            lab.write_new(directory / "result.json", lab.encoded(result))
    print(json.dumps({"status": result["status"], "case": args.case, "run_id": run.manifest["run_id"],
                      "result": str(directory / "result.json"), "all_owned_processes_reaped": result["all_owned_processes_reaped"]}))
    return 0 if result["status"] == "PASS" else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception:
        print(json.dumps({"status": "FAIL", "error": "NATIVE_HISTORY_SETUP_OR_RESULT_FAILURE_REDACTED"}))
        sys.exit(1)
