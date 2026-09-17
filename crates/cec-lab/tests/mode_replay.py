#!/usr/bin/env python3
"""Finite reciprocal native payments and exact-path cold restoration (test only).

Two never-started guarded n1 runs are supplied after separate bounded init. Each
has fresh keys; no older lineage can be imported. Native payments are prepared
once by the separately reviewed encrypted-wallet fixture, whose actual reviewed
build is pinned below.

Only one run is active at a time. The whole descendant tree has two-CPU affinity;
the Rust native-observer boundary still uses its reviewed hard-pinned Go2 value.
Every copy, raw API input, wallet file, journal,
inventory, command log and process record stays under ignored owner-only .local.
No general recovery command, signing-policy change or benchmark is provided.
"""
import argparse
import base64
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time
import urllib.request
import uuid

ROOT = Path(os.environ.get("CEC_LAB_REPOSITORY", str(Path(__file__).resolve().parents[3]))).resolve()
os.environ["CEC_LAB_REPOSITORY"] = str(ROOT)
sys.dont_write_bytecode = True
DRIVER_SHA256 = "34c465fd660e4bab2040861c2dc61267f210bfc29de7a3ed48dacca60c9ffe12"
OWNERSHIP_SHA256 = "fe154c72a155595d13bd7331ff58c5b95b442192cf74eb9f6ea37e95feeecd1c"
CANDIDATE_SHA256 = "0e30afedccc3c8f1fd22ecb2d902d11aa2b51d2486a829d6de42c870b68c71e1"
# Actual locked Ironwood fixture build; qualified current driver/native candidate.
# Historical source, images and run histories retain their original identities.
FIXTURE_BINARY_SHA256 = "6b428d630f7066a2d1d8052f4017403095a5b815b3c20b2e2a95d4cf44b15e81"
FIXTURE_SOURCE_SHA256 = "dc9d589e34db4501737e649eb720e7e7f58809a203df31b27f308ab2bf45cb92"
COPY_SOURCE_SHA256 = "8f797eaeed98895c945c2214356028f3811a932a43355b0c7fd6f0c0e4f3ecbf"
MAX_PAYMENT = 512 * 1024
MAX_LOG = 1024 * 1024
MAX_RESPONSE = 2 * 1024 * 1024
MAX_HEALTH_RESPONSE = 64 * 1024
MAX_HEALTH_OBSERVATIONS = 1024
SUBSYSTEMS = {
    "cec-data": "validators/v000/cec-data",
    "cec-identity": "validators/v000/identity",
    "native-home": "validators/v000/comet-home",
    "native-guard": "validators/v000/native-guard",
}
SCOPE = ("two fresh guarded n1 lineages, genuine unchanged reciprocal-mode payments, "
         "latest-state exact-original-path cold copy with no intervening signing; "
         "not live backup, physical power loss, hostile total rollback or key migration")


class CaseFailure(Exception):
    pass


def require(condition, code):
    if not condition:
        raise CaseFailure(code)


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def absent(record):
    if record["boot_id"] != Path("/proc/sys/kernel/random/boot_id").read_text().strip():
        return True
    try:
        fields = Path(f"/proc/{record['pid']}/stat").read_text().rsplit(")", 1)[1].split()
        return fields[19] != record["start_ticks"]
    except FileNotFoundError:
        return True


def group_members(leader):
    """Inspect only identities in this retained direct child's new session."""
    rows = []
    for path in Path("/proc").iterdir():
        if not path.name.isdigit():
            continue
        try:
            fields = (path / "stat").read_text().rsplit(")", 1)[1].split()
        except FileNotFoundError:
            continue
        if fields[2] == fields[3] == str(leader):
            rows.append({"pid": int(path.name), "start_ticks": fields[19]})
    return rows


class Commands:
    """Own the unreaped session leader until every nested helper has stopped.

    waitid(WNOWAIT) observes completion without releasing the PID. On interruption
    the retained new-session group is terminated before wait/reap. No process-name
    search, port cleanup or unowned process-group termination is used.
    """
    def __init__(self, cold, directory):
        self.cold, self.directory = cold, directory
        self.rows, self.children = [], []

    def save(self):
        path = self.directory / "helper-processes.json"
        raw = self.cold.encoded({"schema": "cec-cold-helper-processes-v0", "processes": self.rows})
        temporary = self.directory / (".processes-" + uuid.uuid4().hex)
        self.cold.write_new(temporary, raw)
        os.replace(temporary, path)
        self.cold.sync_directory(path.parent)

    @staticmethod
    def finished(child):
        return os.waitid(os.P_PID, child.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is not None

    def stop(self, child, row):
        if child.returncode is not None:
            require(not group_members(child.pid), "REAPED_HELPER_LEFT_GROUP")
            return
        require(not absent(row), "HELPER_LEADER_IDENTITY_CHANGED")
        members = group_members(child.pid)
        if not self.finished(child) or any(x["pid"] != child.pid for x in members):
            os.killpg(child.pid, signal.SIGTERM)
            until = time.monotonic() + 3
            while time.monotonic() < until:
                if self.finished(child) and not any(x["pid"] != child.pid for x in group_members(child.pid)):
                    break
                time.sleep(0.05)
            else:
                require(not absent(row), "HELPER_LEADER_IDENTITY_CHANGED")
                os.killpg(child.pid, signal.SIGKILL)
        until = time.monotonic() + 3
        while time.monotonic() < until:
            if self.finished(child) and not any(x["pid"] != child.pid for x in group_members(child.pid)):
                break
            time.sleep(0.05)
        else:
            # Keep the leader unreaped, preserving the exact group authority for
            # the final cleanup attempt. Never reap while a helper remains alive.
            raise CaseFailure("HELPER_GROUP_CLEANUP_INCOMPLETE")
        code = child.wait(timeout=5)
        row.update(exit_code=code, terminal="OWNED_HELPER_REAPED")
        require(not group_members(child.pid) and absent(row), "HELPER_GROUP_CLEANUP_INCOMPLETE")
        self.save()

    def __call__(self, argv, log, timeout, workers=1):
        require(workers == 1 and 1 <= timeout <= 300 and not log.exists(), "BOUNDED_OWNED_COMMAND")
        require(Path(argv[0]).is_absolute(), "ABSOLUTE_HELPER_BINARY")
        self.cold.private(log.parent, True)
        child = None
        row = {"argv": list(argv), "executable": argv[0], "pid": None, "start_ticks": None,
               "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
               "log": str(log), "timeout_seconds": timeout, "terminal": None}
        started = time.monotonic()
        try:
            with log.open("xb") as output:
                child = subprocess.Popen(argv, cwd=ROOT, stdin=subprocess.DEVNULL, stdout=output,
                    stderr=subprocess.STDOUT, start_new_session=True,
                    env={**os.environ, "RAYON_NUM_THREADS": "1", "GOMAXPROCS": "1"})
                # Retain before closing the log or any /proc/record operation.
                self.children.append((child, row))
                row["pid"] = child.pid
                self.rows.append(row)
            fields = Path(f"/proc/{child.pid}/stat").read_text().rsplit(")", 1)[1].split()
            row["start_ticks"] = fields[19]
            require(fields[2] == fields[3] == str(child.pid), "OWNED_HELPER_SESSION")
            self.save()
            until = started + timeout
            while not self.finished(child):
                require(time.monotonic() < until, "OWNED_COMMAND_TIMEOUT")
                require(log.stat().st_size <= MAX_LOG, "OWNED_COMMAND_OUTPUT_LIMIT")
                time.sleep(0.05)
            require(log.stat().st_size <= MAX_LOG, "OWNED_COMMAND_OUTPUT_LIMIT")
            require(not any(x["pid"] != child.pid for x in group_members(child.pid)), "HELPER_LEFT_DESCENDANTS")
            self.stop(child, row)
            row.update(duration_seconds=time.monotonic()-started, log_sha256=digest(log))
            self.save()
            require(row["exit_code"] == 0, "OWNED_COMMAND_FAILED_PRIVATE_LOG")
            return dict(row)
        except BaseException:
            if child is not None:
                if row["start_ticks"] is None:
                    # An unreaped Popen remains the authority if recording failed.
                    os.killpg(child.pid, signal.SIGKILL)
                    child.wait(timeout=5)
                    row.update(exit_code=child.returncode, terminal="UNRECORDED_OWNED_HELPER_REAPED")
                else:
                    self.stop(child, row)
            raise

    def cleanup(self):
        failures = []
        for child, row in reversed(self.children):
            try:
                self.stop(child, row)
            except BaseException:
                failures.append("OWNED_HELPER_CLEANUP_FAILED")
        require(not failures and all(p.returncode is not None for p, _ in self.children), "HELPER_CLEANUP_INCOMPLETE")


class Fixture:
    def __init__(self, run, directory, cold, ownership, commands, helper):
        self.run, self.directory, self.cold = run, directory, cold
        self.commands, self.helper = commands, helper
        self.operator = run.manifest["validators"][0]
        self.owned = ownership.OwnedProcesses(run)
        self.budget = cold.CopyBudget()
        self.counter = 0
        self.health_observations = []
        self.health_started = time.monotonic()
        self.post_restore_wait = None
        self.payment = None
        self.tx = None
        self.run.spawn = self.spawn
        # Preserve the production verification/capture algorithm and substitute
        # only bounded process ownership for its subprocess.run helper boundary.
        self.run.lab.command = commands

    def spawn(self, node, kind, records):
        self.owned.records = records
        return self.owned.spawn(node, kind)[1]

    def start(self):
        require(all(p.returncode is not None for p, _ in self.owned.children), "START_REQUIRES_PRIOR_REAP")
        self.cold.stopped(self.run)
        status = self.run.start()
        require(status["ready"] and 1 <= status["nodes"][0]["health"]["height"] <= 4096,
                "GENUINE_NATIVE_READINESS")
        return status

    def stop(self):
        result = self.run.stop()
        require(result["status"] == "STOPPED" and result["history_preserved"], "NORMAL_STOP_RETAINS_HISTORY")
        self.owned.cleanup()
        require(all(p.returncode == 0 for p, r in self.owned.children if not r["native_history_refusal_probe"]),
                "NORMAL_CHILD_EXIT_REQUIRED")
        self.cold.stopped(self.run)

    def job(self, action, **extra):
        self.counter += 1
        stem = f"fixture-{self.counter:02}-{action}"
        job = {"schema": "cec-cold-mode-fixture-v0", "run": str(self.run.path),
               "run_id": self.run.manifest["run_id"], "manifest_sha256": self.run.manifest_hash,
               "action": action, "output": str(self.directory / (stem + "-result.json")),
               "transaction_ids": [], **extra}
        path = self.directory / (stem + "-job.json")
        self.cold.write_new(path, self.cold.encoded(job))
        self.commands([str(self.helper), "--input", str(path)], self.directory / (stem + ".log"), 180)
        return json.loads(self.cold.read(Path(job["output"]), MAX_RESPONSE), object_pairs_hook=self.cold.pairs)

    def prepare(self):
        self.payment = self.directory / "exact-payment.bin"
        value = self.job("prepare", sender="alice", recipient="recipient", amount=40,
                         payment_file=str(self.payment))
        require(value["status"] == "GENUINE_PAYMENT_PREPARED_AND_VERIFIED"
                and value["run_id"] == self.run.manifest["run_id"] and value["mode"] == self.run.manifest["mode"]
                and value["payment_sha256"] == digest(self.payment), "GENUINE_EXACT_SOURCE_PAYMENT")
        self.tx = value["tx_id_hex"]
        self.cold.read(self.payment, MAX_PAYMENT)
        return value

    def inspect(self, other_tx):
        path = self.run.path / "validators/v000/identity/cec-continuity.bin"
        journal = self.cold.cec_journal(path)
        value = self.job("inspect", expected_guard_sha256=journal["sha256"], transaction_ids=[self.tx, other_tx])
        require(value["status"] == "STOPPED_STORE_FULL_REPLAY_VALIDATED_WITHOUT_SIGNING"
                and value["continuity_unchanged"] and digest(path) == journal["sha256"], "INSPECTION_MUST_NOT_RECOVER_OR_SIGN")
        return value, journal

    def api(self, operation, *, expected_error=None, **fields):
        address = self.operator["api_address"]
        host, port = address.rsplit(":", 1)
        require(host == "127.0.0.1" and 0 < int(port) < 65536, "LOOPBACK_API_ONLY")
        request = urllib.request.Request("http://" + address + "/v0", method="POST",
            headers={"Content-Type": "application/json"}, data=self.cold.encoded({"operation": operation, **fields}))
        response_bound = MAX_HEALTH_RESPONSE if operation == "get_health" else MAX_RESPONSE
        with self.run.lab.OPENER.open(request, timeout=5) as response:
            raw = response.read(response_bound + 1)
        require(len(raw) <= response_bound, "API_RESPONSE_BOUND")
        value = json.loads(raw, object_pairs_hook=self.cold.pairs)
        if operation == "get_health":
            # External private controller only: retain even an error envelope or
            # malformed decoded value before applying the health predicates.
            require(len(self.health_observations) < MAX_HEALTH_OBSERVATIONS, "HEALTH_OBSERVATION_BOUND")
            sequence = len(self.health_observations) + 1
            path = self.directory / f"health-{sequence:04}.json"
            retained = self.cold.encoded({"sequence": sequence,
                "elapsed_monotonic_seconds": time.monotonic() - self.health_started,
                "response": value})
            self.cold.write_new(path, retained)
            self.health_observations.append({"sequence": sequence, "file": path.name,
                                             "sha256": hashlib.sha256(retained).hexdigest()})
        require(isinstance(value, dict), "API_ENVELOPE_MALFORMED")
        if expected_error is not None:
            require(value.get("ok") is False and value.get("code") == expected_error and value.get("data") is None,
                    "EXACT_API_REJECTION_REQUIRED")
            return {"operation": operation, "code": expected_error}
        require(value.get("ok") is True and value.get("code") is None and isinstance(value.get("data"), dict),
                "SUCCESSFUL_API_ENVELOPE")
        return value["data"]

    def payment_call(self, operation, path, **options):
        return self.api(operation, payment_b64=base64.b64encode(self.cold.read(path, MAX_PAYMENT)).decode(), **options)

    def health(self, *, require_ready=True):
        value = self.api("get_health")
        require(all(type(value.get(key)) is bool for key in ["ready", "signing_halted"])
                and type(value.get("height")) is int and 0 <= value["height"] <= 4096
                and all(type(value.get(key)) is int and 0 <= value[key] <= 2**64-1
                        for key in ["reserve_count", "reserve_budget", "backlog"])
                and isinstance(value.get("version_hashes"), dict), "HEALTH_FIELDS_MALFORMED")
        manifest = self.run.manifest
        require(value.get("config_hash_hex") == manifest["config_hash_hex"]
                and value.get("profile_id_hex") == manifest["profile_id_hex"]
                and value["version_hashes"].get("node_binary_sha256") == manifest["binaries"]["node"]["sha256"],
                "HEALTH_IDENTITY_MISMATCH")
        require(not value["signing_halted"], "HEALTH_SIGNING_HALTED")
        if require_ready:
            require(value["ready"], "READY_SAME_CONTEXT")
        return value

    def wait_restored_height(self, snapshot_height):
        started = time.monotonic()
        until = started + 60
        self.post_restore_wait = {"status": "RUNNING", "deadline_seconds": 60,
            "snapshot_height": snapshot_height, "first_observation": len(self.health_observations) + 1,
            "not_ready_observations": 0}
        try:
            while True:
                require(time.monotonic() < until, "EMPTY_NATIVE_CHECKPOINT_DID_NOT_ADVANCE_AFTER_RESTORE")
                value = self.health(require_ready=False)
                require(time.monotonic() < until, "EMPTY_NATIVE_CHECKPOINT_DID_NOT_ADVANCE_AFTER_RESTORE")
                if value["ready"] and value["height"] > snapshot_height:
                    self.post_restore_wait.update(status="PASS", ready_height=value["height"])
                    return
                if not value["ready"]:
                    self.post_restore_wait["not_ready_observations"] += 1
                time.sleep(0.1)
        except BaseException as error:
            self.post_restore_wait.update(status="FAIL", error=str(error) if isinstance(error, CaseFailure) else type(error).__name__)
            raise
        finally:
            self.post_restore_wait.update(last_observation=len(self.health_observations),
                                          duration_seconds=time.monotonic() - started)

    def unknown(self, tx):
        value = self.api("get_payment_status", tx_id_hex=tx)
        require(value["status"] == "UNKNOWN" and value.get("last_error") is None, "FOREIGN_PAYMENT_MUST_REMAIN_UNKNOWN")
        for kind in ["payment", "reservation_certificate", "publish_vote", "receipt"]:
            self.api("get_artifact", tx_id_hex=tx, kind=kind, expected_error="NOT_FOUND")
        require(self.health()["backlog"] == 0, "NO_SCHEDULED_FOREIGN_COLLECTOR")

    def wait_checkpoint(self, tx):
        until = time.monotonic() + 90
        while time.monotonic() < until:
            value = self.api("get_payment_status", tx_id_hex=tx)
            require(value.get("last_error") is None, "OWN_PAYMENT_COLLECTOR_FAILURE")
            if value["status"] == "CHECKPOINTED":
                return value
            time.sleep(0.1)
        raise CaseFailure("OWN_PAYMENT_CHECKPOINT_TIMEOUT")

    def replay(self, blocks, height, label):
        require(1 <= height <= 4096, "REPLAY_HEIGHT_BOUND")
        log = self.directory / (label + ".log")
        self.commands([self.run.binary("generator"), "__replay", str(self.run.path), str(blocks), str(height)], log, 300)
        value = json.loads(self.cold.read(log, MAX_LOG), object_pairs_hook=self.cold.pairs)
        require(value["status"] == "VERIFIED_SIGNED_FULL_REPLAY" and value["height"] == height, "FULL_NATIVE_REPLAY_REQUIRED")
        return value


def fast_unchanged(before, after, cold):
    left, old = before
    right, new = after
    fields = ["reserve_count", "reserve_budget", "signing_halted", "artifacts", "pending_votes",
              "root_hex", "tree_size", "burned_atomic", "spent_count"]
    require(all(left[k] == right[k] for k in fields), "REJECTED_PAYMENT_CHANGED_PRIVATE_LOGICAL_STATE")
    require(all(old["families"][k] == new["families"][k] for k in cold.FAST_FAMILIES),
            "REJECTED_PAYMENT_CHANGED_FAST_HISTORY_OR_OUTBOX")


def pristine(fixture):
    cold = fixture.cold
    with cold.ColdTransaction(fixture.run, fixture.directory / "pristine-control", fixture.budget):
        fixture.run.lab.Run(fixture.run.path)  # Revalidate immutable inputs while stopped locks are held.
        root = fixture.directory / "pristine-subsystems"
        root.mkdir(mode=0o700)
        for name, relative in SUBSYSTEMS.items():
            source = fixture.run.path / relative
            cold.copy_tree(source, root / name, cold.inventory(source), fixture.budget)
        cold.write_new(root / "PRISTINE-COPY.json", cold.encoded({"run_id": fixture.run.manifest["run_id"],
            "manifest_sha256": fixture.run.manifest_hash, "phase": "before_first_engine_start"}))


def rename_retained(cold, old, new):
    require(not new.exists() and not new.is_symlink(), "ABSENT_QUARANTINE_DESTINATION")
    os.rename(old, new)
    cold.sync_directory(old.parent)
    cold.sync_directory(new.parent)


def negative_copies(fixture, transaction):
    """One never-launched work copy, retained selected bytes per refused variant.

    The trusted backup is never mutated. Returning this work copy to its exact
    baseline is test preparation only, never repair of a runnable lineage. Every
    selected current/stale image and complete damaged inventory remains private.
    """
    cold = fixture.cold
    work = transaction.control / "negative-work-copy"
    cold.copy_tree(transaction.backup, work, transaction.expected, fixture.budget)
    cases = [("missing-cec-continuity", ["validators/v000/identity/cec-continuity.bin"], []),
             ("missing-native-journal", ["validators/v000/native-guard/journal.bin"], []),
             ("coherent-old-cec", [SUBSYSTEMS[k] for k in ["cec-data", "cec-identity"]], ["cec-data", "cec-identity"]),
             ("coherent-old-native", [SUBSYSTEMS[k] for k in ["native-home", "native-guard"]], ["native-home", "native-guard"])]
    results = []
    for label, selected, replacements in cases:
        transaction.validate(work, fixture.run.path)
        directory = transaction.control / label
        directory.mkdir(mode=0o700)
        before_children = (len(fixture.owned.children), len(fixture.commands.children))
        moved = []
        for index, relative in enumerate(selected):
            retained = directory / f"current-{index}"
            rename_retained(cold, work / relative, retained)
            moved.append((relative, retained))
        for name, relative in zip(replacements, selected):
            source = fixture.directory / "pristine-subsystems" / name
            cold.copy_tree(source, work / relative, cold.inventory(source), fixture.budget)
        damaged = cold.inventory(work)
        cold.write_new(directory / "damaged-inventory.json", cold.encoded(damaged))
        def unaffected(row):
            return not any(row["path"] == p or row["path"].startswith(p + "/") for p in selected)
        require([r for r in damaged["entries"] if unaffected(r)] ==
                [r for r in transaction.expected["entries"] if unaffected(r)], "SELECTIVE_COPY_CHANGED_COUNTERPART")
        try:
            transaction.validate(work, fixture.run.path)
        except cold.BackupFailure as error:
            require(str(error) == "BACKUP_INVENTORY_MISMATCH", "EXACT_INVENTORY_REFUSAL")
        else:
            raise CaseFailure("DAMAGED_BACKUP_ACCEPTED")
        require(before_children == (len(fixture.owned.children), len(fixture.commands.children)), "NO_CHILD_ON_COPY_REFUSAL")
        # Keep the stale selected bytes; put the original current bytes back by
        # rename, then prove the *whole* private work tree equals its baseline.
        for index, (relative, retained) in enumerate(moved):
            if replacements:
                rename_retained(cold, work / relative, directory / f"stale-{index}")
            rename_retained(cold, retained, work / relative)
        transaction.validate(work, fixture.run.path)
        results.append({"case": label, "status": "PASS", "code": "BACKUP_INVENTORY_MISMATCH",
                        "no_child_spawned": True, "unchanged_counterpart": True})
    before_children = (len(fixture.owned.children), len(fixture.commands.children))
    try:
        transaction.validate(transaction.backup, transaction.control / "unsupported-relocation")
    except cold.BackupFailure as error:
        require(str(error) == "RELOCATION_REFUSED", "EXACT_RELOCATION_REFUSAL")
    else:
        raise CaseFailure("RELOCATED_COPY_ACCEPTED")
    require(before_children == (len(fixture.owned.children), len(fixture.commands.children)), "NO_CHILD_ON_RELOCATION_REFUSAL")
    results.append({"case": "relocation", "status": "PASS", "code": "RELOCATION_REFUSED", "no_child_spawned": True})
    return results


def logical_retained(before, after, cold):
    fast_unchanged(before, after, cold)
    require(before[0] == after[0] and before[1]["sha256"] == after[1]["sha256"],
            "RESTORED_EXACT_STOPPED_HEAD_AND_PRIVATE_HISTORY")


def no_authority(fixture, captured, common):
    """Terminal damage to this fresh CEC lineage; never restore or resume it."""
    cold, run = fixture.cold, fixture.run
    directory = fixture.directory / "authority-loss"
    directory.mkdir(mode=0o700)
    with run.lock():
        cold.stopped(run)
        key = run.path / "validators/v000/identity/cec-signing-key.bin"
        state = run.path / "validators/v000/comet-home/data/priv_validator_state.json"
        journal = run.path / "validators/v000/native-guard/journal.bin"
        before = {str(p.relative_to(run.path)): digest(p) for p in [key, state, journal]}
        rename_retained(cold, run.path / "validators/v000/cec-data", directory / "retained-cec-data")
        rename_retained(cold, run.path / "validators/v000/identity/cec-continuity.bin", directory / "retained-cec-continuity.bin")
        cold.write_new(directory / "NO-RESUME.json", cold.encoded({"run_id": run.manifest["run_id"],
            "manifest_sha256": run.manifest_hash, "reason": "terminal missing-history authority test; never reconstruct private history"}))
        result = fixture.replay(captured, common["height"], "replay-without-private-authority")
        require(result == common, "PUBLIC_REPLAY_INDEPENDENT_OF_PRIVATE_AUTHORITY")
        process, record = fixture.owned.spawn(fixture.operator, "node", refusal_probe=True)
        code = process.wait(timeout=15)
        record.update(exit_code=code, terminal="EXPECTED_MISSING_CEC_HISTORY_REFUSAL")
        run.save_processes(fixture.owned.records)
        log = cold.read(run.path / record["log"], MAX_LOG)
        require(code != 0 and log.strip() == b"STORAGE_FAILURE", "EXPECTED_ORDINARY_NODE_STORAGE_FAILURE")
        require(all(digest(run.path / relative) == expected for relative, expected in before.items())
                and not (run.path / "validators/v000/cec-data").exists()
                and not (run.path / "validators/v000/identity/cec-continuity.bin").exists(),
                "NO_MISSING_HISTORY_RECONSTRUCTION_OR_SIGNING_ADVANCE")
        require(absent(record), "REFUSAL_CHILD_MUST_BE_REAPED")
    return {"status": "PASS", "public_replay": result, "ordinary_node_exit": code,
            "observed_code": "STORAGE_FAILURE", "never_resume_damaged_lineage": True,
            "attribution": "known removed private files plus unchanged production startup control flow; generic error alone is not an execution trace"}


def lifecycle(fixture, foreign, result):
    cold, run = fixture.cold, fixture.run
    before = fixture.inspect(foreign.tx)
    fixture.start()
    health_before = fixture.health()
    fixture.unknown(foreign.tx)
    rejected = [fixture.payment_call(operation, foreign.payment, expected_error="WRONG_NETWORK")
                for operation in ["dry_run", "submit_payment"]]
    fixture.unknown(foreign.tx)
    health_after = fixture.health()
    require(all(health_before[k] == health_after[k] for k in ["reserve_count", "reserve_budget", "backlog", "signing_halted"]),
            "WRONG_NETWORK_NO_LOCAL_RESERVATION_OR_COLLECTOR")
    fixture.stop()
    after = fixture.inspect(foreign.tx)
    fast_unchanged(before, after, cold)
    result["mode_replay"] = {"status": "PASS", "negative_calls": rejected,
        "foreign_id": foreign.tx, "unchanged_payment_sha256": digest(foreign.payment),
        "no_reservation_artifact_outbox_collector_or_spend": True,
        "scope": "genuine opposite-mode source context; fresh descriptors also have different keys/nonces, so this does not isolate mode alone"}

    fixture.start()
    # The live-copy refusal occurs before acquisition/copy of any signing data.
    child_count = len(fixture.owned.children), len(fixture.commands.children)
    try:
        with cold.ColdTransaction(run, fixture.directory / "refused-live-copy", fixture.budget):
            raise CaseFailure("LIVE_COLD_TRANSACTION_ACCEPTED")
    except cold.BackupFailure as error:
        require(str(error) == "LIVE_COPY_REFUSED", "EXACT_LIVE_COPY_REFUSAL")
    require(child_count == (len(fixture.owned.children), len(fixture.commands.children)), "NO_CHILD_ON_LIVE_COPY_REFUSAL")
    submitted = fixture.payment_call("submit_payment", fixture.payment)
    require(submitted["tx_id_hex"] == fixture.tx and submitted["status"] == "PENDING_UNKNOWN", "OWN_EXACT_PAYMENT_ADMITTED")
    checkpoint = fixture.wait_checkpoint(fixture.tx)
    if run.manifest["mode"] == "cec":
        for kind in ["reservation_certificate", "publish_vote", "receipt"]:
            value = fixture.api("get_artifact", tx_id_hex=fixture.tx, kind=kind)
            raw = base64.b64decode(value["artifact_b64"], validate=True)
            require(0 < len(raw) <= MAX_RESPONSE, "GENUINE_CEC_ARTIFACT")
            cold.write_new(fixture.directory / (kind + ".bin"), raw)
    else:
        for kind in ["reservation_certificate", "publish_vote", "receipt"]:
            fixture.api("get_artifact", tx_id_hex=fixture.tx, kind=kind, expected_error="NOT_FOUND")
    verification = run.verify()
    require(verification["status"] == "PASS" and verification["height"] >= checkpoint["checkpoint_height"], "OWN_SIGNED_CHECKPOINT_REPLAY")
    original_capture = run.path / verification["evidence"] / "v000"
    common = verification["verified"]
    fixture.stop()
    retained = fixture.inspect(foreign.tx)
    require(not retained[0]["pending_votes"], "COLD_FIXTURE_REQUIRES_QUIESCENT_DELIVERED_OUTBOX")
    own, other = retained[0]["artifacts"]
    require(own["tx_id_hex"] == fixture.tx and own["checkpointed"] and not other["checkpointed"]
            and all(not rows for rows in other["artifacts"].values()), "OWN_ONLY_MONETARY_CHECKPOINT")
    if run.manifest["mode"] == "cec":
        require(retained[0]["reserve_count"] > 0 and all(own["artifacts"][kind]
                for kind in ["reserve_vote", "publish_vote", "rc", "receipt"]), "CEC_RETAINED_GENUINE_VOTES_AND_CERTIFICATES")
    else:
        require(retained[0]["reserve_count"] == 0 and all(not own["artifacts"][kind]
                for kind in ["reserve_vote", "publish_vote", "rc", "receipt"]), "CONTROL_HAS_NO_FAST_VOTES_OR_CERTIFICATES")
    require(retained[0]["spent_count"] > before[0]["spent_count"]
            and int(retained[0]["burned_atomic"]) > int(before[0]["burned_atomic"]), "GENUINE_MONETARY_EFFECT")

    with cold.ColdTransaction(run, fixture.directory / "cold-control", fixture.budget) as transaction:
        run.lab.Run(run.path)  # Latest stopped snapshot must still match its immutable provenance.
        transaction.capture()
        refusals = negative_copies(fixture, transaction)
        restored = transaction.restore()
    # The byte equality was established before this production store open. Its
    # logical inspection may update RocksDB open metadata but cannot sign.
    logical_retained(retained, fixture.inspect(foreign.tx), cold)
    run.lab.Run(run.path)  # Full immutable provenance validation after restore.
    fixture.start()
    fixture.wait_restored_height(retained[0]["height"])
    later = run.verify()
    require(later["height"] > retained[0]["height"], "POST_RESTORE_LATER_SIGNED_CHECKPOINT")
    fixture.stop()
    newest = fixture.inspect(foreign.tx)
    fast_unchanged(retained, newest, cold)
    later_capture = run.path / later["evidence"] / "v000"
    prefix = fixture.replay(later_capture, common["height"], "post-restore-common-height")
    require(prefix == common and fixture.replay(original_capture, common["height"], "retained-original-common-height") == common,
            "COMMON_HEIGHT_NATIVE_REPLAY_EXACT_EQUALITY")
    result["cold_restore"] = {"status": "PASS", "restored": restored,
        "refusals": [{"case": "live-copy", "code": "LIVE_COPY_REFUSED", "status": "PASS", "no_child_spawned": True}, *refusals],
        "common_replay": common, "stopped_height_before_restore": retained[0]["height"],
        "later_replay": later["verified"], "retained_private_history_and_monetary_effects": True}
    if run.manifest["mode"] == "cec":
        result["observer_vs_authority"] = no_authority(fixture, later_capture, prefix)
    result["status"] = "PASS"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cec-run", type=Path, required=True)
    parser.add_argument("--control-run", type=Path, required=True)
    parser.add_argument("--fixture", type=Path, required=True)
    parser.add_argument("--controller", type=Path, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    require(all(isinstance(x, str) and len(x) == 64 for x in
            [FIXTURE_BINARY_SHA256, FIXTURE_SOURCE_SHA256, COPY_SOURCE_SHA256]), "SOURCE_ONLY_REVIEWED_FIXTURE_NOT_BUILT")
    require(digest(args.fixture) == FIXTURE_BINARY_SHA256, "REVIEWED_FIXTURE_BINARY_REQUIRED")
    require(digest(ROOT / "crates/cec-lab/examples/backup_mode_fixture.rs") == FIXTURE_SOURCE_SHA256,
            "REVIEWED_FIXTURE_SOURCE_REQUIRED")
    copy_source = ROOT / "crates/cec-lab/tests/cold_backup.py"
    require(digest(copy_source) == COPY_SOURCE_SHA256, "REVIEWED_COLD_COPY_SOURCE_REQUIRED")
    ownership_source = ROOT / "crates/cec-lab/tests/native_history_faults.py"
    require(digest(ownership_source) == OWNERSHIP_SHA256 and digest(ROOT / "scripts/cec-lab") == DRIVER_SHA256,
            "REVIEWED_CURRENT_DRIVER_AND_OWNERSHIP_REQUIRED")
    cold = load("reviewed_cold_copy", copy_source)
    ownership = load("reviewed_cold_owned_processes", ownership_source)
    helper = args.fixture.resolve(strict=True)
    cold.private(helper)
    require(helper == args.fixture.absolute() and helper.is_relative_to((ROOT / ".local").resolve(strict=True))
            and helper.stat().st_mode & 0o777 == 0o500, "PRIVATE_FROZEN_FIXTURE_BINARY_REQUIRED")
    allowed = sorted(os.sched_getaffinity(0))
    require(len(allowed) >= 2, "TWO_ALLOWED_LOGICAL_CPUS_REQUIRED")
    os.sched_setaffinity(0, allowed[:2])
    controller = args.controller.absolute()
    local = (ROOT / ".local").resolve(strict=True)
    require(controller.parent.resolve(strict=True) == controller.parent and controller.is_relative_to(local)
            and not controller.exists() and not controller.is_symlink(), "NEW_PRIVATE_CONTROLLER_REQUIRED")
    cold.private(controller.parent, True)
    controller.mkdir(mode=0o700)
    cold.write_new(controller / "CONTROLLER-SENTINEL.json", cold.encoded({"schema": "cec-cold-mode-controller-v0",
        "controller_id": uuid.uuid4().hex, "canonical_path": str(controller), "test_source_sha256": digest(Path(__file__))}))
    cold.write_new(controller / "operation.lock", b"")
    commands = Commands(cold, controller)
    fixtures = []
    result = {"schema": "cec-cold-mode-result-v0", "status": "RUNNING", "scope": SCOPE,
        "source_sha256": digest(Path(__file__)), "fixture_binary_sha256": FIXTURE_BINARY_SHA256,
        "fixture_source_sha256": FIXTURE_SOURCE_SHA256, "cold_copy_source_sha256": COPY_SOURCE_SHA256,
        "driver_sha256": DRIVER_SHA256, "ownership_helper_sha256": OWNERSHIP_SHA256,
        "cpu_affinity": sorted(os.sched_getaffinity(0)), "modes": [], "deferred_cleanup_signals": [],
        "bounds": {"prelude_seconds": 300, "per_mode_seconds": 600, "outer_required_seconds": 1800,
                   "copied_bytes_per_mode": cold.MAX_COPY_BYTES, "maximum_height": 4096, "replay_bytes": 256*1024**2,
                   "runtime_engine_gomaxprocs": 1, "rayon_threads_per_rust_process": 1,
                   "native_observer_internal_gomaxprocs": 2, "descendant_cpu_affinity_count": 2,
                   "health_response_bytes": MAX_HEALTH_RESPONSE,
                   "health_observations_per_mode": MAX_HEALTH_OBSERVATIONS}}
    cleaning = False
    def interrupted(number, _frame):
        if cleaning:
            result["deferred_cleanup_signals"].append(number)
            result["status"] = "FAIL"
        else:
            raise CaseFailure("FINITE_COLD_MODE_INTERRUPTED")
    for number in [signal.SIGINT, signal.SIGTERM, signal.SIGALRM]:
        signal.signal(number, interrupted)
    started = time.monotonic()
    with cold.file_lock(controller / "operation.lock"):
        try:
            signal.alarm(300)
            for mode, given in [("cec", args.cec_run), ("bft-control", args.control_run)]:
                path = given.resolve(strict=True)
                require(path.is_relative_to(local) and not controller.is_relative_to(path) and not path.is_relative_to(controller),
                        "DISJOINT_PRIVATE_RUN_AND_CONTROLLER")
                require(digest(path / "bin/cec-lab-driver.py") == DRIVER_SHA256, "FROZEN_CURRENT_DRIVER")
                lab = load("cold_mode_driver_" + str(len(fixtures)), path / "bin/cec-lab-driver.py")
                run = lab.Run(path)
                run.lab = lab
                require(run.manifest["mode"] == mode and len(run.manifest["validators"]) == 1
                        and run.manifest.get("guarded_engine", {}).get("candidate_lock_sha256") == CANDIDATE_SHA256,
                        "FRESH_GUARDED_N1_MODE_REQUIRED")
                require(not run.processes() and run.native_preflight(run.manifest["validators"][0])["height"] == 0
                        and not (path / "LOCAL-APP-TEST.json").exists(), "NEVER_STARTED_NATIVE_LINEAGE")
                require(all(run.manifest["resources"][key] == 1 for key in
                            ["proof_workers", "engine_workers", "node_proof_threads", "verification_workers", "collector_workers"]),
                        "ONE_WORKER_PER_COMPONENT")
                run.require_reference_signing()
                directory = controller / mode
                directory.mkdir(mode=0o700)
                cold.write_new(path / "COLD-BACKUP-MODE-TEST.json", cold.encoded({"run_id": run.manifest["run_id"],
                    "manifest_sha256": run.manifest_hash, "source_sha256": result["source_sha256"]}))
                fixture = Fixture(run, directory, cold, ownership, commands, helper)
                fixtures.append(fixture)
                result["modes"].append({"mode": mode, "run_id": run.manifest["run_id"], "manifest_sha256": run.manifest_hash,
                                        "guarded_engine": run.manifest["guarded_engine"], "status": "RUNNING"})
                result["modes"][-1]["prepared"] = fixture.prepare()
                pristine(fixture)
            require(fixtures[0].run.manifest["run_id"] != fixtures[1].run.manifest["run_id"]
                    and fixtures[0].run.manifest["config_hash_hex"] != fixtures[1].run.manifest["config_hash_hex"]
                    and fixtures[0].tx != fixtures[1].tx, "DISTINCT_NATIVE_SOURCE_CONTEXTS")
            keys = [json.loads(cold.read(f.run.path / "engine-genesis.json", 8*1024*1024),
                               object_pairs_hook=cold.pairs)["validators"][0]["pub_key"] for f in fixtures]
            require(keys[0] != keys[1]
                    and fixtures[0].operator["engine_node_id"] != fixtures[1].operator["engine_node_id"]
                    and digest(fixtures[0].run.path / "validators/v000/identity/cec-signing-key.bin") !=
                        digest(fixtures[1].run.path / "validators/v000/identity/cec-signing-key.bin"),
                    "FRESH_DISTINCT_CEC_AND_NATIVE_IDENTITIES")
            # Both unchanged source payments succeed at their own public DryRun
            # before either is submitted to the opposite context.
            for index, fixture in enumerate(fixtures):
                before = fixture.inspect(fixtures[1-index].tx)
                fixture.start()
                value = fixture.payment_call("dry_run", fixture.payment)
                require(value["status"] == "VALID_NOT_RESERVED" and value["tx_id_hex"] == fixture.tx,
                        "GENUINE_OWN_SOURCE_DRY_RUN_VALID_NOT_RESERVED")
                fixture.unknown(fixture.tx)
                fixture.stop()
                fast_unchanged(before, fixture.inspect(fixtures[1-index].tx), cold)
                result["modes"][index]["own_dry_run"] = {"status": "PASS", "code": "VALID_NOT_RESERVED", "no_reservation": True}
            for index, fixture in enumerate(fixtures):
                signal.alarm(600)
                mode_started = time.monotonic()
                lifecycle(fixture, fixtures[1-index], result["modes"][index])
                result["modes"][index]["duration_seconds"] = time.monotonic()-mode_started
            require(all(row["status"] == "PASS" for row in result["modes"]), "BOTH_FINITE_MODE_LIFECYCLES_REQUIRED")
            result["status"] = "PASS"
        except BaseException as error:
            result["status"] = "FAIL"
            # Underlying native/HTTP/filesystem errors stay in owner-only logs.
            result["error"] = str(error) if isinstance(error, (CaseFailure, cold.BackupFailure)) else type(error).__name__
        finally:
            cleaning = True
            signal.alarm(0)
            errors = []
            for fixture in reversed(fixtures):
                try:
                    fixture.owned.cleanup()
                    cold.stopped(fixture.run)
                except BaseException as error:
                    errors.append(type(error).__name__)
            try:
                commands.cleanup()
            except BaseException as error:
                errors.append(type(error).__name__)
            if errors:
                result["status"] = "FAIL"
                result["cleanup_errors"] = errors
            result["duration_seconds"] = time.monotonic()-started
            for fixture, mode_result in zip(fixtures, result["modes"]):
                mode_result["health_observations"] = fixture.health_observations
                mode_result["post_restore_wait"] = fixture.post_restore_wait
            result["processes"] = [row for fixture in fixtures for row in fixture.owned.records]
            result["helper_processes"] = commands.rows
            result["active_owned_processes"] = sum(not absent(row) for row in result["processes"] + commands.rows)
            if result["active_owned_processes"]:
                result["status"] = "FAIL"
            cold.write_new(controller / "result.json", cold.encoded(result))
    print(json.dumps({"status": result["status"], "evidence": str(controller / "result.json"),
                      "active_owned_processes": result["active_owned_processes"]}, sort_keys=True))
    return 0 if result["status"] == "PASS" else 1


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as error:
        print(json.dumps({"status": "FAIL", "stage": "preflight", "error": type(error).__name__}), file=sys.stderr)
        raise SystemExit(1)
