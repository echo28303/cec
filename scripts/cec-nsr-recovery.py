#!/usr/bin/env python3
"""Supplementary original-state NSR sender loss and guarded backup recovery.

Never initialize a network, replace frozen roles, reset history, or relabel the
old capacity result. Private continuation records are not portable exports.
"""
import argparse
import base64
import contextlib
import hashlib
import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path
import re
import signal
import stat
import subprocess
import sys
import time
import urllib.request

HEX = re.compile(r"[0-9a-f]{64}\Z")
NAME = re.compile(r"[a-z][a-z0-9-]{0,63}\Z")
SOURCES = ("scripts/cec-lab", "scripts/cec-nsr.py", "scripts/cec-nsr-faults.py",
           "scripts/cec-nsr-reliability.py", "scripts/cec_artifacts.py",
           "scripts/cec-p1-native.py", "scripts/cec-net-exec.py")
HELPER_SOURCES = ("crates/cec-lab/examples/a4_successor_wallet_recovery.rs",
                  "crates/cec-wallet/src/lib.rs", "crates/cec-abci/src/genesis.rs",
                  "Cargo.lock", "artifacts/crypto-profile.json", "artifacts/crypto-lock.json")
JOB_KEYS = {"schema", "action", "config", "private_directory", "history_directory",
            "height", "tx_id_hex", "request", "output", "disconnect_timeout_seconds"}


SAFE_FAILURE_CODES = frozenset({
    'RECOVERY_ACTION',
    'RECOVERY_API_ENVELOPE',
    'RECOVERY_BACKUP_DEADLINE',
    'RECOVERY_BACKUP_GENERATION',
    'RECOVERY_BACKUP_OUTPUT_BOUND',
    'RECOVERY_CAPTURE_BYTE_BOUND',
    'RECOVERY_CAPTURE_CATCHUP_DEADLINE',
    'RECOVERY_CAPTURE_ENCODING_BOUND',
    'RECOVERY_CAPTURE_HEIGHT',
    'RECOVERY_CAPTURE_WAIT_BOUND',
    'RECOVERY_CHECKPOINT_DEADLINE',
    'RECOVERY_COMPATIBLE_HEIGHT',
    'RECOVERY_CONTINUATION_INCOMPLETE',
    'RECOVERY_CROSS_NODE_REPLAY',
    'RECOVERY_DAMAGED_LINEAGE',
    'RECOVERY_DECLARED_BALANCE_BINDING',
    'RECOVERY_DECLARED_COMPLETE_COUNTS',
    'RECOVERY_DECLARED_DEADLINE',
    'RECOVERY_DECLARED_FORTY_REQUEST',
    'RECOVERY_DECLARED_RECEIPT_WAIT',
    'RECOVERY_DECLARED_REQUEST_BINDING',
    'RECOVERY_DISTINCT_WALLETS',
    'RECOVERY_DUPLICATE_KEY',
    'RECOVERY_ENTRY_BYTES',
    'RECOVERY_ENTRY_COUNT',
    'RECOVERY_EXACT_ALTERNATE_PAYMENT',
    'RECOVERY_EXACT_HELPER_BUILD_REQUIRED',
    'RECOVERY_EXACT_ONCE',
    'RECOVERY_EXACT_WALLET_BALANCE',
    'RECOVERY_EXTERNAL_CONTEXT',
    'RECOVERY_FINITE_BUDGET',
    'RECOVERY_GUARDED_BACKUP_RESCAN',
    'RECOVERY_HELPER_COMMAND',
    'RECOVERY_HELPER_FAILED',
    'RECOVERY_HELPER_QUALIFICATION',
    'RECOVERY_IMMUTABLE_HELPER_IMAGE',
    'RECOVERY_INDEPENDENT_RECEIPT',
    'RECOVERY_INPUT_BOUND',
    'RECOVERY_INPUT_CHANGED',
    'RECOVERY_INTERRUPTED',
    'RECOVERY_ISOLATED_NETNS',
    'RECOVERY_JOB_FIELDS',
    'RECOVERY_JOB_SHAPE',
    'RECOVERY_LEASE_CONTEXT',
    'RECOVERY_LEASE_MANIFEST_CHANGED',
    'RECOVERY_LEASE_OWNER_CHANGED',
    'RECOVERY_LOOPBACK_ROUTE',
    'RECOVERY_NAMESPACE_IMAGE_CHANGED',
    'RECOVERY_NAMESPACE_IMMUTABLE_IMAGE',
    'RECOVERY_NAMESPACE_ROLE_PIN',
    'RECOVERY_NEW_EVIDENCE_SCOPE',
    'RECOVERY_NONFINITE',
    'RECOVERY_OLD_RESULT_OR_MANIFEST_CHANGED',
    'RECOVERY_ORIGINAL_EVIDENCE_SCOPE',
    'RECOVERY_ORIGINAL_FILE_BINDING',
    'RECOVERY_ORIGINAL_FILE_PIN',
    'RECOVERY_ORIGINAL_MANIFEST_PIN',
    'RECOVERY_ORIGINAL_N9',
    'RECOVERY_ORIGINAL_POPULATION_BINDING',
    'RECOVERY_OUTPUT_BOUND',
    'RECOVERY_PAYMENT_STATUS_ERROR',
    'RECOVERY_PLAN_SCHEMA',
    'RECOVERY_PREFIX_CANONICAL_TRANSITION',
    'RECOVERY_PREFIX_CENSUS',
    'RECOVERY_PREFIX_CHANGED',
    'RECOVERY_PREFIX_PIN',
    'RECOVERY_PREFIX_REPLAY_REQUIRED',
    'RECOVERY_PREFIX_SIGNED_CONTEXT',
    'RECOVERY_PRIVATE_PATH',
    'RECOVERY_READY_N9',
    'RECOVERY_RECEIPT_API_ERROR',
    'RECOVERY_RECEIPT_ARTIFACT_BINDING',
    'RECOVERY_RECEIPT_ARTIFACT_BYTES',
    'RECOVERY_RECEIPT_AVAILABILITY_DEADLINE',
    'RECOVERY_RECEIPT_RESPONSE_BOUND',
    'RECOVERY_RECEIPT_WAIT_SHAPE',
    'RECOVERY_REQUEST_ORIGINAL_RUN_SCOPE',
    'RECOVERY_REQUIRES_INTACT_COMPLETED_ORIGINAL',
    'RECOVERY_REQUIRES_STOPPED',
    'RECOVERY_RUNTIME_PROVENANCE',
    'RECOVERY_RUNTIME_ROLE_PIN',
    'RECOVERY_SENDER_ADMISSION',
    'RECOVERY_SENDER_ADMISSION_DEADLINE',
    'RECOVERY_SENDER_ADMISSION_FILE_BINDING',
    'RECOVERY_SENDER_BIRTH',
    'RECOVERY_SENDER_CHILDREN_UNKNOWN',
    'RECOVERY_SENDER_DISCONNECT_ACK',
    'RECOVERY_SENDER_DISCONNECT_DEADLINE',
    'RECOVERY_SENDER_EARLY_EXIT',
    'RECOVERY_SENDER_NOT_ALIVE_ALONE',
    'RECOVERY_SIGNED_PREFIX_REWIND',
    'RECOVERY_SOURCE_CHANGED',
    'RECOVERY_SOURCE_MANIFEST',
    'RECOVERY_START_NOT_READY',
    'RECOVERY_STRICT_REPLAY',
    'RECOVERY_VALUE_FEE_CONSERVATION',
})


class Refused(RuntimeError):
    pass


def need(ok, code):
    if not ok:
        raise Refused(code)


def safe_failure_code(error):
    """Retain known fixed diagnostics; never disclose exception text."""
    return str(error) if isinstance(error, Refused) and str(error) in SAFE_FAILURE_CODES else "RECOVERY_CONTINUATION_INCOMPLETE"


def sha(path):
    with Path(path).open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def encoded(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)+"\n").encode()


def private(path, directory=False):
    path = Path(path)
    info = path.lstat()
    need(path.is_absolute() and path.resolve(strict=True) == path
         and info.st_uid == os.getuid() and info.st_mode & 0o077 == 0
         and (stat.S_ISDIR(info.st_mode) if directory else
              stat.S_ISREG(info.st_mode) and info.st_nlink == 1), "RECOVERY_PRIVATE_PATH")
    return path


def raw_read(path, maximum):
    path = private(path)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        need(before.st_size <= maximum, "RECOVERY_INPUT_BOUND")
        raw = stream.read(maximum+1)
        after = os.fstat(stream.fileno())
        need(len(raw) == before.st_size <= maximum and
             (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns)
             == (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns),
             "RECOVERY_INPUT_CHANGED")
    return raw


def read(path, maximum=1024**2):
    def pairs(rows):
        value = {}
        for key, item in rows:
            need(key not in value, "RECOVERY_DUPLICATE_KEY")
            value[key] = item
        return value
    return json.loads(raw_read(path, maximum), object_pairs_hook=pairs,
                      parse_constant=lambda _: (_ for _ in ()).throw(Refused("RECOVERY_NONFINITE")))


def write(path, value):
    path = Path(path)
    private(path.parent, True)
    raw = encoded(value)
    need(len(raw) <= 64*1024**2, "RECOVERY_OUTPUT_BOUND")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(raw); stream.flush(); os.fsync(stream.fileno())


def directory(path):
    Path(path).mkdir(mode=0o700)
    return private(path, True)


def load(path, name):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    value = importlib.util.module_from_spec(spec); sys.modules[name] = value
    loader.exec_module(value)
    return value


def source_match(repository, manifest, names):
    need(type(manifest) is dict, "RECOVERY_SOURCE_MANIFEST")
    for name in names:
        need(HEX.fullmatch(manifest.get(name, "")) is not None
             and sha(repository/name) == manifest[name], "RECOVERY_SOURCE_CHANGED")


def setup_owned_namespace(repository, provenance, store):
    """Use the exact qualified immutable P1 role for loopback and capability drop.

    A new network namespace starts with lo down. No runtime launch or readiness
    deadline changes can replace the maintained explicit namespace preparation.
    """
    namespace = os.stat("/proc/self/ns/net")
    parent = os.environ.get("CEC_NSR_RECOVERY_PARENT_NETNS")
    need(parent is not None and parent != f"{namespace.st_dev}:{namespace.st_ino}",
         "RECOVERY_ISOLATED_NETNS")
    manifest = provenance.get("source_manifest")
    source_match(repository, manifest, ("scripts/cec-p1-native.py", "scripts/cec-net-exec.py"))
    role = provenance.get("role_producers", {}).get("auxiliary", {}).get("p1_harness")
    need(type(role) is dict and role.get("producer") == "CURRENT_MAINTAINED_SCRIPT"
         and role.get("compiled_input") is False and type(role.get("bytes")) is int
         and 1 <= role["bytes"] <= 4*1024**2 and HEX.fullmatch(role.get("sha256", ""))
         and role["sha256"] == manifest["scripts/cec-p1-native.py"], "RECOVERY_NAMESPACE_ROLE_PIN")
    image = Path(store.verify(role["sha256"], role["bytes"]))
    need(image.is_absolute() and not image.is_symlink() and image.is_file()
         and image.stat().st_mode & 0o222 == 0 and sha(image) == role["sha256"],
         "RECOVERY_NAMESPACE_IMMUTABLE_IMAGE")
    helper = load(image, "nsr_recovery_namespace_helpers")
    helper.namespace_setup(repository)
    need(sha(image) == role["sha256"], "RECOVERY_NAMESPACE_IMAGE_CHANGED")
    source_match(repository, manifest, ("scripts/cec-p1-native.py", "scripts/cec-net-exec.py"))
    return dict(role="p1_harness", sha256=role["sha256"], bytes=role["bytes"],
                namespace_setup="MAINTAINED_LOOPBACK_AND_CAPABILITY_DROP")


def job(action, config, folder, request=None, tx="", history=None, height=None):
    need(action in ("sender_send_wait", "sender_wait", "backup_rescan"), "RECOVERY_ACTION")
    need((action == "sender_send_wait" and request is not None and tx == "")
         or (action == "sender_wait" and request is None and HEX.fullmatch(tx))
         or (action == "backup_rescan" and request is not None and HEX.fullmatch(tx)
             and type(height) is int and 1 <= height <= 4096 and history is not None), "RECOVERY_JOB_SHAPE")
    value = dict(schema="cec-a4-successor-wallet-recovery-job-v1", action=action,
                 config=str(config), private_directory=str(folder),
                 history_directory=str(history) if history is not None else None,
                 height=height, tx_id_hex=tx, request=str(request) if request is not None else None,
                 output=str(folder/"result.json"),
                 disconnect_timeout_seconds=None if action == "backup_rescan" else 300)
    need(set(value) == JOB_KEYS, "RECOVERY_JOB_FIELDS")
    return value


def continuation_run_type(lab):
    """Keep the real maintained flock across nested maintained lifecycle calls.

    No method substitution or context guard clearing: outside this one owning
    scope the ordinary Run lock applies. Inside it the same owner, original
    canonical directory/inode and immutable manifest must still match.
    """
    class ContinuationRun(lab.Run):
        _continuation_owner = None

        def lease_identity(self):
            info = private(self.path, True).stat()
            need(sha(self.path/"manifest.json") == self.manifest_hash, "RECOVERY_LEASE_MANIFEST_CHANGED")
            return (str(self.path), info.st_dev, info.st_ino, info.st_uid, self.manifest_hash, os.getpid())

        @contextlib.contextmanager
        def continuation(self):
            need(self._continuation_owner is None and self._context is None, "RECOVERY_LEASE_CONTEXT")
            with super().lock():
                self._continuation_owner = self.lease_identity()
                try:
                    yield
                finally:
                    self._continuation_owner = None

        @contextlib.contextmanager
        def lock(self, exclusive=True):
            if self._continuation_owner is None:
                with super().lock(exclusive=exclusive):
                    yield
            else:
                need(exclusive and self._continuation_owner == self.lease_identity(), "RECOVERY_LEASE_OWNER_CHANGED")
                yield
    return ContinuationRun


def stopped(run):
    need(all(not run.check_process(row) for row in run.processes()), "RECOVERY_REQUIRES_STOPPED")
    need(not (run.path/"NSR-DAMAGED-LINEAGE.json").exists(), "RECOVERY_DAMAGED_LINEAGE")


def validate_run(run, provenance):
    need(run.manifest.get("mode") == "cec" and len(run.manifest.get("validators", [])) == 9
         and run.manifest.get("native_signing_guard_version") == 1, "RECOVERY_ORIGINAL_N9")
    producers = provenance.get("role_producers", {}).get("runtime", {})
    for role, row in run.manifest["binaries"].items():
        need(role in producers and row["sha256"] == producers[role]["sha256"], "RECOVERY_RUNTIME_ROLE_PIN")
    stopped(run)
    for operator in run.manifest["validators"]:
        run.native_preflight(operator)


PLAN_KEYS = {"schema", "original_result", "original_plan", "original_manifest_sha256",
             "expected_planned", "expected_completed", "expected_warmup", "sender_wallet",
             "recipient_wallet", "request_sha256", "request_amount_atomic",
             "expected_balances_atomic", "receipt_wait_seconds"}


def require_prior_result(value, plan, original_plan):
    need(type(value) is dict and value.get("schema") == "cec-nsr-native-result-v1"
         and value.get("status") == "PASS" and value.get("planned") == plan["expected_planned"]
         and type(value.get("planned")) is int and value.get("completed_unique") == plan["expected_completed"]
         and type(value.get("completed_unique")) is int and value.get("cleanup") == "STOPPED"
         and type(value.get("owned_survivors")) is int and value["owned_survivors"] == 0
         and value.get("verified_replay") == "PASS" and value.get("endpoints_complete") is True
         and value.get("counter_status") == "PASS" and value.get("privacy_status") == "PASS"
         and value.get("private_history_unchanged") == "PASS"
         and value.get("plan_sha256") == plan["original_plan"]["sha256"],
         "RECOVERY_REQUIRES_INTACT_COMPLETED_ORIGINAL")
    economic = value.get("value_checks")
    need(type(economic) is dict and economic.get("status") == "PASS"
         and economic.get("committed_unique_entries") == plan["expected_completed"]+plan["expected_warmup"]
         and type(original_plan) is dict and original_plan.get("count") == plan["expected_planned"]
         and type(original_plan.get("count")) is int and original_plan.get("population") == "E2E"
         and original_plan.get("mode") == "cec" and original_plan.get("faults") == [],
         "RECOVERY_ORIGINAL_POPULATION_BINDING")


def bind_original(run, plan_path, sender, recipient, request):
    plan = read(plan_path, 65536)
    need(type(plan) is dict and set(plan) == PLAN_KEYS and plan["schema"] == "cec-nsr-recovery-plan-v1",
         "RECOVERY_PLAN_SCHEMA")
    need(type(plan["expected_planned"]) is int and 1 <= plan["expected_planned"] <= 1000000
         and type(plan["expected_completed"]) is int and plan["expected_completed"] == plan["expected_planned"]
         and type(plan["expected_warmup"]) is int and plan["expected_warmup"] == 1,
         "RECOVERY_DECLARED_COMPLETE_COUNTS")
    need(plan["original_manifest_sha256"] == run.manifest_hash
         and HEX.fullmatch(plan["original_manifest_sha256"]), "RECOVERY_ORIGINAL_MANIFEST_PIN")
    pins = {str(private(plan_path)):sha(plan_path)}
    values = {}
    for role, filename in (("original_result","result.json"),("original_plan","run-plan.json")):
        row = plan[role]
        need(type(row) is dict and set(row) == {"path","sha256"} and type(row["sha256"]) is str
             and HEX.fullmatch(row["sha256"]), "RECOVERY_ORIGINAL_FILE_BINDING")
        path = private(row["path"])
        need(path == run.path/"evidence/nsr"/filename, "RECOVERY_ORIGINAL_EVIDENCE_SCOPE")
        raw = raw_read(path, 4*1024**2)
        need(hashlib.sha256(raw).hexdigest() == row["sha256"], "RECOVERY_ORIGINAL_FILE_PIN")
        pins[str(path)] = row["sha256"]
        values[role] = read(path,4*1024**2)
    require_prior_result(values["original_result"], plan, values["original_plan"])
    need(plan["sender_wallet"] == sender and plan["recipient_wallet"] == recipient
         and plan["request_sha256"] == sha(request) and type(plan["request_amount_atomic"]) is int
         and plan["request_amount_atomic"] == 40 and read(request,65536).get("amount") == 40,
         "RECOVERY_DECLARED_REQUEST_BINDING")
    balances = plan["expected_balances_atomic"]
    need(type(balances) is dict and set(balances) == {"sender_before","sender_after","recipient_before","recipient_after"}
         and all(type(v) is str and re.fullmatch(r"0|[1-9][0-9]{0,19}",v) and int(v) <= 2**64-1
                 for v in balances.values())
         and int(balances["sender_before"]) == plan["expected_completed"]*100
         and int(balances["sender_after"]) == int(balances["sender_before"])-41
         and balances["recipient_before"] == "0" and balances["recipient_after"] == "40",
         "RECOVERY_DECLARED_BALANCE_BINDING")
    need(type(plan["receipt_wait_seconds"]) is int and 1 <= plan["receipt_wait_seconds"] <= 180,
         "RECOVERY_DECLARED_RECEIPT_WAIT")
    pins.update({str(run.path/name):sha(run.path/name) for name in ("manifest.json","manifest.sha256")})
    pins[str(request)] = sha(request)
    return plan, pins


class Adapter:
    def __init__(self, nsr, lab, faults, reliability, run, commands, helper, output, whole_seconds):
        self.nsr, self.lab, self.faults, self.reliability = nsr, lab, faults, reliability
        self.run, self.commands, self.helper, self.output = run, commands, helper, output
        self.deadline = time.monotonic()+whole_seconds
        self.sender = None
        self.counter = 0
        self.wallet_height = 0
        self.replay_bindings = {}
        self.failure_stage = "ORIGINAL_BINDING"
        self.result = dict(schema="cec-nsr-original-state-recovery-v1", status="RUNNING",
                           native_initializers=0, original_manifest_sha256=run.manifest_hash,
                           original_measurement_relabelled=False, private_history_reset=False,
                           privacy_status="NOT_RUN", stages={}, cleanup="NOT_RUN",
                           interrupted_fetch="NOT_RUN_CONTROLLED_COMPONENT_GAP",
                           rc_only_takeover="NOT_RUN_DECLARED_LIFECYCLE_GAP")

    def remaining(self, ceiling=300):
        left = int(self.deadline-time.monotonic())
        need(left >= 1, "RECOVERY_DECLARED_DEADLINE")
        return min(ceiling, left)

    def mark(self, name, value):
        self.result["stages"][name] = value
        write(self.output/(name+".json"), value)

    def sender_launch(self, job_path):
        folder = directory(self.commands.directory/"held-sender")
        output = error = process = None
        images = {role:[os.stat(path).st_dev, os.stat(path).st_ino]
                  for role,path in {"recovery":self.helper, "observer":self.run.binary("helper")}.items()}
        try:
            output = (folder/"stdout").open("xb"); error = (folder/"stderr").open("xb")
            env = {**os.environ, "CEC_LAB_REPOSITORY": str(self.commands.repository),
                   "RAYON_NUM_THREADS": "2", "GOMAXPROCS": "1"}
            record = dict(label="held-sender", started_ns=time.monotonic_ns(),
                          start_ticks=None, trusted_popen_session=True, replay_group=True,
                          failure_code=None, image_inodes=images,
                          boot_id=Path("/proc/sys/kernel/random/boot_id").read_text().strip())
            process = subprocess.Popen([self.helper, "--input", str(job_path)],
                cwd=self.commands.repository, env=env, stdin=subprocess.PIPE,
                stdout=output, stderr=error, start_new_session=True)
            record["pid"] = process.pid
            self.sender = (process, folder, output, error, record)
            self.commands.active.append(self.sender)
            state = self.nsr.replay_stat(process.pid)
            need(state is not None and state["group"] == state["session"] == process.pid,
                 "RECOVERY_SENDER_BIRTH")
            record["start_ticks"] = state["start_ticks"]
            write(folder/"active.json", record)
        except BaseException:
            if process is not None and self.sender is None:
                record["pid"] = process.pid
                self.sender = (process, folder, output, error, record)
                self.commands.active.append(self.sender)
            if process is None:
                for stream in (output, error):
                    if stream is not None: stream.close()
            raise

    def sender_alive_alone(self):
        process, _, _, _, record = self.sender
        self.nsr.replay_kernel_anchor(process, record)
        rows = self.nsr.replay_group_members(process.pid)
        need(len(rows) == 1 and rows[0]["pid"] == process.pid and rows[0]["state"] != "Z"
             and rows[0]["start_ticks"] == record["start_ticks"], "RECOVERY_SENDER_NOT_ALIVE_ALONE")

    def await_admitted(self, path):
        until = time.monotonic()+self.remaining(120)
        while time.monotonic() < until:
            need(os.waitid(os.P_PID, self.sender[0].pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is None,
                 "RECOVERY_SENDER_EARLY_EXIT")
            # The helper flushes its admitted stdout only after the complete
            # fsynced job result. An existing partially written file alone is
            # not permission to read or classify the wallet admission.
            marker = raw_read(self.sender[1]/"stdout", 65536)
            if Path(path).exists() and marker.endswith(b"\n"):
                try:
                    value = read(path, 65536)
                except json.JSONDecodeError:
                    time.sleep(0.02); continue
                need(value.get("schema") == "cec-a4-successor-sender-admitted-v1"
                     and HEX.fullmatch(value.get("tx_id_hex", "")) and value.get("state") == "PENDING_UNKNOWN"
                     and value.get("admission_reported") is True and value.get("retry_exact_bytes") is True
                     and value.get("awaiting_explicit_disconnect") is True
                     and value.get("owned_sender_pid") == self.sender[0].pid, "RECOVERY_SENDER_ADMISSION")
                need(len(marker.splitlines()) == 1 and json.loads(marker) == value,
                     "RECOVERY_SENDER_ADMISSION_FILE_BINDING")
                self.sender_alive_alone()
                return value
            time.sleep(0.05)
        raise Refused("RECOVERY_SENDER_ADMISSION_DEADLINE")

    def disconnect(self, tx):
        self.sender_alive_alone()
        process, folder, _, _, record = self.sender
        process.stdin.write(encoded(dict(schema="cec-a4-successor-disconnect-v1", command="disconnect")))
        process.stdin.flush(); process.stdin.close()
        until = time.monotonic()+self.remaining(15)
        while time.monotonic() < until:
            done = os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
            if done is not None:
                self.nsr.replay_kernel_anchor(process, record)
                rows = self.nsr.replay_group_members(process.pid)
                need(len(rows) == 1 and rows[0]["pid"] == process.pid and rows[0]["state"] == "Z",
                     "RECOVERY_SENDER_CHILDREN_UNKNOWN")
                break
            time.sleep(0.02)
        else:
            raise Refused("RECOVERY_SENDER_DISCONNECT_DEADLINE")
        # The admitted helper had no children, and the acknowledged terminal
        # session still contains only its unreaped leader. Its two fixed JSON
        # lines have a separate decoder; ordinary direct-child reaping is safe.
        record.pop("replay_group")
        terminal = self.commands.finish(self.sender)
        lines = raw_read(folder/"stdout", 65536).splitlines()
        need(terminal["exit_code"] == 0 and not raw_read(folder/"stderr", 65536)
             and len(lines) == 2 and json.loads(lines[-1]) == dict(
                 schema="cec-a4-successor-sender-disconnected-v1", tx_id_hex=tx, outcome="NORMAL_EXIT"),
             "RECOVERY_SENDER_DISCONNECT_ACK")
        # A waitable original Popen child has now been reaped; no PID-based signal follows.
        record.update(reaped=True, identity_absent=True)
        self.mark("sender_after_publication_closed", dict(pid=record["pid"], start_ticks=record["start_ticks"],
            exit_code=terminal["exit_code"], reaped=True, identity_absent=True, observed_ns=time.monotonic_ns()))

    def balance(self, config, expected, label):
        row = self.helper_command(label, [self.run.binary("wallet"),"status","--config",str(config)],
                                  self.run.binary("wallet"),120)
        value = row.get("value")
        need(row.get("exit_code") == 0 and row.get("timed_out") is False and type(value) is dict
             and value.get("balances_atomic") == {"SPENDABLE":expected,"FINAL_NOT_YET_SPENDABLE":"0",
                 "PENDING":"0","GUARDED_SEED_RECOVERY":"0"} and value.get("pending_tx_ids") == [] and type(value.get("height")) is int
             and 1 <= value["height"] <= 4096,
             "RECOVERY_EXACT_WALLET_BALANCE")
        self.wallet_height = max(self.wallet_height,value["height"])
        self.mark(label, dict(status="PASS",balances_atomic=value["balances_atomic"],verified_height=value["height"]))
        return value["height"]

    def receipt_probe(self, index, tx, timeout):
        # The maintained request wrapper deliberately erases remote error codes.
        # Use its same loopback-only OPENER and framing limit for this one fixed
        # read, preserving exactly NOT_FOUND while refusing every other error.
        need(getattr(self.run,"_context",None) is None, "RECOVERY_EXTERNAL_CONTEXT")
        address = self.run.manifest["validators"][index]["api_address"]
        host, port = address.rsplit(":",1)
        need(host == "127.0.0.1" and 0 < int(port) < 65536, "RECOVERY_LOOPBACK_ROUTE")
        query = urllib.request.Request("http://"+address+"/v0", headers={"Content-Type":"application/json"},
            data=self.lab.encoded(dict(operation="get_artifact",tx_id_hex=tx,kind="receipt")),method="POST")
        with self.lab.OPENER.open(query,timeout=timeout) as response:
            raw = response.read(self.lab.MAX_RESPONSE+1)
        need(len(raw) <= self.lab.MAX_RESPONSE, "RECOVERY_RECEIPT_RESPONSE_BOUND")
        value = json.loads(raw,object_pairs_hook=self.lab.pairs,
                           parse_constant=lambda _: (_ for _ in ()).throw(Refused("RECOVERY_NONFINITE")))
        need(type(value) is dict and set(value) == {"ok","code","data"} and type(value["ok"]) is bool,
             "RECOVERY_API_ENVELOPE")
        if value == {"ok":False,"code":"NOT_FOUND","data":None}:
            return False
        need(value["ok"] is True and value["code"] is None and type(value["data"]) is dict,
             "RECOVERY_RECEIPT_API_ERROR")
        artifact = value["data"]
        need(artifact.get("tx_id_hex") == tx and artifact.get("kind") == "receipt"
             and type(artifact.get("artifact_b64")) is str and len(artifact["artifact_b64"]) <= 87384,
             "RECOVERY_RECEIPT_ARTIFACT_BINDING")
        raw = base64.b64decode(artifact["artifact_b64"],validate=True)
        need(base64.b64encode(raw).decode() == artifact["artifact_b64"] and 1 <= len(raw) <= 65536,
             "RECOVERY_RECEIPT_ARTIFACT_BYTES")
        return True

    def wait_receipt(self, index, tx, seconds, label, held=False):
        need(type(seconds) is int and 1 <= seconds <= 180 and type(index) is int and 0 <= index < 9
             and type(tx) is str and HEX.fullmatch(tx), "RECOVERY_RECEIPT_WAIT_SHAPE")
        deadline = min(self.deadline,time.monotonic()+seconds); attempts = pending = not_found = unknown = 0
        try:
            while True:
                left = deadline-time.monotonic()
                need(left > 0, "RECOVERY_RECEIPT_AVAILABILITY_DEADLINE")
                if held: self.sender_alive_alone()
                value = self.run.public_request(self.run.manifest["validators"][index]["api_address"],
                    dict(operation="get_payment_status",tx_id_hex=tx),timeout=min(3,left))
                attempts += 1
                need(type(value) is dict and set(value) == {"tx_id_hex","status","receipt_b64","checkpoint_height","last_error"}
                     and value["tx_id_hex"] == tx and value["last_error"] is None
                     and (value["receipt_b64"] is None or type(value["receipt_b64"]) is str
                          and len(value["receipt_b64"]) <= 87384)
                     and (value["checkpoint_height"] is None or type(value["checkpoint_height"]) is int
                          and 1 <= value["checkpoint_height"] <= 4096)
                     and value["status"] in ("PENDING_UNKNOWN","UNKNOWN","FINAL_NOT_YET_SPENDABLE","CHECKPOINTED"),
                     "RECOVERY_PAYMENT_STATUS_ERROR")
                if value["status"] == "PENDING_UNKNOWN":
                    pending += 1
                else:
                    if value["status"] == "UNKNOWN": unknown += 1
                    left = deadline-time.monotonic()
                    need(left > 0, "RECOVERY_RECEIPT_AVAILABILITY_DEADLINE")
                    available = self.receipt_probe(index,tx,min(3,left))
                    if available:
                        need(time.monotonic() < deadline, "RECOVERY_RECEIPT_AVAILABILITY_DEADLINE")
                        if held: self.sender_alive_alone()
                        self.mark(label+"-availability",dict(status="AVAILABLE_FOR_STRICT_RECEIVE",attempts=attempts,
                            pending=pending,unknown=unknown,not_found=not_found,declared_seconds=seconds,validator_index=index))
                        return
                    not_found += 1
                time.sleep(min(0.1,max(0,deadline-time.monotonic())))
        except BaseException:
            self.mark(label+"-availability",dict(status="FAIL_RETAINED",attempts=attempts,pending=pending,unknown=unknown,
                not_found=not_found,declared_seconds=seconds,validator_index=index))
            raise

    def receive(self, config, request, tx):
        self.counter += 1
        row = self.helper_command("receive-"+str(self.counter), [self.run.binary("wallet"), "receive",
            "--config", str(config), "--tx-id", tx, "--request", str(request)],
            self.run.binary("wallet"), 120)
        value = row.get("value")
        need(row.get("exit_code") == 0 and row.get("timed_out") is False and type(value) is dict
             and value.get("tx_id_hex") == tx and value.get("receipt_independently_verified") is True
             and value.get("state") in ("FINAL_NOT_YET_SPENDABLE", "CHECKPOINTED")
             and type(value.get("checkpoint_height_verified")) is int, "RECOVERY_INDEPENDENT_RECEIPT")
        return value

    def capture(self, name, minimum=1, wait_seconds=None):
        need(type(minimum) is int and 1 <= minimum <= 4096, "RECOVERY_COMPATIBLE_HEIGHT")
        need(wait_seconds is None or type(wait_seconds) is int and 1 <= wait_seconds <= 180,
             "RECOVERY_CAPTURE_WAIT_BOUND")
        deadline = min(self.deadline,time.monotonic()+wait_seconds) if wait_seconds is not None else None
        while True:
            status = self.run.status()
            need(status.get("ready") is True and len(status.get("nodes", [])) == 9, "RECOVERY_READY_N9")
            heights = [row["health"]["height"] for row in status["nodes"]]
            need(all(type(h) is int and 1 <= h <= 4096 for h in heights), "RECOVERY_COMPATIBLE_HEIGHT")
            height = min(heights)
            if height >= minimum:
                need(deadline is None or time.monotonic() < deadline, "RECOVERY_CAPTURE_CATCHUP_DEADLINE")
                break
            need(deadline is not None, "RECOVERY_COMPATIBLE_HEIGHT")
            need(time.monotonic() < deadline, "RECOVERY_CAPTURE_CATCHUP_DEADLINE")
            time.sleep(min(0.1,max(0,deadline-time.monotonic())))
        parent = directory(self.output/name); rows = []
        for operator in self.run.manifest["validators"]:
            folder = directory(parent/operator["operator_id"]); pins = {}; total = 0
            for current in range(1, height+1):
                self.remaining()
                checkpoint = self.run.public_request(operator["api_address"],
                    dict(operation="get_checkpoint", height=current), timeout=min(10, self.remaining()))
                need(checkpoint.get("height") == current, "RECOVERY_CAPTURE_HEIGHT")
                combined = 0
                for field, kind, bound in (("block_json_b64", "block", self.lab.MAX_BLOCK_JSON),
                                           ("commit_json_b64", "commit", 4*1024**2)):
                    text = checkpoint.get(field)
                    need(type(text) is str and len(text) <= 2*bound, "RECOVERY_CAPTURE_ENCODING_BOUND")
                    raw = base64.b64decode(text, validate=True)
                    combined += len(raw); total += len(raw)
                    need(len(raw) <= bound and combined <= self.lab.MAX_CHECKPOINT_JSON
                         and total <= self.lab.MAX_FULL_HISTORY, "RECOVERY_CAPTURE_BYTE_BOUND")
                    path = folder/(kind+"-"+str(current)+".json")
                    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                    with os.fdopen(fd, "wb") as stream: stream.write(raw); stream.flush(); os.fsync(stream.fileno())
                    pins[path.name] = hashlib.sha256(raw).hexdigest()
            rows.append(dict(operator=operator["operator_id"], directory=str(folder), pins=pins, bytes=total))
        capture = dict(height=height, validators=9, rows=rows)
        self.mark(name+"-capture", capture)
        return capture

    def capture_identity(self, capture):
        """Bind the exact complete captured-file census to this original context."""
        expected = [row["operator_id"] for row in self.run.manifest["validators"]]
        need(type(capture) is dict and set(capture) == {"height", "validators", "rows"}
             and type(capture["height"]) is int and 1 <= capture["height"] <= 4096
             and capture["validators"] == 9 and len(expected) == len(set(expected)) == 9
             and type(capture["rows"]) is list and len(capture["rows"]) == 9,
             "RECOVERY_PREFIX_CENSUS")
        names = {f"{kind}-{height}.json" for height in range(1, capture["height"]+1)
                 for kind in ("block", "commit")}
        folders = set()
        for operator, row in zip(expected, capture["rows"]):
            need(type(row) is dict and set(row) == {"operator", "directory", "pins", "bytes"}
                 and row["operator"] == operator and type(row["pins"]) is dict
                 and set(row["pins"]) == names and type(row["bytes"]) is int
                 and 1 <= row["bytes"] <= self.lab.MAX_FULL_HISTORY, "RECOVERY_PREFIX_CENSUS")
            folder = private(row["directory"], True)
            need(folder not in folders and folder.is_relative_to(self.output)
                 and {p.name for p in folder.iterdir()} == names, "RECOVERY_PREFIX_CENSUS")
            folders.add(folder)
            total = 0
            for name, pin in row["pins"].items():
                need(type(pin) is str and HEX.fullmatch(pin), "RECOVERY_PREFIX_PIN")
                raw = raw_read(folder/name, self.lab.MAX_BLOCK_JSON if name.startswith("block-") else 4*1024**2)
                total += len(raw)
                need(hashlib.sha256(raw).hexdigest() == pin, "RECOVERY_PREFIX_CHANGED")
            need(total == row["bytes"], "RECOVERY_PREFIX_CENSUS")
        return hashlib.sha256(encoded(capture)).hexdigest()

    def replay(self, capture, name):
        stopped(self.run)
        self.replay_bindings.pop(name, None)
        identity = self.capture_identity(capture)
        summaries = []
        images = {role:dict(path=self.run.binary(role), sha256=self.run.manifest["binaries"][role]["sha256"])
                  for role in ("generator", "helper")}
        for index, row in enumerate(capture["rows"]):
            folder = Path(row["directory"])
            command = self.commands.run_replay(name+"-"+str(index),
                [self.run.binary("generator"), "__replay", str(self.run.path), str(folder), str(capture["height"])],
                self.remaining(), images)
            value = command.get("value")
            need(command.get("exit_code") == 0 and command.get("timed_out") is False
                 and command.get("cleanup") == "REAPED_COMPLETE_OWNED_SESSION"
                 and command.get("failure_code") is None and type(value) is dict
                 and value.get("status") == "VERIFIED_SIGNED_FULL_REPLAY"
                 and type(value.get("height")) is int and value["height"] == capture["height"]
                 and type(value.get("verified_blocks")) is int
                 and value["verified_blocks"] == capture["height"]
                 and value.get("engine_genesis_sha256") == self.run.manifest["engine_genesis_sha256"],
                 "RECOVERY_STRICT_REPLAY")
            need(self.capture_identity(capture) == identity, "RECOVERY_PREFIX_CHANGED")
            summaries.append(value)
        need(len(summaries) == 9 and all(value == summaries[0] for value in summaries),
             "RECOVERY_CROSS_NODE_REPLAY")
        binding = dict(status="VERIFIED_SIGNED_FULL_REPLAY", validators=9,
                       capture_sha256=identity, original_manifest_sha256=self.run.manifest_hash,
                       images=images, summary=summaries[0],
                       adapter_source_sha256=sha(__file__))
        self.mark(name+"-validation", binding)
        self.replay_bindings[name] = binding
        return summaries[0]

    def reconcile_signed_prefix(self, baseline, final):
        """Compare representation only after both pinned nine-node strict replays.

        Python does not authenticate signatures. The unchanged native observer
        authenticates both proofs, including the baseline seen commit, first.
        """
        stopped(self.run)
        identities = [self.capture_identity(capture) for capture in (baseline, final)]
        images = {role:dict(path=self.run.binary(role), sha256=self.run.manifest["binaries"][role]["sha256"])
                  for role in ("generator", "helper")}
        for name, capture, identity in zip(("baseline-replay", "final-replay"),
                                           (baseline, final), identities):
            binding = self.replay_bindings.get(name)
            need(type(binding) is dict and binding.get("status") == "VERIFIED_SIGNED_FULL_REPLAY"
                 and binding.get("validators") == 9 and binding.get("capture_sha256") == identity
                 and binding.get("original_manifest_sha256") == self.run.manifest_hash
                 and binding.get("images") == images and binding.get("adapter_source_sha256") == sha(__file__)
                 and binding.get("summary", {}).get("height") == capture["height"]
                 and binding.get("summary", {}).get("verified_blocks") == capture["height"]
                 and binding.get("summary", {}).get("status") == "VERIFIED_SIGNED_FULL_REPLAY"
                 and binding.get("summary", {}).get("engine_genesis_sha256")
                     == self.run.manifest["engine_genesis_sha256"],
                 "RECOVERY_PREFIX_REPLAY_REQUIRED")
        need(final["height"] >= baseline["height"], "RECOVERY_SIGNED_PREFIX_REWIND")
        changes = []
        for old, new in zip(baseline["rows"], final["rows"]):
            need(old["operator"] == new["operator"], "RECOVERY_PREFIX_CENSUS")
            for name, pin in old["pins"].items():
                if new["pins"].get(name) == pin:
                    continue
                need(name == f"commit-{baseline['height']}.json" and final["height"] > baseline["height"],
                     "RECOVERY_SIGNED_PREFIX_REWIND")
                before = read(Path(old["directory"])/name, 4*1024**2)
                after = read(Path(new["directory"])/name, 4*1024**2)
                # Exact RPC envelope and all signed context remain unchanged.
                # Only the signatures and declared canonical routing bit vary.
                for value, canonical in ((before, False), (after, True)):
                    need(type(value) is dict and set(value) == {"jsonrpc", "id", "result"}
                         and value["jsonrpc"] == "2.0" and type(value["id"]) is int
                         and value["id"] == 1 and type(value["result"]) is dict
                         and set(value["result"]) == {"signed_header", "canonical"}
                         and value["result"]["canonical"] is canonical,
                         "RECOVERY_PREFIX_CANONICAL_TRANSITION")
                    signed = value["result"]["signed_header"]
                    need(type(signed) is dict and set(signed) == {"header", "commit"}
                         and type(signed["header"]) is dict and type(signed["commit"]) is dict
                         and set(signed["commit"]) == {"height", "round", "block_id", "signatures"}
                         and signed["header"].get("height") == str(baseline["height"])
                         and signed["commit"]["height"] == str(baseline["height"])
                         and type(signed["commit"]["signatures"]) is list
                         and len(signed["commit"]["signatures"]) == 9,
                         "RECOVERY_PREFIX_SIGNED_CONTEXT")
                    signed["commit"]["signatures"] = None
                    value["result"]["canonical"] = None
                need(before == after, "RECOVERY_PREFIX_SIGNED_CONTEXT")
                changes.append(dict(operator=old["operator"], name=name,
                                    before_sha256=pin, after_sha256=new["pins"][name],
                                    canonical_transition="SEEN_TO_CANONICAL"))
        need([self.capture_identity(capture) for capture in (baseline, final)] == identities,
             "RECOVERY_PREFIX_CHANGED")
        value = dict(schema="cec-nsr-same-public-signed-chain-v1", status="PASS",
                     baseline_capture_sha256=identities[0], final_capture_sha256=identities[1],
                     baseline_height=baseline["height"], final_height=final["height"], validators=9,
                     baseline_and_final_strict_replays=9, original_block_bytes_unchanged=True,
                     earlier_commit_bytes_unchanged=True, changed_tail_proofs=changes)
        self.mark("signed-prefix-reconciliation", value)
        return value

    def helper_command(self, label, argv, image, ceiling=300):
        """Only ordinary status/receive or backup helper; retained NSR group settlement."""
        need((image == self.helper and argv == [self.helper, "--input", argv[-1]] and len(argv) == 3)
             or (image == self.run.binary("wallet") and len(argv) == 8
                 and argv[:3] == [image, "receive", "--config"]
                 and argv[4] == "--tx-id" and argv[6] == "--request")
             or (image == self.run.binary("wallet") and len(argv) == 4
                 and argv[:3] == [image, "status", "--config"]), "RECOVERY_HELPER_COMMAND")
        expected = sha(image)
        need(not Path(image).is_symlink() and Path(image).stat().st_mode & 0o222 == 0
             and expected == (Path(image).name if image == self.helper
                              else self.run.manifest["binaries"]["wallet"]["sha256"]),
             "RECOVERY_IMMUTABLE_HELPER_IMAGE")
        images = {role:[os.stat(path).st_dev, os.stat(path).st_ino]
                  for role,path in {"client":image, "observer":self.run.binary("helper")}.items()}
        previous = self.nsr.replay_subreaper()
        handle = process = record = None
        output = error = None
        try:
            self.nsr.replay_subreaper(1)
            folder = directory(self.commands.directory/label)
            output = (folder/"stdout").open("xb"); error = (folder/"stderr").open("xb")
            record = dict(label=label, trusted_popen_session=True,
                started_ns=time.monotonic_ns(), replay_group=True, start_ticks=None,
                failure_code=None, image_inodes=images, argv=argv,
                image_roles={"client":dict(path=image, sha256=expected),
                             "observer":dict(path=self.run.binary("helper"),
                                 sha256=self.run.manifest["binaries"]["helper"]["sha256"])})
            process = subprocess.Popen(argv, stdin=subprocess.DEVNULL,
                stdout=output, stderr=error, cwd=self.commands.repository, start_new_session=True,
                env={**os.environ, "RAYON_NUM_THREADS":"2", "GOMAXPROCS":"1"})
            record["pid"] = process.pid
            handle = process, folder, output, error, record; self.commands.active.append(handle)
            self.nsr.replay_kernel_anchor(process, record)
            state = self.nsr.replay_stat(process.pid)
            need(state is not None, "RECOVERY_BACKUP_GENERATION")
            record["start_ticks"] = state["start_ticks"]; write(folder/"active.json", record)
            until = time.monotonic()+self.remaining(ceiling)
            while time.monotonic() < until:
                need(os.fstat(output.fileno()).st_size <= 1024**2
                     and os.fstat(error.fileno()).st_size <= 1024**2, "RECOVERY_BACKUP_OUTPUT_BOUND")
                if os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is not None:
                    break
                time.sleep(0.02)
            else:
                raise Refused("RECOVERY_BACKUP_DEADLINE")
            result = self.commands.finish_replay(handle)
            need(result.get("exit_code") == 0 and result.get("failure_code") is None
                 and result.get("cleanup") == "REAPED_COMPLETE_OWNED_SESSION"
                 and sha(image) == expected, "RECOVERY_HELPER_FAILED")
            return result
        finally:
            # Retain the Popen authority even if cancellation arrives between
            # spawn and registration; never reap the leader before its group.
            if process is not None and handle is None:
                record["pid"] = process.pid
                handle = process, folder, output, error, record
                self.commands.active.append(handle)
            if handle is not None and any(item is handle for item in self.commands.active):
                self.commands.finish_replay(handle, failure_code="RECOVERY_BACKUP_CANCELLED")
            if handle is None:
                for stream in (output, error):
                    if stream is not None: stream.close()
            self.nsr.replay_subreaper(previous)

    def backup(self, job_path):
        return self.helper_command("backup-rescan", [self.helper, "--input", str(job_path)], self.helper)["value"]

    def execute(self, sender_name, recipient_name, request):
        plan, original_pins = bind_original(self.run, self.plan_path, sender_name, recipient_name, request)
        self.result["original_binding"] = plan
        previous_subreaper = self.nsr.replay_subreaper()
        try:
            self.nsr.replay_subreaper(1)
            stopped(self.run)
            self.mark("original-stopped-fingerprint", self.faults.fingerprint(self.run))
            need(self.run.start().get("ready") is True, "RECOVERY_START_NOT_READY")
            self.failure_stage = "BASELINE_CAPTURE"
            baseline = self.capture("baseline")
            sender_config = self.faults.wallet_config(self.lab, self.run, self.output, sender_name, 1)
            recipient_config = self.faults.wallet_config(self.lab, self.run, self.output, recipient_name, 1)
            alternate_config = self.faults.wallet_config(self.lab, self.run, self.output, recipient_name, 2)
            self.failure_stage = "CONTINUATION_CLIENTS"
            self.balance(sender_config, plan["expected_balances_atomic"]["sender_before"], "sender-before")
            self.balance(recipient_config, plan["expected_balances_atomic"]["recipient_before"], "recipient-before")
            sender_dir = directory(self.output/"sender")
            sender_job = job("sender_send_wait", sender_config, sender_dir, request)
            sender_path = sender_dir/"job.json"; write(sender_path, sender_job)
            self.sender_launch(sender_path)
            admitted = self.await_admitted(sender_job["output"]); tx = admitted["tx_id_hex"]
            self.mark("sender-admitted", admitted)
            self.wait_receipt(1, tx, plan["receipt_wait_seconds"], "held-sender", held=True)
            first = self.receive(recipient_config, request, tx)
            receipt, payment = self.faults.fetch_receipt(self.lab, self.run, 1, tx, self.reliability)
            self.sender_alive_alone(); self.mark("publication-before-disconnect", first)
            self.disconnect(tx)
            self.wait_receipt(2, tx, plan["receipt_wait_seconds"], "alternate-route")
            second = self.receive(alternate_config, request, tx)
            next_receipt, next_payment = self.faults.fetch_receipt(self.lab, self.run, 2, tx, self.reliability)
            # Independently verified alternate certificates may legitimately
            # differ while authenticating the same exact transaction bytes.
            need(next_payment == payment, "RECOVERY_EXACT_ALTERNATE_PAYMENT")
            second = {**second, "receipt_before_sha256":hashlib.sha256(receipt).hexdigest(),
                      "receipt_after_sha256":hashlib.sha256(next_receipt).hexdigest(),
                      "same_receipt_bytes":next_receipt == receipt, "exact_payment_bytes":True}
            self.mark("receipt-after-sender-disappearance", second)
            until = time.monotonic()+self.remaining(180)
            while second["state"] != "CHECKPOINTED":
                need(time.monotonic() < until, "RECOVERY_CHECKPOINT_DEADLINE")
                time.sleep(min(1, self.remaining())); second = self.receive(alternate_config, request, tx)
            self.mark("checkpoint-after-sender-disappearance", second)
            self.balance(sender_config, plan["expected_balances_atomic"]["sender_after"], "sender-after")
            self.balance(alternate_config, plan["expected_balances_atomic"]["recipient_after"], "recipient-after")
            self.failure_stage = "FINAL_CAPTURE"
            final = self.capture("final", max(baseline["height"], second["checkpoint_height_verified"],self.wallet_height),
                                 wait_seconds=plan["receipt_wait_seconds"])
            self.failure_stage = "STOP_BEFORE_REPLAY"
            self.run.stop(); stopped(self.run)
            self.failure_stage = "BASELINE_STRICT_REPLAY"
            before = self.replay(baseline, "baseline-replay")
            self.failure_stage = "FINAL_STRICT_REPLAY"
            after = self.replay(final, "final-replay")
            self.failure_stage = "SIGNED_PREFIX_RECONCILIATION"
            self.reconcile_signed_prefix(baseline, final)
            self.failure_stage = "VALUE_AND_EXACT_ONCE_ORACLES"
            need(after["issued_atomic"] == before["issued_atomic"]
                 and int(after["burned_atomic"]) == int(before["burned_atomic"])+1,
                 "RECOVERY_VALUE_FEE_CONSERVATION")
            for row in final["rows"]:
                count = 0
                for height in range(1, final["height"]+1):
                    block = read(Path(row["directory"])/("block-"+str(height)+".json"), self.lab.MAX_BLOCK_JSON)
                    entries = block["result"]["block"]["data"].get("txs") or []
                    need(type(entries) is list and len(entries) <= 1024, "RECOVERY_ENTRY_COUNT")
                    for entry in entries:
                        need(type(entry) is str and len(entry) <= 2*16777216, "RECOVERY_ENTRY_BYTES")
                        candidate = self.faults.native_entry_payment(base64.b64decode(entry, validate=True),
                                                                    self.run, self.reliability)
                        count += candidate == payment
                need(count == 1, "RECOVERY_EXACT_ONCE")
            self.mark("nine-signed-replays", dict(status="PASS", validators=9, exact_inclusions=1,
                                                  height=final["height"], value_fee_conservation=True))
            self.failure_stage = "GUARDED_BACKUP_RESCAN"
            backup_dir = directory(self.output/"backup")
            backup_job = job("backup_rescan", alternate_config, backup_dir, request, tx,
                             Path(final["rows"][2]["directory"]), final["height"])
            backup_path = backup_dir/"job.json"; write(backup_path, backup_job)
            backup = self.backup(backup_path)
            need(backup.get("schema") == "cec-a4-successor-wallet-backup-rescan-v1"
                 and backup.get("outcome") == "PASS" and backup.get("tx_id_hex") == tx
                 and backup.get("verified_height") == final["height"] and backup.get("backup_mode") == "0600"
                 and backup.get("backup_plaintext_exported") is False
                 and all(backup.get(k) is True for k in ("fresh_wallet_directory", "full_history_from_trusted_genesis",
                     "checkpointed_payment_independently_owned", "owned_values_match", "seed_recovery_guard_preserved")),
                 "RECOVERY_GUARDED_BACKUP_RESCAN")
            self.mark("fresh-guarded-backup-rescan", backup)
            self.result.update(status="CAPTURED_RECOVERY_PRIVACY_NOT_RUN", original_recipient_spendability="CHECKPOINTED",
                               restored_wallet_spendability="GUARDED_NOT_UNLOCKED")
        except BaseException as error:
            self.result.update(status="FAIL_RETAINED", failure_code=safe_failure_code(error),
                               failure_stage=self.failure_stage)
            raise
        finally:
            cleanup_failed = False
            if self.sender is not None and self.sender[0].stdin is not None:
                with contextlib.suppress(OSError): self.sender[0].stdin.close()
            for handle in list(self.commands.active):
                try:
                    self.commands.finish(handle)
                except BaseException:
                    cleanup_failed = True
            try:
                self.run.stop(); stopped(self.run)
                self.mark("final-stopped-fingerprint", self.faults.fingerprint(self.run))
                for operator in self.run.manifest["validators"]: self.run.native_preflight(operator)
                need(all(sha(Path(n)) == h for n,h in original_pins.items()), "RECOVERY_OLD_RESULT_OR_MANIFEST_CHANGED")
                self.result["original_measurement_and_manifest_unchanged"] = True
            except BaseException:
                cleanup_failed = True
            self.result["cleanup"] = "FAIL_RETAINED" if cleanup_failed else "STOPPED_OWNED_CHILDREN_REAPED"
            if cleanup_failed: self.result["status"] = "FAIL_RETAINED"
            try:
                self.nsr.replay_subreaper(previous_subreaper)
            except BaseException:
                self.result.update(cleanup="FAIL_RETAINED", status="FAIL_RETAINED")
            write(self.output/"continuation-result.json", self.result)
        return self.result


def worker(args):
    repository = Path(args.repository).resolve(strict=True)
    provenance = read(args.runtime_provenance, 16*1024**2)
    need(provenance.get("schema") == "cec-nsr-qualified-build-v1", "RECOVERY_RUNTIME_PROVENANCE")
    source_match(repository, provenance.get("source_manifest"), SOURCES)
    nsr = load(repository/"scripts/cec-nsr.py", "nsr_recovery_runtime")
    os.environ["CEC_LAB_REPOSITORY"] = str(repository)
    lab = load(repository/"scripts/cec-lab", "nsr_recovery_lab")
    faults = load(repository/"scripts/cec-nsr-faults.py", "nsr_recovery_faults")
    reliability = load(repository/"scripts/cec-nsr-reliability.py", "nsr_recovery_reliability")
    artifacts = load(repository/"scripts/cec_artifacts.py", "nsr_recovery_artifacts")
    store = artifacts.Store(create=False)
    need(HEX.fullmatch(args.helper_bundle), "RECOVERY_EXACT_HELPER_BUILD_REQUIRED")
    _, bundle = store.select(args.helper_bundle)
    need(set(bundle["roles"]) == {"nsr_recovery"}
         and bundle["provenance"].get("qualification", {}).get("status") == "PASS", "RECOVERY_HELPER_QUALIFICATION")
    source_match(repository, bundle["provenance"].get("source_manifest"), HELPER_SOURCES)
    helper = str(store.verify(bundle["roles"]["nsr_recovery"]["sha256"], bundle["roles"]["nsr_recovery"]["bytes"]))
    namespace_binding = setup_owned_namespace(repository, provenance, store)
    run = continuation_run_type(lab)(Path(args.run_dir)); validate_run(run, provenance)
    output = Path(args.output_dir)
    need(output.is_absolute() and output.parent.resolve(strict=True) == output.parent
         and output.is_relative_to(run.path/"evidence") and not output.exists(), "RECOVERY_NEW_EVIDENCE_SCOPE")
    need(NAME.fullmatch(args.sender_wallet) and NAME.fullmatch(args.recipient_wallet)
         and args.sender_wallet != args.recipient_wallet, "RECOVERY_DISTINCT_WALLETS")
    request = private(args.request); value = read(request, 65536)
    need(type(value) is dict and set(value) == {"address", "amount"} and type(value["address"]) is str
         and 8 <= len(value["address"]) <= 8192 and type(value["amount"]) is int and value["amount"] == 40,
         "RECOVERY_DECLARED_FORTY_REQUEST")
    need(request.is_relative_to(run.path), "RECOVERY_REQUEST_ORIGINAL_RUN_SCOPE")
    with run.continuation():
        stopped(run)
        plan, _ = bind_original(run, private(args.continuation_plan), args.sender_wallet, args.recipient_wallet, request)
        directory(output)
        commands = nsr.Commands(output/"commands", repository)
        adapter = Adapter(nsr, lab, faults, reliability, run, commands, helper, output, args.whole_seconds)
        adapter.plan_path = private(args.continuation_plan)
        write(output/"binding.json", dict(schema="cec-nsr-recovery-binding-v1", classification="LOCAL_ONLY",
            runtime_provenance_sha256=sha(args.runtime_provenance), helper_build=args.helper_bundle,
            helper_sha256=bundle["roles"]["nsr_recovery"]["sha256"], adapter_source_sha256=sha(__file__),
            original_manifest_sha256=run.manifest_hash, request_sha256=sha(request), whole_seconds=args.whole_seconds,
            sender_hold_after_publication_seconds=300, native_initializers=0,
            namespace_setup=namespace_binding, continuation_plan_sha256=sha(args.continuation_plan),
            original_binding=plan,
            runtime_sources={n:sha(repository/n) for n in SOURCES}))
        result = adapter.execute(args.sender_wallet, args.recipient_wallet, request)
    print(json.dumps({k:result[k] for k in ("status", "cleanup", "native_initializers", "privacy_status")}))
    return 0 if result["status"] == "CAPTURED_RECOVERY_PRIVACY_NOT_RUN" else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ("repository", "run-dir", "runtime-provenance", "helper-bundle", "sender-wallet",
                 "recipient-wallet", "request", "output-dir", "continuation-plan"):
        parser.add_argument("--"+flag, required=True)
    parser.add_argument("--whole-seconds", required=True, type=int)
    parser.add_argument("--worker", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args(); os.umask(0o077)
    try:
        need(1 <= args.whole_seconds <= 86400, "RECOVERY_FINITE_BUDGET")
        if args.worker:
            namespace = os.stat("/proc/self/ns/net")
            need(os.environ.get("CEC_NSR_RECOVERY_PARENT_NETNS") != f"{namespace.st_dev}:{namespace.st_ino}"
                 and os.environ.get("CEC_NSR_RECOVERY_PARENT_NETNS") is not None, "RECOVERY_ISOLATED_NETNS")
            previous = {number:signal.getsignal(number) for number in (signal.SIGINT, signal.SIGTERM)}
            def interrupted(_number, _frame):
                for number in previous: signal.signal(number, signal.SIG_IGN)
                raise Refused("RECOVERY_INTERRUPTED")
            try:
                for number in previous: signal.signal(number, interrupted)
                return worker(args)
            finally:
                for number, handler in previous.items(): signal.signal(number, handler)
        repository = Path(args.repository).resolve(strict=True)
        provenance = read(args.runtime_provenance, 16*1024**2)
        source_match(repository, provenance.get("source_manifest"), SOURCES)
        nsr = load(repository/"scripts/cec-nsr.py", "nsr_recovery_supervisor")
        env = {**os.environ, "PYTHONDONTWRITEBYTECODE":"1",
               "CEC_NSR_RECOVERY_PARENT_NETNS":f"{os.stat('/proc/self/ns/net').st_dev}:{os.stat('/proc/self/ns/net').st_ino}"}
        return nsr.supervise_worker(["unshare", "--user", "--map-current-user", "--keep-caps", "--net",
            sys.executable, "-B", str(Path(__file__).resolve()), *sys.argv[1:], "--worker"],
            env, args.whole_seconds+60, cleanup_grace_seconds=240)
    except (Exception, KeyboardInterrupt) as error:
        print(json.dumps(dict(status="FAIL_RETAINED", code=safe_failure_code(error),
                              failure_stage="WORKER_OR_SUPERVISOR")))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
