#!/usr/bin/env python3
"""Concrete benign lifecycle joins for the N02 native controller.

This module is imported by the qualified namespace coordinator.  It does not
create a run or topology at import time.  ``PositiveRunFacade`` keeps authority
in retained namespace-child handles.  ``PositiveLifecycleAdapter`` owns the
raw N02 helper child and a distinct retained wallet-driver launch.  The wallet
path is the existing sequential ``depends_on`` driver; no alternate payment
protocol or synthetic success path is provided.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import stat
import subprocess
import time
import types


ROOT = Path(__file__).resolve().parents[3]
PINS = {
    "crates/cec-lab/tests/ironwood_n02_native.py": "f85302dc5f27db8a7e8f8e000603819ff8c0381186c989c0130c894e28eed0bf",
    "scripts/cec-bench-closed-loop.py": "f5fdff4c0acba775b8b5bd7af0fb022416b262d72a33b2778bb55910d0074345",
    "scripts/cec-bench-concurrent.py": "f33ee51ddc9d116aed2e1976a712318de9701b81c24b3649c5f91cdfd14fc56d",
    "scripts/cec-bench-sequential.py": "0f8f37b336f05f26084872a05238ed385e1484791fc8f29e4c68c400dfe73134",
    "scripts/cec-benchmark-summary.py": "42c41187a686ff386f8ec8470247a7507310e29d478a55b73a2480b21eaada6f",
    "scripts/cec-sequential-drain.py": "4e8376bb355ec72a83beadee1cc345e24b08f9e3b0a914a28bee23d4108e8321",
    "scripts/cec-net-exec.py": "8d6c92bbb549c59b3739045389a19418f52b3b03f3d4bd1c320b96d347f4a567",
    "scripts/ironwood-concurrent-namespace.py": "34422ba767431e049282be7b59ab9e609cbf87771e2ae4a4681b3986b94f6aca",
    "scripts/ironwood-native-namespace-smoke.py": "d16e860ae98c569228dc139624b50a2949605922efdaa653899b5962773bfd42",
}
PREPARATION_SCHEMA = "cec-ironwood-n02-positive-preparation-v1"
PAYMENT_SCHEMA = "cec-ironwood-n02-valid-payment-lifecycle-v1"
SNAPSHOT_SCHEMA = "cec-ironwood-n02-positive-snapshot-v1"
CHILD_SCHEMA = "cec-ironwood-n02-owned-child-v1"
STOP_SCHEMA = "cec-ironwood-n02-owned-child-stop-v1"
CLOSE_SCHEMA = "cec-ironwood-n02-driver-close-v1"
RUNTIME_SCHEMA = "cec-ironwood-n02-positive-adapter-runtime-v2"
MAX_JSON = 16 * 1024 * 1024
ROLES = ("v000", "v001", "v002", "v003")
N02_CASES = ("oversize_prefix", "short_declared_payload", "u32_max_prefix",
    "truncated_prefix", "truncated_payload", "trailing_byte",
    "unsupported_version", "unsupported_type", "wrong_network", "wrong_config")


class Failure(Exception):
    """Fixed public error codes only."""


def need(value, code):
    if not value:
        raise Failure(code)


def sha(path):
    value = hashlib.sha256()
    with Path(path).open("rb") as stream:
        while block := stream.read(1024 * 1024):
            value.update(block)
    return value.hexdigest()


def stable_bytes(path, expected, maximum):
    path = Path(path)
    need(path.is_absolute() and path.resolve(strict=True) == path, "POSITIVE_INPUT_CANONICAL")
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        before = os.fstat(fd)
        need(stat.S_ISREG(before.st_mode) and 0 < before.st_size <= maximum,
             "POSITIVE_INPUT_BOUND")
        raw = bytearray()
        while len(raw) <= before.st_size:
            block = os.read(fd, min(1024 * 1024, before.st_size + 1 - len(raw)))
            if not block:
                break
            raw.extend(block)
        after = os.fstat(fd)
        fields = ("st_dev", "st_ino", "st_mode", "st_uid", "st_nlink", "st_size",
                  "st_mtime_ns", "st_ctime_ns")
        need(len(raw) == before.st_size
             and all(getattr(before, key) == getattr(after, key) for key in fields)
             and os.path.samestat(after, path.stat())
             and hashlib.sha256(raw).hexdigest() == expected, "POSITIVE_INPUT_CHANGED")
        return bytes(raw)
    finally:
        os.close(fd)


def module_pin(module, relative):
    path = Path(module.__file__)
    need(relative in PINS and path.is_absolute() and path.resolve(strict=True) == path
         and sha(path) == PINS[relative] and sha(ROOT / relative) == PINS[relative],
         "POSITIVE_MODULE_PIN")
    return module


def methods(owner, names, code):
    need(owner is not None and all(callable(getattr(owner, name, None)) for name in names), code)
    return owner


def before(deadline, code):
    need(type(deadline) is int and not isinstance(deadline, bool)
         and time.monotonic_ns() < deadline, code)


def proc_identity(pid):
    raw = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
    return {"pid": pid, "state": raw[0], "parent_pid": int(raw[1]),
            "session": int(raw[3]), "start_ticks": int(raw[19])}


def remember(primary, error):
    if primary is None:
        return error
    if error is not primary:
        primary.cec_secondary_errors = (*getattr(primary, "cec_secondary_errors", ()), error)[:8]
    return primary


def record_identity(record):
    need(type(record) is dict and type(record.get("pid")) is int
         and type(record.get("start_ticks")) in (str, int)
         and record.get("operator") in ROLES and record.get("kind") in ("node", "engine"),
         "POSITIVE_PROCESS_RECORD")
    return (record["operator"], record["kind"], record["pid"], str(record["start_ticks"]))


def payment_receipt(trace, contract, dependent):
    need(type(trace) is dict and trace.get("state") == "PASS"
         and type(trace.get("actions")) is list
         and type(dependent) is int and 0 <= dependent < len(trace["actions"]),
         "POSITIVE_PAYMENT_TRACE_INCOMPLETE")
    respend = trace["actions"][dependent]
    prior = respend.get("depends_on") if type(respend) is dict else None
    need(type(prior) is int and 0 <= prior < dependent, "POSITIVE_PAYMENT_DEPENDENCY")
    payment = trace["actions"][prior]
    need(payment.get("sample") == respend.get("sample") == "measured"
         and payment.get("outcome") == respend.get("outcome") == "PASS"
         and type(payment.get("checkpoint")) is dict
         and type(respend.get("checkpoint")) is dict
         and respend.get("offsets_ns", {}).get("dependent_input_consumption_verified") is not None
         and re.fullmatch(r"[0-9a-f]{64}", payment.get("tx_id_hex", ""))
         and re.fullmatch(r"[0-9a-f]{64}", respend.get("tx_id_hex", ""))
         and payment["tx_id_hex"] != respend["tx_id_hex"],
         "POSITIVE_PAYMENT_TRACE_INCOMPLETE")
    first_height = payment["checkpoint"].get("height")
    verified_height = payment["checkpoint"].get("verified_tip_height")
    respend_height = respend["checkpoint"].get("height")
    need(all(type(value) is int and not isinstance(value, bool) for value in
             (first_height, verified_height, respend_height))
         and first_height <= verified_height < respend_height,
         "POSITIVE_PAYMENT_HEIGHT_ORDER")
    def send_started(action):
        rows = [row for row in action.get("commands", [])
                if type(row) is dict and row.get("command") == "send"]
        need(len(rows) == 1 and type(rows[0].get("offsets_ns")) is dict,
             "POSITIVE_PAYMENT_SEND_CLOCK")
        return rows[0]["offsets_ns"].get("submit_request_started")

    event_offsets = {"payment_submit": send_started(payment),
        "recipient_verified": payment.get("offsets_ns", {}).get("native_recipient_verified"),
        "respend_submit": send_started(respend)}
    need(all(type(value) is int and not isinstance(value, bool) and value >= 0
             for value in event_offsets.values())
         and event_offsets["payment_submit"] < event_offsets["recipient_verified"]
         <= event_offsets["respend_submit"], "POSITIVE_PAYMENT_EVENT_CLOCK")
    return {"schema": PAYMENT_SCHEMA, "run_id": contract["run_id"],
        "config_hash_hex": contract["config_hash_hex"],
        "profile_id_hex": contract["profile_id_hex"], "validation": "VALID",
        "ordinary_payment": True, "payment_tx_id_hex": payment["tx_id_hex"],
        "respend_tx_id_hex": respend["tx_id_hex"],
        "payment_committed_height": first_height,
        "recipient_verified_height": verified_height,
        "respend_committed_height": respend_height,
        "received_output_respended": True, "during_observations": 1,
        "event_offsets_ns": event_offsets}


def helper_plan_bytes(contract):
    helper = contract["helper"]
    raw = stable_bytes(Path(helper["plan"]), helper["plan_sha256"], 65536)
    try:
        value = json.loads(raw)
    except (ValueError, UnicodeError):
        raise Failure("POSITIVE_HELPER_PLAN_JSON") from None
    fields = {"schema", "run_id", "role", "sender_peer_id", "target_peer_id",
              "target", "context", "max_frame", "named_cases", "request_timeout_ms",
              "overall_deadline_ms", "drain_timeout_ms", "incomplete_prefix",
              "invalid_proof"}
    limits, target = contract["limits"], contract["target"]
    expected_target = {"scope": "isolated_cec_lab_v1", "address": target["address"],
        "expected_netns_inode": target["expected_netns_inode"],
        "expected_userns_inode": target["expected_userns_inode"],
        "host_netns_inode": target["host_netns_inode"],
        "host_userns_inode": target["host_userns_inode"]}
    need(type(value) is dict and set(value) == fields
         and value["schema"] == "cec-n02-malformed-pressure-plan-v1"
         and value["run_id"] == contract["run_id"]
         and value["role"] == "n02-test-only-raw-transport"
         and value["sender_peer_id"] == contract["sender"]["peer_id"]
         and value["target_peer_id"] == target["peer_id"]
         and value["target"] == expected_target and value["context"] == contract["context"]
         and value["max_frame"] == limits["max_frame"]
         and value["named_cases"] == list(N02_CASES)
         and value["request_timeout_ms"] == limits["request_timeout_ms"]
         and value["overall_deadline_ms"] == limits["overall_deadline_ms"]
         and value["drain_timeout_ms"] == limits["drain_timeout_ms"]
         and value["incomplete_prefix"] == {
             "count": min(4, limits["max_per_peer"]), "hold_ms": limits["hold_ms"],
             "rounds": 64}
         and value["invalid_proof"] == {
             "path": contract["invalid_proof"]["payment"],
             "sha256": contract["invalid_proof"]["payment_sha256"],
             "accepted_root_hex": contract["invalid_proof"]["accepted_root_hex"],
             "fee_atomic": contract["invalid_proof"]["fee_atomic"],
             "attempts": 16, "max_inflight": 4},
         "POSITIVE_HELPER_PLAN_BINDING")
    need(not Path(helper["result"]).exists(), "POSITIVE_HELPER_RESULT_ALREADY_EXISTS")
    key = Path(helper["transport_key"])
    info = key.lstat()
    need(stat.S_ISREG(info.st_mode) and not stat.S_ISLNK(info.st_mode)
         and info.st_uid == os.getuid() and info.st_mode & 0o077 == 0
         and 1 <= info.st_size <= 4096, "POSITIVE_HELPER_KEY_FILE")
    return raw


class PositiveRunFacade:
    """Run API backed only by retained namespace children and an active lease.

    The namespace coordinator creates the lease, topology holders, descriptors,
    transport client and accounting object first.  No native daemon may exist
    and the persistent process history must still be empty at construction.
    """

    def __init__(self, run, namespace_runtime, controller, supervisor, held, holders,
                 net_fds, user_fd, client, accounting, *, native_items):
        self.run = run
        self.S = module_pin(namespace_runtime, "scripts/ironwood-native-namespace-smoke.py")
        self.K = module_pin(controller, "scripts/ironwood-concurrent-namespace.py")
        self.B = module_pin(supervisor, "scripts/cec-bench-concurrent.py")
        methods(held, ("assert_held",), "POSITIVE_LEASE_INTERFACE")
        need(getattr(held, "path", None) == run.path, "POSITIVE_LEASE_BINDING")
        held.assert_held(run)
        need(run.processes() == [] and type(holders) is dict and set(holders) >= {*ROLES, "client"}
             and type(net_fds) is dict and set(net_fds) >= set(ROLES)
             and type(user_fd) is int and client is not None and accounting is not None,
             "POSITIVE_FRESH_NAMESPACE_SESSION")
        self.held, self.holders, self.net_fds = held, holders, net_fds
        self.user_fd, self.client, self.accounting = user_fd, client, accounting
        need(type(native_items) is list and native_items == [],
             "POSITIVE_FRESH_NATIVE_OWNERSHIP")
        self.items, self.closed = native_items, False
        self.path, self.manifest, self.manifest_hash = run.path, run.manifest, run.manifest_hash

    def __getattr__(self, name):
        return getattr(self.run, name)

    def _item(self, record, live=None):
        identity = record_identity(record)
        rows = [item for item in self.items
                if record_identity(item.get("native_record")) == identity]
        need(len(rows) == 1, "POSITIVE_RETAINED_NATIVE_IDENTITY")
        item = rows[0]
        if live is not None:
            actual = self.run.check_process(record)
            need(actual is live, "POSITIVE_RETAINED_NATIVE_STATE")
        return item

    def _save(self):
        self.run.save_processes([item["native_record"] for item in self.items])

    def _launch(self, operator, kind, *, fresh):
        restore = frozenset(os.sched_getaffinity(0))
        with self.B.launch_affinity(self.B.NETWORK_CPUS, restore=restore):
            return self._launch_owned(operator, kind, fresh=fresh)

    def _launch_owned(self, operator, kind, *, fresh):
        self.held.assert_held(self.run)
        state = None
        if fresh:
            item = self.S.start_daemon(self.run, operator, kind,
                self.net_fds[operator["operator_id"]], self.user_fd, self.items)
        else:
            state = self.run.native_preflight(operator)
            need(type(state.get("height")) is int and state["height"] > 0,
                 "POSITIVE_RESTART_HISTORY_REQUIRED")
            argv = self.run.launch_arguments(operator, kind)
            if kind == "engine":
                self.run.save_native_guard(operator, state, True,
                                           "before_owned_n02_positive_restart")
            item = self.S.start_exec(operator["operator_id"] + "-" + kind,
                self.net_fds[operator["operator_id"]], self.user_fd, argv,
                self.S.PLAN["input"]["binary_sha256"]["node" if kind == "node" else "engine_guard"],
                workers=self.run.manifest["resources"][
                    "node_proof_threads" if kind == "node" else "engine_workers"], daemon_logs=True)
            record = {"operator": operator["operator_id"], "kind": kind,
                "pid": item["child"].pid, "start_ticks": str(item["record"]["start_ticks"]),
                "boot_id": self.S.PLAN["clock"]["boot_id"], "executable": argv[0],
                "argv": argv, "log": str(Path(item["stdout"].name).relative_to(self.run.path)),
                "started_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "terminal": None}
            if kind == "engine":
                record["native_signing_state_before"] = state
            item["native_record"] = record
            self.items.append(item)
            need(self.run.check_process(record), "POSITIVE_RESTART_NOT_LIVE")
            self._save()
        self.accounting.tag(item["child"], kind, ROLES.index(operator["operator_id"]))
        return item

    def _ready(self, *, initial):
        current = [item for item in self.items if self.run.check_process(item["native_record"])]
        need(len(current) == 8, "POSITIVE_READY_CURRENT_CENSUS")
        if not initial:
            until = time.monotonic() + self.S.remaining(60)
            while time.monotonic() < until:
                self.held.assert_held(self.run)
                need(all(self.S.owned_identity(item, True)["pid"]
                         == item["native_record"]["pid"] for item in current),
                     "POSITIVE_READY_IDENTITY")
                status = self.run.status()
                if status.get("ready") is True:
                    return status
                time.sleep(min(.2, max(0, until - time.monotonic())))
            raise Failure("POSITIVE_RUN_NOT_READY")
        return self.S.signed_h2(self.run, self.items,
            api_request=lambda address, body, until: self.K.h2_request(
                self.client, address, body, until))

    def start(self):
        try:
            return self._start()
        except BaseException as primary:
            # S.start_exec retains every pre-return child in S.OWNED.  Close
            # exactly the subset also retained by this facade; do not discover
            # or adopt a PID from disk after a partial launch.
            for kind in ("engine", "node"):
                live = [item for item in self.items
                        if item["native_record"]["kind"] == kind
                        and self.run.check_process(item["native_record"])]
                for item in live:
                    try:
                        self.terminate(item["native_record"])
                    except BaseException as error:
                        remember(primary, error)
                if kind == "engine":
                    for item in live:
                        try:
                            self.guard_stopped(item["native_record"])
                        except BaseException as error:
                            remember(primary, error)
            raise

    def _start(self):
        need(not self.closed, "POSITIVE_RUN_FACADE_CLOSED")
        self.held.assert_held(self.run)
        live = [item for item in self.items if self.run.check_process(item["native_record"])]
        initial = not self.items
        if initial:
            need(self.run.processes() == [], "POSITIVE_FRESH_RUN_REQUIRED")
            for operator in self.run.manifest["validators"]:
                self._launch(operator, "node", fresh=True)
            self.K.pre_engine(self.run, self.items, self.holders, self.net_fds,
                              self.user_fd, self.client)
            for operator in self.run.manifest["validators"]:
                self._launch(operator, "engine", fresh=True)
        else:
            need(len(self.items) == 8 and len(live) == 6, "POSITIVE_RESTART_CENSUS")
            operator = next(row for row in self.run.manifest["validators"]
                            if row["operator_id"] == "v003")
            retired = [item for item in self.items if item["native_record"]["operator"] == "v003"]
            need(len(retired) == 2 and all(item["record"].get("reaped") is True for item in retired),
                 "POSITIVE_RESTART_RETIRED_HISTORY")
            stopped = next(item["native_record"] for item in retired
                           if item["native_record"]["kind"] == "engine")["native_signing_state_after_stop"]
            for kind in ("node", "engine"):
                item = self._launch(operator, kind, fresh=False)
                if kind == "engine":
                    need(item["native_record"]["native_signing_state_before"] == stopped,
                         "POSITIVE_RESTART_HISTORY_MISMATCH")
        self._ready(initial=initial)
        status = self.run.status()
        need(status.get("ready") is True, "POSITIVE_RUN_NOT_READY")
        return status

    def processes(self):
        return self.run.processes()

    def latest(self, rows, operator, kind):
        return self.run.latest(rows, operator, kind)

    def check_process(self, record):
        try:
            identity = record_identity(record)
        except Failure:
            return False
        rows = [item for item in self.items
                if record_identity(item.get("native_record")) == identity]
        if len(rows) != 1:
            return False
        item = rows[0]
        return (not item["record"].get("reaped", False)
                and self.run.check_process(record)
                and self.S.owned_identity(item, True)["pid"] == record["pid"])

    def terminate(self, record):
        item = self._item(record, live=True)
        self.S.send_signal(item, signal.SIGTERM)
        code = self.S.reap(item, time.monotonic() + min(12, self.S.remaining(12, True)))
        need(code == 0 and item["record"].get("identity_absent") is True,
             "POSITIVE_NATIVE_ORDINARY_EXIT")
        record.update(terminal="EXIT_OBSERVED", exit_code=0)
        item["native_record"].update(terminal="EXIT_OBSERVED", exit_code=0)
        self._save()

    def guard_stopped(self, record):
        item = self._item(record, live=False)
        value = self.run.guard_stopped(record)
        item["native_record"]["native_signing_state_after_stop"] = record[
            "native_signing_state_after_stop"]
        return value

    def save_processes(self, rows):
        need([record_identity(row) for row in rows]
             == [record_identity(item["native_record"]) for item in self.items]
             and rows == [item["native_record"] for item in self.items],
             "POSITIVE_PROCESS_HISTORY_CHANGED")
        self.run.save_processes(rows)

    def status(self):
        self.held.assert_held(self.run)
        return self.run.status()

    def verify(self):
        self.held.assert_held(self.run)
        return self.run.verify()

    def lock(self, exclusive=True):
        return self.run.lock(exclusive=exclusive)

    def stop(self):
        primary = None
        current = [item for item in self.items if self.run.check_process(item["native_record"])]
        for kind in ("engine", "node"):
            for item in [row for row in current if row["native_record"]["kind"] == kind]:
                try:
                    self.terminate(item["native_record"])
                except BaseException as error:
                    primary = remember(primary, error)
            if kind == "engine":
                for item in [row for row in current if row["native_record"]["kind"] == kind]:
                    try:
                        self.run.guard_stopped(item["native_record"])
                    except BaseException as error:
                        primary = remember(primary, error)
        self._save()
        if primary is not None:
            raise primary
        self.closed = True
        return {"status": "STOPPED", "run_id": self.manifest["run_id"],
                "history_preserved": True, "process_records": len(self.items)}


class PositiveLifecycleAdapter:
    """Actual helper ownership plus the frozen sequential wallet operation."""

    def __init__(self, runtime, *, common, lab, supervisor, sequential, summary,
                 drain_validator, namespace_adapter, controller):
        need(type(runtime) is dict and runtime.get("schema") == RUNTIME_SCHEMA,
             "POSITIVE_RUNTIME_SCHEMA")
        self.C = module_pin(common, "scripts/cec-bench-closed-loop.py")
        self.B = module_pin(supervisor, "scripts/cec-bench-concurrent.py")
        self.V = module_pin(sequential, "scripts/cec-bench-sequential.py")
        self.J = module_pin(summary, "scripts/cec-benchmark-summary.py")
        self.D = module_pin(drain_validator, "scripts/cec-sequential-drain.py")
        self.E = module_pin(namespace_adapter, "scripts/cec-net-exec.py")
        self.K = module_pin(controller, "scripts/ironwood-concurrent-namespace.py")
        methods(lab, ("new_directory", "write_new", "encoded", "request"),
                "POSITIVE_LAB_INTERFACE")
        self.lab, self.runtime = lab, runtime
        self.state, self.helper, self.wallet_launch = "NEW", None, None
        self.plan = self.hashes = self.freezes = self.executable = self.workload = None
        self.run = self.contract = self.launch = None
        self.proof_live_binding = None
        self.honest_network_events = None
        self.directory = Path(runtime.get("directory", ""))
        self.holder = runtime.get("holder")
        self.closed = False

    def _runtime(self, run, launch, contract):
        required = {"schema", "source_commit", "source_authority", "directory", "benchmark", "holder",
            "service_cgroup", "python_image", "time_image", "unit", "cgroup_io_mode"}
        need(set(self.runtime) == required and self.runtime["schema"] == RUNTIME_SCHEMA,
             "POSITIVE_RUNTIME_FIELDS")
        authority = self.K.positive_authority(self.runtime["source_authority"],
            self.K.S.PLAN, self.runtime["benchmark"])
        need(self.runtime["source_commit"] == authority["source_commit"]
             and self.K.S.sha(self.K.S.encoded(authority)) == self.K.POSITIVE_AUTHORITY_SHA256,
             "POSITIVE_RETAINED_SOURCE_AUTHORITY")
        helper_plan_bytes(contract)
        need(type(launch) is self.E.NamespaceLaunch, "POSITIVE_HELPER_LAUNCH_TYPE")
        need(isinstance(self.holder, subprocess.Popen) and self.holder.returncode is None,
             "POSITIVE_WALLET_HOLDER_REQUIRED")
        need(self.directory.is_absolute() and self.directory.parent == run.path / "evidence"
             and re.fullmatch(r"native-n02-positive-[a-z0-9][a-z0-9-]{0,31}", self.directory.name)
             and not self.directory.exists(), "POSITIVE_OUTPUT_DIRECTORY")
        unit = self.runtime["unit"]
        need(type(unit) is str and re.fullmatch(r"cec-bench-concurrent-[a-z0-9][a-z0-9-]{0,47}\.service", unit)
             and Path(self.runtime["service_cgroup"]).is_absolute()
             and Path(self.runtime["service_cgroup"]).name == unit,
             "POSITIVE_SERVICE_SCOPE")
        value = self.runtime["benchmark"]
        fields = {"schema", "execution", "name", "kind", "run_id", "manifest_sha256",
            "workload", "workload_sha256", "driver", "driver_sha256", "driver_freeze",
            "driver_freeze_sha256", "network_freeze", "network_freeze_sha256",
            "cgroup_io_mode", "time_image"}
        need(type(value) is dict and set(value) == fields
             and value["schema"] == "cec-ironwood-sequential-namespace-benchmark-v1"
             and value["execution"] == "sequential" and value["kind"] == "real_wallet"
             and value["run_id"] == contract["run_id"]
             and value["manifest_sha256"] == run.manifest_hash
             and {"path": value["network_freeze"], "sha256": value["network_freeze_sha256"]}
                 == authority["network"]
             and value["cgroup_io_mode"] == self.runtime["cgroup_io_mode"],
             "POSITIVE_BENCHMARK_BINDING")
        for label in ("python_image", "time_image"):
            image = self.runtime[label]
            need(type(image) is dict and set(image) >= {"path", "sha256"}
                 and Path(image["path"]).is_absolute()
                 and re.fullmatch(r"[0-9a-f]{64}", image["sha256"]),
                 "POSITIVE_TOOL_IMAGE")
        need(value["time_image"]["path"] == self.runtime["time_image"]["path"]
             and value["time_image"]["sha256"] == self.runtime["time_image"]["sha256"],
             "POSITIVE_TIME_IMAGE_BINDING")
        return value

    def prepare(self, run, launch, contract, deadline):
        before(deadline, "POSITIVE_PREPARE_DEADLINE")
        need(self.state == "NEW" and run.processes() == [], "POSITIVE_PREPARE_ORDER")
        value = self._runtime(run, launch, contract)
        workload_path = Path(value["workload"])
        raw = stable_bytes(workload_path, value["workload_sha256"], 65536)
        try:
            workload = json.loads(raw)
        except (ValueError, UnicodeError):
            raise Failure("POSITIVE_WORKLOAD_JSON") from None
        counts = self.V.validate_workload(workload)
        need(len(workload["actions"]) == 3
             and [action["sample"] for action in workload["actions"]]
                 == ["warmup", "measured", "measured"]
             and [action["depends_on"] for action in workload["actions"]]
                 == [None, None, 1],
             "POSITIVE_EXACT_PAYMENT_RESPEND_WORKLOAD")
        measured = [(index, action) for index, action in enumerate(workload["actions"])
                    if action["sample"] == "measured"]
        dependent = [(index, action) for index, action in measured if action["depends_on"] is not None]
        need(len(dependent) == 1 and workload["actions"][dependent[0][1]["depends_on"]]["sample"] == "measured",
             "POSITIVE_ONE_MEASURED_RESPEND_REQUIRED")
        self.lab.new_directory(self.directory)
        args = types.SimpleNamespace(**{name: Path(value[name]) if name in
            ("driver", "driver_freeze", "network_freeze") else value[name]
            for name in ("driver", "driver_freeze", "network_freeze", "driver_sha256",
                         "driver_freeze_sha256", "network_freeze_sha256")})
        executable, freezes = self.V.load_freezes(args, run, self.B)
        preparer = self.K.Preparation(run)
        need(type(preparer) is self.K.Preparation, "POSITIVE_PREPARER_TYPE")
        plan, prepared_counts = self.V.prepare(preparer, self.lab, run, self.directory,
                                               workload, value["kind"])
        need(prepared_counts == counts and time.monotonic_ns() < deadline,
             "POSITIVE_PREPARE_DEADLINE")
        hashes = {"wrapper_sha256": self.B.sha(plan), "reference_sha256": self.B.sha(plan)}
        images = {self.runtime["python_image"]["path"]: self.runtime["python_image"]["sha256"],
                  self.runtime["time_image"]["path"]: self.runtime["time_image"]["sha256"],
                  str(executable): value["driver_sha256"]}
        restore = frozenset(os.sched_getaffinity(0))
        with self.B.launch_affinity(self.B.DRIVER_CPUS, restore=restore):
            self.wallet_launch = self.B.RetainedNamespaceLaunch(self.holder,
                service_cgroup=self.runtime["service_cgroup"],
                python_image=self.runtime["python_image"]["path"],
                time_image=self.runtime["time_image"]["path"], executable_hashes=images)
        self.run, self.launch, self.contract = run, launch, contract
        self.executable, self.freezes, self.plan, self.hashes, self.workload = (
            executable, freezes, plan, hashes, workload)
        self.dependent = dependent[0][0]
        self.state = "PREPARED"
        return {"schema": PREPARATION_SCHEMA, "run_id": contract["run_id"],
            "manifest_sha256": contract["manifest_sha256"],
            "sentinel_sha256": contract["sentinel_sha256"],
            "config_hash_hex": contract["config_hash_hex"],
            "profile_id_hex": contract["profile_id_hex"],
            "sources": dict(contract["sources"]), "binaries": dict(contract["binaries"]),
            "launch": {"kind": "existing_namespace_launch",
                       "net_inode": contract["target"]["expected_netns_inode"],
                       "user_inode": contract["target"]["expected_userns_inode"]}}

    def start(self, run, launch, deadline):
        before(deadline, "POSITIVE_HELPER_START_DEADLINE")
        need(self.state == "PREPARED" and run is self.run and launch is self.launch
             and self.helper is None, "POSITIVE_HELPER_START_ORDER")
        proof = self.contract["invalid_proof"]
        stable_bytes(Path(proof["payment"]), proof["payment_sha256"], 65536)
        report_raw = stable_bytes(Path(proof["report"]), proof["report_sha256"], 65536)
        try:
            report = json.loads(report_raw)
        except (ValueError, UnicodeError):
            raise Failure("POSITIVE_INVALID_PROOF_REPORT_JSON") from None
        need(type(report) is dict and report.get("schema") == "cec-a4-malformed-proof-v1"
             and report.get("status") == "PASS"
             and report.get("classification") == "INVALID_PROOF"
             and report.get("payment_sha256") == proof["payment_sha256"]
             and report.get("accepted_root_hex") == proof["accepted_root_hex"]
             and report.get("network_id_hex") == self.contract["context"]["network_hex"]
             and report.get("config_hash_hex") == self.contract["config_hash_hex"]
             and report.get("profile_id_hex") == self.contract["profile_id_hex"]
             and report.get("fee_atomic") == proof["fee_atomic"]
             and report.get("private_material_persisted") is False,
             "POSITIVE_INVALID_PROOF_REPORT_BINDING")
        client = getattr(run, "client", None)
        need(type(client) is self.K.T.Client, "POSITIVE_RETAINED_CLIENT_REQUIRED")
        held = methods(getattr(run, "held", None), ("assert_held",),
                       "POSITIVE_LIVE_BINDING_LEASE")
        plain_run = getattr(run, "run", run)
        lease_deadline = getattr(held, "deadline_ns", None)
        request_deadline = deadline
        if type(lease_deadline) is int and not isinstance(lease_deadline, bool):
            request_deadline = min(request_deadline, lease_deadline)

        def request(body):
            held.assert_held(plain_run)
            need(time.monotonic_ns() + 2_000_000_000 < request_deadline,
                 "POSITIVE_LIVE_BINDING_DEADLINE")
            value = client.request(target["api_address"], body, timeout=2)
            held.assert_held(plain_run)
            before(request_deadline, "POSITIVE_LIVE_BINDING_DEADLINE")
            return value

        target = next(row for row in run.manifest["validators"]
                      if row["operator_id"] == "v001")
        network = request({"operation": "get_network"})
        health = request({"operation": "get_health"})
        need(type(health.get("height")) is int and not isinstance(health["height"], bool)
             and health["height"] > 0 and health.get("ready") is True,
             "POSITIVE_INVALID_PROOF_LIVE_HEALTH")
        checkpoint = request({"operation": "get_checkpoint", "height": health["height"]})
        try:
            descriptor = json.loads(base64.b64decode(
                network["network_descriptor_b64"], validate=True))
        except (KeyError, ValueError, TypeError, UnicodeError):
            raise Failure("POSITIVE_INVALID_PROOF_DESCRIPTOR") from None
        need(network.get("network_id_hex") == self.contract["context"]["network_hex"]
             and network.get("config_hash_hex") == self.contract["config_hash_hex"]
             and network.get("profile_id_hex") == self.contract["profile_id_hex"]
             and network.get("mode") == "cec"
             and descriptor.get("fixed_fee_atomic") == str(proof["fee_atomic"])
             and checkpoint.get("replay", {}).get("root_hex") == proof["accepted_root_hex"],
             "POSITIVE_INVALID_PROOF_LIVE_BINDING")
        self.proof_live_binding = {"height": health["height"],
            "accepted_root_hex": proof["accepted_root_hex"],
            "network_id_hex": network["network_id_hex"],
            "config_hash_hex": network["config_hash_hex"],
            "profile_id_hex": network["profile_id_hex"],
            "classification": report["classification"],
            "payment_sha256": proof["payment_sha256"]}
        private = self.directory / "private"
        stdout, stderr = private / "n02-helper.stdout", private / "n02-helper.stderr"
        out = err = python_fd = child = None
        try:
            out, err = stdout.open("xb"), stderr.open("xb")
            image = self.runtime["python_image"]
            python_fd, _ = self.E.verified_executable(Path(image["path"]), image["sha256"],
                                                       deadline / 1_000_000_000)
            source = stable_bytes(Path(self.E.__file__).resolve(), PINS["scripts/cec-net-exec.py"], 65536)
            bootstrap = ("import os\nos.set_inheritable(" + str(python_fd) + ", False)\n"
                + "__file__ = " + repr(str(Path(self.E.__file__).resolve())) + "\n"
                + "exec(compile(" + repr(source) + ", __file__, 'exec'))\n")
            need(len(bootstrap.encode()) <= 120 * 1024, "POSITIVE_HELPER_BOOTSTRAP_BOUND")
            argv = [image["path"], "-I", "-B", "-c", bootstrap, *launch.argv[3:]]
            cleanup = {"forced_termination": False, "members_signaled": [],
                       "live_members_after": None, "errors": []}
            self.helper_spawn_before_ns = time.monotonic_ns()
            child = subprocess.Popen(argv, executable=f"/proc/self/fd/{python_fd}", cwd=self.K.S.REPO,
                env={"PATH": os.defpath, "LANG": "C.UTF-8", "PYTHONDONTWRITEBYTECODE": "1",
                     "RAYON_NUM_THREADS": "2", "GOMAXPROCS": "1", "CEC_LAB_REPOSITORY": str(self.K.S.REPO)},
                stdin=subprocess.DEVNULL, stdout=out, stderr=err,
                pass_fds=(python_fd, *launch.pass_fds), start_new_session=True)
            self.helper_spawn_after_ns = time.monotonic_ns()
            child.cec_cleanup = cleanup
            identity = proc_identity(child.pid)
            need(identity["parent_pid"] == os.getpid() and identity["session"] == child.pid,
                 "POSITIVE_HELPER_OWNERSHIP")
            pidfd = os.pidfd_open(child.pid)
            self.helper = {"child": child, "cleanup": cleanup, "pidfd": pidfd,
                           "start_ticks": identity["start_ticks"], "stopped": False}
            self.state = "HELPER_STARTED"
            return {"child": child, "ownership": {"schema": CHILD_SCHEMA,
                "pid": child.pid, "start_ticks": identity["start_ticks"], "retained": True}}
        except BaseException:
            if child is not None and self.helper is None:
                cleanup = getattr(child, "cec_cleanup", {"forced_termination": False,
                    "members_signaled": [], "live_members_after": None, "errors": []})
                self.C.cleanup_child(child, cleanup)
            raise
        finally:
            if python_fd is not None:
                os.close(python_fd)
            if out is not None:
                out.close()
            if err is not None:
                err.close()

    def _receiver(self, run):
        need(run is self.run, "POSITIVE_RECEIVER_RUN_BINDING")
        held = methods(getattr(run, "held", None), ("assert_held",),
                       "POSITIVE_RECEIVER_LEASE")
        client = getattr(run, "client", None)
        need(type(client) is self.K.T.Client, "POSITIVE_RETAINED_CLIENT_REQUIRED")
        plain_run = getattr(run, "run", run)
        deadline = getattr(self, "_snapshot_deadline_ns", None)
        if deadline is None:
            deadline = time.monotonic_ns() + 5_000_000_000
        lease_deadline = getattr(held, "deadline_ns", None)
        if type(lease_deadline) is int and not isinstance(lease_deadline, bool):
            deadline = min(deadline, lease_deadline)

        def request(body, *, token=None):
            held.assert_held(plain_run)
            # Client.request has its own fixed timeout.  Requiring that full
            # bound to fit before the retained lease/caller deadline prevents
            # an observation from escaping either ownership window.
            need(time.monotonic_ns() + 2_000_000_000 < deadline,
                 "POSITIVE_RECEIVER_DEADLINE")
            value = client.request(target["api_address"], body,
                                   token=token, timeout=2)
            held.assert_held(plain_run)
            before(deadline, "POSITIVE_RECEIVER_DEADLINE")
            return value

        target = next(row for row in run.manifest["validators"]
                      if row["operator_id"] == "v001")
        health = request({"operation": "get_health"})
        token_path = run.path / "validators/v001/metrics-token"
        token = token_path.read_text().strip()
        need(re.fullmatch(r"[0-9a-f]{64}", token) is not None, "POSITIVE_METRICS_TOKEN")
        metrics = request({"operation": "get_metrics"}, token=token)
        return health, metrics

    def snapshot(self, run, child, phase, deadline):
        before(deadline, "POSITIVE_SNAPSHOT_DEADLINE")
        need(self.state in ("HELPER_STARTED", "VALID_COMPLETE") and run is self.run
             and self.helper is not None and child is self.helper["child"]
             and phase in ("before", "during", "after"), "POSITIVE_SNAPSHOT_ORDER")
        identity = proc_identity(child.pid)
        need(identity["start_ticks"] == self.helper["start_ticks"]
             and identity["state"] not in ("Z", "X"), "POSITIVE_HELPER_CHANGED")
        self._snapshot_deadline_ns = deadline
        try:
            health, metrics = self._receiver(run)
        finally:
            del self._snapshot_deadline_ns
        receiver = self.run.latest(self.run.processes(), "v001", "node")
        need(receiver is not None and self.run.check_process(receiver),
             "POSITIVE_RECEIVER_NOT_LIVE")
        proc = self.C.proc_snapshot(receiver["pid"])
        need(type(proc) is dict
             and type(proc.get("rss_bytes")) is int
             and not isinstance(proc["rss_bytes"], bool)
             and proc["rss_bytes"] >= 0
             and type(proc.get("threads")) is int
             and not isinstance(proc["threads"], bool)
             and proc["threads"] > 0,
             "POSITIVE_RECEIVER_RESOURCE_UNAVAILABLE")
        fd_count = len(list(Path(f"/proc/{receiver['pid']}/fd").iterdir()))
        sockets = 0
        for fd in Path(f"/proc/{receiver['pid']}/fd").iterdir():
            try:
                sockets += os.readlink(fd).startswith("socket:[")
            except FileNotFoundError:
                pass
        cgroup = Path("/sys/fs/cgroup") / self.runtime["service_cgroup"].lstrip("/")
        memory = int((cgroup / "memory.current").read_text().strip())
        # Transport admission gauges and retained high-water counts are actual
        # transport observations; node verification backlog remains separate.
        queues = {"pending": metrics["network_admission"]["admitted_requests"],
                  "per_peer": metrics["network_admission"]["per_peer_requests_peak"],
                  "verification": health["verification_queued"]}
        need(time.monotonic_ns() < deadline, "POSITIVE_SNAPSHOT_DEADLINE")
        return {"schema": SNAPSHOT_SCHEMA, "phase": phase, "run_id": self.contract["run_id"],
            "config_hash_hex": self.contract["config_hash_hex"],
            "profile_id_hex": self.contract["profile_id_hex"], "status": run.status(),
            "receiver_metrics": metrics, "queues": queues,
            "proof_pool": {"active": health["verification_active"],
                           "queued": health["verification_queued"]},
            "node_work_pool": metrics["verification_work_pool"],
            "resources": {"rss_bytes": proc["rss_bytes"], "fd_count": fd_count,
                "threads": proc["threads"], "sockets": sockets,
                "cgroup_memory_current_bytes": memory}}

    def drive_valid(self, run, helper_child, observe_during, deadline):
        before(deadline, "POSITIVE_PAYMENT_DEADLINE")
        need(self.state == "HELPER_STARTED" and run is self.run
             and helper_child is self.helper["child"] and callable(observe_during),
             "POSITIVE_PAYMENT_ORDER")
        need(self.run.check_process(self.run.latest(self.run.processes(), "v001", "node")),
             "POSITIVE_RECEIVER_NOT_LIVE")
        # This marker follows the real raw-prefix write flush, not process startup.
        helper_stdout = self.directory / "private/n02-helper.stdout"
        while True:
            before(deadline, "POSITIVE_PRESSURE_START_DEADLINE")
            need(helper_child.poll() is None, "POSITIVE_HELPER_ENDED_BEFORE_PAYMENT")
            raw = helper_stdout.read_bytes()
            need(len(raw) <= MAX_JSON, "POSITIVE_HELPER_LOG_BOUND")
            notices = re.findall(rb"N02_PRESSURE_ACTIVE elapsed_ns=([0-9]+)\n", raw)
            if notices:
                self.pressure_observed_ns = time.monotonic_ns()
                self.pressure_first_flush_ns = int(notices[0])
                break
            time.sleep(0.01)
        self.payment_before_ns = time.monotonic_ns()
        private = self.directory / "private"
        stdout, stderr = private / "driver.stdout", private / "driver.stderr"
        trace_path = self.directory / "driver/trace.json"
        need(not trace_path.exists(), "POSITIVE_WALLET_TRACE_ALREADY_EXISTS")
        argv = [str(self.wallet_launch.time_image), "-v", "-o", str(private / "driver-time.txt"),
                str(self.executable), "--plan", str(self.plan)]
        child = None
        wallet_origin_before_ns = time.monotonic_ns()
        with stdout.open("xb") as out, stderr.open("xb") as err, self.B.retained_driver_child(
                self.C, argv, out, err, launch_context=self.wallet_launch,
                deadline_ns=deadline) as child:
            need(type(getattr(child, "cec_launch", None)) is dict
                 and child.cec_launch.get("schema") == "cec-retained-namespace-launch-v1",
                 "POSITIVE_WALLET_HANDSHAKE")
            self.run.accounting.tag(child, "driver")
            # GNU time is the retained direct child and starts the Rust wallet
            # below it. The Rust Instant origin is after the pre-launch bound
            # and before its first trace write, so first observed trace
            # existence supplies the conservative upper bound.
            while not trace_path.exists():
                before(deadline, "POSITIVE_WALLET_ORIGIN_DEADLINE")
                need(not self.C.child_exited(child)
                     and stdout.stat().st_size + stderr.stat().st_size <= MAX_JSON,
                     "POSITIVE_WALLET_ORIGIN_UNOBSERVED")
                time.sleep(0.005)
            wallet_origin_after_ns = time.monotonic_ns()
            observe_during()
            while not self.C.child_exited(child):
                before(deadline, "POSITIVE_PAYMENT_DEADLINE")
                need(self.C.proc_snapshot(child.pid) is not None
                     and stdout.stat().st_size + stderr.stat().st_size <= MAX_JSON,
                     "POSITIVE_WALLET_CHILD_CHANGED")
                time.sleep(min(0.1, max(0, (deadline - time.monotonic_ns()) / 1_000_000_000)))
        need(child is not None and child.returncode == 0
             and child.cec_cleanup.get("live_members_after") == []
             and child.cec_cleanup.get("errors") == []
             and child.cec_cleanup.get("forced_termination") is False,
             "POSITIVE_WALLET_NOT_CLEAN")
        observation = self.V.validate_trace(self.directory, run, self.hashes, self.freezes,
            self.B, self.J, drain_validator=self.D)
        self.K.sequential_exit(observation, child.returncode)
        trace = self.B.read_json(trace_path, MAX_JSON, True)
        self.payment_after_ns = time.monotonic_ns()
        receipt = payment_receipt(trace, self.contract, self.dependent)
        self.honest_network_events = {
            name: {"minimum_ns": wallet_origin_before_ns + offset,
                   "maximum_ns": wallet_origin_after_ns + offset}
            for name, offset in receipt["event_offsets_ns"].items()}
        self.state = "VALID_COMPLETE"
        return receipt

    def stop(self, child, deadline):
        before(deadline, "POSITIVE_HELPER_STOP_DEADLINE")
        need(self.helper is not None and child is self.helper["child"]
             and not self.helper["stopped"], "POSITIVE_HELPER_STOP_ORDER")
        # A successful helper drains to its own terminal result.  Signalling its
        # Tokio ctrl-c path deliberately returns 124 and cannot be relabelled as
        # the controller's required ordinary zero exit.
        while not self.C.child_exited(child):
            before(deadline, "POSITIVE_HELPER_DRAIN_DEADLINE")
            time.sleep(min(0.05, max(0, (deadline - time.monotonic_ns()) / 1_000_000_000)))
        self.C.cleanup_child(child, self.helper["cleanup"])
        need(child.returncode == 0 and self.helper["cleanup"]["live_members_after"] == []
             and self.helper["cleanup"]["errors"] == []
             and self.helper["cleanup"]["forced_termination"] is False,
             "POSITIVE_HELPER_NOT_CLEAN")
        os.close(self.helper["pidfd"])
        self.helper["pidfd"], self.helper["stopped"] = None, True
        return {"schema": STOP_SCHEMA, "pid": child.pid,
            "start_ticks": self.helper["start_ticks"], "exit_code": 0,
            "drained": True, "descendants_remaining": 0}

    def mixed_evidence(self):
        need(self.helper is not None and self.helper["stopped"], "POSITIVE_EVIDENCE_BEFORE_STOP")
        raw = Path(self.contract["helper"]["result"]).read_bytes()
        need(0 < len(raw) <= 1024 * 1024, "POSITIVE_HELPER_RESULT_BOUND")
        try:
            report = json.loads(raw)
        except (ValueError, UnicodeError):
            raise Failure("POSITIVE_HELPER_RESULT_JSON") from None
        return {"helper_report": report,
            "helper_origin_before_ns": self.helper_spawn_before_ns,
            "helper_origin_after_ns": self.pressure_observed_ns - self.pressure_first_flush_ns,
            "payment_before_ns": self.payment_before_ns,
            "payment_after_ns": self.payment_after_ns,
            "honest_network_events": self.honest_network_events,
            "proof_live_binding": self.proof_live_binding}

    def close(self, deadline):
        before(deadline, "POSITIVE_CLOSE_DEADLINE")
        primary = None
        if self.helper is not None and not self.helper["stopped"]:
            try:
                self.C.cleanup_child(self.helper["child"], self.helper["cleanup"])
            except BaseException as error:
                primary = remember(primary, error)
            descriptor, self.helper["pidfd"] = self.helper["pidfd"], None
            if descriptor is not None:
                try:
                    os.close(descriptor)
                except BaseException as error:
                    primary = remember(primary, error)
            self.helper["stopped"] = (self.helper["child"].returncode is not None
                and self.helper["cleanup"].get("live_members_after") == []
                and self.helper["cleanup"].get("errors") == [])
        if self.wallet_launch is not None and not self.wallet_launch.closed:
            try:
                self.wallet_launch.close()
            except BaseException as error:
                primary = remember(primary, error)
        if primary is not None:
            raise primary
        remaining = int(self.helper is not None and not self.helper["stopped"])
        if self.wallet_launch is not None:
            remaining += sum(row["child"].returncode is None for row in self.wallet_launch.children)
        need(remaining == 0, "POSITIVE_CLOSE_CHILD_REMAINS")
        self.closed = True
        return {"schema": CLOSE_SCHEMA, "owned_children_remaining": 0}


class PositiveSession:
    """Retain the real facade and adapter for the coordinator's outer finally."""

    def __init__(self, facade, adapter, controller, helper_launch):
        self.facade, self.adapter, self.controller = facade, adapter, controller
        self.helper_launch = helper_launch

    def execute(self):
        result = self.controller.execute()
        need(type(result) is dict and result.get("status") == "PASS"
             and result.get("mixed_traffic_native_acceptance") == "PASS",
             "POSITIVE_EXECUTION_RESULT")
        return result

    def close(self, deadline):
        # Independent attempts matter even when a previous controller cleanup
        # failed. The outer namespace owner still closes S.OWNED afterwards.
        primary = None
        for owner, action in ((self.adapter, lambda: self.adapter.close(deadline)),
                              (self.facade, self.facade.stop),
                              (self.helper_launch, self.helper_launch.close)):
            if getattr(owner, "closed", False):
                continue
            try:
                action()
            except BaseException as error:
                primary = remember(primary, error)
        try:
            rows = self.facade.run.processes()
            need(rows == [item["native_record"] for item in self.facade.items],
                 "POSITIVE_TERMINAL_HISTORY_CHANGED")
            need(all(any(owned is item for owned in self.facade.S.OWNED)
                     and item["record"].get("reaped") is True
                     and item["record"].get("identity_absent") is True
                     and item["record"].get("exit_code") == 0
                     and item["native_record"].get("terminal") == "EXIT_OBSERVED"
                     and item["native_record"].get("exit_code") == 0
                     for item in self.facade.items), "POSITIVE_TERMINAL_CHILD_INCOMPLETE")
        except BaseException as error:
            primary = remember(primary, error)
        if primary is not None:
            raise primary
        return {"status": "STOPPED", "process_records": len(self.facade.items),
                "history_preserved": True}


def prepare_positive_session(contract, generated, helper_launch, runtime, *, plain_run,
                     namespace_runtime, namespace_controller, supervisor, held,
                     holders, net_fds, user_fd, client, accounting, common, lab,
                     sequential, summary, drain_validator, namespace_adapter,
                     n02_controller, native_items):
    """Construct the exact join before any of its children can be launched.

    The caller is the existing namespace coordinator after it has acquired the
    run lease and fresh topology, but before it has launched a native daemon.
    All arguments are retained in-process objects or authenticated frozen input;
    no object is reconstructed from a public PID or namespace inode.
    """
    N = module_pin(n02_controller,
                   "crates/cec-lab/tests/ironwood_n02_native.py")
    need(type(contract) is dict and type(generated) is dict
         and callable(getattr(N, "PositiveNativeController", None)),
         "POSITIVE_EXECUTION_INPUT")
    facade = PositiveRunFacade(plain_run, namespace_runtime,
        namespace_controller, supervisor, held, holders, net_fds, user_fd,
        client, accounting, native_items=native_items)
    adapter = PositiveLifecycleAdapter(runtime, common=common, lab=lab,
        supervisor=supervisor, sequential=sequential, summary=summary,
        drain_validator=drain_validator, namespace_adapter=namespace_adapter,
        controller=namespace_controller)
    controller = N.PositiveNativeController(contract, facade, generated,
                                             helper_launch, adapter)
    return PositiveSession(facade, adapter, controller, helper_launch)


def execute_positive(contract, generated, helper_launch, runtime, **components):
    """Convenience entrypoint; the namespace owner uses the retained session."""
    components.setdefault("native_items", [])
    return prepare_positive_session(contract, generated, helper_launch, runtime,
                                    **components).execute()
