#!/usr/bin/env python3
"""Public component/integration checks for the positive N02 adapter.

Fixtures use public JSON and short public Python children only.  They create no
CEC run, keys, wallet request, namespace topology, native node or network.
"""
from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import types
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[3]


def load(name, relative):
    path = ROOT / relative
    spec = importlib.util.spec_from_file_location(name, path)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


A = load("n02_positive_adapter_subject", "crates/cec-lab/tests/ironwood_n02_positive_adapter.py")
C = load("n02_positive_common", "scripts/cec-bench-closed-loop.py")
B = load("n02_positive_supervisor", "scripts/cec-bench-concurrent.py")
V = load("n02_positive_sequential", "scripts/cec-bench-sequential.py")
N = load("n02_positive_controller", "crates/cec-lab/tests/ironwood_n02_native.py")
T = load("n02_positive_controller_fixtures", "crates/cec-lab/tests/test_ironwood_n02_native.py")
CT = load("n02_positive_client_transport", "scripts/cec-bench-client-transport.py")


def contract():
    return {"run_id": "01" * 16, "config_hash_hex": "02" * 32,
            "profile_id_hex": "03" * 32}


def action(tx, height, tip, *, dependency=None, submit_ns=20, recipient_ns=50):
    return {"sample": "measured", "depends_on": dependency, "outcome": "PASS",
        "tx_id_hex": tx, "checkpoint": {"height": height, "verified_tip_height": tip},
        "offsets_ns": {"dependent_input_consumption_verified":
                       None if dependency is None else 99,
                       "native_recipient_verified": recipient_ns},
        "commands": [{"command": "send",
            "offsets_ns": {"submit_request_started": submit_ns}}]}


def trace():
    return {"state": "PASS", "actions": [
        {"sample": "warmup", "depends_on": None, "outcome": "PASS",
         "tx_id_hex": "09" * 32, "checkpoint": {"height": 1, "verified_tip_height": 1},
         "offsets_ns": {"dependent_input_consumption_verified": None}},
        action("0a" * 32, 4, 5),
        action("0b" * 32, 7, 8, dependency=1, submit_ns=80, recipient_ns=100)]}


def helper_contract(directory):
    target = {"peer_id": "12D3KooW" + "a" * 44, "address": "/ip4/172.28.99.3/tcp/12345",
        "expected_netns_inode": 11, "expected_userns_inode": 12,
        "host_netns_inode": 21, "host_userns_inode": 22}
    limits = {"max_frame": 65536, "max_inflight": 32, "max_per_peer": 4,
        "request_timeout_ms": 2000, "overall_deadline_ms": 200000,
        "drain_timeout_ms": 1000, "hold_ms": 2000}
    value = {**contract(), "sender": {"peer_id": "12D3KooW" + "b" * 44},
        "target": target, "context": {"network_hex": "04" * 32,
            "config_hex": "02" * 32, "profile_hex": "03" * 32}, "limits": limits,
        "invalid_proof": {"payment": str(directory / "invalid-proof.bin"),
            "payment_sha256": "05" * 32, "accepted_root_hex": "06" * 32,
            "fee_atomic": 1}}
    plan = {"schema": "cec-n02-malformed-pressure-plan-v1", "run_id": value["run_id"],
        "role": "n02-test-only-raw-transport", "sender_peer_id": value["sender"]["peer_id"],
        "target_peer_id": target["peer_id"], "target": {"scope": "isolated_cec_lab_v1",
            "address": target["address"], "expected_netns_inode": 11,
            "expected_userns_inode": 12, "host_netns_inode": 21, "host_userns_inode": 22},
        "context": value["context"], "max_frame": 65536, "named_cases": list(A.N02_CASES),
        "request_timeout_ms": 2000, "overall_deadline_ms": 200000,
        "drain_timeout_ms": 1000,
        "incomplete_prefix": {"count": 4, "hold_ms": 2000, "rounds": 64},
        "invalid_proof": {"path": value["invalid_proof"]["payment"],
            "sha256": value["invalid_proof"]["payment_sha256"],
            "accepted_root_hex": value["invalid_proof"]["accepted_root_hex"],
            "fee_atomic": 1, "attempts": 16, "max_inflight": 4}}
    raw = (json.dumps(plan, sort_keys=True, separators=(",", ":")) + "\n").encode()
    plan_path, key, result = directory / "plan.json", directory / "key", directory / "result.json"
    plan_path.write_bytes(raw)
    key.write_bytes(b"public-test-key")
    key.chmod(0o600)
    value["helper"] = {"plan": str(plan_path), "plan_sha256": hashlib.sha256(raw).hexdigest(),
                       "transport_key": str(key), "result": str(result)}
    return value, plan


class PinsAndPureContract(unittest.TestCase):
    def test_current_controller_is_pinned_without_historical_runtime_authority(self):
        self.assertIs(A.module_pin(N, "crates/cec-lab/tests/ironwood_n02_native.py"), N)
        self.assertEqual(A.RUNTIME_SCHEMA, "cec-ironwood-n02-positive-adapter-runtime-v2")
        self.assertFalse(any(hasattr(A, name) for name in
                             ("SOURCE_COMMIT", "NETWORK_FREEZE", "CONTROLLER_REVIEW")))

    def test_actual_supported_modules_are_exactly_pinned(self):
        for index, relative in enumerate(A.PINS):
            with self.subTest(module=relative):
                module = load("positive_final_module_" + str(index), relative)
                self.assertIs(A.module_pin(module, relative), module)

    def test_sequential_workload_accepts_one_ordered_measured_respend(self):
        workload = {"schema": "cec-closed-loop-workload-v1", "drain_seconds": 30,
            "actions": [
                {"sample": "warmup", "sender": "warm_sender", "recipient": "warm_receiver",
                 "amount": 2, "depends_on": None},
                {"sample": "measured", "sender": "alice", "recipient": "bob",
                 "amount": 40, "depends_on": None},
                {"sample": "measured", "sender": "bob", "recipient": "carol",
                 "amount": 20, "depends_on": 1}]}
        self.assertEqual(V.validate_workload(workload), {
            "schema": "cec-wallet-end-to-end-plan-v2", "planned_actions": 3,
            "warmup_actions": 1, "measured_actions": 2})

    def test_payment_receipt_uses_validated_dependency_and_heights(self):
        value = A.payment_receipt(trace(), contract(), 2)
        self.assertEqual(value["validation"], "VALID")
        self.assertEqual(value["payment_tx_id_hex"], "0a" * 32)
        self.assertEqual(value["respend_tx_id_hex"], "0b" * 32)
        self.assertEqual((value["payment_committed_height"],
                          value["recipient_verified_height"],
                          value["respend_committed_height"]), (4, 5, 7))
        self.assertTrue(value["received_output_respended"])

    def test_payment_receipt_rejects_unproven_input_consumption(self):
        value = trace()
        value["actions"][2]["offsets_ns"]["dependent_input_consumption_verified"] = None
        with self.assertRaisesRegex(A.Failure, "POSITIVE_PAYMENT_TRACE_INCOMPLETE"):
            A.payment_receipt(value, contract(), 2)

    def test_payment_receipt_rejects_nonincreasing_checkpoint(self):
        value = trace()
        value["actions"][2]["checkpoint"]["height"] = 5
        with self.assertRaisesRegex(A.Failure, "POSITIVE_PAYMENT_HEIGHT_ORDER"):
            A.payment_receipt(value, contract(), 2)

    def test_payment_receipt_rejects_duplicate_transaction(self):
        value = trace()
        value["actions"][2]["tx_id_hex"] = value["actions"][1]["tx_id_hex"]
        with self.assertRaisesRegex(A.Failure, "POSITIVE_PAYMENT_TRACE_INCOMPLETE"):
            A.payment_receipt(value, contract(), 2)

    def test_helper_plan_bytes_binds_exact_fresh_public_fixture(self):
        with tempfile.TemporaryDirectory(prefix="cec-n02-helper-plan-") as directory:
            value, _ = helper_contract(Path(directory))
            raw = A.helper_plan_bytes(value)
            self.assertEqual(hashlib.sha256(raw).hexdigest(), value["helper"]["plan_sha256"])

    def test_helper_plan_bytes_rejects_preexisting_result(self):
        with tempfile.TemporaryDirectory(prefix="cec-n02-helper-plan-") as directory:
            value, _ = helper_contract(Path(directory))
            Path(value["helper"]["result"]).write_text("stale")
            with self.assertRaisesRegex(A.Failure, "POSITIVE_HELPER_RESULT_ALREADY_EXISTS"):
                A.helper_plan_bytes(value)

    def test_adapter_source_does_not_call_full_roster_supervisor(self):
        raw = (ROOT / "crates/cec-lab/tests/ironwood_n02_positive_adapter.py").read_text()
        self.assertNotIn(".supervise(", raw)
        self.assertIn("retained_driver_child(", raw)
        self.assertIn("RetainedNamespaceLaunch(", raw)


class PublicOwnedProcessIntegration(unittest.TestCase):
    def test_actual_retained_driver_child_owns_and_cleans_public_child(self):
        with tempfile.TemporaryDirectory(prefix="cec-n02-positive-public-") as root:
            root = Path(root)
            with (root / "stdout").open("xb") as out, (root / "stderr").open("xb") as err:
                with B.retained_driver_child(C,
                        [sys.executable, "-I", "-B", "-c", "pass"], out, err,
                        launch_context=None, deadline_ns=time.monotonic_ns() + 5_000_000_000) as child:
                    identity = A.proc_identity(child.pid)
                    self.assertEqual(identity["parent_pid"], os.getpid())
                    self.assertEqual(identity["session"], child.pid)
                    until = time.monotonic() + 3
                    while not C.child_exited(child) and time.monotonic() < until:
                        time.sleep(.01)
            self.assertEqual(child.returncode, 0)
            self.assertEqual(child.cec_cleanup["live_members_after"], [])
            self.assertEqual(child.cec_cleanup["errors"], [])
            self.assertFalse(child.cec_cleanup["forced_termination"])

    def test_adapter_stop_drains_naturally_exited_owned_child(self):
        child = subprocess.Popen([sys.executable, "-I", "-B", "-c", "pass"],
                                 start_new_session=True)
        identity = A.proc_identity(child.pid)
        cleanup = {"forced_termination": False, "members_signaled": [],
                   "live_members_after": None, "errors": []}
        child.cec_cleanup = cleanup
        fd = os.pidfd_open(child.pid)
        adapter = object.__new__(A.PositiveLifecycleAdapter)
        adapter.C, adapter.helper = C, {"child": child, "cleanup": cleanup, "pidfd": fd,
            "start_ticks": identity["start_ticks"], "stopped": False}
        value = adapter.stop(child, time.monotonic_ns() + 3_000_000_000)
        self.assertEqual(value["schema"], A.STOP_SCHEMA)
        self.assertEqual(value["exit_code"], 0)
        self.assertEqual(cleanup["live_members_after"], [])

    def test_adapter_close_forces_and_reaps_only_retained_public_child(self):
        child = subprocess.Popen([sys.executable, "-I", "-B", "-c", "import time;time.sleep(30)"],
                                 start_new_session=True)
        identity = A.proc_identity(child.pid)
        cleanup = {"forced_termination": False, "members_signaled": [],
                   "live_members_after": None, "errors": []}
        child.cec_cleanup = cleanup
        adapter = object.__new__(A.PositiveLifecycleAdapter)
        adapter.C, adapter.helper = C, {"child": child, "cleanup": cleanup,
            "pidfd": os.pidfd_open(child.pid), "start_ticks": identity["start_ticks"],
            "stopped": False}
        adapter.wallet_launch, adapter.closed = None, False
        value = adapter.close(time.monotonic_ns() + 3_000_000_000)
        self.assertEqual(value, {"schema": A.CLOSE_SCHEMA, "owned_children_remaining": 0})
        self.assertIsNotNone(child.returncode)
        self.assertEqual(cleanup["live_members_after"], [])
        self.assertTrue(cleanup["forced_termination"])


class PublicObservationPath:
    """Finite public stand-in for process descriptors and cgroup files."""

    def __init__(self, value):
        self.value = str(value)

    def __truediv__(self, other):
        return PublicObservationPath(self.value + "/" + str(other))

    def iterdir(self):
        if self.value != "/proc/101/fd":
            raise AssertionError("unexpected public fixture directory")
        return iter(())

    def read_text(self):
        if self.value != "/sys/fs/cgroup/public-fixture/memory.current":
            raise AssertionError("unexpected public fixture read")
        return "4096\n"


class PublicObservationComposition(unittest.TestCase):
    def fixture(self, directory, rss):
        path = Path(directory)
        token = path / "validators/v001/metrics-token"
        token.parent.mkdir(parents=True)
        token.write_text("ab" * 32 + "\n")
        health = {"backlog": 0, "verification_active": 0, "verification_queued": 0}
        metrics = {"public_fixture": 1, "network_admission": {
            "admitted_requests": 0, "per_peer_requests_peak": 0},
            "verification_work_pool": {"schema": "cec-node-verification-work-pool-v1",
                "scope": "public fixture", "active": 0, "active_peak": 1,
                "available": 1, "limit": 1, "admission_refused": 0}}
        client = object.__new__(CT.Client)
        client.request = mock.Mock(side_effect=[health, metrics])
        held = types.SimpleNamespace(assert_held=mock.Mock(),
            deadline_ns=time.monotonic_ns() + 5_000_000_000)
        receiver = {"operator": "v001", "kind": "node", "pid": 101,
                    "start_ticks": "100"}
        run = types.SimpleNamespace(path=path, client=client, held=held,
            manifest={"validators": [{"operator_id": "v001",
                                      "api_address": "127.0.0.1:1234"}]},
            processes=lambda: [receiver], latest=lambda *args: receiver,
            check_process=lambda record: record is receiver,
            status=lambda: {"public_fixture": True})
        child = types.SimpleNamespace(pid=102)
        adapter = object.__new__(A.PositiveLifecycleAdapter)
        adapter.state, adapter.run = "HELPER_STARTED", run
        adapter.helper = {"child": child, "start_ticks": 200}
        adapter.C = types.SimpleNamespace(proc_snapshot=lambda pid: {
            "rss_bytes": rss, "threads": 2})
        adapter.K = types.SimpleNamespace(T=CT)
        adapter.lab = types.SimpleNamespace(request=mock.Mock(
            side_effect=AssertionError("host transport selected")))
        adapter.runtime = {"service_cgroup": "/public-fixture"}
        adapter.contract = contract()
        return adapter, run, child, held, client, health, metrics

    def test_snapshot_composes_retained_client_and_public_resources(self):
        with tempfile.TemporaryDirectory(prefix="cec-n02-positive-observe-") as directory:
            adapter, run, child, held, client, health, metrics = self.fixture(directory, 1024)
            with mock.patch.object(A, "proc_identity", return_value={
                    "start_ticks": 200, "state": "S"}), \
                    mock.patch.object(A, "Path", PublicObservationPath):
                value = adapter.snapshot(run, child, "during",
                    time.monotonic_ns() + 5_000_000_000)
        self.assertEqual(value["receiver_metrics"], metrics)
        self.assertEqual(value["queues"], {"pending": 0, "per_peer": 0,
                                           "verification": 0})
        self.assertEqual(value["proof_pool"], {"active": 0, "queued": 0})
        self.assertEqual(value["node_work_pool"], metrics["verification_work_pool"])
        self.assertEqual(value["resources"], {"rss_bytes": 1024, "fd_count": 0,
            "threads": 2, "sockets": 0, "cgroup_memory_current_bytes": 4096})
        self.assertEqual(client.request.call_count, 2)
        self.assertEqual(client.request.call_args.kwargs["token"], "ab" * 32)
        self.assertEqual(held.assert_held.call_count, 4)
        adapter.lab.request.assert_not_called()

    def test_snapshot_refuses_unavailable_rss(self):
        with tempfile.TemporaryDirectory(prefix="cec-n02-positive-observe-") as directory:
            adapter, run, child, _, _, _, _ = self.fixture(directory, None)
            with mock.patch.object(A, "proc_identity", return_value={
                    "start_ticks": 200, "state": "S"}), \
                    mock.patch.object(A, "Path", PublicObservationPath):
                with self.assertRaisesRegex(
                        A.Failure, "POSITIVE_RECEIVER_RESOURCE_UNAVAILABLE"):
                    adapter.snapshot(run, child, "before",
                        time.monotonic_ns() + 5_000_000_000)

    def test_receiver_rejects_nonretained_client(self):
        with tempfile.TemporaryDirectory(prefix="cec-n02-positive-observe-") as directory:
            adapter, run, _, _, _, _, _ = self.fixture(directory, 1)
            run.client = mock.Mock()
            with self.assertRaisesRegex(A.Failure, "POSITIVE_RETAINED_CLIENT_REQUIRED"):
                adapter._receiver(run)


class FacadeIdentityTests(unittest.TestCase):
    def item(self):
        record = {"operator": "v003", "kind": "engine", "pid": 123,
                  "start_ticks": "456", "terminal": None}
        return {"native_record": record, "record": {"reaped": False},
                "child": types.SimpleNamespace(pid=123)}

    def test_facade_maps_decoded_record_to_retained_identity(self):
        item = self.item()
        facade = object.__new__(A.PositiveRunFacade)
        facade.items = [item]
        facade.run = types.SimpleNamespace(check_process=lambda row: row.get("terminal") is None)
        decoded = copy.deepcopy(item["native_record"])
        self.assertIs(facade._item(decoded, live=True), item)

    def test_facade_rejects_pid_start_identity_drift(self):
        item = self.item()
        facade = object.__new__(A.PositiveRunFacade)
        facade.items = [item]
        facade.run = types.SimpleNamespace(check_process=lambda row: True)
        changed = copy.deepcopy(item["native_record"])
        changed["start_ticks"] = "457"
        with self.assertRaisesRegex(A.Failure, "POSITIVE_RETAINED_NATIVE_IDENTITY"):
            facade._item(changed, live=True)


class PublicExecuteJoin(unittest.TestCase):
    def test_execute_positive_instantiates_reviewed_controller_join(self):
        value, events = T.contract(), []
        run = T.FakeFreshRun(value, events)
        engine_ids={row['operator_id']:row['engine_node_id']for row in T.generated(value)['validators']}
        for row in run.manifest['validators']:row['engine_node_id']=engine_ids[row['operator_id']]
        launch = T.FakeLaunch(value, events)
        driver = T.FakePositiveDriver(value, events)
        with mock.patch.object(A, "PositiveRunFacade", return_value=run) as facade, \
                mock.patch.object(A, "PositiveLifecycleAdapter", return_value=driver) as adapter:
            result = A.execute_positive(value, T.generated(value), launch,
                {"schema": A.RUNTIME_SCHEMA}, plain_run=object(),
                namespace_runtime=object(), namespace_controller=object(),
                supervisor=object(), held=object(), holders={}, net_fds={},
                user_fd=3, client=object(), accounting=object(), common=object(),
                lab=object(), sequential=object(), summary=object(),
                drain_validator=object(), namespace_adapter=object(),
                n02_controller=N)
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(result["mixed_traffic_native_acceptance"], "PASS")
        facade.assert_called_once()
        adapter.assert_called_once()
        self.assertLess(events.index("driver.prepare"), events.index("run.start"))
        self.assertLess(events.index("driver.drive.begin"), events.index("run.verify"))
        self.assertEqual(events[-1], "run.stop")


if __name__ == "__main__":
    unittest.main(verbosity=2)
