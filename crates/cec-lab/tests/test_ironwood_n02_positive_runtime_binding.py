#!/usr/bin/env python3
"""Public-stub checks for positive N02 runtime/source and CPU-role binding.

No CEC process, namespace, wallet request, key, or private runtime artifact is
created.  ``CEC_POSITIVE_ADAPTER_SUBJECT`` permits an independent worktree to
exercise an exact frozen adapter snapshot before the test is integrated beside
that source; the normal default is the repository-local adapter.
"""
from __future__ import annotations

import contextlib
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import time
import types
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[3]
SUBJECT = Path(os.environ.get(
    "CEC_POSITIVE_ADAPTER_SUBJECT",
    ROOT / "crates/cec-lab/tests/ironwood_n02_positive_adapter.py",
)).resolve(strict=True)
EXPECTED_SUBJECT_SHA256 = os.environ.get("CEC_POSITIVE_ADAPTER_SHA256")


def load_subject():
    spec = importlib.util.spec_from_file_location("positive_runtime_binding_subject", SUBJECT)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


A = load_subject()


def encoded(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode()


def digest(value):
    return hashlib.sha256(value).hexdigest()


class Holder:
    returncode = None


class NamespaceLaunch:
    pass


class RuntimeFixture:
    def __init__(self, root):
        self.root = Path(root)
        self.commit = "1a" * 20
        self.network = {"path": str(self.root / "public-network-freeze.json"),
                        "sha256": "2b" * 32}
        self.authority = {"source_commit": self.commit, "network": dict(self.network),
                          "public_authenticated_fixture": True}
        self.benchmark = {
            "schema": "cec-ironwood-sequential-namespace-benchmark-v1",
            "execution": "sequential", "name": "public-runtime-binding", "kind": "real_wallet",
            "run_id": "3c" * 16, "manifest_sha256": "4d" * 32,
            "workload": str(self.root / "public-workload.json"), "workload_sha256": "5e" * 32,
            "driver": str(self.root / "public-driver"), "driver_sha256": "6f" * 32,
            "driver_freeze": str(self.root / "public-driver-freeze.json"),
            "driver_freeze_sha256": "70" * 32,
            "network_freeze": self.network["path"],
            "network_freeze_sha256": self.network["sha256"],
            "cgroup_io_mode": "direct", "time_image": {
                "path": "/usr/bin/time", "sha256": "81" * 32},
        }
        self.source_authority = {"schema": "public-authenticated-source-boundary-v1"}
        self.runtime = {
            "schema": A.RUNTIME_SCHEMA, "source_commit": self.commit,
            "source_authority": self.source_authority,
            "directory": str(self.root / "evidence/native-n02-positive-public"),
            "benchmark": self.benchmark, "holder": Holder(),
            "service_cgroup": "/public/cec-bench-concurrent-fixture.service",
            "python_image": {"path": "/usr/bin/python3", "sha256": "92" * 32},
            "time_image": dict(self.benchmark["time_image"]),
            "unit": "cec-bench-concurrent-fixture.service", "cgroup_io_mode": "direct",
        }
        plan = {"scope": "public-controller-plan"}
        self.positive_authority = mock.Mock(return_value=self.authority)
        self.controller = types.SimpleNamespace(
            positive_authority=self.positive_authority,
            POSITIVE_AUTHORITY_SHA256=digest(encoded(self.authority)),
            S=types.SimpleNamespace(PLAN=plan, encoded=encoded, sha=digest),
        )
        self.adapter = object.__new__(A.PositiveLifecycleAdapter)
        self.adapter.runtime = self.runtime
        self.adapter.K = self.controller
        self.adapter.E = types.SimpleNamespace(NamespaceLaunch=NamespaceLaunch)
        self.adapter.directory = Path(self.runtime["directory"])
        self.adapter.holder = self.runtime["holder"]
        self.run = types.SimpleNamespace(path=self.root, manifest_hash=self.benchmark["manifest_sha256"])
        self.launch = NamespaceLaunch()
        self.contract = {"run_id": self.benchmark["run_id"]}

    def assert_authority_boundary(self, case):
        self.positive_authority.assert_called_once_with(
            self.source_authority, self.controller.S.PLAN, self.benchmark)
        case.assertIs(self.positive_authority.call_args.args[0], self.source_authority)


class RuntimeSourceBinding(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="cec-positive-runtime-public-")
        self.addCleanup(self.temporary.cleanup)

    def fixture(self):
        return RuntimeFixture(self.temporary.name)

    def test_exact_subject_snapshot(self):
        actual = hashlib.sha256(SUBJECT.read_bytes()).hexdigest()
        self.assertRegex(actual, r"^[0-9a-f]{64}$")
        if EXPECTED_SUBJECT_SHA256 is not None:
            self.assertEqual(actual, EXPECTED_SUBJECT_SHA256)

    def test_runtime_accepts_authenticated_source_and_named_network(self):
        fixture = self.fixture()
        with mock.patch.object(A.subprocess, "Popen", Holder), \
             mock.patch.object(A, "helper_plan_bytes", return_value=b"public-plan") as private_read:
            self.assertIs(fixture.adapter._runtime(
                fixture.run, fixture.launch, fixture.contract), fixture.benchmark)
        fixture.assert_authority_boundary(self)
        private_read.assert_called_once_with(fixture.contract)
        self.assertEqual(fixture.benchmark["network_freeze"], fixture.authority["network"]["path"])
        self.assertEqual(fixture.benchmark["network_freeze_sha256"],
                         fixture.authority["network"]["sha256"])

    def test_altered_commit_and_seal_fail_before_private_fixture_read(self):
        for change in ("source_commit", "authority_seal"):
            with self.subTest(change=change):
                fixture = self.fixture()
                if change == "source_commit":
                    fixture.runtime["source_commit"] = "aa" * 20
                else:
                    fixture.controller.POSITIVE_AUTHORITY_SHA256 = "bb" * 32
                with mock.patch.object(A, "helper_plan_bytes",
                                       side_effect=AssertionError("private fixture read")) as private_read:
                    with self.assertRaisesRegex(A.Failure, "POSITIVE_RETAINED_SOURCE_AUTHORITY"):
                        fixture.adapter._runtime(fixture.run, object(), fixture.contract)
                fixture.assert_authority_boundary(self)
                private_read.assert_not_called()

    def test_named_network_must_match_authenticated_authority(self):
        fixture = self.fixture()
        fixture.benchmark["network_freeze"] = str(Path(self.temporary.name) /
                                                   "different-public-network.json")
        with mock.patch.object(A.subprocess, "Popen", Holder), \
             mock.patch.object(A, "helper_plan_bytes", return_value=b"public-plan"):
            with self.assertRaisesRegex(A.Failure, "POSITIVE_BENCHMARK_BINDING"):
                fixture.adapter._runtime(fixture.run, fixture.launch, fixture.contract)
        fixture.assert_authority_boundary(self)


class PublicAffinitySupervisor:
    NETWORK_CPUS = frozenset({20, 21})
    DRIVER_CPUS = frozenset({22, 23})

    def __init__(self):
        self.calls = []
        self.inside = False
        self.launches = []

    @contextlib.contextmanager
    def launch_affinity(self, mask, *, restore):
        self.calls.append((mask, restore))
        if self.inside:
            raise AssertionError("nested public affinity fixture")
        self.inside = True
        try:
            yield
        finally:
            self.inside = False

    def RetainedNamespaceLaunch(self, holder, **kwargs):
        if not self.inside:
            raise AssertionError("wallet launcher constructed outside driver affinity")
        value = types.SimpleNamespace(holder=holder, closed=False, **kwargs)
        self.launches.append(value)
        return value

    @staticmethod
    def sha(_path):
        return "ab" * 32


class CpuAndDriverRoleBinding(unittest.TestCase):
    def test_native_launch_uses_network_cpus_and_restores_callers_mask(self):
        supervisor = PublicAffinitySupervisor()
        facade = object.__new__(A.PositiveRunFacade)
        facade.B = supervisor
        launched = object()

        def owned(operator, kind, *, fresh):
            self.assertTrue(supervisor.inside)
            self.assertEqual((operator, kind, fresh), ("public-v001", "node", True))
            return launched

        facade._launch_owned = mock.Mock(side_effect=owned)
        caller = frozenset({22, 23})
        with mock.patch.object(A.os, "sched_getaffinity", return_value=caller):
            self.assertIs(facade._launch("public-v001", "node", fresh=True), launched)
        self.assertEqual(supervisor.calls, [(supervisor.NETWORK_CPUS, caller)])
        self.assertFalse(supervisor.inside)

    def test_prepare_constructs_wallet_launcher_under_driver_cpus(self):
        supervisor = PublicAffinitySupervisor()

        class Preparation:
            def __init__(self, run):
                self.run = run

        adapter = object.__new__(A.PositiveLifecycleAdapter)
        adapter.B, adapter.state, adapter.wallet_launch = supervisor, "NEW", None
        adapter.directory = Path("/public/run/evidence/native-n02-positive-public")
        adapter.holder = Holder()
        adapter.runtime = {
            "service_cgroup": "/public/cec-bench-concurrent-fixture.service",
            "python_image": {"path": "/usr/bin/python3", "sha256": "12" * 32},
            "time_image": {"path": "/usr/bin/time", "sha256": "23" * 32},
        }
        workload = {"actions": [
            {"sample": "warmup", "depends_on": None},
            {"sample": "measured", "depends_on": None},
            {"sample": "measured", "depends_on": 1},
        ]}
        raw = encoded(workload)
        counts = {"public": "counts"}
        benchmark = {
            "workload": "/public/workload.json", "workload_sha256": digest(raw),
            "kind": "real_wallet", "driver": "/public/wallet",
            "driver_sha256": "34" * 32, "driver_freeze": "/public/driver-freeze.json",
            "driver_freeze_sha256": "45" * 32,
            "network_freeze": "/public/network-freeze.json",
            "network_freeze_sha256": "56" * 32,
        }
        adapter._runtime = mock.Mock(return_value=benchmark)
        adapter.V = types.SimpleNamespace(
            validate_workload=mock.Mock(return_value=counts),
            load_freezes=mock.Mock(return_value=(Path("/public/wallet"), {"public": True})),
            prepare=mock.Mock(return_value=(Path("/public/plan.json"), counts)),
        )
        adapter.K = types.SimpleNamespace(Preparation=Preparation)
        adapter.lab = types.SimpleNamespace(new_directory=mock.Mock())
        run = types.SimpleNamespace(processes=lambda: [], manifest_hash="67" * 32)
        contract = {"run_id": "78" * 16, "manifest_sha256": "67" * 32,
                    "sentinel_sha256": "89" * 32, "config_hash_hex": "9a" * 32,
                    "profile_id_hex": "ab" * 32, "sources": {}, "binaries": {},
                    "target": {"expected_netns_inode": 101, "expected_userns_inode": 102}}
        caller = frozenset({20, 21, 22, 23})
        with mock.patch.object(A, "stable_bytes", return_value=raw), \
             mock.patch.object(A.os, "sched_getaffinity", return_value=caller):
            result = adapter.prepare(run, object(), contract, time.monotonic_ns() + 1_000_000_000)
        self.assertEqual(result["run_id"], contract["run_id"])
        self.assertEqual(supervisor.calls, [(supervisor.DRIVER_CPUS, caller)])
        self.assertIs(adapter.wallet_launch, supervisor.launches[0])
        self.assertFalse(supervisor.inside)

    def test_prepare_rejects_actions_after_the_required_respend(self):
        adapter = object.__new__(A.PositiveLifecycleAdapter)
        adapter.state = "NEW"
        workload = {"actions": [
            {"sample": "warmup", "depends_on": None},
            {"sample": "measured", "depends_on": None},
            {"sample": "measured", "depends_on": 1},
            {"sample": "measured", "depends_on": None},
        ]}
        raw = encoded(workload)
        adapter._runtime = mock.Mock(return_value={
            "workload": "/public/workload.json", "workload_sha256": digest(raw)})
        adapter.V = types.SimpleNamespace(validate_workload=mock.Mock(return_value={}))
        run = types.SimpleNamespace(processes=lambda: [])
        with mock.patch.object(A, "stable_bytes", return_value=raw):
            with self.assertRaisesRegex(A.Failure, "POSITIVE_EXACT_PAYMENT_RESPEND_WORKLOAD"):
                adapter.prepare(run, object(), object(), time.monotonic_ns() + 1_000_000_000)

    def test_wallet_child_is_tagged_driver_before_observation(self):
        with tempfile.TemporaryDirectory(prefix="cec-positive-driver-public-") as directory:
            directory = Path(directory)
            (directory / "private").mkdir()
            helper, child = types.SimpleNamespace(poll=lambda: None), types.SimpleNamespace(
                cec_launch={"schema": "cec-retained-namespace-launch-v1"}, returncode=0,
                cec_cleanup={"live_members_after": [], "errors": [],
                             "forced_termination": False})
            accounting = types.SimpleNamespace(tag=mock.Mock())
            receiver = {"public": "live-node"}
            run = types.SimpleNamespace(
                accounting=accounting, processes=lambda: [receiver],
                latest=lambda *_args: receiver, check_process=lambda record: record is receiver)
            trace = {"state": "PASS", "actions": [
                {"sample": "warmup", "depends_on": None},
                {"sample": "measured", "depends_on": None, "outcome": "PASS",
                 "tx_id_hex": "12" * 32, "checkpoint": {"height": 3, "verified_tip_height": 4},
                 "offsets_ns": {"dependent_input_consumption_verified": None,
                                "native_recipient_verified": 50},
                 "commands": [{"command": "send",
                     "offsets_ns": {"submit_request_started": 20}}]},
                {"sample": "measured", "depends_on": 1, "outcome": "PASS",
                 "tx_id_hex": "34" * 32, "checkpoint": {"height": 5, "verified_tip_height": 5},
                 "offsets_ns": {"dependent_input_consumption_verified": 1,
                                "native_recipient_verified": 100},
                 "commands": [{"command": "send",
                     "offsets_ns": {"submit_request_started": 80}}]},
            ]}
            (directory / "private/n02-helper.stdout").write_text(
                "N02_PRESSURE_ACTIVE elapsed_ns=1\n")

            @contextlib.contextmanager
            def retained_driver_child(_common, _argv, _out, _err, **kwargs):
                self.assertIs(kwargs["launch_context"], adapter.wallet_launch)
                (directory / "driver").mkdir()
                (directory / "driver/trace.json").write_text("{}")
                yield child

            adapter = object.__new__(A.PositiveLifecycleAdapter)
            adapter.state, adapter.run = "HELPER_STARTED", run
            adapter.helper, adapter.directory = {"child": helper}, directory
            adapter.wallet_launch = types.SimpleNamespace(time_image=Path("/usr/bin/time"))
            adapter.executable, adapter.plan = Path("/public/wallet"), Path("/public/plan")
            adapter.hashes, adapter.freezes = {}, {}
            adapter.contract = {"run_id": "45" * 16, "config_hash_hex": "56" * 32,
                                "profile_id_hex": "67" * 32}
            adapter.dependent = 2
            adapter.C = types.SimpleNamespace(child_exited=lambda _child: True)
            adapter.B = types.SimpleNamespace(retained_driver_child=retained_driver_child,
                                               read_json=lambda *_args: trace)
            adapter.V = types.SimpleNamespace(validate_trace=lambda *_args, **_kwargs: {})
            adapter.J, adapter.D = object(), object()
            adapter.K = types.SimpleNamespace(sequential_exit=mock.Mock())

            def observe():
                accounting.tag.assert_called_once_with(child, "driver")

            result = adapter.drive_valid(
                run, helper, observe, time.monotonic_ns() + 1_000_000_000)
            accounting.tag.assert_called_once_with(child, "driver")
            self.assertTrue(result["received_output_respended"])


if __name__ == "__main__":
    unittest.main()
