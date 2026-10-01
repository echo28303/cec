#!/usr/bin/env python3
"""Public-stub integration tests for the positive namespace coordinator.

No test in this module creates a namespace, child process, socket, service, or
private run. The real coordinator control flow and builder topology validation
are exercised with public stubs for sessions, artifact authority and OS operations.
"""
from __future__ import annotations

import ast
import contextlib
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[3]


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


K = load_module("cec_positive_coordinator_integration",
                ROOT / "scripts/ironwood-concurrent-namespace.py")
BUILDER = load_module("cec_positive_builder_integration",
                      ROOT / "scripts/cec-n02-positive-inputs.py")


class StubFailure(Exception):
    pass


class StubTermination(Exception):
    pass


class PositiveBuilderFailure(Exception):
    pass


class FakeAccounting:
    def __init__(self, events, rows=None):
        self.events = events
        self.phase = "preflight"
        self.rows = rows if rows is not None else exact_accounting_rows()
        self.finished = False

    def finish(self):
        self.events.append("accounting.finish")
        self.finished = True
        return {"complete": True, "rows": self.rows}


class FakeLease:
    def __init__(self, path, state, events):
        self.path = path
        self.state = state
        self.events = events

    def __enter__(self):
        self.events.append("lease.enter")
        return self

    def __exit__(self, kind, value, traceback):
        self.state["lease_released"] = True
        self.events.append("lease.exit")


class FakeHelperLaunch:
    def __init__(self, events):
        self.events = events
        self.closed = False

    def close(self):
        self.events.append("helper.close")
        self.closed = True


class FakeSession:
    def __init__(self, events, execute_error=None):
        self.events = events
        self.execute_error = execute_error

    def execute(self):
        self.events.append("session.execute")
        if self.execute_error is not None:
            raise self.execute_error
        return {"status": "PASS", "mixed_traffic_native_acceptance": "NOT_RUN"}

    def close(self, deadline_ns):
        self.events.append("session.close")
        return {"status": "STOPPED", "deadline_ns": deadline_ns}


def exact_accounting_rows():
    rows = [{"role": kind, "validator_index": index}
            for kind in ("node", "engine") for index in range(4)]
    rows += [{"role": "node", "validator_index": 3},
             {"role": "engine", "validator_index": 3},
             {"role": "driver", "validator_index": None},
             {"role": "supervisor_child", "validator_index": None}]
    return rows


class RuntimeHarness:
    def __init__(self, directory, *, execute_error=None, builder_error=None,
                 affinity_restore_error=None, holder_stop_error=None,
                 owned_close_incomplete=False):
        self.root = Path(directory)
        self.events = []
        self.state = {"lease_released": False}
        self.execute_error = execute_error
        self.builder_error = builder_error
        self.affinity_restore_error = affinity_restore_error
        self.holder_stop_error = holder_stop_error
        self.owned_close_incomplete = owned_close_incomplete
        self.accounting = FakeAccounting(self.events)
        self.helper = FakeHelperLaunch(self.events)
        self.session = FakeSession(self.events, execute_error)
        self.final_values = []
        self.stop_attempts = []
        self.current_affinity = frozenset({24, 25, 26, 27})

        harness = self

        class Lab:
            @staticmethod
            def encoded(value):
                return json.dumps(value, sort_keys=True, separators=(",", ":")).encode() + b"\n"

            @staticmethod
            def new_directory(path):
                Path(path).mkdir(parents=True, exist_ok=False)

            @staticmethod
            def write_new(path, raw):
                path = Path(path)
                path.parent.mkdir(parents=True, exist_ok=True)
                with path.open("xb") as stream:
                    stream.write(raw)
                harness.events.append("result.running.write")

            @staticmethod
            def atomic_json(path, value):
                harness.events.append("result.final.write")
                harness.final_values.append(json.loads(json.dumps(value)))
                Path(path).write_bytes(Lab.encoded(value))

            class RunContext:
                def __init__(self, operations):
                    self.operations = operations

            class Run:
                def __init__(self, path, context):
                    self.path = Path(path)
                    self.context = context
                    self.manifest = {
                        "resources": {"proof_workers": 1, "max_pending": 4},
                        "immutable_files_sha256": {},
                    }
                    raw = b'{"schema":"public-generated-fixture"}\n'
                    generated = self.path / "generated-public.json"
                    generated.write_bytes(raw)
                    self.manifest["immutable_files_sha256"]["generated-public.json"] = hashlib.sha256(raw).hexdigest()

        self.lab = Lab

        class RamOnly:
            def zero_swap_snapshot(self, cgroup):
                harness.events.append("swap.after")
                return {"cgroup": cgroup, "swap_current_bytes": 0, "swap_peak_bytes": 0}

        class StubB:
            Failure = StubFailure
            DRIVER_CPUS = frozenset({26, 27})
            ALL_CPUS = frozenset({24, 25, 26, 27})
            MIN_FREE = 0

            @staticmethod
            def topology():
                return {"fixture": "public"}

            @staticmethod
            def host_ram_headroom():
                return {"available_bytes": 8 * 1024**3}

            @staticmethod
            def resource_contract(unit, io_mode, *, expected_service_seconds):
                if expected_service_seconds != 900:
                    raise AssertionError("FIXED_N02_SERVICE_SECONDS")
                return {"unit": unit, "io_mode": io_mode,
                        "relative_path": "/cec.slice/cec-bench-concurrent-fixture.service"}

            @staticmethod
            def remember_failure(primary, error):
                if primary is None:
                    return error
                if primary is not error:
                    primary.cec_secondary_errors = (
                        *getattr(primary, "cec_secondary_errors", ()), error)[:8]
                return primary

            @staticmethod
            def load_ram_only():
                return RamOnly()

            @staticmethod
            def persist_final_accounting(lab, result_directory, result, observed):
                harness.events.append("accounting.persist")
                if not harness.state["lease_released"]:
                    raise AssertionError("PASS_PERSISTED_BEFORE_LEASE_RELEASE")
                if not harness.accounting.finished:
                    raise AssertionError("PASS_PERSISTED_BEFORE_ACCOUNTING_FINISH")
                result["lifecycle_task_io"] = observed
                lab.atomic_json(Path(result_directory) / "result.json", result)

        self.B = StubB

        class StubC:
            Failure = StubFailure
            Termination = StubTermination
            TERMINATION_REQUESTED = None
            EXPECTED_RESOURCES = {"proof_workers": 1}

            @staticmethod
            def cleanup_guard(function):
                return function

            @staticmethod
            def storage_snapshot(run):
                harness.events.append("storage.after")
                return {"status": "STOPPED"}

            @staticmethod
            def cgroup_snapshot():
                harness.events.append("cgroup.after")
                return {"populated": 0}

        self.C = StubC

        class StubS:
            CONTRACT = types.SimpleNamespace(service_seconds=900)
            Failure = StubFailure
            RUN = None
            OWNED = []
            PLAN = {
                "input": {
                    "run": str(harness.root),
                    "tool_images": {"python": {"path": "/usr/bin/python3",
                                                "sha256": "a" * 64,
                                                "bytes": 1}},
                },
                "resources": {
                    "cgroup": "/cec.slice/cec-bench-concurrent-fixture.service",
                    "cpus": [24, 25, 26, 27],
                    "memory_max_bytes": 4 * 1024**3,
                },
                "host_namespaces": {"net": 1, "user": 2},
                "routes": {"schema": "public-routes-fixture"},
                "plan_sha256": "b" * 64,
                "stop_deadline_ns": 123456,
            }

            @staticmethod
            def mod(name):
                if name == "lab":
                    return harness.lab
                if name == "exec":
                    return types.SimpleNamespace()
                raise AssertionError(name)

            @staticmethod
            def lease(value):
                if value.path != harness.root:
                    raise AssertionError("LEASE_PATH")
                return FakeLease(value.path, harness.state, harness.events)

            @staticmethod
            def fresh_run(run):
                harness.events.append("fresh.run")

            @staticmethod
            def forwarders_start(baseline, net_fds, user_fd):
                harness.events.append("forwarders.start")
                return {"v000": object()}

            @staticmethod
            def forwarders_stop(forwarders):
                harness.events.append("forwarders.stop")
                return {"status": "STOPPED"}

            @staticmethod
            def read(path, maximum, private=False):
                raw = Path(path).read_bytes()
                if len(raw) > maximum:
                    raise StubFailure("READ_BOUND")
                return raw

            @staticmethod
            def sha(raw):
                return hashlib.sha256(raw).hexdigest()

            @staticmethod
            def parsed(raw, maximum):
                if len(raw) > maximum:
                    raise StubFailure("PARSE_BOUND")
                return json.loads(raw)

            @staticmethod
            def begin_cleanup():
                harness.events.append("cleanup.begin")

            @staticmethod
            def call(item, operation, timeout):
                role = item["role"]
                harness.stop_attempts.append(role)
                if role == harness.holder_stop_error:
                    raise StubFailure("HOLDER_STOP_FAILED")
                return {"status": "STOPPED"}

            @staticmethod
            def reap(item, deadline):
                harness.events.append("holder.reap." + item["role"])
                return 0

            @staticmethod
            def close_all():
                harness.events.append("owned.close_all")
                rows = [{"reaped": True, "identity_absent": True, "cleanup_error": None}]
                if harness.owned_close_incomplete:
                    rows.append({"reaped": False, "identity_absent": False,
                                 "cleanup_error": "OWNED_ONE_CLOSE_FAILED"})
                return rows

            @staticmethod
            def closed_census(pid):
                harness.events.append("namespace.census")
                return {"pid": pid, "owned_remaining": 0}

            @staticmethod
            def save(name, value):
                harness.events.append("save." + name)

            @staticmethod
            def remaining(seconds, strict=False):
                return seconds

        self.S = StubS

        class Client:
            def __init__(self, runtime, holder, net_fd, user_fd):
                self.runtime = runtime
                self.holder = holder
                self.net_fd = net_fd
                self.user_fd = user_fd

        self.T = types.SimpleNamespace(Client=Client)

        class Builder:
            Failure = PositiveBuilderFailure

            @staticmethod
            def build_positive_inputs(**kwargs):
                harness.events.append("builder.build")
                harness.builder_kwargs = kwargs
                if harness.builder_error is not None:
                    raise harness.builder_error
                return {"helper_launch": harness.helper, "contract": {"fixture": True},
                        "runtime": {"schema": "fixture-runtime"}}

        class Adapter:
            @staticmethod
            def prepare_positive_session(*args, **kwargs):
                harness.events.append("adapter.prepare")
                harness.adapter_args = args
                harness.adapter_kwargs = kwargs
                return harness.session

        self.modules = {"controller": types.SimpleNamespace(),
                        "adapter": Adapter, "builder": Builder}

    def topology(self, holders, descriptors):
        self.events.append("topology.create")
        for role in ("v000", "v001", "v002", "v003", "client"):
            holders[role] = {"role": role, "child": object(),
                             "namespace": {"net": 100 + len(holders), "user": 200}}
        descriptors.extend([50, 51, 52])
        return {role: 60 + index for index, role in enumerate(holders)}, 70

    def affinity_set(self, pid, mask):
        mask = frozenset(mask)
        self.events.append("affinity.set." + ",".join(map(str, sorted(mask))))
        if mask == self.B.ALL_CPUS and self.affinity_restore_error is not None:
            raise self.affinity_restore_error
        self.current_affinity = mask

    def affinity_get(self, pid):
        return self.current_affinity

    def close_descriptors(self, values, errors):
        self.events.append("descriptors.close")
        return True

    @contextlib.contextmanager
    def patches(self):
        with mock.patch.object(K, "S", self.S), \
                mock.patch.object(K, "B", self.B), \
                mock.patch.object(K, "C", self.C), \
                mock.patch.object(K, "T", self.T), \
                mock.patch.object(K, "V", types.SimpleNamespace(Failure=StubFailure)), \
                mock.patch.object(K, "J", types.SimpleNamespace(Invalid=StubFailure)), \
                mock.patch.object(K, "D", types.SimpleNamespace(Invalid=StubFailure)), \
                mock.patch.object(K, "positive_authority", return_value={}), \
                mock.patch.object(K, "operations", return_value=types.SimpleNamespace(client=None)), \
                mock.patch.object(K, "topology", side_effect=self.topology), \
                mock.patch.object(K, "offloads_all", return_value={"fixture": True}), \
                mock.patch.object(K, "snapshot_all", return_value={"fixture": True}), \
                mock.patch.object(K, "close_descriptors", side_effect=self.close_descriptors), \
                mock.patch.object(K.os, "sched_setaffinity", side_effect=self.affinity_set), \
                mock.patch.object(K.os, "sched_getaffinity", side_effect=self.affinity_get), \
                mock.patch("builtins.print"):
            yield

    def value(self):
        return {
            "source_authority": {"fixture": True},
            "sequential": {
                "name": "fixture", "run_id": "public-run", "manifest_sha256": "c" * 64,
                "cgroup_io_mode": "unavailable",
                "time_image": {"path": "/usr/bin/time", "sha256": "d" * 64, "bytes": 1},
            },
        }

    def run(self):
        with self.patches():
            return K.execute_positive_runtime(self.value(), self.accounting, self.modules)


class PositiveRuntimeIntegrationTests(unittest.TestCase):
    def test_success_is_persisted_only_after_lease_release_and_accounting(self):
        with tempfile.TemporaryDirectory(prefix="cec-positive-coordinator-") as directory:
            harness = RuntimeHarness(directory)
            self.assertEqual(harness.run(), 0)
        self.assertTrue(harness.helper.closed)
        self.assertEqual(harness.stop_attempts,
                         ["v000", "v001", "v002", "v003", "client"])
        self.assertEqual(len(harness.final_values), 1)
        final = harness.final_values[0]
        self.assertEqual(final["status"], "PASS")
        self.assertTrue(final["namespace_lease_released"])
        self.assertEqual(final["mixed_traffic_native_acceptance"], "NOT_RUN")
        self.assertLess(harness.events.index("lease.exit"),
                        harness.events.index("accounting.finish"))
        self.assertLess(harness.events.index("accounting.finish"),
                        harness.events.index("result.final.write"))
        self.assertLess(harness.events.index("session.close"),
                        harness.events.index("lease.exit"))

    def test_positive_builder_fixed_failure_is_not_collapsed(self):
        with tempfile.TemporaryDirectory(prefix="cec-positive-coordinator-") as directory:
            harness = RuntimeHarness(
                directory, builder_error=PositiveBuilderFailure("N02_NATIVE_ROSTER"))
            self.assertEqual(harness.run(), 1)
        final = harness.final_values[0]
        self.assertEqual(final["status"], "FAIL")
        self.assertEqual(final["failure_code"], "N02_NATIVE_ROSTER")
        self.assertTrue(final["namespace_lease_released"])

    def test_primary_failure_survives_affinity_and_holder_close_failures(self):
        with tempfile.TemporaryDirectory(prefix="cec-positive-coordinator-") as directory:
            harness = RuntimeHarness(
                directory,
                execute_error=StubFailure("PRIMARY_LIFECYCLE_FAILURE"),
                affinity_restore_error=StubFailure("AFFINITY_RESTORE_FAILED"),
                holder_stop_error="v000",
                owned_close_incomplete=True,
            )
            self.assertEqual(harness.run(), 1)
        final = harness.final_values[0]
        self.assertEqual(final["status"], "FAIL")
        self.assertEqual(final["failure_code"], "PRIMARY_LIFECYCLE_FAILURE")
        self.assertIn("AFFINITY_RESTORE_FAILED", final["cleanup_failure_codes"])
        self.assertIn("HOLDER_STOP_FAILED", final["cleanup_failure_codes"])
        self.assertIn("OWNED_CLOSEOUT_INCOMPLETE", final["cleanup_failure_codes"])
        self.assertEqual(harness.stop_attempts,
                         ["v000", "v001", "v002", "v003", "client"])
        self.assertIn("owned.close_all", harness.events)
        self.assertIn("descriptors.close", harness.events)
        self.assertIn("storage.after", harness.events)
        self.assertIn("namespace.census", harness.events)
        self.assertIn("accounting.finish", harness.events)
        self.assertIn("result.final.write", harness.events)
        self.assertTrue(final["namespace_lease_released"])


class PublicTopologyJoinTests(unittest.TestCase):
    def test_coordinator_fields_are_accepted_by_real_builder_fixture(self):
        path = Path("/public/run")
        run = types.SimpleNamespace(path=path, processes=lambda: [])
        held = types.SimpleNamespace(path=path, assert_held=mock.Mock())
        roles = ("v000", "v001", "v002", "v003", "client")
        holders = {role: {"child": object(),
                          "namespace": {"net": 100 + index, "user": 500}}
                   for index, role in enumerate(roles)}
        net_fds = {role: 20 + index for index, role in enumerate(roles)}
        client = types.SimpleNamespace(holder=holders["client"],
                                       net_fd=net_fds["client"], user_fd=30)
        plan = {
            "resources": {"cgroup": "/cec.slice/cec-bench-concurrent-public.service",
                          "cpus": [24, 25, 26, 27],
                          "memory_max_bytes": 4 * 1024**3},
            "host_namespaces": {"net": 900, "user": 901},
            "input": {"tool_images": {"python": {
                "path": "/usr/bin/python3", "sha256": "a" * 64, "bytes": 1}}},
            "routes": {"schema": "public-routes"},
        }
        time_image = {"path": "/usr/bin/time", "sha256": "b" * 64, "bytes": 1}
        value = {"sequential": {"time_image": time_image}}
        accounting = object()
        with mock.patch.object(K, "S", types.SimpleNamespace(PLAN=plan)):
            topology = K.positive_topology_inputs(
                held, holders, net_fds, 30, client, accounting, value)
        self.assertEqual(set(topology), {
            "held", "holders", "net_fds", "user_fd", "client", "accounting",
            "service_cgroup", "service_resources", "host_netns_inode",
            "host_userns_inode", "python_image", "time_image", "routes",
        })
        by_fd = {fd: holders[role]["namespace"]["net"] for role, fd in net_fds.items()}
        net_exec = types.SimpleNamespace(namespace_identity=lambda fd, kind: (
            500 if kind == "user" else by_fd[fd]))
        config = {"resources": {"cpus": [24, 25, 26, 27],
                                "memory_max_bytes": 4 * 1024**3,
                                "memory_swap_max_bytes": 0}}
        unit, resources, user_inode = BUILDER.topology_inputs(
            topology, run, config, net_exec)
        self.assertEqual(unit, "cec-bench-concurrent-public.service")
        self.assertEqual(resources, config["resources"])
        self.assertEqual(user_inode, 500)
        held.assert_held.assert_called_once_with(run)


class PositiveAccountingCensusTests(unittest.TestCase):
    def test_exact_initial_restart_and_driver_census_passes(self):
        K.positive_accounting_roles(types.SimpleNamespace(rows=exact_accounting_rows()))

    def test_lost_record_fails(self):
        with self.assertRaisesRegex(K.Refused, "^POSITIVE_ACCOUNTING_ROLE_CENSUS$"):
            K.positive_accounting_roles(
                types.SimpleNamespace(rows=exact_accounting_rows()[:-2]))

    def test_extra_record_fails(self):
        rows = exact_accounting_rows() + [{"role": "driver", "validator_index": None}]
        with self.assertRaisesRegex(K.Refused, "^POSITIVE_ACCOUNTING_ROLE_CENSUS$"):
            K.positive_accounting_roles(types.SimpleNamespace(rows=rows))


class MainRoutingTests(unittest.TestCase):
    def fake_runtime(self):
        class Runtime:
            Failure = StubFailure
            MODULES = {}
            DIRECTORY = Path("/public/context")
            PLAN = {"work_deadline_ns": 10**20}
            AUXILIARY = False
            CALL_DEADLINE_NS = None

            @staticmethod
            def install_signals():
                pass

            @staticmethod
            def context_from_plan(directory, expected, contract):
                Runtime.DIRECTORY = Path(directory)

            @staticmethod
            def now_ns():
                return 1

        return Runtime

    def test_explicit_positive_entry_routes_only_to_positive_enter(self):
        runtime = self.fake_runtime()
        argv = ["coordinator", "--n02-positive", "--input", "/public/input.json",
                "--input-sha256", "a" * 64, "--source-sha256", "b" * 64,
                "--benchmark", "/public/benchmark.json", "--benchmark-sha256", "c" * 64]
        with mock.patch.object(K, "S", runtime), \
                mock.patch.object(K, "bootstrap", return_value=object()), \
                mock.patch.object(K, "enter", return_value=17) as enter, \
                mock.patch.object(K.sys, "argv", argv):
            self.assertEqual(K.main(), 17)
        self.assertTrue(enter.call_args.kwargs["positive"])

    def test_ordinary_entry_remains_ordinary(self):
        runtime = self.fake_runtime()
        argv = ["coordinator", "--input", "/public/input.json",
                "--input-sha256", "a" * 64, "--source-sha256", "b" * 64,
                "--benchmark", "/public/benchmark.json", "--benchmark-sha256", "c" * 64]
        with mock.patch.object(K, "S", runtime), \
                mock.patch.object(K, "bootstrap", return_value=object()), \
                mock.patch.object(K, "enter", return_value=19) as enter, \
                mock.patch.object(K.sys, "argv", argv):
            self.assertEqual(K.main(), 19)
        self.assertFalse(enter.call_args.kwargs["positive"])

    def test_bridge_flags_route_separately(self):
        for mode, positive in (("--bridge", False), ("--bridge-n02-positive", True)):
            with self.subTest(mode=mode):
                runtime = self.fake_runtime()
                argv = ["coordinator", mode, "/public/context", "a" * 64,
                        "b" * 64, "c" * 64, "3"]
                with mock.patch.object(K, "S", runtime), \
                        mock.patch.object(K, "bootstrap", return_value=object()), \
                        mock.patch.object(K, "load", return_value=object()), \
                        mock.patch.object(K, "retained_deadline_contract", return_value=object()) as deadline, \
                        mock.patch.object(K, "bridge", return_value=23) as bridge, \
                        mock.patch.object(K.sys, "argv", argv):
                    self.assertEqual(K.main(), 23)
                self.assertEqual(deadline.call_args.args[:2], (Path("/public/context"), "a" * 64))
                self.assertEqual(bridge.call_args.args, (["b" * 64, "c" * 64, "3"],))
                self.assertEqual(bridge.call_args.kwargs, {"positive": positive})

    def test_positive_prefix_cannot_enter_old_internal_wrappers(self):
        for mode in ("--bridge", "--bridge-n02-positive", "--holder", "--tool", "--probe"):
            with self.subTest(mode=mode):
                runtime = self.fake_runtime()
                argv = ["coordinator", "--n02-positive", mode,
                        "/public/context", "a" * 64, "v000"]
                with mock.patch.object(K, "S", runtime), \
                        mock.patch.object(K, "bootstrap", return_value=object()), \
                        mock.patch.object(K.sys, "argv", argv):
                    with self.assertRaisesRegex(K.Refused, "^ENTRY_ARGUMENTS$"):
                        K.main()


class OrdinarySourceRegressionTests(unittest.TestCase):
    def test_ordinary_execute_body_matches_reviewed_base(self):
        source = (ROOT / "scripts/ironwood-concurrent-namespace.py").read_text()
        tree = ast.parse(source)
        node = next(item for item in tree.body
                    if isinstance(item, ast.FunctionDef) and item.name == "execute")
        raw = ast.get_source_segment(source, node).encode()
        self.assertEqual(hashlib.sha256(raw).hexdigest(),
                         "aff7b9b8fbfa3a050b3bb6979f11a1628c8ebf9b5f8d83778c4a376f5200caf2")


if __name__ == "__main__":
    unittest.main(verbosity=2)
