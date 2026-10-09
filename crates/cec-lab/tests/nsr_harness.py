#!/usr/bin/env python3
"""Finite authority, accounting inputs and initializer-free planning checks."""
import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import threading
import types
import sys
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[3]
loader = importlib.machinery.SourceFileLoader("nsr_harness_test", str(ROOT / "scripts/cec-nsr.py"))
spec = importlib.util.spec_from_loader(loader.name, loader)
nsr = importlib.util.module_from_spec(spec)
loader.exec_module(nsr)


def plan(**changes):
    value = dict(schema="cec-nsr-run-plan-v1", stage="pilot", logical_id="pilot-chain",
                 mode="cec", population="CHAIN", count=2, arrival_interval_ms=1,
                 offered_interval_ms=2, drain_seconds=240, action_deadline_seconds=180,
                 preparation_deadline_seconds=900, initialization_deadline_seconds=1200,
                 issuer_workers=2, preparation_workers=2, cell=None, repetition=None, faults=[])
    value.update(changes)
    return value


class Planning(unittest.TestCase):
    def test_tracked_pressure_policy_is_portable_hash_pinned_and_not_private_runtime_state(self):
        with tempfile.TemporaryDirectory() as directory:
            repository=Path(directory);policy=repository/nsr.PRESSURE_DECLARATION_RELATIVE
            policy.parent.mkdir(parents=True);policy.write_bytes((ROOT/nsr.PRESSURE_DECLARATION_RELATIVE).read_bytes())
            policy.chmod(0o644)
            roles={}
            for role,name in (("nsr_harness","cec-nsr.py"),("nsr_accounting","cec-nsr-accounting.py"),("nsr_export","cec-nsr-export.py")):
                path=repository/"scripts"/name;path.write_bytes((ROOT/"scripts"/name).read_bytes())
                roles[role]=dict(sha256=nsr.sha(path))
            bound=nsr.pressure_policy_binding(repository,dict(roles=roles))
            self.assertEqual(bound["schema"],"cec-nsr-prospective-pressure-policy-binding-v4")
            self.assertEqual(bound["declaration"]["sha256"],nsr.PRESSURE_DECLARATION_SHA256)
            self.assertEqual(policy.stat().st_mode & 0o777,0o644)
            policy.write_bytes(policy.read_bytes()+b" ")
            with self.assertRaisesRegex(nsr.Refused,"PRESSURE_DECLARATION_SOURCE_PIN"):
                nsr.pressure_policy_binding(repository,dict(roles=roles))

    def test_initializer_phase_resources_do_not_change_runtime_defaults(self):
        resources = nsr.resources_for(plan())
        self.assertEqual(resources["initializer_proof_threads"], 8)
        self.assertEqual(resources["proof_workers"], 2)
        self.assertEqual(resources["node_proof_threads"], 1)
        self.assertEqual(resources["checkpoint_interval_ms"], 15000)
        self.assertEqual(nsr.network_plan(plan())["local"], resources)
        opportunity = nsr.resource_opportunities(plan(), resources)
        self.assertEqual(opportunity["planned_initialization_thread_opportunity"], 8)
        self.assertEqual(opportunity["planned_runtime_thread_opportunity"], 78)
        self.assertEqual(opportunity["planned_active_thread_opportunity"], 78)
        resources["aggregate_worker_budget"] = 78
        self.assertEqual(nsr.resource_opportunities(plan(), resources), opportunity)
        resources["aggregate_worker_budget"] = 77
        with self.assertRaisesRegex(nsr.Refused, "AGGREGATE_CPU_OPPORTUNITY"):
            nsr.resource_opportunities(plan(), resources)

    def test_initializer_phase_width_is_finite_and_exact_integer(self):
        resources = nsr.resources_for(plan())
        for value in (1, 2, 4, 8, 16, 32):
            resources["initializer_proof_threads"] = value
            self.assertEqual(nsr.resource_opportunities(plan(), resources)[
                "planned_initialization_thread_opportunity"], value)
        for value in (True, False, 0, -1, 33, 1.0, "8", None):
            resources["initializer_proof_threads"] = value
            with self.subTest(value=value), self.assertRaisesRegex(
                    nsr.Refused, "INITIALIZER_PROOF_THREADS_BOUND"):
                nsr.resource_opportunities(plan(), resources)

    def test_cancel_ignoring_worker_enters_bounded_cleanup_without_experiment_wait(self):
        owned = []
        original_popen = nsr.subprocess.Popen
        with tempfile.TemporaryDirectory() as temporary:
            ready = Path(temporary) / "ready"
            def spawn(*args, **kwargs):
                child = original_popen(*args, **kwargs)
                owned.append(child)
                return child
            def terminate_parent():
                deadline = nsr.time.monotonic() + 2
                while nsr.time.monotonic() < deadline:
                    if ready.exists():
                        os.kill(os.getpid(), nsr.signal.SIGTERM)
                        return
                    nsr.time.sleep(0.01)
            thread = threading.Thread(target=terminate_parent)
            thread.start()
            started = nsr.time.monotonic()
            try:
                command = [sys.executable, "-c",
                           "import pathlib,signal,sys,time; signal.signal(signal.SIGTERM,signal.SIG_IGN); "
                           "pathlib.Path(sys.argv[1]).write_text('ready'); time.sleep(10)", str(ready)]
                with mock.patch.object(nsr.subprocess, "Popen", side_effect=spawn):
                    self.assertEqual(nsr.supervise_worker(command, dict(os.environ), 3600,
                                                         cleanup_grace_seconds=0.05), 1)
                self.assertLess(nsr.time.monotonic() - started, 2)
                self.assertEqual(len(owned), 1)
                self.assertEqual(owned[0].returncode, -nsr.signal.SIGKILL)
                with self.assertRaises(ChildProcessError):
                    os.waitpid(owned[0].pid, os.WNOHANG)
            finally:
                thread.join(timeout=3)
                for child in owned:
                    if child.poll() is None:
                        child.kill(); child.wait(timeout=2)
            self.assertFalse(thread.is_alive())

    def test_real_parent_term_reaps_owned_worker(self):
        owned = []
        ready = threading.Event()
        original_popen = nsr.subprocess.Popen
        def spawn(*args, **kwargs):
            child = original_popen(*args, **kwargs)
            owned.append(child)
            ready.set()
            return child
        def terminate_parent():
            if ready.wait(2):
                os.kill(os.getpid(), nsr.signal.SIGTERM)
        thread = threading.Thread(target=terminate_parent)
        thread.start()
        try:
            with mock.patch.object(nsr.subprocess, "Popen", side_effect=spawn):
                self.assertEqual(nsr.supervise_worker([sys.executable, "-c", "import time; time.sleep(10)"],
                                                      dict(os.environ), 3), 1)
            self.assertEqual(len(owned), 1)
            self.assertIsNotNone(owned[0].poll())
            with self.assertRaises(ChildProcessError):
                os.waitpid(owned[0].pid, os.WNOHANG)
        finally:
            thread.join(timeout=3)
            for child in owned:
                if child.poll() is None:
                    child.kill(); child.wait(timeout=2)
        self.assertFalse(thread.is_alive())

    def test_worker_cancellation_during_spawn_reaches_child_and_restores_handlers(self):
        handlers = {}
        original = {number: object() for number in (nsr.signal.SIGINT, nsr.signal.SIGTERM)}
        child = mock.Mock()
        child.poll.return_value = None
        child.wait.side_effect = [0, 0]
        def install(number, handler):
            previous = handlers.get(number, original[number])
            handlers[number] = handler
            return previous
        def spawn(*args, **kwargs):
            handlers[nsr.signal.SIGTERM](nsr.signal.SIGTERM, None)
            return child
        with mock.patch.object(nsr.signal, "signal", side_effect=install), \
             mock.patch.object(nsr.subprocess, "Popen", side_effect=spawn):
            self.assertEqual(nsr.supervise_worker(["public-fixture"], {}, 10), 1)
        self.assertGreaterEqual(child.terminate.call_count, 1)
        self.assertEqual(child.wait.call_count, 1)
        self.assertEqual(handlers, original)

    def test_formal_campaign_hash_is_required_before_artifact_or_state_access(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            local = root / ".local/nsr-v1"
            local.mkdir(mode=0o700, parents=True)
            path = local / "plan.json"
            formal = plan(stage="formal", population="E2E", count=100,
                          offered_interval_ms=100, cell="F1", repetition=1)
            args = types.SimpleNamespace(repository=str(root), run_dir=str(local / "fresh"), plan=str(path))
            for candidate, digest, accepted in ((formal, None, False), (formal, "a" * 63, False),
                                               (formal, "A" * 64, False), (formal, "a" * 64, True),
                                               (plan(), "a" * 64, False), (plan(), None, True)):
                path.write_text(json.dumps(candidate))
                args.campaign_plan_sha256 = digest
                with mock.patch.object(nsr, "module", side_effect=nsr.Refused("REACHED_ARTIFACT_SELECTION")) as access:
                    with self.assertRaisesRegex(nsr.Refused, "REACHED_ARTIFACT_SELECTION" if accepted else "FORMAL_CAMPAIGN_BINDING"):
                        nsr.preflight(args)
                self.assertEqual(access.call_count, int(accepted))
                self.assertFalse((local / "fresh").exists())

    def test_formal_check_rejects_truncated_and_materialized_heavy_names(self):
        store = mock.Mock()
        for name in ("cec-engine-guar", "nsr_concurrent", "nsr_sequential", "engine_guard"):
            with mock.patch.object(nsr.subprocess, "check_output", return_value=f"123 {name}\n"), \
                 mock.patch.object(nsr.Path, "stat", side_effect=PermissionError()) as stat:
                with self.assertRaisesRegex(nsr.Refused, "FORMAL_COMPETING_HEAVY_WORK"):
                    nsr.require_formal_quiet(store, ())
                stat.assert_not_called()

    def test_formal_check_detects_exact_frozen_image_despite_another_name(self):
        image = mock.Mock(st_dev=5, st_ino=7)
        store = mock.Mock()
        store.object.return_value.stat.return_value = image
        builds = ({"roles":{"node":{"sha256":"a"*64}}},)
        with mock.patch.object(nsr.subprocess, "check_output", return_value="123 arbitrary-name\n"), \
             mock.patch.object(nsr.Path, "stat", return_value=image):
            with self.assertRaisesRegex(nsr.Refused, "FORMAL_COMPETING_HEAVY_WORK"):
                nsr.require_formal_quiet(store, builds)

    def test_formal_check_reports_unknown_owned_and_other_executables(self):
        rows = "123 benign-owned\n124 benign-other\n125 exited\n126 raced-owner\n127 visible\n"
        stats = [PermissionError(), mock.Mock(st_uid=nsr.os.getuid()),
                 PermissionError(), mock.Mock(st_uid=nsr.os.getuid()+1),
                 FileNotFoundError(), PermissionError(), FileNotFoundError(),
                 mock.Mock(st_dev=5, st_ino=8)]
        with mock.patch.object(nsr.subprocess, "check_output", return_value=rows), \
             mock.patch.object(nsr.Path, "stat", side_effect=stats) as stat:
            observed = nsr.require_formal_quiet(mock.Mock(), ())
        self.assertEqual(stat.call_count, 8)
        self.assertEqual(observed["process_census_rows"], 5)
        self.assertEqual(observed["known_frozen_image_inodes"], 0)
        self.assertEqual(observed["owned_executables_not_visible"], 1)
        self.assertEqual(observed["other_owner_executables_not_visible"], 1)
        self.assertIn("visible executables", observed["scope"])
        self.assertIn("protected executable identities unknown for either owner", observed["scope"])

    def test_formal_check_does_not_guess_an_unreadable_process_owner(self):
        with mock.patch.object(nsr.subprocess, "check_output", return_value="123 benign\n"), \
             mock.patch.object(nsr.Path, "stat", side_effect=[PermissionError(), PermissionError()]) as stat:
            with self.assertRaises(PermissionError):
                nsr.require_formal_quiet(mock.Mock(), ())
        self.assertEqual(stat.call_count, 2)

    def test_formal_check_keeps_finite_census_before_inode_access(self):
        with mock.patch.object(nsr.subprocess, "check_output", return_value="123 benign\n" * 65537), \
             mock.patch.object(nsr.Path, "stat") as stat:
            with self.assertRaisesRegex(nsr.Refused, "FORMAL_PROCESS_CENSUS_BOUND"):
                nsr.require_formal_quiet(mock.Mock(), ())
        stat.assert_not_called()

    def test_faults_are_finite_reliability_only_with_cold_honest_scope(self):
        candidate = plan(stage="reliability", population="E2E", count=6, offered_interval_ms=6,
                         faults=["N02", "RESTART"])
        nsr.validate_plan(candidate)
        for changes in (dict(stage="pilot"), dict(mode="reference"), dict(population="PP"),
                        dict(faults=["RESTART","N02"]), dict(faults=["N02","N02"]),
                        dict(faults=["CONFLICT"]), dict(faults=["dynamic-membership"])):
            with self.assertRaises(nsr.Refused):
                nsr.validate_plan({**candidate, **changes})
        with self.assertRaises(nsr.Refused):
            nsr.validate_plan(plan(stage="formal", population="E2E", count=100,
                offered_interval_ms=100, cell="F1", repetition=1, faults=["RESTART"]))

    def test_fresh_special_wallet_funding_is_disjoint_and_in_issued_projection(self):
        candidate = plan(stage="reliability", population="E2E", count=6, offered_interval_ms=6,
                         faults=["RESTART","COLLECTOR_LOSS","CONFLICT","MISSING_HISTORY"])
        value = nsr.network_plan(candidate)
        wallets = {row["name"]:row["allocations_atomic"] for row in value["wallets"]}
        self.assertEqual(wallets["conflict-s"], ["100","100"])
        self.assertEqual(wallets["loss-s"], ["101"])
        self.assertEqual(wallets["conflict-r1"], [])
        self.assertEqual(wallets["conflict-r2"], [])
        self.assertEqual(sum(int(v) for values in wallets.values() for v in values), 7*101+301)
        self.assertEqual(value["local"]["checkpoint_interval_ms"], 15000)

    def test_native_data_protobuf_empty_and_varint_boundaries(self):
        self.assertEqual(nsr.native_data_size([]), 0)
        self.assertEqual(nsr.native_data_size([0]), 2)
        for length, prefix in ((127,1),(128,2),(16383,2),(16384,3)):
            self.assertEqual(nsr.native_data_size([length]), 1+length+prefix)
        for lengths in ([True],[-1],[16777217],[1]*1025,[16777216]*3):
            with self.assertRaises(nsr.Refused):
                nsr.native_data_size(lengths)

    def test_inventory_and_fixed_native_capacity_are_real_inputs(self):
        value = nsr.network_plan(plan(population="PP", count=1000, offered_interval_ms=1000))
        self.assertEqual(len(value["wallets"]), 1003)
        self.assertEqual(sum(len(w["allocations_atomic"]) for w in value["wallets"]), 1001)
        self.assertEqual(value["local"]["checkpoint_interval_ms"], 15000)
        self.assertEqual(value["local"]["native_block_max_bytes"], 33554432)
        self.assertEqual(value["consensus_limits"]["max_transaction_bytes"], 10000)
        self.assertEqual(value["consensus_limits"]["max_frame_bytes"], 65536)

    def test_formal_cells_and_windows_cannot_be_silently_relabeled(self):
        nsr.validate_plan(plan(stage="formal", cell="F2", repetition=1, population="PP",
                               count=1000, offered_interval_ms=1000))
        for change in (dict(count=999, offered_interval_ms=999), dict(repetition=3),
                       dict(population="E2E"), dict(drain_seconds=901)):
            candidate = plan(stage="formal", cell="F2", repetition=1,
                             population="PP", count=1000, offered_interval_ms=1000)
            candidate.update(change)
            with self.assertRaises(nsr.Refused):
                nsr.validate_plan(candidate)
        with self.assertRaises(nsr.Refused):
            nsr.validate_plan(plan(stage="formal", cell="F3", repetition=1, population="E2E",
                                   count=300, arrival_interval_ms=999, offered_interval_ms=299700))

    def test_unknown_fields_bool_bounds_and_unimplemented_faults_refuse(self):
        for value in ({**plan(), "timer_ms": 1000}, plan(count=True), plan(issuer_workers=9),
                      plan(faults=["automatic-unlock"]), plan(initialization_deadline_seconds=18001)):
            with self.assertRaises(nsr.Refused):
                nsr.validate_plan(value)

    def test_duplicate_and_nonfinite_json_never_reaches_initializer(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "plan.json"
            for raw in ('{"count":1,"count":1000}', '{"count":NaN}'):
                path.write_text(raw)
                with self.assertRaises(nsr.Refused):
                    nsr.read(path)


class FinalPlanAndMeasurement(unittest.TestCase):
    def small_plan(self, **changes):
        return plan(stage="reliability", population="E2E", count=6,
                    offered_interval_ms=6, faults=["N02"],
                    resource_profile="small-boundary", **changes)

    def pressure_plan(self, **changes):
        value = plan(stage="discovery", population="PP", count=1000,
                     arrival_interval_ms=120, offered_interval_ms=120000,
                     pressure_discovery=True, post_query_deadline_seconds=240)
        return {**value, **changes}

    def test_small_boundary_changes_receiver_limits_without_changing_protocol(self):
        production = dict(nsr.RESOURCES)
        for stage in ("reliability", "repair"):
            candidate = self.small_plan()
            candidate["stage"] = stage
            nsr.validate_plan(candidate)
            resources = nsr.resources_for(candidate)
            self.assertEqual({key: resources[key] for key in (
                "proof_workers", "verification_workers", "collector_workers",
                "max_pending", "max_per_peer")}, dict(proof_workers=2,
                    verification_workers=2, collector_workers=1,
                    max_pending=16, max_per_peer=2))
            network = nsr.network_plan(candidate)
            self.assertEqual(network["local"], resources)
            self.assertEqual(network["validator_count"], 9)
            self.assertEqual(network["consensus_limits"], dict(
                max_checkpoint_bytes=16777216, max_checkpoint_transactions=1024,
                max_transaction_bytes=10000, max_frame_bytes=65536))
            self.assertEqual(resources["checkpoint_interval_ms"], 15000)
            self.assertEqual(resources["native_block_max_bytes"], 33554432)
            self.assertEqual(nsr.RESOURCES, production)
        self.assertEqual(nsr.resources_for(plan()), production)

    def test_small_boundary_rejects_wrong_profile_and_non_reliability_use(self):
        candidate = self.small_plan()
        for changes in (dict(resource_profile="unlimited"),
                        dict(resource_profile=True), dict(faults=["RESTART"]),
                        dict(stage="pilot"), dict(stage="discovery"),
                        dict(stage="capacity"), dict(stage="formal", cell="F1",
                             repetition=1, count=100, offered_interval_ms=100)):
            with self.subTest(changes=changes), self.assertRaises(nsr.Refused):
                nsr.validate_plan({**candidate, **changes})

    def test_small_resource_readback_keeps_actual_native_timers_and_block_limit(self):
        resources = nsr.resources_for(self.small_plan())
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            validators = []
            configs = []
            valid = ('[consensus]\ntimeout_commit="15000ms"\n'
                     'create_empty_blocks_interval="15000ms"\n'
                     '[mempool]\nrecheck=true\n[p2p]\npex=false\nseeds=""\n')
            for index in range(9):
                home = f"engine-{index}"
                config = root / home / "config/config.toml"
                config.parent.mkdir(parents=True)
                config.write_text(valid)
                configs.append(config)
                validators.append(dict(engine_home=home))
            genesis = root / "engine-genesis.json"
            genesis.write_text(json.dumps(dict(consensus_params=dict(
                block=dict(max_bytes="33554432")))))
            run = types.SimpleNamespace(path=root, manifest=dict(
                validators=validators, resources=resources))
            observed = nsr.check_timers(run, resources)
            self.assertEqual(len(observed), 9)
            self.assertTrue(all(row["timeout_commit"] == "15000ms"
                                and row["native_block_bytes"] == 33554432
                                for row in observed))
            with self.assertRaisesRegex(nsr.Refused, "FINAL_RESOURCE_READBACK"):
                nsr.check_timers(run)
            configs[8].write_text(valid.replace('timeout_commit="15000ms"',
                                                'timeout_commit="1000ms"'))
            with self.assertRaisesRegex(nsr.Refused, "FIXED_NATIVE_TIMERS_MEMPOOL"):
                nsr.check_timers(run, resources)
            configs[8].write_text(valid)
            genesis.write_text(json.dumps(dict(consensus_params=dict(
                block=dict(max_bytes="33554433")))))
            with self.assertRaisesRegex(nsr.Refused, "NATIVE_BLOCK_READBACK"):
                nsr.check_timers(run, resources)

    def test_pressure_discovery_requires_explicit_boolean_fixed_window_and_population(self):
        candidate = self.pressure_plan()
        nsr.validate_plan(candidate)
        for changes in (dict(pressure_discovery=1), dict(pressure_discovery="true"),
                        dict(pressure_discovery=None), dict(stage="capacity"),
                        dict(population="E2E"), dict(drain_seconds=239),
                        dict(arrival_interval_ms=119, offered_interval_ms=119000)):
            with self.subTest(changes=changes), self.assertRaisesRegex(
                    nsr.Refused, "PRESSURE_DISCOVERY_SCOPE"):
                nsr.validate_plan({**candidate, **changes})

    def test_pressure_post_query_budget_is_required_and_forbidden_elsewhere(self):
        discovery = self.pressure_plan()
        formal = {**discovery, "stage": "formal", "cell": "F5", "repetition": 1}
        formal.pop("pressure_discovery")
        for candidate in (discovery, formal):
            nsr.validate_plan(candidate)
            for deadline in (None, True, 239, 241, "240"):
                wrong = {**candidate, "post_query_deadline_seconds": deadline}
                with self.subTest(deadline=deadline), self.assertRaisesRegex(
                        nsr.Refused, "POST_CUTOFF_QUERY_DECLARATION"):
                    nsr.validate_plan(wrong)
            wrong = dict(candidate)
            wrong.pop("post_query_deadline_seconds")
            with self.assertRaisesRegex(nsr.Refused, "POST_CUTOFF_QUERY_DECLARATION"):
                nsr.validate_plan(wrong)
        for candidate in (plan(), plan(stage="formal", cell="F1", repetition=1,
                population="E2E", count=100, offered_interval_ms=100),
                {**discovery, "pressure_discovery": False}):
            with self.assertRaisesRegex(nsr.Refused, "POST_CUTOFF_QUERY_DECLARATION"):
                nsr.validate_plan({**candidate, "post_query_deadline_seconds": 240})

    def test_metric_history_actual_line_and_count_boundaries(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "metrics.jsonl"
            path.write_bytes(b"{}\n" * 16384)
            self.assertEqual(len(nsr.metric_samples(path)), 16384)
            with path.open("ab") as stream:
                stream.write(b"{}\n")
            with self.assertRaisesRegex(nsr.Refused, "METRIC_HISTORY_BOUND_OR_TAIL"):
                nsr.metric_samples(path)
            exact = b" " * (4 * 1024**2 - 3) + b"{}\n"
            path.write_bytes(exact)
            self.assertEqual(nsr.metric_samples(path), [{}])
            path.write_bytes(b" " + exact)
            with self.assertRaisesRegex(nsr.Refused, "METRIC_HISTORY_BOUND_OR_TAIL"):
                nsr.metric_samples(path)

    def test_metric_history_actual_gib_byte_budget_with_small_decoded_rows(self):
        # Real bytes exercise the total budget independently of line/count
        # limits. Whitespace keeps the decoded retained objects small.
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "metrics.jsonl"
            line = b" " * (4 * 1024**2 - 3) + b"{}\n"
            with path.open("wb") as stream:
                for _ in range(256):
                    stream.write(line)
            self.assertEqual(path.stat().st_size, 1024**3)
            self.assertEqual(nsr.metric_samples(path), [{}] * 256)
            with path.open("ab") as stream:
                stream.write(b"{}\n")
            with self.assertRaisesRegex(nsr.Refused, "METRIC_HISTORY_BOUND_OR_TAIL"):
                nsr.metric_samples(path)

    def test_metric_history_empty_nonobject_and_partial_tail_are_not_complete(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "metrics.jsonl"
            for raw, error in ((b"", "METRIC_HISTORY_EMPTY"),
                               (b"[]\n", "METRIC_HISTORY_ROW"),
                               (b"{}\n{}", "METRIC_HISTORY_BOUND_OR_TAIL"),
                               (b"{}", "METRIC_HISTORY_BOUND_OR_TAIL")):
                path.write_bytes(raw)
                with self.subTest(raw=raw), self.assertRaisesRegex(nsr.Refused, error):
                    nsr.metric_samples(path)

    def clock_trace(self):
        return dict(schema="cec-concurrent-load-trace-v5", arrival_start_ns=500,
            clock_bridge=dict(clock_name="CLOCK_MONOTONIC",
                boot_id=Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
                time_namespace_inode=os.stat("/proc/self/ns/time").st_ino,
                monotonic_before_ns=1000, monotonic_after_ns=1020,
                rust_relative_marker_ns=100, bracket_width_ns=20),
            actions=[dict(http={"0": dict(attempt=0, started_ns=600)})])

    def test_pressure_clock_bridge_translates_arrival_origin_without_host_mixing(self):
        trace = self.clock_trace()
        observed = nsr.pressure_clock_bridge(trace, "a" * 64)
        self.assertEqual(observed, dict(schema="cec-nsr-clock-bridge-v1",
            driver_origin_ns=500, host_lower_ns=1400, host_upper_ns=1420,
            evidence_sha256="a" * 64))
        dispatch = nsr.dispatch_clock_brackets(trace)[0]
        self.assertEqual(dispatch, dict(lower_ns=1500, upper_ns=1520))
        self.assertEqual(dispatch["lower_ns"] - observed["host_lower_ns"], 100)
        self.assertEqual(observed["host_upper_ns"] - observed["host_lower_ns"], 20)

    def test_pressure_clock_bridge_rejects_wrong_identity_width_and_arrival_origin(self):
        trace = self.clock_trace()
        for changes in (dict(boot_id="other-boot"), dict(time_namespace_inode=0),
                        dict(clock_name="CLOCK_REALTIME"), dict(bracket_width_ns=19),
                        dict(monotonic_before_ns=99), dict(monotonic_after_ns=999)):
            candidate = {**trace, "clock_bridge": {**trace["clock_bridge"], **changes}}
            with self.subTest(changes=changes), self.assertRaises(nsr.Refused):
                nsr.pressure_clock_bridge(candidate, "a" * 64)
        for arrival in (None, True, -1, 2**64):
            with self.subTest(arrival=arrival), self.assertRaisesRegex(
                    nsr.Refused, "PRESSURE_ARRIVAL_CLOCK"):
                nsr.pressure_clock_bridge({**trace, "arrival_start_ns": arrival}, "a" * 64)

    def test_native_mempool_count_is_sampled_and_missing_rpc_remains_unknown(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            token = root / "validators/public-test/metrics-token"
            token.parent.mkdir(parents=True)
            token.write_text("disposable-test-token")
            token.chmod(0o600)
            (root / "engine-genesis.json").write_text(json.dumps({"chain_id": "public-test-chain"}))
            node_id = "1" * 40
            status = dict(node_info=dict(id=node_id, network="public-test-chain"),
                          sync_info=dict(catching_up=False, latest_block_height="7",
                                         latest_block_hash="A" * 64))
            run = types.SimpleNamespace(path=root, check_process=lambda row: True)
            def request(address, body, **kwargs):
                self.assertIn(body["operation"], ("get_metrics", "get_health"))
                return {"public": "available", **({"height": 7} if body["operation"] == "get_health" else {})}
            lab = types.SimpleNamespace(LabError=ValueError, request=mock.Mock(side_effect=request))
            helper = types.SimpleNamespace(rpc=mock.Mock(side_effect=[status, {"n_txs": "17"}, status]))
            validator = dict(operator_id="public-test", api_address="127.0.0.1:9",
                             engine_rpc="127.0.0.1:10", engine_node_id=node_id)
            records = [dict(operator="public-test", kind=kind, pid=os.getpid())
                       for kind in ("node", "engine")]
            metric = nsr.Metrics(lab, run, helper, root / "metrics.jsonl",
                                 resource_sampler=object())
            observed = metric.one(0, validator, records)
            pool = observed["native_mempool"]
            self.assertEqual((pool["state"], pool["count"]), ("AVAILABLE", 17))
            self.assertEqual(pool["height_bracket"], dict(before=7, after=7))
            acquisition = pool["acquisition"]
            self.assertEqual(acquisition["response_semantics"],
                             "non-atomic count bracketed by native status RPCs")
            self.assertEqual((acquisition["before"]["node_id"], acquisition["after"]["node_id"]),
                             (node_id, node_id))
            self.assertLessEqual(acquisition["before"]["finished_ns"], acquisition["started_ns"])
            self.assertLessEqual(acquisition["finished_ns"], acquisition["after"]["started_ns"])
            self.assertEqual(observed["errors"], [])
            self.assertEqual(helper.rpc.call_args_list, [
                mock.call("127.0.0.1:10", "status", {}, timeout=5),
                mock.call("127.0.0.1:10", "num_unconfirmed_txs", {}, timeout=5),
                mock.call("127.0.0.1:10", "status", {}, timeout=5)])
            helper.rpc.side_effect = OSError("unavailable test endpoint")
            observed = metric.one(0, validator, records)
            self.assertEqual(observed["native_mempool"], dict(state="UNKNOWN", count=None))
            self.assertIn("METRIC_ENDPOINT_UNAVAILABLE", observed["errors"])
            for count in (None, True, 0, "unknown", "-1", "1000001"):
                helper.rpc.side_effect = [status, dict(n_txs=count), status]
                with self.subTest(count=count), self.assertRaisesRegex(
                        nsr.Refused, "NATIVE_MEMPOOL_CENSUS_BOUND"):
                    metric.one(0, validator, records)
            helper.rpc.reset_mock()
            legacy = nsr.Metrics(lab, run, helper, root / "legacy.jsonl")
            self.assertNotIn("native_mempool", legacy.one(0, validator, records))
            helper.rpc.assert_not_called()


class FormalMethodologyAllocation(unittest.TestCase):
    def fixture(self, root):
        local=root/".local/nsr-v1"; local.mkdir(parents=True,mode=0o700)
        def pin(name,value):
            path=local/name;nsr.write(path,value)
            return dict(path=str(path),sha256=nsr.sha(path))
        sources={}
        for relative in ("scripts/cec-nsr.py","scripts/cec-nsr-campaign.py",
                "crates/cec-lab/tests/nsr_harness.py","crates/cec-lab/tests/nsr_campaign.py"):
            target=root/relative; target.parent.mkdir(parents=True,exist_ok=True)
            target.write_bytes((ROOT/relative).read_bytes());sources[relative]=nsr.sha(target)
        rows=[]
        for index in range(1,51):
            bucket=("baseline_reliability" if index<=11 else "capacity_spendability" if index<=13
                else "discovery" if index<=19 else "repair" if index<=34 else "formal")
            stage={"baseline_reliability":"pilot","capacity_spendability":"capacity",
                "discovery":"discovery","repair":"repair","formal":"formal"}[bucket]
            rows.append(dict(attempt_id=f"NSR-{index:02}",stage=stage,cell="F1" if stage=="formal" else None,
                allocation_bucket=bucket,status="PASS",run_directory=str(local/f"retained-{index}")))
        old_runs=[dict(cell="F1",run_dir=str(local/f"old-{index}"),plan_sha256="a"*64) for index in range(1,25)]
        for index in (17,18,19):old_runs[index-1]["cell"]="F5"
        parent=pin("parent.json",dict(schema="cec-nsr-campaign-plan-v1",runs=old_runs))
        superseded=[]
        order=(("cec",1),("bft-control",1),("bft-control",2),("cec",2))
        for offset,(mode,repetition) in enumerate(order[:3]):
            index=17+offset; identity=f"NSR-{51+offset}"
            native=pin(f"native-{index}.json",dict(schema="cec-nsr-native-result-v1",status="PASS",
                attempt_id=identity,stage="formal",formal_cell="F5",mode=mode,population="PP",planned=480,
                campaign_plan_sha256=parent["sha256"],plan_sha256="a"*64,cleanup="STOPPED",owned_survivors=0))
            campaign=pin(f"campaign-{index}.json",dict(schema="cec-nsr-campaign-result-v1",
                status="FAIL" if index==19 else "PASS",index=index,campaign_plan_sha256=parent["sha256"],
                native_result_sha256=native["sha256"],finished_ns=1,
                **({"failure_code":"CAMPAIGN_PRESSURE_ARM_NOT_EVALUABLE"} if index==19 else {})))
            superseded.append(dict(index=index,attempt_id=identity,native_result=native,campaign_result=campaign))
            rows.append(dict(attempt_id=identity,status="PASS",stage="formal",cell="F5",mode=mode,
                repetition=repetition,campaign_plan_sha256=parent["sha256"],run_directory=old_runs[index-1]["run_dir"],
                plan_sha256="a"*64,result_sha256=native["sha256"],finished_ns=1,allocation_bucket="formal"))
        suffix=[]
        for offset in range(8):
            mode,repetition=(order[offset] if offset<4 else
                (("bft-control",1),("cec",1),("cec",2),("bft-control",2))[offset-4])
            declared=plan(stage="formal",population="PP" if offset<4 else "CHAIN",count=480 if offset<4 else 32,
                arrival_interval_ms=250 if offset<4 else 1,offered_interval_ms=120000 if offset<4 else 32,
                drain_seconds=240,cell="F5" if offset<4 else "F6",mode=mode,repetition=repetition,
                logical_id=f"fresh-{offset}")
            if offset<4:declared["post_query_deadline_seconds"]=240
            if offset<3:declared["methodology_replacement_for"]=f"NSR-{51+offset}"
            suffix.append(dict(index=17+offset,run_directory=str(local/f"fresh-{offset}"),plan=declared))
        commands=[]
        for name in ("nsr_harness.py","nsr_campaign.py"):
            commands.append(pin(name+"-qualification-command.json",dict(schema="cec-nsr-affected-command-result-v1",
                status="PASS",exit_code=0,cancelled=False,timed_out=False,
                argv=["/usr/bin/python3","-B",str(root/"crates/cec-lab/tests"/name)],cwd=str(root),
                source_before=sources,source_after=sources,stdout_sha256="d"*64,stderr_sha256="e"*64,
                elapsed_ns=121*nsr.SECOND,declared_deadline_seconds=600,
                test_summary=dict(tests_run=1,status="OK",failures=0,errors=0,skipped=0))))
        qualification=pin("qualification.json",dict(schema="cec-nsr-f5-acquisition-source-qualification-v1",
            status="PASS",source_pins=sources,commands=commands))
        build_value=dict(schema="cec-artifact-build-v1",roles={},provenance={})
        builds=root/".local/artifact-store/builds";builds.mkdir(parents=True)
        build_path=builds/(nsr.hashlib.sha256(nsr.encoded(build_value)).hexdigest()+".json")
        nsr.write(build_path,build_value)
        build=dict(path=str(build_path),sha256=nsr.sha(build_path))
        families={name:build for name in ("runtime","auxiliary","audit","component","calibration","recovery")}
        authority=dict(schema="cec-nsr-f5-acquisition-repair-evidence-v1",parent_campaign_path=parent["path"],
            parent_campaign_sha256=parent["sha256"],superseded_results=superseded,diagnosis=pin("diagnosis.json",dict(status="CONFIRMED")),
            qualification=qualification,original_build_manifests=families,final_build_manifests=families,
            acquisition_policy=nsr.formal_metric_acquisition({"cell":"F5"}),fresh_suffix=suffix,
            allocation=dict(bucket="capacity_spendability",purpose="F5_ACQUISITION_BLOCK_V1",maximum_replacements=3,
                maximum_initializer_attempts=64,authorized_attempt_ids=["NSR-54","NSR-55","NSR-56"]))
        auth=pin("authority.json",authority)
        value=dict(schema="cec-nsr-attempt-ledger-v1",maximum_initializer_attempts=64,historical_ledgers_reset=False,
            allocation=dict(baseline_reliability=11,capacity_spendability=6,discovery=8,formal=24,repair=15),attempts=rows)
        ledger_path=local/"attempts.json";nsr.write(ledger_path,value)
        first={**suffix[0]["plan"],"methodology_repair_evidence":auth}
        identity=dict(plan_sha256="b"*64,campaign_plan_sha256="c"*64)
        return nsr.Ledger(ledger_path),first,identity,Path(suffix[0]["run_directory"]),rows,authority,pin

    def test_exact_methodology_charges_capacity_and_preserves_53_prior_rows(self):
        with tempfile.TemporaryDirectory() as temporary:
            ledger,declared,identity,run,rows,authority,pin=self.fixture(Path(temporary))
            self.assertEqual(nsr.validate_plan(declared),declared)
            qualification=nsr.read(authority["qualification"]["path"])
            command_refs=qualification["commands"]
            self.assertEqual(len({ref["path"] for ref in command_refs}),2)
            self.assertEqual(len({ref["sha256"] for ref in command_refs}),2)
            self.assertNotIn(declared["methodology_repair_evidence"],command_refs)
            self.assertEqual(ledger.start(declared,identity,run),"NSR-54")
            saved=nsr.read(ledger.path)
            self.assertEqual(saved["attempts"][:53],rows)
            self.assertEqual(saved["allocation"]["repair"],15)
            self.assertEqual(saved["attempts"][-1]["allocation_bucket"],"capacity_spendability")
            self.assertEqual(saved["attempts"][-1]["allocation_purpose"],"F5_ACQUISITION_BLOCK_V1")
            self.assertEqual(saved["attempts"][-1]["methodology_replacement_for"],"NSR-51")
            # Persist the original authority, never a qualification command Ref.
            self.assertEqual(saved["attempts"][-1]["methodology_repair_evidence"],
                             declared["methodology_repair_evidence"])
            self.assertNotIn(saved["attempts"][-1]["methodology_repair_evidence"],command_refs)
            self.assertIsNone(saved["attempts"][-1]["replacement_for"])
            self.assertEqual(len(nsr.discovery_attempt_lineage(saved["attempts"])),6)
            before=ledger.path.read_bytes()
            with self.assertRaisesRegex(nsr.Refused,"FORMAL_METHODOLOGY_FRESH_REPLACEMENT"):
                ledger.start(declared,identity,run.with_name("other"))
            self.assertEqual(ledger.path.read_bytes(),before)

    def test_future_readonly_projection_never_authorizes_actual_early_append(self):
        with tempfile.TemporaryDirectory() as temporary:
            ledger,first,identity,run,rows,authority,pin=self.fixture(Path(temporary))
            second={**authority["fresh_suffix"][1]["plan"],
                    "methodology_repair_evidence":first["methodology_repair_evidence"]}
            second_run=Path(authority["fresh_suffix"][1]["run_directory"])
            before=ledger.path.read_bytes()
            projected=nsr.formal_methodology_allocation(second,identity,second_run,rows,
                ledger.path.parent,prospective=True)
            self.assertEqual(projected["methodology_replacement_for"],"NSR-52")
            self.assertEqual(projected["methodology_repair_evidence"],first["methodology_repair_evidence"])
            self.assertEqual(ledger.path.read_bytes(),before)
            with self.assertRaisesRegex(nsr.Refused,"FORMAL_METHODOLOGY_FRESH_REPLACEMENT"):
                nsr.formal_methodology_allocation(second,identity,second_run,rows,ledger.path.parent)
            with self.assertRaisesRegex(nsr.Refused,"FORMAL_METHODOLOGY_FRESH_REPLACEMENT"):
                ledger.start(second,identity,second_run)
            self.assertEqual(ledger.path.read_bytes(),before)
            self.assertEqual(ledger.start(first,identity,run),"NSR-54")
            self.assertEqual(ledger.start(second,identity,second_run),"NSR-55")
            self.assertEqual([row["methodology_repair_evidence"] for row in nsr.read(ledger.path)["attempts"][-2:]],
                             [first["methodology_repair_evidence"],second["methodology_repair_evidence"]])

    def test_legacy_pass_replacement_and_cross_scope_methodology_still_refuse(self):
        with tempfile.TemporaryDirectory() as temporary:
            ledger,declared,identity,run,rows,authority,pin=self.fixture(Path(temporary))
            legacy={key:item for key,item in declared.items() if not key.startswith("methodology_")}
            legacy.update(replacement_for="NSR-51",repair_reason="LEGACY_TEST")
            with self.assertRaisesRegex(nsr.Refused,"FAILED_REPLACEMENT_TARGET"):
                ledger.start(legacy,identity,run)
            for changes in (dict(methodology_replacement_for="NSR-50"),dict(cell="F4"),
                    dict(replacement_for="NSR-51",repair_reason="LEGACY_TEST"),dict(methodology_repair_evidence=None)):
                candidate={**declared,**changes}
                if candidate["cell"]=="F4":
                    # A coherent ordinary F4 declaration reaches the intended
                    # methodology-scope guard, after query/bounds validation.
                    candidate.pop("post_query_deadline_seconds")
                    candidate.update(arrival_interval_ms=625,offered_interval_ms=300000)
                with self.subTest(changes=changes),self.assertRaisesRegex(nsr.Refused,"FORMAL_METHODOLOGY_PLAN_SCOPE"):
                    nsr.validate_plan(candidate)

    def test_bad_authority_or_historical_outcome_never_consumes_ledger_slot(self):
        for mutation in ("allocation","parent_status","sidecar_status","source_pin","F6_order",
                "command_exit","command_selector","command_skip","missing_module","source_changed","build_alias",
                "elapsed_zero","elapsed_boolean","elapsed_overflow"):
            with self.subTest(mutation=mutation),tempfile.TemporaryDirectory() as temporary:
                ledger,declared,identity,run,rows,authority,pin=self.fixture(Path(temporary))
                if mutation=="allocation":authority["allocation"]["maximum_replacements"]=4
                if mutation=="parent_status":
                    value=nsr.read(ledger.path);value["attempts"][50]["status"]="FAIL";nsr.write(ledger.path,value,replace=True)
                if mutation=="sidecar_status":
                    authority["superseded_results"][2]["campaign_result"]=pin("wrong-sidecar.json",dict(status="PASS"))
                if mutation=="source_pin":
                    q=nsr.read(authority["qualification"]["path"]);q["source_pins"]["scripts/cec-nsr.py"]="0"*64
                    authority["qualification"]=pin("wrong-qualification.json",q)
                if mutation=="F6_order":authority["fresh_suffix"][4]["plan"]["mode"]="cec"
                if mutation in ("command_exit","command_selector","command_skip","missing_module","source_changed",
                        "elapsed_zero","elapsed_boolean","elapsed_overflow"):
                    q=nsr.read(authority["qualification"]["path"])
                    command=nsr.read(q["commands"][0]["path"])
                    if mutation=="command_exit":command["exit_code"]=1
                    if mutation=="elapsed_zero":command["elapsed_ns"]=0
                    if mutation=="elapsed_boolean":command["elapsed_ns"]=True
                    if mutation=="elapsed_overflow":command["elapsed_ns"]=2**64
                    if mutation=="command_selector":command["argv"].append("FormalStableAcquisition")
                    if mutation=="command_skip":command["test_summary"]["skipped"]=1
                    if mutation=="source_changed":command["source_after"]={**command["source_after"],"scripts/cec-nsr.py":"0"*64}
                    if mutation=="missing_module":q["commands"]=q["commands"][:1]
                    else:q["commands"][0]=pin("wrong-command.json",command)
                    authority["qualification"]=pin("wrong-command-qualification.json",q)
                if mutation=="build_alias":
                    original=next(iter(authority["final_build_manifests"].values()))
                    authority["final_build_manifests"]["runtime"]=pin("build-alias.json",nsr.read(original["path"]))
                declared["methodology_repair_evidence"]=pin("mutated-authority.json",authority)
                before=ledger.path.read_bytes()
                with self.assertRaises(nsr.Refused):ledger.start(declared,identity,run)
                self.assertEqual(ledger.path.read_bytes(),before)


class FormalStableAcquisition(unittest.TestCase):
    def fixture(self, root, statuses, heights):
        token = root / "validators/public-test/metrics-token"
        token.parent.mkdir(parents=True)
        token.write_text("disposable-test-token"); token.chmod(0o600)
        (root / "engine-genesis.json").write_text(json.dumps({"chain_id": "public-test-chain"}))
        def status(height):
            return dict(node_info=dict(id="1"*40, network="public-test-chain"),
                sync_info=dict(catching_up=False, latest_block_height=str(height), latest_block_hash=str(height)*64))
        responses = []
        for before, count, after in statuses:
            responses.extend((status(before), {"n_txs":str(count)}, status(after)))
        healths = iter(heights)
        requests = []
        def request(address, body, **kwargs):
            requests.append((body["operation"], kwargs["timeout"]))
            return {"height":next(healths)} if body["operation"] == "get_health" else {}
        lab = types.SimpleNamespace(LabError=ValueError, request=request)
        helper = types.SimpleNamespace(rpc=mock.Mock(side_effect=responses))
        run = types.SimpleNamespace(path=root, check_process=lambda row: True)
        metric = nsr.Metrics(lab, run, helper, root/"metrics.jsonl", resource_sampler=object(),
            metric_acquisition=nsr.formal_metric_acquisition({"cell":"F5"}))
        validator = dict(operator_id="public-test", api_address="127.0.0.1:9",
                         engine_rpc="127.0.0.1:10", engine_node_id="1"*40)
        records = [dict(operator="public-test", kind=kind, pid=os.getpid()) for kind in ("node","engine")]
        return metric, validator, records, helper, requests

    def test_f5_policy_is_explicit_and_other_cells_keep_one_shot_default(self):
        for cell in (None, "F1", "F2", "F3", "F4", "F6"):
            self.assertIsNone(nsr.formal_metric_acquisition({"cell":cell}))
        policy = nsr.formal_metric_acquisition({"cell":"F5"})
        self.assertEqual((policy["max_attempts"],policy["total_budget_ns"],policy["request_timeout_cap_seconds"]),
                         (2,5*nsr.SECOND,5))
        with mock.patch.object(nsr.Path, "read_text", return_value="public-test-boot"):
            with self.assertRaisesRegex(nsr.Refused,"FORMAL_METRIC_ACQUISITION_POLICY"):
                nsr.Metrics(None,None,None,Path("unused"),resource_sampler=object(),
                    metric_acquisition={**policy,"max_attempts":3})

    def test_f5_checkpoint_race_retains_first_and_selects_fresh_aligned_attempt(self):
        with tempfile.TemporaryDirectory() as directory:
            metric, validator, records, helper, requests = self.fixture(Path(directory),
                [(7,63,8),(8,62,8)], [7,8,8,8])
            row = metric.one(0,validator,records)
            retained = row["native_mempool_attempts"]
            self.assertEqual([a["outcome"] for a in retained["attempts"]],
                             ["HEIGHT_OR_HASH_UNALIGNED","ALIGNED"])
            self.assertEqual([a["count"]["count"] for a in retained["attempts"]],[63,62])
            self.assertEqual(row["health"]["height"],8)
            self.assertEqual(row["native_mempool"]["height_bracket"],{"before":8,"after":8})
            self.assertEqual(row["native_mempool"]["count"],62)
            self.assertEqual(helper.rpc.call_count,6)
            self.assertEqual([r[0] for r in requests],["get_metrics"]+["get_health"]*4)
            self.assertTrue(all(0<r[1]<=5 for r in requests))
            attempts=retained["attempts"]
            self.assertLessEqual(row["started_ns"],retained["started_ns"])
            self.assertLessEqual(attempts[0]["finished_ns"],attempts[1]["started_ns"])
            self.assertLessEqual(retained["finished_ns"],row["finished_ns"])
            for attempt in attempts:
                self.assertLessEqual(attempt["health_before"]["finished_ns"],attempt["before"]["started_ns"])
                self.assertLessEqual(attempt["after"]["finished_ns"],attempt["health_after"]["started_ns"])

    def test_f5_two_unaligned_attempts_leave_null_bracket_and_actual_counts(self):
        with tempfile.TemporaryDirectory() as directory:
            metric, validator, records, helper, requests = self.fixture(Path(directory),
                [(7,63,8),(8,62,9)], [7,8,8,9])
            row=metric.one(0,validator,records)
            self.assertIsNone(row["native_mempool"]["height_bracket"])
            self.assertEqual(row["native_mempool"]["count"],62)
            self.assertEqual(row["health"]["height"],9)
            self.assertEqual(len(row["native_mempool_attempts"]["attempts"]),2)
            self.assertEqual(row["native_mempool_attempts"]["outcome"],"HEIGHT_OR_HASH_UNALIGNED")
            self.assertEqual(helper.rpc.call_count,6)

    def test_f5_error_is_retained_and_never_retried_or_replaced(self):
        with tempfile.TemporaryDirectory() as directory:
            metric, validator, records, helper, requests = self.fixture(Path(directory),[(7,63,7)],[7])
            helper.rpc.side_effect=OSError("synthetic private failure must not be retained")
            row=metric.one(0,validator,records)
            self.assertEqual(row["native_mempool"],{"state":"UNKNOWN","count":None})
            self.assertEqual(row["errors"],["METRIC_ENDPOINT_UNAVAILABLE"])
            self.assertEqual(len(row["native_mempool_attempts"]["attempts"]),1)
            self.assertEqual(row["native_mempool_attempts"]["outcome"],"ENDPOINT_UNAVAILABLE")
            self.assertNotIn("synthetic private failure",json.dumps(row))
            self.assertEqual(helper.rpc.call_count,1)

    def test_f5_validation_refusal_retains_prior_race_and_refuses_incomplete_row(self):
        for response, code, position in (({}, "NATIVE_QUEUE_RESPONSE_IDENTITY", 3),
                ({"n_txs":"1000001"}, "NATIVE_MEMPOOL_CENSUS_BOUND", 4)):
            with self.subTest(code=code), tempfile.TemporaryDirectory() as directory:
                metric, validator, records, helper, requests=self.fixture(Path(directory),
                    [(7,63,8),(8,62,8)],[7,8,8])
                responses=list(helper.rpc.side_effect)
                responses[position]=response
                helper.rpc.side_effect=responses
                row=metric.one(0,validator,records)
                attempts=row["native_mempool_attempts"]["attempts"]
                self.assertEqual([a["outcome"] for a in attempts],
                    ["HEIGHT_OR_HASH_UNALIGNED","INVALID_RESPONSE"])
                self.assertEqual(attempts[0]["count"]["count"],63)
                self.assertEqual(attempts[1]["failure_code"],code)
                self.assertEqual(row["native_mempool"],{"state":"UNKNOWN","count":None})
                self.assertEqual(row["errors"],["METRIC_ENDPOINT_UNAVAILABLE"])
                self.assertEqual(helper.rpc.call_count,position+1)

    def test_f5_deadline_exhaustion_stops_before_next_rpc_and_retains_count(self):
        with tempfile.TemporaryDirectory() as directory:
            metric, validator, records, helper, requests=self.fixture(Path(directory),[(7,63,7)],[7])
            responses=list(helper.rpc.side_effect); clock=[0]
            def rpc(address,operation,params,**kwargs):
                value=responses.pop(0)
                if operation=="num_unconfirmed_txs":
                    clock[0]=5*nsr.SECOND+1
                return value
            helper.rpc.side_effect=rpc
            with mock.patch.object(nsr.time,"monotonic_ns",side_effect=lambda:clock[0]):
                row=metric.one(0,validator,records)
            retained=row["native_mempool_attempts"]
            self.assertEqual(retained["outcome"],"DEADLINE_EXHAUSTED")
            self.assertEqual(len(retained["attempts"]),1)
            self.assertEqual(retained["attempts"][0]["count"]["count"],63)
            self.assertNotIn("height_bracket",row["native_mempool"])
            self.assertEqual(helper.rpc.call_count,2)
            self.assertEqual(row["errors"],["METRIC_ENDPOINT_UNAVAILABLE"])


    def test_f5_completed_aligned_responses_after_deadline_still_have_null_bracket(self):
        with tempfile.TemporaryDirectory() as directory:
            metric,validator,records,helper,requests=self.fixture(Path(directory),[(7,63,7)],[7,7])
            original=metric.lab.request;clock=[0];health_calls=[0]
            def request(address,body,**kwargs):
                value=original(address,body,**kwargs)
                if body["operation"]=="get_health":
                    health_calls[0]+=1
                    if health_calls[0]==2:clock[0]=5*nsr.SECOND+1
                return value
            metric.lab.request=request
            with mock.patch.object(nsr.time,"monotonic_ns",side_effect=lambda:clock[0]):
                row=metric.one(0,validator,records)
            retained=row["native_mempool_attempts"]
            self.assertEqual(retained["outcome"],"DEADLINE_EXHAUSTED")
            self.assertEqual(len(retained["attempts"]),1)
            self.assertIsNone(row["native_mempool"]["height_bracket"])
            self.assertEqual(row["native_mempool"]["count"],63)
            self.assertEqual(row["health"]["height"],7)
            self.assertEqual(helper.rpc.call_count,3)



class FinalInitializerAndGeneration(unittest.TestCase):
    def test_batch_observation_is_pp_capacity_or_repair_with_fixed_query_budget(self):
        candidate = plan(stage="capacity", population="PP", count=100,
                         offered_interval_ms=100, batch_observation=True,
                         post_query_deadline_seconds=240)
        for stage in ("capacity", "repair"):
            nsr.validate_plan({**candidate, "stage": stage})
        for changes in (dict(stage="pilot"), dict(stage="reliability"),
                        dict(stage="discovery"), dict(stage="formal", cell="F2",
                             repetition=1, count=1000, offered_interval_ms=1000),
                        dict(population="E2E"), dict(population="CHAIN"),
                        dict(batch_observation=1), dict(batch_observation=None)):
            with self.subTest(changes=changes), self.assertRaisesRegex(
                    nsr.Refused, "BATCH_OBSERVATION_SCOPE"):
                nsr.validate_plan({**candidate, **changes})
        for deadline in (None, True, 239, 241, "240"):
            with self.subTest(deadline=deadline), self.assertRaisesRegex(
                    nsr.Refused, "POST_CUTOFF_QUERY_DECLARATION"):
                nsr.validate_plan({**candidate, "post_query_deadline_seconds": deadline})
        missing = dict(candidate)
        missing.pop("post_query_deadline_seconds")
        with self.assertRaisesRegex(nsr.Refused, "POST_CUTOFF_QUERY_DECLARATION"):
            nsr.validate_plan(missing)
        with self.assertRaisesRegex(nsr.Refused, "POST_CUTOFF_QUERY_DECLARATION"):
            nsr.validate_plan({**candidate, "batch_observation": False})

    def test_initializer_samples_real_owned_child_and_finishes_private_series(self):
        resources = nsr.module(ROOT / "scripts/cec-nsr-resources.py",
                               "nsr_harness_real_resources")
        calls = []
        child_seen = threading.Event()
        child_pid = []
        child = None
        def sample(roots, **identity):
            observed = resources.sample_owned_processes(roots, **identity)
            calls.append((json.loads(json.dumps(roots)), identity, observed))
            if child_pid and any(row["pid"] == child_pid[0]
                                 for row in observed["processes"]):
                child_seen.set()
            return observed
        def action():
            nonlocal child
            child = nsr.subprocess.Popen([sys.executable, "-c", "import time; time.sleep(10)"])
            child_pid.append(child.pid)
            try:
                self.assertTrue(child_seen.wait(5), "periodic census did not observe owned child")
            finally:
                child.terminate()
                child.wait(timeout=2)
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "initialization.jsonl"
            result = nsr.initialize_with_resources(action,
                types.SimpleNamespace(sample_owned_processes=sample), path)
            rows = nsr.metric_samples(path)
            self.assertEqual(rows[0]["phase"], "initialization_start")
            self.assertEqual(rows[-1]["phase"], "initialization_finish")
            self.assertIn("initialization_periodic", [row["phase"] for row in rows])
            self.assertEqual(result["samples"], len(rows))
            self.assertEqual(result["bytes"], path.stat().st_size)
            self.assertEqual(result["series_sha256"], nsr.sha(path))
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            own = nsr.process_sample(os.getpid())
            namespace = os.stat("/proc/self/ns/net")
            for roots, identity, observed in calls:
                self.assertEqual(roots, [dict(role="nsr_worker", pid=os.getpid(),
                                             start_ticks=own["start_ticks"])])
                self.assertEqual(identity["expected_boot_id"],
                    Path("/proc/sys/kernel/random/boot_id").read_text().strip())
                self.assertEqual(identity["expected_netns"], (namespace.st_dev, namespace.st_ino))
                self.assertTrue(any(row["pid"] == os.getpid() for row in observed["processes"]))
            self.assertIsNotNone(child.returncode)
            with self.assertRaises(ChildProcessError):
                os.waitpid(child.pid, os.WNOHANG)
            self.assertFalse(any(thread.name == "nsr-initialization-resources"
                                 for thread in threading.enumerate()))

    def test_initializer_failure_retains_boundaries_and_original_exception(self):
        class ActionFailure(Exception):
            pass
        action_error = ActionFailure("disposable action failure")
        resources = nsr.module(ROOT / "scripts/cec-nsr-resources.py",
                               "nsr_harness_failure_resources")
        def fail():
            raise action_error
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "initialization.jsonl"
            with self.assertRaises(ActionFailure) as observed:
                nsr.initialize_with_resources(fail, resources, path)
            self.assertIs(observed.exception, action_error)
            self.assertEqual([row["phase"] for row in nsr.metric_samples(path)],
                             ["initialization_start", "initialization_finish"])
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.assertFalse(any(thread.name == "nsr-initialization-resources"
                                 for thread in threading.enumerate()))
            original = path.read_bytes()
            with self.assertRaises(FileExistsError):
                nsr.initialize_with_resources(lambda: self.fail("existing series overwritten"),
                                              resources, path)
            self.assertEqual(path.read_bytes(), original)

    def test_initializer_periodic_failure_is_not_hidden_by_successful_finish(self):
        calls = []
        failed = threading.Event()
        def sample(roots, **identity):
            calls.append(roots)
            if len(calls) == 2:
                failed.set()
                raise nsr.Refused("TEST_RESOURCE_SAMPLING_FAILURE")
            return dict(schema="public-test-resource-sample", complete=True)
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "initialization.jsonl"
            def action():
                self.assertTrue(failed.wait(5), "periodic failure injection did not run")
            with self.assertRaisesRegex(nsr.Refused, "INITIALIZER_RESOURCE_SAMPLING_FAILED"):
                nsr.initialize_with_resources(action,
                    types.SimpleNamespace(sample_owned_processes=sample), path)
            self.assertEqual(len(calls), 3)
            self.assertEqual([row["phase"] for row in nsr.metric_samples(path)],
                             ["initialization_start", "initialization_finish"])
            self.assertFalse(any(thread.name == "nsr-initialization-resources"
                                 for thread in threading.enumerate()))

    def test_initializer_oversize_record_refuses_before_action(self):
        sampler = types.SimpleNamespace(sample_owned_processes=lambda *args, **kwargs:
                                        dict(public_padding="x" * (4 * 1024**2)))
        action = mock.Mock()
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "initialization.jsonl"
            with self.assertRaisesRegex(nsr.Refused, "INITIALIZER_RESOURCE_RECORD_BOUND"):
                nsr.initialize_with_resources(action, sampler, path)
            action.assert_not_called()
            self.assertEqual(path.stat().st_size, 0)
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.assertFalse(any(thread.name == "nsr-initialization-resources"
                                 for thread in threading.enumerate()))

    def test_metrics_generation_change_after_http_invalidates_endpoint(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            token = root / "validators/public-test/metrics-token"
            token.parent.mkdir(parents=True)
            token.write_text("disposable-test-token")
            token.chmod(0o600)
            (root / "engine-genesis.json").write_text(json.dumps({"chain_id": "public-test-chain"}))
            node_id = "1" * 40
            status = dict(node_info=dict(id=node_id, network="public-test-chain"),
                          sync_info=dict(catching_up=False, latest_block_height="7",
                                         latest_block_hash="A" * 64))
            original_generation = dict(node=True, engine=True)
            requests = []
            def request(address, body, **kwargs):
                requests.append(body["operation"])
                self.assertIn(body["operation"], ("get_metrics", "get_health"))
                if body["operation"] == "get_health":
                    original_generation[changed_role] = False
                    return dict(public="available", height=7)
                return dict(public="available")
            run = types.SimpleNamespace(path=root,
                check_process=lambda row: original_generation[row["kind"]])
            lab = types.SimpleNamespace(LabError=ValueError, request=request)
            helper = types.SimpleNamespace(rpc=mock.Mock())
            metric = nsr.Metrics(lab, run, helper, root / "metrics.jsonl",
                                 resource_sampler=object())
            validator = dict(operator_id="public-test", api_address="127.0.0.1:9",
                             engine_rpc="127.0.0.1:10", engine_node_id=node_id)
            records = [dict(operator="public-test", kind=kind, pid=os.getpid())
                       for kind in ("node", "engine")]
            for changed_role in ("node", "engine"):
                original_generation.update(node=True, engine=True)
                requests.clear()
                helper.rpc.reset_mock()
                helper.rpc.side_effect = [status, dict(n_txs="7"), status]
                observed = metric.one(0, validator, records)
                self.assertEqual(requests, ["get_metrics", "get_health"])
                self.assertEqual(helper.rpc.call_args_list, [
                    mock.call("127.0.0.1:10", "status", {}, timeout=5),
                    mock.call("127.0.0.1:10", "num_unconfirmed_txs", {}, timeout=5),
                    mock.call("127.0.0.1:10", "status", {}, timeout=5)])
                self.assertEqual(observed["errors"], ["GENERATION_CHANGED"])
                self.assertIsNotNone(observed["generation"])
                self.assertIsNotNone(observed["metrics"])
                self.assertIsNotNone(observed["health"])
                pool = observed["native_mempool"]
                self.assertEqual((pool["state"], pool["count"]), ("AVAILABLE", 7))
                self.assertEqual(pool["height_bracket"], dict(before=7, after=7))
                self.assertLessEqual(pool["acquisition"]["before"]["finished_ns"],
                                     pool["acquisition"]["started_ns"])
                self.assertLessEqual(pool["acquisition"]["finished_ns"],
                                     pool["acquisition"]["after"]["started_ns"])
                # Responses remain observations; loss of either original
                # process generation makes the endpoint incomplete.
                with self.assertRaisesRegex(nsr.Refused, "AUXILIARY_GENERATION_ENDPOINT_INCOMPLETE"):
                    nsr.require_endpoint(dict(complete=not observed["errors"]))


class FinalMetricCleanup(unittest.TestCase):
    def test_last_capture_one_of_nine_missing_endpoints_cannot_leave_pass(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            validators = []
            records = []
            for index in range(9):
                operator = f"public-test-{index}"
                token = root / "validators" / operator / "metrics-token"
                token.parent.mkdir(parents=True)
                token.write_text("disposable-test-token")
                validators.append(dict(operator_id=operator,
                    api_address=f"127.0.0.1:{10000 + index}"))
                records.extend(dict(operator=operator, kind=kind, pid=os.getpid())
                               for kind in ("node", "engine"))
            unavailable = []
            def request(address, body, **kwargs):
                if unavailable and address == validators[8]["api_address"]:
                    raise OSError("disposable missing last endpoint")
                return dict(public="available")
            run = types.SimpleNamespace(path=root, manifest=dict(validators=validators),
                check_process=lambda row: True, processes=lambda: records)
            lab = types.SimpleNamespace(LabError=ValueError, request=request)
            metrics = nsr.Metrics(lab, run, None, root / "metrics.jsonl")
            self.assertTrue(metrics.capture("final")["complete"])
            unavailable.append(True)
            result = dict(status="PASS", endpoints_complete=True, failure_code=None)
            nsr.close_metrics(metrics, result, native_stopped=False)
            terminal = metrics.endpoints[-1]
            self.assertEqual(terminal["phase"], "cleanup_boundary")
            self.assertFalse(terminal["complete"])
            self.assertEqual(len(terminal["nodes"]), 9)
            self.assertEqual(sum(bool(row["errors"]) for row in terminal["nodes"]), 1)
            self.assertEqual(result["status"], "FAIL")
            self.assertFalse(result["endpoints_complete"])
            self.assertEqual(result["metric_cleanup"], "INCOMPLETE")
            self.assertEqual(result["failure_code"], "GENERATION_ENDPOINT_CAPTURE_FAILED")
            self.assertEqual(result["resources"], dict(owned_resources=None, disk_resources=None))
            self.assertTrue(metrics.stopped.is_set())
            self.assertFalse(metrics.thread.is_alive())

    def test_capture_exception_always_stops_and_preserves_prior_failure_and_unknown_resources(self):
        for initial_status in ("PASS", "FAIL"):
            with self.subTest(initial_status=initial_status):
                resources = dict(owned_resources=None,
                    disk_resources=dict(complete=False, bytes=None,
                                        errors=["DISPOSABLE_UNKNOWN_OBSERVATION"]))
                result = dict(status=initial_status, endpoints_complete=True,
                              failure_code="EARLIER_DECLARED_FAILURE", resources=resources)
                previous = dict(complete=False, owned_resources=None,
                                disk_resources=resources["disk_resources"])
                metrics = types.SimpleNamespace(endpoints=[previous],
                    capture=mock.Mock(side_effect=OSError("disposable capture failure")),
                    stop=mock.Mock())
                nsr.close_metrics(metrics, result, native_stopped=False)
                metrics.capture.assert_called_once_with(
                    "failure_final" if initial_status == "FAIL" else "cleanup_boundary")
                metrics.stop.assert_called_once_with()
                self.assertEqual(result["status"], "FAIL")
                self.assertFalse(result["endpoints_complete"])
                self.assertEqual(result["metric_cleanup"], "INCOMPLETE")
                self.assertEqual(result["failure_code"], "EARLIER_DECLARED_FAILURE")
                self.assertEqual(result["resources"], resources)
                self.assertIs(result["resources"]["disk_resources"], previous["disk_resources"])
                self.assertIsNone(result["resources"]["disk_resources"]["bytes"])

    def test_stop_failure_is_terminal_after_complete_capture_and_retains_resource_unknowns(self):
        final_resources = dict(complete=False, aggregate_cpu_ticks=None,
                               errors=["DISPOSABLE_PROCESS_DISAPPEARED"])
        endpoint = dict(complete=True, owned_resources=final_resources, disk_resources=None)
        for initial_status in ("PASS", "FAIL"):
            with self.subTest(initial_status=initial_status):
                metrics = types.SimpleNamespace(endpoints=[endpoint],
                    capture=mock.Mock(return_value=endpoint),
                    stop=mock.Mock(side_effect=nsr.Refused("METRIC_CHILD_NOT_REAPED")))
                result = dict(status=initial_status, failure_code="EARLIER_ORACLE_FAILURE",
                              endpoints_complete=True)
                nsr.close_metrics(metrics, result, native_stopped=False)
                metrics.capture.assert_called_once_with(
                    "failure_final" if initial_status == "FAIL" else "cleanup_boundary")
                metrics.stop.assert_called_once_with()
                self.assertEqual(result["status"], "FAIL")
                self.assertFalse(result["endpoints_complete"])
                self.assertEqual(result["metric_cleanup"], "INCOMPLETE")
                self.assertEqual(result["failure_code"], "EARLIER_ORACLE_FAILURE")
                self.assertIs(result["resources"]["owned_resources"], final_resources)
                self.assertIsNone(result["resources"]["owned_resources"]["aggregate_cpu_ticks"])
                self.assertIsNone(result["resources"]["disk_resources"])

    def test_complete_cleanup_does_not_promote_prior_failed_endpoint_or_overwrite_cause(self):
        endpoint = dict(complete=True, owned_resources=None, disk_resources=None)
        metrics = types.SimpleNamespace(endpoints=[endpoint],
            capture=mock.Mock(return_value=endpoint), stop=mock.Mock())
        result = dict(status="FAIL", endpoints_complete=False,
                      failure_code="EARLIER_ENDPOINT_INCOMPLETE")
        nsr.close_metrics(metrics, result, native_stopped=False)
        self.assertEqual(result["status"], "FAIL")
        self.assertFalse(result["endpoints_complete"])
        self.assertEqual(result["failure_code"], "EARLIER_ENDPOINT_INCOMPLETE")
        metrics.capture.assert_called_once_with("failure_final")
        metrics.stop.assert_called_once_with()

    def test_already_stopped_native_never_recaptures_http_but_stops_sampler(self):
        endpoint = dict(complete=True, owned_resources=None,
                        disk_resources=dict(complete=False, total_bytes=None))
        metrics = types.SimpleNamespace(endpoints=[endpoint],
            capture=mock.Mock(side_effect=AssertionError("stopped native recaptured")),
            stop=mock.Mock())
        result = dict(status="FAIL", endpoints_complete=False,
                      failure_code="EARLIER_NATIVE_FAILURE")
        nsr.close_metrics(metrics, result, native_stopped=True)
        metrics.capture.assert_not_called()
        metrics.stop.assert_called_once_with()
        self.assertEqual(result["status"], "FAIL")
        self.assertFalse(result["endpoints_complete"])
        self.assertEqual(result["failure_code"], "EARLIER_NATIVE_FAILURE")
        self.assertEqual(result["resources"]["disk_resources"], endpoint["disk_resources"])
        self.assertIsNone(result["resources"]["disk_resources"]["total_bytes"])


class Authority(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.path = self.root / "attempts.json"
        nsr.write(self.path, dict(schema="cec-nsr-attempt-ledger-v1", goal_id="CEC-NSR-v1.0",
            maximum_initializer_attempts=64, historical_ledgers_reset=False,
            allocation=dict(nsr.ALLOCATIONS), attempts=[]))
        self.ledger = nsr.Ledger(self.path)

    def tearDown(self):
        self.temporary.cleanup()

    def test_discovery_ninth_initializer_refused_under_lock_across_repair_bucket(self):
        declared=plan(stage="discovery",population="E2E",count=4,offered_interval_ms=4)
        for index in range(1,8):
            identity=self.ledger.start(declared,{},self.root/f"discovery-{index}")
            self.ledger.finish(identity,dict(status="FAIL",failure_code="HARNESS_INTERRUPTED") if index==1 else dict(status="PASS"))
        replacement=dict(declared,replacement_for="NSR-01",repair_reason="DIAGNOSED_HANDOFF_FIXED")
        identity=self.ledger.start(replacement,{},self.root/"discovery-8")
        self.ledger.finish(identity,dict(status="FAIL",failure_code="DIFFERENT_HARNESS_FAILURE"))
        before=self.path.read_bytes();rows=nsr.read(self.path)["attempts"]
        self.assertEqual(rows[-1]["allocation_bucket"],"repair")
        self.assertEqual(len(nsr.discovery_attempt_lineage(rows)),8)
        ninth=dict(declared,replacement_for=identity,repair_reason="DIAGNOSED_SECOND_HANDOFF_FIXED")
        with self.assertRaisesRegex(nsr.Refused,"DISCOVERY_ACTUAL_INITIALIZER_CEILING"):
            self.ledger.start(ninth,{},self.root/"discovery-9")
        self.assertEqual(self.path.read_bytes(),before)
        self.assertEqual(len(nsr.read(self.path)["attempts"]),8)

    def test_read_only_planning_and_each_failed_initializer_denominator(self):
        nsr.network_plan(plan())
        self.assertEqual(nsr.read(self.path)["attempts"], [])
        attempt = self.ledger.start(plan(), {"plan_sha256":"a"*64}, self.root / "run1")
        self.ledger.finish(attempt, dict(status="FAIL", failure_code="GENESIS_DEADLINE"))
        self.assertEqual(len(nsr.read(self.path)["attempts"]), 1)
        with self.assertRaises(nsr.Refused):
            self.ledger.finish(attempt, dict(status="PASS"))
        with self.assertRaises(nsr.Refused):
            self.ledger.start(plan(), {}, self.root / "run1")

    def test_repeat_failure_needs_prospective_diagnosis_and_repair_allocation(self):
        for index in (1, 2):
            attempt = self.ledger.start(plan(), {}, self.root / f"run{index}")
            self.ledger.finish(attempt, dict(status="FAIL", failure_code="GENESIS_DEADLINE"))
        with self.assertRaises(nsr.Refused):
            self.ledger.start(plan(), {}, self.root / "run3")
        repaired = plan(replacement_for="NSR-02", repair_reason="MEASURED_GENESIS_DEADLINE_CORRECTED")
        self.ledger.start(repaired, {}, self.root / "run3")
        last = nsr.read(self.path)["attempts"][-1]
        self.assertEqual(last["allocation_bucket"], "repair")
        self.assertEqual(last["replacement_for"], "NSR-02")

    def retained_capacity_failure_pair(self):
        # Use the maintained temporary Ledger to retain the same NSR08/09
        # capacity seam, including all seven earlier consumed slots.
        for index in range(1, 8):
            declared = plan(stage="pilot" if index <= 4 else "repair")
            nsr.validate_plan(declared)
            attempt = self.ledger.start(declared, {}, self.root / f"retained{index}")
            self.ledger.finish(attempt, dict(status="PASS"))
        capacity = plan(stage="capacity", population="PP", count=1000,
                        arrival_interval_ms=250, offered_interval_ms=250000)
        nsr.validate_plan(capacity)
        for index in (8, 9):
            attempt = self.ledger.start(capacity, {}, self.root / f"retained{index}")
            self.ledger.finish(attempt, dict(status="FAIL", failure_code="BATCH_GENUINE_OBSERVATIONS_INCOMPLETE"))
        return capacity, nsr.read(self.path)["attempts"]

    def test_unrelated_reliability_after_capacity_failures_retains_history_and_buckets(self):
        _, retained = self.retained_capacity_failure_pair()
        reliability = plan(stage="reliability", population="E2E", count=4,
                           arrival_interval_ms=1000, offered_interval_ms=4000, faults=["N02"])
        nsr.validate_plan(reliability)
        attempt = self.ledger.start(reliability, {}, self.root / "collector-baseline")
        value = nsr.read(self.path)
        self.assertEqual(attempt, "NSR-10")
        self.assertEqual(value["attempts"][:-1], retained)
        self.assertEqual(value["maximum_initializer_attempts"], 64)
        self.assertFalse(value["historical_ledgers_reset"])
        self.assertEqual(value["allocation"], nsr.ALLOCATIONS)
        self.assertEqual(value["attempts"][-1]["allocation_bucket"], "baseline_reliability")
        counts = {bucket:sum(row["allocation_bucket"] == bucket for row in value["attempts"])
                  for bucket in nsr.ALLOCATIONS}
        self.assertEqual(counts, dict(baseline_reliability=5, capacity_spendability=2,
                                     discovery=0, formal=0, repair=3))

    def test_same_capacity_failures_still_require_diagnosed_repair_replacement(self):
        capacity, retained = self.retained_capacity_failure_pair()
        with self.assertRaisesRegex(nsr.Refused, "REPEATED_SEAM_REQUIRES_DIAGNOSIS"):
            self.ledger.start(capacity, {}, self.root / "capacity-next")
        self.assertEqual(nsr.read(self.path)["attempts"], retained)
        diagnosed = dict(capacity, replacement_for="NSR-09", repair_reason="MEASURED_COMPLETION_BOUND_REVISED")
        nsr.validate_plan(diagnosed)
        self.assertEqual(self.ledger.start(diagnosed, {}, self.root / "capacity-next"), "NSR-10")
        rows = nsr.read(self.path)["attempts"]
        self.assertEqual(rows[:-1], retained)
        self.assertEqual(rows[-1]["stage"], "capacity")
        self.assertEqual(rows[-1]["allocation_bucket"], "repair")
        self.assertEqual(rows[-1]["replacement_for"], "NSR-09")
        self.assertEqual(rows[-1]["repair_reason"], diagnosed["repair_reason"])

    def test_interleaved_component_pass_cannot_reopen_failed_capacity_seam(self):
        capacity, retained = self.retained_capacity_failure_pair()
        component = plan(stage="reliability", population="E2E", count=4,
                         arrival_interval_ms=1000, offered_interval_ms=4000, faults=["N02"])
        nsr.validate_plan(component)
        actual = self.ledger.start(component, {}, self.root / "component-pass")
        self.ledger.finish(actual, dict(status="PASS"))
        before = nsr.read(self.path)["attempts"]
        self.assertEqual(before[:-1], retained)
        self.assertEqual(before[-1]["allocation_bucket"], "baseline_reliability")
        with self.assertRaisesRegex(nsr.Refused, "REPEATED_SEAM_REQUIRES_DIAGNOSIS"):
            self.ledger.start(capacity, {}, self.root / "capacity-after-component")
        self.assertEqual(nsr.read(self.path)["attempts"], before)
        diagnosed = dict(capacity, replacement_for="NSR-09", repair_reason="MEASURED_COMPLETION_BOUND_REVISED")
        self.assertEqual(self.ledger.start(diagnosed, {}, self.root / "capacity-after-component"), "NSR-11")
        rows = nsr.read(self.path)["attempts"]
        self.assertEqual(rows[:-1], before)
        self.assertEqual(rows[-1]["allocation_bucket"], "repair")
        self.assertEqual(rows[-1]["replacement_for"], "NSR-09")

    def formal_failure_pair(self):
        declared = plan(stage="formal", population="E2E", count=100,
                        offered_interval_ms=100, cell="F1", repetition=1)
        nsr.validate_plan(declared)
        for index in (1, 2):
            attempt = self.ledger.start(declared, {}, self.root / f"formal{index}")
            self.ledger.finish(attempt, dict(status="FAIL", failure_code="ORDINARY_PAYMENTS_INCOMPLETE"))
        return declared, nsr.read(self.path)["attempts"]

    def test_same_formal_cell_still_requires_diagnosed_replacement(self):
        declared, retained = self.formal_failure_pair()
        with self.assertRaisesRegex(nsr.Refused, "REPEATED_SEAM_REQUIRES_DIAGNOSIS"):
            self.ledger.start(dict(declared, repetition=2), {}, self.root / "formal-next")
        self.assertEqual(nsr.read(self.path)["attempts"], retained)
        diagnosed = dict(declared, replacement_for="NSR-02", repair_reason="MEASURED_SETUP_DEADLINE_REVISED")
        self.assertEqual(self.ledger.start(diagnosed, {}, self.root / "formal-next"), "NSR-03")
        self.assertEqual(nsr.read(self.path)["attempts"][-1]["allocation_bucket"], "repair")

    def test_unrelated_formal_cell_uses_formal_allocation_and_preserves_failed_pair(self):
        _, retained = self.formal_failure_pair()
        different = plan(stage="formal", population="PP", count=1000,
                         offered_interval_ms=1000, cell="F2", repetition=1)
        nsr.validate_plan(different)
        self.assertEqual(self.ledger.start(different, {}, self.root / "different-cell"), "NSR-03")
        rows = nsr.read(self.path)["attempts"]
        self.assertEqual(rows[:-1], retained)
        self.assertEqual(rows[-1]["allocation_bucket"], "formal")
        self.assertIsNone(rows[-1]["replacement_for"])

    def test_allocation_and_global_budget_do_not_reset(self):
        value = nsr.read(self.path)
        value["allocation"]["baseline_reliability"] = 1
        nsr.write(self.path, value, replace=True)
        self.ledger.start(plan(), {}, self.root / "run1")
        with self.assertRaises(nsr.Refused):
            self.ledger.start(plan(), {}, self.root / "run2")
        value = nsr.read(self.path)
        value["attempts"] = [dict(attempt_id=f"NSR-{i:02}", run_directory=f"old-{i}",
                                  status="PASS") for i in range(1, 65)]
        nsr.write(self.path, value, replace=True)
        with self.assertRaises(nsr.Refused):
            self.ledger.start(plan(), {}, self.root / "run65")


class Lifecycle(unittest.TestCase):
    def test_pressure_gate_requires_actual_both_write_event_and_live_driver(self):
        session = mock.Mock(event=threading.Event(), error=None)
        with self.assertRaises(nsr.Refused):
            nsr.gate_pressure(session, lambda:False, seconds=1)
        session.event.set()
        nsr.gate_pressure(session, lambda:True, seconds=1)
        session.error = RuntimeError("private helper error")
        with self.assertRaises(nsr.Refused):
            nsr.gate_pressure(session, lambda:True, seconds=1)
        with self.assertRaises(nsr.Refused):
            nsr.gate_pressure(session, lambda:True, seconds=301)

    def test_dispatch_clock_uses_full_observed_bridge_bracket(self):
        trace = dict(schema="cec-concurrent-load-trace-v5", clock_bridge=dict(
            clock_name="CLOCK_MONOTONIC", boot_id="test-boot", time_namespace_inode=5,
            monotonic_before_ns=1000, monotonic_after_ns=1020,
            rust_relative_marker_ns=100, bracket_width_ns=20),
            actions=[dict(http={"0":dict(attempt=0,started_ns=200),
                                "1":dict(attempt=1,started_ns=250)})])
        self.assertEqual(nsr.dispatch_clock_brackets(trace,boot_id="test-boot",time_namespace_inode=5),
                         [dict(lower_ns=1100,upper_ns=1120),dict(lower_ns=1150,upper_ns=1170)])
        for changes in (dict(boot_id="other"),dict(time_namespace_inode=6),
                        dict(bracket_width_ns=0),dict(monotonic_before_ns=99)):
            candidate = {**trace, "clock_bridge":{**trace["clock_bridge"],**changes}}
            with self.assertRaises(nsr.Refused):
                nsr.dispatch_clock_brackets(candidate,boot_id="test-boot",time_namespace_inode=5)
        with self.assertRaises(nsr.Refused):
            nsr.dispatch_clock_brackets({**trace,"actions":[]},boot_id="test-boot",time_namespace_inode=5)

    def test_durable_floor_never_defaults_unknown_or_incomplete_to_zero(self):
        run = mock.Mock(manifest=dict(validators=[dict(operator_id=f"n{i}") for i in range(9)]))
        endpoint = dict(complete=True,nodes=[dict(operator_index=i,generation=dict(pid=i+1),
            errors=[],health=dict(durable_sequence=i+1)) for i in range(9)])
        self.assertEqual(nsr.durable_floors(run,endpoint),{f"n{i}":i+1 for i in range(9)})
        for value in (None,0,True,-1,2**64):
            candidate=json.loads(json.dumps(endpoint));candidate["nodes"][3]["health"]["durable_sequence"]=value
            with self.assertRaises(nsr.Refused):
                nsr.durable_floors(run,candidate)
        with self.assertRaises(nsr.Refused):
            nsr.require_endpoint(dict(complete=False))

    def test_terminal_missing_history_probe_follows_privacy_and_unchanged_checks(self):
        import inspect
        source = inspect.getsource(nsr.worker)
        self.assertLess(source.index('commands.run("privacy-scan"'), source.index("missing_native_history_refusal("))
        self.assertLess(source.index("exporter.verify_unchanged("), source.index("missing_native_history_refusal("))
        self.assertLess(source.index("pressure.close()"), source.index('write(evidence/"auxiliary-commands.json"'))

    def test_failed_spawn_record_reaps_real_owned_child(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            commands = nsr.Commands(root / "commands", root)
            original = nsr.subprocess.Popen
            children = []
            def spawn(*args, **kwargs):
                child = original(*args, **kwargs)
                children.append(child)
                return child
            with mock.patch.object(nsr.subprocess, "Popen", side_effect=spawn), \
                 mock.patch.object(nsr, "write", side_effect=OSError("injected record persistence failure")):
                with self.assertRaises(OSError):
                    commands.launch("record-failure", ["/bin/sleep", "30"])
            self.assertEqual(len(children), 1)
            self.assertIsNotNone(children[0].returncode)
            self.assertEqual(commands.active, [])

    def test_lost_ownership_never_sends_metrics_authentication(self):
        lab = mock.Mock()
        run = mock.Mock()
        run.check_process.return_value = False
        metric = nsr.Metrics(lab, run, mock.Mock(), Path("/unused/private-metrics.jsonl"))
        observation = metric.one(0, {"operator_id":"synthetic", "api_address":"127.0.0.1:9"}, [])
        self.assertIsNone(observation["generation"])
        self.assertEqual(observation["errors"], ["OWNED_ROLE_CENSUS", "OWNED_ROLE_CENSUS"])
        lab.request.assert_not_called()


if __name__ == "__main__":
    unittest.main()
