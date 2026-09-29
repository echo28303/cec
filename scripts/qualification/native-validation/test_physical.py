"""Synthetic regressions for the read-only native physical teardown audit."""
from __future__ import annotations

import hashlib
import importlib.util
import io
import json
from pathlib import Path
import shutil
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
PHYS_SPEC = importlib.util.spec_from_file_location("native_validation_physical", HERE / "physical.py")
P = importlib.util.module_from_spec(PHYS_SPEC)
PHYS_SPEC.loader.exec_module(P)
SMOKE_SPEC = importlib.util.spec_from_file_location("native_validation_smokes_for_physical", HERE / "smokes.py")
S = importlib.util.module_from_spec(SMOKE_SPEC)
SMOKE_SPEC.loader.exec_module(S)

BOOT = "12345678-1234-1234-1234-123456789abc"
RUN_ID = "a" * 32
MANIFEST = "b" * 64
COMMIT = "c" * 40
SOURCE_TREE = "d" * 64
SOURCE_MAP = "e" * 64
ZERO_SWAP = {
    "current_bytes": 0,
    "events": {"fail": 0, "high": 0, "max": 0},
    "max_bytes": 0,
    "peak_bytes": 0,
}


def digest(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def write_json(path: Path, value: dict, *, pretty: bool = False) -> bytes:
    path.parent.mkdir(parents=True, exist_ok=True)
    if pretty:
        raw = json.dumps(value, sort_keys=True, indent=2).encode()
    else:
        raw = (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode()
    path.write_bytes(raw)
    return raw


def sample(case: str = "W07") -> dict:
    count = 10 if case == "W07" else 8
    census, launches, terminals, daemons = [], [], [], []
    for index in range(count):
        label = "w07-barrier-peer" if case == "W07" and index == 0 else f"native-{index:02}"
        identity = {"pid": 40000 + index, "start_ticks": 9000 + index,
            "boot_id": BOOT, "label": label}
        argv = ["native-child", label]
        census.append({**identity, "identity_absent": True, "exit_code": 0})
        launches.append({**identity, "argv": argv})
        terminals.append({**identity, "argv": argv, "reaped": True,
            "identity_absent": True, "exit_code": 0})
        daemons.append({**identity, "terminal": "OWNED_CHILD_REAPED", "exit_code": 0})
    driver = {**census[0], "role": "driver", "terminal": "WAIT4_REAPED",
        "rusage": {"user_us": 1, "system_us": 1}, "exit_code": 0,
        "io_at_exit_unavailable_reason": "TERMINAL_PROC_IO_PERMISSION_DENIED"}
    lifecycle = {"complete": True, "reason_codes": [], "adopted_children": [],
        "remaining_direct_children": [], "direct_children": [driver],
        "coverage": {"known_child_wait4_census_complete": True,
            "terminal_branch_proc_io_complete": False}}
    namespace = {"identities": census, "identities_absent": count,
        "only_outer_and_wrapper_ancestors_live": True,
        "identity_census_scope": "all owned children"}
    cleanup = [{**row, "reaped": True, "identity_absent": True} for row in terminals[:2]]
    forwarders = {name: {"status": "STOPPED", "error": None,
        "all_owned_sockets_closed": True} for name in ("client", "v000", "v001", "v002", "v003")}
    resource = {"unit": "cec-bench-concurrent-test.service",
        "relative_path": "/user.slice/user-1000.slice/cec-bench-concurrent-test.service",
        "swap": ZERO_SWAP}
    services = [{"unit": f"cec-service-{i}.service", "readback_exit": 0,
        "LoadState": "not-found", "ActiveState": "inactive", "MainPID": "0",
        "ControlGroup": ""} for i in range(3)]
    return {"case": case, "run_boot": BOOT, "current_boot": BOOT,
        "namespace": {**namespace, "namespace_fds_closed": True, "namespace_lease_released": True},
        "launch_rows": launches, "terminal_rows": terminals,
        "lifecycle": lifecycle, "daemons": daemons, "cleanup": cleanup,
        "forwarders": forwarders, "stopped": {"status": "STOPPED", "history_preserved": True},
        "w07_cleanup": ({"status": "COMPLETE", "errors": [], "retained_handles": 5,
            "terminal_handles": 5, "history_complete": True,
            "original_observations_preserved": True} if case == "W07" else None),
        "w08_gate_closeout": True if case == "W08" else None,
        "resource_before": resource, "swap_after": ZERO_SWAP, "services": services,
        "cgroup_absent": True, "read_start": lambda _pid: None}


def eval_sample(case: str = "W07", **changes) -> dict:
    values = sample(case)
    values.update(changes)
    return P.evaluate_records(**values)


def native_result(case: str, base: dict) -> dict:
    native = {
        "schema": "cec-concurrent-supervisor-v1", "case": case,
        "status": "PASS", "run_id": RUN_ID, "manifest_sha256": MANIFEST,
        "lifecycle_task_io": base["lifecycle"], "namespace_census": base["namespace"],
        "namespace_cleanup": base["cleanup"], "owned_network_children": base["daemons"],
        "namespace_fds_closed": True, "namespace_lease_released": True,
        "forwarders": base["forwarders"], "stopped": {"status": "STOPPED", "history_preserved": True},
        "w07_cleanup": base["w07_cleanup"], "cleanup_failure_codes": [],
        "resource_contract_before": {**base["resource_before"], "swap": ZERO_SWAP},
        "swap_after": ZERO_SWAP, "cgroup_io_mode": "unavailable",
        "verified_replay": {"status": "PASS", "validators": 4, "height": 2,
            "verified": {"status": "VERIFIED_SIGNED_FULL_REPLAY"}},
    }
    if case == "W08":
        native["w08_node_closeout"] = {"schema": "cec-w08-node-closeout-observation-v1",
            "gate_context_sha256": None, "node_return": None, "events": [],
            "process_closure_authority": "OWNED_PID_WAIT4_CENSUS"}
    return native


class PhysicalEvaluationTests(unittest.TestCase):
    def test_duplicate_or_nonfinite_json_is_rejected(self):
        for raw in (b'{"unit":"a","unit":"b"}', b'{"value":NaN}'):
            with self.subTest(raw=raw), self.assertRaises(P.AuditFailure):
                P.parse_object(raw, "TEST_JSON_INVALID")

    def test_valid_w07_and_w08_contracts_ignore_terminal_proc_io_unknown(self):
        for case in ("W07", "W08"):
            with self.subTest(case=case):
                report = eval_sample(case)
                self.assertEqual(report["status"], "PASS")
                self.assertFalse(report["terminal_process_io_complete"])
                self.assertEqual(report["terminal_process_io_unavailable_reasons"],
                    ["TERMINAL_PROC_IO_PERMISSION_DENIED"])

    def test_missing_and_duplicate_process_identities_fail_closed(self):
        values = sample("W07")
        values["terminal_rows"] = values["terminal_rows"][:-1]
        missing = P.evaluate_records(**values)
        self.assertFalse(missing["checks"]["full_launch_terminal_census_join"])
        self.assertEqual(missing["status"], "FAIL_OR_INCOMPLETE")

        values = sample("W07")
        values["launch_rows"] = values["launch_rows"] + [values["launch_rows"][0]]
        duplicate = P.evaluate_records(**values)
        self.assertFalse(duplicate["checks"]["full_launch_terminal_census_join"])
        self.assertFalse(duplicate["checks"]["current_identities_absent"])

    def test_unknown_current_identity_and_resource_readbacks_fail_closed(self):
        values = sample("W07")
        values["read_start"] = lambda _pid: (_ for _ in ()).throw(
            P.AuditFailure("CURRENT_PROCESS_IDENTITY_UNKNOWN"))
        unknown_process = P.evaluate_records(**values)
        self.assertFalse(unknown_process["checks"]["current_identities_absent"])
        self.assertIn("CURRENT_PROCESS_IDENTITY_UNKNOWN", unknown_process["failure_codes"])

        values = sample("W07")
        values["services"] = [None, *values["services"][1:]]
        values["cgroup_absent"] = False
        values["swap_after"] = None
        unknown_resources = P.evaluate_records(**values)
        for key in ("all_three_services_closed", "exact_cgroup_absent", "zero_swap_before_after"):
            self.assertFalse(unknown_resources["checks"][key])

    def test_w08_cancel_readback_accepts_producer_pretty_json_and_binds_gate_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            run = Path(tmp)
            gate = run / "w08-node-gate/v000"
            context = {"schema": "cec-w08-node-gate-context-v1", "run_id": RUN_ID}
            context_raw = write_json(gate / "context.json", context)
            context_hash = digest(context_raw)
            cancel = {"schema": "cec-w08-node-cancel-all-v1",
                "context_sha256": context_hash, "reason": "driver_cleanup"}
            write_json(gate / "cancel-all.json", cancel, pretty=True)
            closed = {"schema": "cec-w08-node-closed-v1", "context_sha256": context_hash,
                "closed_mono_ns": 44, "runtime_code": "UNAVAILABLE",
                "cleanup_scope": "RUNTIME_RETURNED_EXTERNAL_CENSUS_REQUIRED",
                "primary_error": None}
            closed_raw = write_json(gate / "closed.json", closed)
            closeout = {"schema": "cec-w08-node-closeout-observation-v1",
                "gate_context_sha256": context_hash,
                "node_return": {"path": "w08-node-gate/v000/closed.json",
                    "sha256": digest(closed_raw), "observation": closed},
                "events": [], "process_closure_authority": "OWNED_PID_WAIT4_CENSUS"}
            result = {"w08_node_closeout": closeout}

            def read_file(path):
                try:
                    raw = path.read_bytes()
                except OSError as error:
                    raise P.AuditFailure("W08_GATE_EVIDENCE_INVALID") from error
                return json.loads(raw), digest(raw)

            self.assertTrue(P._w08_gate_check(result, run, read_file, []))
            gate.joinpath("cancel-all.json").unlink()
            self.assertFalse(P._w08_gate_check(result, run, read_file, []))


class PhysicalProducerConsumerIntegration(unittest.TestCase):
    def test_load_write_and_smoke_consumer_join_w07_physical_report(self):
        run_name = "nv-w07-c99-a01-20260929"
        base = sample("W07")
        native = native_result("W07", base)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            checkout, support = root / "cec", root / "support"
            local = checkout / ".local"
            run = local / "runs" / run_name
            evidence = run / "evidence" / f"concurrent-{run_name}"
            namespace_dir = run / "evidence" / f"ironwood-concurrent-namespace-{run_name}"
            raw_logs = local / "rawlogs" / run_name
            runner_dir = support / "evidence" / run_name
            for path in (local / "runs", run, run / "evidence", evidence, namespace_dir, raw_logs, runner_dir):
                path.mkdir(parents=True, exist_ok=True)
            readback_source = checkout / "scripts/qualification/native-validation/physical.py"
            readback_source.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(P.__file__, readback_source)
            units = ["cec-init-test.service", "cec-prep-test.service",
                "cec-bench-concurrent-test.service"]
            write_json(runner_dir / "initializer-command.log", {
                "schema": "cec-zero-swap-command-v1", "unit": units[0]})
            with (runner_dir / "initializer-command.log").open("ab") as stream:
                stream.write((json.dumps({"schema": "cec-zero-swap-command-v1",
                    "unit": units[1]}) + "\n").encode())
            write_json(raw_logs / "preparation.raw.log", {
                "schema": "cec-zero-swap-command-v1", "unit": units[2]})

            launch_rows = base["launch_rows"]
            terminal_rows = base["terminal_rows"]
            for index, row in enumerate(launch_rows):
                write_json(namespace_dir / f"process-{index:04}.json", row)
            for index, row in enumerate(terminal_rows):
                write_json(namespace_dir / f"terminal-{index:04}.json", row)

            driver = dict(base["lifecycle"]["direct_children"][0])
            result = {**native, "namespace_census": {**base["namespace"],
                    "namespace_fds_closed": None, "namespace_lease_released": None},
                "namespace_fds_closed": True, "namespace_lease_released": True,
                "w07_cleanup": base["w07_cleanup"], "forwarders": base["forwarders"],
                "stopped": {"status": "STOPPED", "history_preserved": True},
                "resource_contract_before": {**base["resource_before"], "swap": ZERO_SWAP},
                "swap_after": ZERO_SWAP, "status": "PASS", "failure_code": None,
                "cleanup_failure_codes": []}
            result_path = evidence / "result.json"
            result_raw = write_json(result_path, result)
            write_json(evidence / "process.json", {"state": "TERMINAL", "boot_id": BOOT,
                "pid": driver["pid"], "start_ticks": driver["start_ticks"]})

            runner = {"schema": "cec-current-source-native-smoke-result-v1",
                "case": "W07", "run_name": run_name, "run_id": RUN_ID,
                "manifest_sha256": MANIFEST,
                "source": {"commit": COMMIT},
                "functional": {"native_result": {"path": str(result_path), "sha256": digest(result_raw)}},
                "raw_logs_local": str(raw_logs)}
            runner_path = runner_dir / "RESULT.json"
            runner_raw = write_json(runner_path, runner)
            cgroup_root = root / "cgroup"
            (cgroup_root / "user.slice/user-1000.slice").mkdir(parents=True)
            service_probe = lambda unit: {"unit": unit, "readback_exit": 0,
                "LoadState": "not-found", "ActiveState": "inactive", "MainPID": "0",
                "ControlGroup": ""}
            with patch.object(P, "__file__", str(readback_source)):
                record = P._load_run(checkout, support, run_name, lambda _pid: None,
                    BOOT, service_probe, cgroup_root)
            self.assertEqual(record["status"], "PASS")
            self.assertEqual(record["schema"], "cec-native-validation-physical-cleanup-v1")
            self.assertEqual(record["runner_result"], {"path": str(runner_path), "sha256": digest(runner_raw)})
            self.assertEqual(record["native_result"], {"path": str(result_path), "sha256": digest(result_raw)})

            output = local / "physical-cleanup.json"
            P.write_output(output, checkout, support, record)
            self.assertEqual(output.stat().st_mode & 0o777, 0o400)
            with self.assertRaises(P.AuditFailure):
                P.write_output(output, checkout, support, record)
            cli_output = local / "physical-cleanup-cli.json"
            stdout = io.StringIO()
            with patch.object(P, "current_boot_id", return_value=BOOT), \
                 patch.object(P, "_load_run", return_value=record), \
                 redirect_stdout(stdout):
                self.assertEqual(P.main(["--checkout", str(checkout), "--support", str(support),
                    "--run-name", run_name, "--output", str(cli_output)]), 0)
            self.assertEqual(json.loads(stdout.getvalue())["status"], "PASS")
            self.assertEqual(cli_output.stat().st_mode & 0o777, 0o400)

            # Drive the real W07 smoke closeout consumer with this producer report.
            source_route = {"path": str(root / "route.json"), "sha256": "f" * 64}
            route = {"source_commit": COMMIT, "source_tree": SOURCE_TREE,
                "source_map_sha256": SOURCE_MAP,
                "source_sha256": {"scripts/qualification/native-validation/physical.py":
                    digest(readback_source.read_bytes())}}
            publication_path, driver_path = root / "publication.json", root / "driver.json"
            network_path, runtime_path = root / "network.json", root / "runtime.json"
            privacy_path = root / "privacy.json"
            publication_ref = {"path": str(publication_path), "sha256": "1" * 64}
            driver_ref = {"path": str(driver_path), "sha256": "2" * 64}
            network_ref = {"path": str(network_path), "sha256": "3" * 64}
            runtime_ref = {"path": str(runtime_path), "sha256": "4" * 64}
            collection_ref = {"path": str(result_path), "sha256": digest(result_raw)}
            functional_ref = {"path": str(runner_path), "sha256": digest(runner_raw)}
            privacy_ref = {"path": str(privacy_path), "sha256": "5" * 64}
            physical_ref = {"path": str(output), "sha256": digest(output.read_bytes())}
            descriptors = {"publication": publication_ref, "driver": driver_ref,
                "network": network_ref, "runtime": runtime_ref}
            recalculated = {"functional_status": "PASS_NATIVE_PRE_EXPORT",
                "native_result": collection_ref}
            functional = {"schema": "cec-current-source-native-smoke-result-v1", "case": "W07",
                "stage_status": {"initializer": "PASS", "preparation": "PASS", "native": "PASS"},
                "functional_status": "PASS_NATIVE_PRE_EXPORT", "collection_status": "PASS",
                "source": {"commit": COMMIT, "tree": SOURCE_TREE,
                    "source_map_sha256": SOURCE_MAP, "operational_map_sha256": SOURCE_MAP,
                    "route": source_route}, "run_id": RUN_ID, "run_name": run_name,
                "private_run": str(run), "manifest_sha256": MANIFEST, "descriptors": descriptors,
                "functional": recalculated}
            native_for_consumer = {**result, "schema": "cec-concurrent-supervisor-v1",
                "lifecycle_task_io": {**base["lifecycle"], "complete": True},
                "verified_replay": {"status": "PASS", "validators": 4, "height": 2,
                    "verified": {"status": "VERIFIED_SIGNED_FULL_REPLAY"}}}
            functional["functional"]["native_result"] = collection_ref
            export = {"schema": "cec-native-validation-wallet-privacy-export-v1", "status": "PASS",
                "run_id": RUN_ID, "run_manifest_sha256": MANIFEST, "mode": "cec",
                "source_commit": COMMIT, "source_tree": SOURCE_TREE, "source_map_sha256": SOURCE_MAP,
                "route_sha256": source_route["sha256"], "driver_freeze_sha256": driver_ref["sha256"],
                "network_freeze_sha256": network_ref["sha256"], "wallet_histories_unchanged": True,
                "private_values_exported": False,
                "nonwallet_scan": {"status": "PASS", "private_key_scan": "PASS",
                    "wallet_derived_scan_at_combine": "NOT_RUN_FOR_THIS_EXPORT"},
                "signed_replay": {"status": "PASS", "validators": 4,
                    "verification": "VERIFIED_SIGNED_FULL_REPLAY", "height": 2},
                "wallet_derived_scan": {"status": "PASS", "required_group_sizes": [14],
                    "groups": [{"group": "all", "wallet_count": 14, "status": "PASS",
                        "exit_code": 0, "timed_out_or_interrupted": False,
                        "output_limit_exceeded": False,
                        "scanner_result": {"wallet_histories_unchanged": True}}]}}
            stopped = {"schema": "cec-concurrent-closeout-v1", "status": "PASS",
                "supervisor_result_status": "PASS", "run_id": RUN_ID,
                "result_sha256": digest(result_raw), "lifecycle_accounting_complete": True,
                "resource_accounting_disposition": "MATCHING_LIFECYCLE_ACCOUNTING",
                "cgroup_io_mode": "unavailable"}
            publication = {"descriptors": {"concurrent-driver-freeze.json": driver_ref,
                "network-build-freeze.json": network_ref, "runtime-build-freeze.json": runtime_ref}}
            network_descriptor = {"fixture": "synthetic-public-descriptor"}
            closeout = {"schema": "cec-native-validation-smoke-closeout-v1", "case": "W07",
                "state": "PASS", "source_commit": COMMIT, "source_tree": SOURCE_TREE,
                "route": source_route, "publication": publication_ref, "run_id": RUN_ID,
                "run_name": run_name, "evidence": {"functional": functional_ref,
                    "collection": collection_ref, "replay": collection_ref,
                    "export": privacy_ref, "physical_cleanup": physical_ref}}
            refs = closeout["evidence"]
            workload_path = root / "workload.json"
            read_map = {publication_path: publication, network_path: network_descriptor,
                workload_path: {"fixture": "synthetic-workload"},
                evidence / "closeout.json": stopped}
            manifest = {"run_id": RUN_ID}
            manifest_sha = MANIFEST
            with patch.multiple(S, R=checkout, ROUTE_SHA256=source_route["sha256"],
                    W07_WORKLOAD=workload_path,
                    check_initialized_run=lambda _context: (manifest, manifest_sha),
                    inspect_functional_evidence=lambda *_args: {},
                    combine_native_functional=lambda *_args: recalculated,
                    validate_w07_privacy_provenance=lambda *_args: None,
                    read_json=lambda path, *_args, **_kwargs: read_map[Path(path)]):
                S.validate_w07_closeout_evidence(closeout, route, publication_ref,
                    {"functional": functional, "collection": native_for_consumer,
                     "export": export, "physical_cleanup": record})


if __name__ == "__main__":
    unittest.main()
