#!/usr/bin/env python3
"""One fresh LLWR B0 n4 manual-recovery episode, retaining original state.

The root records the prospective LLWR attempt before invoking this controller.
The existing v2 fixture and genuine protocol paths are reused without running
its historical seven-scenario campaign or spending its historical allowance.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import signal
import socket
import sys
import time
import importlib.machinery
import importlib.util

ROOT = Path(__file__).resolve().parents[1]


def load(path, name):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    loader.exec_module(module)
    return module


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime-build", required=True)
    parser.add_argument("--auxiliary-build", required=True)
    parser.add_argument("--run", required=True, type=Path)
    parser.add_argument("--attempt-ledger", required=True, type=Path)
    parser.add_argument("--attempt-id", required=True)
    parser.add_argument("--parent-netns")
    parser.add_argument("--preflight-only", action="store_true")
    args = parser.parse_args()
    os.umask(0o077)
    controller = load(ROOT / "scripts/cec-recovery-convergence.py", "llwr_b0_recovery")
    common = controller.C
    need = controller.need
    run_path = args.run.absolute()
    plan = ROOT / "crates/cec-lab/examples/recovery-convergence-n4-plan.json"
    need(run_path.is_relative_to(ROOT / ".local") and not run_path.exists(), "FRESH_LLWR_RUN_REQUIRED")
    controller.plan_preflight(json.loads(plan.read_bytes()), 4)
    store, runtime, auxiliary = controller.select_builds(args.runtime_build, args.auxiliary_build)
    common.private(run_path.parent, True)
    fixture = auxiliary["roles"]["recovery_convergence_fixture"]
    records = []
    preflight = common.command([str(store.verify(fixture["sha256"], fixture["bytes"])), "--preflight"],
                               run_path.parent, args.attempt_id + "-schema-" + ("preflight" if args.preflight_only else "launch"), 30, records)
    need(preflight.get("api_schema_checked") is True and preflight.get("generator_plan_schema_checked") is True
         and preflight.get("native_initialized") is False, "COMPILED_SCHEMA_PREFLIGHT")
    if args.preflight_only:
        return dict(status="NOT_RUN", schema_preflight="PASS", monetary_effects_planned=2,
                    native_initializations=0)
    ledger = common.document(args.attempt_ledger)
    rows = [row for row in ledger.get("attempts", []) if row.get("attempt_id") == args.attempt_id]
    need(ledger.get("goal") == "CEC-LLWR-v1.0" and len(rows) == 1
         and rows[0].get("kind") == "fresh_initialization"
         and rows[0].get("state_identity", {}).get("run_directory") == str(run_path)
         and rows[0].get("prospective_plan", {}).get("network_plan_sha256") == common.digest(plan),
         "PROSPECTIVE_LLWR_ATTEMPT_REQUIRED")
    need(rows[0].get("source_artifacts", {}).get("runtime_build") == args.runtime_build
         and rows[0].get("source_artifacts", {}).get("auxiliary_build") == args.auxiliary_build,
         "LLWR_ARTIFACT_BINDING")
    need(ledger.get("current_phase") == "G0" and rows[0].get("outcome") == "NOT_RUN"
         and rows[0].get("end") is None, "LLWR_ATTEMPT_ALREADY_STARTED")
    fresh = [row for row in ledger["attempts"] if row.get("kind") == "fresh_initialization"]
    retained = [row for row in ledger["attempts"] if row.get("kind") == "retained_continuation"]
    need(len(fresh) <= 12 and len(retained) <= 16
         and len(fresh) + len(retained) == len(ledger["attempts"]), "LLWR_NATIVE_BUDGET")
    need(isinstance(args.parent_netns, str) and len(args.parent_netns) <= 43
         and re.fullmatch(r"[0-9]+:[0-9]+", args.parent_netns), "ISOLATED_NAMESPACE_REQUIRED")
    common.namespace_setup(args.parent_netns)
    need({name for _index, name in socket.if_nameindex()} == {"lo"}, "LOOPBACK_ONLY_NAMESPACE_REQUIRED")
    need(common.ctypes.CDLL(None, use_errno=True).prctl(36, 1, 0, 0, 0) == 0, "CHILD_SUBREAPER")
    lab = common.module(ROOT / "scripts/cec-lab", "llwr_b0_recovery_lab")
    result = dict(schema="cec-llwr-b0-recovery-result-v1", status="RUNNING", arm="B0", cell="M6",
                  attempt_id=args.attempt_id, workflow="manual-existing-v2-driver",
                  planned=dict(ordinary_candidates=1, recovery_candidates=1, successor_payments=1,
                               monetary_effects=2, seal_scopes=1, resolve_outcomes=1),
                  runtime_build=args.runtime_build, auxiliary_build=args.auxiliary_build,
                  controller_sha256=common.digest(__file__), network_plan_sha256=common.digest(plan),
                  commands=records, stage_clocks=[], cleanup="PENDING")

    class MeasuredExperiment(controller.Experiment):
        def fixture(self, action, **fields):
            started = time.monotonic_ns()
            try:
                return super().fixture(action, **fields)
            finally:
                result["stage_clocks"].append(dict(stage="wallet_" + action,
                    start_monotonic_ns=started, end_monotonic_ns=time.monotonic_ns(),
                    scope="inclusive existing fixture invocation; component proof/scan spans unavailable"))

        def restart_engine(self, index):
            # The prior v2 failure showed that waiting for the first restarted
            # engine's readiness before starting its quorum peer can deadlock.
            # Start both retained surviving engines before either API wait.
            if index in (2, 3):
                with self.run.lock():
                    live = self.run.processes()
                    wanted = self.run.manifest["validators"][index]
                    current = self.run.latest(live, wanted["operator_id"], "engine")
                    if current is not None and self.run.check_process(current):
                        return
                    peers = {}
                    for peer in (2, 3):
                        row = self.run.manifest["validators"][peer]
                        node = self.run.latest(live, row["operator_id"], "node")
                        need(node is not None and self.run.check_process(node), "ORIGINAL_SURVIVOR_NODE_REQUIRED")
                        engine = self.run.latest(live, row["operator_id"], "engine")
                        if engine is None or not self.run.check_process(engine):
                            self.run.native_preflight(row)
                            engine = self.run.spawn(row, "engine", live)
                        peers[peer] = (node, engine)
                    self.run.save_processes(live)
                    for peer, (node, engine) in peers.items():
                        self.wait_rejoin_api(peer, node, engine)
                return
            return super().restart_engine(index)

    experiment = None
    run = None
    started = time.monotonic_ns()

    def interrupted(_number, _frame):
        raise controller.Refused("SUPERVISOR_INTERRUPTED")

    signal.signal(signal.SIGTERM, interrupted)
    signal.signal(signal.SIGINT, interrupted)
    try:
        # Charge before handing control to the maintained initializer. Its
        # earliest identity/state creation cannot precede this durable record.
        rows[0].update(outcome="INITIALIZER_INVOKED",
                       start_utc=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                       initializer_invoked_monotonic_ns=time.monotonic_ns())
        ledger["budget"]["fresh_initializations_consumed"] = sum(
            row.get("outcome") != "NOT_RUN" for row in fresh)
        lab.atomic_json(args.attempt_ledger, ledger)
        common.command([sys.executable, "-B", str(ROOT / "scripts/cec-lab"), "init",
            "--artifact-build", args.runtime_build, "--input", str(plan), "--run", str(run_path),
            "--native-peer-proxies"], run_path.parent, args.attempt_id + "-initializer", 1800, records)
        run = lab.Run(run_path)
        experiment = MeasuredExperiment(run, lab, auxiliary, store, 4)
        need(run.start()["ready"], "INITIAL_READY")
        experiment.fixture("context")
        result["user_action_monotonic_ns"] = time.monotonic_ns()
        experiment.recovery_case("heal", lose_driver=True)
        final_history = experiment.history()
        accounting, _ = experiment.fixture("context", **final_history)
        need(accounting["committed_payments"] == 2 and int(accounting["committed_fees_atomic"]) == 2,
             "EXACT_TWO_MONETARY_EFFECTS")
        result.update(status="BASELINE_RECOVERY_OBSERVED", scenarios=experiment.scenarios,
            accounting=dict(distinct_committed_payments=2, fees_atomic="2", exact_retries_not_payments=True,
                            controls_not_monetary_effects=True),
            unknown_component_clocks_reason="existing fixture exposes inclusive command spans",
            work_counters=None, work_counters_reason="CURRENT_SOURCE_NOT_INSTRUMENTED")
    except BaseException as error:
        result["status"] = "FAIL"
        result["failure_code"] = str(error) if isinstance(error, (controller.Refused, common.Refused)) else type(error).__name__
        result["diagnostic"] = controller.failure_diagnostic(error, getattr(experiment, "failure_stage", "INITIALIZER"))
    finally:
        try:
            if run is None and (run_path / "manifest.json").exists():
                run = lab.Run(run_path)
            if run is not None:
                run.stop()
                common.reap_daemons(run)
            result["cleanup"] = "STOPPED_REAPED"
        except BaseException:
            result.update(status="FAIL", cleanup="FAILED")
        if experiment is not None:
            result["commands"].extend(experiment.commands)
            if experiment.proxies is not None:
                try:
                    try:
                        result["native_proxy_counters"] = experiment.proxies.snapshot()
                    finally:
                        experiment.proxies.close()
                        result["native_proxy_closed"] = True
                except BaseException:
                    result.update(status="FAIL", cleanup="PROXY_CLEANUP_FAILED")
        result["finish_monotonic_ns"] = time.monotonic_ns()
        result["total_wall_ns"] = result["finish_monotonic_ns"] - started
        common.new(run_path.parent / (args.attempt_id + "-result.json"), result)
    return {key: result[key] for key in ("status", "arm", "cell", "attempt_id", "cleanup")}


if __name__ == "__main__":
    try:
        outcome = main()
        print(json.dumps(outcome, sort_keys=True))
        sys.exit(1 if outcome["status"] == "FAIL" else 0)
    except (OSError, ValueError, KeyError, TypeError, RuntimeError) as error:
        print(json.dumps(dict(status="FAIL", failure_code=type(error).__name__)), file=sys.stderr)
        sys.exit(1)
