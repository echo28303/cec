#!/usr/bin/env python3
"""Run the S07 native Lock and independent cold observation on an owned lab."""

import argparse
import base64
from datetime import datetime
import hashlib
import importlib.machinery
import json
import importlib.util
import os
from pathlib import Path
import signal
import subprocess
import sys
import time

SOURCE = Path(__file__).resolve().parents[1]
BASE = SOURCE / ".local/w16-w20/s07"
R1_SCHEMA = "cec-wallet-w16-w20-s07-activity-selection-v1"
R2_SCHEMA = "cec-wallet-w16-w20-s07-activity-r2-selection-v1"
R3_SCHEMA = "cec-wallet-w16-w20-s07-activity-r3-selection-v1"
SELECTIONS = {
    R1_SCHEMA: (BASE / "r1", "cec-wallet-w16-w20-s07-activity-binding-v1"),
    R2_SCHEMA: (BASE / "r2", "cec-wallet-w16-w20-s07-activity-r2-binding-v1"),
    R3_SCHEMA: (BASE / "r3", "cec-wallet-w16-w20-s07-activity-r3-binding-v1"),
}
R1_SCOPED_RECORDS = (
    "selection.json",
    "activity-original.json",
    "activity-withheld-confirm.json",
    "managed-activity-live.log",
    "monetary-counters-before.json",
    "monetary-counters-after.json",
    "native-stop.log",
    "native/manifest.json",
)
R2_SCOPED_RECORDS = (
    "selection.json",
    "activity-original.json",
    "activity-lock-boundary.json",
    "activity-sender-stop.json",
    "activity-submitted.json",
    "activity-cold-confirmed.json",
    "activity-cold-passive.json",
    "managed-activity-live.log",
    "monetary-counters-before.json",
    "monetary-counters-after.json",
    "native-stop.log",
    "native/manifest.json",
    "history/block-35.json",
    "history/commit-35.json",
    "history/block-36.json",
    "history/commit-36.json",
)
SERVICE_SCOPE = b"CEC-W16-W20-S07-ACTIVITY-SERVICES-v1"


def load_controller():
    loader = importlib.machinery.SourceFileLoader(
        "wallet_s06_controller", str(SOURCE / "scripts/wallet-w16-w20-s06.py")
    )
    spec = importlib.util.spec_from_loader(loader.name, loader)
    module = importlib.util.module_from_spec(spec)
    sys.modules[loader.name] = module
    loader.exec_module(module)
    return module


def expected_counters(ordinary_admissions):
    return {
        operator: {
            "certify": 0,
            "conditional_votes": 0,
            "ordinary_submissions": ordinary_admissions if operator == "v000" else 0,
            "reserve": 0,
            "submit_contribution": 0,
            "submit_group": 0,
        }
        for operator in ("v000", "v001", "v002", "v003")
    }


def checked_r1_predecessor(lab):
    root = BASE / "r1"
    for relative in R1_SCOPED_RECORDS:
        lab.private(root / relative)
    old = lab.read_json(root / "selection.json")
    original = lab.read_json(root / "activity-original.json")
    withheld = lab.read_json(root / "activity-withheld-confirm.json")
    raw = base64.b64decode(withheld["actor_response_b64"], validate=True)
    reply = json.loads(raw)
    stopped = lab.read_json(root / "native-stop.log")
    manifest = lab.read_json(root / "native/manifest.json")
    before = lab.read_json(root / "monetary-counters-before.json")
    after = lab.read_json(root / "monetary-counters-after.json")
    lab.require(
        old["schema"] == R1_SCHEMA
        and old["fixture"] == str(root)
        and stopped["status"] == "STOPPED"
        and stopped["history_preserved"]
        and stopped["run_id"] == manifest["run_id"]
        and withheld["actor_response_sha256"] == hashlib.sha256(raw).hexdigest()
        and withheld["command_id"] == original["original"] == reply["command_id"]
        and withheld["actor_status"] == reply["status"] == "unknown"
        and reply["error_code"] == "QUERY_COMMAND"
        and before == after == expected_counters(0),
        "S07_R1_STOPPED_ORIGINAL_AND_ZERO_NODE_COUNTERS",
    )
    return {relative: lab.digest(root / relative) for relative in R1_SCOPED_RECORDS}


def checked_r2_predecessor(lab):
    root = BASE / "r2"
    for relative in R2_SCOPED_RECORDS:
        lab.private(root / relative)
    old = lab.read_json(root / "selection.json")
    stopped = lab.read_json(root / "native-stop.log")
    manifest = lab.read_json(root / "native/manifest.json")
    original = lab.read_json(root / "activity-original.json")
    submitted = lab.read_json(root / "activity-submitted.json")
    lock = lab.read_json(root / "activity-lock-boundary.json")
    cleanup = lab.read_json(root / "activity-sender-stop.json")
    confirmed = lab.read_json(root / "activity-cold-confirmed.json")
    passive = lab.read_json(root / "activity-cold-passive.json")
    before = lab.read_json(root / "monetary-counters-before.json")
    after = lab.read_json(root / "monetary-counters-after.json")
    block = lab.read_json(root / "history/block-35.json")
    block = block.get("result", block)
    successor = lab.read_json(root / "history/block-36.json")
    header = successor.get("result", successor)["block"]["header"]
    signed_ms = datetime.fromisoformat(header["time"].replace("Z", "+00:00")).timestamp() * 1000
    inclusion = confirmed["confirmation"]["inclusion"]
    lab.require(
        old["schema"] == R2_SCHEMA
        and old["fixture"] == str(root)
        and stopped["status"] == "STOPPED"
        and stopped["history_preserved"]
        and stopped["run_id"] == manifest["run_id"]
        and before == expected_counters(0)
        and after == expected_counters(1)
        and submitted["submitted"]
        and confirmed["status"] == "confirmed"
        and submitted["original_id"] == confirmed["original_id"] == original["original"]
        and bytes(confirmed["request_hash"]).hex() == original["request_sha256"]
        and submitted["transaction_id_hex"] == confirmed["transaction_id_hex"] == lock["candidate"]
        and inclusion["height"] == 35
        and inclusion["block_hash_hex"] == block["block_id"]["hash"].lower()
        and inclusion["state_hash_hex"] == header["app_hash"].lower()
        and signed_ms < lock["lock_unix_ms"]
        and lock["attempted_financial_dispatches"] == [1, 0, 0]
        and lock["forwarded_financial_dispatches"] == [1, 0, 0, 0]
        and cleanup["report"]["proof_jobs_started"] == 1
        and cleanup["report"]["unfinished_workers"] == 0
        and cleanup["report"]["terminal_error"] is None
        and passive["process"] != original["process"]
        and passive["attempted_financial_dispatches"] == [0, 0, 0]
        and passive["forwarded_financial_dispatches"] == [0, 0, 0, 0],
        "S07_R2_STOPPED_FINAL_BEFORE_LOCK",
    )
    return {relative: lab.digest(root / relative) for relative in R2_SCOPED_RECORDS}


PREDECESSOR_CHECKS = {R2_SCHEMA: checked_r1_predecessor, R3_SCHEMA: checked_r2_predecessor}


def save_anchor(lab, history, kind):
    request = ROOT / f"wallet-{kind}-anchor-request.json"
    answer = ROOT / f"wallet-{kind}-anchor.json"
    if not request.is_file() or request.stat().st_size == 0 or answer.exists():
        return
    floor = 1
    if kind == "cold":
        floor = lab.read_json(request)
        lab.require(type(floor) is int and floor > 0, "S07_COLD_ANCHOR_FLOOR")
    if history.last >= floor and history.fresh_successor(history.last):
        history.save_pin(history.last)
        lab.atomic_json(answer, history.last)


def observe_activity(lab, controller, history, handovers, executable, selection, *,
                     phase, label, startup_budget, live_height):
    with (ROOT / f"managed-{phase}.log").open("xb") as output:
        process = subprocess.Popen(
            [str(executable), str(selection), "--phase", phase],
            cwd=SOURCE,
            env={**os.environ, "RAYON_NUM_THREADS": "4"},
            stdout=output,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        deadline = time.monotonic() + startup_budget if startup_budget is not None else None
        funding = ROOT / "funding-origin"
        funded = False
        try:
            while process.poll() is None:
                if not funded and funding.is_file() and funding.stat().st_size == 8:
                    cutoff = time.monotonic() + max(0, controller.funded_until() - time.time())
                    deadline = min(deadline, cutoff) if deadline is not None else cutoff
                    funded = True
                handovers.tick()
                height = history.current_height() if live_height is None else live_height(history)
                if height is not None:
                    history.advance(height - 1)
                    save_anchor(lab, history, "start")
                    save_anchor(lab, history, "cold")
                lab.require(deadline is None or time.monotonic() < deadline,
                            f"{label}_MANAGED_TIMEOUT")
                time.sleep(1)
        finally:
            if process.poll() is None:
                os.killpg(process.pid, signal.SIGTERM)
                try:
                    process.wait(timeout=45)
                except subprocess.TimeoutExpired:
                    os.killpg(process.pid, signal.SIGKILL)
                    process.wait(timeout=10)
            if process.returncode != 0:
                try:
                    os.killpg(process.pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
        lab.require(process.returncode == 0, f"{label}_MANAGED_FAILED")


def prepare(lab, controller, selection, selected, label, runtime_roles=None, request_signer=None):
    executable = controller.pin(lab, selected["executable"])
    wallet = controller.pin(lab, selected["wallet"])
    guard = Path(selected["guard_candidate"])
    lab.require(lab.digest(guard) == selected["guard_candidate_sha256_hex"], f"{label}_GUARD_CANDIDATE_PIN")
    controller.invoke(lab, [executable, selection, "--phase", "identity"], "protected-identities", 180)
    plan = controller.make_plan(lab, selected, wallet=wallet, binding_schema=BINDING_SCHEMA,
                                runtime_roles=runtime_roles, request_signer=request_signer)
    controller.invoke(
        lab,
        [sys.executable, "-B", SOURCE / "scripts/cec-lab", "init", "--run", NATIVE,
         "--input", plan, "--artifact-store", selected["artifact_store"],
         "--artifact-build", selected["artifact_build"], "--engine-guard-candidate", guard],
        "native-init",
        2400,
    )
    return executable


def run(lab, controller, selection, selected, *, phase, label, startup_budget, monetary_gate,
        live_height, expected_ordinary_admissions, observe=observe_activity, runtime_roles=None,
        request_signer=None):
    executable = prepare(lab, controller, selection, selected, label, runtime_roles, request_signer)
    driver = NATIVE / "bin/cec-lab-driver.py"
    lab = controller.load("w16_w20_frozen_cec_lab", driver)
    native = lab.Run(NATIVE)
    history = controller.History(lab, native)
    manifest = native.manifest
    permit = history.manifest
    lab.require(
        manifest["binaries"]["wallet"]["sha256"] == selected["wallet"]["sha256_hex"]
        and manifest["resources"]["checkpoint_interval_ms"] == controller.BLOCK_INTERVAL_MS
        and permit["local_profile_hex"] == controller.LOCAL_PROFILE
        and permit["pndr_binding"]["schema_version"] == BINDING_SCHEMA
        and (runtime_roles is None or permit["pndr_binding"].get("runtime_roles") == runtime_roles)
        and permit["pndr_binding"].get("request_signer") == request_signer,
        f"{label}_NATIVE_SELECTION_BINDING",
    )
    controller.save(lab, ROOT / "proof-bindings.json", {
        "files_sha256": {name: manifest["immutable_files_sha256"][name] for name in (
            "nam-genesis.bin", "profile/initialization-trust.json", "profile/nam-parameters.bin",
            "profile/nam-verifier.bin", "profile/Cargo.lock", "pndr-local-authorization.json")},
        "engine_genesis_sha256": manifest["engine_genesis_sha256"],
        "config_hash_hex": manifest["config_hash_hex"],
        "native_run_id": manifest["run_id"],
        "local_profile_hex": permit["local_profile_hex"],
        "block_interval_ms": controller.BLOCK_INTERVAL_MS,
        "epoch_blocks": controller.EPOCH_BLOCKS,
    })
    handovers = controller.FinancialAuthority(lab, native, permit)
    base = [sys.executable, "-B", driver]
    try:
        controller.start_retained(lab, [*base, "start", "--run", NATIVE], handovers)
        history.progress(handovers)
        deadline = time.monotonic() + 120
        while not handovers.tick():
            lab.require(time.monotonic() < deadline, f"{label}_FINANCIAL_HANDOVER_READINESS")
            time.sleep(0.5)
        before = history.monetary_counts()
        controller.save(lab, ROOT / "monetary-counters-before.json", before)
        if monetary_gate:
            lab.require(before == expected_counters(0), f"{label}_INITIAL_MONETARY_COUNTERS")
        try:
            observe(lab, controller, history, handovers, executable, selection,
                    phase=phase, label=label, startup_budget=startup_budget,
                    live_height=live_height)
        finally:
            after = history.monetary_counts()
            controller.save(lab, ROOT / "monetary-counters-after.json", after)
        if monetary_gate:
            lab.require(after == expected_counters(expected_ordinary_admissions),
                        f"{label}_FINAL_MONETARY_COUNTERS")
    finally:
        try:
            handovers.stop()
        finally:
            controller.invoke(lab, [*base, "stop", "--run", NATIVE], "native-stop", 90)


def launch(selections, service_scope, *, label, phase, startup_budget,
           predecessor_checks, monetary_gate=False, live_height=None, expected_ordinary_admissions=1):
    global ROOT, NATIVE, HISTORY, BINDING_SCHEMA
    os.umask(0o077)
    os.environ["CEC_LAB_REPOSITORY"] = str(SOURCE)
    parser = argparse.ArgumentParser(description=f"Run the exact {label} managed wallet fixture.")
    parser.add_argument("selection", type=Path)
    parser.add_argument("--inside", action="store_true")
    args = parser.parse_args()
    selection = args.selection.resolve(strict=True)
    controller = load_controller()
    lab = controller.load("w16_w20_cec_lab", SOURCE / "scripts/cec-lab")
    selected = lab.read_json(selection)
    schema = selected["schema"]
    lab.require(schema in selections, f"{label}_EXACT_SELECTION_REQUIRED")
    ROOT, BINDING_SCHEMA = selections[schema]
    lab.require(selected["fixture"] == str(ROOT), f"{label}_EXACT_SELECTION_REQUIRED")
    NATIVE, HISTORY = ROOT / "native", ROOT / "history"
    controller.ROOT, controller.NATIVE, controller.HISTORY = ROOT, NATIVE, HISTORY
    controller.RECORD, controller.PRIOR_REPLAY = ROOT, None
    helpers = controller.load("w16_w20_fixture_helpers", SOURCE / "scripts/wallet-w16-w20-s05.py")
    if args.inside:
        lab.require(
            os.getpid() <= 3 and ROOT.resolve(strict=True) == ROOT and selection == ROOT / "selection.json",
            f"{label}_OWNED_NAMESPACE_REQUIRED",
        )
        try:
            run(lab, controller, selection, selected, phase=phase, label=label,
                startup_budget=startup_budget, monetary_gate=monetary_gate, live_height=live_height,
                expected_ordinary_admissions=expected_ordinary_admissions)
        finally:
            if (ROOT / "funding-origin").is_file():
                helpers.retain_services(ROOT, ROOT, service_scope)
        return

    head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=SOURCE, text=True).strip()
    lab.require(selected["source_head"] == head, f"{label}_SOURCE_HEAD")
    lab.require(set(selected["workers"]) == {
        "archive", "contact", "coordinator", "envelope", "provider", "seal", "verifier"
    } and selected["workers"]["coordinator"] == selected["workers"]["provider"], f"{label}_WORKER_CLOSURE")
    for name, sha in selected["source_files"].items():
        source = (SOURCE / name).resolve(strict=True)
        lab.require(source.is_relative_to(SOURCE) and lab.digest(source) == sha, f"{label}_SOURCE_PIN")
    if predecessor := predecessor_checks.get(schema):
        lab.require(selected["predecessor"] == predecessor(lab), f"{label}_PREDECESSOR_PIN")
    ROOT.mkdir(mode=0o700)
    HISTORY.mkdir(mode=0o700)
    selection = ROOT / "selection.json"
    controller.save(lab, selection, selected)
    command = [
        "/usr/bin/bwrap", "--unshare-user", "--unshare-net", "--unshare-pid", "--die-with-parent",
        "--bind", "/", "/", "--proc", "/proc", "--dev", "/dev",
    ]
    for name in helpers.MOUNTS:
        path = ROOT / name
        path.mkdir(mode=0o700)
        command.extend(["--perms", "0700", "--tmpfs", str(path)])
    command.extend([sys.executable, "-B", Path(sys.argv[0]).resolve(strict=True), str(selection), "--inside"])
    raise SystemExit(subprocess.run(command, cwd=SOURCE).returncode)


if __name__ == "__main__":
    launch(SELECTIONS, SERVICE_SCOPE, label="S07", phase="activity-live", startup_budget=4200,
           predecessor_checks=PREDECESSOR_CHECKS)
