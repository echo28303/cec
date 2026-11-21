#!/usr/bin/env python3
"""Run native Send and independent cold observation on the exact owned S08 lab."""

import importlib.machinery
import importlib.util
from pathlib import Path

SOURCE = Path(__file__).resolve().parents[1]
BASE = SOURCE / ".local/w16-w20/s08"
R1_SCHEMA = "cec-wallet-w16-w20-s08-direct-r1-selection-v1"
R2_SCHEMA = "cec-wallet-w16-w20-s08-direct-r2-selection-v1"
SELECTIONS = {
    R1_SCHEMA: (BASE / "r1", "cec-wallet-w16-w20-s08-direct-r1-binding-v1"),
    R2_SCHEMA: (BASE / "r2", "cec-wallet-w16-w20-s08-direct-r2-binding-v1"),
}
SERVICE_SCOPE = b"CEC-W16-W20-S08-DIRECT-SERVICES-v1"
R1_STOPPED_RECORDS = (
    "selection.json",
    "funding-origin",
    "managed-direct-live.log",
    "authenticate-bringup.log",
    "monetary-counters-before.json",
    "monetary-counters-after.json",
    "native-stop.log",
    "native/manifest.json",
)


def load_controller():
    loader = importlib.machinery.SourceFileLoader(
        "w16_w20_managed_fixture", str(SOURCE / "scripts/wallet-w16-w20-s07.py")
    )
    spec = importlib.util.spec_from_loader(loader.name, loader)
    controller = importlib.util.module_from_spec(spec)
    loader.exec_module(controller)
    return controller


def checked_failed_r1(lab):
    root, _ = SELECTIONS[R1_SCHEMA]
    for path in R1_STOPPED_RECORDS:
        lab.private(root / path)
    selected = lab.read_json(root / "selection.json")
    manifest = lab.read_json(root / "native/manifest.json")
    stopped = lab.read_json(root / "native-stop.log")
    before = lab.read_json(root / "monetary-counters-before.json")
    after = lab.read_json(root / "monetary-counters-after.json")
    zero = load_controller().expected_counters(0)
    managed = (root / "managed-direct-live.log").read_bytes()
    lab.require(
        selected["schema"] == R1_SCHEMA
        and selected["fixture"] == str(root)
        and stopped["status"] == "STOPPED"
        and stopped["history_preserved"]
        and stopped["run_id"] == manifest["run_id"]
        and b"capacity_fixture.rs:46:10" in managed
        and b"PersistenceUncertain" in managed
        and before == after == zero
        and not (root / "direct-original.json").exists(),
        "S08_R1_STOPPED_BEFORE_FINANCIAL_EFFECT",
    )
    return {path: lab.digest(root / path) for path in R1_STOPPED_RECORDS}


PREDECESSOR_CHECKS = {R2_SCHEMA: checked_failed_r1}


if __name__ == "__main__":
    controller = load_controller()
    controller.launch(SELECTIONS, SERVICE_SCOPE, label="S08", phase="direct-live",
                      startup_budget=None, predecessor_checks=PREDECESSOR_CHECKS,
                      monetary_gate=True)
