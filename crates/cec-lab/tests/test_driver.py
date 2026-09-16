"""Operational guard regressions; these do not assert protocol acceptance.

Synthetic keys below are explicit public test canaries, never network identities.
All temporary processes and files are owned by one retained local test run.
"""
import base64
import hashlib
import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch
import uuid

ROOT = Path(__file__).resolve().parents[3]
os.environ["CEC_LAB_REPOSITORY"] = str(ROOT)
loader = importlib.machinery.SourceFileLoader("cec_lab_driver_test", str(ROOT / "scripts/cec-lab"))
spec = importlib.util.spec_from_loader(loader.name, loader)
lab = importlib.util.module_from_spec(spec)
loader.exec_module(lab)


class DriverGuards(unittest.TestCase):
    def setUp(self):
        os.umask(0o077)
        self.path = ROOT / ".local" / ("lab-driver-test-" + uuid.uuid4().hex)
        lab.new_directory(self.path)
        self.run_id = uuid.uuid4().hex
        lab.write_new(self.path / "RUN-SENTINEL.json", lab.encoded({
            "schema": "cec-lab-run-v0", "canonical_path": str(self.path), "run_id": self.run_id,
            "scope": "synthetic operational guard regression"}))
        for directory in ["logs", "evidence", "keyrings", "validators", "native-signing-guards"]:
            lab.new_directory(self.path / directory)

    def minimal_run(self):
        node = self.path / "validators/v000"
        node.mkdir(mode=0o700)
        (node / "comet-home/config").mkdir(mode=0o700, parents=True)
        (node / "comet-home/data").mkdir(mode=0o700)
        (node / "identity").mkdir(mode=0o700)
        # Fixed, explicitly public canaries. No actual cryptographic API uses them.
        for name, seed in [("priv_validator_key.json", b"P" * 64), ("node_key.json", b"N" * 64)]:
            value = {"priv_key": {"type": "tendermint/PrivKeyEd25519", "value": base64.b64encode(seed).decode()}}
            if name == "priv_validator_key.json":
                value.update(address=hashlib.sha256(seed[32:]).digest()[:20].hex().upper(),
                             pub_key={"type": "tendermint/PubKeyEd25519", "value": base64.b64encode(seed[32:]).decode()})
            lab.write_new(node / "comet-home/config" / name, lab.encoded(value))
        lab.write_new(node / "comet-home/data/priv_validator_state.json", lab.encoded({"height": "0", "round": 0, "step": 0}))
        lab.write_new(self.path / "generated-public.json", lab.encoded({"validators": [{
            "operator_id": "v000", "comet_public_key_hex": (b"P" * 32).hex()}]}))
        lab.write_new(node / "identity/cec-signing-key.bin", b"S" * 32)
        lab.write_new(node / "transport-key.bin", b"\x08\x01\x12\x40" + b"T" * 64)
        lab.write_new(node / "metrics-token", b"1" * 64)
        lab.write_new(self.path / "operation.lock", b"")
        fields = {key: "synthetic" for key in ["engine_genesis_sha256", "config_hash_hex", "profile_id_hex",
                 "mode", "code_commit", "wallet_protection", "schema_source_sha256", "driver_sha256"]}
        manifest = {**fields, "schema": "cec-lab-manifest-v0", "run_id": self.run_id,
                    "sentinel_sha256": lab.digest(self.path / "RUN-SENTINEL.json"),
                    "immutable_files_sha256": {str(p.relative_to(self.path)): lab.digest(p) for p in [
                        node / "comet-home/config/priv_validator_key.json", node / "comet-home/config/node_key.json"]},
                    "binaries": {}, "public_files": [], "native_signing_guard_version": 1,
                    "validators": [{"operator_id": "v000", "api_address": "127.0.0.1:1",
                        "engine_home": "validators/v000/comet-home",
                        "engine_node_id": hashlib.sha256(b"N" * 32).digest()[:20].hex()}],
                    "resources": {}, "dirty_tree": []}
        lab.write_new(self.path / "manifest.json", lab.encoded(manifest))
        manifest_hash = lab.digest(self.path / "manifest.json")
        lab.write_new(self.path / "manifest.sha256", manifest_hash.encode())
        lab.write_new(self.path / "processes.json", lab.encoded({"run_id": self.run_id,
                      "manifest_sha256": manifest_hash, "processes": [{"operator": "v000",
                      "kind": "node", "terminal": "TEST_NOT_STARTED", "log": "logs/canary.log"}]}))
        run = lab.Run(self.path)
        operator = run.manifest["validators"][0]
        run.save_native_guard(operator, run.native_state(operator), False, "synthetic_initial_state")
        return run

    def test_secret_scan_failure_stays_private_and_stopped_port_gets_no_token(self):
        run = self.minimal_run()
        lab.write_new(self.path / "logs/canary.log", b"public test canary: " + (b"S" * 32).hex().encode())
        destination = ROOT.parent / "cec-support/evidence/lab-driver-tests" / self.run_id
        with patch.object(lab, "request", side_effect=AssertionError("stopped API must not be contacted")):
            with self.assertRaisesRegex(lab.LabError, "PRIVATE_EXPORT_SCAN_FAILED"):
                lab.report(run, destination)
        self.assertFalse(destination.exists())
        stages = list((self.path / "evidence").glob("report-staging-*"))
        self.assertEqual(len(stages), 1)
        self.assertTrue((stages[0] / "logs/canary.log").is_file())

    def test_sanitized_report_moves_scanned_files_only(self):
        run = self.minimal_run()
        lab.write_new(self.path / "logs/canary.log", b"public operation completed\n")
        destination = ROOT.parent / "cec-support/evidence/lab-driver-tests" / self.run_id
        with patch.object(lab, "request", side_effect=AssertionError("stopped API must not be contacted")):
            result = lab.report(run, destination)
        self.assertEqual(result["status"], "EXPORTED")
        metrics = json.loads((destination / "metrics/v000.json").read_text())
        self.assertEqual(metrics["status"], "UNAVAILABLE")
        self.assertIsNone(metrics["metrics"])
        self.assertFalse(list((self.path / "evidence").glob("report-staging-*")))
        self.assertFalse((destination / "validators").exists())

    def test_pid_identity_mismatch_never_signals_and_pidfd_stop_is_scoped(self):
        run = lab.Run.__new__(lab.Run)
        run.path = self.path
        process = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"],
                                   stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                   stderr=subprocess.DEVNULL, start_new_session=True)
        record = {"pid": process.pid, "argv": [sys.executable, "-c", "import time; time.sleep(30)"],
                  "executable": str(Path(f"/proc/{process.pid}/exe").resolve()),
                  "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
                  "start_ticks": Path(f"/proc/{process.pid}/stat").read_text().rsplit(")", 1)[1].split()[19],
                  "terminal": None}
        lab.write_new(self.path / "owned-process.json", lab.encoded(record))
        try:
            mismatched = {**record, "start_ticks": str(int(record["start_ticks"]) + 1)}
            with self.assertRaisesRegex(lab.LabError, "RECORDED_PID_REUSED"):
                run.terminate(mismatched)
            self.assertIsNone(process.poll())
            run.terminate(record)
            process.wait(timeout=5)
            self.assertEqual(record["terminal"], "STOPPED_EXIT_UNOBSERVED")
        finally:
            if process.poll() is None:
                run.terminate(record)
                process.wait(timeout=5)
            lab.atomic_json(self.path / "owned-process.json", record)

    def test_manifest_change_and_duplicate_json_are_rejected(self):
        self.minimal_run()
        with (self.path / "manifest.json").open("ab") as stream:
            stream.write(b" ")
        with self.assertRaisesRegex(lab.LabError, "MANIFEST_HASH_MISMATCH"):
            lab.Run(self.path)
        lab.write_new(self.path / "duplicate.json", b'{"x":1,"x":2}')
        with self.assertRaisesRegex(lab.LabError, "DUPLICATE_JSON_FIELD"):
            lab.read_json(self.path / "duplicate.json")

    def test_api_redirect_does_not_forward_authorization(self):
        redirect = lab.NoRedirect()
        self.assertIsNone(redirect.redirect_request(None, None, 302, "redirect", {}, "https://example.invalid"))

    def test_native_missing_malformed_and_stopped_changed_state_reject(self):
        run = self.minimal_run()
        operator = run.manifest["validators"][0]
        state_path = self.path / operator["engine_home"] / "data/priv_validator_state.json"
        retained = state_path.with_suffix(".retained")
        state_path.rename(retained)
        with self.assertRaises(FileNotFoundError):
            run.native_preflight(operator)
        retained.rename(state_path)
        state_path.write_bytes(lab.encoded({"height": "1", "round": 0, "step": 3}))
        with self.assertRaisesRegex(lab.LabError, "NATIVE_SIGNED_STATE_FIELDS"):
            run.native_preflight(operator)
        state_path.write_bytes(lab.encoded({"height": "1", "round": 0, "step": 3,
            "signature": base64.b64encode(b"Z" * 64).decode(), "signbytes": "01AB"}))
        with self.assertRaisesRegex(lab.LabError, "NATIVE_STOPPED_STATE_CHANGED"):
            run.native_preflight(operator)

    def test_native_hot_guard_rejects_regression_below_observed_state(self):
        run = self.minimal_run()
        operator = run.manifest["validators"][0]
        state_path = self.path / operator["engine_home"] / "data/priv_validator_state.json"
        initial = state_path.read_bytes()
        state_path.write_bytes(lab.encoded({"height": "1", "round": 0, "step": 3,
            "signature": base64.b64encode(b"Z" * 64).decode(), "signbytes": "01AB"}))
        run.save_native_guard(operator, run.native_state(operator), True, "synthetic_observed_state")
        state_path.write_bytes(initial)
        with self.assertRaisesRegex(lab.LabError, "NATIVE_SIGNING_STATE_REGRESSION"):
            run.native_preflight(operator)


if __name__ == "__main__":
    unittest.main()
