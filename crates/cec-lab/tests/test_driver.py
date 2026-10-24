"""Operational guard regressions; these do not assert protocol acceptance.

Synthetic keys below are explicit public test canaries, never network identities.
All temporary processes and files are owned by one retained local test run.
"""
import base64
import hashlib
import importlib.machinery
import importlib.util
import io
import json
import os
import shutil
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace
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
        (node / "native-guard").mkdir(mode=0o700)
        lab.write_new(node / "native-guard/owner.lock", b"")
        lab.write_new(node / "native-guard/journal.bin", b"public synthetic native journal fixture")
        # Fixed, explicitly public canaries. No actual cryptographic API uses them.
        for name, seed in [("priv_validator_key.json", b"P" * 64), ("node_key.json", b"N" * 64)]:
            value = {"priv_key": {"type": "tendermint/PrivKeyEd25519", "value": base64.b64encode(seed).decode()}}
            if name == "priv_validator_key.json":
                value.update(address=hashlib.sha256(seed[32:]).digest()[:20].hex().upper(),
                             pub_key={"type": "tendermint/PubKeyEd25519", "value": base64.b64encode(seed[32:]).decode()})
            lab.write_new(node / "comet-home/config" / name, lab.encoded(value))
        lab.write_new(node / "comet-home/data/priv_validator_state.json", lab.encoded({"height": "0", "round": 0, "step": 0}))
        lab.write_new(self.path / "generated-public.json", lab.encoded({
            "schema": "cec-lab-generated-v0", "mode": "synthetic", "network_id_hex": "55" * 32,
            "config_hash_hex": "synthetic", "profile_id_hex": "synthetic", "validators": [{
            "operator_id": "v000", "comet_public_key_hex": (b"P" * 32).hex()}]}))
        lab.write_new(node / "identity/cec-signing-key.bin", b"S" * 32)
        lab.write_new(node / "transport-key.bin", b"\x08\x01\x12\x40" + b"T" * 64)
        lab.write_new(node / "metrics-token", b"1" * 64)
        lab.write_new(self.path / "operation.lock", b"")
        for name in ["cpu-envelope.json", "resource-policy.json"]:
            lab.write_new(self.path / name, b'{"scope":"synthetic metadata; never used for native launch"}')
        (self.path / "profile").mkdir(mode=0o700)
        for name in lab.PROFILE_FILES:
            source = ROOT / "Cargo.lock" if name == "Cargo.lock" else ROOT / "artifacts" / name
            shutil.copyfile(source, self.path / "profile" / name)
        fields = {key: "synthetic" for key in ["engine_genesis_sha256", "config_hash_hex", "profile_id_hex",
                 "mode", "code_commit", "wallet_protection", "schema_source_sha256", "driver_sha256"]}
        manifest = {**fields, "schema": "cec-lab-manifest-v0", "run_id": self.run_id,
                    "network_id_hex": "55" * 32,
                    "sentinel_sha256": lab.digest(self.path / "RUN-SENTINEL.json"),
                    "immutable_files_sha256": {str(p.relative_to(self.path)): lab.digest(p) for p in [
                        node / "comet-home/config/priv_validator_key.json", node / "comet-home/config/node_key.json",
                        self.path / "generated-public.json", self.path / "cpu-envelope.json", self.path / "resource-policy.json"]},
                    "binaries": {}, "public_files": [], "native_signing_guard_version": 1,
                    "validators": [{"operator_id": "v000", "api_address": "127.0.0.1:1",
                        "engine_home": "validators/v000/comet-home",
                        "native_guard_directory": "validators/v000/native-guard",
                        "engine_node_id": hashlib.sha256(b"N" * 32).digest()[:20].hex()}],
                    "resources": {}, "dirty_tree": []}
        manifest["immutable_files_sha256"].update({"profile/" + name: lab.digest(self.path / "profile" / name)
                                                 for name in lab.PROFILE_FILES})
        lab.write_new(self.path / "manifest.json", lab.encoded(manifest))
        manifest_hash = lab.digest(self.path / "manifest.json")
        lab.write_new(self.path / "manifest.sha256", manifest_hash.encode())
        lab.write_new(self.path / "processes.json", lab.encoded({"run_id": self.run_id,
                      "manifest_sha256": manifest_hash, "processes": [{"operator": "v000",
                      "kind": "node", "terminal": "TEST_NOT_STARTED", "log": "logs/canary.log"}]}))
        # Isolate structural guard tests from complete run admission. These
        # canaries are deliberately not valid runnable native experiments.
        run = lab.Run.__new__(lab.Run)
        run.path, run.manifest, run.manifest_hash = self.path, manifest, manifest_hash
        run._context, run._runtime_binaries, run.runtime_selection = None, {}, None
        operator = run.manifest["validators"][0]
        run.save_native_guard(operator, run.native_state(operator), False, "synthetic_initial_state")
        return run

    def anchor_fixture(self, run):
        """Public structural v1 config for guarded-boundary tests only."""
        operator = run.manifest["validators"][0]
        operator.update(node_config="validators/v000/node.json", engine_rpc="127.0.0.1:3",
                        native_guard_directory="validators/v000/native-guard")
        guard = self.path / operator["native_guard_directory"]
        guard.mkdir(mode=0o700, exist_ok=True)
        config = lab.fresh_node_config(self.path, self.run_id, {"operator_id": "v000",
            "engine_node_id": operator["engine_node_id"], "api_listen_address": "127.0.0.1:1",
            "abci_listen_address": "127.0.0.1:2"}, [operator],
            {"verification_workers":1, "node_proof_threads":1, "collector_workers":1,
             "max_pending":4, "max_per_peer":2, "request_timeout_ms":1000},
            run.manifest["engine_genesis_sha256"], run.manifest["config_hash_hex"], [])
        files = {operator["node_config"]: lab.encoded(config),
            "validators/v000/native-provisioning.json": lab.encoded({"schema":"cec-lab-native-provisioning-v0",
                "run_id":self.run_id,"operator_id":"v000","genesis_sha256":run.manifest["engine_genesis_sha256"],
                "public_identity":{"schema":"cec-native-guard-provision-v0","node_id":operator["engine_node_id"]}}),
            "validators/v000/comet-home/config/config.toml": b'[rpc]\nladdr = "tcp://127.0.0.1:3"\n'}
        for relative, raw in files.items():
            lab.write_new(self.path / relative, raw)
        run.manifest["immutable_files_sha256"].update({relative:lab.digest(self.path/relative)
            for relative in [*files, "generated-public.json"]})

    def test_secret_scan_failure_stays_private_and_stopped_port_gets_no_token(self):
        run = self.minimal_run()
        run.manifest["guarded_engine"] = lab.guarded_engine_provenance()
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
        run.manifest["guarded_engine"] = lab.guarded_engine_provenance()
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
        (self.path / "bin").mkdir(mode=0o700)
        executable = self.path / "bin/python"
        shutil.copyfile(Path(sys.executable).resolve(), executable)
        executable.chmod(0o500)
        process = subprocess.Popen([str(executable), "-c", "import time; time.sleep(30)"],
                                   stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                   stderr=subprocess.DEVNULL, start_new_session=True)
        record = {"pid": process.pid, "argv": [str(executable), "-c", "import time; time.sleep(30)"],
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

    def test_direct_application_experiment_cannot_launch_a_native_validator(self):
        run = self.minimal_run()
        lab.write_new(self.path / "LOCAL-APP-TEST.json", b'{"scope":"direct ABCI test only"}')
        before = (self.path / "processes.json").read_bytes()
        with patch.object(run, "spawn", side_effect=AssertionError("no process may start")):
            with self.assertRaisesRegex(lab.LabError, "APPLICATION_ONLY_TEST_HISTORY_HAS_NO_NATIVE_CHAIN"):
                run.start()
        self.assertEqual((self.path / "processes.json").read_bytes(), before)
        with run.lock():
            pass
        # The required wrapper cannot turn a direct application experiment into
        # an authorized native chain either. This assertion starts no process.
        run.manifest["guarded_engine"] = lab.guarded_engine_provenance()
        with patch.object(run, "spawn", side_effect=AssertionError("no guarded process may start")):
            with self.assertRaisesRegex(lab.LabError, "APPLICATION_ONLY_TEST_HISTORY_HAS_NO_NATIVE_CHAIN"):
                run.start()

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

    def test_engine_guard_candidate_cannot_supply_its_own_trust(self):
        candidate = self.path / "unreviewed-candidate.json"
        lab.write_new(candidate, lab.encoded({"schema": "cec-native-engine-guard-candidate-v0",
            "status": "COMPONENT_TESTS_PASS", "binary": str(self.path / "must-not-open"),
            "binary_sha256": lab.GUARD_BINARY_SHA256, "upstream_commit": lab.GUARD_UPSTREAM_COMMIT,
            "original_engine_lock_sha256": lab.GUARD_ORIGINAL_LOCK_SHA256,
            "native_sync_control": lab.GUARD_NATIVE_SYNC_CONTROL,
            "native_storage_observation": lab.GUARD_NATIVE_STORAGE_OBSERVATION}))
        with self.assertRaisesRegex(lab.LabError, "UNREVIEWED_ENGINE_GUARD_CANDIDATE"):
            lab.reviewed_guard_candidate(candidate)

    def test_final_freeze_keeps_guarded_native_secret_keys_at_exact_0600(self):
        validators = [{"operator_id": "v000"}, {"operator_id": "v003"}]
        native_keys = [f"validators/{node['operator_id']}/comet-home/config/{name}"
                       for node in validators for name in ["priv_validator_key.json", "node_key.json"]]
        for path in native_keys:
            with self.subTest(path=path):
                self.assertEqual(lab.immutable_file_mode(path, validators), 0o600)
        for path in ["manifest.json", "manifest.sha256", "engine-guard-candidate.json", "original-engine-lock.json",
                     "validators/v000/node.json", "validators/v000/native-provisioning.json",
                     "validators/v000/comet-home/config/genesis.json", "validators/v000/comet-home/config/config.toml",
                     "validators/v999/comet-home/config/node_key.json", "elsewhere/node_key.json"]:
            with self.subTest(path=path):
                self.assertEqual(lab.immutable_file_mode(path, validators), 0o400)

    def test_engine_guard_checks_frozen_binary_and_original_lock_pins(self):
        candidate, executable, original = (self.path / name for name in ["candidate.json", "candidate-bin", "original.json"])
        lab.write_new(executable, b"explicit public synthetic non-executable test bytes")
        lab.write_new(original, lab.encoded({"engine": {"commit": lab.GUARD_UPSTREAM_COMMIT,
                                                     "binary_sha256": lab.GUARD_ORIGINAL_BINARY_SHA256}}))
        lab.write_new(candidate, lab.encoded({"schema": "cec-native-engine-guard-candidate-v0",
            "status": "COMPONENT_TESTS_PASS", "binary": str(self.path / "unused-source-location"),
            "binary_sha256": lab.GUARD_BINARY_SHA256, "upstream_commit": lab.GUARD_UPSTREAM_COMMIT,
            "original_engine_lock_sha256": lab.GUARD_ORIGINAL_LOCK_SHA256,
            "native_sync_control": lab.GUARD_NATIVE_SYNC_CONTROL,
            "native_storage_observation": lab.GUARD_NATIVE_STORAGE_OBSERVATION}))
        actual_digest = lab.digest
        # Isolate the second trust boundary after the lock digest. No synthetic
        # binary is executed, and this is not candidate verification evidence.
        with patch.object(lab, "digest", side_effect=lambda path: lab.GUARD_CANDIDATE_SHA256
                          if path == candidate else actual_digest(path)):
            with self.assertRaisesRegex(lab.LabError, "ENGINE_GUARD_BINARY_PIN_MISMATCH"):
                lab.reviewed_guard_candidate(candidate, executable, original)
        with patch.object(lab, "digest", side_effect=lambda path: lab.GUARD_CANDIDATE_SHA256 if path == candidate
                          else lab.GUARD_BINARY_SHA256 if path == executable else actual_digest(path)):
            with self.assertRaisesRegex(lab.LabError, "ENGINE_GUARD_ORIGINAL_LOCK_MISMATCH"):
                lab.reviewed_guard_candidate(candidate, executable, original)

    def test_only_reviewed_guarded_signing_arguments_are_available(self):
        run = self.minimal_run()
        operator = run.manifest["validators"][0]
        operator["node_config"] = "validators/v000/node.json"
        run.manifest["binaries"] = {"engine": {"file": "bin/cometbft"}, "engine_guard": {"file": "bin/cec-engine-guard"},
                                    "node": {"file": "bin/cec-node"}}
        for kind in ["engine", "node"]:
            with self.subTest(kind=kind):
                with self.assertRaisesRegex(lab.LabError, "REFERENCE_REQUIRES_FULL_NATIVE_SIGNING_GUARD"):
                    run.launch_arguments(operator, kind)
        node_arguments = [str(self.path / "bin/cec-node"), "--config", str(self.path / operator["node_config"])]
        run.manifest["guarded_engine"] = lab.guarded_engine_provenance()
        operator["native_guard_directory"] = "validators/v000/native-guard"
        self.anchor_fixture(run)
        # This public structural fixture isolates the already-reviewed native
        # launcher contract; test_profile_gate covers the real new profile gate.
        with patch.object(run, "require_active_profile") as profile:
            self.assertEqual(run.launch_arguments(operator, "engine"), [str(self.path / "bin/cec-engine-guard"),
                "start", "--home", str(self.path / operator["engine_home"]), "--guard-dir", str(self.path / operator["native_guard_directory"]),
                "--run-id", self.run_id, "--cec-config-hash", "synthetic", "--genesis-sha256", "synthetic"])
            self.assertEqual(run.launch_arguments(operator, "node"), node_arguments)
            self.assertEqual(profile.call_count, 2)
        with self.assertRaisesRegex(lab.LabError, "UNKNOWN_RUN_PROCESS_KIND"):
            run.launch_arguments(operator, "replacement-signer")

    def test_legacy_signing_refuses_before_children_or_observation_changes(self):
        run = self.minimal_run()
        operator = run.manifest["validators"][0]
        # Reproduce the precise observation gap without a native signature claim:
        # S0, marked may-have-signed, still passes the legacy structural preflight.
        run.save_native_guard(operator, run.native_state(operator), True, "synthetic_pre_crash_launch")
        self.assertEqual(run.native_preflight(operator)["height"], 0)
        retained = {str(p.relative_to(self.path)): p.read_bytes() for p in self.path.rglob("*") if p.is_file()}
        with patch.object(lab.subprocess, "Popen", side_effect=AssertionError("legacy signing must create no child")) as child:
            with patch.object(lab.subprocess, "run", side_effect=AssertionError("legacy signing must execute no helper")) as helper:
                with self.assertRaisesRegex(lab.LabError, "REFERENCE_REQUIRES_FULL_NATIVE_SIGNING_GUARD"):
                    run.start()
                for kind in ["node", "engine"]:
                    with self.subTest(kind=kind):
                        with self.assertRaisesRegex(lab.LabError, "REFERENCE_REQUIRES_FULL_NATIVE_SIGNING_GUARD"):
                            run.spawn(operator, kind, run.processes())
                # An already-running record cannot bypass the lower-level gate.
                with patch.object(run, "check_process", return_value=True) as check:
                    with self.assertRaisesRegex(lab.LabError, "REFERENCE_REQUIRES_FULL_NATIVE_SIGNING_GUARD"):
                        run.spawn(operator, "node", [{"operator":"v000", "kind":"node", "pid":123}])
                    check.assert_not_called()
                child.assert_not_called()
                helper.assert_not_called()
        self.assertEqual(retained, {str(p.relative_to(self.path)): p.read_bytes()
                                    for p in self.path.rglob("*") if p.is_file()})

    def test_unguarded_manifest_refuses_before_mutation(self):
        run = self.minimal_run()
        private_files = [self.path / "validators/v000/comet-home/config/priv_validator_key.json",
                         self.path / "validators/v000/comet-home/data/priv_validator_state.json",
                         self.path / "validators/v000/identity/cec-signing-key.bin"]
        before = [p.read_bytes() for p in private_files]
        with patch.object(lab.subprocess, "Popen", side_effect=AssertionError("refusal must not launch")), \
             patch.object(lab, "request", side_effect=AssertionError("refusal must not query")), \
             patch.object(lab.signal, "pidfd_send_signal", side_effect=AssertionError("refusal must not signal")):
            with self.assertRaisesRegex(lab.LabError, "RUN_ENGINE_GUARD_PROVENANCE"):
                lab.Run(self.path)
        self.assertEqual(before, [p.read_bytes() for p in private_files])

    def test_retired_manifest_omissions_refuse_before_executable_or_state_changes(self):
        run = self.minimal_run()
        original = json.loads(json.dumps(run.manifest))
        cases = [(lambda value: value.pop("network_id_hex"), "NETWORK_IDENTITY_REQUIRED"),
                 (lambda value: value.pop("native_signing_guard_version"), "NATIVE_SIGNING_GUARD_REQUIRED"),
                 (lambda value: value["immutable_files_sha256"].pop("cpu-envelope.json"), "RESOURCE_ENVELOPE_REQUIRED"),
                 (lambda value: value["immutable_files_sha256"].pop("resource-policy.json"), "RESOURCE_ENVELOPE_REQUIRED")]
        for change, code in cases:
            manifest = json.loads(json.dumps(original))
            change(manifest)
            lab.atomic_json(self.path / "manifest.json", manifest)
            (self.path / "manifest.sha256").write_text(lab.digest(self.path / "manifest.json"))
            before = {str(path.relative_to(self.path)): path.read_bytes()
                      for path in self.path.rglob("*") if path.is_file()}
            with self.subTest(code=code), patch.object(lab.subprocess, "run") as query, \
                 patch.object(lab.subprocess, "Popen") as child:
                with self.assertRaisesRegex(lab.LabError, code):
                    lab.Run(self.path)
            query.assert_not_called()
            child.assert_not_called()
            self.assertEqual(before, {str(path.relative_to(self.path)): path.read_bytes()
                                    for path in self.path.rglob("*") if path.is_file()})

    def test_current_cli_refuses_legacy_start_and_frozen_scenario_before_dispatch(self):
        self.minimal_run()
        for command in ["start", "scenario"]:
            with self.subTest(command=command), patch.object(sys, "argv", ["cec-lab", command,
                    "--run-dir", str(self.path), "--name", "vertical"]), \
                 patch.object(sys, "stderr", new_callable=io.StringIO) as stderr, \
                 patch.object(lab.subprocess, "Popen", side_effect=AssertionError("no legacy child")) as child, \
                 patch.object(lab.subprocess, "run", side_effect=AssertionError("no frozen legacy dispatch")) as dispatch:
                self.assertEqual(lab.main(), 1)
                self.assertEqual(json.loads(stderr.getvalue()), {"status":"FAIL",
                    "error":"RUN_ENGINE_GUARD_PROVENANCE"})
                child.assert_not_called()
                dispatch.assert_not_called()

    def test_fresh_init_defaults_to_reviewed_candidate_and_has_no_unguarded_fallback(self):
        # Selection is separate from candidate verification, whose exact pin
        # failures have dedicated tests above. No candidate or engine is executed.
        with patch.object(lab, "reviewed_guard_candidate", return_value={"test":"selection-only"}) as review:
            selected, _ = lab.reference_guard_candidate()
            self.assertEqual(selected, lab.DEFAULT_GUARD_CANDIDATE)
            review.assert_called_once_with(selected, original_lock=ROOT / "artifacts/abci-engine-lock.json")
        missing = self.path / "absent-reviewed-candidate.json"
        destination = self.path / "must-not-create-run"
        args = SimpleNamespace(engine_guard_candidate=None, input=self.path / "must-not-read-plan", run_dir=destination)
        with patch.object(lab, "DEFAULT_GUARD_CANDIDATE", missing), \
             patch.object(lab.subprocess, "Popen", side_effect=AssertionError("missing guard must launch nothing")) as child, \
             patch.object(lab.subprocess, "run", side_effect=AssertionError("missing guard must execute nothing")) as helper:
            with self.assertRaisesRegex(lab.LabError, "UNREVIEWED_ENGINE_GUARD_CANDIDATE"):
                lab.initialize(args)
            self.assertFalse(destination.exists())
            child.assert_not_called()
            helper.assert_not_called()

    def test_current_reference_selects_nsr_logging_candidate_exactly(self):
        self.assertEqual(lab.GUARD_CANDIDATE_SHA256,
            "92595a1d36b1e1ac0b01a0eea623b088279f3d5819fcb1a43523fd4206ee1633")
        self.assertEqual(lab.GUARD_BINARY_SHA256,
            "65cce87bc5ab05342286978f8ad47b27ecfc7d0f33a1ec60bd79a35912e541b2")
        self.assertEqual(lab.DEFAULT_GUARD_CANDIDATE,
            ROOT.parent / "cec-support/evidence/native-guard/nsr-logging-candidate-01/candidate-lock.json")
        self.assertEqual(lab.GUARD_ORIGINAL_LOCK_SHA256,
            "e2baac2cf25f770403d8f7808b877fd1809cd3f9efa146680126a0320b88a097")
        self.assertEqual(lab.GUARD_ORIGINAL_BINARY_SHA256,
            "7208bc199d77a540652ae511eb7bb3d416b9bc3c9e495fd672f6fca6c8ae078c")
        self.assertEqual(lab.GUARD_UPSTREAM_COMMIT, "94d77f9f51a72e2b7d832798859f6222f08028f8")

    def test_current_reference_refuses_historical_candidate_without_fallback(self):
        candidate = self.path / "historical-candidate.json"
        lab.write_new(candidate, b'{"scope":"public pin-boundary fixture; no native run"}')
        # Isolate the historical digest boundary; never read or modify an old run.
        with patch.object(lab, "digest", return_value=
                "48adab4387c976516edb8ee40424058dad9b99141326c4b49760cb6b8ffd570b"), \
             patch.object(lab, "read_json", side_effect=AssertionError("reject before metadata or binary access")) as read:
            with self.assertRaisesRegex(lab.LabError, "^UNREVIEWED_ENGINE_GUARD_CANDIDATE$"):
                lab.reference_guard_candidate(candidate)
            read.assert_not_called()

    def test_storage_provenance_is_fresh_and_capability_exact(self):
        expected = {"request_schema":"cec-native-storage-request-v1",
            "response_schema":"cec-native-storage-response-v1", "snapshot_schema":"cec-native-storage-snapshot-v1",
            "socket_name":"sync-control.sock", "read_only":True}
        first, second = lab.guarded_engine_provenance(), lab.guarded_engine_provenance()
        self.assertEqual(first["schema"], "cec-lab-guarded-engine-v0")
        self.assertEqual(first["native_storage_observation"], expected)
        self.assertIs(first["native_storage_observation"]["read_only"], True)
        self.assertEqual(first["candidate_lock_sha256"], lab.GUARD_CANDIDATE_SHA256)
        self.assertEqual(first["launcher_binary_sha256"], lab.GUARD_BINARY_SHA256)
        self.assertTrue(lab.matches_guarded_engine_provenance(first))
        first["native_storage_observation"]["read_only"] = False
        self.assertEqual(second["native_storage_observation"], expected)
        self.assertEqual(lab.GUARD_NATIVE_STORAGE_OBSERVATION, expected)
        run = self.minimal_run()
        for value in [1, "true", False]:
            with self.subTest(read_only=value):
                guard = lab.guarded_engine_provenance()
                guard["native_storage_observation"]["read_only"] = value
                self.assertFalse(lab.matches_guarded_engine_provenance(guard))
                run.manifest["guarded_engine"] = guard
                lab.atomic_json(self.path / "manifest.json", run.manifest)
                (self.path / "manifest.sha256").write_text(lab.digest(self.path / "manifest.json"))
                with self.assertRaisesRegex(lab.LabError, "^RUN_ENGINE_GUARD_PROVENANCE$"):
                    lab.Run(self.path)
                with self.assertRaisesRegex(lab.LabError, "^REFERENCE_REQUIRES_FULL_NATIVE_SIGNING_GUARD$"):
                    run.require_reference_signing()

    def test_guarded_constructor_requires_unchanged_frozen_guard_files(self):
        run = self.minimal_run()
        run.manifest["guarded_engine"] = lab.guarded_engine_provenance()
        run.manifest["validators"][0]["native_guard_directory"] = "validators/v000/native-guard"
        self.anchor_fixture(run)
        lab.new_directory(self.path / "bin")
        public_files = {
            "guarded-engine-provenance.json": lab.encoded(lab.guarded_engine_provenance()),
            "engine-guard-candidate.json": b'{"scope":"public synthetic constructor boundary fixture"}',
            "original-engine-lock.json": b'{"scope":"public synthetic constructor boundary fixture"}',
            "bin/cometbft": b"public synthetic non-executable original engine stand-in",
            "bin/cec-engine-guard": b"public synthetic non-executable reviewed wrapper stand-in",
        }
        for name, raw in public_files.items():
            lab.write_new(self.path / name, raw)
        original_path = self.path / "bin/cometbft"
        actual_digest = lab.digest
        # This isolates constructor inventory checks after the independently
        # tested reviewed-candidate trust boundary. It executes no stand-in and
        # does not claim native candidate/provenance verification from fake bytes.
        with patch.object(lab, "reviewed_guard_candidate", return_value={}), \
             patch.object(lab, "digest", side_effect=lambda p: lab.GUARD_ORIGINAL_BINARY_SHA256
                          if p == original_path else actual_digest(p)), \
             patch.object(lab.subprocess, "Popen", side_effect=AssertionError("constructor never launches")):
            run.manifest["immutable_files_sha256"].update({name:lab.digest(self.path/name)
                for name in public_files if not name.startswith("bin/")})
            run.manifest["binaries"] = {"engine":{"file":"bin/cometbft", "sha256":lab.GUARD_ORIGINAL_BINARY_SHA256},
                "engine_guard":{"file":"bin/cec-engine-guard", "sha256":lab.digest(self.path/"bin/cec-engine-guard")}}
            lab.atomic_json(self.path / "manifest.json", run.manifest)
            (self.path / "manifest.sha256").write_text(lab.digest(self.path / "manifest.json"))
            self.assertEqual(lab.Run(self.path).manifest["guarded_engine"], lab.guarded_engine_provenance())
            for name in ["guarded-engine-provenance.json", "engine-guard-candidate.json", "original-engine-lock.json",
                         "bin/cec-engine-guard"]:
                path = self.path/name
                with self.subTest(file=name, mutation="missing"):
                    retained = path.with_name(path.name+".retained")
                    path.rename(retained)
                    try:
                        with self.assertRaises((FileNotFoundError, lab.LabError)):
                            lab.Run(self.path)
                    finally:
                        retained.rename(path)
                with self.subTest(file=name, mutation="changed"):
                    original = path.read_bytes()
                    path.write_bytes(original+b" ")
                    try:
                        with self.assertRaisesRegex(lab.LabError, "IMMUTABLE_ARTIFACT_CHANGED|RUN_BINARY_CHANGED"):
                            lab.Run(self.path)
                    finally:
                        path.write_bytes(original)
                self.assertEqual(lab.Run(self.path).manifest["guarded_engine"], lab.guarded_engine_provenance())

    def test_original_initializer_must_retain_every_provisioned_private_file(self):
        run = self.minimal_run()
        home = self.path / run.manifest["validators"][0]["engine_home"]
        guard = home.parent / "native-guard"
        (guard / "journal.bin").write_bytes(b"explicit synthetic journal; no native signer uses this fixture")
        before = lab.provisioned_native_files(home, guard)
        lab.require_provision_retained(before, home, guard)
        paths = [home / "config/priv_validator_key.json", home / "config/node_key.json",
                 home / "data/priv_validator_state.json", guard / "journal.bin", guard / "owner.lock"]
        for path in paths:
            with self.subTest(file=path.name):
                original = path.read_bytes()
                path.write_bytes(original + b" ")
                with self.assertRaises(lab.LabError):
                    lab.require_provision_retained(before, home, guard)
                path.write_bytes(original)
                lab.require_provision_retained(before, home, guard)
        # Even identical bytes from a replacement file are not the original
        # provisioned inode. Preserve both files in this private test run.
        state = home / "data/priv_validator_state.json"
        state.rename(state.with_suffix(".retained"))
        lab.write_new(state, state.with_suffix(".retained").read_bytes())
        with self.assertRaisesRegex(lab.LabError, "NATIVE_INITIALIZER_REPLACED_PROVISIONED_IDENTITY"):
            lab.require_provision_retained(before, home, guard)

    def test_guarded_manifest_cannot_downgrade_to_original_launcher(self):
        run = self.minimal_run()
        run.manifest["validators"][0]["native_guard_directory"] = "validators/v000/native-guard"
        lab.atomic_json(self.path / "manifest.json", run.manifest)
        (self.path / "manifest.sha256").write_text(lab.digest(self.path / "manifest.json"))
        with self.assertRaisesRegex(lab.LabError, "RUN_ENGINE_GUARD_PROVENANCE"):
            lab.Run(self.path)
        run.manifest["guarded_engine"] = {"schema": "self-selected-unreviewed"}
        lab.atomic_json(self.path / "manifest.json", run.manifest)
        (self.path / "manifest.sha256").write_text(lab.digest(self.path / "manifest.json"))
        with self.assertRaisesRegex(lab.LabError, "RUN_ENGINE_GUARD_PROVENANCE"):
            lab.Run(self.path)

    def test_guarded_private_journal_has_stopped_and_hot_observation_checks(self):
        run = self.minimal_run()
        operator = run.manifest["validators"][0]
        operator["native_guard_directory"] = "validators/v000/native-guard"
        run.manifest["guarded_engine"] = lab.guarded_engine_provenance()
        directory = self.path / operator["native_guard_directory"]
        journal = directory / "journal.bin"
        journal.write_bytes(b"explicit synthetic completed journal")
        initial = journal.read_bytes()
        run.save_native_guard(operator, run.native_state(operator), False, "synthetic_stopped_journal")
        journal.write_bytes(initial + b"x")
        with self.assertRaisesRegex(lab.LabError, "NATIVE_STOPPED_JOURNAL_CHANGED"):
            run.native_preflight(operator)
        journal.write_bytes(initial)
        run.save_native_guard(operator, run.native_state(operator), True, "synthetic_hot_journal")
        for changed in [initial[:-1], b"X" + initial[1:]]:
            journal.write_bytes(changed)
            with self.assertRaisesRegex(lab.LabError, "NATIVE_GUARD_JOURNAL_REGRESSION"):
                run.native_preflight(operator)
        journal.write_bytes(initial)
        self.assertEqual(run.native_preflight(operator)["private_journal"]["sha256"], lab.digest(journal))


if __name__ == "__main__":
    unittest.main()
