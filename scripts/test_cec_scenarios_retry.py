#!/usr/bin/env python3
"""S02b synthetic component checks. No wallet, node, proof, or native execution.

Twelve selectors / 24 required cases. Test directories and captures are retained.
Set CEC_SCENARIO_TEST_ROOT to a new owned private attempt's test directory.
"""
from __future__ import annotations

import base64
import hashlib
import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path
import stat
import subprocess
import tempfile
import types
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]


def load(name, relative):
    loader = importlib.machinery.SourceFileLoader(name, str(ROOT / relative))
    spec = importlib.util.spec_from_loader(name, loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


scenario_module = load("cec_scenarios_retry_subject", "scripts/cec-scenarios.py")
lab = load("cec_scenarios_retry_lab", "scripts/cec-lab")
TERMINAL = "TERMINAL_OR_SUPERSEDED_OPERATION"
CANARY = "UPPERCASE_PRIVATE_SECRET_CANARY"
PAYMENT = b"abc"
# Fixed source-framing vector: 43454300 0500 54582d4944 0100
# 0300000000000000 616263. This is not plain SHA-256(payment).
TX = "1f02a39c3de818a8271fe74d72f193f5dadd230ec343f682d8960bcbb0e0b93e"
SECOND_TX = "2" * 64
VERTICAL_CHECKS = [
    "FAULT_TOLERANT_N4_ROSTER", "CEC_MODE",
    *[f"NODE_{i}_READY_WITH_PROVENANCE" for i in range(4)],
    "RECIPIENT_INITIALLY_UNFUNDED", "SUBMISSION_IS_PENDING_ONLY",
    "OTHER_VALIDATOR_PRECHECKPOINT_RECEIPT", "RECIPIENT_NATIVE_DECRYPT_VERIFY_FINAL",
    "NO_PRECHECKPOINT_RESPEND", "SIGNED_HISTORY_WITNESS_SPENDABLE",
    "CHECKPOINTED_WALLET_RETRY_REFUSED", "ORIGINAL_EXACT_BYTES_NETWORK_REPLAY",
    "GENUINE_RECIPIENT_RESPEND_SUBMITTED", "SECOND_RECIPIENT_NATIVE_VERIFICATION",
    "ALL_NODES_COMMITTED_SAME_PAYMENT_HEIGHT",
]


def completed(code=0, value=None, stdout=None, stderr=b""):
    return subprocess.CompletedProcess([], code,
        stdout if stdout is not None else json.dumps(value or {}).encode(), stderr)


class RetryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        root = Path(os.environ.get("CEC_SCENARIO_TEST_ROOT", ROOT / ".local/cec-scenarios-retry-tests"))
        root.mkdir(mode=0o700, parents=True, exist_ok=True)
        lab.private(root, directory=True)
        cls.root = root

    def new_scenario(self):
        path = Path(tempfile.mkdtemp(prefix=self._testMethodName + "-", dir=self.root))
        for directory in (path / "evidence", path / "wallet-configs"):
            lab.new_directory(directory)
        for name in ("alice", "recipient", "bob"):
            lab.write_new(path / "wallet-configs" / (name + ".json"), b"{}\n")
        capacity = path / "capacity-report.json"
        lab.write_new(capacity, lab.encoded({"max_transaction_bytes": 1024,
                                           "max_api_response_bytes": lab.MAX_RESPONSE}))
        manifest = {
            "run_id": "synthetic-component-only", "mode": "cec", "config_hash_hex": "c" * 64,
            "validators": [{"api_address": f"127.0.0.1:{11000+i}"} for i in range(4)],
            "binaries": {"node": {"sha256": "d" * 64}},
            "immutable_files_sha256": {"capacity-report.json": lab.digest(capacity)},
        }
        run = types.SimpleNamespace(path=path, manifest=manifest, manifest_hash="e" * 64,
                                    binary=lambda role: str(path / "never-executed-wallet"))
        return scenario_module.Scenario(lab, run, "vertical")

    def child(self, scenario, response, command="retry", expected=TERMINAL):
        with patch.object(scenario_module.subprocess, "run", side_effect=[response]) as child:
            value = scenario.wallet("alice", command, expected_error=expected)
        child.assert_called_once()
        self.assertEqual(child.call_args.kwargs["timeout"], 120)
        return value

    def observed(self, scenario):
        return [event for event in scenario.events if event["name"] == "wallet_child"][-1]

    def public(self, scenario, error=None):
        summary = scenario.finish("FAIL" if error else "PASS", error)
        text = json.dumps({"summary": summary, "result": lab.read_json(scenario.directory / "result.json")})
        self.assertNotIn(CANARY, text)
        self.assertNotIn(str(scenario.run.path), text)
        for event in scenario.events:
            self.assertFalse({"stdout", "stderr", "argv", "address", "balances_atomic", "sha256"}
                             & event.keys() if event["name"].startswith("wallet_") else False)
        return text

    def checkpoint(self):
        return {"tx_id_hex": TX, "status": "CHECKPOINTED", "checkpoint_height": 5}

    def artifact(self, **changes):
        return {"tx_id_hex": TX, "kind": "payment", "artifact_b64": base64.b64encode(PAYMENT).decode(), **changes}

    def transport(self, scenario, artifact=None, duplicate=None):
        return patch.object(lab, "request", side_effect=[
            self.artifact() if artifact is None else artifact,
            self.checkpoint() if duplicate is None else duplicate])

    def test_T01_terminal_refusal(self):
        with self.subTest(case="positive_exit"):
            scenario = self.new_scenario()
            self.assertIsNone(self.child(scenario, completed(37, stderr=(TERMINAL + "\n").encode())))
            observation = self.observed(scenario)
            self.assertEqual((observation["returncode"], observation["classification"], observation["code"]),
                             (37, "normal_exit", TERMINAL))
            self.assertTrue(observation["capture_complete"])
            self.assertEqual((scenario.private / "wallet-0001.stderr").read_bytes(), (TERMINAL + "\n").encode())
            self.public(scenario)

    def test_T02_not_a_refusal(self):
        for code, stderr in [(0, TERMINAL), (23, "WALLET_IO_ERROR")]:
            with self.subTest(case=code):
                scenario = self.new_scenario()
                with self.assertRaisesRegex(scenario_module.ScenarioError, "^EXPECTED_WALLET_ERROR_NOT_OBSERVED$"):
                    self.child(scenario, completed(code, stderr=stderr.encode()))
                self.assertEqual(self.observed(scenario)["returncode"], code)
                self.public(scenario, "EXPECTED_WALLET_ERROR_NOT_OBSERVED")

    def test_T03_private_unknown_error(self):
        with self.subTest(case="uppercase_canary"):
            scenario = self.new_scenario()
            with self.assertRaisesRegex(scenario_module.ScenarioError, "^WALLET_RETRY_FAILED$"):
                self.child(scenario, completed(29, stderr=CANARY.encode()), expected=None)
            self.assertEqual(self.observed(scenario)["code"], "WALLET_STDERR_UNCLASSIFIED")
            self.assertEqual(self.observed(scenario)["returncode"], 29)
            self.assertEqual((scenario.private / "wallet-0001.stderr").read_bytes(), CANARY.encode())
            self.public(scenario, "WALLET_RETRY_FAILED")

    def test_T04_private_files(self):
        with self.subTest(case="permissive_umask"):
            previous = os.umask(0)
            try:
                scenario = self.new_scenario()
                self.child(scenario, completed(7, stderr=TERMINAL.encode()))
            finally:
                os.umask(previous)
            for directory in (scenario.directory, scenario.private):
                self.assertEqual(stat.S_IMODE(directory.stat().st_mode), 0o700)
            for suffix in ("stdout", "stderr"):
                self.assertEqual(stat.S_IMODE((scenario.private / f"wallet-0001.{suffix}").stat().st_mode), 0o600)
        for kind in ("existing", "symlink"):
            with self.subTest(case=kind):
                scenario = self.new_scenario()
                target = scenario.private / "wallet-0001.stdout"
                victim = scenario.private / "retained-canary"
                lab.write_new(victim, CANARY.encode())
                if kind == "existing":
                    lab.write_new(target, CANARY.encode())
                else:
                    target.symlink_to(victim)
                with self.assertRaisesRegex(scenario_module.ScenarioError, "^WALLET_DIAGNOSTICS_FAILED$"):
                    self.child(scenario, completed(41, stderr=CANARY.encode()), expected=None)
                observation = self.observed(scenario)
                self.assertEqual((observation["returncode"], observation["diagnostics"], observation["wrapper_failure"]),
                                 (41, "failed", "WALLET_RETRY_FAILED"))
                self.assertEqual(target.read_bytes(), CANARY.encode())
                self.assertEqual(victim.read_bytes(), CANARY.encode())
                self.public(scenario, "WALLET_DIAGNOSTICS_FAILED")

    def test_T05_abnormal_termination(self):
        rows = [
            ("signal", completed(-15, stderr=TERMINAL.encode()), -15, "WALLET_SIGNAL"),
            ("timeout", subprocess.TimeoutExpired([CANARY], 120, output=CANARY.encode(),
                                                   stderr=TERMINAL.encode()), None, "WALLET_TIMEOUT"),
        ]
        for classification, response, code, error in rows:
            with self.subTest(case=classification):
                scenario = self.new_scenario()
                with self.assertRaisesRegex(scenario_module.ScenarioError, "^" + error + "$"):
                    self.child(scenario, response)
                observation = self.observed(scenario)
                self.assertEqual((observation["returncode"], observation["classification"]), (code, classification))
                if classification == "timeout":
                    self.assertFalse(observation["capture_complete"])
                    self.assertEqual((scenario.private / "wallet-0001.stdout").read_bytes(), CANARY.encode())
                self.public(scenario, error)

    def test_T06_malformed_output(self):
        for case, stdout, error in [
            ("oversized", (CANARY + "X" * 65536).encode(), "WALLET_OUTPUT_LIMIT"),
            ("malformed", (CANARY + "{").encode(), "WALLET_JSON_INVALID"),
        ]:
            with self.subTest(case=case):
                scenario = self.new_scenario()
                with self.assertRaisesRegex(scenario_module.ScenarioError, "^" + error + "$"):
                    self.child(scenario, completed(stdout=stdout), command="status", expected=None)
                retained = sum((scenario.private / f"wallet-0001.{suffix}").stat().st_size
                               for suffix in ("stdout", "stderr"))
                self.assertLessEqual(retained, 65536)
                self.assertEqual(self.observed(scenario)["stdout_truncated"], case == "oversized")
                self.assertEqual(self.observed(scenario)["capture_complete"], case != "oversized")
                self.assertIn(CANARY.encode(), (scenario.private / "wallet-0001.stdout").read_bytes())
                self.public(scenario, error)

    def test_T07_success_state_filter(self):
        for state in ("PENDING_UNKNOWN", CANARY):
            with self.subTest(case="supported" if state == "PENDING_UNKNOWN" else "secret_state"):
                scenario = self.new_scenario()
                value = {"state": state, "tx_id_hex": TX, "admission_reported": True, "private": CANARY}
                if state == "PENDING_UNKNOWN":
                    self.assertEqual(self.child(scenario, completed(value=value), command="send", expected=None), value)
                    self.assertEqual(scenario.events[-1]["state"], state)
                    error = None
                else:
                    error = "WALLET_STATE_UNCLASSIFIED"
                    with self.assertRaisesRegex(scenario_module.ScenarioError, "^" + error + "$"):
                        self.child(scenario, completed(value=value), command="send", expected=None)
                self.assertIn(CANARY.encode(), (scenario.private / "wallet-0001.stdout").read_bytes())
                self.public(scenario, error)

    def test_T08_exact_id_binding(self):
        with self.subTest(case="fixed_source_vector"):
            self.assertEqual(scenario_module.payment_transaction_id(PAYMENT), TX)
            self.assertNotEqual(hashlib.sha256(PAYMENT).hexdigest(), TX)
        with self.subTest(case="one_byte_mutation"):
            scenario = self.new_scenario()
            mutated = b"abd"
            self.assertNotEqual(scenario_module.payment_transaction_id(mutated), TX)
            with self.transport(scenario, self.artifact(artifact_b64=base64.b64encode(mutated).decode())) as request:
                with self.assertRaisesRegex(scenario_module.ScenarioError, "^REPLAY_PAYMENT_ID_MISMATCH$"):
                    scenario.replay_checkpointed_payment(1, TX, self.checkpoint())
            request.assert_called_once()
            self.public(scenario, "REPLAY_PAYMENT_ID_MISMATCH")

    def test_T09_duplicate_transport(self):
        with self.subTest(case="one_identical_submission"):
            scenario = self.new_scenario()
            with self.transport(scenario) as request:
                scenario.replay_checkpointed_payment(1, TX, self.checkpoint())
            self.assertEqual(request.call_count, 2)
            self.assertEqual(request.call_args_list[0].args,
                             (scenario.api[1], {"operation": "get_artifact", "tx_id_hex": TX, "kind": "payment"}))
            self.assertEqual(request.call_args_list[1].args,
                             (scenario.api[1], {"operation": "submit_payment", "payment_b64": "YWJj"}))
            self.assertEqual(scenario.checks, [])
            self.assertEqual(scenario.events[-1]["submissions"], 1)
            self.assertTrue(scenario.events[-1]["response_height_matches"])
            self.public(scenario)

    def test_T10_substituted_response(self):
        rows = [
            ("artifact_id", self.artifact(tx_id_hex=SECOND_TX), self.checkpoint(), "REPLAY_ARTIFACT_IDENTITY", 1),
            ("base64", self.artifact(artifact_b64="YWJ!"), self.checkpoint(), "REPLAY_ARTIFACT_ENCODING", 1),
            ("duplicate_id", self.artifact(), {**self.checkpoint(), "tx_id_hex": SECOND_TX}, "REPLAY_DUPLICATE_MISMATCH", 2),
            ("duplicate_status", self.artifact(), {**self.checkpoint(), "status": CANARY}, "REPLAY_DUPLICATE_MISMATCH", 2),
            ("duplicate_height", self.artifact(), {**self.checkpoint(), "checkpoint_height": 6}, "REPLAY_DUPLICATE_MISMATCH", 2),
        ]
        for case, artifact, duplicate, error, count in rows:
            with self.subTest(case=case):
                scenario = self.new_scenario()
                with self.transport(scenario, artifact, duplicate) as request:
                    with self.assertRaisesRegex(scenario_module.ScenarioError, "^" + error + "$"):
                        scenario.replay_checkpointed_payment(1, TX, self.checkpoint())
                self.assertEqual(request.call_count, count)
                self.public(scenario, error)

    def scripted_vertical(self, scenario, failure=None):
        trace, counts = [], {}

        def count(key):
            counts[key] = counts.get(key, 0) + 1
            return counts[key]

        def child(argv, **kwargs):
            command, name = argv[1], Path(argv[3]).name.split("-api")[0]
            trace.append(("wallet", name, command))
            nth = count((name, command))
            self.assertEqual(kwargs["timeout"], 120)
            if command == "address":
                return completed(value={"address": CANARY})
            if command == "status":
                return completed(value={"balances_atomic": {"SPENDABLE": "0" if nth == 1 else "40",
                                                             "FINAL_NOT_YET_SPENDABLE": "0"}})
            if command == "scan":
                return completed(value={"state": "INDEPENDENT_SCAN_COMPLETE"})
            if command == "retry":
                return completed(19, stderr=("WALLET_IO_ERROR" if failure == "terminal" else TERMINAL).encode())
            if command == "send":
                if name == "recipient" and nth == 1:
                    return completed(11, stderr=b"INSUFFICIENT_SPENDABLE_NOTES\n")
                return completed(value={"tx_id_hex": TX if name == "alice" else SECOND_TX,
                                        "state": "PENDING_UNKNOWN", "admission_reported": True})
            if command == "receive":
                return completed(value={"tx_id_hex": TX if name == "recipient" else SECOND_TX,
                                        "state": "FINAL_NOT_YET_SPENDABLE", "receipt_independently_verified": True})
            self.fail("unexpected synthetic wallet command")

        def request(address, body, **kwargs):
            operation = body["operation"]
            trace.append(("request", scenario.api.index(address), operation, body.get("kind")))
            if operation == "get_health":
                return {"ready": True, "signing_halted": False, "config_hash_hex": "c" * 64,
                        "version_hashes": {"node_binary_sha256": "d" * 64},
                        "disk": {"available_bytes": 101 * 1024**3}, "height": count("health")}
            if operation == "get_payment_status":
                tx = body["tx_id_hex"]
                n = count(("status", tx))
                return {"tx_id_hex": tx, "status": "FINAL_NOT_YET_SPENDABLE" if n == 1 else "CHECKPOINTED",
                        "checkpoint_height": 5 if tx == TX else 6}
            if operation == "get_artifact":
                return self.artifact() if body["kind"] == "payment" else {"artifact_b64": "cmVjZWlwdA=="}
            if operation == "submit_payment":
                self.assertEqual(body["payment_b64"], "YWJj")
                return {**self.checkpoint(), "checkpoint_height": 6} if failure == "duplicate" else self.checkpoint()
            self.fail("unexpected synthetic transport operation")

        with patch.object(scenario_module.subprocess, "run", side_effect=child), patch.object(lab, "request", side_effect=request):
            try:
                scenario.run_vertical()
            except scenario_module.ScenarioError as error:
                return trace, str(error)
        return trace, None

    def test_T11_vertical_order(self):
        with self.subTest(case="scripted_n4"):
            scenario = self.new_scenario()
            trace, error = self.scripted_vertical(scenario)
            self.assertIsNone(error)
            self.assertEqual([c["name"] for c in scenario.checks], VERTICAL_CHECKS)
            self.assertEqual(len(scenario.checks), 17)
            send = trace.index(("wallet", "alice", "send"))
            self.assertEqual(trace[send + 1:send + 6], [
                ("request", 1, "get_payment_status", None), ("request", 1, "get_artifact", "receipt"),
                ("wallet", "recipient", "receive"), ("wallet", "recipient", "send"),
                ("request", 1, "get_payment_status", None)])
            retry = trace.index(("wallet", "alice", "retry"))
            self.assertEqual(trace[retry:retry + 4], [
                ("wallet", "alice", "retry"), ("request", 1, "get_artifact", "payment"),
                ("request", 1, "submit_payment", None), ("wallet", "recipient", "send")])
            self.assertEqual(sum(r[0] == "wallet" and r[2] == "send" for r in trace), 3)
            self.assertEqual(sum(r[0] == "wallet" and r[2] == "retry" for r in trace), 1)
            self.assertEqual(sum(r[0] == "request" and r[2] == "submit_payment" for r in trace), 1)
            self.public(scenario)

    def test_T12_stop_on_error(self):
        for failure, expected, checks in [("terminal", "EXPECTED_WALLET_ERROR_NOT_OBSERVED", 12),
                                          ("duplicate", "REPLAY_DUPLICATE_MISMATCH", 13)]:
            with self.subTest(case=failure):
                scenario = self.new_scenario()
                trace, error = self.scripted_vertical(scenario, failure)
                self.assertEqual(error, expected)
                self.assertEqual(len(scenario.checks), checks)
                self.assertEqual(sum(r == ("wallet", "recipient", "send") for r in trace), 1)
                retry = [e for e in scenario.events if e["name"] == "wallet_child" and e["command"] == "retry"]
                self.assertEqual(len(retry), 1)
                self.assertEqual(retry[0]["returncode"], 19)
                self.assertEqual(retry[0]["diagnostics"], "retained")
                if failure == "terminal":
                    self.assertNotIn(("request", 1, "submit_payment", None), trace)
                else:
                    self.assertFalse(scenario.events[-1]["response_height_matches"])
                self.public(scenario, error)


if __name__ == "__main__":
    unittest.main()
