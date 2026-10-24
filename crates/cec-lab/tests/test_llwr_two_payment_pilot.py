"""Synthetic pilot/controller regressions; no native or real-wallet authority."""
from __future__ import annotations

import copy
import base64
import hashlib
import importlib.machinery
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch


ROOT = Path(__file__).resolve().parents[3]


def load(relative, name):
    loader = importlib.machinery.SourceFileLoader(name, str(ROOT / relative))
    spec = importlib.util.spec_from_loader(name, loader)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    loader.exec_module(module)
    return module


class OriginalPopulationGuards(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.benchmark = load("scripts/cec_llwr_support.py", "pilot_current_workload")
        cls.finalizer = load("scripts/cec-llwr-native-finalizer.py", "pilot_current_finalizer")

    def test_original_m4_requires_exact_thousand_measured_actions(self):
        cell = next(c for c in self.benchmark.healthy_cells() if c["cell"] == "M4")
        self.assertEqual(sum(a["sample"] == "measured" for a in cell["actions"]), 1000)
        self.assertEqual(sum(a["sample"] == "warmup" for a in cell["actions"]), 1)
        self.assertEqual(len(cell["actions"]), 1001)
        self.assertEqual(cell["offered_interval_ms"], 250000)

    def test_two_effects_cannot_satisfy_original_healthy_finalizer(self):
        module = Mock()
        module.read.side_effect = [
            {"block": {"data": {"txs": []}}},
            {"schema": "synthetic-public-data"},
        ]
        module.cells.return_value = []
        module.shape.return_value = {"expected_full_effects": 1129}
        got = {"unique_effects": 2, "unknown_monetary_outcomes": 0}
        module.monetary_census.return_value = (got, None)
        config = {"recipe": "healthy_b1", "controller_output_directory": "/synthetic/output"}
        run = Mock(path=Path("/synthetic/run"))
        with self.assertRaisesRegex(self.finalizer.Refused, "NATIVE_HEALTHY_POPULATION"):
            self.finalizer.census(config, Mock(), module, {}, {"monetary_census": got},
                                  run, {"height": 1, "evidence": "evidence/synthetic"})


class PilotComponentTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pilot = load("scripts/cec-llwr-two-payment-pilot.py", "two_payment_pilot_subject")

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.root.chmod(0o700)
        self.run = Mock(path=self.root)
        self.p1, self.p2, self.old, self.extra = (f"{i:064x}" for i in range(1, 5))
        self.before = {self.old: {"height": 1, "payment_sha256": "a" * 64}}
        self.after = {**self.before, self.p1: {"height": 2}, self.p2: {"height": 3}}

    def current_replay_fixture(self):
        T = self.pilot
        source = self.root / "current-source.rs"
        source.write_bytes(b"PUBLIC_SYNTHETIC_CURRENT_SOURCE")
        source.chmod(0o600)
        pins = {source.name: T.digest(source)}
        binaries = self.root / "bin"
        binaries.mkdir(mode=0o700)
        roles, manifest_roles = {}, {}
        for role in ("generator", "helper"):
            image = binaries / role
            image.write_bytes(("PUBLIC_NOT_EXECUTABLE_" + role).encode())
            image.chmod(0o400)
            roles[role] = {"sha256": T.digest(image), "bytes": image.stat().st_size}
            manifest_roles[role] = {"file": "bin/" + role, "sha256": roles[role]["sha256"]}
        run = Mock(path=self.root, manifest={"binaries": manifest_roles})
        run.binary.side_effect = lambda role: str(self.root / manifest_roles[role]["file"])
        runtime = {"roles": copy.deepcopy(roles), "provenance": {"source_manifest": dict(pins)}}
        candidate = copy.deepcopy(runtime)
        store = Mock()
        store.select.return_value = (None, runtime)
        return pins, run, runtime, candidate, store

    def check_current_replay(self, fixture, *, controller=False):
        T = self.pilot
        pins, run, runtime, candidate, store = fixture
        with patch.object(T, "sources", return_value=pins), \
                patch.object(T.C, "compiled_inventory", return_value=pins), \
                patch.object(T.C, "ROOT", self.root), \
                patch.object(T.C, "load", return_value=SimpleNamespace(Store=Mock(return_value=store))):
            value = {"runtime_build": "synthetic-current-runtime"}
            if controller:
                with patch.object(T, "read") as read, patch.object(T, "atomic") as write, \
                        patch.object(T.signal, "setitimer") as timer:
                    try:
                        T.controller_phases(value, run, store, candidate, Mock())
                    finally:
                        read.assert_not_called()
                        write.assert_not_called()
                        timer.assert_not_called()
                        run.start.assert_not_called()
                        run.verify.assert_not_called()
            else:
                return T.require_current_replay(value, run, candidate)

    def test_current_replay_accepts_original_current_images_without_substitution(self):
        fixture = self.current_replay_fixture()
        self.assertEqual(self.check_current_replay(fixture), fixture[2]["roles"])
        fixture[1].start.assert_not_called()
        fixture[1].verify.assert_not_called()

    def test_old_runtime_role_refuses_before_controller_mutation_or_verification(self):
        fixture = self.current_replay_fixture()
        fixture[2]["roles"]["generator"]["sha256"] = "0" * 64
        with self.assertRaisesRegex(self.pilot.Refused, "PILOT_CURRENT_RUNTIME_ROLE"):
            self.check_current_replay(fixture, controller=True)

    def test_old_runtime_source_claim_refuses_without_replay(self):
        fixture = self.current_replay_fixture()
        fixture[2]["provenance"]["source_manifest"]["current-source.rs"] = "0" * 64
        with self.assertRaisesRegex(self.pilot.Refused, "COMPLETE_COMPILED_PROVENANCE_REQUIRED"):
            self.check_current_replay(fixture, controller=True)

    def test_original_manifest_or_dispatch_substitution_refuses(self):
        for change in ("manifest", "dispatch"):
            with self.subTest(change=change), tempfile.TemporaryDirectory() as directory:
                previous = self.root
                self.root = Path(directory)
                self.root.chmod(0o700)
                try:
                    fixture = self.current_replay_fixture()
                    if change == "manifest":
                        fixture[1].manifest["binaries"]["generator"]["sha256"] = "0" * 64
                    else:
                        fixture[1].binary.side_effect = lambda _: "/synthetic/substituted-current-image"
                    with self.assertRaises(self.pilot.Refused):
                        self.check_current_replay(fixture, controller=True)
                finally:
                    self.root = previous

    def test_schema_refuses_missing_extra_and_wrong_schema_before_authority(self):
        T = self.pilot
        value = dict.fromkeys(("schema", "goal", "attempt_id", "run_directory", "run_id",
                              "manifest_sha256", "output_directory", "socket_root", "runtime_build",
                              "candidate_build", "driver_plan", "source_sha256", "historical_capture",
                              "historical_known_effects", "protected_wallet_files", "phase_budgets", "allowance_reference", "authorization_extension"))
        value.update(schema=T.SCHEMA, goal="CEC-LLWR-v1.0", attempt_id=T.ATTEMPT,
                     phase_budgets=T.PHASES)
        missing = copy.deepcopy(value)
        missing.pop("driver_plan")
        for changed in (missing, dict(value, unexpected=True), dict(value, schema="other"),
                        dict(value, phase_budgets=dict(T.PHASES, driver_seconds=T.PHASES["driver_seconds"]+1))):
            with self.subTest(change=changed), patch.object(T.C, "private"), \
                    patch.object(T, "read", return_value=changed), \
                    patch.object(T, "sources") as sources, \
                    patch.object(T, "ledger_check") as ledger:
                with self.assertRaisesRegex(T.Refused, "PILOT_PLAN_SCHEMA"):
                    T.preflight(SimpleNamespace(plan=self.root / "plan", attempt_ledger=self.root / "ledger"))
                sources.assert_not_called()
                ledger.assert_not_called()

    def test_runtime_argv_forwards_exact_plan_and_socket_root(self):
        value = {"driver_plan": {"path": "/synthetic/private plan.json"},
                 "socket_root": "/synthetic/socket"}
        self.assertEqual(self.pilot.runtime_argv(value, Path("/synthetic/image")),
                         ["/synthetic/image", "--pilot-plan", "/synthetic/private plan.json",
                          "--socket-root", "/synthetic/socket"])

    def test_phase_reserves_fit_absolute_deadline(self):
        p = self.pilot.PHASES
        self.assertEqual(p["startup_authentication_seconds"], 450)
        self.assertEqual(p["live_finalization_seconds"], 450)
        self.assertLessEqual(p["controller_seconds"] + 75, 2500)
        self.assertLessEqual(p["startup_authentication_seconds"] + p["driver_seconds"]
                             + p["driver_supervision_cleanup_seconds"] + p["live_finalization_seconds"]
                             + p["native_cleanup_seconds"], p["controller_seconds"])
        self.assertLessEqual(p["driver_seconds"], 1320)
        self.assertEqual(p["offline_finalization_seconds"], 800)
        self.assertLessEqual(2500 + p["offline_finalization_seconds"]
                             + 2 * p["runner_cleanup_seconds"] + p["publication_seconds"],
                             p["absolute_seconds"])
        self.assertEqual(p["absolute_seconds"], 3600)

    def test_accounting_requires_two_distinct_new_authorizations(self):
        T = self.pilot
        for ids in ([self.p1], [self.p1, self.p1], [self.old, self.p2]):
            with self.subTest(ids=ids), self.assertRaisesRegex(T.Refused, "PILOT_DISTINCT_NEW_AUTHORIZATIONS"):
                T.account_delta(self.before, self.after, ids, [])

    def test_accounting_complete_two_effects(self):
        result = self.pilot.account_delta(self.before, self.after, [self.p1, self.p2], [])
        self.assertEqual((result["status"], result["planned"], result["complete"], result["unknown"]),
                         ("PASS", 2, 2, 0))
        self.assertEqual((result["new_effects"], result["pilot_effects"], result["pilot_fees_atomic"]),
                         (2, 2, "2"))

    def test_accounting_missing_pilot_stays_partial(self):
        after = dict(self.after)
        after.pop(self.p2)
        result = self.pilot.account_delta(self.before, after, [self.p1, self.p2], [])
        self.assertEqual((result["status"], result["complete"], result["unknown"]), ("PARTIAL", 1, 1))

    def test_accounting_partitions_known_historical_effect(self):
        after = {**self.after, self.extra: {"height": 3}}
        result = self.pilot.account_delta(self.before, after, [self.p1, self.p2], [self.extra])
        self.assertEqual(result["status"], "PASS")
        self.assertEqual((result["new_effects"], result["pilot_effects"], result["historical_new_effects"],
                          result["unexplained_new_effects"]), (3, 2, 1, 0))
        self.assertEqual((result["new_fees_atomic"], result["historical_new_fees_atomic"]), ("3", "1"))

    def test_accounting_unexplained_effect_stays_partial(self):
        result = self.pilot.account_delta(self.before, {**self.after, self.extra: {"height": 3}},
                                          [self.p1, self.p2], [])
        self.assertEqual((result["status"], result["complete"], result["unexplained_new_effects"]),
                         ("PARTIAL", 2, 1))
        self.assertEqual(result["unknown_ids"], [self.extra])

    def test_accounting_removed_or_modified_retained_effect_refuses(self):
        for after in ({self.p1: {}, self.p2: {}}, {**self.after, self.old: {"height": 99}}):
            with self.subTest(after=after), self.assertRaisesRegex(self.pilot.Refused, "PILOT_LEDGER_REWOUND"):
                self.pilot.account_delta(self.before, after, [self.p1, self.p2], [])

    def prefix_fixture(self):
        before = {"height": 2, "validators": 9, "evidence": "evidence/before"}
        after = {"height": 3, "validators": 9, "evidence": "evidence/after"}
        for capture in (before, after):
            for operator in range(9):
                directory = self.root / capture["evidence"] / f"v{operator:03}"
                directory.mkdir(parents=True, mode=0o700)
                for height in range(1, capture["height"] + 1):
                    for kind in ("block", "commit"):
                        path = directory / f"{kind}-{height}.json"
                        path.write_text(json.dumps({"kind": kind, "height": height, "DATA": "synthetic"}))
                        path.chmod(0o600)
        return before, after

    def test_prefix_byte_identical_synthetic_json_requires_authentication(self):
        before, after = self.prefix_fixture()
        with self.assertRaisesRegex(self.pilot.Refused, "PILOT_PREFIX_AUTHENTICATION_REQUIRED"):
            self.pilot.retained_prefix(self.run, before, after)

    def test_prefix_refuses_each_operator_block_or_commit_at_retained_tip(self):
        before, after = self.prefix_fixture()
        for operator in range(9):
            for kind in ("block", "commit"):
                path = self.root / after["evidence"] / f"v{operator:03}" / f"{kind}-2.json"
                original = path.read_bytes()
                path.write_bytes(b"CHANGED_SYNTHETIC_DATA")
                with self.subTest(operator=operator, kind=kind), \
                        self.assertRaisesRegex(self.pilot.Refused, "PILOT_PREFIX_AUTHENTICATION_REQUIRED"):
                    self.pilot.retained_prefix(self.run, before, after)
                path.write_bytes(original)

    def test_prefix_missing_capture_cannot_pass(self):
        before, after = self.prefix_fixture()
        (self.root / after["evidence"] / "v008/commit-2.json").unlink()
        with self.assertRaisesRegex(self.pilot.Refused, "PILOT_PREFIX_AUTHENTICATION_REQUIRED"):
            self.pilot.retained_prefix(self.run, before, after)

    def test_prefix_refuses_rewind_or_incomplete_roster(self):
        before, after = self.prefix_fixture()
        for changed in (dict(after, height=1), dict(after, validators=8)):
            with self.subTest(changed=changed), self.assertRaisesRegex(self.pilot.Refused, "PILOT_PREFIX_HEIGHT"):
                self.pilot.retained_prefix(self.run, before, changed)

    def payload_fixture(self, entries, burned=None):
        directory = self.root / "evidence/capture/v000"
        directory.mkdir(parents=True, mode=0o700, exist_ok=True)
        envelope = {"block": {"data": {"txs": [base64.b64encode(x).decode() for x in entries]}}}
        path = directory / "block-1.json"
        path.write_text(json.dumps(envelope))
        path.chmod(0o600)
        return {"status": "PASS", "validators": 9, "height": 1, "evidence": "evidence/capture",
                "verified": {"burned_atomic": str(len(entries) if burned is None else burned)}}

    @staticmethod
    def framed_data(payment):
        receipt = len(payment).to_bytes(4, "little") + payment
        return len(receipt).to_bytes(4, "little") + receipt

    @staticmethod
    def synthetic_orchard_shape():
        # Fixed-layout codec DATA only. No proof/signature verifier is mocked as passing.
        payment = bytearray(115 + 1682)
        payment[116:124] = (1).to_bytes(8, "little", signed=True)
        payment[115 + 41] = 2
        for index in range(2):
            offset = 115 + 42 + index * 820
            payment[offset + 32:offset + 64] = bytes([index + 10]) * 32
            payment[offset + 96:offset + 128] = bytes([index + 12]) * 32
        return bytes(payment)

    def test_payload_data_projection_binds_payment_bytes_and_fixed_fee_count(self):
        payment = self.synthetic_orchard_shape()
        capture = self.payload_fixture([self.framed_data(payment)])
        with patch.object(self.pilot.C.k, "native_entry_id", return_value=self.p1):
            self.assertEqual(self.pilot.payloads(self.run, capture),
                             {self.p1: {"height": 1, "payment_sha256": hashlib.sha256(payment).hexdigest(),
                                        "fee_atomic": 1, "nullifiers": ["0a" * 32, "0b" * 32],
                                        "commitments": ["0c" * 32, "0d" * 32]}})

    def test_payload_duplicate_effect_refuses(self):
        raw = self.framed_data(self.synthetic_orchard_shape())
        capture = self.payload_fixture([raw, raw])
        with patch.object(self.pilot.C.k, "native_entry_id", return_value=self.p1), \
                self.assertRaisesRegex(self.pilot.Refused, "PILOT_DUPLICATE_MONETARY_EFFECT"):
            self.pilot.payloads(self.run, capture)

    def test_payload_fee_mismatch_or_unsigned_capture_refuses(self):
        capture = self.payload_fixture([self.framed_data(self.synthetic_orchard_shape())], burned=2)
        with patch.object(self.pilot.C.k, "native_entry_id", return_value=self.p1), \
                self.assertRaisesRegex(self.pilot.Refused, "PILOT_GLOBAL_FIXED_FEE_CENSUS"):
            self.pilot.payloads(self.run, capture)
        with self.assertRaisesRegex(self.pilot.Refused, "PILOT_SIGNED_CAPTURE"):
            self.pilot.payloads(self.run, dict(capture, status="UNKNOWN"))

    def test_live_finalization_retains_primary_failure_when_capture_fails(self):
        result = {"status": "FAIL", "failure_code": "SYNTHETIC_PRIMARY_FAILURE"}
        self.run.verify.side_effect = self.pilot.Refused("SYNTHETIC_CAPTURE_FAILURE")
        with patch.object(self.pilot.signal, "setitimer"), patch.object(self.pilot, "require_current_replay"):
            self.pilot.live_finalize({"output_directory": str(self.root)}, self.run, result, Mock(),
                                     self.pilot.time.monotonic() + 60)
        self.assertEqual(result["failure_code"], "SYNTHETIC_PRIMARY_FAILURE")
        self.assertEqual(result["census_failure_code"], "SYNTHETIC_CAPTURE_FAILURE")
        self.assertIn("live_finalization_finished_monotonic_ns", result)

    def test_cleanup_error_never_promotes_failed_result(self):
        result = {"status": "FAIL", "failure_code": "SYNTHETIC_PRIMARY_FAILURE"}
        with patch.object(self.pilot.signal, "setitimer"), patch.object(self.pilot.C, "load"), \
                patch.object(self.pilot.C, "stop_owned", return_value=["synthetic_stop_error"]) as stop:
            self.pilot.cleanup(self.run, result, self.pilot.time.monotonic() + 60)
        stop.assert_called_once()
        self.assertEqual((result["status"], result["cleanup"]), ("FAIL", "FAILED"))
        self.assertEqual(result["failure_code"], "SYNTHETIC_PRIMARY_FAILURE")

    def test_inner_startup_failure_still_attempts_final_capture_and_owned_cleanup(self):
        T = self.pilot
        value = {"output_directory": str(self.root)}
        result = {"status": "RUNNING", "cleanup": "PENDING"}
        self.run.start.side_effect = T.Refused("SYNTHETIC_START_FAILURE")
        self.run.verify.side_effect = T.Refused("SYNTHETIC_CAPTURE_FAILURE")
        supervisor=Mock()
        supervisor.cleanup.return_value=dict(errors=[],remaining_owned=0,census_complete=True)
        libc = Mock()
        libc.prctl.return_value = 0
        with patch.object(T, "preflight", return_value=(value, self.run, Mock(), {})), \
                patch.object(T, "require_current_replay"), \
                patch.object(T.C.b, "require_isolated_namespace"), \
                patch("subprocess.run", return_value=SimpleNamespace(returncode=0)) as launch, \
                patch.object(T.ctypes, "CDLL", return_value=libc), patch.object(T.C, "load",return_value=supervisor), \
                patch.object(T, "read", return_value=result), patch.object(T, "atomic"), \
                patch.object(T.signal, "signal"), patch.object(T.signal, "setitimer"), \
                patch.object(T.C, "stop_owned", return_value=[]) as stop:
            code = T.inner(SimpleNamespace(parent_netns="1:2"))
        self.assertEqual(code, 1)
        self.run.verify.assert_called_once()
        stop.assert_called_once()
        launch.assert_called_once()
        self.assertEqual(result["failure_code"], "SYNTHETIC_START_FAILURE")
        self.assertEqual(result["census_failure_code"], "SYNTHETIC_CAPTURE_FAILURE")
        self.assertEqual(result["cleanup"], "STOPPED_REAPED")

    def inner_prefix_actor_fixture(self, failed):
        T=self.pilot
        value={"output_directory":str(self.root),"source_sha256":{},"historical_capture":{"height":541,"validators":9},
               "driver_plan":{"path":"/synthetic/bound-driver-plan.json"},"socket_root":"/synthetic/ipc"}
        result={"status":"RUNNING","cleanup":"PENDING"}
        self.run.verify.return_value={"height":548,"validators":9}
        candidate={"roles":{"generator":{"sha256":"a"*64,"bytes":1},T.ROLE:{"sha256":"b"*64,"bytes":1}}}
        store=Mock();store.verify.return_value=Path("/synthetic/immutable-generator")
        auth=object.__new__(T.PREFIX.Session);auth.run=self.run.path
        auth.compare=Mock(side_effect=T.PREFIX.Refused("PREFIX_AUTHENTICATION") if failed else None,
                          return_value={"status":"PASS"})
        supervisor=Mock();supervisor.isolated_supervise.return_value={"failure":None,"exit_code":0,
            "cleanup":{"remaining_owned":0,"census_complete":True},"resources_closed":True}
        libc=Mock();libc.prctl.return_value=0
        with patch.object(T,"preflight",return_value=(value,self.run,store,candidate)), \
             patch.object(T,"require_current_replay"), \
             patch.object(T.C.b,"require_isolated_namespace"), \
             patch("subprocess.run",return_value=SimpleNamespace(returncode=0)), \
             patch.object(T.ctypes,"CDLL",return_value=libc), \
             patch.object(T.C,"load",return_value=supervisor), \
             patch.object(T,"read",return_value=result),patch.object(T,"atomic"), \
             patch.object(T.signal,"signal"),patch.object(T.signal,"setitimer"), \
             patch.object(T,"prefix_session",return_value=auth), \
             patch.object(T,"live_finalize") as final,patch.object(T,"cleanup") as cleanup:
            code=T.inner(SimpleNamespace(parent_netns="1:2"))
        auth.compare.assert_called_once_with(value["historical_capture"],self.run.verify.return_value)
        final.assert_called_once();cleanup.assert_called_once()
        return supervisor,result,code,value

    def test_valid_newer_authenticated_prefix_continues_to_exact_actor_interface(self):
        supervisor,result,code,value=self.inner_prefix_actor_fixture(False)
        supervisor.isolated_supervise.assert_called_once()
        argv=supervisor.isolated_supervise.call_args.args[0]
        self.assertEqual(argv[1:],["--pilot-plan",value["driver_plan"]["path"],"--socket-root",value["socket_root"]])
        self.assertEqual(supervisor.isolated_supervise.call_args.args[4],self.pilot.PHASES["driver_seconds"])
        self.assertEqual(result["status"],"PASS")

    def test_failed_authenticated_prefix_prevents_actor_work_and_preserves_failure(self):
        supervisor,result,code,_=self.inner_prefix_actor_fixture(True)
        supervisor.isolated_supervise.assert_not_called()
        self.assertEqual(code,1)
        self.assertEqual(result["failure_code"],"PREFIX_AUTHENTICATION")
        self.assertEqual(result["status"],"FAIL")

    def census_fixture(self):
        before = {"height": 1, "validators": 9, "tag": "before"}
        final = {"height": 3, "validators": 9, "tag": "final"}
        historical = {"height": 1, "validators": 9, "tag": "historical"}
        scenario = {"historical_capture": historical, "historical_known_effects": [],
                    "output_directory": str(self.root), "driver_plan": {"path": str(self.root / "plan.json")}}
        driver = {"amounts_atomic": [50, 49], "changes_atomic": [48, 0], "fee_atomic": 1,
                  "funding_value_atomic": 99,
                  "funding_origin_hex": "0" * 64}
        documents = {"plan.json": driver, "requests.json": {},
                     "trace.json": {"planned": 2, "observations": [
                         {"tx_id_hex": self.p1, "status": "PASS"},
                         {"tx_id_hex": self.p2, "status": "PASS"}]}}
        for index, tx in enumerate((self.p1, self.p2)):
            amount, change = driver["amounts_atomic"][index], driver["changes_atomic"][index]
            nullifier = f"{index + 10:064x}"
            held = {"command_id": f"synthetic-command-{index}", "kind": "Send",
                    "payload_sha256": "a" * 64, "outbox_sha256": "b" * 64,
                    "transaction_id_hex": tx,
                    "input_origins_hex": [driver["funding_origin_hex"] if index == 0 else self.p1],
                    "input_nullifiers_hex": [nullifier], "owned_input_value_atomic": str(amount + change + 1),
                    "internal_counter_digest": "c" * 64, "external_counter_digest": "d" * 64,
                    "payment_amount_atomic": amount, "change_amount_atomic": change, "fee_atomic": 1,
                    "owned_input_count": 1, "reservation_owned_count": 1, "authenticated_spent_count": 0}
            documents[f"held-{index}.json"] = held
            documents[f"completed-command-{index}.json"] = dict(held, authenticated_spent_count=1,
                                                                 input_spenders_hex=[tx])
            documents[f"recipient-{index}.json"] = {"notes": [
                {"origin_hex": tx, "value_atomic": amount, "witness_verified": True,
                 "spent_by_hex": None, "reserved": False, "sealed": False,
                 "nullifier_hex": f"{index + 11:064x}", "commitment_hex": f"{index + 12:064x}"}]}
            documents[f"baseline-{index}.json"] = {"next_receiver": [2] + [0] * 10,
                                                      "next_change": [0] * 11}
            documents[f"held-inventory-{index}.json"] = {"next_receiver": [2] + [0] * 10,
                                                           "next_change": [1 if change else 0] + [0] * 10}
        final_map = copy.deepcopy(self.after)
        for index, tx in enumerate((self.p1, self.p2)):
            final_map[tx].update(payment_sha256="b" * 64, fee_atomic=1,
                                 nullifiers=documents[f"held-{index}.json"]["input_nullifiers_hex"][:],
                                 commitments=[documents[f"recipient-{index}.json"]["notes"][0]["commitment_hex"]])
        change_commitment = "e" * 64
        final_map[self.p1]["commitments"].append(change_commitment)
        for index in range(3):
            notes = []
            if index == 0:
                notes = [{"value_atomic": 48, "origin_hex": self.p1, "commitment_hex": change_commitment,
                          "spent_by_hex": None, "witness_verified": True, "reserved": False, "sealed": False}]
            elif index == 2:
                notes = copy.deepcopy(documents["recipient-1.json"]["notes"])
            documents[f"final-wallet-{index}.json"] = {"active_ordinary": 0, "active_recovery": 0,
                                                        "unspent_lock_count": 0, "notes": notes}
        maps = {"historical": self.before, "before": self.before, "final": final_map}
        return scenario, {"before_signed_replay": before}, final, documents, maps

    def synthetic_census(self, fixture, evidence_pins=None, protected=None):
        scenario, native, final, documents, maps = fixture
        with patch.object(self.pilot, "retained_prefix", return_value={"status": "PASS"}), \
                patch.object(self.pilot, "payloads", side_effect=lambda run, capture: maps[capture["tag"]]), \
                patch.object(self.pilot, "read", side_effect=lambda path: documents[Path(path).name]), \
                patch.object(self.pilot, "request_census", return_value={"status": "PASS"}), \
                patch.object(self.pilot, "census_input_pins", side_effect=evidence_pins or [{}, {}]), \
                patch.object(self.pilot, "verify_protected_wallets", side_effect=protected or [{"status": "PASS"}] * 2):
            return self.pilot.census(scenario, native, self.run, final)

    def test_census_binds_actual_p1_output_value_and_zero_change_counter(self):
        result = self.synthetic_census(self.census_fixture())
        self.assertEqual(result["status"], "PASS")
        self.assertTrue(result["successor_consumes_actual_P1_output"])
        self.assertTrue(result["final_receiver_spendability"])
        self.assertEqual([x["change_output_expected"] for x in result["financial"]], [True, False])
        self.assertEqual([x["actual_inclusion_height"] for x in result["financial"]], [2, 3])
        self.assertEqual(result["final_wallet_available_atomic"], ["48", "0", "49"])
        self.assertTrue(result["final_value_conservation"])

    def test_census_wrong_p1_received_nullifier_refuses_alternate_input(self):
        fixture = self.census_fixture()
        documents = fixture[3]
        for name in ("held-1.json", "completed-command-1.json"):
            documents[name]["input_nullifiers_hex"] = ["f" * 64]
        fixture[4]["final"][self.p2]["nullifiers"] = ["f" * 64]
        with self.assertRaisesRegex(self.pilot.Refused, "PILOT_SUCCESSOR_EXACT_RECEIVED_OUTPUT"):
            self.synthetic_census(fixture)

    def test_census_zero_change_internal_draw_or_external_draw_refuses(self):
        for field in ("next_change", "next_receiver"):
            fixture = self.census_fixture()
            fixture[3]["held-inventory-1.json"][field][0] += 1
            error = "PILOT_CHANGE_COUNTER" if field == "next_change" else "PILOT_EXTERNAL_COUNTER_CHANGED"
            with self.subTest(counter=field), self.assertRaisesRegex(self.pilot.Refused, error):
                self.synthetic_census(fixture)

    def test_census_reserved_recipient_cannot_count_spendable(self):
        fixture = self.census_fixture()
        fixture[3]["recipient-1.json"]["notes"][0]["reserved"] = True
        with self.assertRaisesRegex(self.pilot.Refused, "PILOT_INDEPENDENT_RECIPIENT"):
            self.synthetic_census(fixture)

    def test_census_missing_runtime_payment_refuses_complete_population(self):
        fixture = self.census_fixture()
        fixture[3]["trace.json"]["observations"].pop()
        with self.assertRaisesRegex(self.pilot.Refused, "PILOT_RUNTIME_POPULATION"):
            self.synthetic_census(fixture)

    def test_final_wallet_private_obligation_refuses(self):
        for field in ("active_ordinary", "active_recovery", "unspent_lock_count"):
            fixture = self.census_fixture()
            fixture[3]["final-wallet-1.json"][field] = 1
            with self.subTest(field=field), self.assertRaisesRegex(self.pilot.Refused, "PILOT_FINAL_PRIVATE_OBLIGATIONS"):
                self.synthetic_census(fixture)

    def test_final_wallet_wrong_value_or_extra_owned_note_refuses(self):
        for changed in ("value", "split"):
            fixture = self.census_fixture()
            notes = fixture[3]["final-wallet-0.json"]["notes"]
            if changed == "value":
                notes[0]["value_atomic"] += 1
            else:
                notes[0]["value_atomic"] = 24
                notes.append(copy.deepcopy(notes[0]))
            with self.subTest(changed=changed), self.assertRaisesRegex(self.pilot.Refused, "PILOT_FINAL_WALLET_VALUE"):
                self.synthetic_census(fixture)

    def test_final_wallet_unspendable_or_unattributed_note_refuses(self):
        for changed in ("witness_verified", "reserved", "sealed", "commitment_hex", "origin_hex"):
            fixture = self.census_fixture()
            note = fixture[3]["final-wallet-2.json"]["notes"][0]
            note[changed] = False if changed == "witness_verified" else True if changed in ("reserved", "sealed") else "f" * 64
            error = "PILOT_FINAL_NOTE_SPENDABILITY" if changed in ("witness_verified", "reserved", "sealed") else "PILOT_FINAL_CREATED_OUTPUT"
            with self.subTest(changed=changed), self.assertRaisesRegex(self.pilot.Refused, error):
                self.synthetic_census(fixture)

    def test_final_wallet_value_and_two_fees_conserve_exact_funding(self):
        fixture = self.census_fixture()
        fixture[3]["plan.json"]["funding_value_atomic"] = 100
        with self.assertRaisesRegex(self.pilot.Refused, "PILOT_FINAL_VALUE_CONSERVATION"):
            self.synthetic_census(fixture)

    def write_client_request(self, slot, index, command, corrupt_hash=False):
        directory = self.root / "clients" / str(slot)
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        request = {"schema": "synthetic-runtime-request-data", "command": command}
        digest = hashlib.sha256(json.dumps(request, separators=(",", ":"), ensure_ascii=False).encode()).hexdigest()
        row = {"schema": "cec-wallet-runtime-client-request-v1", "request": request,
               "request_sha256_hex": "0" * 64 if corrupt_hash else digest}
        path = directory / f"synthetic-{index}.request.json"
        path.write_text(json.dumps(row))
        path.chmod(0o600)
        return path

    def request_fixture(self):
        requests = {"P1": {"address": "synthetic-B", "amount": 50},
                    "P2": {"address": "synthetic-C", "amount": 49}}
        held = [{"command_id": "synthetic-financial-0"}, {"command_id": "synthetic-financial-1"}]
        driver = {"amounts_atomic": [50, 49]}
        prepares = [dict(command="prepare", command_id=held[i]["command_id"], **requests[f"P{i + 1}"])
                    for i in range(2)]
        commands = [[prepares[0], prepares[0], {"command": "release", **held[0]}],
                    [prepares[1], {"command": "release", **held[1]}, {"command": "receive"}],
                    [{"command": "receive"}]]
        for slot, rows in enumerate(commands):
            for index, command in enumerate(rows):
                self.write_client_request(slot, index, command)
        return requests, driver, held, prepares

    def test_actual_request_census_counts_only_two_authorizations_and_exact_retry(self):
        requests, driver, held, _ = self.request_fixture()
        result = self.pilot.request_census(self.root, requests, driver, held)
        self.assertEqual(result, {"status": "PASS", "financial_authorizations": 2,
                                  "prepare_deliveries": 3, "exact_retry_deliveries": 1,
                                  "release_deliveries": 2, "receiver_assignments": 2,
                                  "retained_client_requests": 7})

    def test_actual_request_census_rejects_extra_financial_command(self):
        requests, driver, held, prepares = self.request_fixture()
        for command in ("send", "recover", "policy", "arm", "topup"):
            self.write_client_request(0, "extra", {"command": command})
            with self.subTest(command=command), self.assertRaisesRegex(self.pilot.Refused, "PILOT_CLIENT_REQUEST_CENSUS"):
                self.pilot.request_census(self.root, requests, driver, held)
        self.write_client_request(0, "extra", prepares[0])
        with self.assertRaisesRegex(self.pilot.Refused, "PILOT_EXACT_AUTHORIZATION_POPULATION"):
            self.pilot.request_census(self.root, requests, driver, held)

    def test_actual_request_census_rejects_changed_retry_address_or_value(self):
        requests, driver, held, prepares = self.request_fixture()
        for field, value in (("address", "synthetic-other-recipient"), ("amount", 51)):
            self.write_client_request(0, 1, dict(prepares[0], **{field: value}))
            with self.subTest(field=field), self.assertRaisesRegex(self.pilot.Refused, "PILOT_EXACT_AUTHORIZATION_LINEAGE"):
                self.pilot.request_census(self.root, requests, driver, held)

    def test_actual_request_census_refuses_missing_release_extra_receive_or_bad_hash(self):
        requests, driver, held, prepares = self.request_fixture()
        path = self.root / "clients/1/synthetic-1.request.json"
        path.unlink()
        with self.assertRaisesRegex(self.pilot.Refused, "PILOT_EXACT_AUTHORIZATION_POPULATION"):
            self.pilot.request_census(self.root, requests, driver, held)
        self.write_client_request(1, 1, {"command": "release", **held[1]})
        extra = self.write_client_request(2, "extra", {"command": "receive"})
        with self.assertRaisesRegex(self.pilot.Refused, "PILOT_EXACT_AUTHORIZATION_POPULATION"):
            self.pilot.request_census(self.root, requests, driver, held)
        extra.unlink()
        self.write_client_request(0, 0, prepares[0], corrupt_hash=True)
        with self.assertRaisesRegex(self.pilot.Refused, "PILOT_CLIENT_REQUEST_CENSUS"):
            self.pilot.request_census(self.root, requests, driver, held)

    def test_actual_request_census_refuses_declared_request_substitution(self):
        requests, driver, held, _ = self.request_fixture()
        requests["P1"]["amount"] = 51
        with self.assertRaisesRegex(self.pilot.Refused, "PILOT_DECLARED_REQUEST_VALUE"):
            self.pilot.request_census(self.root, requests, driver, held)

    def driver_schema_fixture(self):
        T = self.pilot
        run_path = self.root / "B1-N9-03"
        output = run_path / "evidence/synthetic-pilot"
        args = SimpleNamespace(plan=self.root / "native-plan.json", attempt_ledger=self.root / "ledger.json",
                               driver_plan=self.root / "driver-plan.json")
        value = dict.fromkeys(("schema", "goal", "attempt_id", "run_directory", "run_id",
                              "manifest_sha256", "output_directory", "socket_root", "runtime_build",
                              "candidate_build", "driver_plan", "source_sha256", "historical_capture",
                              "historical_known_effects", "protected_wallet_files", "phase_budgets", "allowance_reference", "authorization_extension"))
        value.update(schema=T.SCHEMA, goal="CEC-LLWR-v1.0", attempt_id=T.ATTEMPT,
                     run_directory=str(run_path), run_id="synthetic-run", manifest_sha256="f" * 64,
                     output_directory=str(output), source_sha256={}, phase_budgets=T.PHASES,
                     historical_capture={"height": 1}, driver_plan={"path": str(args.driver_plan), "sha256": "0" * 64})
        run = Mock(path=run_path, manifest_hash="f" * 64,
                   manifest={"run_id": "synthetic-run", "validators": [{}] * 9, "mode": "cec",
                             "resources": T.C.b.RESOURCES})
        run.processes.return_value = []
        driver = {"schema": "cec-llwr-two-payment-runtime-plan-v1", "run_directory": str(run_path),
                  "run_id": "synthetic-run", "run_manifest_sha256": "f" * 64,
                  "output_directory": str(output / "runtime"),
                  "configurations": [str(run_path / "wallet-configs" / f"synthetic-{i}.json") for i in range(3)],
                  "before_signed_height": 1, "before_signed_capture": str(output / "before-signed.json"),
                  "funding_origin_hex": "a" * 64, "funding_value_atomic": 99, "amounts_atomic": [50, 49],
                  "changes_atomic": [48, 0], "fee_atomic": 1, "admission_seconds": 600, "action_seconds": 300}
        return args, value, run, driver

    def check_driver_schema_boundary(self, fixture, driver, expected):
        T = self.pilot
        args, value, run, _ = fixture
        store = Mock()
        candidate = {"roles": {T.ROLE: {"sha256": "0" * 64, "bytes": 1}},
                     "provenance": {"source_manifest": {}}}
        store.select.return_value = (None, candidate)
        modules = {"scripts/cec-lab": SimpleNamespace(Run=Mock(return_value=run)),
                   "scripts/cec-nsr.py": SimpleNamespace(check_timers=Mock()),
                   "scripts/cec_artifacts.py": SimpleNamespace(Store=Mock(return_value=store))}
        documents = {str(args.plan): value, str(args.attempt_ledger): {}, str(args.driver_plan): driver,
                     str(run.path / "network-descriptor.json"): {
                         "schema_version": "cec-network-descriptor-v0", "fixed_fee_atomic": "1", "roster": [{}] * 9}}

        def private(path, directory=False):
            path = Path(path)
            if path.is_relative_to(run.path / "wallet-configs"):
                raise T.Refused("SYNTHETIC_CONFIG_BOUNDARY")
            return path

        with patch.object(T.C, "private", side_effect=private), \
                patch.object(T, "read", side_effect=lambda path: documents[str(path)]), \
                patch.object(T, "sources", return_value={}), patch.object(T, "ledger_check"), \
                patch.object(T, "digest", return_value="0" * 64), \
                patch.object(T.C, "load", side_effect=lambda path, name: modules[path]), \
                patch.object(T, "require_current_replay"), patch.object(T, "checked_pin", return_value=args.driver_plan):
            with self.assertRaisesRegex(T.Refused, expected):
                T.preflight(args)
        run.start.assert_not_called()
        run.verify.assert_not_called()

    def test_driver_schema_binds_fresh_before_capture_before_private_admission(self):
        fixture = self.driver_schema_fixture()
        self.check_driver_schema_boundary(fixture, fixture[3], "SYNTHETIC_CONFIG_BOUNDARY")

    def test_driver_schema_refuses_missing_extra_stale_capture_or_value_shape(self):
        fixture = self.driver_schema_fixture()
        driver = fixture[3]
        missing = copy.deepcopy(driver)
        missing.pop("before_signed_capture")
        cases = [missing, dict(driver, extra_authority=True),
                 dict(driver, before_signed_capture=str(self.root / "historical-capture.json")),
                 dict(driver, amounts_atomic=[True, 49]), dict(driver, changes_atomic=[48]),
                 dict(driver, funding_value_atomic=100), dict(driver, configurations=[driver["configurations"][0]] * 3)]
        for changed in cases:
            with self.subTest(changed=changed):
                self.check_driver_schema_boundary(fixture, changed, "PILOT_DRIVER_SCHEMA")

    def closure_fixture(self):
        runtime = self.root / "runtime"
        runtime.mkdir(mode=0o700)
        evidence = runtime / "synthetic-evidence.json"
        evidence.write_bytes(b"SYNTHETIC_CENSUS_DATA")
        evidence.chmod(0o600)
        driver = self.root / "synthetic-driver-plan.json"
        driver.write_bytes(b"SYNTHETIC_PLAN_DATA")
        driver.chmod(0o600)
        scenario = {"output_directory": str(self.root), "driver_plan": {"path": str(driver)}}
        return scenario, evidence, driver

    def test_actual_census_closure_binds_mutating_evidence_and_driver_bytes(self):
        scenario, evidence, driver = self.closure_fixture()
        before = self.pilot.census_input_pins(scenario)
        self.assertEqual(set(before), {str(evidence), str(driver)})
        evidence.write_bytes(b"CHANGED_SYNTHETIC_CENSUS_DATA")
        after = self.pilot.census_input_pins(scenario)
        self.assertNotEqual(before[str(evidence)], after[str(evidence)])
        self.assertEqual(before[str(driver)], after[str(driver)])
        driver.write_bytes(b"CHANGED_SYNTHETIC_PLAN_DATA")
        self.assertNotEqual(after[str(driver)], self.pilot.census_input_pins(scenario)[str(driver)])

    def test_actual_census_closure_refuses_symlink(self):
        scenario, evidence, _ = self.closure_fixture()
        (evidence.parent / "synthetic-link").symlink_to(evidence)
        with self.assertRaisesRegex(self.pilot.Refused, "PILOT_CENSUS_SYMLINK"):
            self.pilot.census_input_pins(scenario)

    def test_actual_protected_wallet_hash_refuses_changed_synthetic_bytes(self):
        protected = self.root / "synthetic-protected-data"
        protected.write_bytes(b"SYNTHETIC_PROTECTED_DATA_NO_WALLET_FORMAT")
        protected.chmod(0o600)
        scenario = {"protected_wallet_files": {protected.name: hashlib.sha256(protected.read_bytes()).hexdigest()}}
        self.assertEqual(self.pilot.verify_protected_wallets(scenario, self.run)["files"], 1)
        protected.write_bytes(b"CHANGED_SYNTHETIC_PROTECTED_DATA")
        with self.assertRaisesRegex(self.pilot.Refused, "PILOT_UNRELATED_WALLET_CHANGED"):
            self.pilot.verify_protected_wallets(scenario, self.run)

    def test_census_brackets_changed_evidence_or_protected_closure(self):
        for changed in ("evidence", "protected"):
            fixture = self.census_fixture()
            kwargs = ({"evidence_pins": [{"synthetic": "a"}, {"synthetic": "b"}]} if changed == "evidence"
                      else {"protected": [{"status": "PASS", "closure": "a"}, {"status": "PASS", "closure": "b"}]})
            error = "PILOT_CENSUS_INPUT_CHANGED" if changed == "evidence" else "PILOT_PROTECTED_CLOSURE_CHANGED"
            with self.subTest(changed=changed), self.assertRaisesRegex(self.pilot.Refused, error):
                self.synthetic_census(fixture, **kwargs)

    def replay_applicability_fixture(self):
        images = Path(tempfile.mkdtemp(prefix="synthetic-replay-", dir=self.root))
        (images / "bin").mkdir(mode=0o700)
        current_sources = {"crates/synthetic-unchanged.rs": "1" * 64,
                           "crates/synthetic-changed.rs": "3" * 64}
        historical_sources = copy.deepcopy(current_sources)
        roles = {}
        immutable_roles = {}
        for role in ("generator", "helper"):
            image = images / "bin" / role
            image.write_bytes(f"SYNTHETIC_DATA_NOT_EXECUTABLE_{role}".encode())
            image.chmod(0o400)
            digest = hashlib.sha256(image.read_bytes()).hexdigest()
            roles[role] = {"sha256": digest, "bytes": image.stat().st_size}
            immutable_roles[role] = {"path": str(image), "sha256": digest}
        runtime = {"roles": copy.deepcopy(roles),
                   "provenance": {"source_manifest": copy.deepcopy(historical_sources)}}
        candidate = {"roles": copy.deepcopy(roles), "provenance": {"source_manifest": copy.deepcopy(current_sources)}}
        controller = {"historical_runtime": {"path": str(self.root / "historical-runtime.json"), "sha256": "7" * 64},
                      "replay_applicability": {"path": str(self.root / "replay-receipt.json"), "sha256": "8" * 64},
                      "immutable_roles": immutable_roles, "run_directory": str(images), "run_id": "synthetic-run"}
        summary = {"height": 2, "native_tip": "9" * 64, "burned_atomic": "2", "tree_size": 6,
                   "spent_count": 6, "state_hash_hex": "e" * 64}
        scenario = {"runtime_build": "synthetic-old-bundle", "candidate_build": "synthetic-current-bundle",
                    "historical_capture": {"height": 2, "validators": 9, "verified": summary}}
        receipt = {"schema": "cec-llwr-pilot-prospective-replay-applicability-v1",
                   "status": "PASS_PAIRED_CAPTURED_PREFIX", "runtime_build": scenario["runtime_build"],
                   "candidate_build": scenario["candidate_build"], "historical_runtime_sha256": "7" * 64,
                   "run_manifest_sha256": "f" * 64, "current_roles": copy.deepcopy(roles),
                   "unchanged_source_sha256": copy.deepcopy(current_sources),
                   "changed_source_sha256": {},
                   "paired_receipt": {"path": str(self.root / "paired-receipt.json"), "sha256": "a" * 64}}
        paired = {"schema": "cec-llwr-pilot-dual-replay-v1", "status": "PASS", "run_id": controller["run_id"],
                  "manifest_sha256": "f" * 64, "capture": copy.deepcopy(scenario["historical_capture"]),
                  "current_roles": copy.deepcopy(roles), "historical_roles": copy.deepcopy(runtime["roles"]),
                  "source_manifest_sha256": hashlib.sha256(self.pilot.C.encoded(current_sources)).hexdigest(),
                  "source_before_after_equal": True, "input_before_sha256": "b" * 64, "input_after_sha256": "b" * 64,
                  "observations": [{"operator": f"v{i:03}", "historical": copy.deepcopy(summary),
                                    "current": copy.deepcopy(summary), "historical_exit": 0, "current_exit": 0}
                                   for i in range(9)]}
        source_map = {str(ROOT / name): digest for name, digest in current_sources.items()}
        return {"controller": controller, "runtime": runtime, "historical_sources": historical_sources,
                "scenario": scenario, "receipt": receipt, "paired": paired, "candidate": candidate,
                "current_sources": current_sources, "source_map": source_map,
                "manifest": {"binaries": {role: {"sha256": row["sha256"], "file": "bin/" + role}
                                            for role, row in roles.items()}}}

    def check_replay_applicability(self, fixture):
        T = self.pilot
        c = fixture["controller"]
        documents = {c["historical_runtime"]["path"]: fixture["runtime"],
                     c["replay_applicability"]["path"]: fixture["receipt"],
                     fixture["receipt"]["paired_receipt"]["path"]: fixture["paired"]}
        store = Mock()
        store.select.return_value = (None, fixture["candidate"])
        with patch.object(T, "checked_pin", side_effect=lambda row: Path(row["path"])), \
                patch.object(T, "read", side_effect=lambda path, *args: documents[str(path)]), \
                patch.object(T, "digest", return_value="f" * 64), \
                patch.object(T, "sources", return_value=fixture["current_sources"]), \
                patch.object(T.C, "provenance"), \
                patch.object(T.C, "load", return_value=SimpleNamespace(Store=Mock(return_value=store))):
            T.replay_applicability(c, Mock(), fixture["runtime"], fixture["historical_sources"],
                                   fixture["scenario"], fixture["manifest"], fixture["source_map"])
        store.select.assert_called_once_with(fixture["scenario"]["candidate_build"])

    def test_pilot_replay_accepts_all_nine_full_paired_summaries_and_complete_claims(self):
        self.check_replay_applicability(self.replay_applicability_fixture())

    def test_pilot_offline_replay_refuses_old_manifest_generator(self):
        fixture = self.replay_applicability_fixture()
        fixture["manifest"]["binaries"]["generator"]["sha256"] = "0" * 64
        with self.assertRaisesRegex(self.pilot.Refused, "EXACT_REPLAY_ROLE_AND_LENGTH"):
            self.check_replay_applicability(fixture)

    def test_pilot_replay_refuses_omitted_or_changed_historical_claim(self):
        for mutation in ("omission", "incorrect-current"):
            fixture = self.replay_applicability_fixture()
            unchanged = fixture["receipt"]["unchanged_source_sha256"]
            if mutation == "omission":
                unchanged.clear()
            else:
                unchanged["crates/synthetic-changed.rs"] = "4" * 64
            error = "PILOT_REPLAY_HISTORICAL_PARTITION" if mutation == "omission" else "PILOT_REPLAY_UNCHANGED_CLAIM"
            with self.subTest(mutation=mutation), self.assertRaisesRegex(self.pilot.Refused, error):
                self.check_replay_applicability(fixture)

    def test_pilot_replay_refuses_native_tip_disagreement_in_full_summary(self):
        fixture = self.replay_applicability_fixture()
        fixture["paired"]["observations"][8]["current"]["native_tip"] = "0" * 64
        with self.assertRaisesRegex(self.pilot.Refused, "PILOT_REPLAY_PAIRED_SUMMARIES"):
            self.check_replay_applicability(fixture)

    def test_pilot_replay_refuses_missing_ninth_operator(self):
        fixture = self.replay_applicability_fixture()
        fixture["paired"]["observations"].pop()
        with self.assertRaisesRegex(self.pilot.Refused, "PILOT_REPLAY_PAIRED_SUMMARIES"):
            self.check_replay_applicability(fixture)

    def test_pilot_replay_refuses_wrong_retained_or_pinned_helper(self):
        for mutation in ("retained-helper", "pinned-helper"):
            fixture = self.replay_applicability_fixture()
            if mutation == "retained-helper":
                fixture["runtime"]["roles"]["helper"]["sha256"] = "0" * 64
            else:
                fixture["controller"]["immutable_roles"]["helper"]["sha256"] = "0" * 64
            error = "PILOT_CURRENT_RUNTIME_ROLE" if mutation == "retained-helper" else "PILOT_REPLAY_CURRENT_ROLE"
            with self.subTest(mutation=mutation), self.assertRaisesRegex(self.pilot.Refused, error):
                self.check_replay_applicability(fixture)

    def test_pilot_replay_refuses_candidate_or_finalizer_source_manifest_drift(self):
        for mutation in ("candidate-provenance", "finalizer-source-map"):
            fixture = self.replay_applicability_fixture()
            if mutation == "candidate-provenance":
                fixture["candidate"]["provenance"]["source_manifest"]["crates/synthetic-changed.rs"] = "0" * 64
            else:
                fixture["source_map"].pop(str(ROOT / "crates/synthetic-changed.rs"))
            with self.subTest(mutation=mutation), \
                    self.assertRaisesRegex(self.pilot.Refused, "PILOT_REPLAY_CURRENT_SOURCE_CLOSURE"):
                self.check_replay_applicability(fixture)

    def qualified_prefix_fixture(self):
        T=self.pilot
        run=self.root
        roles={r:{"path":str(run/f"synthetic-{r}"),"sha256":"a"*64} for r in ("generator","helper")}
        c={"immutable_roles":roles,"run_directory":str(run),"run_id":"synthetic-run",
           "historical_runtime":{"sha256":"b"*64}}
        pins={k:{"path":str(run/f"{k}.json"),"sha256":"c"*64} for k in
              ("qualification","qualified_source_pins","qualification_inputs","previous_applicability")}
        pins["run_manifest_sha256"]="d"*64
        captures=[{"height":h,"verified":{"height":h,"synthetic":"summary"}} for h in (524,535,541)]
        scenario={"historical_capture":captures[2],"runtime_build":"synthetic-old"}
        current={"crates/synthetic.rs":"e"*64,"scripts/cec_llwr_prefix.py":"f"*64,
                 "tools/engine-observer/main.go":"5"*64}
        q={"schema":"cec-llwr-prefix-repair-retained-qualification-v1","status":"PASS_COMPONENT_PREFIX_ONLY",
           "genuine_node_replays":27,"validators_each":9,"corpus_heights":[524,535,541],"replays_complete":True,
           "native_debit":{"fresh":0,"retained":0},"source_pins_sha256":"c"*64,
           "generator":roles["generator"],"helper":roles["helper"],"capture_files_preserved":28803,
           "comparisons":{k:{"status":"PASS","validators":9,"contract":"INDEPENDENT_AUTHENTICATION_COMMON_PREFIX"}
                          for k in ("controller_startup_old_before","finalizer_before_final","historical_old_final")},
           "identity_output_pins":{f"capture-{i}-v{j:03}/identity.json":"1"*64 for i in range(3) for j in range(9)}}
        previous={"schema":"cec-llwr-pilot-prospective-replay-applicability-v1","status":"PASS_PAIRED_CAPTURED_PREFIX",
                  "runtime_build":"synthetic-old","historical_runtime_sha256":"b"*64,"run_manifest_sha256":"d"*64,
                  "current_roles":{},"paired_receipt":{"path":str(run/"paired.json"),"sha256":"2"*64}}
        paired={"schema":"cec-llwr-pilot-dual-replay-v1","status":"PASS","run_id":"synthetic-run",
                "manifest_sha256":"d"*64,"capture":captures[0],"current_roles":{},"source_before_after_equal":True,
                "input_before_sha256":"3"*64,"input_after_sha256":"3"*64,
                "observations":[{"operator":f"v{j:03}","historical":captures[0]["verified"],
                                 "current":captures[0]["verified"],"historical_exit":0,"current_exit":0} for j in range(9)]}
        docs={pins["qualification"]["path"]:q,
              pins["qualified_source_pins"]["path"]:{str(ROOT/k):v for k,v in current.items()},
              pins["qualification_inputs"]["path"]:{"captures":captures,
                    "capture_files_sha256":{str(run/"evidence"/f"synthetic-{i}.json"):"4"*64 for i in range(28803)}},
              pins["previous_applicability"]["path"]:previous,str(run/"paired.json"):paired}
        docs.update({str(run/"retained-authentication"/key):{"schema":"cec-authenticated-prefix-v1",
                     "summary":captures[int(key.split("-")[1])]["verified"]} for key in q["identity_output_pins"]})
        return pins,c,scenario,current,docs

    def check_qualified_prefix(self,fixture):
        T=self.pilot
        receipt,c,scenario,current,docs=fixture
        with patch.object(T,"checked_pin",side_effect=lambda row:Path(row["path"])), \
             patch.object(T,"read",side_effect=lambda path,*args:docs[str(path)]), \
             patch.object(T.C,"compiled_inventory",return_value={"crates/synthetic.rs":"e"*64}):
            T.qualified_prefix_applicability(receipt,c,Mock(),scenario,{},current)

    def test_qualification_reuse_binds_preserved_inputs_all_identities_and_original_pair(self):
        self.check_qualified_prefix(self.qualified_prefix_fixture())

    def test_qualification_input_reader_forwards_finite_32_mib_bound(self):
        T=self.pilot
        fixture=self.qualified_prefix_fixture();receipt,c,scenario,current,docs=fixture
        observed=[]
        def bounded_read(path,*args):
            observed.append((str(path),args))
            return docs[str(path)]
        with patch.object(T,"checked_pin",side_effect=lambda row:Path(row["path"])), \
             patch.object(T,"read",side_effect=bounded_read), \
             patch.object(T.C,"compiled_inventory",return_value={"crates/synthetic.rs":"e"*64}):
            T.qualified_prefix_applicability(receipt,c,Mock(),scenario,{},current)
        self.assertIn((receipt["qualification_inputs"]["path"],(32*1024**2,)),observed)

    def test_qualification_reuse_refuses_changed_comparator_role_source_or_reference(self):
        for mutation,error in (("comparator","PILOT_PREFIX_QUALIFIED_SOURCE"),("generator","PILOT_PREFIX_QUALIFIED_ROLES"),("helper","PILOT_PREFIX_QUALIFIED_ROLES"),
                               ("compiled_source","PILOT_PREFIX_QUALIFIED_SOURCE"),("helper_source","PILOT_PREFIX_QUALIFIED_SOURCE"),("identity_summary","PILOT_PREFIX_QUALIFIED_IDENTITIES"),
                               ("reference","PILOT_PREFIX_QUALIFIED_REFERENCE"),("missing_identity","PILOT_PREFIX_QUALIFIED_IDENTITIES"),
                               ("pair_missing_node","PILOT_PREFIX_PAIRED_LINEAGE")):
            fixture=self.qualified_prefix_fixture();receipt,c,scenario,current,docs=fixture
            q=docs[receipt["qualification"]["path"]]
            if mutation=="comparator":current["scripts/cec_llwr_prefix.py"]="0"*64
            elif mutation=="generator":q["generator"]={"path":"/synthetic/stale","sha256":"0"*64}
            elif mutation=="helper":q["helper"]={"path":"/synthetic/stale","sha256":"0"*64}
            elif mutation=="compiled_source":current["crates/synthetic.rs"]="0"*64
            elif mutation=="helper_source":current["tools/engine-observer/main.go"]="0"*64
            elif mutation=="identity_summary":docs[str(self.root/"retained-authentication/capture-2-v008/identity.json")]["summary"]={}
            elif mutation=="reference":scenario["historical_capture"]={"height":524}
            elif mutation=="missing_identity":q["identity_output_pins"].pop("capture-2-v008/identity.json")
            else:docs[str(self.root/"paired.json")]["observations"].pop()
            with self.subTest(mutation=mutation),self.assertRaisesRegex(self.pilot.Refused,error):
                self.check_qualified_prefix(fixture)

    def test_qualification_reuse_refuses_actual_changed_capture_or_identity_bytes(self):
        T=self.pilot
        original_check=T.checked_pin
        for kind in ("capture","identity"):
            fixture=self.qualified_prefix_fixture();receipt,c,scenario,current,docs=fixture
            if kind=="capture":
                pins=docs[receipt["qualification_inputs"]["path"]]["capture_files_sha256"]
                selected=next(iter(pins))
            else:
                pins=docs[receipt["qualification"]["path"]]["identity_output_pins"]
                relative=next(iter(pins));selected=str(self.root/"retained-authentication"/relative)
            p=Path(selected);p.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
            p.write_bytes(b"SYNTHETIC_ORIGINAL");p.chmod(0o600)
            sha=hashlib.sha256(p.read_bytes()).hexdigest()
            pins[selected if kind=="capture" else relative]=sha
            p.write_bytes(b"SYNTHETIC_CHANGED")
            def checked(row):
                return original_check(row) if row["path"]==selected else Path(row["path"])
            with self.subTest(kind=kind),patch.object(T,"checked_pin",side_effect=checked), \
                 patch.object(T,"read",side_effect=lambda path,*args:docs[str(path)]), \
                 patch.object(T.C,"compiled_inventory",return_value={"crates/synthetic.rs":"e"*64}), \
                 self.assertRaisesRegex(T.Refused,"PILOT_PIN_CHANGED"):
                T.qualified_prefix_applicability(receipt,c,Mock(),scenario,{},current)

    def legacy_ledger_fixture(self):
        rows = [{"attempt_id": f"synthetic-fresh-{i}", "kind": "fresh_initialization", "budget_consumed": True}
                for i in range(12)]
        rows += [{"attempt_id": f"synthetic-retained-{i}", "kind": "retained_continuation", "budget_consumed": True}
                 for i in range(14)]
        for index in (0, 1, 12, 13):
            rows[index].pop("budget_consumed")
        rows.append({"attempt_id": "B1-N9-03-PILOT-cont01", "kind": "retained_continuation",
                     "budget_consumed": True, "end": "synthetic-closed",
                     "outcome": "FAIL_PRE_WALLET_RETAINED_PREFIX_COMPARISON"})
        rows.append({"attempt_id":"B1-N9-03-PILOT-cont02","kind":"retained_continuation",
                     "budget_consumed":True,"end":"synthetic-closed",
                     "outcome":"FAIL_PRE_WALLET_SUPERVISOR_TIMER_CONTRACT"})
        ledger = {"goal": "CEC-LLWR-v1.0", "schema": "cec-llwr-run-ledger-v1", "attempts": rows,
                  "budget": {"fresh_initializations_consumed": 12, "retained_continuations_consumed": 16,
                             "max_fresh_network_initializations": 12, "max_retained_network_continuations": 16,
                             "fresh_initializations_limit": 12, "retained_continuations_limit": 16}}
        scenario = {"attempt_id": self.pilot.ATTEMPT, "run_directory": "/synthetic/original-run",
                    "run_id": "synthetic-run", "manifest_sha256": "f" * 64}
        scenario["allowance_reference"]={"path":str(self.pilot.ALLOWANCE_REFERENCE),"sha256":self.pilot.ALLOWANCE_SHA256}
        scenario["authorization_extension"]={"path":str(self.root/"authorization.json"),"sha256":"a"*64}
        authorization=dict(schema="cec-llwr-retained-extension-v1",authorization_id=self.pilot.AUTHORIZATION_ID,
            terminal_ledger=scenario["allowance_reference"],attempt_id=self.pilot.ATTEMPT,network_attempt_id="B1-N9-03",
            additional_fresh_initializations=0,additional_retained_continuations=1,
            **{k:scenario[k] for k in ("run_directory","run_id","manifest_sha256")})
        self.auth_patch=patch.object(self.pilot,"extension_authorization",return_value=authorization)
        self.auth_patch.start();self.addCleanup(self.auth_patch.stop)
        ledger["authorization_extension"]={**authorization,"authorization_pin":scenario["authorization_extension"],
            "retained_continuations_consumed":0,"remaining":1,"lifetime_retained_continuations_consumed":16}
        return scenario, ledger

    def charge_fixture(self, scenario, reference):
        ledger=copy.deepcopy(reference)
        ledger["attempts"].append({"attempt_id": scenario["attempt_id"], "kind": "retained_continuation", "budget_consumed": True,
               "end": None, "outcome": "CONTINUATION_DECLARED", "network_attempt_id": "B1-N9-03",
               "authorization_id":self.pilot.AUTHORIZATION_ID,
               "prospective_plan": {"plan_sha256": "0" * 64},
               "state_identity": {k:scenario[k] for k in ("run_directory","run_id","manifest_sha256")}})
        ledger["authorization_extension"].update(retained_continuations_consumed=1,remaining=0,lifetime_retained_continuations_consumed=17)
        return ledger

    def test_four_legacy_missing_budget_flags_remain_consumed(self):
        scenario, reference = self.legacy_ledger_fixture()
        self.assertEqual(sum("budget_consumed" not in row for row in reference["attempts"]), 4)
        self.pilot.ledger_check(scenario, reference, "0" * 64, False, reference)
        ledger=copy.deepcopy(reference)
        ledger["budget"]["retained_continuations_consumed"] = 14
        with self.assertRaisesRegex(self.pilot.Refused, "PILOT_ALLOWANCE"):
            self.pilot.ledger_check(scenario, ledger, "0" * 64, False, reference)

    def test_current_precharge_requires_explicit_consumed_flag_despite_legacy_default(self):
        scenario, reference = self.legacy_ledger_fixture()
        ledger=self.charge_fixture(scenario,reference)
        self.pilot.ledger_check(scenario, ledger, "0" * 64, True, reference)
        ledger["attempts"][-1].pop("budget_consumed")
        with self.assertRaisesRegex(self.pilot.Refused, "PILOT_EXACT_ATTEMPT"):
            self.pilot.ledger_check(scenario, ledger, "0" * 64, True, reference)

    def test_cont03_extension_is_exactly_16_to_17_preserving_original_limits_and_rows(self):
        scenario, reference=self.legacy_ledger_fixture()
        before=copy.deepcopy(reference)
        self.pilot.ledger_check(scenario,reference,"0"*64,False,reference)
        ledger=self.charge_fixture(scenario,reference)
        self.pilot.ledger_check(scenario,ledger,"0"*64,True,reference)
        self.assertEqual(reference,before)
        self.assertEqual(ledger["attempts"][:28],reference["attempts"])
        with self.assertRaisesRegex(self.pilot.Refused,"PILOT_EXTENSION_ACCOUNTING"):
            self.pilot.ledger_check(scenario,ledger,"0"*64,False,reference)

    def test_closed_old_and_unallocated_new_attempt_ids_refused(self):
        scenario,reference=self.legacy_ledger_fixture()
        for attempt in ("B1-N9-03-PILOT-cont01","B1-N9-03-PILOT-cont02","B1-N9-03-PILOT-cont04"):
            with self.subTest(attempt=attempt),self.assertRaisesRegex(self.pilot.Refused,"PILOT_EXACT_ATTEMPT_ID"):
                self.pilot.ledger_check(dict(scenario,attempt_id=attempt),reference,"0"*64,False,reference)

    def test_duplicate_or_eighteenth_row_refused(self):
        scenario,reference=self.legacy_ledger_fixture()
        ledger=self.charge_fixture(scenario,reference)
        for row in (copy.deepcopy(ledger["attempts"][-1]),dict(ledger["attempts"][-1],attempt_id="cont03")):
            changed=copy.deepcopy(ledger);changed["attempts"].append(row)
            with self.subTest(row=row),self.assertRaisesRegex(self.pilot.Refused,"PILOT_FINITE_LEDGER"):
                self.pilot.ledger_check(scenario,changed,"0"*64,True,reference)
        changed=copy.deepcopy(ledger);changed["attempts"][-1]["attempt_id"]=changed["attempts"][0]["attempt_id"]
        with self.assertRaisesRegex(self.pilot.Refused,"PILOT_DUPLICATE_ATTEMPT"):
            self.pilot.ledger_check(scenario,changed,"0"*64,True,reference)

    def test_inconsistent_supplement_or_rewritten_closed_row_refused(self):
        scenario,reference=self.legacy_ledger_fixture()
        ledger=self.charge_fixture(scenario,reference)
        for field in ("run_id","manifest_sha256","run_directory"):
            changed=copy.deepcopy(ledger);changed["attempts"][-1]["state_identity"][field]="foreign"
            with self.subTest(field=field),self.assertRaisesRegex(self.pilot.Refused,"PILOT_EXACT_ATTEMPT"):
                self.pilot.ledger_check(scenario,changed,"0"*64,True,reference)
        changed=copy.deepcopy(ledger);changed["attempts"][-2]["end"]=None
        with self.assertRaisesRegex(self.pilot.Refused,"PILOT_HISTORICAL_ROWS_CHANGED"):
            self.pilot.ledger_check(scenario,changed,"0"*64,True,reference)
        changed=copy.deepcopy(reference);changed["attempts"][-1]["end"]=None
        with self.assertRaisesRegex(self.pilot.Refused,"PILOT_TERMINAL_ORIGINAL_ALLOWANCE"):
            self.pilot.ledger_check(scenario,ledger,"0"*64,True,changed)
        changed=copy.deepcopy(ledger);changed["attempts"][-1]["end"]="closed"
        with self.assertRaisesRegex(self.pilot.Refused,"PILOT_EXACT_ATTEMPT"):
            self.pilot.ledger_check(scenario,changed,"0"*64,True,reference)

    def test_allowance_reference_cannot_substitute_older_raw_ledger(self):
        T=self.pilot
        with self.assertRaisesRegex(T.Refused,"PILOT_ALLOWANCE_REFERENCE"):
            T.allowance_reference({"allowance_reference":{"path":"/synthetic/raw-ledger","sha256":T.ALLOWANCE_SHA256}})

    def test_actual_invocation_marker_refuses_duplicate_before_output_creation(self):
        value={"attempt_id":self.pilot.ATTEMPT}
        (self.root/"evidence").mkdir()
        self.pilot.invocation_check(value,self.run)
        (self.root/"evidence"/(self.pilot.ATTEMPT+"-invoked.json")).write_text("{}")
        with self.assertRaisesRegex(self.pilot.Refused,"PILOT_ATTEMPT_CLOSED"):
            self.pilot.invocation_check(value,self.run)
        value["output_directory"]=str(self.root/"must-not-be-created")
        with patch.object(self.pilot,"preflight",return_value=(value,self.run,Mock(),{})), \
             self.assertRaisesRegex(self.pilot.Refused,"PILOT_ATTEMPT_CLOSED"):
            self.pilot.execute(SimpleNamespace())
        self.assertFalse(Path(value["output_directory"]).exists())

    def test_extension_authorization_exact_identity_and_grant(self):
        T=self.pilot
        value={"attempt_id":T.ATTEMPT,"allowance_reference":{"path":str(T.ALLOWANCE_REFERENCE),"sha256":T.ALLOWANCE_SHA256},
               "run_directory":"/synthetic/B1-N9-03","run_id":"synthetic-run","manifest_sha256":"f"*64}
        auth=dict(schema="cec-llwr-retained-extension-v1",authorization_id=T.AUTHORIZATION_ID,
            terminal_ledger=value["allowance_reference"],attempt_id=T.ATTEMPT,network_attempt_id="B1-N9-03",
            additional_fresh_initializations=0,additional_retained_continuations=1,
            **{k:value[k] for k in ("run_directory","run_id","manifest_sha256")})
        path=self.root/"authorization.json"
        def write(document):
            path.write_text(json.dumps(document));path.chmod(0o600)
            value["authorization_extension"]={"path":str(path),"sha256":T.digest(path)}
        write(auth);self.assertEqual(T.extension_authorization(value),auth)
        for field,replacement in (("attempt_id","B1-N9-03-PILOT-cont02"),("network_attempt_id","foreign"),
                                 ("additional_fresh_initializations",1),("additional_retained_continuations",2),
                                 ("run_id","foreign"),("terminal_ledger",{})):
            write(dict(auth,**{field:replacement}))
            with self.subTest(field=field),self.assertRaisesRegex(T.Refused,"PILOT_EXACT_EXTENSION_AUTHORIZATION"):
                T.extension_authorization(value)

    def test_extension_counters_and_original_budget_cannot_be_rearmed(self):
        scenario,reference=self.legacy_ledger_fixture()
        ledger=self.charge_fixture(scenario,reference)
        for field,replacement in (("remaining",1),("retained_continuations_consumed",0),
                                 ("lifetime_retained_continuations_consumed",16),("additional_retained_continuations",2)):
            changed=copy.deepcopy(ledger);changed["authorization_extension"][field]=replacement
            with self.subTest(field=field),self.assertRaisesRegex(self.pilot.Refused,"PILOT_EXTENSION_ACCOUNTING"):
                self.pilot.ledger_check(scenario,changed,"0"*64,True,reference)
        changed=copy.deepcopy(ledger);changed["budget"]["retained_continuations_limit"]=17
        with self.assertRaisesRegex(self.pilot.Refused,"PILOT_ALLOWANCE"):
            self.pilot.ledger_check(scenario,changed,"0"*64,True,reference)
        changed=copy.deepcopy(ledger);changed["attempts"][-1]["network_attempt_id"]="foreign"
        with self.assertRaisesRegex(self.pilot.Refused,"PILOT_EXACT_ATTEMPT"):
            self.pilot.ledger_check(scenario,changed,"0"*64,True,reference)

    def composed_applicability_fixture(self):
        T=self.pilot
        receipt,c,scenario,current,docs=self.qualified_prefix_fixture()
        paths=("scripts/cec_llwr_prefix.py","scripts/cec-llwr-owned-supervisor.py","scripts/cec-llwr-native-finalizer.py")
        current.update({name:"7"*64 for name in (*paths,"scripts/cec-llwr-two-payment-pilot.py")})
        # Prior retained qualification has the old comparator; compiled crypto stays unchanged.
        for key in ("supervision_review","supervision_source_pins","launch_composition","retained_lineage"):
            receipt[key]={"path":str(self.root/(key+".json")),"sha256":"8"*64}
        docs[receipt["supervision_review"]["path"]]=dict(status="PASS_SCOPED_EXECUTED_COMPOSITION",unresolved=[],
            selected_pass=205,selected_fail=0,native_fresh=0,native_retained=0,candidate_pins_sha256="8"*64)
        docs[receipt["supervision_source_pins"]["path"]]={name:current[name] for name in paths}
        output={"path":str(self.root/"sequence.json"),"sha256":"9"*64}
        docs[receipt["launch_composition"]["path"]]=dict(schema="cec-llwr-pilot-cont03-composition-v1",
            status="PASS_COMPONENT_SUPERVISION",case="sequence",source_sha256=current,
            unchanged_orchestration_sha256={name:current[name] for name in paths},
            controller_sha256=current["scripts/cec-llwr-two-payment-pilot.py"],native_debit=dict(fresh=0,retained=0),
            actor_marker="COMPONENT_ONLY",finalization=dict(signed_replay="PASS",financial="MISSING_EXPECTED_COMPONENT_REFUSAL"),output=output)
        docs[output["path"]]=dict(case="sequence",status="PASS_COMPONENT",actor_launched=True,controller_failure=None,
            controller_result="FAIL",census_failure="PILOT_FINAL_CAPTURE_OR_CENSUS_FAILED",owned_children_remaining=0,timer_remaining=0.0,native_debit=0)
        final=dict(status="PASS",height=552,validators=9,verified=dict(height=552,synthetic="summary"))
        scenario["historical_capture"]=final
        native_pin={"path":str(self.root/"native.json"),"sha256":"a"*64}
        docs[native_pin["path"]]=dict(attempt_id="B1-N9-03-PILOT-cont02",manifest_sha256=receipt["run_manifest_sha256"],
            after_signed_replay=final,before_signed_replay={"verified":dict(height=546,synthetic="summary")})
        lineage=dict(schema="cec-llwr-pilot-retry-closed-accounting-v1",status="FAIL_PRE_WALLET_SUPERVISOR_TIMER_CONTRACT",
            native=native_pin,independent_signed_replay=dict(status="PASS",before_after_equal=True),
            public=dict(reference_height=541,final_summary=final["verified"]),identity_output_pins={})
        for i,height in enumerate((546,552,541)):
            for j in range(9):
                path=str(self.root/f"cont02/capture-{i}-v{j:03}/identity.json")
                lineage["identity_output_pins"][path]="b"*64
                docs[path]=dict(schema="cec-authenticated-prefix-v1",summary=dict(height=height,synthetic="summary"),
                    context={"synthetic":"context"},blocks=[{k:h if k=="height" else "synthetic" for k in T.PREFIX.IDENTITY} for h in range(1,height+1)])
        docs[receipt["retained_lineage"]["path"]]=lineage
        return receipt,c,scenario,current,docs

    def test_composition_reuse_binds_changed_comparator_and_authenticated_552_lineage(self):
        self.check_qualified_prefix(self.composed_applicability_fixture())

    def test_composition_reuse_refuses_stale_source_failed_execution_or_rewound_lineage(self):
        for mutation,error in (("orchestration","PILOT_SUPERVISION_UNCHANGED_PATHS"),("source","PILOT_FINAL_COMPOSED_SOURCE"),
                               ("output","PILOT_FINAL_COMPOSED_EXECUTION"),("reference","PILOT_RETAINED_AUTHENTICATED_LINEAGE"),
                               ("identity","PILOT_RETAINED_LINEAGE_IDENTITIES"),("prefix","PILOT_RETAINED_LINEAGE_PREFIX")):
            fixture=self.composed_applicability_fixture();receipt,c,scenario,current,docs=fixture
            if mutation=="orchestration":docs[receipt["supervision_source_pins"]["path"]]["scripts/cec_llwr_prefix.py"]="0"*64
            elif mutation=="source":docs[receipt["launch_composition"]["path"]]["controller_sha256"]="0"*64
            elif mutation=="output":docs[str(self.root/"sequence.json")]["actor_launched"]=False
            elif mutation=="reference":scenario["historical_capture"]={"height":541}
            elif mutation=="identity":docs[str(self.root/"cont02/capture-1-v008/identity.json")]["summary"]={}
            else:docs[str(self.root/"cont02/capture-1-v008/identity.json")]["blocks"][0]["block_hash_hex"]="changed"
            with self.subTest(mutation=mutation),self.assertRaisesRegex(self.pilot.Refused,error):
                self.check_qualified_prefix(fixture)

    def supervised_receipt_fixture(self, exit_code):
        supervisor = load("scripts/cec-llwr-owned-supervisor.py", f"pilot_receipt_process_owner_{exit_code}")
        logs = self.root / f"synthetic-process-{exit_code}"
        logs.mkdir(mode=0o700)
        stdout = b"SYNTHETIC_STDOUT_\xff\n"
        stderr = b"SYNTHETIC_STDERR_\xfe\n"
        program = f"import os,sys;os.write(1,{stdout!r});os.write(2,{stderr!r});sys.exit({exit_code})"
        receipt = supervisor.supervise([sys.executable, "-B", "-c", program], self.pilot.environment(),
                                       ROOT, logs, 10, 3, publication_seconds=0.5)
        self.assertIsInstance(receipt["stdout"], bytes)
        self.assertIsInstance(receipt["stderr"], bytes)
        self.assertEqual(receipt["stdout"], stdout)
        self.assertEqual(receipt["stderr"], stderr)
        with self.assertRaises(TypeError):
            json.dumps(receipt)
        projected = self.pilot.supervision_record(receipt)
        destination = self.root / f"synthetic-process-{exit_code}-receipt.json"
        self.pilot.atomic(destination, projected)
        published = json.loads(destination.read_text())
        self.assertEqual(published, projected)
        self.assertNotIn("stdout", published)
        self.assertNotIn("stderr", published)
        self.assertEqual(published["exit_code"], exit_code)
        self.assertEqual(published["cleanup"]["remaining_owned"], 0)
        self.assertTrue(published["cleanup"]["census_complete"])
        self.assertTrue(published["resources_closed"])
        self.assertEqual((logs / "stdout").read_bytes(), stdout)
        self.assertEqual((logs / "stderr").read_bytes(), stderr)
        self.assertEqual(destination.stat().st_mode & 0o777, 0o600)
        return receipt, published

    def test_actual_supervised_success_publishes_json_projection_and_retains_raw_bytes(self):
        receipt, published = self.supervised_receipt_fixture(0)
        self.assertIsNone(receipt["failure"])
        self.assertIsNone(published["failure"])
        self.assertEqual(published["finalization_errors"], [])

    def test_actual_supervised_nonzero_exit_stays_nonzero_after_json_publication(self):
        receipt, published = self.supervised_receipt_fixture(7)
        self.assertEqual(published["exit_code"], receipt["exit_code"])
        self.assertNotEqual(published["exit_code"], 0)
        self.assertEqual(published["primary_failure"], receipt["primary_failure"])
        self.assertEqual(published["cleanup_failure"], receipt["cleanup_failure"])

    def test_byte_projection_matches_runner_summary_without_unknown_raw_fields(self):
        runner = load("scripts/cec-llwr-runner.py", "pilot_receipt_projection_runner")
        receipt = {"stdout": b"SYNTHETIC_STDOUT_\xff", "stderr": b"SYNTHETIC_STDERR_\xfe",
                   "unlisted_private_field": b"SYNTHETIC_UNLISTED_DATA", "failure": "SYNTHETIC_FAILURE",
                   "primary_failure": "SYNTHETIC_PRIMARY_FAILURE", "exit_code": 7,
                   "cleanup": {"remaining_owned": 0, "census_complete": True}, "resources_closed": True,
                   "finalization_errors": []}
        projected = self.pilot.supervision_record(receipt)
        self.assertEqual(projected, runner.summary(receipt))
        self.assertNotIn("unlisted_private_field", projected)
        self.assertNotIn("stdout", projected)
        self.assertNotIn("stderr", projected)
        self.assertEqual(json.loads(json.dumps(projected)), projected)


if __name__ == "__main__":
    unittest.main()
