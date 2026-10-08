"""Strict parsing tests and explicit genuine offline native/common CEC fixtures.

Set CEC_LLWR_PREFIX_TEST_PLAN to the bounded component fixture plan. No daemon,
RPC, wallet actor, wallet state or retained validator signing key is needed.
Corruptions stay in separately identified negative-fixture directories.
"""
from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[3]


def load(relative, name):
    spec = importlib.util.spec_from_file_location(name, ROOT / relative)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def put(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")
    path.chmod(0o600)


class ParsingOnly(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.prefix = load("scripts/cec_llwr_prefix.py", "prefix_parser_only")

    def test_duplicate_nonfinite_trailing_and_malformed_json_refuse(self):
        for raw in (b'{"height":1,"height":2}', b'{"height":NaN}', b'{}{}', b'[]', b'{'):
            with self.subTest(raw=raw), self.assertRaises(self.prefix.Refused):
                self.prefix.rpc(raw, "commit")

    def test_forged_success_summary_is_not_a_commit(self):
        with self.assertRaisesRegex(self.prefix.Refused, "PREFIX_INPUT_SCHEMA"):
            self.prefix.rpc(b'{"status":"PASS","height":3}', "commit")


class GenuineAuthentication(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        plan_path = os.environ.get("CEC_LLWR_PREFIX_TEST_PLAN")
        if not plan_path:
            raise unittest.SkipTest("explicit genuine offline prefix fixture plan required")
        cls.plan = json.loads(Path(plan_path).read_bytes())
        cls.pilot = load("scripts/cec-llwr-two-payment-pilot.py", "prefix_genuine_pilot")
        cls.finalizer = load("scripts/cec-llwr-native-finalizer.py", "prefix_genuine_finalizer")
        cls.S = load("scripts/cec-llwr-owned-supervisor.py", "prefix_genuine_supervisor")
        cls.replay_run = SimpleNamespace(path=Path(cls.plan["run_directory"]), manifest_hash=cls.plan["manifest_sha256"])
        cls.fixture = Path(cls.plan["fixture_directory"])
        cls.source_pins = {str(ROOT / p): digest(ROOT / p) for p in cls.plan["source_files"]}
        cls.root = Path(tempfile.mkdtemp(prefix="genuine-prefix-", dir=cls.replay_run.path / "evidence"))
        cls.root.chmod(0o700)
        cls.summaries = {}
        cls.bootstrap_executions = 0
        for h in (1, 2, 3):
            logs = cls.root / f"bootstrap-{h}"
            logs.mkdir(mode=0o700)
            got = cls.S.supervise([cls.plan["generator"]["path"], "__replay_identity", str(cls.replay_run.path),
                str(cls.fixture / "nine"), str(h)], cls.pilot.PREFIX.Session.environment(), ROOT,
                logs, 30, 2, publication_seconds=.5)
            cls.bootstrap_executions += 1
            if got["exit_code"] != 0 or got["failure"] is not None:
                raise RuntimeError("GENUINE_FIXTURE_BOOTSTRAP_REFUSED")
            cls.summaries[h] = cls.pilot.PREFIX.document(got["stdout"])["summary"]
        cls.baseline = cls.capture("nine", 3, "BASELINE_VALID")
        cls.session = cls.new_session("baseline-authentication")
        cls.session.authenticate(cls.baseline)

    @classmethod
    def tearDownClass(cls):
        # Component derivatives and failed process output remain controlled.
        # Includes controller-created Sessions and direct negative-genesis
        # process fixtures, each with one retained supervisor stdout surface.
        executions = len(list(cls.root.rglob("stdout")))
        if executions > 160:
            raise RuntimeError("DECLARED_SMALL_REPLAY_BUDGET_EXCEEDED")
        put(cls.root / "qualification-counts.json", dict(genuine_node_replays=executions,
            max_height=3, native_debit=0, original_signing_keys_used=False, wallets_opened=0))
        print(f"GENUINE_NODE_REPLAYS={executions} MAX_HEIGHT=3 NATIVE_DEBIT=0", flush=True)

    @classmethod
    def new_session(cls, label):
        if not hasattr(cls, "sessions"):
            cls.sessions = []
        logs = Path(tempfile.mkdtemp(prefix=label + "-", dir=cls.root))
        session = cls.pilot.prefix_session(cls.replay_run, cls.plan["generator"], cls.S, logs,
            time.monotonic() + 300, cls.source_pins)
        cls.sessions.append(session)
        return session

    @classmethod
    def capture(cls, variant, height, label):
        root = Path(tempfile.mkdtemp(prefix=label + "-", dir=cls.replay_run.path / "evidence"))
        for node in cls.pilot.PREFIX.NODES:
            directory = root / node
            directory.mkdir(mode=0o700)
            for h in range(1, height + 1):
                for kind in ("block", "commit"):
                    path = directory / f"{kind}-{h}.json"
                    shutil.copyfile(cls.fixture / variant / path.name, path)
                    path.chmod(0o600)
        capture = dict(status="PASS", height=height, validators=9,
                       evidence=str(root.relative_to(cls.replay_run.path)), verified=copy.deepcopy(cls.summaries[height]))
        put(root / "result.json", capture)
        return capture

    def path(self, capture, name, node="v000"):
        return self.replay_run.path / capture["evidence"] / node / name

    def compare(self, before, after, session=None):
        return self.pilot.retained_prefix(self.replay_run, before, after, session or self.session)

    def test_seven_nine_and_valid_noncanonical_certificates(self):
        seven = self.capture("seven-noncanonical", 3, "VALID_SEVEN_NONCANONICAL")
        result = self.compare(seven, self.baseline)
        self.assertEqual((result["compared_heights"], result["compared_files"]), (27, 54))
        commit = json.loads(self.path(seven, "commit-1.json").read_bytes())["signed_header"]["commit"]
        self.assertEqual(sum(s["block_id_flag"] == 2 for s in commit["signatures"]), 7)

    def test_byte_identical_valid_captures(self):
        same = self.capture("identical", 3, "VALID_IDENTICAL")
        self.assertEqual(self.compare(self.baseline, same)["status"], "PASS")

    def test_envelope_whitespace_order_and_rpc_id_are_presentation(self):
        presented = self.capture("envelope", 3, "VALID_RPC_PRESENTATION")
        self.assertEqual(self.compare(self.baseline, presented)["status"], "PASS")

    def test_extension_compares_corresponding_state_not_different_tips(self):
        older = self.capture("nine", 2, "VALID_TWO_HEIGHT_PREFIX")
        self.assertNotEqual(older["verified"]["state_hash_hex"], self.baseline["verified"]["state_hash_hex"])
        result = self.compare(older, self.baseline)
        self.assertEqual((result["retained_height"], result["final_height"], result["compared_heights"]), (2, 3, 18))

    def test_genuinely_resigned_changed_round_authenticates_but_refuses_identity(self):
        changed = self.capture("signed-round-one", 3, "NEGATIVE_VALID_CERTIFICATE_DIFFERENT_ROUND")
        rows = self.session.authenticate(changed)
        self.assertEqual(rows["v000"][0][4], 1)
        with self.assertRaisesRegex(self.pilot.Refused, "PREFIX_IDENTITY_CHANGED"):
            self.compare(self.baseline, changed)

    def test_signature_quorum_duplicates_foreign_height_identity_and_signbytes_refuse(self):
        for variant in ("six-insufficient", "invalid-extra-signature", "duplicate-signer", "foreign-signer",
                        "round", "height", "part-set", "header"):
            with self.subTest(negative_fixture=variant):
                bad = self.capture(variant, 3, "NEGATIVE_" + variant)
                session = self.new_session("refuse-" + variant)
                with self.assertRaisesRegex(self.pilot.PREFIX.Refused, "PREFIX_AUTHENTICATION"):
                    session.authenticate(bad)
                self.assertEqual(session.executions, 1)

    def test_payload_predecessor_and_embedded_lastcommit_corruptions_refuse(self):
        for variant in ("payload", "predecessor", "embedded-round", "embedded-height", "embedded-part-set"):
            with self.subTest(negative_fixture=variant):
                bad = self.capture(variant, 3, "NEGATIVE_" + variant)
                with self.assertRaisesRegex(self.pilot.PREFIX.Refused, "PREFIX_AUTHENTICATION"):
                    self.new_session("refuse-" + variant).authenticate(bad)

    def test_valid_native_signature_cannot_rescue_wrong_cec_application_state(self):
        bad = self.capture("signed-wrong-apphash", 3, "NEGATIVE_NATIVE_VALID_CEC_INVALID")
        with self.assertRaisesRegex(self.pilot.PREFIX.Refused, "PREFIX_AUTHENTICATION"):
            self.new_session("refuse-cec-apphash").authenticate(bad)

    def test_canonical_true_cannot_rescue_bad_signature(self):
        bad = self.capture("invalid-extra-signature", 3, "NEGATIVE_CANONICAL_BAD_SIGNATURE")
        for node in self.pilot.PREFIX.NODES:
            path = self.path(bad, "commit-1.json", node)
            row = json.loads(path.read_bytes())
            row["canonical"] = True
            put(path, row)
        with self.assertRaisesRegex(self.pilot.PREFIX.Refused, "PREFIX_AUTHENTICATION"):
            self.new_session("refuse-canonical").authenticate(bad)

    def test_chain_roster_genesis_and_context_bindings_refuse(self):
        for kind in ("chain", "roster", "summary-context"):
            with self.subTest(negative_fixture=kind):
                bad = self.capture("nine", 3, "NEGATIVE_" + kind)
                if kind == "summary-context":
                    bad["verified"] = dict(bad["verified"], engine_genesis_sha256="f" * 64)
                    put(self.replay_run.path / bad["evidence"] / "result.json", bad)
                else:
                    for name in ("block-1.json", "commit-1.json"):
                        path = self.path(bad, name)
                        row = json.loads(path.read_bytes())
                        header = row["block"]["header"] if name.startswith("block") else row["signed_header"]["header"]
                        header["chain_id" if kind == "chain" else "validators_hash"] = "wrong-chain" if kind == "chain" else "FF" * 32
                        put(path, row)
                with self.assertRaisesRegex(self.pilot.PREFIX.Refused, "PREFIX_AUTHENTICATION"):
                    self.new_session("refuse-context").authenticate(bad)
        with self.assertRaisesRegex(self.pilot.Refused, "PREFIX_INTEGRITY"):
            self.pilot.prefix_session(SimpleNamespace(path=self.replay_run.path, manifest_hash="f" * 64),
                self.plan["generator"], self.S, self.root, time.monotonic() + 10, self.source_pins)

    def test_lower_tip_missing_height_missing_capture_and_roster_refuse(self):
        low = self.capture("lower-tip", 1, "NEGATIVE_LOWER_TIP_COMPARISON")
        with self.assertRaisesRegex(self.pilot.Refused, "PILOT_PREFIX_HEIGHT"):
            self.compare(self.baseline, low)
        for kind in ("height", "capture", "roster", "declared-roster"):
            with self.subTest(negative_fixture=kind):
                missing = self.capture("nine", 3, "NEGATIVE_MISSING_" + kind)
                if kind == "height":
                    self.path(missing, "commit-2.json", "v008").unlink()
                elif kind == "capture":
                    (self.replay_run.path / missing["evidence"] / "result.json").unlink()
                elif kind == "roster":
                    (self.replay_run.path / missing["evidence"] / "v008").rename(self.replay_run.path / missing["evidence"] / "foreign")
                else:
                    missing["validators"] = 8
                with self.assertRaisesRegex(self.pilot.PREFIX.Refused, "PREFIX_COVERAGE"):
                    self.new_session("refuse-coverage").authenticate(missing)

    def test_each_ninth_roster_position_and_both_files_remain_required(self):
        for node in self.pilot.PREFIX.NODES:
            for kind in ("block", "commit"):
                with self.subTest(node=node, kind=kind):
                    bad = self.capture("nine", 3, "NEGATIVE_REQUIRED_FILE")
                    self.path(bad, f"{kind}-3.json", node).unlink()
                    with self.assertRaisesRegex(self.pilot.PREFIX.Refused, "PREFIX_COVERAGE_HEIGHT"):
                        self.new_session("refuse-required-file").authenticate(bad)

    def test_artifact_substitution_after_verification_refuses(self):
        same = self.capture("nine", 3, "NEGATIVE_POST_VERIFY_SUBSTITUTION")
        session = self.new_session("substitution")
        session.authenticate(same)
        path = self.path(same, "commit-3.json", "v008")
        original = path.read_bytes()
        path.rename(path.with_suffix(".original"))
        path.write_bytes(original)
        path.chmod(0o600)
        # Leave directory population unchanged; inode/ctime identity must refuse
        # even a replacement with identical bytes, without another oracle run.
        path.with_suffix(".original").rename(self.root / "substituted-original.json")
        with self.assertRaisesRegex(self.pilot.PREFIX.Refused, "PREFIX_INPUT_CHANGED"):
            session.authenticate(same)
        self.assertEqual(session.executions, 9)

    def test_stale_or_forged_success_summary_cannot_replace_fresh_oracle(self):
        bad = self.capture("invalid-extra-signature", 3, "NEGATIVE_FORGED_PASS")
        bad["verified"]["status"] = "PASS"
        put(self.replay_run.path / bad["evidence"] / "result.json", bad)
        with self.assertRaisesRegex(self.pilot.PREFIX.Refused, "PREFIX_AUTHENTICATION"):
            self.new_session("forged-pass").authenticate(bad)
        same = self.capture("nine", 3, "NEGATIVE_STALE_VERIFIER_OUTPUT")
        original = self.S.isolated_supervise
        def stale(*args, **kwargs):
            got = original(*args, **kwargs)
            report = self.pilot.PREFIX.document(got["stdout"])
            report["blocks"][0]["commit_file_sha256"] = "f" * 64
            got["stdout"] = json.dumps(report).encode()
            return got
        with patch.object(self.S, "isolated_supervise", side_effect=stale), \
                self.assertRaisesRegex(self.pilot.PREFIX.Refused, "PREFIX_INPUT_CHANGED"):
            self.new_session("stale-output").authenticate(same)

    def test_duplicate_unknown_and_ambiguous_rpc_data_refuse_before_authentication(self):
        for corruption in ("duplicate", "unknown", "ambiguous"):
            with self.subTest(negative_fixture=corruption):
                bad = self.capture("nine", 3, "NEGATIVE_PARSING_" + corruption)
                path = self.path(bad, "commit-1.json")
                raw = path.read_bytes()
                if corruption == "duplicate":
                    raw = raw.replace(b'"canonical":true', b'"canonical":true,"canonical":false')
                    if raw == path.read_bytes():
                        row = json.loads(raw)
                        raw = json.dumps(row).replace('"canonical": true', '"canonical": true, "canonical": false').encode()
                    path.write_bytes(raw)
                else:
                    row = json.loads(raw)
                    if corruption == "unknown":
                        row["signed_header"]["header"]["unknown"] = True
                    else:
                        row.update(jsonrpc="2.0", id=1, result=copy.deepcopy(row))
                    put(path, row)
                session = self.new_session("parsing-negative")
                with self.assertRaisesRegex(self.pilot.PREFIX.Refused, "PREFIX_INPUT"):
                    session.authenticate(bad)
                self.assertEqual(session.executions, 0)

    def test_controller_refusal_cannot_launch_wallet_actor(self):
        T = self.pilot
        bad = self.capture("invalid-extra-signature", 3, "NEGATIVE_CONTROLLER_GATE")
        output = Path(tempfile.mkdtemp(prefix="controller-", dir=self.root))
        result = {"status": "RUNNING", "cleanup": "PENDING"}
        put(output / "result.json", result)
        value = {"output_directory": str(output), "historical_capture": self.baseline,
                 "source_sha256": {str(Path(p).relative_to(ROOT)): h for p, h in self.source_pins.items()}}
        run = SimpleNamespace(path=self.replay_run.path, manifest_hash=self.replay_run.manifest_hash,
                              start=Mock(), verify=Mock(side_effect=[bad, bad]))
        store = Mock()
        store.verify.return_value = Path(self.plan["generator"]["path"])
        candidate = {"roles": {"generator": {"sha256": self.plan["generator"]["sha256"],
                                                "bytes": Path(self.plan["generator"]["path"]).stat().st_size}}}
        libc = Mock()
        libc.prctl.return_value = 0
        actual_load = T.C.load
        def controlled_load(name, identifier):
            if name == "scripts/cec-llwr-owned-supervisor.py":
                return self.S
            if name in ("scripts/cec-net-exec.py", "scripts/cec-contention-recovery.py"):
                return Mock()
            return actual_load(name, identifier)
        with patch.object(T, "preflight", return_value=(value, run, store, candidate)), \
                patch.object(T.C.b, "require_isolated_namespace"), \
                patch.object(T.C, "load", side_effect=controlled_load), \
                patch.object(T.C, "stop_owned", return_value=[]), \
                patch("subprocess.run", return_value=SimpleNamespace(returncode=0)), \
                patch.object(T.ctypes, "CDLL", return_value=libc), \
                patch.object(T, "runtime_argv", side_effect=AssertionError("WALLET_ACTOR_MUST_NOT_LAUNCH")), \
                patch.object(T.signal, "signal"), patch.object(T.signal, "setitimer"):
            self.assertEqual(T.inner(SimpleNamespace(parent_netns="1:2")), 1)
        closed_result = json.loads((output / "result.json").read_bytes())
        self.assertEqual(closed_result["status"], "FAIL")
        self.assertTrue(closed_result["failure_code"].startswith("PREFIX_AUTHENTICATION"))
        self.assertNotIn("monetary_census", closed_result)
        store.materialize.assert_not_called()
        self.assertEqual(run.start.call_count, 1)  # controlled stub; no daemon

    def test_final_accounting_refusal_precedes_any_private_census(self):
        bad = self.capture("invalid-extra-signature", 3, "NEGATIVE_FINALIZER_GATE")
        scenario = {"historical_capture": self.baseline}
        native = {"before_signed_replay": self.baseline}
        with patch.object(self.pilot, "census_input_pins", side_effect=AssertionError("PRIVATE_CENSUS_FORBIDDEN")), \
                self.assertRaisesRegex(self.pilot.Refused, "PREFIX_AUTHENTICATION"):
            self.finalizer.census({"recipe": "two_payment_pilot", "controller_output_directory": str(self.root)},
                self.S, self.pilot, scenario, native, self.replay_run, bad, self.session)

    def full_finalizer(self, final_capture, cursor):
        """Controlled component adapter; configuration is synthetic, oracle is real.

        Only source/recipe preflight is stubbed. Exercise finalize's actual
        capture discovery, snapshots, Session authentication and gate ordering.
        No wallet cursor or financial census operation is permitted to run.
        """
        F, T = self.finalizer, self.pilot
        control = Path(tempfile.mkdtemp(prefix="full-finalizer-", dir=self.root))
        scenario = {"historical_capture": self.baseline}
        put(control / "scenario.json", scenario)
        put(control / "result.json", {"schema": T.RESULT, "status": "FAIL", "cleanup": "STOPPED_REAPED",
            "attempt_id": "PROCESS_FIXTURE_ONLY", "manifest_sha256": self.replay_run.manifest_hash,
            "plan_sha256": digest(control / "scenario.json"), "before_signed_replay": self.baseline,
            "after_signed_replay": final_capture})
        config = {"recipe": "two_payment_pilot", "context": "PROCESS_FIXTURE_ONLY", "replay_seconds": 300,
            "run_id": "OFFLINE_PREFIX_FIXTURE_ONLY", "run_directory": str(self.replay_run.path),
            "controller_output_directory": str(control), "controller": {"path": str(ROOT / "scripts/cec-llwr-two-payment-pilot.py")},
            "scenario": {"path": str(control / "scenario.json"), "sha256": digest(control / "scenario.json")},
            "immutable_roles": {"generator": self.plan["generator"]},
            "source_pins": [{"path": p, "sha256": h} for p, h in self.source_pins.items()]}
        put(control / "config.json", config)
        original_load = F.load
        def controlled_load(path, name):
            if name == "llwr_finalizer_supervisor":
                return self.S
            if name == "llwr_complete_native_controller":
                return T
            return original_load(path, name)
        with patch.object(F, "configuration", return_value=config), \
                patch.object(F, "load", side_effect=controlled_load), \
                patch.object(T, "prefix_session", return_value=self.session), \
                patch.object(T, "verify_wallet_cursors", side_effect=cursor) as cursors, \
                patch.object(T, "census_input_pins", return_value={}), \
                patch.object(F, "census", side_effect=AssertionError("FINANCIAL_CENSUS_FORBIDDEN")) as census:
            try:
                F.finalize(control / "config.json", control / "consumer")
            finally:
                self.assertEqual(census.call_count, 0)
                self.cursor_calls = cursors.call_count
        return control

    def test_full_finalize_failure_gate_precedes_cursor_and_financial_census(self):
        bad = self.capture("invalid-extra-signature", 3, "NEGATIVE_FULL_FINALIZE")
        with self.assertRaisesRegex(self.pilot.PREFIX.Refused, "PREFIX_AUTHENTICATION"):
            self.full_finalizer(bad, AssertionError("CURSOR_ACTOR_FORBIDDEN"))
        self.assertEqual(self.cursor_calls, 0)

    def test_full_finalize_valid_prefix_reaches_cursor_gate_without_financial_success(self):
        class CursorGateReached(RuntimeError):
            pass
        with self.assertRaises(CursorGateReached):
            self.full_finalizer(self.baseline, CursorGateReached("COMPONENT_GATE_REACHED"))
        self.assertEqual(self.cursor_calls, 1)

    def test_input_change_during_genuine_verification_refuses(self):
        same = self.capture("nine", 3, "NEGATIVE_DURING_VERIFICATION_CHANGE")
        session = self.new_session("verification-race")
        original = self.S.isolated_supervise
        changed = False
        def substitute(*args, **kwargs):
            nonlocal changed
            result = original(*args, **kwargs)
            if not changed:
                path = self.path(same, "commit-3.json")
                path.write_bytes(path.read_bytes() + b"\n")
                changed = True
            return result
        with patch.object(self.S, "isolated_supervise", side_effect=substitute), \
                self.assertRaisesRegex(self.pilot.PREFIX.Refused, "PREFIX_INPUT_CHANGED"):
            session.authenticate(same)
        self.assertTrue(changed)

    def test_genesis_roster_context_and_verifier_pins_cannot_be_rebound(self):
        for field in ("chain_id", "roster"):
            with self.subTest(negative_fixture=field):
                run = Path(tempfile.mkdtemp(prefix="NEGATIVE_CONTEXT_", dir=self.root))
                for name in self.pilot.PREFIX.TRUST:
                    path = run / name
                    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                    shutil.copyfile(self.replay_run.path / name, path)
                    path.chmod(0o600)
                (run / "bin").mkdir(mode=0o700)
                os.link(self.replay_run.path / "bin/cec-engine-observer", run / "bin/cec-engine-observer")
                doc = json.loads((run / "engine-genesis.json").read_bytes())
                if field == "chain_id":
                    doc["chain_id"] = "CEC_INVALID_FIXTURE_CHAIN"
                else:
                    doc["validators"][0]["power"] = "11"
                put(run / "engine-genesis.json", doc)
                sentinel = json.loads((run / "RUN-SENTINEL.json").read_bytes())
                sentinel["canonical_path"] = str(run)
                put(run / "RUN-SENTINEL.json", sentinel)
                manifest = json.loads((run / "manifest.json").read_bytes())
                manifest.update(canonical_path=str(run), sentinel_sha256=digest(run / "RUN-SENTINEL.json"),
                                engine_genesis_sha256=digest(run / "engine-genesis.json"))
                manifest["immutable_files_sha256"]["engine-genesis.json"] = digest(run / "engine-genesis.json")
                put(run / "manifest.json", manifest)
                logs = run / "negative-oracle"
                logs.mkdir(mode=0o700)
                result = self.S.supervise([self.plan["generator"]["path"], "__replay_identity", str(run),
                    str(self.fixture / "nine"), "3"], self.pilot.PREFIX.Session.environment(), ROOT,
                    logs, 30, 2, publication_seconds=.5)
                self.bootstrap_executions += 1
                self.assertNotEqual(result["exit_code"], 0)
                self.assertEqual(result["cleanup"]["remaining_owned"], 0)
        for generator, sources in ((dict(self.plan["generator"], sha256="f" * 64), self.source_pins),
                                   (self.plan["generator"], dict.fromkeys(self.source_pins, "f" * 64))):
            with self.assertRaisesRegex(self.pilot.Refused, "PREFIX_INTEGRITY"):
                self.pilot.prefix_session(self.replay_run, generator, self.S, self.root,
                                         time.monotonic() + 10, sources)


if __name__ == "__main__":
    unittest.main()
