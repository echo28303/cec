#!/usr/bin/env python3
"""No native initializers or sockets: meaningful NSR pressure contract checks."""
import importlib.util
import json
from pathlib import Path
import tempfile
import threading
import types
import unittest

ROOT = Path(__file__).resolve().parents[3]
SPEC = importlib.util.spec_from_file_location("cec_nsr_reliability", ROOT/"scripts/cec-nsr-reliability.py")
M = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(M)


class Contract(unittest.TestCase):
    def plan(self):
        p = M.default_plan()
        p["cases"] = ["malformed_json", "invalid_authorization"]
        return p

    def test_plan_rejects_unbounded_bool_duplicate_and_short_budget(self):
        p = M.default_plan()
        self.assertEqual(M.validate_plan(p)["planned_attempts"], 64)
        for key, value in (("rounds", True), ("workers", 17), ("phase_seconds", 1),
                           ("max_sent_bytes", 1024), ("target_indices", [0, 0]),
                           ("cases", ["invalid_proof", "invalid_proof"])):
            with self.subTest(key=key), self.assertRaises(M.Failure):
                M.validate_plan({**p, key: value})

    def test_private_mutation_never_offers_original_payment(self):
        original = bytes(range(256))*36
        bodies, rejected = M.prepare_cases(self.plan(), original)
        self.assertNotEqual(bodies["invalid_authorization"], M.payment_body(original))
        self.assertNotEqual(rejected["invalid_authorization"], M.transaction_id(original))
        self.assertEqual(len(original), 9216)

    def test_genuine_invalid_proof_requires_context_report_and_role(self):
        honest = bytearray(b"a"*9257)
        bad = bytearray(honest)
        bad[2000] ^= 1
        bad = bytes(bad)
        report = dict(schema="cec-a4-malformed-proof-v1", status="PASS", classification="INVALID_PROOF",
                      payment_bytes=len(bad), payment_sha256=M.hashlib.sha256(bad).hexdigest(),
                      accepted_root_hex=bad[124:156].hex(), private_material_persisted=False)
        qualified = {k: "a"*64 for k in ("sha256", "source_sha256", "bundle_id")}
        supplied = dict(payment=bad, report=report, qualified_role=qualified)
        M.prepare_cases(M.default_plan(), bytes(honest), supplied)
        for wrong in ({**supplied, "report": {**report, "classification": "INVALID_AUTHORIZATION"}},
                      {**supplied, "qualified_role": {}},
                      {**supplied, "payment": b"x"+bad[1:]}):
            with self.assertRaises(M.Failure):
                M.prepare_cases(M.default_plan(), bytes(honest), wrong)

    def test_http_response_missing_or_partial_is_unknown_not_zero(self):
        body = M.encoded(dict(ok=False, code="INVALID_PROOF", data=None))
        wire = b"HTTP/1.1 200 OK\r\nContent-Length: "+str(len(body)).encode()+b"\r\n\r\n"+body
        self.assertEqual(M.response_class(wire)["classification"], "INVALID_PROOF")
        self.assertIsNone(M.response_class(wire[:-1])["processed"])
        self.assertIsNone(M.response_class(b"")["processed"])
        accepted = M.encoded(dict(ok=True, code=None, data={}))
        raw = b"HTTP/1.1 200 OK\r\nContent-Length: "+str(len(accepted)).encode()+b"\r\n\r\n"+accepted
        self.assertEqual(M.response_class(raw)["classification"], "UNEXPECTED_ACCEPTANCE")

    def test_loopback_only_and_declarations_are_not_large_allocations(self):
        for target in ("localhost:80", "192.0.2.1:80", "127.0.0.1:65536"):
            with self.assertRaises(M.Failure): M.address(target)
        first, _, _ = M.packet("oversized_declaration", {}, M.default_plan())
        self.assertLess(len(first), 256)
        self.assertIn(b"Content-Length: 132097", first)

    def test_partial_send_and_closed_response_keep_actual_population(self):
        class Fake:
            def __init__(self): self.sent = 0; self.closed = False
            def settimeout(self, _): pass
            def send(self, value): self.sent += 3; return min(3, len(value))
            def recv(self, _): return b""
            def close(self): self.closed = True
        fake = Fake(); start = threading.Event()
        active = dict(lock=threading.Lock(), current=0, peak=0)
        p = self.plan(); bodies, _ = M.prepare_cases(p, b"a"*9257)
        row = M.inject(("127.0.0.1", 1), "malformed_json", bodies, p,
                       M.time.monotonic_ns()+10*M.NS, start, active,
                       transport=lambda *_args, **_kwargs: fake)
        expected = len(M.packet("malformed_json", bodies, p)[0])
        self.assertEqual(row["sent_bytes"], expected)
        self.assertTrue(start.is_set()); self.assertTrue(fake.closed)
        self.assertIsNone(row["processed"])
        self.assertEqual(active["current"], 0)

    def test_private_evidence_is_new_and_owner_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)/"result.json"
            M.write_private(p, {"status": "INCOMPLETE"})
            self.assertEqual(p.stat().st_mode & 0o777, 0o600)
            with self.assertRaises(M.Failure): M.write_private(p, {})

    def test_public_absence_cannot_substitute_for_private_audit(self):
        result = {"rejected_tx_ids": {"invalid_proof": "a"*64}}
        oracle = dict(schema="cec-nsr-invalid-stopped-oracle-v1", validators=9, tx_ids=["a"*64],
                      signed_replay_verified=True, receipts_absent=True,
                      checkpoint_entries_absent=True, private_authorizations_absent=True)
        M.assert_stopped_invalid(result, oracle)
        with self.assertRaises(M.Failure):
            M.assert_stopped_invalid(result, {**oracle, "private_authorizations_absent": None})

    def test_hooks_forbid_initializer_and_unlock(self):
        d = dict(fresh_initializers=0, preserve_original_state=True, automatic_unlock=False)
        callback = lambda _: dict(kind="original_state_restart", status="PASS")
        M.lifecycle_hook("original_state_restart", callback, d)
        for wrong in ({**d, "fresh_initializers": 1}, {**d, "automatic_unlock": True}):
            with self.assertRaises(M.Failure): M.lifecycle_hook("original_state_restart", callback, wrong)

    def test_pressure_is_not_processed_proof_rejection(self):
        r = dict(status="EXECUTED_REQUIRES_ROOT_SAFETY_AND_HONEST_ORACLES",
                 plan={"cases": ["invalid_proof"]},
                 census=dict(not_scheduled=0, attempted=1, planned=1),
                 attempts=[dict(case="invalid_proof", classification="BUSY", processed=True)])
        with self.assertRaises(M.Failure): M.check_rejection_classes(r)
        r["attempts"][0]["classification"] = "INVALID_AUTHORIZATION"
        with self.assertRaises(M.Failure): M.check_rejection_classes(r)
        r["attempts"][0]["classification"] = "INVALID_PROOF"
        self.assertEqual(M.check_rejection_classes(r)["processed_rejections"]["invalid_proof"], 1)

    def test_unobserved_oversize_rejection_is_incomplete(self):
        r = dict(status="EXECUTED_REQUIRES_ROOT_SAFETY_AND_HONEST_ORACLES",
                 plan={"cases": ["oversized_declaration"]},
                 census=dict(not_scheduled=0, attempted=1, planned=1),
                 attempts=[dict(case="oversized_declaration", classification="CONNECTION_CLOSED", processed=None)])
        with self.assertRaises(M.Failure): M.check_rejection_classes(r)
        r["attempts"][0].update(classification="MALFORMED", processed=True)
        M.check_rejection_classes(r)

    def test_actual_runtime_body_contract_is_hash_bound(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            descriptor = dict(consensus_limits={"max_frame_bytes": 65536})
            node = dict(schema="cec-node-config-v1", api_address="127.0.0.1:1",
                        config_hash_hex="a"*64, max_pending=256)
            pins = {}
            for name, value in (("network-descriptor.json", descriptor), ("node.json", node)):
                raw = M.encoded(value); (root/name).write_bytes(raw)
                pins[name] = M.hashlib.sha256(raw).hexdigest()
            run = types.SimpleNamespace(path=root, manifest=dict(config_hash_hex="a"*64,
                immutable_files_sha256=pins, validators=[dict(operator_id="v000", node_config="node.json",
                                                             api_address="127.0.0.1:1")]))
            self.assertEqual(M.admission_contract(run)["api_body_limit_bytes"], 132096)
            (root/"node.json").write_bytes(M.encoded({**node, "max_pending": 16}))
            with self.assertRaises(M.Failure): M.admission_contract(run)


if __name__ == "__main__":
    unittest.main()
