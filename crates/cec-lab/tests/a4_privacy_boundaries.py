"""Finite default-output/export boundaries with fresh in-memory canaries.

These are support projection tests, not payments or a universal encoding scan.
Real wallet/native material is exercised by the two private_output_tests modules.
Private fields and random values are never written, printed, or used as assertion
operands that would reveal them on failure. Explicit owner-local wallet status
and requests remain private inputs, not public export candidates.
"""
import base64
import copy
import importlib.util
import json
import os
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[3]
FIELDS = ("seed", "viewing_key", "outgoing_viewing_key", "memo", "note_plaintext",
          "proof_witness", "uncommitted_output_witness", "balances_atomic",
          "private_request", "nullifiers")


def module(name, relative):
    spec = importlib.util.spec_from_file_location(name, ROOT / relative)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


A = module("a4_privacy_api_shape", "crates/cec-lab/tests/api_metrics_shape.py")
E = module("a4_privacy_export_fixture", "crates/cec-lab/tests/concurrent_export.py")
X = E.X


class PrivacyBoundaries(unittest.TestCase):
    def setUp(self):
        # Distinctive, freshly sampled material, with no persisted fixture value.
        raw = os.urandom(96)
        self.secret = base64.b64encode(raw).decode("ascii")
        self.matrix = object.__new__(A.A.Matrix)

    def reject(self, function, *args):
        try:
            function(*args)
        except (A.A.MatrixError, X.Failure, X.S.Failure, X.E.Failure,
                X.M.Invalid, X.N.Invalid, X.C.Invalid) as failure:
            if self.secret in str(failure):
                raise AssertionError("PRIVATE_FAILURE_ECHO") from None
        else:
            raise AssertionError("PRIVATE_FIELD_ACCEPTED")

    def clean(self, value):
        if self.secret in json.dumps(value, sort_keys=True):
            raise AssertionError("PRIVATE_PROJECTION_LEAK")

    def test_named_private_fields_refused_at_all_metric_object_boundaries(self):
        paths = ((), ("reserve",), ("publish",), ("collector",), ("verify",),
                 ("transport",), ("storage",), ("storage", "context"),
                 ("storage", "counters"), ("storage", "db_gauges"),
                 ("diagnostics",), ("diagnostics", "events", 0))
        for path in paths:
            for field in FIELDS:
                value = A.aggregate()
                target = value
                for component in path:
                    target = target[component]
                target[field] = self.secret
                self.reject(self.matrix.metrics_shape, value)

    def test_private_balance_and_request_context_refused_even_for_short_values(self):
        # Amounts cannot be byte-scanned globally: heights/fees/counts are public.
        # Their forbidden field/context is the oracle, not numeric coincidence.
        for amount in (0, 1, int.from_bytes(os.urandom(8), "little")):
            for field, private in (
                ("balances_atomic", {"SPENDABLE": str(amount)}),
                ("private_request", {"receiver": self.secret, "amount_atomic": str(amount)}),
                ("decrypted_amount", amount),
            ):
                value = A.aggregate()
                value[field] = private
                self.reject(self.matrix.metrics_shape, value)

    def test_known_public_counter_values_are_preserved(self):
        value = A.aggregate()
        value["submitted"] = int.from_bytes(os.urandom(4), "little")
        self.matrix.metrics_shape(value)
        self.clean(value)

    def test_wallet_command_projection_rejects_named_private_fields(self):
        for field in FIELDS:
            value = E.F.command("scan", 100, None)
            value[field] = self.secret
            self.reject(X.command, value)

    def test_free_error_text_is_redacted_for_declared_encodings(self):
        # Encodings describe this test's finite scope, not arbitrary secrets.
        raw = base64.b64decode(self.secret)[:32]
        encodings = (self.secret, raw.hex(), raw.hex().upper(),
                     base64.b64encode(raw).decode("ascii"),
                     base64.urlsafe_b64encode(raw).decode("ascii").rstrip("="),
                     json.dumps(list(raw), separators=(",", ":")))
        for text in encodings:
            value = E.F.command("send", 100, E.HASH)
            value.update(succeeded=False, error_code=text)
            if len(text) > 128:
                self.reject(X.command, value)
                continue
            projected = X.command(value)
            self.clean(projected)
            if text in json.dumps(projected):
                raise AssertionError("PRIVATE_ENCODED_DIAGNOSTIC_LEAK")
            if projected["failure_diagnostic"]["classification"] != "REDACTED_UNRECOGNIZED":
                raise AssertionError("PRIVATE_ERROR_CLASSIFICATION")

    def test_action_allowlist_blocks_private_wallet_status_and_material(self):
        fixture = E.ConcurrentExport()
        fixture.setUp()
        try:
            action = fixture.fixture()[4]["actions"][0]
            for field in FIELDS:
                value = copy.deepcopy(action)
                value[field] = self.secret
                self.reject(X.action, value, "cec")
        finally:
            fixture.doCleanups()


if __name__ == "__main__":
    unittest.main()
