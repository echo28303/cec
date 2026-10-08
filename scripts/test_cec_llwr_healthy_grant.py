"""Synthetic grant accounting and durable invocation tests; no native traffic."""
import copy
import hashlib
import importlib.machinery
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch


spec = importlib.util.spec_from_file_location("healthy_grant", Path(__file__).with_name("cec_llwr_healthy_grant.py"))
G = importlib.util.module_from_spec(spec)
spec.loader.exec_module(G)


class GrantTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.root.chmod(0o700)
        self.run = self.root / ".local" / "new-network"
        self.directory = self.root / G.GRANT_RELATIVE / "invocations"
        self.directory.mkdir(parents=True, mode=0o700)
        original = []
        for kind, count in zip(G.KINDS, (12, 16)):
            for i in range(count):
                original.append(dict(attempt_id=f"{kind}-{i}", kind=kind, budget_consumed=True, start="start", end="end"))
        original.append(dict(attempt_id="B1-N9-03-PILOT-cont03", kind=G.KINDS[1], budget_consumed=True, start="start", end="end"))
        self.reference = dict(schema="cec-llwr-run-ledger-v1", goal=G.GOAL, attempts=original,
            budget=dict(fresh_initializations_consumed=12, fresh_initializations_limit=12,
                max_fresh_network_initializations=12, max_retained_network_continuations=16,
                retained_continuations_consumed=16, retained_continuations_limit=16),
            authorization_extension=dict(authorization_id="LLWR-CONT03-20261008", remaining=0,
                retained_continuations_consumed=1, lifetime_retained_continuations_consumed=17))
        reference_path = self.root / G.REFERENCE_RELATIVE
        reference_path.parent.mkdir(parents=True, mode=0o700)
        self.reference_pin = self.write(reference_path, self.reference)
        self.addCleanup(patch.stopall)
        patch.object(G, "REFERENCE_SHA256", self.reference_pin["sha256"]).start()
        self.auth = dict(schema=G.SCHEMA, authorization_id=G.AUTHORIZATION_ID, goal=G.GOAL,
            scope="HEALTHY_NATIVE_M1_M5", terminal_ledger=self.reference_pin,
            additional_fresh_initializations=8, additional_retained_continuations=24,
            starting_lifetime_fresh_initializations_consumed=12,
            starting_lifetime_retained_continuations_consumed=17, invocation_directory=str(self.directory))
        self.auth_pin = self.write(self.directory.parent / "authorization.json", self.auth)
        self.value = dict(attempt_id="B1-N9-04", attempt_kind=G.KINDS[0], network_attempt_id="B1-N9-04",
            run_directory=str(self.run), network_plan_sha256="a"*64,
            allowance_reference=self.reference_pin, authorization_grant=self.auth_pin)
        self.ledger = copy.deepcopy(self.reference)
        self.update_accounting()
        self.plan_sha = "b"*64

    def write(self, path, value):
        path.write_text(json.dumps(value))
        path.chmod(0o600)
        return dict(path=str(path), sha256=hashlib.sha256(path.read_bytes()).hexdigest())

    def update_accounting(self):
        self.ledger["supplemental_grant"] = G.accounting(self.auth, self.auth_pin, self.ledger["attempts"][29:])

    def debit(self):
        state = {key:self.value[key] for key in ("run_directory",)}
        if self.value["attempt_kind"] == G.KINDS[1]:
            state.update({key:self.value[key] for key in ("run_id", "manifest_sha256")})
        row = dict(attempt_id=self.value["attempt_id"], kind=self.value["attempt_kind"],
            network_attempt_id=self.value["network_attempt_id"], state_identity=state,
            prospective_plan=dict(plan_sha256=self.plan_sha, network_plan_sha256=self.value["network_plan_sha256"]),
            authorization_id=G.AUTHORIZATION_ID, budget_consumed=True, start="start", end=None,
            outcome="INITIALIZER_INVOKED" if self.value["attempt_kind"] == G.KINDS[0] else "CONTINUATION_DECLARED")
        self.ledger["attempts"].append(row)
        self.update_accounting()
        return row

    def validate(self, charged=False):
        return G.validate(self.value, self.ledger, self.plan_sha, charged=charged, root=self.root)

    def claim(self):
        return G.claim_invocation(self.value, self.ledger, self.plan_sha, root=self.root)

    def test_separate_lifetime_and_grant_accounting(self):
        self.assertEqual(self.validate()["lifetime_retained_continuations"], 17)
        self.debit()
        result = self.validate(True)
        self.assertEqual(result["fresh_initializations"], 1)
        self.assertEqual(result["lifetime_fresh_initializations"], 13)
        self.assertEqual(self.ledger["budget"], self.reference["budget"])

    def test_real_durable_claim_refuses_duplicate(self):
        self.debit()
        self.claim()
        receipt = self.directory / "B1-N9-04.json"
        self.assertEqual(receipt.stat().st_mode & 0o777, 0o600)
        self.assertTrue(self.validate(True)["execution_authorized"])
        with self.assertRaisesRegex(G.Refused, "GRANT_DUPLICATE_INVOCATION"):
            self.claim()

    def test_older_ledger_cannot_rearm_new_identifier(self):
        self.debit()
        self.claim()
        self.ledger["attempts"] = self.ledger["attempts"][:29]
        self.update_accounting()
        self.value.update(attempt_id="B1-N9-05", network_attempt_id="B1-N9-05")
        with self.assertRaisesRegex(G.Refused, "GRANT_LEDGER_REARMED_OR_INVOCATION_CHANGED"):
            self.validate()

    def test_closed_attempt_and_historical_ids_refuse(self):
        row = self.debit()
        row["end"] = "end"
        with self.assertRaisesRegex(G.Refused, "GRANT_EXACT_ACTIVE_ATTEMPT"):
            self.validate(True)
        self.value.update(attempt_id="B1-N9-03-PILOT-cont03", network_attempt_id="B1-N9-03-PILOT-cont03")
        with self.assertRaisesRegex(G.Refused, "GRANT_HISTORICAL_ATTEMPT_REUSE"):
            self.validate()

    def test_original_history_budget_and_extension_preserved(self):
        for key in ("attempts", "budget", "authorization_extension"):
            saved = copy.deepcopy(self.ledger)
            if key == "attempts":
                self.ledger[key][0]["end"] = "rewritten"
            else:
                self.ledger[key]["unexpected"] = True
            with self.subTest(key=key), self.assertRaises(G.Refused):
                self.validate()
            self.ledger = saved

    def test_debit_plan_state_network_and_duplicates_refuse(self):
        row = self.debit()
        for key, change in (("network_attempt_id", "wrong"), ("state_identity", {}),
                            ("prospective_plan", {}), ("budget_consumed", False)):
            saved = copy.deepcopy(row[key])
            row[key] = change
            with self.subTest(key=key), self.assertRaises(G.Refused):
                self.validate(True)
            row[key] = saved
        self.ledger["attempts"].append(copy.deepcopy(row))
        with self.assertRaisesRegex(G.Refused, "GRANT_DUPLICATE_ATTEMPT"):
            self.validate(True)

    def test_fresh_exhaustion_includes_failed_invocations(self):
        for i in range(8):
            self.value.update(attempt_id=f"new-{i}", network_attempt_id=f"new-{i}")
            row = self.debit()
            self.claim()
            row.update(end="end", outcome="FAIL_STARTUP")
        self.value.update(attempt_id="new-8", network_attempt_id="new-8")
        with self.assertRaisesRegex(G.Refused, "GRANT_EXHAUSTED"):
            self.validate()
        self.debit()
        with self.assertRaisesRegex(G.Refused, "GRANT_EXHAUSTED"):
            self.validate(True)

    def test_retained_wrong_network_refuses_and_actual_original_state_accepted(self):
        row = self.debit()
        self.claim()
        row.update(end="end", outcome="PASS", state_identity=dict(run_directory=str(self.run), run_id="c"*32, manifest_sha256="d"*64))
        # Initialization records its final manifest without rewriting its receipt.
        self.value.update(attempt_id="B1-N9-04-cont01", attempt_kind=G.KINDS[1], run_id="c"*32, manifest_sha256="d"*64)
        self.assertFalse(self.validate()["execution_authorized"])
        self.debit()
        self.assertTrue(self.validate(True)["execution_authorized"])
        self.value["manifest_sha256"] = "e"*64
        with self.assertRaisesRegex(G.Refused, "GRANT_ORIGINAL_RETAINED_NETWORK"):
            self.validate(True)

    def test_retained_exhaustion_preserves_failed_attempts_and_lifetime(self):
        origin = self.debit()
        self.claim()
        origin.update(end="end",outcome="PASS",state_identity=dict(run_directory=str(self.run),run_id="c"*32,manifest_sha256="d"*64))
        self.value.update(attempt_kind=G.KINDS[1],run_id="c"*32,manifest_sha256="d"*64)
        for i in range(24):
            self.value["attempt_id"] = f"B1-N9-04-cont{i:02}"
            row = self.debit()
            self.claim()
            row.update(end="end",outcome="FAIL_STARTUP")
        self.assertEqual(self.ledger["supplemental_grant"]["lifetime_retained_continuations_consumed"],41)
        self.value["attempt_id"] = "B1-N9-04-cont24"
        with self.assertRaisesRegex(G.Refused,"GRANT_EXHAUSTED"):
            self.validate()
        self.debit()
        with self.assertRaisesRegex(G.Refused,"GRANT_EXHAUSTED"):
            self.validate(True)

    def test_open_previous_attempt_or_missing_receipt_refuses(self):
        self.debit()
        self.value.update(attempt_id="B1-N9-05", network_attempt_id="B1-N9-05")
        with self.assertRaisesRegex(G.Refused, "GRANT_PRIOR_INVOCATION_REQUIRED"):
            self.validate()
        self.value.update(attempt_id="B1-N9-04", network_attempt_id="B1-N9-04")
        self.claim()
        self.value.update(attempt_id="B1-N9-05", network_attempt_id="B1-N9-05")
        with self.assertRaisesRegex(G.Refused, "GRANT_PRIOR_ATTEMPT_NOT_CLOSED"):
            self.validate()

    def test_accounting_counter_and_allowance_mutations_refuse(self):
        self.ledger["supplemental_grant"]["fresh_initializations_remaining"] = 100
        with self.assertRaisesRegex(G.Refused, "GRANT_SEPARATE_ACCOUNTING"):
            self.validate()
        self.update_accounting()
        self.auth["additional_fresh_initializations"] = 100
        self.auth_pin = self.write(self.directory.parent / "authorization.json", self.auth)
        self.value["authorization_grant"] = self.auth_pin
        with self.assertRaisesRegex(G.Refused, "GRANT_EXACT_OWNER_AUTHORIZATION"):
            self.validate()

    def test_symlink_and_public_authorization_refuse(self):
        path = Path(self.auth_pin["path"])
        path.chmod(0o644)
        with self.assertRaisesRegex(G.Refused, "GRANT_OWNER_PRIVATE_PATH"):
            self.validate()
        path.chmod(0o600)
        alias = self.root / "alias.json"
        alias.symlink_to(path)
        self.value["authorization_grant"]["path"] = str(alias)
        with self.assertRaisesRegex(G.Refused, "GRANT_CANONICAL_AUTHORIZATION"):
            self.validate()

    def test_corrupt_receipt_is_preserved_and_fails_closed(self):
        self.debit()
        self.claim()
        path = self.directory / "B1-N9-04.json"
        path.write_text("{incomplete")
        with self.assertRaises(ValueError):
            self.validate(True)
        self.assertTrue(path.exists())

    def test_real_candidate_guard_requires_claim_and_refuses_reuse(self):
        candidate_path = Path(__file__).with_name("cec-llwr-benchmark-candidate.py")
        loader = importlib.machinery.SourceFileLoader("healthy_grant_candidate_interface",str(candidate_path))
        spec = importlib.util.spec_from_loader(loader.name,loader)
        C = importlib.util.module_from_spec(spec)
        loader.exec_module(C)
        self.value["measurement_profile"] = C.HEALTHY_PROFILE
        # Inject only the synthetic authority fixture root/module. The actual
        # candidate ledger guard calls the actual grant validator and journal.
        with patch.object(C,"ROOT",self.root), patch.object(C,"load",return_value=G):
            self.assertFalse(C.ledger_check(self.value,self.ledger,self.plan_sha)["execution_authorized"])
            row = self.debit()
            with self.assertRaisesRegex(C.Refused,"HEALTHY_INITIALIZER_INVOCATION_REQUIRED"):
                C.ledger_check(self.value,self.ledger,self.plan_sha,charged=True)
            self.claim()
            self.assertTrue(C.ledger_check(self.value,self.ledger,self.plan_sha,charged=True)["execution_authorized"])
            row.update(end="end",outcome="FAIL_STARTUP")
            with self.assertRaisesRegex(C.Refused,"GRANT_EXACT_ACTIVE_ATTEMPT"):
                C.ledger_check(self.value,self.ledger,self.plan_sha,charged=True)
            row["end"] = None
            row["network_attempt_id"] = "wrong-network"
            with self.assertRaisesRegex(C.Refused,"GRANT_EXACT_ACTIVE_ATTEMPT"):
                C.ledger_check(self.value,self.ledger,self.plan_sha,charged=True)

    def test_canonical_authorization_and_journal_refuse_alternate_grant(self):
        alternate = self.root / "alternate.json"
        self.value["authorization_grant"] = self.write(alternate,self.auth)
        with self.assertRaisesRegex(G.Refused,"GRANT_CANONICAL_AUTHORIZATION"):
            self.validate()
        self.value["authorization_grant"] = self.auth_pin
        empty = self.root / ".local/other-invocations"
        empty.mkdir(mode=0o700)
        self.auth["invocation_directory"] = str(empty)
        self.value["authorization_grant"] = self.write(Path(self.auth_pin["path"]),self.auth)
        with self.assertRaisesRegex(G.Refused,"GRANT_INDEPENDENT_INVOCATION_DIRECTORY"):
            self.validate()


if __name__ == "__main__":
    unittest.main()
