"""Pure fresh S09 lab selection checks; no wallet, native state or services."""
import ast
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
DRIVER = ROOT / "scripts/cec-lab"
NAMES = {"LabError", "require", "pairs", "read_json", "digest", "swaps_s09_run_path", "swaps_s07_run_path",
         "swaps_s08_run_path", "_current_local_topology", "guarded_engine_provenance",
         "matches_guarded_engine_provenance", "reviewed_guard_candidate"}
TREE = ast.parse(DRIVER.read_text(), filename=str(DRIVER))
BODY = [node for node in TREE.body if isinstance(node, (ast.FunctionDef, ast.ClassDef)) and node.name in NAMES
        or isinstance(node, ast.Assign) and any(isinstance(target, ast.Name) and target.id.startswith(("SWAPS_", "DPOS_", "NAM_", "GUARD_")) for target in node.targets)]
SUBJECT = {"Path": Path, "hashlib": hashlib, "json": json, "MAX_RESPONSE": 64*1024*1024, "MAX_LOCAL_PLAN": 4*1024*1024}
exec(compile(ast.Module(body=BODY, type_ignores=[]), str(DRIVER), "exec"), SUBJECT)


class S09Profile(unittest.TestCase):
    def test_exact_root_and_fixed_four_purpose(self):
        selected = "/media/echo/WD4TB1/privacy_coin/cec_subagents/swaps-s01-source/.local/CEC-SWAPS/S09-P2/r1/native"
        wallet = "/media/echo/WD4TB1/privacy_coin/cec/.local/w21-swap/s09-v1/native"
        self.assertTrue(SUBJECT["swaps_s09_run_path"](selected))
        self.assertTrue(SUBJECT["swaps_s09_run_path"](wallet))
        for bad in (selected + "/.", selected + "/", selected.replace("/r1/", "/r2/"),
                    selected.replace("S09-P2/r1", "S07/r1"), selected.replace("S09-P2/r1", "S08/r2"),
                    wallet + "/.", wallet + "/", wallet.replace("s09-v1", "s09-v2")):
            self.assertFalse(SUBJECT["swaps_s09_run_path"](bad), bad)
        for historical in ("swaps_s07_run_path", "swaps_s08_run_path"):
            self.assertFalse(SUBJECT[historical](selected))
        for count in (1, 3, 4, 5, 9):
            self.assertEqual(SUBJECT["_current_local_topology"]({"swaps_s09": {}, "validator_count": count}), count == 4)
        self.assertFalse(SUBJECT["_current_local_topology"]({"swaps_s09": {}, "swaps_s07": {}, "validator_count": 4}))

    def test_reviewed_actual_candidate_and_crossed_artifact_refusal(self):
        path = ROOT / "artifacts/abci-engine-guard-swaps-s09-candidate-lock.json"
        selected = SUBJECT["reviewed_guard_candidate"](path, swaps_s09=True)
        self.assertEqual(selected["binary_sha256"], SUBJECT["SWAPS_S09_GUARD_BINARY_SHA256"])
        with self.assertRaises(SUBJECT["LabError"]):
            SUBJECT["reviewed_guard_candidate"](path, swaps_s07=True)
        with tempfile.TemporaryDirectory() as directory:
            bad = Path(directory) / "candidate.json"
            bad.write_bytes(path.read_bytes() + b"\n")
            with self.assertRaises(SUBJECT["LabError"]):
                SUBJECT["reviewed_guard_candidate"](bad, swaps_s09=True)
        provenance = SUBJECT["guarded_engine_provenance"](swaps_s09=True)
        self.assertTrue(SUBJECT["matches_guarded_engine_provenance"](provenance, swaps_s09=True))
        self.assertFalse(SUBJECT["matches_guarded_engine_provenance"](provenance, swaps_s08=True))
        self.assertFalse(SUBJECT["matches_guarded_engine_provenance"](provenance, swaps_s09=True, swaps_s07=True))


if __name__ == "__main__":
    unittest.main()
