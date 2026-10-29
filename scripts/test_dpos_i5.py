#!/usr/bin/env python3
"""Cheap deterministic I5 preflight checks; no proof or native execution."""
import importlib.util
import ast
from pathlib import Path
import tempfile
import unittest

spec = importlib.util.spec_from_file_location('dpos_i5', Path(__file__).with_name('dpos-i5.py'))
driver = importlib.util.module_from_spec(spec)
spec.loader.exec_module(driver)


class PlanTests(unittest.TestCase):
    def test_real_partition_and_fractional_request(self):
        plan = driver.journey_plan()
        amounts = plan['genesis_atoms']
        self.assertEqual(sum(amounts[name] for name in
                             ('liquid', 'operator_self_bond', 'delegator_bond', 'locked')),
                         amounts['issued'])
        self.assertEqual(amounts['issued']+amounts['future_unissued'], 10**15)
        self.assertEqual(int(plan['exit']['requested_units']),
                         amounts['delegator_bond']*4096//2+1)
        self.assertEqual(plan['native']['epoch_blocks'], 240)
        self.assertEqual(plan['onward']['fee_atoms'], 7)
        self.assertEqual(plan['native']['maximum_height'], 4096)

    def test_window_order_ratio_and_production_ceiling(self):
        for scale in (1, 600, 86400):
            timing = driver.windows(scale)
            self.assertEqual(list(timing.values()), [5*scale, 6*scale, 7*scale])
        for invalid in (False, 0, -1, 86401, 1.0, '600'):
            with self.assertRaises(driver.Refused):
                driver.windows(invalid)

    def test_read_input_refuses_duplicate_fields_and_symlink(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            path = root/'input.json'
            path.write_text('{"x":1,"x":2}')
            with self.assertRaisesRegex(driver.Refused, 'DUPLICATE_JSON_FIELD'):
                driver.read_json(path)
            path.write_text('{"x":1}')
            alias = root/'alias.json'
            alias.symlink_to(path)
            with self.assertRaisesRegex(driver.Refused, 'CANONICAL_INPUT_REQUIRED'):
                driver.read_json(alias)

    def test_existing_journey_refuses_before_artifact_access(self):
        previous = driver.ROOT
        try:
            with tempfile.TemporaryDirectory() as temporary:
                driver.ROOT = Path(temporary)
                with self.assertRaisesRegex(driver.Refused, 'ONE_FRESH_JOURNEY_ROOT_REQUIRED'):
                    driver.preflight('irrelevant')
        finally:
            driver.ROOT = previous

    def test_r1_consumed_allowance_refuses_before_artifact_access(self):
        previous_root, previous_consumed = driver.ROOT, driver.R1_CONSUMED
        try:
            with tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary).resolve()
                driver.ROOT = root/'absent-fresh-fixture'
                driver.R1_CONSUMED = root/'consumed'
                driver.R1_CONSUMED.write_text('{}')
                with self.assertRaisesRegex(driver.Refused, 'ONE_R1_FIXTURE_ALLOWANCE_ALREADY_CONSUMED'):
                    driver.preflight('irrelevant')
        finally:
            driver.ROOT, driver.R1_CONSUMED = previous_root, previous_consumed

    def test_r1_has_one_distinct_exact_root(self):
        self.assertEqual(driver.ROOT.name, 'run-r1-01')
        self.assertEqual(driver.ROOT.parent, driver.CHECKOUT/'.local/CEC-DPoS/S04-I5')
        self.assertEqual(driver.journey_plan()['native']['maximum_height'], 4096)

    def test_r1_pristine_completion_refuses_foreign_or_entered_prefix(self):
        lab = driver.load_lab()
        sentinel = {'schema': 'cec-lab-run-v0', 'run_id': lab._R1_PRISTINE_RUN_ID,
                    'canonical_path': str(driver.ROOT/'native')}
        names = {name.split('/', 1)[0] for name in lab._R1_PRISTINE_HASHES} | lab._R1_PRISTINE_DIRS
        empty = {'validators', 'metrics', 'evidence', 'native-signing-guards'}
        lab._validate_r1_pristine_shape(sentinel, names, empty)
        for altered in [names | {'FINANCIAL-INITIALIZATION-ENTERED.json'}, names-{'INIT-FAILED.json'}]:
            with self.assertRaises(lab.LabError):
                lab._validate_r1_pristine_shape(sentinel, altered, empty)
        with self.assertRaises(lab.LabError):
            lab._validate_r1_pristine_shape(sentinel, names, empty-{'validators'})
        with self.assertRaises(lab.LabError):
            lab._validate_r1_pristine_shape({**sentinel, 'run_id': 'foreign'}, names, empty)

    def test_all_live_i5_initializer_guards_name_the_current_root(self):
        tree = ast.parse((driver.CHECKOUT/'scripts/cec-lab').read_text())
        functions = [node for node in tree.body if isinstance(node, ast.FunctionDef)
                     and node.name in ('initialize', '_initialize_remaining')]
        self.assertEqual(len(functions), 2)
        for function in functions:
            paths = {node.value for node in ast.walk(function) if isinstance(node, ast.Constant)
                     and isinstance(node.value, str) and '/CEC-DPoS/S04-I5/' in node.value}
            self.assertEqual(paths, {'.local/CEC-DPoS/S04-I5/run-r1-01/native'})


if __name__ == '__main__':
    unittest.main()
