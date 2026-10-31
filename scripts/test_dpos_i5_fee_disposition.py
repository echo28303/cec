#!/usr/bin/env python3
"""Pure acceptance checks using recorded public amounts; no native PASS claim."""
import ast
from copy import deepcopy
from pathlib import Path
import unittest


# Execute only the pure helper and its refusal definitions, never the controller.
source = Path(__file__).with_name('dpos-i5.py')
tree = ast.parse(source.read_text(), filename=str(source))
names = {'Refused', 'need', 'check_native_fee_disposition'}
definitions = [node for node in tree.body
               if isinstance(node, (ast.ClassDef, ast.FunctionDef)) and node.name in names]
assert {node.name for node in definitions} == names
scope = {}
exec(compile(ast.Module(body=definitions, type_ignores=[]), str(source), 'exec'), scope)
check = scope['check_native_fee_disposition']
Refused = scope['Refused']


class NativeFeeDispositionTests(unittest.TestCase):
    def setUp(self):
        # Actual signed replay at H3081; its authentication is outside this unit check.
        self.replay = {'collected_fees_atomic': '0', 'outstanding_fee_holdings_atomic': '0',
                       'staking': {'evidence_complete': True,
                                   'funded_rewards_quanta': '50479104028672'}}
        self.subsidy = 3081*4_000_000

    def test_actual_accountant_totals_credit_seven_atoms(self):
        result = check(self.replay, self.subsidy, 7)
        self.assertEqual(result['fee_atoms'], '7')
        self.assertEqual(int(result['funded_rewards_quanta'])-self.subsidy*4096, 7*4096)
        self.assertEqual(result['collected_fees_atomic'], '0')
        self.assertEqual(result['outstanding_fee_holdings_atomic'], '0')
        before = deepcopy(self.replay)
        before['staking']['funded_rewards_quanta'] = '49315840000000'
        self.assertEqual(check(before, 3010*4_000_000, 0)['fee_atoms'], '0')

    def test_missing_or_doubled_fee_refuses(self):
        for actual_fee in (0, 14):
            with self.subTest(actual_fee=actual_fee):
                changed = deepcopy(self.replay)
                changed['staking']['funded_rewards_quanta'] = str((self.subsidy+actual_fee)*4096)
                with self.assertRaisesRegex(Refused, 'EXACT_ONCE_FEE_DISPOSITION'):
                    check(changed, self.subsidy, 7)

    def test_unconsumed_fees_or_holdings_refuse(self):
        for field in ('collected_fees_atomic', 'outstanding_fee_holdings_atomic'):
            with self.subTest(field=field):
                changed = deepcopy(self.replay)
                changed[field] = '7'
                with self.assertRaisesRegex(Refused, 'EXACT_ONCE_FEE_DISPOSITION'):
                    check(changed, self.subsidy, 7)

    def test_incomplete_or_nonboolean_evidence_refuses(self):
        for evidence in (False, None, 1, 'true'):
            with self.subTest(evidence=evidence):
                changed = deepcopy(self.replay)
                changed['staking']['evidence_complete'] = evidence
                with self.assertRaisesRegex(Refused, 'NATIVE_FEE_DISPOSITION_INCOMPLETE_EVIDENCE'):
                    check(changed, self.subsidy, 7)
        del self.replay['staking']['evidence_complete']
        with self.assertRaisesRegex(Refused, 'NATIVE_FEE_DISPOSITION_INCOMPLETE_EVIDENCE'):
            check(self.replay, self.subsidy, 7)

    def test_missing_accountant_or_amount_refuses(self):
        for changed in (None, {}, {'staking': None}, {'staking': []}):
            with self.subTest(changed=changed):
                with self.assertRaisesRegex(Refused, 'NATIVE_FEE_DISPOSITION_ACCOUNTANT_REQUIRED'):
                    check(changed, self.subsidy, 7)
        for field in ('collected_fees_atomic', 'outstanding_fee_holdings_atomic',
                      'funded_rewards_quanta'):
            with self.subTest(missing=field):
                changed = deepcopy(self.replay)
                parent = changed['staking'] if field == 'funded_rewards_quanta' else changed
                del parent[field]
                with self.assertRaisesRegex(Refused, 'NATIVE_FEE_DISPOSITION_NUMERIC_BOUND'):
                    check(changed, self.subsidy, 7)

    def test_negative_malformed_or_overflowing_amounts_refuse(self):
        invalid = (True, -1, '-1', '+0', '00', '1.0', 0.0, None, '', '٠',
                   '9'*40, 1 << 128, str(1 << 128))
        for field in ('collected_fees_atomic', 'outstanding_fee_holdings_atomic',
                      'funded_rewards_quanta'):
            for value in invalid:
                with self.subTest(field=field, value=value):
                    changed = deepcopy(self.replay)
                    parent = changed['staking'] if field == 'funded_rewards_quanta' else changed
                    parent[field] = value
                    with self.assertRaisesRegex(Refused, 'NATIVE_FEE_DISPOSITION_NUMERIC_BOUND'):
                        check(changed, self.subsidy, 7)

    def test_invalid_expected_atoms_or_quanta_overflow_refuse(self):
        for subsidy, fee in ((-1, 7), (True, 7), (self.subsidy, -1),
                             (self.subsidy, False), ('12324000000', 7),
                             (1 << 128, 7), (0, 1 << 128), ((1 << 128)//4096, 0)):
            with self.subTest(subsidy=subsidy, fee=fee):
                with self.assertRaisesRegex(Refused, 'NATIVE_FEE_DISPOSITION_NUMERIC_BOUND'):
                    check(self.replay, subsidy, fee)


if __name__ == '__main__':
    unittest.main()
