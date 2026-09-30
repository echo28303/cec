"""Public-only W05 workload input generator checks."""
from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[3]


def module(name, relative):
    spec = importlib.util.spec_from_file_location(name, ROOT / relative)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


W = module('cec_w05_workload_plan_test', 'scripts/cec-w05-workload-plan.py')
S = module('cec_w05_supervisor_workload_test', 'scripts/cec-bench-concurrent.py')


class W05PublicInputs(unittest.TestCase):
    def test_readiness_population_uses_real_v3_contract_and_keeps_original_fixed(self):
        value = W.readiness_workload()
        self.assertEqual(S.validate_workload(value), {'schema': 'cec-concurrent-load-plan-v3',
            'measured_actions': 2, 'arrival_interval_ms': 500,
            'offered_interval_ms': 1000, 'drain_seconds': 120})
        for mode in ('cec', 'bft-control'):
            initial = W.readiness_initializer(mode)
            names = {wallet['name'] for wallet in initial['wallets']}
            self.assertEqual(names, {action['sender'] for action in value['actions']} |
                             {action['recipient'] for action in value['actions']})
            self.assertEqual(sum(len(wallet['allocations_atomic']) for wallet in initial['wallets']), 3)
            self.assertEqual(initial['local'], W.initializer(mode)['local'])
        for change in ('schema', 'count', 'sender', 'schedule'):
            mutated = copy.deepcopy(value)
            if change == 'schema':
                mutated['schema'] = W.WORKLOAD_SCHEMA
            elif change == 'count':
                mutated['actions'].pop()
            elif change == 'sender':
                mutated['actions'][2]['sender'] = 's01'
            else:
                mutated['schedule']['drain_seconds'] = 30
            with self.subTest(change=change), self.assertRaises(S.Failure):
                S.validate_workload(mutated)
        self.assertEqual(len(W.workload()['actions']), 61)

    def test_readiness_generator_excludes_pilots_and_preserves_fresh_initializer_authority(self):
        with tempfile.TemporaryDirectory() as tmp:
            index = W.generate_readiness(Path(tmp) / 'inputs')
            self.assertEqual(index['purpose'], 'READINESS_EXCLUDED_FROM_PERFORMANCE_POPULATION')
            self.assertEqual([(row['mode'], row['kind']) for row in index['runs']],
                             [('bft-control', 'consensus_only'), ('cec', 'consensus_only')])
            self.assertEqual(index['maximum_initializations'], 4)
            self.assertNotIn('run_id', json.dumps(index))

    def expect(self, code, function, *args):
        with self.assertRaisesRegex(W.Refused, '^' + code + '$'):
            function(*args)

    def test_fixed_workload_matches_actual_supervisor_contract(self):
        value = W.validate_workload(W.workload())
        self.assertEqual(S.validate_workload(value), {'schema': 'cec-concurrent-load-plan-v3',
            'measured_actions': 60, 'arrival_interval_ms': 500,
            'offered_interval_ms': 30000, 'drain_seconds': 120})
        self.assertEqual(len(value['actions']), 61)
        self.assertEqual(value['actions'][0], {'sample': 'warmup', 'sender': 's00',
            'recipient': 'r00', 'amount': 40, 'depends_on': None})
        self.assertEqual(value['actions'][-1], {'sample': 'measured', 'sender': 's60',
            'recipient': 'r-measured', 'amount': 40, 'depends_on': None})
        for mutation in ('count', 'recipient', 'amount', 'spacing', 'offered', 'drain'):
            changed = copy.deepcopy(value)
            if mutation == 'count':
                changed['actions'].pop()
            elif mutation == 'recipient':
                changed['actions'][2]['recipient'] = 'r00'
            elif mutation == 'amount':
                changed['actions'][2]['amount'] = 39
            else:
                changed['schedule'][{'spacing': 'arrival_interval_ms', 'offered': 'offered_interval_ms',
                                     'drain': 'drain_seconds'}[mutation]] += 1
            with self.subTest(mutation=mutation):
                self.expect('WORKLOAD', W.validate_workload, changed)

    def test_initializer_plans_have_exact_63_wallet_supply_and_existing_shape(self):
        for mode in ('cec', 'bft-control'):
            value = W.validate_initializer(W.initializer(mode), mode)
            self.assertEqual(set(value), {'schema', 'mode', 'validator_count', 'wallets',
                'fixed_fee_atomic', 'consensus_limits', 'local'})
            self.assertEqual(value['schema'], 'cec-lab-plan-v0')
            self.assertEqual(value['validator_count'], 4)
            self.assertEqual(value['local']['max_pending'], 4)
            self.assertEqual(len(value['wallets']), 63)
            self.assertEqual(len({wallet['name'] for wallet in value['wallets']}), 63)
            self.assertEqual(sum(len(wallet['allocations_atomic']) for wallet in value['wallets']), 61)
            self.assertEqual(sum(int(amount) for wallet in value['wallets']
                for amount in wallet['allocations_atomic']), 6100)
            self.assertEqual(value['wallets'][-2:], [
                {'name': 'r00', 'allocations_atomic': []},
                {'name': 'r-measured', 'allocations_atomic': []}])
            changed = copy.deepcopy(value); changed['wallets'][0]['allocations_atomic'] = ['99']
            with self.subTest(mode=mode):
                self.expect('INITIALIZER', W.validate_initializer, changed, mode)

    def test_campaign_order_templates_and_outcome_deferral_are_exact(self):
        plans = [W.initializer(mode) for _, mode, _ in W.ORDER]
        value = W.validate_campaign(W.campaign('1' * 64, plans), '1' * 64, plans)
        self.assertEqual([f"{row['kind']}/{row['mode']}/{row['repetition']}" for row in value['runs']], [
            'real_wallet/cec/1', 'real_wallet/bft-control/1',
            'real_wallet/bft-control/2', 'real_wallet/cec/2',
            'consensus_only/bft-control/1', 'consensus_only/cec/1',
            'consensus_only/cec/2', 'consensus_only/bft-control/2'])
        self.assertEqual(len({row['fresh_run_name_template'] for row in value['runs']}), 8)
        self.assertNotIn('run_id', json.dumps(value['runs']))
        self.assertFalse(value['outcome_preservation']['automatic_replacement'])
        self.assertFalse(value['outcome_preservation']['successful_outcome_inference'])
        self.assertIn('action.prepared is non-null', value['outcome_preservation']['prepared'])
        self.assertIn('action.prepared is null', value['outcome_preservation']['unprepared'])

    def test_create_only_bundle_hashes_every_initializer_and_contains_no_identity(self):
        with tempfile.TemporaryDirectory(prefix='cec-w05-public-parent-', dir=ROOT.parent) as parent:
            target = Path(parent) / 'bundle'
            result = W.generate(target)
            workload = (target / 'workload.json').read_bytes()
            self.assertEqual(hashlib.sha256(workload).hexdigest(), result['workload']['sha256'])
            self.assertEqual(W.validate_workload(json.loads(workload)), W.workload())
            for row in result['runs']:
                path = target / row['initializer_plan']['path']
                raw = path.read_bytes()
                self.assertEqual(hashlib.sha256(raw).hexdigest(), row['initializer_plan']['sha256'])
                W.validate_initializer(json.loads(raw), row['mode'])
            serialized = b''.join(path.read_bytes() for path in sorted(target.rglob('*.json')))
            for forbidden in (b'private_key', b'seed', b'witness', b'genesis_hash'):
                self.assertNotIn(forbidden, serialized)
            self.assertEqual(result['runtime_substitutions']['run_id'],
                'Generated only by cec-lab initialize; absent from these public inputs.')
            self.expect('OUTPUT_MUST_BE_NEW', W.generate, target)
            self.expect('OUTPUT_ABSOLUTE', W.generate, Path('relative-public-output'))


if __name__ == '__main__':
    unittest.main()
