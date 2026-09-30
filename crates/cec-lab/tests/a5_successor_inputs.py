#!/usr/bin/env python3
"""Public semantic checks for prospective W06/W09 readiness inputs."""
import importlib.util
from pathlib import Path
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[3]
spec=importlib.util.spec_from_file_location('a5_successor_inputs',ROOT/'scripts/cec-a5-successor-inputs.py')
M=importlib.util.module_from_spec(spec);spec.loader.exec_module(M)

class Inputs(unittest.TestCase):
    def test_conflicts_share_one_note_within_each_group_and_are_disjoint_between_groups(self):
        value=M.workload('W09')
        self.assertEqual(len(value['actions']),5)
        self.assertEqual(value['delivery']['cec'],{'a':['v000','v001'],'b':['v002','v003']})
        for mode in ('cec','bft-control'):
            plan=M.initializer('W09',mode)
            funded=[w for w in plan['wallets'] if w['allocations_atomic']]
            self.assertEqual([w['name'] for w in funded],['s00','g01','g02'])
            self.assertEqual(sum(int(a) for w in funded for a in w['allocations_atomic']),300)
        for group in ('g01','g02'):
            actions=[a for a in value['actions'] if a['conflict_group']==group]
            self.assertEqual({a['sender'] for a in actions},{group})
            self.assertEqual({a['recipient'] for a in actions},{group+'a',group+'b'})
            self.assertEqual([a['amount'] for a in actions],[40,50])

    def test_measured_w09_has_separate_public_identity_and_no_readiness_promotion(self):
        measured=M.workload('W09',True)
        self.assertEqual(measured['schema'],'cec-a5-w09-measured-workload-v1')
        self.assertEqual(measured['purpose'],'A5_MEASURED_POPULATION')
        self.assertEqual(measured['actions'],M.workload('W09')['actions'])
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)/'new';result=M.generate('W09',root,True)
            self.assertEqual(result['population'],'A5_MEASURED_POPULATION')
            self.assertEqual(result['maximum_fresh_initializations'],8)
            self.assertEqual(result['state'],'PUBLIC_INPUTS_ONLY_NATIVE_NOT_RUN')

    def test_malformed_declaration_preserves_denominator_and_actual_proof_requirement(self):
        value=M.workload('W06')
        self.assertEqual(sum(value['malformed']['categories'].values()),64)
        self.assertEqual(value['malformed']['max_inflight'],4)
        self.assertEqual(value['schedule']['drain_seconds'],120)
        self.assertEqual(len(value['actions']),3)
        self.assertIn('qualified Daybreak generator',value['malformed']['proof_source'])
        self.assertIn('native InvalidProof',value['malformed']['proof_source'])
        self.assertEqual(M.initializer('W06','cec')['local'],M.initializer('W06','bft-control')['local'])

    def test_producer_never_overwrites_existing_declaration(self):
        with tempfile.TemporaryDirectory() as root:
            output=Path(root)/'public-inputs'
            result=M.generate('W09',output)
            self.assertEqual(result['state'],'PUBLIC_INPUTS_ONLY_NATIVE_NOT_RUN')
            before=(output/'DECLARATION.json').read_bytes()
            with self.assertRaises(ValueError):M.generate('W09',output)
            self.assertEqual(before,(output/'DECLARATION.json').read_bytes())
            self.assertEqual(len(list(output.iterdir())),4)

if __name__=='__main__':unittest.main()
