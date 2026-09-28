#!/usr/bin/env python3
"""New publisher route joins, with the existing public structural fixture.

These tests use fake native images/runtime validators and execute no network.
The real preparer plan, file, source, command-receipt and output guards execute.
"""
import copy
import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]
SPEC = importlib.util.spec_from_file_location("preparer_public_fixture", ROOT / "crates/cec-lab/tests/namespace_benchmark_prepare.py")
F = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(F)
P = F.P


def extend_plan(p, w08=False):
    p['schema'] = P.VALIDATION_W08_PLAN_SCHEMA if w08 else P.VALIDATION_PLAN_SCHEMA
    p['freeze_output'] = str(P.SUPPORT / 'evidence/new-descriptors')
    p['references']['freeze_producer'] = {'path': str(P.ROOT / P.VALIDATION_PUBLISHER), 'sha256': 'f'*64}
    for key in P.VALIDATION_REFS | ({'w08_node_build'} if w08 else set()):
        p['references'][key] = {'path': str(P.SUPPORT / 'evidence' / (key+'.json')), 'sha256': 'a'*64}
    return p


class CurrentPublisherPreparation(unittest.TestCase):
    def test_closed_schemas_and_commands(self):
        for w08 in (False, True):
            p = extend_plan(F.plan(), w08)
            P.plan_shape(p)
            argv = P.freeze_argv(p)
            self.assertEqual(argv[-2:], ['--output', p['freeze_output']])
            self.assertEqual(argv[argv.index('--route')+1], p['references']['freeze_route']['path'])
            self.assertEqual(argv[argv.index('--adoption-sha256')+1], 'a'*64)
            network = {'binaries': {k: {'path': '/public/' + k} for k in ('generator', 'node', 'wallet', 'engine', 'helper')}}
            self.assertEqual(P.initializer_argv(p, network)[-1], p['references']['guard_candidate']['path'])
            for key, value in [('freeze_arguments', ['sh']), ('mode', 'bft-control'), ('kind', 'consensus_only'), ('execution', 'sequential')]:
                changed = copy.deepcopy(p); changed[key] = value
                with self.subTest(w08=w08, key=key), self.assertRaises(P.Refused):
                    P.plan_shape(changed)
        old = F.plan()
        self.assertEqual(P.freeze_argv(old), P.wrapper(old['freeze_label'], old['freeze_timeout'], 4, old['freeze_cpus']) +
                         ['python3', '-I', '-B', old['references']['freeze_producer']['path']])

    def test_untracked_publisher_and_authority_alias_refused(self):
        p = extend_plan(F.plan())
        p['references']['freeze_producer']['path'] = str(P.SUPPORT / 'evidence/foreign.py')
        with self.assertRaisesRegex(P.Refused, 'VALIDATION_PUBLISHER_PATH'):
            P.plan_shape(p)
        p = extend_plan(F.plan())
        p['references']['freeze_route'] = p['references']['freeze_adoption']
        with self.assertRaisesRegex(P.Refused, 'REFERENCE_ALIAS'):
            P.plan_shape(p)

    def test_actual_preparer_composition_and_wrong_receipt_refusal(self):
        for defect in (None, 'source', 'route', 'guard', 'network_guard', 'adoption', 'output', 'command'):
            with self.subTest(defect=defect), tempfile.TemporaryDirectory(prefix='cec-validation-preparer-') as tmp:
                root, support = Path(tmp)/'repo', Path(tmp)/'public-support'
                with patch.object(P, 'ROOT', root), patch.object(P, 'SUPPORT', support):
                    p, job, runtime, contract, tools, _ = F.StructuralComposition().fixture(root, 'concurrent', 'real_wallet')
                    extend_plan(p)
                    publisher = root / P.VALIDATION_PUBLISHER
                    publisher.parent.mkdir(parents=True, exist_ok=True)
                    publisher.write_bytes(b'# public structural publisher fixture only\n')
                    p['references']['freeze_producer']['sha256'] = P.sha(publisher.read_bytes())
                    guard_path = Path(p['references']['guard_candidate']['path'])
                    guard_path.write_bytes(P.encoded({'schema': 'public-guard-fixture'}))
                    p['references']['guard_candidate']['sha256'] = P.sha(guard_path.read_bytes())
                    directory = Path(p['freeze_output'])/'w07'
                    directory.mkdir(parents=True)
                    for name in ('build_freeze', 'driver_freeze', 'network_freeze'):
                        value = P.parsed(Path(p['references'][name]['path']).read_bytes())
                        mapping = value['source_files' if name == 'build_freeze' else 'source_sha256']
                        mapping[P.VALIDATION_PUBLISHER] = p['references']['freeze_producer']['sha256']
                        if name == 'network_freeze':
                            value['guard_candidate_sha256'] = ('0'*64 if defect == 'network_guard'
                                                               else p['references']['guard_candidate']['sha256'])
                        target = directory / (name+'.json')
                        target.write_bytes(P.encoded(value))
                        p['references'][name] = {'path': str(target), 'sha256': P.sha(target.read_bytes())}
                    route = {'source_commit': p['source_commit'], 'guard_candidate': p['references']['guard_candidate']}
                    if defect == 'guard':
                        route['guard_candidate'] = {**route['guard_candidate'], 'sha256': '0'*64}
                    route_path = Path(p['references']['freeze_route']['path'])
                    route_path.write_bytes(P.encoded(route))
                    p['references']['freeze_route']['sha256'] = P.sha(route_path.read_bytes())
                    adoption = {'schema':'cec-current-source-artifact-adoption-v1', 'source_commit':p['source_commit'],
                                'state':'APPROVED_BUILD_FOR_TWO_FRESH_SMOKES', 'native':'NOT_RUN',
                                'requirements_promoted':[], 'route':p['references']['freeze_route']}
                    if defect == 'route':
                        adoption['route'] = {**adoption['route'], 'sha256': '0'*64}
                    if defect == 'adoption':
                        adoption['state'] = 'UNREVIEWED'
                    adoption_path = Path(p['references']['freeze_adoption']['path'])
                    adoption_path.write_bytes(P.encoded(adoption))
                    p['references']['freeze_adoption']['sha256'] = P.sha(adoption_path.read_bytes())
                    receipt_path = Path(p['references']['freeze_command']['path'])
                    receipt = P.parsed(receipt_path.read_bytes())
                    receipt['command'] = P.freeze_argv(p)
                    if defect == 'command':
                        receipt['command'] += ['--unexpected']
                    receipt_path.write_bytes(P.encoded(receipt))
                    p['references']['freeze_command']['sha256'] = P.sha(receipt_path.read_bytes())
                    init_receipt_path = Path(p['references']['initializer']['path'])
                    init_receipt = P.parsed(init_receipt_path.read_bytes())
                    init_network = P.parsed(Path(p['references']['network_freeze']['path']).read_bytes())
                    init_receipt['command'] = P.initializer_argv(p, init_network)
                    init_receipt_path.write_bytes(P.encoded(init_receipt))
                    p['references']['initializer']['sha256'] = P.sha(init_receipt_path.read_bytes())
                    if defect == 'source':
                        publisher.write_bytes(b'# changed after source freeze\n')
                    if defect == 'output':
                        p['freeze_output'] += '-wrong'
                    job.write_bytes(P.encoded(p))
                    with patch.object(P, 'zero_swap'), patch.object(P, 'load_runtime', return_value=(runtime, contract)), patch.object(P, 'TOOLS', tools):
                        if defect:
                            with self.assertRaises(P.Refused):
                                P.execute(job, P.sha(job.read_bytes()))
                            self.assertFalse(Path(p['prepared_output']).exists())
                            self.assertFalse(Path(p['destination']).exists())
                        else:
                            result = P.execute(job, P.sha(job.read_bytes()))
                            self.assertEqual(result['status'], 'PREPARED_NATIVE_NOT_RUN')


if __name__ == '__main__':
    unittest.main()
