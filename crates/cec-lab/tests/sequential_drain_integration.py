"""Public collection-contract tests; no native network or cryptographic evidence."""
import importlib.util
import copy
from pathlib import Path
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]
spec = importlib.util.spec_from_file_location('w02_collection_contract', ROOT / 'scripts/ironwood-concurrent-namespace.py')
K = importlib.util.module_from_spec(spec)
spec.loader.exec_module(K)


def module(name, relative):
    spec = importlib.util.spec_from_file_location(name, ROOT / relative)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


F = module('w02_export_fixtures', 'crates/cec-lab/tests/sequential_namespace_export.py')
G = module('w02_drain_fixtures', 'crates/cec-lab/tests/sequential_drain.py')
X = F.X


class SequentialDrainCollection(unittest.TestCase):
    def test_valid_v2_terminal_outcomes_have_exact_exit_codes(self):
        for state, code in [('PASS', 0), ('INCOMPLETE', 1)]:
            observation = {'schema':'cec-sequential-driver-observation-v2',
                'state':state, 'expected_driver_exit_code':code,
                'drain':{'terminal':True, 'collection_state':'COLLECTION_COMPLETE'}}
            self.assertEqual(K.sequential_exit(observation, code), 'PASS')
            for wrong in [-9, 2, 101, 1-code, True, None]:
                with self.subTest(state=state, code=wrong), self.assertRaises(K.Refused):
                    K.sequential_exit(observation, wrong)

    def test_v2_cannot_hide_incomplete_evidence_behind_zero_exit(self):
        observation = {'schema':'cec-sequential-driver-observation-v2',
            'state':'INCOMPLETE', 'expected_driver_exit_code':0,
            'drain':{'terminal':True, 'collection_state':'COLLECTION_COMPLETE'}}
        with self.assertRaises(K.Refused):
            K.sequential_exit(observation, 0)
        for state in ['RUNNING', 'PASS']:
            changed = dict(observation, state=state, expected_driver_exit_code=1)
            with self.assertRaises(K.Refused):
                K.sequential_exit(changed, 1)

    def test_unknown_or_untyped_v2_dispositions_are_refused(self):
        for observation in [
            {'schema':'future','state':'PASS','expected_driver_exit_code':0},
            {'schema':'cec-sequential-driver-observation-v2','state':'PASS'},
            {'schema':'cec-sequential-driver-observation-v2','state':'PASS','expected_driver_exit_code':False},
        ]:
            with self.assertRaises(K.Refused):
                K.sequential_exit(observation, 0)

    def test_partial_drain_never_becomes_complete_collection(self):
        observation = {'schema':'cec-sequential-driver-observation-v2',
            'state':'INCOMPLETE', 'expected_driver_exit_code':1,
            'drain':{'terminal':False, 'collection_state':'RUNNING'}}
        with self.assertRaisesRegex(K.Refused, 'SEQUENTIAL_DRAIN_NOT_TERMINAL'):
            K.sequential_exit(observation, 1)
        with self.assertRaisesRegex(X.Failure, 'SEQUENTIAL_DRAIN_NOT_TERMINAL'):
            X.sequential_driver_terminal(observation, 1)

    def test_v1_original_collection_predicate_remains(self):
        observation = {'schema':'cec-sequential-driver-observation-v1','state':'PASS'}
        self.assertEqual(K.sequential_exit(observation, 0), 'PASS')
        # Original v1 accepted a nonzero child for later trace classification.
        self.assertEqual(K.sequential_exit(dict(observation,state='INCOMPLETE'), 1), 'FAIL')
        with self.assertRaises(K.Refused):
            K.sequential_exit(dict(observation,state='INCOMPLETE'), 0)


class SequentialDrainExport(unittest.TestCase):
    def fixture(self, mode='cec', outcome='complete'):
        self.e = F.SequentialExport(methodName='runTest')
        self.e.setUp()
        self.addCleanup(self.e.doCleanups)
        f = self.e.fixture(mode)
        run, directory, supervisor, freezes, trace, plan, resources = f
        pending = outcome != 'complete'
        d, template, _, _, _, _ = G.fixture(mode, pending)
        if pending:
            trace['actions'][-1] = copy.deepcopy(template['actions'][-1])
            trace['state'] = template['state']
            G.F.refresh(trace)
        plan.update(schema='cec-wallet-end-to-end-plan-v2', drain_seconds=1)
        d.update(clock=trace['clock'], run_id=run.manifest['run_id'], run_manifest_sha256=run.manifest_hash,
                 provenance=copy.deepcopy(trace['provenance']), original_trace_state=trace['state'])
        if outcome in ('resolved', 'late', 'failure', 'unknown'):
            check = G.observed((d, trace, plan, run.manifest, run.manifest_hash, freezes['sequential_build']), outcome)
            if check['checkpoint'] is not None:
                height = supervisor['verified_replay']['height']
                check['checkpoint'].update(height=height, verified_tip_height=height)
                check['verified_height'] = height
        self.sync(f, d)
        return f, d

    def sync(self, f, drain):
        run, directory, supervisor, freezes, trace, plan, resources = f
        # Deliberately noncanonical-but-valid encodings authenticate raw bytes.
        import json
        self.e.f.put(directory / 'private/driver-plan.json', json.dumps(plan, indent=1).encode())
        self.e.f.put(directory / 'driver/trace.json', json.dumps(trace, separators=(',', ':')).encode())
        psha = X.S.sha(directory / 'private/driver-plan.json')
        drain.update(original_plan_sha256=psha, original_trace_sha256=X.S.sha(directory / 'driver/trace.json'))
        self.e.f.put(directory / 'driver/drain.json', json.dumps(drain, indent=1).encode())
        supervisor['plans'] = {'wrapper_sha256': psha, 'reference_sha256': psha}
        observation = X.V.validate_trace(directory, run, supervisor['plans'], freezes, X.S, X.H, drain_validator=X.D)
        supervisor['driver'] = observation
        supervisor['driver_exit_code'] = observation['expected_driver_exit_code']
        for accounting in (supervisor['lifecycle_task_io'], resources['lifecycle_task_io']):
            next(r for r in accounting['direct_children'] if r['role'] == 'driver')['exit_code'] = supervisor['driver_exit_code']
        process = X.S.read_json(directory / 'process.json', private=True)
        process['exit_code'] = supervisor['driver_exit_code']
        self.e.f.put(directory / 'process.json', process)
        self.e.f.put(directory / 'resources.json', resources)
        self.e.f.put(directory / 'result.json', supervisor)

    def test_two_modes_export_distinct_drain_and_exact_raw_hashes(self):
        for mode in ('cec', 'bft-control'):
            with self.subTest(mode=mode):
                f, _ = self.fixture(mode)
                bundle = self.e.bundle(f)
                self.assertEqual(set(bundle), X.SEQUENTIAL_DRAIN_PAYLOADS)
                identity = X.H.parse(bundle['identity.json'])
                self.assertEqual(identity['schema'], 'cec-sequential-namespace-identity-v2')
                for name, path in [('driver_trace','driver/trace.json'), ('driver_drain','driver/drain.json'),
                                   ('driver_plan','private/driver-plan.json')]:
                    self.assertEqual(identity['input_sha256'][name], X.S.sha(f[1] / path))
                summary = X.H.parse(bundle['benchmark-result.json'])
                companion = X.H.parse(bundle['companion.json'])
                self.assertEqual(summary['status'], 'PASS')
                self.assertEqual(companion['separate_drain_duration_ns'], G.D.NS + 1)
                self.assertIsNone(companion['drain']['phase_resources'])
                self.assertNotIn(b'steady saturation and drain are unmeasured', bundle['experiment-report.md'])
                self.assertNotIn(str(f[0].path).encode(), b''.join(bundle.values()))

    def test_complete_collection_never_promotes_original_timeout(self):
        for mode in ('cec', 'bft-control'):
            for outcome in ('pending', 'resolved', 'late', 'unknown'):
                with self.subTest(mode=mode, outcome=outcome):
                    f, _ = self.fixture(mode, outcome)
                    before = (f[1] / 'driver/trace.json').read_bytes()
                    bundle = self.e.bundle(f)
                    summary, companion, trace = [X.H.parse(bundle[n+'.json']) for n in
                                                  ('benchmark-result','companion','trace')]
                    self.assertEqual(summary['status'], 'FAIL')
                    self.assertEqual(summary['counts']['timed_out'], 1)
                    self.assertEqual(companion['original_trace_state'], 'INCOMPLETE')
                    self.assertEqual(companion['drain']['collection_state'], 'COLLECTION_COMPLETE')
                    self.assertEqual(trace['actions'][-1]['outcome'], 'TIMED_OUT')
                    self.assertEqual(before, (f[1] / 'driver/trace.json').read_bytes())
                    expected = 'DRAINED_WITHIN_BOUND' if outcome == 'resolved' else 'UNRESOLVED_AT_CUTOFF'
                    self.assertEqual(companion['drain']['populations'][1]['disposition'], expected)

    def test_failed_observation_retains_failure_without_diagnostic_payload(self):
        f, _ = self.fixture('cec', 'failure')
        bundle = self.e.bundle(f)
        public = X.H.parse(bundle['drain.json'])
        self.assertEqual(public['state'], 'INCOMPLETE')
        self.assertTrue(public['actions'][-1]['failure_recorded'])
        check = public['actions'][-1]['checks'][0]
        self.assertTrue(check['failure_recorded'] and check['command']['error_recorded'])
        for forbidden in (b'failure_code', b'error_code', b'INVALID_SIGNED_CHECKPOINT_HISTORY'):
            self.assertNotIn(forbidden, bundle['drain.json'])

    def test_lying_exit_code_or_wait_census_is_refused(self):
        f, _ = self.fixture('cec', 'pending')
        f[2]['driver_exit_code'] = 0
        with self.assertRaisesRegex(X.Failure, 'SEQUENTIAL_DRAIN_DRIVER_EXIT'):
            self.e.bundle(f)
        f[2]['driver_exit_code'] = 1
        next(r for r in f[2]['lifecycle_task_io']['direct_children'] if r['role'] == 'driver')['exit_code'] = 0
        with self.assertRaises(X.Failure):
            self.e.bundle(f)

    def test_absent_changed_extra_or_wrong_context_drain_refuses(self):
        for change in ('missing','hash','private','profile','old_original'):
            with self.subTest(change=change):
                f, d = self.fixture()
                path = f[1] / 'driver/drain.json'
                if change == 'missing':
                    path.unlink()
                else:
                    if change == 'hash': d['original_plan_sha256'] = 'f'*64
                    if change == 'private': d['private_value'] = 'PUBLIC_SECRET_CANARY'
                    if change == 'profile': d['provenance']['embedded_source_sha256']['crypto-profile.json'] = 'f'*64
                    if change == 'old_original': d['original_trace_state'] = 'INCOMPLETE'
                    self.e.f.put(path, d)
                with self.assertRaises((X.Failure, X.S.Failure, X.D.Invalid, OSError)):
                    self.e.bundle(f)

    def test_late_checkpoint_cannot_exceed_stopped_verified_prefix(self):
        f, d = self.fixture('cec','resolved')
        check = d['actions'][-1]['checks'][0]
        check['checkpoint']['verified_tip_height'] = check['verified_height'] = f[2]['verified_replay']['height'] + 1
        self.sync(f,d)
        with self.assertRaisesRegex(X.Failure, 'SEQUENTIAL_DRAIN_FINAL_REPLAY_HEIGHT'):
            self.e.bundle(f)

    def test_mutated_drain_during_projection_cannot_be_staged(self):
        f, _ = self.fixture()
        original = X.resource_projection
        def changed(*args, **kwargs):
            answer = original(*args, **kwargs)
            with (f[1] / 'driver/drain.json').open('ab') as stream: stream.write(b' ')
            return answer
        with patch.object(X, 'resource_projection', changed), self.assertRaises(X.Failure):
            self.e.bundle(f)

    def test_combined_export_keeps_failed_original_and_declared_payloads(self):
        f, _ = self.fixture('cec','resolved')
        with patch.object(self.e, 'fixture', return_value=f):
            context = self.e.export_fixture()
        result = self.e.combine(context)
        self.assertEqual(result['status'], 'PASS')
        output = Path(result['output'])
        prefix = 'benchmarks/' + f[1].name + '/'
        summary = X.S.read_json(output / prefix / 'benchmark-result.json')
        self.assertEqual(summary['status'], 'FAIL')
        self.assertEqual(summary['counts']['timed_out'], 1)
        self.assertIn(prefix+'drain.json', result['files_sha256'])
        self.assertEqual(result['wallet_derived_scan'], 'NOT_RUN_FOR_THIS_EXPORT')

    def test_payload_version_mismatch_refuses_before_creation(self):
        f, _ = self.fixture()
        bundle = self.e.bundle(f)
        extra = dict(bundle, **{'private.json': b'PUBLIC_SECRET_CANARY'})
        target = f[1] / 'must-not-exist'
        with self.assertRaises(X.Failure): X.write_candidate(target, extra, execution='sequential')
        self.assertFalse(target.exists())
        with self.assertRaises(X.Failure): X.write_candidate(target, bundle, execution='concurrent')
        self.assertFalse(target.exists())


if __name__ == '__main__':
    unittest.main()
