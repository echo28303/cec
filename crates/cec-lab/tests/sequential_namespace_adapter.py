"""Public sequential-adapter contracts; no native or A5 execution evidence."""
import copy
import hashlib
import io
import importlib.util
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


V = module('sequential_contract', ROOT / 'scripts/cec-bench-sequential.py')
B = module('sequential_existing_resources', ROOT / 'scripts/cec-bench-concurrent.py')
F = module('sequential_public_trace', ROOT / 'crates/cec-lab/tests/benchmark_summary.py')
CF = module('sequential_public_build', ROOT / 'crates/cec-lab/tests/concurrent_supervisor.py')
DF = module('sequential_public_drain', ROOT / 'crates/cec-lab/tests/sequential_drain.py')


def workload():
    return {'schema': 'cec-closed-loop-workload-v0', 'actions': [
        {'sample': 'warmup', 'sender': 'warm', 'recipient': 'warm-receiver', 'amount': 2, 'depends_on': None},
        {'sample': 'measured', 'sender': 'a', 'recipient': 'b', 'amount': 10, 'depends_on': None},
        {'sample': 'measured', 'sender': 'b', 'recipient': 'c', 'amount': 4, 'depends_on': 1}]}


class Fixture:
    def __init__(self, directory):
        self.path = directory / 'public-run'
        self.path.mkdir(mode=0o700)
        self.directory = self.path / 'evidence'
        self.directory.mkdir(mode=0o700)
        self.manifest = {'run_id': '1' * 32, 'immutable_files_sha256': {
            'wallet-configs/' + name + '.json': '2' * 64 for name in ('warm', 'warm-receiver', 'a', 'b', 'c')}}
        self.manifest_hash = '3' * 64
        self.calls, self.exit_code = [], 0
        def write_new(path, raw):
            with path.open('xb') as stream:
                stream.write(raw)
        self.lab = SimpleNamespace(new_directory=lambda p: p.mkdir(mode=0o700),
            write_new=write_new, encoded=lambda v: json.dumps(v).encode())

    def binary(self, name):
        return str(self.path / 'bin' / name)

    def command_record(self, lab, argv, stdout, stderr, seconds):
        self.calls.append((argv, stdout, stderr, seconds))
        return self.exit_code

    def read_address(self, path):
        return 'PUBLIC_SYNTHETIC_ADDRESS'


class SequentialContract(unittest.TestCase):
    def test_v1_workload_generates_v2_plan_only_with_explicit_bound(self):
        with tempfile.TemporaryDirectory(prefix='cec-public-sequential-') as tmp:
            f = Fixture(Path(tmp)); w = workload()
            w.update(schema='cec-closed-loop-workload-v1', drain_seconds=30)
            path, counts = V.prepare(f, f.lab, f, f.directory, w, 'real_wallet')
            plan = json.loads(path.read_bytes())
            self.assertEqual(plan['schema'], 'cec-wallet-end-to-end-plan-v2')
            self.assertEqual(plan['drain_seconds'], 30)
            self.assertEqual(counts['measured_actions'], 2)
            self.assertEqual(plan['actions'][2]['depends_on'], 1)

    def test_drain_workload_strict_versions_and_bounds(self):
        for bad in (None, True, False, 0, 121, '30', 1.0):
            w = workload(); w.update(schema='cec-closed-loop-workload-v1', drain_seconds=bad)
            with self.subTest(bad=bad), self.assertRaises(V.Failure): V.validate_workload(w)
        w = workload(); w['drain_seconds'] = 30
        with self.assertRaises(V.Failure): V.validate_workload(w)
        w = workload(); w['schema'] = 'cec-closed-loop-workload-v1'
        with self.assertRaises(V.Failure): V.validate_workload(w)
        for bound in (1, 120):
            w = workload(); w.update(schema='cec-closed-loop-workload-v1', drain_seconds=bound)
            self.assertEqual(V.validate_workload(w)['schema'], 'cec-wallet-end-to-end-plan-v2')

    def drain_fixture(self, tmp, pending=False, kind=None):
        run, directory, plan, trace, wp, wt, freeze = self.trace_fixture(tmp)
        d, actual, p, _, _, _ = DF.fixture('cec', pending)
        if kind is not None: DF.observed((d, actual, p, None, None, None), kind)
        trace.clear(); trace.update(actual)
        plan.update(schema='cec-wallet-end-to-end-plan-v2', drain_seconds=1)
        for i,a in enumerate(plan['actions']):
            a.update(sender_config=str(run.path / f's{i}.json'),recipient_config=str(run.path / f'r{i}.json'),
                     request_file=str(run.path / f'p{i}.json'))
        wt(); hashes=wp()
        d['original_plan_sha256']=hashes['wrapper_sha256']
        d['original_trace_sha256']=B.sha(directory / 'driver/trace.json')
        path=directory / 'driver/drain.json'
        path.write_text(json.dumps(d)); path.chmod(0o600)
        return run,directory,hashes,freeze,d

    def test_v2_authenticates_drain_and_exposes_separate_states(self):
        for pending,kind in ((False,None),(True,'resolved'),(True,'unknown'),(True,'failure')):
            with self.subTest(pending=pending,kind=kind), tempfile.TemporaryDirectory(prefix='cec-public-drain-') as tmp:
                run,d,h,f,drain=self.drain_fixture(tmp,pending,kind)
                result=V.validate_trace(d,run,h,f,B,F.summary,drain_validator=DF.D)
                self.assertEqual(result['schema'],'cec-sequential-driver-observation-v2')
                self.assertEqual(result['state'],'INCOMPLETE' if pending else 'PASS')
                self.assertEqual(result['expected_driver_exit_code'],int(pending))
                self.assertEqual(result['drain']['collection_state'],drain['state'])
                self.assertEqual(result['drain_sha256'],B.sha(d/'driver/drain.json'))
                self.assertNotIn('failure_code',repr(result['drain']['public_drain']))

    def test_v2_refuses_missing_malformed_or_untrusted_drain_even_original_pass(self):
        for defect in ('missing','malformed','wrong-trace','missing-validator','symlink','duplicate'):
            with self.subTest(defect=defect), tempfile.TemporaryDirectory(prefix='cec-public-drain-') as tmp:
                run,d,h,f,drain=self.drain_fixture(tmp)
                path=d/'driver/drain.json'
                validator=DF.D
                if defect=='missing': path.unlink()
                elif defect=='malformed': path.write_text('{}')
                elif defect=='wrong-trace':
                    drain['original_trace_sha256']='0'*64;path.write_text(json.dumps(drain))
                elif defect=='missing-validator': validator=None
                elif defect=='symlink':
                    target=d/'driver/public-drain.json';path.rename(target);path.symlink_to(target)
                elif defect=='duplicate': path.write_text('{"schema":1,"schema":2}')
                with self.assertRaises((V.Failure,B.Failure,DF.D.Invalid,FileNotFoundError)):
                    V.validate_trace(d,run,h,f,B,F.summary,drain_validator=validator)

    def test_v2_preserves_raw_hash_not_reserialized_hash(self):
        with tempfile.TemporaryDirectory(prefix='cec-public-drain-') as tmp:
            run,d,h,f,drain=self.drain_fixture(tmp)
            trace=d/'driver/trace.json';trace.write_bytes(b'\n'+trace.read_bytes()+b'\n')
            drain['original_trace_sha256']=B.sha(trace)
            (d/'driver/drain.json').write_text(json.dumps(drain))
            result=V.validate_trace(d,run,h,f,B,F.summary,drain_validator=DF.D)
            self.assertEqual(result['trace_sha256'],drain['original_trace_sha256'])

    def test_v2_late_input_mutation_refused(self):
        with tempfile.TemporaryDirectory(prefix='cec-public-drain-') as tmp:
            run,d,h,f,drain=self.drain_fixture(tmp)
            def changed(*args,**kwargs):
                value=DF.D.validate(*args,**kwargs)
                (d/'driver/trace.json').write_text('{}')
                return value
            with self.assertRaisesRegex(V.Failure,'SEQUENTIAL_DRAIN_INPUT_CHANGED'):
                V.validate_trace(d,run,h,f,B,F.summary,drain_validator=SimpleNamespace(validate=changed))

    def test_chain_preserves_dependency_and_private_request(self):
        with tempfile.TemporaryDirectory(prefix='cec-public-sequential-') as tmp:
            f = Fixture(Path(tmp))
            plan_path, counts = V.prepare(f, f.lab, f, f.directory, workload(), 'real_wallet')
            plan = json.loads(plan_path.read_bytes())
            self.assertEqual([a['depends_on'] for a in plan['actions']], [None, None, 1])
            self.assertEqual(plan['schema'], 'cec-wallet-end-to-end-plan-v1')
            self.assertEqual(plan['run_manifest_sha256'], f.manifest_hash)
            self.assertEqual(len(f.calls), 3)
            self.assertEqual(counts['measured_actions'], 2)
            self.assertEqual(json.loads(Path(plan['actions'][2]['request_file']).read_bytes()),
                             {'address': 'PUBLIC_SYNTHETIC_ADDRESS', 'amount': 4})
            self.assertNotIn('amount', json.dumps(counts))
            self.assertEqual((plan['poll_interval_ms'], plan['max_exact_retries']), (1000, 2))

    def test_concurrent_driver_still_refuses_chain(self):
        with self.assertRaises(B.Failure):
            B.validate_workload(workload())

    def test_all_configs_checked_before_helper_or_files(self):
        with tempfile.TemporaryDirectory(prefix='cec-public-sequential-') as tmp:
            f = Fixture(Path(tmp))
            del f.manifest['immutable_files_sha256']['wallet-configs/c.json']
            with self.assertRaisesRegex(V.Failure, 'SEQUENTIAL_UNPINNED_WALLET_CONFIG'):
                V.prepare(f, f.lab, f, f.directory, workload(), 'real_wallet')
            self.assertEqual(f.calls, [])
            self.assertEqual(list(f.directory.iterdir()), [])

    def test_consensus_only_cannot_claim_dependent_proofs_preexist(self):
        with tempfile.TemporaryDirectory(prefix='cec-public-sequential-') as tmp:
            f = Fixture(Path(tmp))
            with self.assertRaisesRegex(V.Failure, 'SEQUENTIAL_REAL_WALLET_REQUIRED'):
                V.prepare(f, f.lab, f, f.directory, workload(), 'consensus_only')
            self.assertEqual(f.calls, [])

    def test_helper_error_preserves_partial_work_and_does_not_launch_next(self):
        with tempfile.TemporaryDirectory(prefix='cec-public-sequential-') as tmp:
            f = Fixture(Path(tmp)); f.exit_code = 1
            with self.assertRaisesRegex(V.Failure, 'SEQUENTIAL_ADDRESS_HELPER_FAILED'):
                V.prepare(f, f.lab, f, f.directory, workload(), 'real_wallet')
            self.assertEqual(len(f.calls), 1)
            self.assertTrue((f.directory / 'private').is_dir())
            self.assertFalse((f.directory / 'private/driver-plan.json').exists())

    def test_wrong_dependency_wallet_is_rejected(self):
        value = workload(); value['actions'][2]['sender'] = 'a'
        with self.assertRaisesRegex(V.Failure, 'SEQUENTIAL_DEPENDENCY_WALLET'):
            V.validate_workload(value)

    def test_boolean_and_forward_dependencies_are_rejected(self):
        for prior in (True, -1, 2, 100, '1'):
            value = workload(); value['actions'][2]['depends_on'] = prior
            with self.subTest(prior=prior), self.assertRaisesRegex(V.Failure, 'SEQUENTIAL_DEPENDENCY_ORDER'):
                V.validate_workload(value)

    def test_unknown_workload_and_action_fields_are_rejected(self):
        for where in ('workload', 'action'):
            value = workload()
            (value if where == 'workload' else value['actions'][0])['extra'] = 'untrusted'
            with self.subTest(where=where), self.assertRaises(V.Failure):
                V.validate_workload(value)

    def test_zero_or_missing_warmup_and_late_warmup_are_rejected(self):
        for samples in (['measured'] * 3, ['warmup'] * 3, ['measured', 'warmup', 'measured']):
            value = workload()
            for action, sample in zip(value['actions'], samples): action['sample'] = sample
            with self.subTest(samples=samples), self.assertRaises(V.Failure):
                V.validate_workload(value)

    def test_hostile_names_and_amounts_do_not_reach_preparation(self):
        for field, bad in (('sender', '../x'), ('recipient', 'a/b'), ('sender', ''),
                           ('amount', True), ('amount', 0), ('amount', -1), ('amount', 2**63)):
            value = workload(); value['actions'][0][field] = bad
            with self.subTest(field=field, bad=bad), self.assertRaises(V.Failure):
                V.validate_workload(value)

    def test_self_payment_rejected(self):
        value = workload(); value['actions'][1]['recipient'] = 'a'
        with self.assertRaisesRegex(V.Failure, 'SEQUENTIAL_SELF_PAYMENT'):
            V.validate_workload(value)

    def trace_fixture(self, tmp, mode='cec'):
        manifest, digest, _, trace, _, build = F.fixture(mode)
        run = SimpleNamespace(path=Path(tmp) / 'public-run', manifest=manifest, manifest_hash=digest)
        directory = run.path / 'evidence/sequential-public'
        (directory / 'private').mkdir(parents=True, mode=0o700)
        (directory / 'driver').mkdir(mode=0o700)
        plan = {'schema': 'cec-wallet-end-to-end-plan-v1', 'run_directory': str(run.path),
            'run_id': manifest['run_id'], 'run_manifest_sha256': digest, 'output_directory': str(directory / 'driver'),
            **{k: trace['bounds'][k] for k in ('poll_interval_ms', 'max_polls_per_action', 'artifact_timeout_ms', 'max_exact_retries')},
            'actions': [{**{k: a[k] for k in ('sample', 'depends_on')}, 'deadline_seconds': 1} for a in trace['actions']]}
        def write_plan():
            raw = json.dumps(plan).encode()
            (directory / 'private/driver-plan.json').write_bytes(raw)
            (directory / 'private/driver-plan.json').chmod(0o600)
            h = hashlib.sha256(raw).hexdigest()
            return {'wrapper_sha256': h, 'reference_sha256': h}
        def write_trace():
            (directory / 'driver/trace.json').write_bytes(json.dumps(trace).encode())
            (directory / 'driver/trace.json').chmod(0o600)
        write_trace()
        return run, directory, plan, trace, write_plan, write_trace, {
            'driver_sha256': build['binary_sha256'], 'sequential_build': build,
            'expected_trace_provenance': copy.deepcopy(trace['provenance'])}

    def test_actual_validator_checks_public_trace_and_excludes_amounts(self):
        for mode in ('cec', 'bft-control'):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory(prefix='cec-public-trace-') as tmp:
                run, d, plan, trace, wp, wt, freeze = self.trace_fixture(tmp, mode)
                result = V.validate_trace(d, run, wp(), freeze, B, F.summary)
                self.assertEqual(result['state'], 'PASS')
                self.assertEqual(result['measured_actions'], 2)
                self.assertNotIn('sender_config', json.dumps(result))
                self.assertNotIn('PUBLIC_SYNTHETIC_ADDRESS', json.dumps(result))

    def test_plan_hash_context_and_output_binding(self):
        for field, bad in (('run_id', '0' * 32), ('run_manifest_sha256', '0' * 64),
                           ('output_directory', '/public-wrong-output')):
            with self.subTest(field=field), tempfile.TemporaryDirectory(prefix='cec-public-trace-') as tmp:
                run, d, plan, trace, wp, wt, freeze = self.trace_fixture(tmp)
                hashes = wp(); plan[field] = bad; wp()
                with self.assertRaisesRegex(V.Failure, 'SEQUENTIAL_PLAN_CHANGED'):
                    V.validate_trace(d, run, hashes, freeze, B, F.summary)
                with self.assertRaisesRegex(V.Failure, 'SEQUENTIAL_PLAN_CONTEXT'):
                    V.validate_trace(d, run, wp(), freeze, B, F.summary)

    def test_trace_cannot_relabel_dependency_or_measurement(self):
        for field, bad in (('depends_on', None), ('sample', 'warmup')):
            with self.subTest(field=field), tempfile.TemporaryDirectory(prefix='cec-public-trace-') as tmp:
                run, d, plan, trace, wp, wt, freeze = self.trace_fixture(tmp)
                trace['actions'][2][field] = bad; wt()
                with self.assertRaisesRegex(V.Failure, 'SEQUENTIAL_TRACE_PLAN_ACTION'):
                    V.validate_trace(d, run, wp(), freeze, B, F.summary)

    def test_trace_cannot_extend_declared_bounds(self):
        with tempfile.TemporaryDirectory(prefix='cec-public-trace-') as tmp:
            run, d, plan, trace, wp, wt, freeze = self.trace_fixture(tmp)
            trace['bounds']['max_exact_retries'] = 2; wt()
            with self.assertRaisesRegex(V.Failure, 'SEQUENTIAL_TRACE_PLAN_BOUNDS'):
                V.validate_trace(d, run, wp(), freeze, B, F.summary)


class SequentialFreezes(CF.Fixtures):
    def test_sequential_stopped_schema_cannot_promote_failed_run(self):
        run_path = self.base / 'run'
        directory = run_path / 'evidence/sequential-public'
        driver = self.put('support/evidence/driver.json', {'public_driver': True})
        network = self.put('support/evidence/network.json', {'public_network': True})
        args = SimpleNamespace(run_dir=run_path, name='public', cgroup_io_mode='required',
            driver_sha256=CF.PUBLIC_HASH, driver_freeze=driver, driver_freeze_sha256=CF.load.sha(driver),
            network_freeze=network, network_freeze_sha256=CF.load.sha(network))
        result = {'schema': 'cec-sequential-namespace-supervisor-v1', 'status': 'FAIL',
            'run_id': 'public-run', 'manifest_sha256': CF.PUBLIC_HASH, 'cgroup_io_mode': 'required',
            'failure_code': 'PUBLIC_PRESERVED_FAILURE', 'lifecycle_task_io': CF.empty_closeout_accounting(),
            'freezes': {key: getattr(args, key) for key in ('driver_sha256', 'driver_freeze_sha256', 'network_freeze_sha256')},
            'resource_contract_before': {'unit': 'cec-bench-concurrent-public.service'}}
        self.put(directory / 'result.json', result)
        run = SimpleNamespace(path=run_path, manifest_hash=CF.PUBLIC_HASH,
                              manifest={'run_id': 'public-run'}, processes=lambda: [])
        saved = {}
        lab = SimpleNamespace(encoded=lambda value: json.dumps(value).encode(),
                             write_new=lambda _, raw: saved.update(json.loads(raw)))
        with patch.object(CF.load, 'SUPPORT', self.base / 'support'), \
                patch.object(CF.load, 'load_reviewed_run', return_value=(lab, run)), \
                patch.object(CF.load, 'systemd_properties', return_value={}), \
                patch.object(CF.load, 'stopped_unit', return_value={'populated': False}), \
                patch.object(CF.load, 'same_identity_alive', return_value=False), \
                patch('sys.stdout', new_callable=io.StringIO):
            self.assertEqual(CF.load.verify_stopped(None, args, execution='sequential'), 0)
            self.assertEqual(saved['schema'], 'cec-sequential-closeout-v1')
            self.assertEqual(saved['supervisor_result_status'], 'FAIL')
            self.assertEqual(CF.load.read_json(directory / 'result.json')['status'], 'FAIL')
            with self.assertRaises(FileNotFoundError):
                CF.load.verify_stopped(None, args)
            result['schema'] = 'cec-concurrent-supervisor-v1'
            self.put(directory / 'result.json', result)
            with self.assertRaisesRegex(CF.load.Failure, 'CLOSEOUT_RUN_IDENTITY'):
                CF.load.verify_stopped(None, args, execution='sequential')

    def fixture(self):
        root, support, args, run, network = CF.BuildFreezes.freezes(self)
        driver = CF.load.read_json(args.driver_freeze)
        network['source_sha256'].update(network['profile'])
        name = 'scripts/cec-bench-sequential.py'
        network['source_sha256'][name] = CF.load.sha(self.put('repo/' + name, 'PUBLIC_SEQUENTIAL_SOURCE'))
        driver.update(schema='cec-sequential-load-build-review-v1', source_sha256=dict(network['source_sha256']),
            results={'check': 'PASS', 'clippy': 'PASS', 'release_link': 'PASS',
                     'pure_tests': {'passed': 55, 'failed': 0, 'ignored': 0}},
            cargo={'locked': True, 'offline': True}, owned_processes=[], original_source_copy_verified=True)
        driver['binaries']['test_harness'] = dict(driver['binaries']['driver'])
        self.put(args.driver_freeze, driver); self.put(args.network_freeze, network)
        args.driver_freeze_sha256, args.network_freeze_sha256 = CF.load.sha(args.driver_freeze), CF.load.sha(args.network_freeze)
        return root, support, args, run, network, driver

    def check(self, fixture):
        root, support, args, run, network, driver = fixture
        with CF.BuildFreezes.environment(self, root, support), patch.object(V, '__file__', str(root / 'scripts/cec-bench-sequential.py')):
            return V.load_freezes(args, run, CF.load)

    def test_matching_public_freezes_bind_all_sequential_embedded_sources(self):
        f = self.fixture()
        executable, value = self.check(f)
        self.assertEqual(executable, f[2].driver)
        self.assertEqual(set(value['expected_trace_provenance']['embedded_source_sha256']), set(F.summary.SOURCE_NAMES))
        self.assertEqual(value['sequential_build']['binary_sha256'], f[2].driver_sha256)

    def test_image_source_log_profile_or_descriptor_change_rejected_before_launch(self):
        f = self.fixture(); root, support, args, run, _, _ = f
        paths = [args.driver, args.driver_freeze, args.network_freeze, root / '.local/run/bin/node',
                 root / 'crates/cec-wallet/src/lib.rs', root / '.local/run/profile/Cargo.lock',
                 support / 'evidence/freeze/build-02.log']
        for path in paths:
            raw = path.read_bytes(); path.write_bytes(raw + b'PUBLIC_CHANGE')
            try:
                with self.subTest(path=path.name), self.assertRaises((V.Failure, CF.load.Failure)):
                    self.check(f)
            finally:
                path.write_bytes(raw)

    def test_missing_embedded_source_is_rejected_before_native_start(self):
        f = self.fixture(); args, network = f[2], f[4]
        del network['source_sha256']['crates/cec-api/src/http.rs']
        self.put(args.network_freeze, network); args.network_freeze_sha256 = CF.load.sha(args.network_freeze)
        with self.assertRaisesRegex(V.Failure, 'SEQUENTIAL_EMBEDDED_SOURCE_MISSING'):
            self.check(f)

    def test_concurrent_build_schema_is_not_sequential_authority(self):
        f = self.fixture(); args, driver = f[2], f[5]
        driver['schema'] = 'cec-concurrent-load-build-review-v2'
        self.put(args.driver_freeze, driver); args.driver_freeze_sha256 = CF.load.sha(args.driver_freeze)
        with self.assertRaisesRegex(V.Failure, 'SEQUENTIAL_BUILD_SCHEMA'):
            self.check(f)

    def test_failed_skipped_or_boolean_test_counts_do_not_qualify(self):
        f = self.fixture(); args, driver = f[2], f[5]
        original = copy.deepcopy(driver)
        for field, bad in (('failed', 1), ('failed', False), ('ignored', 1), ('passed', True), ('passed', 0)):
            changed = copy.deepcopy(original); changed['results']['pure_tests'][field] = bad
            self.put(args.driver_freeze, changed); args.driver_freeze_sha256 = CF.load.sha(args.driver_freeze)
            with self.subTest(field=field, bad=bad), self.assertRaisesRegex(V.Failure, 'SEQUENTIAL_BUILD_QUALIFICATION'):
                self.check(f)

    def test_runtime_fallback_profile_is_rejected(self):
        f = self.fixture(); root, _, _, _, _, _ = f
        (root / '.local/run/profile/crypto-profile.json').write_text('PUBLIC_OLD_PROFILE')
        with self.assertRaisesRegex(V.Failure, 'SEQUENTIAL_PROFILE_MISMATCH'):
            self.check(f)


if __name__ == '__main__':
    unittest.main()
