"""Public export fixtures only: no network, native crypto, wallet or key reads."""
import copy
import contextlib
import io
import json
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import importlib.util

ROOT = Path(__file__).resolve().parents[3]


def module(name, relative):
    spec = importlib.util.spec_from_file_location(name, ROOT / relative)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


F = module('sequential_export_resource_fixtures', 'crates/cec-lab/tests/concurrent_export.py')
T = module('sequential_export_trace_fixtures', 'crates/cec-lab/tests/benchmark_summary.py')
X, HASH = F.X, F.HASH


class SequentialExport(unittest.TestCase):
    def setUp(self):
        self.f = F.ConcurrentExport(methodName='runTest')
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)

    def fixture(self, mode='cec'):
        run, old, supervisor, freezes, _, _, resources = self.f.fixture(mode, bounded=(2, 1000, 120))
        directory = old.with_name('sequential-public')
        old.rename(directory)
        _, _, context, trace, _, build = T.fixture(mode)
        run.manifest['schema'] = 'cec-lab-manifest-v0'
        trace['run_id'], trace['run_manifest_sha256'] = run.manifest['run_id'], run.manifest_hash
        trace['bounds']['declared_resources'] = {key: run.manifest['resources'][key] for key in X.H.TRACE_RESOURCE_NAMES}
        freezes.update(sequential_build=build, expected_trace_provenance=copy.deepcopy(trace['provenance']))
        roster = ['warm', 'warm-receiver', 'a', 'b', 'c']
        generated_path = run.path / 'generated-public.json'
        generated = X.S.read_json(generated_path, private=True)
        generated['wallet_names'] = roster
        self.f.put(generated_path, generated)
        run.manifest['immutable_files_sha256']['generated-public.json'] = X.S.sha(generated_path)
        for name in roster:
            run.manifest['immutable_files_sha256']['wallet-configs/' + name + '.json'] = HASH
        plan = {'schema': 'cec-wallet-end-to-end-plan-v1', 'run_id': run.manifest['run_id'],
            'run_manifest_sha256': run.manifest_hash, 'run_directory': str(run.path),
            'output_directory': str(directory / 'driver'),
            **{key: trace['bounds'][key] for key in ('poll_interval_ms', 'max_polls_per_action', 'artifact_timeout_ms', 'max_exact_retries')},
            'actions': [{**{key: action[key] for key in ('sample', 'depends_on')}, 'deadline_seconds': 1,
                         'sender_config': str(run.path / 'wallet-configs' / (sender + '.json')),
                         'recipient_config': str(run.path / 'wallet-configs' / (recipient + '.json')),
                         'request_file': str(directory / 'private' / ('request-' + str(index) + '.json'))}
                        for index, (action, (sender, recipient)) in enumerate(zip(trace['actions'],
                            [('warm', 'warm-receiver'), ('a', 'b'), ('b', 'c')]))]}
        plan_hash = X.S.sha(self.f.put(directory / 'private/driver-plan.json', plan))
        # Deliberately use a different valid JSON encoding from H.encode.
        self.f.put(directory / 'driver/trace.json', json.dumps(trace, separators=(',', ':')).encode())
        supervisor.update(schema='cec-sequential-namespace-supervisor-v1', run_id=run.manifest['run_id'], mode=mode,
            manifest_sha256=run.manifest_hash, planned_actions=3, warmup_actions=1, measured_actions=2,
            plans={'wrapper_sha256': plan_hash, 'reference_sha256': plan_hash}, freezes=freezes,
            validated_resource_settings=run.manifest['resources'], cleanup_failure_codes=[],
            verified_replay=context['verified_replay'], stopped={'status': 'STOPPED', 'process_records': 8,
                                                               'history_preserved': True, 'already_stopped': False})
        supervisor['driver'] = X.V.validate_trace(directory, run, supervisor['plans'], freezes, X.S, X.H)
        binding = {key: run.manifest[key] for key in ('run_id', 'mode', 'profile_id_hex', 'engine_genesis_sha256')}
        binding.update(manifest_sha256=run.manifest_hash, config_sha256=run.manifest['config_hash_hex'],
            generated_public_sha256=run.manifest['immutable_files_sha256']['generated-public.json'],
            freeze_sha256=X.A.digest(freezes))
        resources.update(schema='cec-concurrent-resource-observations-v6',
            network_accounting=X.A.incomplete(binding, 'NETWORK_ACCOUNTING_REQUEST_ABSENT'))
        self.f.put(directory / 'resources.json', resources)
        self.f.put(directory / 'result.json', supervisor)
        return run, directory, supervisor, freezes, trace, plan, resources

    def bundle(self, f, collection_hashes=None):
        return X.sequential_candidate_bundle(*f[:4], {'run_manifest': HASH, **(collection_hashes or {})})

    def test_two_modes_keep_genuine_trace_contract_and_full_resource_projection(self):
        for mode in ('cec', 'bft-control'):
            with self.subTest(mode=mode):
                f = self.fixture(mode)
                bundle = self.bundle(f)
                self.assertEqual(set(bundle), X.SEQUENTIAL_PAYLOADS)
                summary, detail, trace, resources, identity = [X.H.parse(bundle[name + '.json']) for name in
                    ('benchmark-result', 'companion', 'trace', 'resources', 'identity')]
                X.H.validate_original(summary)
                self.assertEqual(summary['counts']['final'], 2)
                self.assertEqual(summary['counts']['reserved'], 2 if mode == 'cec' else 0)
                self.assertEqual(summary['latencies']['dependent_respend']['samples'], 1)
                self.assertEqual(detail['populations']['warmup']['counts']['planned'], 1)
                self.assertEqual([a['depends_on'] for a in trace['actions']], [None, None, 1])
                self.assertEqual(identity['required_wallet_scan_groups'], [5])
                self.assertEqual(resources['network_accounting']['status'], 'INCOMPLETE')
                self.assertIsNone(resources['network_accounting']['whole_participant_veth'])
                self.assertIsNone(summary['resources']['wire_bytes'])
                self.assertIsNone(detail['backlog_growth'])
                self.assertIsNone(detail['separate_drain_duration_ns'])
                self.assertTrue(resources['lifecycle_task_io']['complete'])
                self.assertNotIn(str(f[0].path).encode(), b''.join(bundle.values()))
                self.assertNotIn(b'sender_config', b''.join(bundle.values()))

    def test_trace_amount_or_arbitrary_field_cannot_enter_projection(self):
        f = self.fixture()
        f[4]['actions'][0]['amount'] = 'PUBLIC_SECRET_CANARY'
        self.f.put(f[1] / 'driver/trace.json', f[4])
        with self.assertRaises((X.Failure, X.V.Failure)):
            self.bundle(f)

    def test_public_diagnostics_are_validated_but_not_exported(self):
        f = self.fixture()
        f[4]['actions'][0]['commands'][0]['error_code'] = 'PUBLIC_DIAGNOSTIC_CANARY'
        self.f.put(f[1] / 'driver/trace.json', f[4])
        # A succeeded command carrying failure text is invalid evidence.
        with self.assertRaises(X.Failure):
            self.bundle(f)

    def test_recorded_driver_or_population_tamper_rejects(self):
        f = self.fixture()
        for field, value in [('planned_actions', 4), ('warmup_actions', True), ('measured_actions', 3)]:
            original = f[2][field]
            f[2][field] = value
            with self.subTest(field=field), self.assertRaisesRegex(X.Failure, 'SEQUENTIAL_SUPERVISOR_COUNTS'):
                self.bundle(f)
            f[2][field] = original
        f[2]['driver']['state'] = 'INCOMPLETE'
        with self.assertRaisesRegex(X.Failure, 'SEQUENTIAL_DRIVER_READBACK_CHANGED'):
            self.bundle(f)

    def test_final_replay_must_cover_dependent_child(self):
        f = self.fixture()
        f[2]['verified_replay']['height'] = 2
        f[2]['verified_replay']['verified']['height'] = 2
        with self.assertRaisesRegex(X.Failure, 'SEQUENTIAL_FINAL_REPLAY_HEIGHT'):
            self.bundle(f)

    def test_old_resource_schema_does_not_become_sequential_accounting(self):
        f = self.fixture()
        f[6]['schema'] = 'cec-concurrent-resource-observations-v5'
        del f[6]['network_accounting']
        self.f.put(f[1] / 'resources.json', f[6])
        with self.assertRaisesRegex(X.Failure, 'SEQUENTIAL_NETWORK_ACCOUNTING_REQUIRED'):
            self.bundle(f)

    def test_changed_network_binding_is_rejected(self):
        f = self.fixture()
        f[6]['network_accounting']['binding']['freeze_sha256'] = 'b' * 64
        self.f.put(f[1] / 'resources.json', f[6])
        with self.assertRaisesRegex(X.Failure, 'NETWORK_ACCOUNTING_EXPORT_ARTIFACT_BINDING'):
            self.bundle(f)

    def test_complete_veth_resource_evidence_keeps_logical_and_physical_scopes_separate(self):
        f = self.fixture()
        network = f[6]['network_accounting']
        public = module('sequential_export_public_veth', 'crates/cec-lab/tests/net_routing.py')
        _, roster, limits = public.inputs()
        binding = network['binding']
        route = X.A.ROUTING.build_route_plan({key: binding[key] for key in X.A.ROUTING.CONTEXT_KEYS}, roster, limits)
        before, after = public.snapshots(route)
        for values, start in ((before, F.NS), (after, 52 * F.NS)):
            for row in values.values():
                row['clock']['boot_id'] = F.BOOT
                row['start_ns'], row['end_ns'] = start, start + 100
        interval = X.A.ROUTING.project_interval(route, before, after)
        binding['route_plan_sha256'] = X.A.digest(route)
        network = X.A.incomplete(binding, 'CONTROLLER_COLLECTION_FAILED', request_sha256='c' * 64,
                                 route_plan_sha256=binding['route_plan_sha256'])
        network.update(status='COMPLETE', failure_codes=[], interface_interval=interval,
            collection_boundaries_ns={'driver_started_ns': 3900000000, 'driver_finished_ns': 51 * F.NS})
        for name in ('whole_participant_veth', 'whole_validator_veth', 'client_veth'):
            network[name] = copy.deepcopy(interval[name])
        f[6]['network_accounting'] = network
        self.f.put(f[1] / 'resources.json', f[6])
        projected = X.H.parse(self.bundle(f)['resources.json'])['network_accounting']
        self.assertEqual(projected['status'], 'COMPLETE')
        self.assertEqual(projected['whole_participant_veth'], interval['whole_participant_veth'])
        self.assertIsNone(projected['physical_ethernet_or_wan_bytes'])
        self.assertIsNone(projected['unique_payload_bytes'])
        self.assertIsNone(projected['traffic_delivery_complete'])

    def test_cli_dispatches_explicit_sequential_freeze_and_private_candidate(self):
        f = self.fixture()
        run, directory, supervisor, freezes = f[:4]
        run.lock = lambda _: contextlib.nullcontext()
        support = self.f.base / 'synthetic-support'
        descriptor = self.f.put(support / 'evidence/sequential-build.json', {'binaries': {'driver': {'path': '/public-fixture-driver'}}})
        network = self.f.put(support / 'evidence/sequential-network.json', {'public_fixture': True})
        freezes.update(driver_freeze_sha256=X.S.sha(descriptor), network_freeze_sha256=X.S.sha(network))
        supervisor['supervisor_sha256'] = X.PINS['supervisor'][1]
        supervisor['resource_contract_before']['unit'] = 'cec-public-nonexistent.service'
        f[6]['network_accounting']['binding']['freeze_sha256'] = X.A.digest(freezes)
        self.f.put(directory / 'resources.json', f[6])
        self.f.put(directory / 'result.json', supervisor)
        self.f.put(directory / 'closeout.json', {'schema': 'cec-sequential-closeout-v1', 'status': 'PASS',
            'supervisor_result_status': 'PASS', 'run_id': run.manifest['run_id'], 'cgroup_io_mode': 'required',
            'lifecycle_accounting_complete': True, 'resource_accounting_disposition': 'MATCHING_LIFECYCLE_ACCOUNTING',
            'result_sha256': X.S.sha(directory / 'result.json')})
        args = SimpleNamespace(action='prepare', execution='sequential', run_dir=run.path, driver_freeze=descriptor,
            network_freeze=network, name='public', candidate_name='cli-public', base_report=None)
        with patch.object(X.argparse.ArgumentParser, 'parse_args', return_value=args), \
             patch.object(X, 'SUPPORT', support), \
             patch.object(X.S, 'load_lifecycle', return_value=None), \
             patch.object(X.S, 'load_reviewed_run', return_value=(None, run)), \
             patch.object(X.S, 'systemd_properties', return_value={}), patch.object(X.S, 'stopped_unit'), \
             patch.object(X.S, 'resolve_driver_freeze') as old_resolver, \
             patch.object(X.V, 'validate_driver_build') as reviewed, \
             patch.object(X.V, 'load_freezes', return_value=(Path('/public-fixture-driver'), freezes)) as validator, \
             contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(X.main(), 0)
        old_resolver.assert_not_called()
        reviewed.assert_called_once()
        validator.assert_called_once_with(args, run, X.S)
        self.assertEqual(json.loads(output.getvalue())['files'], 7)
        table = X.H.parse((directory / 'candidate-summary-cli-public/files-sha256.json').read_bytes())
        self.assertEqual(table['schema'], 'cec-private-sequential-files-v1')

    def test_wallet_census_covers_extra_unused_wallets_and_caps_each_group(self):
        f = self.fixture()
        roster = ['warm', 'warm-receiver', 'a', 'b', 'c'] + ['extra-' + str(i) for i in range(13)]
        for name in roster:
            f[0].manifest['immutable_files_sha256']['wallet-configs/' + name + '.json'] = HASH
        self.assertEqual(X.sequential_wallet_groups(roster, f[0], f[5]), [16, 2])
        for changed in (roster[:-1], roster + ['a'], [], ['../escape']):
            with self.subTest(roster=changed), self.assertRaises(X.Failure):
                X.sequential_wallet_groups(changed, f[0], f[5])
        f[5]['actions'][0]['recipient_config'] = '/outside/config.json'
        with self.assertRaisesRegex(X.Failure, 'SEQUENTIAL_WALLET_PLAN_COVERAGE'):
            X.sequential_wallet_groups(roster, f[0], f[5])

    def test_trace_mutation_during_resource_projection_is_rejected(self):
        f = self.fixture()
        original = X.resource_projection
        def mutate(*args, **kwargs):
            result = original(*args, **kwargs)
            f[4]['bounds']['max_exact_retries'] = 2
            self.f.put(f[1] / 'driver/trace.json', f[4])
            return result
        with patch.object(X, 'resource_projection', side_effect=mutate), self.assertRaises((X.V.Failure, X.Failure)):
            self.bundle(f)

    def test_sequential_closeout_does_not_accept_failed_or_concurrent_schema(self):
        f = self.fixture()
        closeout = {'schema': 'cec-sequential-closeout-v1', 'status': 'PASS', 'supervisor_result_status': 'PASS',
            'run_id': f[0].manifest['run_id'], 'cgroup_io_mode': 'required', 'lifecycle_accounting_complete': True,
            'resource_accounting_disposition': 'MATCHING_LIFECYCLE_ACCOUNTING', 'result_sha256': HASH}
        def checked():
            X.stopped_context(f[2], closeout, f[0].manifest, HASH, HASH, execution='sequential')
        checked()
        for key, value in [('schema', 'cec-concurrent-closeout-v1'), ('supervisor_result_status', 'FAIL')]:
            old = closeout[key]; closeout[key] = value
            with self.assertRaises(X.Failure): checked()
            closeout[key] = old
        f[2]['termination_signal'] = 15
        with self.assertRaisesRegex(X.Failure, 'SEQUENTIAL_FAILED_SUPERVISOR_PASS'): checked()
        del f[2]['termination_signal']
        with self.assertRaises(X.Failure):
            X.stopped_context(f[2], closeout, f[0].manifest, HASH, HASH)

    def export_fixture(self):
        f = self.fixture()
        run, directory, supervisor = f[:3]
        support = self.f.base / 'synthetic-support'
        base = support / 'evidence/lab' / run.manifest['run_id'] / 'baseline'
        replay = copy.deepcopy(supervisor['verified_replay'])
        replay['commands'] = []
        for member in run.manifest['validators']:
            operator = member['operator_id']
            for height in range(1, replay['height'] + 1):
                for kind in ('block', 'commit'):
                    self.f.put(base / f'verified-history/{operator}/{kind}-{height}.json', {'public_structural_fixture': True})
            log = self.f.put(base / f'verified-history/{operator}-observer.log', replay['verified'])
            replay['commands'].append({'exit_code': 0, 'log_sha256': X.S.sha(log)})
        self.f.put(base / 'verified-history/result.json', replay)
        files = {str(path.relative_to(base)): X.S.sha(path) for path in base.rglob('*') if path.is_file()}
        self.f.put(base / 'report.json', {'status': 'PASS', 'private_key_scan': 'PASS', 'run_id': run.manifest['run_id'],
            'output': str(base), 'files_sha256': files})
        supervisor['verified_replay'] = replay
        self.f.put(directory / 'result.json', supervisor)
        self.f.put(directory / 'closeout.json', {'schema': 'cec-sequential-closeout-v1', 'status': 'PASS',
            'supervisor_result_status': 'PASS', 'run_id': run.manifest['run_id'], 'cgroup_io_mode': 'required',
            'lifecycle_accounting_complete': True, 'resource_accounting_disposition': 'MATCHING_LIFECYCLE_ACCOUNTING',
            'result_sha256': X.S.sha(directory / 'result.json')})
        bundle = self.bundle(f, {'supervisor_result': X.S.sha(directory / 'result.json'),
                                'closeout': X.S.sha(directory / 'closeout.json')})
        candidate = directory / 'candidate-summary-public'
        X.write_candidate(candidate, bundle, execution='sequential')
        lab = SimpleNamespace(new_directory=lambda p: p.mkdir(mode=0o700),
            write_new=lambda p, raw: self.f.put(p, raw), atomic_json=lambda p, value: self.f.put(p, value))
        return support, lab, run, directory, candidate, bundle, base

    def combine(self, context):
        support, *args = context
        with patch.object(X, 'SUPPORT', support), patch.object(X.E.helper, 'actual_patterns',
                return_value=X.E.helper.patterns_for([F.CANARY])):
            return X.combine(*args, execution='sequential')

    def test_exact_scanned_export_and_distinct_payload_manifest(self):
        context = self.export_fixture()
        before = [self.f.files(path) for path in (context[4], context[6])]
        result = self.combine(context)
        self.assertEqual(result['required_wallet_scan_groups'], [5])
        self.assertEqual(result['wallet_derived_scan'], 'NOT_RUN_FOR_THIS_EXPORT')
        self.assertIn('-sequential-', result['output'])
        self.assertEqual(before, [self.f.files(path) for path in (context[4], context[6])])
        prefix = 'benchmarks/' + context[3].name + '/'
        names = {name[len(prefix):] for name in result['files_sha256'] if name.startswith(prefix)}
        self.assertEqual(names, X.SEQUENTIAL_PAYLOADS | {'files-sha256.json'})
        for name, digest in result['files_sha256'].items():
            self.assertEqual(X.S.sha(Path(result['output']) / name), digest)

    def test_public_canary_refuses_export_and_retains_failure_privately(self):
        context = list(self.export_fixture())
        bundle = dict(context[5]); bundle['experiment-report.md'] += F.CANARY
        candidate = context[3] / 'candidate-summary-canary'
        X.write_candidate(candidate, bundle, execution='sequential')
        context[4:6] = [candidate, bundle]
        with self.assertRaisesRegex(X.E.helper.Failure, 'PRIVATE_EXPORT_SCAN_FAILED'):
            self.combine(context)
        self.assertEqual(list(context[6].parent.iterdir()), [context[6]])
        stages = list((context[2].path / 'evidence').glob('sequential-export-staging-*'))
        self.assertEqual(len(stages), 1)
        self.assertTrue((stages[0] / 'EXPORT-FAILED.json').exists())

    def test_changed_candidate_and_wrong_execution_fail_before_placement(self):
        context = self.export_fixture()
        with self.assertRaisesRegex(X.Failure, 'CANDIDATE_ALLOWLIST'):
            X.combine(*context[1:])
        (context[4] / 'trace.json').write_bytes(b'{}')
        with self.assertRaisesRegex(X.Failure, 'CANDIDATE_PROJECTION_CHANGED'):
            self.combine(context)
        self.assertEqual(list(context[6].parent.iterdir()), [context[6]])


if __name__ == '__main__':
    unittest.main()
