"""Public W08 contract and standalone std-only release tests. No native IO.

The existing W07 fixture exercises actual preparer execute while explicitly
faking runtime/image qualification. Rust tests use only fake clocks/public bytes.
No production example binary or transport body is built or executed here.
"""
import ast
import copy
import contextlib
import hashlib
import types
import importlib.util
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]

def load(name, relative):
    spec = importlib.util.spec_from_file_location(name, ROOT / relative)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

F = load('w08_w07_existing_fixture', 'crates/cec-lab/tests/w07_preparation_contract.py')
B = F.B
SMOKES = load('w08_native_smoke_inputs', 'scripts/qualification/native-validation/smokes.py')
WORKLOAD = json.loads((ROOT / 'crates/cec-lab/tests/w08_workload.json').read_text())


def persist_initializer(fixture, initializer, *, manifest_collectors=None, node_collectors=None):
    """Real persisted public joins; no initializer or native image is executed."""
    initializer = copy.deepcopy(initializer)
    initializer['mode'] = fixture.p['mode']
    fixture.reference('initializer_plan', initializer)
    run = Path(fixture.p['run'])
    request = run / 'generation-request.json'
    request.write_bytes(F.P.encoded({'plan': initializer}))
    manifest_path = run / 'manifest.json'
    manifest = F.P.parsed(manifest_path.read_bytes())
    manifest['resources'] = dict(initializer['local'])
    if manifest_collectors is not None:
        manifest['resources']['collector_workers'] = manifest_collectors
    manifest['immutable_files_sha256']['generation-request.json'] = F.P.sha(request.read_bytes())
    for row in manifest['validators']:
        node_path = run / row['node_config']
        node = F.P.parsed(node_path.read_bytes())
        node['collector_workers'] = (initializer['local']['collector_workers']
                                     if node_collectors is None else node_collectors)
        node_path.write_bytes(F.P.encoded(node))
        manifest['immutable_files_sha256'][row['node_config']] = F.P.sha(node_path.read_bytes())
    manifest_path.write_bytes(F.P.encoded(manifest))
    fixture.p['manifest_sha256'] = F.P.sha(manifest_path.read_bytes())
    (run / 'processes.json').write_bytes(F.P.encoded({'run_id': fixture.p['run_id'],
        'manifest_sha256': fixture.p['manifest_sha256'], 'processes': []}))
    fixture.job.write_bytes(F.P.encoded(fixture.p))


def select_w08_fixture(fixture):
    runtime, _ = F.P.load_runtime(None, fixture.p)
    runtime.W08_SCHEMA = F.K.W08_SCHEMA
    # Image qualification remains an explicit inert double in this existing
    # public fixture. The selector, persisted resource joins and preparer run.
    calls = []
    runtime.B.validate_w08_node_build = lambda *args: calls.append(args)
    fixture.p['schema'] = F.P.W08_PLAN_SCHEMA
    node = Path(fixture.p['references']['driver_freeze']['path']).with_name('node-test.json')
    node.write_bytes(F.P.encoded({'public_fixture_only': True}))
    fixture.p['references']['w08_node_build'] = {'path': str(node), 'sha256': F.P.sha(node.read_bytes())}
    fixture.reference('workload', WORKLOAD)
    initializer, _, _, _ = SMOKES.validate_input_case('W08')
    persist_initializer(fixture, initializer)
    return calls


def plan(kind='real_wallet'):
    return {'schema': 'cec-concurrent-load-plan-v4', 'reference_plan_file': '/public-fixture/plan.json',
        'kind': kind, 'measured_actions': 6, 'arrival_interval_ms': 10000,
        'offered_interval_ms': 60000, 'drain_seconds': 120, 'artifact_poll_interval_ms': 1000,
        'history_poll_interval_ms': 1000, 'observer_roles': 2, 'retry_rounds': 2}


class W08Contract(unittest.TestCase):
    def test_exact_public_workload_plan_and_schema(self):
        schedule = B.validate_workload(WORKLOAD)
        schema = json.loads((ROOT / 'crates/cec-wallet/examples/concurrent_driver/plan-v4.schema.json').read_text())
        for kind in ('real_wallet', 'consensus_only'):
            value = plan(kind)
            self.assertEqual(schedule, B.validate_concurrent_plan(value))
            self.assertEqual(set(value), set(schema['required']))
            self.assertFalse(schema['additionalProperties'])
            for name, constraint in schema['properties'].items():
                if 'const' in constraint:
                    self.assertEqual(value[name], constraint['const'])
        self.assertEqual(sum(a['release_delay_ms'] == 30000 for a in WORKLOAD['actions']), 6)
        self.assertEqual(WORKLOAD['actions'][0]['release_delay_ms'], 0)

    def test_closed_workload_all_finite_contract_fields(self):
        mutations = []
        for group in ('schedule', 'economics', 'release_policy'):
            for key, value in WORKLOAD[group].items():
                changed = copy.deepcopy(WORKLOAD)
                changed[group][key] = (not value if type(value) is bool else value + 1 if type(value) is int else 'wrong')
                mutations.append(changed)
        for i in (0, 1, 6):
            for key, value in {'release_delay_ms': 1, 'depends_on': 0, 'amount': 41, 'recipient': 'r00'}.items():
                changed = copy.deepcopy(WORKLOAD); changed['actions'][i][key] = value
                if changed != WORKLOAD: mutations.append(changed)
        for group in ('schedule', 'economics', 'release_policy'):
            changed = copy.deepcopy(WORKLOAD); changed[group]['extra'] = 1; mutations.append(changed)
        changed = copy.deepcopy(WORKLOAD); changed['actions'].pop(); mutations.append(changed)
        changed = copy.deepcopy(WORKLOAD); changed['economics']['fee'] = True; mutations.append(changed)
        for changed in mutations:
            with self.subTest(changed=changed), self.assertRaises(B.Failure): B.validate_workload(changed)

    def test_closed_plan_and_old_versions_not_widened(self):
        for key in ('measured_actions', 'arrival_interval_ms', 'offered_interval_ms', 'drain_seconds',
                    'artifact_poll_interval_ms', 'history_poll_interval_ms', 'observer_roles', 'retry_rounds'):
            for replacement in (True, 0, plan()[key] + 1):
                p = plan(); p[key] = replacement
                with self.subTest(field=key, replacement=replacement), self.assertRaises(B.Failure): B.validate_concurrent_plan(p)
        for key, value in [('w07_barrier', {}), ('release_delay_ms', 30000), ('mode', 'cec')]:
            p = plan(); p[key] = value
            with self.assertRaises(B.Failure): B.validate_concurrent_plan(p)
        for schema in ('cec-concurrent-load-plan-v1', 'cec-concurrent-load-plan-v2', 'cec-concurrent-load-plan-v3'):
            p = plan(); p['schema'] = schema
            with self.assertRaises(B.Failure): B.validate_concurrent_plan(p)

    def test_prepare_refuses_before_private_or_native_access(self):
        for kind in ('real_wallet', 'consensus_only'):
            with self.subTest(kind=kind), self.assertRaisesRegex(B.Failure, 'W08_QUALIFICATION_REQUIRED'):
                # None dependencies make any accidental private/native continuation fail.
                B.prepare(None, None, None, None, WORKLOAD, kind)

    def test_actual_preparer_execute_refuses_all_modes_kinds_without_publish(self):
        fixture = F.SelectedPreparation()
        for mode in ('cec', 'bft-control'):
            for kind in ('real_wallet', 'consensus_only'):
                with self.subTest(mode=mode, kind=kind), fixture.fixture('W01', kind, mode) as f:
                    f.reference('workload', WORKLOAD)
                    f.job.write_bytes(F.P.encoded(f.p))
                    with self.assertRaisesRegex(F.P.Refused, 'W08_EXPLICIT_WORKLOAD_SELECTION'):
                        F.P.execute(f.job, F.P.sha(f.job.read_bytes()))
                    self.assertFalse(Path(f.p['prepared_output']).exists())
                    self.assertFalse(Path(f.p['destination']).exists())

    def test_rust_entry_keeps_native_checks_after_qualification_integration(self):
        # Source contract only; this does not claim a linked Rust parser test.
        source = (ROOT / 'crates/cec-wallet/examples/concurrent_driver/mod.rs').read_text()
        execute = source[source.index('fn execute(path:'):]
        self.assertNotIn('W08_NATIVE_NOT_READY', execute)
        positions = [execute.index(text) for text in ('plan.shape()?', 'Run::load',
            'inside(&run.plan.run_directory, path, true)?', 'plan.validate(&run)?',
            'w08::Gate::open', 'initial_setup(')]
        self.assertEqual(positions, sorted(positions))
        self.assertIn('release::valid_schedule', source)

    def test_actual_preparer_selected_w08_executes_both_modes_and_kinds(self):
        fixture = F.SelectedPreparation()
        for mode in ('cec', 'bft-control'):
            for kind in ('real_wallet', 'consensus_only'):
                with self.subTest(mode=mode, kind=kind), fixture.fixture('W01', kind, mode) as f:
                    calls = select_w08_fixture(f)
                    value = fixture.execute(f)
                    self.assertEqual(value['schema'], F.K.W08_SCHEMA)
                    self.assertEqual(value['workload_id'], 'W08')
                    self.assertEqual(value['w08_node_build'], f.p['references']['w08_node_build'])
                    self.assertEqual(len(calls), 1)
                    self.assertEqual(calls[0][0], {'public_fixture_only': True})
                    run = Path(f.p['run'])
                    manifest = F.P.parsed((run / 'manifest.json').read_bytes())
                    self.assertEqual(manifest['resources']['collector_workers'], 3)
                    self.assertTrue(all(F.P.parsed((run / row['node_config']).read_bytes())[
                        'collector_workers'] == 3 for row in manifest['validators']))

    def test_selected_w08_refuses_worker_mismatches_before_publish(self):
        fixture = F.SelectedPreparation()
        for mode in ('cec', 'bft-control'):
            for kind in ('real_wallet', 'consensus_only'):
                for defect, code in (('initializer', 'INITIALIZER_PLAN_JOIN'),
                                     ('manifest', 'W08_MANIFEST_COLLECTOR_WORKERS'),
                                     ('node', 'W08_NODE_COLLECTOR_WORKERS')):
                    with self.subTest(mode=mode, kind=kind, defect=defect), \
                         fixture.fixture('W01', kind, mode) as f:
                        select_w08_fixture(f)
                        init = F.P.parsed(Path(f.p['references']['initializer_plan']['path']).read_bytes())
                        if defect == 'initializer':
                            init['local']['collector_workers'] = 1
                        persist_initializer(f, init,
                            manifest_collectors=1 if defect == 'manifest' else None,
                            node_collectors=1 if defect == 'node' else None)
                        with self.assertRaisesRegex(F.P.Refused, '^' + code + '$'):
                            F.P.execute(f.job, F.P.sha(f.job.read_bytes()))
                        self.assertFalse(Path(f.p['prepared_output']).exists())
                        self.assertFalse(Path(f.p['destination']).exists())
                        self.assertFalse((Path(f.p['run']) / 'namespace-routes.json').exists())

    def test_standalone_std_release_state(self):
        rustc = shutil.which('rustc')
        self.assertIsNotNone(rustc, 'rustc required for this public std-only scope')
        with tempfile.TemporaryDirectory(prefix='cec-w08-public-rust-') as tmp:
            executable = Path(tmp) / 'release-tests'
            command = [rustc, '--edition=2024', '--test', '-D', 'warnings',
                       str(ROOT / 'crates/cec-wallet/examples/concurrent_driver/release.rs'), '-o', str(executable)]
            print('PUBLIC_STD_TEST_COMPILE', json.dumps(command), flush=True)
            subprocess.run(command, check=True, timeout=60)
            subprocess.run([str(executable), '--nocapture'], check=True, timeout=30)


@contextlib.contextmanager
def qualified_preparation_fixture(mode='cec', kind='real_wallet'):
    """Public IO fixture; authentic image validators are mocked and observed.

    The actual named-input checker, descriptor byte/SHA joins, current manifest
    and empty census joins, shared prepare, and coordinator call expression run.
    No executable, key, wallet, or native network is opened or launched.
    """
    with tempfile.TemporaryDirectory(prefix='cec-w08-qualification-public-') as tmp:
        root = Path(tmp)
        support = root / 'support'
        (support / 'evidence').mkdir(parents=True)
        run_path = root / 'run'
        directory = run_path / 'evidence' / 'sample'
        directory.mkdir(parents=True)
        def write(path, value):
            path.write_bytes(json.dumps(value, sort_keys=True).encode())
            path.chmod(0o600)
            return hashlib.sha256(path.read_bytes()).hexdigest()
        manifest = {'canonical_path': str(run_path), 'run_id': '1'*32, 'mode': mode,
                    'binaries': {'node': {'sha256': '2'*64}},
                    'immutable_files_sha256': {f'wallet-configs/{role}{i:02}.json': '3'*64
                                              for role in ('s', 'r') for i in range(7)}}
        manifest_sha = write(run_path / 'manifest.json', manifest)
        census = {'run_id': manifest['run_id'], 'manifest_sha256': manifest_sha, 'processes': []}
        write(run_path / 'processes.json', census)
        run = types.SimpleNamespace(path=run_path, manifest=manifest, manifest_hash=manifest_sha,
                                    binary=lambda _: '/public-fixture/no-executable')
        value = {'schema': 'cec-w08-preparation-qualification-v1', 'run_directory': str(run_path),
                 'run_id': manifest['run_id'], 'manifest_sha256': manifest_sha, 'mode': mode, 'kind': kind,
                 'node_build': {'binary': {'sha256': '2'*64}},
                 'driver_build': {'binaries': {'driver': {'path': '/public-fixture/driver', 'sha256': '4'*64}}},
                 'network_build': {'public_fixture_only': True}, 'references': {}}
        for name in ('node_build', 'driver_build', 'network_build'):
            path = support / 'evidence' / (name + '.json')
            value['references'][name] = {'path': str(path), 'sha256': write(path, value[name])}
        order = []
        def address(lab, argv, stdout, stderr, timeout):
            order.append('wallet-stub')
            write(stdout, {'address': 'public-fixture-address'})
            return 0
        def new_directory(path):
            order.append('private-output')
            path.mkdir(mode=0o700)
        def write_new(path, raw):
            with path.open('xb') as stream: stream.write(raw)
            path.chmod(0o600)
        lab = types.SimpleNamespace(new_directory=new_directory, write_new=write_new,
                                    encoded=lambda value: json.dumps(value).encode())
        common = types.SimpleNamespace(command_record=address)
        with patch.object(B, 'SUPPORT', support), \
             patch.object(B, 'validate_driver_build', side_effect=lambda *_: order.append('driver-check')) as driver, \
             patch.object(B, 'validate_w08_node_build', side_effect=lambda *_: order.append('node-check')) as node, \
             patch.object(B, 'load_freezes', side_effect=lambda *_: order.append('freeze-check')) as freezes:
            yield types.SimpleNamespace(run=run, directory=directory, value=value, kind=kind,
                order=order, lab=lab, common=common, driver=driver, node=node, freezes=freezes,
                write=write, census=census)


class W08Qualification(unittest.TestCase):
    def prepare(self, f, value=None):
        return B.prepare(f.common, f.lab, f.run, f.directory, WORKLOAD, f.kind,
                         w08_qualification=f.value if value is None else value)

    def test_named_qualification_precedes_all_private_output_both_modes_and_kinds(self):
        for mode in ('cec', 'bft-control'):
            for kind in ('real_wallet', 'consensus_only'):
                with self.subTest(mode=mode, kind=kind), qualified_preparation_fixture(mode, kind) as f:
                    path, pins = self.prepare(f)
                    self.assertEqual(f.order[:4], ['driver-check', 'node-check', 'freeze-check', 'private-output'])
                    self.assertEqual(f.order.count('wallet-stub'), 7)
                    f.driver.assert_called_once_with(f.value['driver_build'])
                    f.node.assert_called_once_with(f.value['node_build'], f.value['driver_build'], f.value['network_build'])
                    args, checked_run, version = f.freezes.call_args.args
                    self.assertIs(checked_run, f.run)
                    self.assertEqual(version, 'cec-concurrent-load-plan-v4')
                    for side in ('driver', 'network'):
                        self.assertEqual(str(getattr(args, side + '_freeze')), f.value['references'][side + '_build']['path'])
                        self.assertEqual(getattr(args, side + '_freeze_sha256'), f.value['references'][side + '_build']['sha256'])
                    self.assertEqual(args.driver_sha256, f.value['driver_build']['binaries']['driver']['sha256'])
                    generated = B.read_json(path, private=True)
                    self.assertEqual(generated['schema'], 'cec-concurrent-load-plan-v4')
                    self.assertEqual(generated['kind'], kind)
                    reference = B.read_json(Path(generated['reference_plan_file']), private=True)
                    self.assertEqual(reference['schema'], 'cec-wallet-end-to-end-plan-v1')
                    self.assertEqual(len(reference['actions']), 7)
                    self.assertEqual(len({a[role + '_config'] for role in ('sender', 'recipient') for a in reference['actions']}), 14)
                    self.assertEqual(pins['wrapper_sha256'], B.sha(path))

    def test_foreign_run_mode_kind_image_or_descriptor_refuses_before_output(self):
        changes = [('run_directory', '/public/foreign-run'), ('run_id', '5'*32),
                   ('manifest_sha256', '6'*64), ('mode', 'bft-control'), ('kind', 'consensus_only'),
                   ('extra', True)]
        for field, replacement in changes:
            with self.subTest(field=field), qualified_preparation_fixture() as f:
                f.value[field] = replacement
                with self.assertRaises(B.Failure): self.prepare(f)
                self.assertFalse((f.directory / 'private').exists())
                self.assertNotIn('wallet-stub', f.order)
        for defect in ('descriptor-bytes', 'descriptor-value', 'manifest-bytes', 'processes', 'image'):
            with self.subTest(defect=defect), qualified_preparation_fixture() as f:
                if defect == 'descriptor-bytes':
                    f.write(Path(f.value['references']['node_build']['path']), {'changed': True})
                elif defect == 'descriptor-value': f.value['node_build']['extra'] = True
                elif defect == 'manifest-bytes': f.write(f.run.path / 'manifest.json', {'changed': True})
                elif defect == 'processes':
                    f.write(f.run.path / 'processes.json', {**f.census, 'processes': [{'public_fixture': True}]})
                else:
                    f.value['node_build']['binary']['sha256'] = '9'*64
                    ref = f.value['references']['node_build']
                    ref['sha256'] = f.write(Path(ref['path']), f.value['node_build'])
                with self.assertRaises(B.Failure): self.prepare(f)
                self.assertFalse((f.directory / 'private').exists())
                self.assertNotIn('wallet-stub', f.order)

    def test_each_existing_qualification_validator_failure_stops_before_output(self):
        for name in ('driver', 'node', 'freezes'):
            with self.subTest(validator=name), qualified_preparation_fixture() as f:
                getattr(f, name).side_effect = B.Failure('PUBLIC_QUALIFICATION_REFUSAL')
                with self.assertRaisesRegex(B.Failure, 'PUBLIC_QUALIFICATION_REFUSAL'): self.prepare(f)
                self.assertFalse((f.directory / 'private').exists())
                self.assertNotIn('wallet-stub', f.order)

    def test_late_descriptor_change_and_foreign_output_refuse_before_wallet(self):
        for defect in ('late-descriptor', 'foreign-output'):
            with self.subTest(defect=defect), qualified_preparation_fixture() as f:
                if defect == 'late-descriptor':
                    f.freezes.side_effect = lambda *_: f.write(Path(f.value['references']['network_build']['path']), {})
                else: f.directory = f.run.path.parent / 'support' / 'evidence'
                with self.assertRaises(B.Failure): self.prepare(f)
                self.assertFalse((f.directory / 'private').exists())
                self.assertNotIn('wallet-stub', f.order)

    def test_ordinary_workloads_reject_unexpected_w08_qualification(self):
        for which in ('W01', 'W05', 'W07'):
            with self.subTest(which=which), self.assertRaisesRegex(B.Failure, 'W08_UNEXPECTED_QUALIFICATION'):
                B.prepare(None, None, None, None, F.workload(which), 'real_wallet', w08_qualification=True)

    def test_actual_coordinator_call_supplies_exact_named_inputs_to_shared_preparer(self):
        tree = ast.parse((ROOT / 'scripts/ironwood-concurrent-namespace.py').read_text())
        execute = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == 'execute')
        calls = [n for n in ast.walk(execute) if isinstance(n, ast.Call)
                 and isinstance(n.func, ast.Attribute) and isinstance(n.func.value, ast.Name)
                 and n.func.value.id == 'B' and n.func.attr == 'prepare']
        self.assertEqual(len(calls), 1)
        expression = compile(ast.Expression(calls[0]), '<actual-coordinator-prepare-call>', 'eval')
        for mode in ('cec', 'bft-control'):
            for kind in ('real_wallet', 'consensus_only'):
                with self.subTest(mode=mode, kind=kind), qualified_preparation_fixture(mode, kind) as f:
                    refs = f.value['references']
                    args = types.SimpleNamespace(driver_freeze=Path(refs['driver_build']['path']),
                        driver_freeze_sha256=refs['driver_build']['sha256'],
                        network_freeze=Path(refs['network_build']['path']),
                        network_freeze_sha256=refs['network_build']['sha256'])
                    path, _ = eval(expression, {'B': B, 'Preparation': lambda _: f.common, 'lab': f.lab,
                        'run': f.run, 'directory': f.directory, 'workload': WORKLOAD,
                        'value': {'kind': kind, 'w08_node_build': refs['node_build']},
                        'selected_w07': False, 'selected_w08': True, 'args': args,
                        **{key: f.value[key] for key in ('node_build', 'driver_build', 'network_build')}})
                    self.assertEqual(B.read_json(path, private=True)['kind'], kind)
                    self.assertEqual(f.order[:3], ['driver-check', 'node-check', 'freeze-check'])


if __name__ == '__main__':
    suite = unittest.TestSuite()
    suite.addTests(unittest.defaultTestLoader.loadTestsFromTestCase(W08Contract))
    suite.addTests(unittest.defaultTestLoader.loadTestsFromTestCase(W08Qualification))
    suite.addTests(unittest.defaultTestLoader.loadTestsFromTestCase(F.SelectedPreparation))
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    raise SystemExit(not result.wasSuccessful())
