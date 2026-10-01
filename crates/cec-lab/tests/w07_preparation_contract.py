"""Public execute-path preparation fixtures; no native process, key or image use.

Reuse the established structural filesystem fixture and its disclosed fake
runtime/image qualification. Workload validation, benchmark envelope validation,
source/input/manifest joins, placement, hashes and generated argv are real.
The native coordinator is never run: only its pure selection guard is extracted
from its actual execute AST, alongside its directly called benchmark parser.
"""
import ast
import copy
from contextlib import contextmanager
import importlib.util
from pathlib import Path
import re
import tempfile
import types
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]


def load(name, relative):
    spec = importlib.util.spec_from_file_location(name, ROOT / relative)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


F = load('w07_preparation_base', 'crates/cec-lab/tests/namespace_benchmark_prepare.py')
P = F.P
B = load('w07_preparation_workload', 'scripts/cec-bench-concurrent.py')
V = load('w07_preparation_sequential', 'scripts/cec-bench-sequential.py')
K = load('w07_preparation_coordinator', 'scripts/ironwood-concurrent-namespace.py')


def actual_selection_guard():
    tree = ast.parse((ROOT / 'scripts/ironwood-concurrent-namespace.py').read_text())
    execute = next(node for node in tree.body
                   if isinstance(node, ast.FunctionDef) and node.name == 'execute')
    selected = next(node for node in execute.body if isinstance(node, ast.Assign)
                    and any(isinstance(target, ast.Name) and target.id == 'selected_w07'
                            for target in node.targets))
    guard = next(node for node in ast.walk(execute) if isinstance(node, ast.Expr)
                 and isinstance(node.value, ast.Call)
                 and any(isinstance(arg, ast.Constant)
                         and arg.value == 'W07_EXPLICIT_WORKLOAD_SELECTION'
                         for arg in node.value.args))
    # Copy just the unchanged pure selection assignment and require expression.
    function = ast.parse('def check(value, workload):\n    pass\n').body[0]
    function.body = [copy.deepcopy(selected), copy.deepcopy(guard)]
    context = {'require': K.require, 'W07_SCHEMA': K.W07_SCHEMA}
    exec(compile(ast.fix_missing_locations(ast.Module(body=[function], type_ignores=[])),
                 '<actual-coordinator-selection-guard>', 'exec'), context)
    return context['check']


SELECT = actual_selection_guard()


def workload(which):
    count = 61 if which == 'W05' else 7
    actions = [{'sample': 'warmup' if i == 0 else 'measured',
                'sender': f's{i:02}',
                'recipient': 'r-measured' if which == 'W05' and i else f'r{i:02}',
                'amount': 40, 'depends_on': None} for i in range(count)]
    value = {'schema': 'cec-concurrent-workload-v1', 'actions': actions,
             'schedule': {'arrival_interval_ms': 5000, 'drain_seconds': 120}}
    if which == 'W07':
        value['schema'] = 'cec-w07-workload-v1'
        value['schedule']['offered_interval_ms'] = 30000
    elif which == 'W05':
        value.update(schema='cec-sustained-admission-workload-v1',
                     layout='unique_senders_shared_measured_recipient-v1')
        value['schedule'].update(arrival_interval_ms=500, offered_interval_ms=30000)
    return value


class SelectedPreparation(unittest.TestCase):
    @contextmanager
    def fixture(self, which='W07', kind='real_wallet', mode='cec', execution='concurrent'):
        with tempfile.TemporaryDirectory(prefix='cec-public-w07-preparation-') as tmp:
            root, support = Path(tmp) / 'repo', Path(tmp) / 'public-support'
            with patch.object(P, 'ROOT', root), patch.object(P, 'SUPPORT', support), \
                    patch.object(P,'CANONICAL_ARTIFACT_STORE',root/'.local/artifact-store'):
                p, job, runtime, contract, tools, calls = F.StructuralComposition().fixture(root, execution, kind)

                def reference(name, value):
                    path = Path(p['references'][name]['path'])
                    path.write_bytes(P.encoded(value))
                    p['references'][name]['sha256'] = P.sha(path.read_bytes())

                value = workload(which)
                reference('workload', value)
                p['mode'] = mode
                initializer = P.parsed(Path(p['references']['initializer_plan']['path']).read_bytes())
                initializer['mode'] = mode
                reference('initializer_plan', initializer)
                run = Path(p['run'])
                request = run / 'generation-request.json'
                request.write_bytes(P.encoded({'plan': initializer}))
                manifest_path = run / 'manifest.json'
                manifest = P.parsed(manifest_path.read_bytes())
                manifest['mode'] = mode
                manifest['immutable_files_sha256']['generation-request.json'] = P.sha(request.read_bytes())
                manifest_path.write_bytes(P.encoded(manifest))
                p['manifest_sha256'] = P.sha(manifest_path.read_bytes())
                (run / 'processes.json').write_bytes(P.encoded({
                    'run_id': p['run_id'], 'manifest_sha256': p['manifest_sha256'], 'processes': []}))
                job.write_bytes(P.encoded(p))
                runtime.B.validate_workload = B.validate_workload
                runtime.V.validate_workload = V.validate_workload
                runtime.W07_SCHEMA = K.W07_SCHEMA
                observed = []
                parser_context = types.SimpleNamespace(
                    parsed=lambda raw, maximum: P.parsed(raw), REPO=root,
                    hexdigest=lambda v: isinstance(v, str) and re.fullmatch('[a-f0-9]{64}', v),
                    integer=lambda v, low, high: type(v) is int and low <= v <= high)

                def benchmark(raw, plan):
                    parsed = K.benchmark(raw, plan)
                    observed.append(parsed)
                    return parsed

                runtime.benchmark = benchmark
                # This public structural fixture executes no native images.
                # The production guard and receipt-refusal tests stay intact;
                # ordinary fixture execution does not require a host cgroup.
                with patch.object(P, 'zero_swap'), \
                     patch.object(P, 'load_runtime', return_value=(runtime, contract)), \
                     patch.object(P, 'TOOLS', tools), patch.object(K, 'S', parser_context), \
                     patch.object(K, 'B', types.SimpleNamespace(GNU_TIME_SHA=tools['time'][1])):
                    yield types.SimpleNamespace(p=p, job=job, workload=value, reference=reference,
                                                observed=observed, calls=calls)

    def execute(self, fixture):
        fixture.job.write_bytes(P.encoded(fixture.p))
        result = P.execute(fixture.job, P.sha(fixture.job.read_bytes()))
        self.assertEqual(result['status'], 'PREPARED_NATIVE_NOT_RUN')
        prepared = P.parsed(Path(fixture.p['prepared_output']).read_bytes())
        raw = Path(prepared['benchmark']).read_bytes()
        self.assertEqual(P.sha(raw), prepared['benchmark_sha256'])
        argv = prepared['argv']
        self.assertEqual(argv[argv.index('--benchmark') + 1], prepared['benchmark'])
        self.assertEqual(argv[argv.index('--benchmark-sha256') + 1], prepared['benchmark_sha256'])
        self.assertEqual(prepared['kind'], fixture.p['kind'])
        self.assertEqual(prepared['mode'], fixture.p['mode'])
        value = P.parsed(raw)
        self.assertEqual(fixture.observed, [value])
        return value

    def test_w07_execute_emits_selected_contract_both_modes_and_kinds(self):
        for mode in ('cec', 'bft-control'):
            for kind in ('real_wallet', 'consensus_only'):
                with self.subTest(mode=mode, kind=kind), self.fixture(kind=kind, mode=mode) as f:
                    value = self.execute(f)
                    self.assertEqual(value['schema'], K.W07_SCHEMA)
                    self.assertEqual(value['workload_id'], 'W07')
                    SELECT(value, f.workload)

    def test_ordinary_w01_w05_keep_original_envelope(self):
        for which in ('W01', 'W05'):
            for kind in ('real_wallet', 'consensus_only'):
                with self.subTest(workload=which, kind=kind), self.fixture(which, kind) as f:
                    value = self.execute(f)
                    self.assertEqual(value['schema'], 'cec-ironwood-namespace-benchmark-v1')
                    self.assertNotIn('workload_id', value)
                    SELECT(value, f.workload)

    def test_actual_coordinator_selection_refuses_mismatched_envelope(self):
        for which in ('W01', 'W07'):
            with self.subTest(workload=which), self.fixture(which) as f:
                value = self.execute(f)
                if which == 'W07':
                    value['schema'] = 'cec-ironwood-namespace-benchmark-v1'
                    value.pop('workload_id', None)
                else:
                    value.update(schema=K.W07_SCHEMA, workload_id='W07')
                with self.assertRaisesRegex(K.Refused, 'W07_EXPLICIT_WORKLOAD_SELECTION'):
                    SELECT(value, f.workload)

    def test_w07_shape_identity_and_execution_refusals_do_not_publish(self):
        for defect in ('workload-shape', 'workload-pin', 'source-pin', 'manifest-pin', 'sequential'):
            with self.subTest(defect=defect), self.fixture(
                    execution='sequential' if defect == 'sequential' else 'concurrent') as f:
                if defect == 'workload-shape':
                    f.workload['schedule']['offered_interval_ms'] = 30001
                    f.reference('workload', f.workload)
                elif defect == 'workload-pin':
                    f.p['references']['workload']['sha256'] = '0' * 64
                elif defect == 'source-pin':
                    f.p['self_sha256'] = '0' * 64
                elif defect == 'manifest-pin':
                    f.p['manifest_sha256'] = '0' * 64
                f.job.write_bytes(P.encoded(f.p))
                with self.assertRaises((P.Refused, B.Failure, V.Failure)):
                    P.execute(f.job, P.sha(f.job.read_bytes()))
                self.assertFalse(Path(f.p['prepared_output']).exists())
                self.assertFalse(Path(f.p['destination']).exists())


if __name__ == '__main__':
    unittest.main()
