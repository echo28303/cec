"""Exercise the actual namespace supervision call with public, inert inputs.

Workload validation and the coordinator call expression are real. The supervisor
is replaced by a signature-bound recorder; no native process or runtime is used.
This catches omitted version forwarding, including the supervisor's v1 default.
"""
import ast
import hashlib
import importlib.util
import inspect
import json
from pathlib import Path
from types import SimpleNamespace
import unittest

ROOT = Path(__file__).resolve().parents[3]


def load(name, relative):
    spec = importlib.util.spec_from_file_location(name, ROOT / relative)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


B = load('namespace_plan_supervisor', 'scripts/cec-bench-concurrent.py')
V = load('namespace_plan_sequential', 'scripts/cec-bench-sequential.py')
S = load('namespace_plan_runtime', 'scripts/ironwood-native-namespace-smoke.py')
PUBLIC_SOURCES = {name: hashlib.sha256((ROOT / 'scripts' / name).read_bytes()).hexdigest()
                  for name in S.RuntimeContract.CONCURRENT_SOURCES}


def actions(count):
    return [{'sample': 'warmup' if index == 0 else 'measured',
             'sender': f's{index:02}', 'recipient': f'r{index:02}',
             'amount': 40, 'depends_on': None} for index in range(count)]


class NamespacePlanVersion(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        source = ROOT / 'scripts/ironwood-concurrent-namespace.py'
        tree = ast.parse(source.read_text())
        execute = next(node for node in tree.body
                       if isinstance(node, ast.FunctionDef) and node.name == 'execute')
        calls = [node for node in ast.walk(execute) if isinstance(node, ast.Call)
                 and isinstance(node.func, ast.Attribute)
                 and isinstance(node.func.value, ast.Name)
                 and node.func.value.id == 'B' and node.func.attr == 'supervise']
        if len(calls) != 1:
            raise AssertionError('Expected exactly one namespace supervision boundary')
        cls.expression = compile(ast.Expression(calls[0]), str(source), 'eval')

    def capture(self, workload, *, sequential=False, selected_w07=False, selected_w06=False):
        if selected_w06:
            controller = load('namespace_w06_controller', 'crates/cec-lab/tests/a5_malformed_native.py')
            controller.workload(workload)
            controller.honest_workload(workload, 'consensus_only')
            schedule = {'schema': 'cec-concurrent-load-plan-v3'}
        else:
            schedule = V.validate_workload(workload) if sequential else B.validate_workload(workload)
        captured = []
        profile = 'w06-readiness' if selected_w06 else 'ordinary'
        contract = S.RuntimeContract('concurrent', extra_sources=PUBLIC_SOURCES,
            deadline_profile=profile, benchmark_sha256='0' * 64)

        def supervise(*args, **kwargs):
            bound = inspect.signature(B.supervise).bind(*args, **kwargs)
            bound.apply_defaults()
            captured.append(bound.arguments)
            return 0

        owner = SimpleNamespace(observe=object())
        hook, launch, w07, combined_hook = object(), object(), object(), object()
        client = SimpleNamespace(sample_request=object())
        context = {'B': SimpleNamespace(supervise=supervise), 'C': object(),
            'T': SimpleNamespace(LabFacade=lambda lab, client: (lab, client)),
            'lab': object(), 'client': client, 'owned': owner,
            'directory': Path('/public/inert-evidence'), 'executable': Path('/public/inert-driver'),
            'plan': Path('/public/inert-plan'), 'unit': 'cec-public-inert.service',
            'S': SimpleNamespace(CONTRACT=contract,
                PLAN={'resources': {'cgroup': '/public/inert-cgroup'}, 'routes': {}}),
            'value': {'cgroup_io_mode': 'unavailable'}, 'freezes': {},
            'generated_sha': '0' * 64, 'namespaces': {}, 'hook': hook,
            'launch': launch, 'work_deadline': 123, 'schedule': schedule,
            'sequential': sequential, 'selected_w07': selected_w07,
            'selected_w06': selected_w06, 'selected_w09': False, 'combined_hook': combined_hook}
        if selected_w07:
            context.update(w07=w07, selected_plan={'schema': schedule['schema']})
        self.assertEqual(eval(self.expression, context), 0)
        self.assertEqual(len(captured), 1)
        bound = captured[0]
        self.assertIs(bound['run'], owner)
        self.assertIs(bound['network_hook'], combined_hook if selected_w06 else hook)
        self.assertIs(bound['launch_context'], launch)
        self.assertIs(bound['storage_requester'], client.sample_request)
        self.assertIs(bound['child_observer'], owner.observe)
        self.assertIs(bound['w07_hook'], w07 if selected_w07 else None)
        self.assertEqual(bound['expected_service_seconds'], contract.service_seconds)
        self.assertEqual(bound['expected_service_seconds'], 600 if selected_w06 else 1250)
        return bound['plan_version']

    def test_original_concurrent_v1_remains_v1(self):
        workload = {'schema': 'cec-closed-loop-workload-v0', 'actions': actions(13)}
        self.assertEqual(self.capture(workload), 'cec-concurrent-load-plan-v1')

    def test_adjustable_concurrent_v2_is_forwarded(self):
        workload = {'schema': 'cec-concurrent-workload-v1', 'actions': actions(7),
                    'schedule': {'arrival_interval_ms': 5000, 'drain_seconds': 120}}
        self.assertEqual(self.capture(workload), 'cec-concurrent-load-plan-v2')

    def test_w05_v3_selects_current_resource_observations(self):
        workload = {'schema': 'cec-sustained-admission-workload-v1', 'actions': actions(61),
                    'layout': 'unique_senders_shared_measured_recipient-v1',
                    'schedule': {'arrival_interval_ms': 500, 'offered_interval_ms': 30000,
                                 'drain_seconds': 120}}
        for action in workload['actions'][1:]:
            action['recipient'] = 'r-measured'
        self.assertEqual(self.capture(workload), 'cec-concurrent-load-plan-v3')

    def test_w07_v3_preserves_its_selected_hook(self):
        workload = {'schema': 'cec-w07-workload-v1', 'actions': actions(7),
                    'schedule': {'arrival_interval_ms': 5000, 'offered_interval_ms': 30000,
                                 'drain_seconds': 120}}
        self.assertEqual(self.capture(workload, selected_w07=True), 'cec-concurrent-load-plan-v3')

    def test_w06_v3_forwards_actual_readiness_workload_and_composed_hook(self):
        builder = load('namespace_w06_builder', 'scripts/cec-a5-w06-malformed-inputs.py')
        self.assertEqual(self.capture(builder.workload('readiness'), selected_w06=True),
                         'cec-concurrent-load-plan-v3')

    def test_w08_v4_is_forwarded_without_w07_context(self):
        workload = json.loads((ROOT / 'crates/cec-lab/tests/w08_workload.json').read_text())
        self.assertEqual(self.capture(workload), 'cec-concurrent-load-plan-v4')

    def test_sequential_plan_versions_keep_existing_resource_contract(self):
        for schema in ('cec-closed-loop-workload-v0', 'cec-closed-loop-workload-v1'):
            with self.subTest(schema=schema):
                workload = {'schema': schema, 'actions': actions(7)}
                if schema.endswith('v1'):
                    workload['drain_seconds'] = 120
                self.assertEqual(self.capture(workload, sequential=True), 'cec-concurrent-load-plan-v1')


if __name__ == '__main__':
    unittest.main(verbosity=2)
