#!/usr/bin/env python3
"""Cheap authenticated deadline/property joins; no native process or service."""
import ast
import copy
import importlib.util
import os
from pathlib import Path
import tempfile
import types
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]

def module(name, relative):
    spec = importlib.util.spec_from_file_location(name, ROOT / relative)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value

K = module('deadline_coordinator', 'scripts/ironwood-concurrent-namespace.py')
P = module('deadline_preparer', 'scripts/cec-namespace-benchmark-prepare.py')
F = module('deadline_resources', 'crates/cec-lab/tests/concurrent_supervisor.py')
Smoke = module('deadline_smoke_fixture', 'scripts/test_ironwood_native_namespace_smoke.py')
with patch.dict(os.environ):
    BASE = K.bootstrap()
S = K.S

class Properties(F.Fixtures):
    # Reuse only the real synthetic kernel/service fixture, not unrelated tests.
    def test_selected_properties_and_both_nested_resource_samples(self):
        unit, _, _, _, args = self.kernel()
        source = ast.parse((ROOT / 'scripts/cec-bench-concurrent.py').read_text())
        supervise = next(node for node in source.body if isinstance(node, ast.FunctionDef) and node.name == 'supervise')
        calls = [node for node in ast.walk(supervise) if isinstance(node, ast.Call)
                 and isinstance(node.func, ast.Name) and node.func.id == 'resource_contract']
        self.assertEqual(len(calls), 2)
        for seconds in (600, 900, 1250):
            selected = copy.deepcopy(args)
            selected['properties']['RuntimeMaxUSec'] = str(seconds) + 's'
            for call in calls:
                expression = compile(ast.Expression(call), '<actual-supervisor-resource-sample>', 'eval')
                def contract(*a, **kw):
                    self.assertEqual(kw['expected_service_seconds'], seconds)
                    return F.load.resource_contract(*a, **selected, **kw)
                actual = eval(expression, {'resource_contract': contract, 'unit': unit,
                    'io_mode':'required', 'expected_service_seconds':seconds})
                self.assertEqual(actual['unit'], unit)
            wrong = copy.deepcopy(selected)
            wrong['properties']['RuntimeMaxUSec'] = '1250s' if seconds != 1250 else '900s'
            self.expect('SERVICE_RESOURCE_SETTINGS', F.load.resource_contract, unit,
                        **wrong, expected_service_seconds=seconds)
            for field, replacement in [('MemorySwapMax','1'), ('TasksMax','255'),
                ('TimeoutStopUSec','44s'), ('CPUQuotaPerSecUSec','11s'),
                ('MainPID','778'), ('InvocationID','b'*32), ('SendSIGKILL','no')]:
                changed = copy.deepcopy(selected)
                changed['properties'][field] = replacement
                with self.assertRaises(F.load.Failure):
                    F.load.resource_contract(unit, **changed, expected_service_seconds=seconds)
        for unsupported in (True, False, 0, 601, 901, '600', None):
            self.expect('SERVICE_DURATION_PROFILE', F.load.resource_contract, unit,
                        **args, expected_service_seconds=unsupported)

# Prevent unittest from automatically loading inherited unrelated cases.
class ResourceProfile(unittest.TestCase):
    def test_actual_property_and_nested_sample_boundaries(self):
        fixture = Properties('test_selected_properties_and_both_nested_resource_samples')
        result = unittest.TestResult()
        fixture.run(result)
        self.assertEqual(result.errors + result.failures, [])

class DeadlineProfile(unittest.TestCase):
    def setUp(self):
        previous = os.umask(0o077)
        self.addCleanup(os.umask, previous)
        self.temp = tempfile.TemporaryDirectory(prefix='deadline-public-', dir=ROOT / '.local')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def test_actual_adapter_pin_closure_and_stale_coordinator_refusal(self):
        adapter = module('deadline_actual_n02_adapter',
                         'crates/cec-lab/tests/ironwood_n02_positive_adapter.py')
        self.assertEqual(len(adapter.PINS), 9)
        for relative in adapter.PINS:
            selected = types.SimpleNamespace(__file__=str(ROOT / relative))
            with self.subTest(source=relative):
                self.assertIs(adapter.module_pin(selected, relative), selected)
        coordinator = 'scripts/ironwood-concurrent-namespace.py'
        selected = types.SimpleNamespace(__file__=str(ROOT / coordinator))
        with patch.dict(adapter.PINS, {coordinator: '0' * 64}):
            with self.assertRaisesRegex(adapter.Failure, '^POSITIVE_MODULE_PIN$'):
                adapter.module_pin(selected, coordinator)

    def test_exact_preparer_coordinator_mapping_and_reject_unknown_purpose(self):
        cases = [(P.POSITIVE_PLAN_SCHEMA,None,POSITIVE:=K.POSITIVE_SCHEMA,'n02-positive',900,720),
                 (P.W09_PLAN_SCHEMA,None,K.W09_SCHEMA,'w09',900,720),
                 (P.A5_MEASURED_PLAN_SCHEMA,'W09',K.W09_SCHEMA,'w09',900,720),
                 (P.W06_PLAN_SCHEMA,None,K.W06_SCHEMA,'w06-readiness',600,420),
                 (P.A5_MEASURED_PLAN_SCHEMA,'W06',K.W06_SCHEMA,'w06-measured',1250,1000),
                 (P.RECOVERY_PLAN_SCHEMA,None,K.RECOVERY_SCHEMA,'recovery',600,420),
                 (P.READINESS_PLAN_SCHEMA,None,'cec-ironwood-namespace-benchmark-v1','ordinary',1250,1000)]
        for schema, case, bench_schema, profile, service, work in cases:
            prep = {'schema':schema, 'case':case, 'execution':P.POSITIVE_EXECUTION if schema == P.POSITIVE_PLAN_SCHEMA else 'concurrent'}
            bench = {'schema':bench_schema}
            if bench_schema in (K.W06_SCHEMA,K.W09_SCHEMA):
                bench['workload_id'] = 'W06' if bench_schema == K.W06_SCHEMA else 'W09'
            if bench_schema in (K.W06_SCHEMA,K.W09_SCHEMA):
                measured = schema == P.A5_MEASURED_PLAN_SCHEMA
                if bench_schema == K.W06_SCHEMA:
                    pair = ('cec-a5-w06-measured-workload-v1','FUTURE_MEASURED_POPULATION_NOT_AUTHORIZED_IN_THIS_GOAL') if measured else ('cec-a5-w06-readiness-workload-v2','READINESS_EXCLUDED_FROM_PERFORMANCE_POPULATION')
                else:
                    pair = ('cec-a5-w09-measured-workload-v1','A5_MEASURED_POPULATION') if measured else ('cec-a5-w09-readiness-workload-v1','READINESS_EXCLUDED_FROM_PERFORMANCE_POPULATION')
                path = self.root / 'public-workload.json'
                raw = S.encoded(dict(zip(('schema','purpose'),pair)))
                path.write_bytes(raw)
                bench.update(workload=str(path),workload_sha256=S.sha(raw))
                if measured:
                    bench.update(purpose='A5_MEASURED_POPULATION',performance_population=True)
            if bench_schema == K.RECOVERY_SCHEMA:
                bench['workload_id'] = 'NET_TESTS_RECOVERY'
                bench['a4_recovery'] = {'schema':'cec-a4-successor-recovery-native-v1'}
            contract = K.deadline_contract(BASE,bench,'ab'*32,positive=bench_schema == POSITIVE)
            self.assertEqual((P.runtime_deadline_profile(prep),P.runtime_max_seconds(prep)),(profile,service))
            self.assertEqual((contract.deadline_profile,contract.service_seconds,contract.work_seconds),(profile,service,work))
            self.assertGreaterEqual(service-work-S.STOP_SECONDS,135)
            if bench_schema in (K.W06_SCHEMA,K.W09_SCHEMA):
                path.write_bytes(S.encoded({'schema':pair[0],'purpose':'unsupported'}))
                changed = {**bench,'workload_sha256':S.sha(path.read_bytes())}
                with self.assertRaisesRegex(K.Refused,'DEADLINE_PROFILE_WORKLOAD_PURPOSE'):
                    K.deadline_contract(BASE,changed,'ab'*32)
        with self.assertRaisesRegex(P.Refused,'DEADLINE_PROFILE_SCOPE'):
            P.runtime_max_seconds({'schema':'unknown'})
        with self.assertRaisesRegex(S.Failure,'RUNTIME_DEADLINE_PROFILE'):
            S.RuntimeContract('concurrent',extra_sources=dict(BASE.extra_sources),deadline_profile='custom',benchmark_sha256='ab'*32)

    def test_complete_fixed_benchmark_shapes_and_retained_child_profile_join(self):
        plan = {'input':{'run_id':'1'*32,'manifest_sha256':'2'*64,'mode':'cec'}}
        base = {'schema':'cec-ironwood-namespace-benchmark-v1','name':'public-case','kind':'real_wallet',
                'run_id':'1'*32,'manifest_sha256':'2'*64,'cgroup_io_mode':'unavailable',
                'time_image':{'path':str(ROOT/'.local/public-time'),'sha256':K.B.GNU_TIME_SHA,'bytes':10}}
        for name in ('workload','driver','driver_freeze','network_freeze'):
            base[name],base[name+'_sha256'] = str(self.root/name),'2'*64
        for schema, case in ((K.W06_SCHEMA,'W06'),(K.W09_SCHEMA,'W09'),(K.RECOVERY_SCHEMA,'NET_TESTS_RECOVERY')):
            value = {**base,'schema':schema,'workload_id':case}
            if schema == K.RECOVERY_SCHEMA:
                value['a4_recovery'] = {'schema':'cec-a4-successor-recovery-native-v1'}
            else:
                value['w06_authority' if schema == K.W06_SCHEMA else 'w09_authority'] = {'path':str(self.root/'authority'),'sha256':'2'*64}
                workload = {'schema':'cec-a5-w06-readiness-workload-v2' if schema == K.W06_SCHEMA else 'cec-a5-w09-readiness-workload-v1',
                            'purpose':'READINESS_EXCLUDED_FROM_PERFORMANCE_POPULATION'}
                raw_workload = S.encoded(workload)
                Path(value['workload']).write_bytes(raw_workload)
                value['workload_sha256'] = S.sha(raw_workload)
            if schema in (K.W06_SCHEMA, K.W09_SCHEMA):
                measured = {**value, 'source_commit':'3'*40, 'purpose':'A5_MEASURED_POPULATION',
                    'performance_population':True,
                    'measured_preparation_plan':{'path':str(self.root/'measured-plan'),'sha256':'2'*64}}
                self.assertEqual(K.benchmark(S.encoded(measured),plan), measured)
                for field, wrong in (('workload_id','unsupported'), ('purpose','unsupported'),
                                     ('performance_population',1), ('source_commit','3'*39)):
                    with self.assertRaises(K.Refused):
                        K.benchmark(S.encoded({**measured,field:wrong}),plan)
            raw = S.encoded(value)
            accepted = K.benchmark(raw,plan)
            contract = K.deadline_contract(BASE,accepted,S.sha(raw))
            retained = {**plan,'benchmark_sha256':S.sha(raw)}
            raw_plan = S.encoded(retained)
            (self.root/'runtime-plan.json').write_bytes(raw_plan)
            (self.root/'benchmark-input.json').write_bytes(raw)
            child = K.retained_deadline_contract(self.root,S.sha(raw_plan),BASE)
            self.assertEqual((child.deadline_profile,child.work_seconds,child.service_seconds),
                             (contract.deadline_profile,contract.work_seconds,contract.service_seconds))
            for changed in ({**value,'workload_id':'unsupported'}, {**value,'schema':'unknown'}, {**value,'purpose':'unsupported'}):
                with self.assertRaises(K.Refused):
                    K.benchmark(S.encoded(changed),plan)
            (self.root/'benchmark-input.json').write_bytes(raw+b' ')
            with self.assertRaisesRegex(K.Refused,'RETAINED_BENCHMARK_PIN'):
                K.retained_deadline_contract(self.root,S.sha(raw_plan),BASE)

    def test_retained_runtime_rejects_legacy_deadlines_and_rehashed_mutations(self):
        for profile in ('n02-positive','w09','recovery','w06-readiness','w06-measured'):
            contract = S.RuntimeContract('concurrent',extra_sources=dict(BASE.extra_sources),deadline_profile=profile,benchmark_sha256=S.sha(b'{}'))
            run = self.root / profile / '.local/runs/public'
            directory = run / 'evidence' / contract.directory_name
            (directory / 'source').mkdir(mode=0o700,parents=True)
            value,*_,routes = Smoke.fixtures()
            value.update(schema=contract.input_schema,run=str(run))
            value['source_sha256'] = {**S.PINS,**dict(BASE.extra_sources),S.SELF.name:S.sha(S.SELF.read_bytes())}
            for name in value['source_sha256']:
                (directory/'source'/name).write_bytes((ROOT/'scripts'/name).read_bytes())
            raw_input = S.encoded(value)
            (directory/'input.json').write_bytes(raw_input)
            (directory/'benchmark-input.json').write_bytes(b'{}')
            origin = S.now_ns()
            plan = {'schema':contract.schema,'directory':str(directory),'input':value,'input_sha256':S.sha(raw_input),
                    'routes':routes,'uid':os.getuid(),'gid':os.getgid(),'clock':S.clock(),'host_namespaces':{},'resources':{},
                    'origin_ns':origin,'work_deadline_ns':origin+contract.work_seconds*10**9,
                    'stop_deadline_ns':origin+(contract.work_seconds+45)*10**9,'scope':contract.scope,'host_ram_before':{},
                    'benchmark_sha256':contract.benchmark_sha256}
            with patch.object(S,'REPO',run.parents[2]), patch.object(S,'SELF',directory/'source'/S.SELF.name):
                for work, stop, accepted in [(contract.work_seconds,contract.work_seconds+45,True),(1000,1045,contract.work_seconds==1000),(contract.work_seconds,contract.work_seconds+44,False)]:
                    changed = {**plan,'work_deadline_ns':origin+work*10**9,'stop_deadline_ns':origin+stop*10**9}
                    raw = S.encoded(changed)
                    (directory/'runtime-plan.json').write_bytes(raw)
                    if accepted:
                        actual = S.read_runtime_plan(directory,S.sha(raw),contract=contract)
                        self.assertEqual(actual['work_deadline_ns'],changed['work_deadline_ns'])
                    else:
                        with self.assertRaisesRegex(S.Failure,'RUNTIME_CLOCK'):
                            S.read_runtime_plan(directory,S.sha(raw),contract=contract)

if __name__ == '__main__':
    # Only the focused classes; imported fixture suites are intentionally excluded.
    suite = unittest.TestSuite(unittest.defaultTestLoader.loadTestsFromTestCase(cls) for cls in (ResourceProfile,DeadlineProfile))
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    raise SystemExit(not result.wasSuccessful())
