#!/usr/bin/env python3
"""Policy propagation through maintained launchers, without compiling or signing."""
import importlib.util
import importlib.machinery
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'scripts'))
import cec_resource_policy as policy


def script(name):
    path = ROOT / 'scripts' / name
    loader = importlib.machinery.SourceFileLoader('policy_test_' + name.replace('.', '_'), str(path))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class PolicyLaunchers(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.config = self.root / 'policy.json'
        self.config.write_text(json.dumps(dict(policy.BUILTIN, max_cpu_threads=30,
            cargo_jobs=30, initializer_proof_threads=30, llwr_preparation_cpu_threads=30,
            test_workers=4, rayon_threads=4)))
        patch = mock.patch.object(policy, 'detect_cpu_limits', return_value={
            'available_cpu_threads':64,'affinity_count':64,'affinity':list(range(64)),
            'quota_cpu_threads':None,
            'cgroups':[dict(path='/synthetic',cpu_max=None,root_unconstrained=True)]})
        patch.start()
        self.addCleanup(patch.stop)
        self.selected = policy.load_policy(self.config)
        for patch in (mock.patch.object(policy, '_complete_root_cpus', return_value=list(range(64))),
                      mock.patch.object(policy, 'apply_cpu_envelope', side_effect=lambda envelope, snapshot:envelope)):
            patch.start()
            self.addCleanup(patch.stop)


    def test_adjustable_builds_use_policy_and_explicit_scenario_scope(self):
        self.assertEqual(policy.build_settings(self.selected), dict(cargo_jobs=30, rayon_threads=4))
        self.assertEqual(policy.build_settings(self.selected, 4), dict(cargo_jobs=4, rayon_threads=4))
        self.assertEqual(policy.build_settings(self.selected, 2), dict(cargo_jobs=2, rayon_threads=2))
        for bad in (True, 0, -1, '4'):
            with self.subTest(scope=bad), self.assertRaises(policy.ResourcePolicyError):
                policy.build_settings(self.selected, bad)

    def test_go_package_and_compiler_concurrency_share_the_cpu_ceiling(self):
        policy.require_fixed_budget(self.selected, go_package_jobs=4, go_cpu_threads=4)
        with self.assertRaisesRegex(policy.ResourcePolicyError, 'RESOURCE_FIXED_BUDGET'):
            policy.require_fixed_budget(self.selected, go_package_jobs=30, go_cpu_threads=30)
        with self.assertRaises(policy.ResourcePolicyError):
            policy.require_fixed_budget(self.selected, rayon_threads=5)

    def test_fuzz_replaces_stale_environment_with_policy_without_snapshot_reread(self):
        fuzz = script('cec-fuzz-suite.py')
        with mock.patch.dict(os.environ, {'CARGO_BUILD_JOBS':'999','RAYON_NUM_THREADS':'999'}), \
             mock.patch.object(fuzz, 'load_policy', side_effect=AssertionError('snapshot must not reroll')):
            env = fuzz.environment(self.selected)
        self.assertEqual((env['CARGO_BUILD_JOBS'], env['RAYON_NUM_THREADS']), ('4', '4'))
        self.assertEqual(fuzz.EVIDENCE, ROOT / '.local/fuzz-evidence')
        self.assertEqual(fuzz.MAIN_ROOT, policy._default_support().parent / 'cec')
        self.assertEqual(fuzz.CARGO_FUZZ_BIN, fuzz.MAIN_ROOT / '.local/tools/bin/cargo-fuzz')

    def test_fuzz_build_resolves_once_and_records_the_exact_snapshot(self):
        fuzz = script('cec-fuzz-suite.py')
        def run(command, log, env):
            self.assertEqual(env['CARGO_BUILD_JOBS'], '4')
            log.write_bytes(b'inert mocked compile output\n')
            return 0, 0.01
        with mock.patch.object(fuzz, 'EVIDENCE', self.root / 'evidence'), \
             mock.patch.object(fuzz, 'load_policy', return_value=self.selected) as load, \
             mock.patch.object(fuzz, 'wrapper', side_effect=lambda label, timeout, command:command), \
             mock.patch.object(fuzz, 'with_clang', side_effect=lambda command:command), \
             mock.patch.object(fuzz, 'run_logged', side_effect=run):
            self.assertEqual(fuzz.build(), 0)
        load.assert_called_once_with()
        self.assertEqual(json.loads((self.root / 'evidence/build-01.json').read_text())['resource_policy'], self.selected)

    def test_pinned_go_builders_refuse_before_tool_or_source_reads(self):
        for name, argv in (('abci-smoke-build.py', ['builder']),
                           ('abci-observer-build.py', ['builder']),
                           ('engine-guard-build.py', ['builder','--name','component-test'])):
            module = script(name)
            limited = dict(self.selected, effective_cpu_threads=3)
            with self.subTest(name=name), mock.patch.object(module, 'load_policy', return_value=limited) as load, \
                 mock.patch.object(module, 'sha', side_effect=AssertionError('no tools or artifacts')), \
                 mock.patch.object(sys, 'argv', argv):
                with self.assertRaisesRegex(policy.ResourcePolicyError, 'RESOURCE_FIXED_BUDGET'):
                    module.main()
                load.assert_called_once_with()

    def test_model_worker_command_and_manifest_follow_policy_and_lower_override(self):
        module = script('run-models.py')
        (self.root / 'model').mkdir()
        jar = self.root / 'model/tool.jar'
        jar.write_bytes(b'inert public fixture')
        (self.root / 'model/tool-lock.json').write_text(json.dumps(dict(
            tool_jar_path='model/tool.jar',sha256=module.sha(jar))))
        (self.root / 'model/CECExclusion.tla').write_text('public model fixture')
        (self.root / 'model/CECExclusion.cfg').write_text('public config fixture')
        for override, expected in (([], 4), (['--workers','1'], 1)):
            def spawn(command, **kwargs):
                self.assertIn('-XX:ActiveProcessorCount='+str(expected), command)
                self.assertEqual(command[command.index('-workers')+1], str(expected))
                kwargs['stdout'].write('Model checking completed. No error has been found.\n')
                return mock.Mock(pid=123, wait=mock.Mock(return_value=0))
            with mock.patch.object(module, 'ROOT', self.root), \
                 mock.patch.object(module, 'SUPPORT', self.root / 'evidence'), \
                 mock.patch.object(sys, 'argv', ['model','--resource-config',str(self.config),*override]), \
                 mock.patch.object(module.subprocess, 'run', return_value=subprocess.CompletedProcess([],0,stdout='',stderr='')), \
                 mock.patch.object(module.subprocess, 'Popen', side_effect=spawn), \
                 mock.patch('builtins.print'):
                self.assertEqual(module.main(), 0)
            manifests = [json.loads(path.read_text()) for path in (self.root / 'evidence').glob('*/run.json')]
            current = next(item for item in manifests if item['cpu_workers'] == expected)
            self.assertEqual(current['resource_policy']['config_sha256'], self.selected['config_sha256'])

    def test_model_explicit_workers_above_policy_refuse_before_execution(self):
        module = script('run-models.py')
        with mock.patch.object(sys, 'argv', ['model','--resource-config',str(self.config),'--workers','5']), \
             mock.patch.object(module.subprocess, 'Popen') as spawn:
            with self.assertRaisesRegex(policy.ResourcePolicyError, 'RESOURCE_THREAD_BUDGET'):
                module.main()
            spawn.assert_not_called()

    def test_model_suite_passes_its_predeclared_worker_width_to_each_child(self):
        module = script('run-model-suite.py')
        (self.root / 'model').mkdir(exist_ok=True)
        plan = dict(workers=2,suite_time_limit_seconds=60,per_run_time_limit_seconds=30,
                    cases=[dict(model='CECExclusion',config='CECExclusion.cfg')])
        (self.root / 'model/run-plan.json').write_text(json.dumps(plan))
        evidence = self.root / 'evidence'
        evidence.mkdir()
        def child(command, **kwargs):
            self.assertEqual(command[command.index('--workers')+1], '2')
            return subprocess.CompletedProcess(command,0,stdout='{"status":"PASS"}',stderr='')
        with mock.patch.object(module, 'ROOT', self.root), \
             mock.patch.object(module, 'EVIDENCE', evidence), \
             mock.patch.object(module.subprocess, 'run', side_effect=child) as run, \
             mock.patch('builtins.print'):
            self.assertEqual(module.main(), 0)
        run.assert_called_once()

    def test_formal_qualification_admits_policy_without_changing_fixed_scope(self):
        module = script('qualification/native-validation/build.py')
        swap = dict(process_count=1,vm_swap_kib_by_process=[0],total_vm_swap_kib=0,max_vm_swap_kib=0)
        def read(path, *args, **kwargs):
            return {'cgroup':'0::/synthetic','memory.max':str(16 * 1024**3)}.get(path.name, '0')
        with mock.patch.object(module, 'load_policy', return_value=self.selected) as load, \
             mock.patch.object(module.os, 'sched_getaffinity', return_value=set(range(4))), \
             mock.patch.object(module.Path, 'read_text', read), \
             mock.patch.object(module, 'cgroup_process_tree_swap', return_value=swap):
            first = module.guard({}, fresh_execution=True)
            second = module.guard({}, fresh_execution=True)
        load.assert_called_once_with(support=module.SUPPORT_ROOT)
        self.assertEqual(first, second)
        self.assertEqual(first['cpus'], list(range(4)))
        self.assertEqual(first['resource_policy'], self.selected)
        module.RESOURCE_POLICY = dict(self.selected, effective_cpu_threads=3)
        with self.assertRaisesRegex(policy.ResourcePolicyError, 'RESOURCE_FIXED_BUDGET'):
            module.guard({}, fresh_execution=True)

    def test_retained_qualification_guard_never_rereads_or_admits_current_policy(self):
        module = script('qualification/native-validation/build.py')
        module.RESOURCE_POLICY = dict(self.selected, effective_cpu_threads=1)
        def read(path, *args, **kwargs):
            return {'cgroup':'0::/synthetic','memory.max':str(16 * 1024**3)}.get(path.name, '0')
        with mock.patch.object(module, 'load_policy', side_effect=AssertionError('retained evidence')), \
             mock.patch.object(module.os, 'sched_getaffinity', return_value=set(range(4))), \
             mock.patch.object(module.Path, 'read_text', read), \
             mock.patch.object(module, 'cgroup_process_tree_swap', return_value={}):
            result = module.guard({})
        self.assertNotIn('resource_policy', result)

    def test_fresh_scanner_build_admits_before_creating_output_or_launching_work(self):
        module = script('qualification/native-validation/export.py')
        build = script('qualification/native-validation/build.py')
        limited = dict(self.selected, effective_cpu_threads=3)
        args = mock.Mock(route='public-route',route_sha256='a'*64,support=self.root,
                         attempt='test',timeout=60,label='public-scanner')
        with mock.patch.object(module, 'route_context', return_value=(build, {}, {}, {})), \
             mock.patch.object(build, 'load_policy', return_value=limited) as load, \
             mock.patch.object(module, 'create_private_directory') as create, \
             mock.patch.object(module, 'run_bounded') as run:
            with self.assertRaisesRegex(policy.ResourcePolicyError, 'RESOURCE_FIXED_BUDGET'):
                module.scanner_build(args)
        load.assert_called_once_with(support=self.root)
        create.assert_not_called()
        run.assert_not_called()

    def test_fresh_lab_initialization_refuses_initializer_width_before_run_creation(self):
        with mock.patch.dict(os.environ, {'CEC_LAB_REPOSITORY':str(ROOT)}):
            module = script('cec-lab')
        patch = mock.patch.object(module, 'apply_cpu_envelope', side_effect=lambda envelope, snapshot:envelope)
        patch.start()
        self.addCleanup(patch.stop)
        input_path = self.root / 'input.json'
        input_path.write_text(json.dumps(dict(local=dict(initializer_proof_threads=32))))
        args = mock.Mock(input=input_path,generator='/public/generator',artifact_build=None,
                         artifact_store=self.root / 'artifact-store',resource_config=None)
        with mock.patch.object(module, 'reference_guard_candidate', return_value=(None, {})), \
             mock.patch.object(module, 'reference_profile_identity', return_value=({}, {}, b'')), \
             mock.patch.object(policy, 'load_policy', return_value=self.selected) as load, \
             mock.patch.object(module, 'new_directory') as create, \
             mock.patch.object(module, 'command') as command:
            with self.assertRaisesRegex(policy.ResourcePolicyError, 'RESOURCE_THREAD_BUDGET'):
                module.initialize(args)
        load.assert_called_once_with(None)
        create.assert_not_called()
        command.assert_not_called()

    def test_lab_explicit_raised_policy_and_legacy_initializer_default_are_admitted(self):
        with mock.patch.dict(os.environ, {'CEC_LAB_REPOSITORY':str(ROOT)}):
            module = script('cec-lab')
        patch = mock.patch.object(module, 'apply_cpu_envelope', side_effect=lambda envelope, snapshot:envelope)
        patch.start()
        self.addCleanup(patch.stop)
        raised_path = self.root / 'raised-policy.json'
        configured = dict(self.selected['configured'])
        configured.update(max_cpu_threads=32,cargo_jobs=32,initializer_proof_threads=32)
        raised_path.write_text(json.dumps(configured))
        for local, selected_path in (({}, self.config), (dict(initializer_proof_threads=32), raised_path)):
            input_path = self.root / 'input.json'
            input_path.write_text(json.dumps(dict(local=local)))
            args = mock.Mock(input=input_path,generator='/public/generator',artifact_build=None,
                artifact_store=self.root / 'artifact-store',resource_config=selected_path,
                run_dir=self.root / 'outside-run')
            with mock.patch.object(module, 'reference_guard_candidate', return_value=(None, {})), \
                 mock.patch.object(module, 'reference_profile_identity', return_value=({}, {}, b'')), \
                 mock.patch.object(policy, 'load_policy', wraps=policy.load_policy) as load, \
                 mock.patch.object(module, 'new_directory') as create:
                with self.assertRaisesRegex(module.LabError, 'RUN_OUTSIDE_IGNORED_LOCAL_TREE'):
                    module.initialize(args)
            load.assert_called_once_with(selected_path)
            create.assert_not_called()
        self.assertEqual(module.SUPPORT, policy._default_support())


if __name__ == '__main__':
    unittest.main()
