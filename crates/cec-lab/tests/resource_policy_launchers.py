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
             mock.patch.object(module, 'reference_profile_identity', return_value=({}, {"binary_sha256":"00"*32}, b'')), \
             mock.patch.object(module, 'validated_local_plan', return_value=(dict(local=dict(initializer_proof_threads=32)),{})), \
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
                 mock.patch.object(module, 'reference_profile_identity', return_value=({}, {"binary_sha256":"00"*32}, b'')), \
                 mock.patch.object(module, 'validated_local_plan', return_value=(dict(local=local),{})), \
                 mock.patch.object(policy, 'load_policy', wraps=policy.load_policy) as load, \
                 mock.patch.object(module, 'new_directory') as create:
                with self.assertRaisesRegex(module.LabError, 'RUN_OUTSIDE_IGNORED_LOCAL_TREE'):
                    module.initialize(args)
            load.assert_called_once_with(selected_path)
            create.assert_not_called()
        self.assertEqual(module.SUPPORT, policy._default_support())

if __name__ == '__main__':
    unittest.main()
