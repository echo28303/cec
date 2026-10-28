#!/usr/bin/env python3
"""Prospective aggregate CPU inheritance; never launch CEC native processes."""
import copy
import contextlib
import importlib.machinery
import importlib.util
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

REAL_COMPLETE_ROOT_CPUS = policy._complete_root_cpus


def load_script(name):
    loader = importlib.machinery.SourceFileLoader('envelope_' + name.replace('.', '_'), str(ROOT / 'scripts' / name))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class CpuEnvelope(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / 'policy.json'
        self.path.write_text(json.dumps(dict(policy.BUILTIN, max_cpu_threads=30,
            cargo_jobs=30, initializer_proof_threads=30, llwr_preparation_cpu_threads=30,
            test_workers=4, rayon_threads=4)))
        cpu = dict(available_cpu_threads=32, affinity_count=32, affinity=list(range(32)),
            quota_cpu_threads=None, cgroups=[dict(path='/synthetic',cpu_max=None,root_unconstrained=True)])
        with mock.patch.object(policy, 'detect_cpu_limits', return_value=cpu):
            self.snapshot = policy.load_policy(self.path)
        patch = mock.patch.object(policy, '_complete_root_cpus', return_value=list(range(32)))
        patch.start()
        self.addCleanup(patch.stop)
        self.envelope = policy.cpu_envelope(self.snapshot)

    def apply_mocks(self, current=None, threads=(123,), children=''):
        current = list(range(32)) if current is None else current
        masks = {0:set(current), **{tid:set(current) for tid in threads}}
        def get(pid):
            return masks[pid]
        def set_(pid, cpus):
            masks[0] = set(cpus)
            masks[threads[0]] = set(cpus)
        patches = [mock.patch.object(policy.os, 'sched_getaffinity', side_effect=get),
                   mock.patch.object(policy.os, 'sched_setaffinity', side_effect=set_),
                   mock.patch.object(policy.Path, 'iterdir', return_value=[Path('/proc/self/task') / str(t) for t in threads]),
                   mock.patch.object(policy.Path, 'read_text', return_value=children)]
        for patch in patches:
            patch.start()
            self.addCleanup(patch.stop)
        return patches[1], masks

    def test_selection_is_pure_and_leaves_actual_two_cpu_headroom(self):
        with mock.patch.object(policy.os, 'sched_setaffinity', side_effect=AssertionError('pure selection')):
            selected = policy.cpu_envelope(self.snapshot)
        self.assertEqual(selected['canonical_cpus'], list(range(30)))
        self.assertEqual(selected['selected_cpus'], list(range(30)))
        self.assertEqual(selected['host_headroom_logical_cpus'], 2)
        self.assertEqual(self.snapshot['cpu_detection']['affinity'], list(range(32)))

    def test_different_masks_share_one_pool_and_incompatible_width_refuses(self):
        snapshot = copy.deepcopy(self.snapshot)
        snapshot['cpu_detection'].update(affinity=list(range(4,32)),affinity_count=28,available_cpu_threads=28)
        snapshot['effective_cpu_threads'] = 28
        snapshot['ceilings'] = {key:min(value,28) for key,value in snapshot['configured'].items() if key in policy.THREAD_KEYS}
        with self.assertRaisesRegex(policy.ResourcePolicyError, 'MASK_INCOMPATIBLE'):
            policy.cpu_envelope(snapshot)
        snapshot['cpu_detection'].update(affinity=list(range(20,24)),affinity_count=4,available_cpu_threads=4)
        snapshot['effective_cpu_threads'] = 4
        snapshot['ceilings'] = {key:min(value,4) for key,value in snapshot['configured'].items() if key in policy.THREAD_KEYS}
        other = policy.cpu_envelope(snapshot)
        self.assertLessEqual(len(set(other['selected_cpus']) | set(self.envelope['selected_cpus'])),30)
        self.assertEqual(other['selected_cpus'], list(range(20,24)))

    def test_only_max_knob_increase_selects_full_pool_with_zero_headroom(self):
        changed = json.loads(self.path.read_text())
        changed['max_cpu_threads'] = 32
        self.path.write_text(json.dumps(changed))
        with mock.patch.object(policy, 'detect_cpu_limits', return_value=self.snapshot['cpu_detection']):
            fresh = policy.load_policy(self.path)
        raised = policy.cpu_envelope(fresh)
        self.assertEqual(raised['selected_cpus'],list(range(32)))
        self.assertEqual(raised['host_headroom_logical_cpus'],0)
        self.assertEqual(self.envelope['selected_cpus'],list(range(30)))

    def test_apply_preserves_snapshot_and_never_rereads_policy(self):
        before = copy.deepcopy(self.snapshot)
        self.apply_mocks()
        self.path.unlink()
        with mock.patch.object(policy, 'load_policy', side_effect=AssertionError('retained policy')):
            self.assertEqual(policy.apply_cpu_envelope(self.envelope,self.snapshot),self.envelope)
        self.assertEqual(self.snapshot,before)

    def test_late_thread_or_child_boundary_refuses_without_mutation(self):
        for threads,children,current in (((123,124),'',32),((123,),'456',32),((123,),'456',30)):
            with self.subTest(threads=threads,children=children), \
                 mock.patch.object(policy.os,'sched_getaffinity',return_value=set(range(current))), \
                 mock.patch.object(policy.os,'sched_setaffinity') as apply, \
                 mock.patch.object(policy.Path,'iterdir',return_value=[Path('/proc/self/task')/str(t) for t in threads]), \
                 mock.patch.object(policy.Path,'read_text',return_value=children):
                with self.assertRaisesRegex(policy.ResourcePolicyError,'LATE_LAUNCH_BOUNDARY'):
                    policy.apply_cpu_envelope(self.envelope,self.snapshot)
                apply.assert_not_called()

    def test_inherited_multi_thread_boundary_verifies_every_thread(self):
        self.apply_mocks(current=list(range(30)),threads=(123,124))
        self.assertEqual(policy.apply_cpu_envelope(self.envelope,self.snapshot),self.envelope)
        with mock.patch.object(policy.os,'sched_getaffinity',side_effect=lambda pid:set(range(32 if pid==124 else 30))):
            with self.assertRaisesRegex(policy.ResourcePolicyError,'THREAD_READBACK'):
                policy.apply_cpu_envelope(self.envelope,self.snapshot)

    def test_apply_failure_has_no_widening_fallback(self):
        self.apply_mocks()
        with mock.patch.object(policy.os,'sched_setaffinity',side_effect=OSError('bounded refusal')) as apply:
            with self.assertRaisesRegex(policy.ResourcePolicyError,'APPLY_UNAVAILABLE'):
                policy.apply_cpu_envelope(self.envelope,self.snapshot)
        apply.assert_called_once_with(0,set(range(30)))
        with mock.patch.object(policy.os,'sched_setaffinity',return_value=None) as apply, \
             mock.patch.object(policy.os,'sched_getaffinity',side_effect=[set(range(32)),set(range(29)),set(range(29))]):
            with self.assertRaisesRegex(policy.ResourcePolicyError,'RESOURCE_ENVELOPE_READBACK'):
                policy.apply_cpu_envelope(self.envelope,self.snapshot)
        apply.assert_called_once_with(0,set(range(30)))

    def test_unavailable_capability_refuses_instead_of_claiming_enforcement(self):
        with mock.patch.object(policy.os,'sched_setaffinity',None):
            with self.assertRaisesRegex(policy.ResourcePolicyError,'PLATFORM_UNAVAILABLE'):
                policy.apply_cpu_envelope(self.envelope,self.snapshot)

    def test_changed_root_or_allowed_mask_refuses(self):
        self.apply_mocks(current=list(range(20)))
        with self.assertRaisesRegex(policy.ResourcePolicyError,'ALLOWED_MASK_CHANGED'):
            policy.apply_cpu_envelope(self.envelope,self.snapshot)
        with mock.patch.object(policy,'_complete_root_cpus',return_value=list(range(64))):
            with self.assertRaisesRegex(policy.ResourcePolicyError,'ROOT_CHANGED'):
                policy.apply_cpu_envelope(self.envelope,self.snapshot)

    def pool_proof(self, *, mounts=None, cpuset='0-31', online='0-31', changed_path=False):
        mounts = mounts or ('1 0 0:1 / /sys ro - sysfs sysfs ro\n'
                            '2 0 0:2 / /synthetic ro - cgroup2 cgroup ro\n')
        def read(path, *args, **kwargs):
            return {'mountinfo':mounts,'cpuset.cpus.effective':cpuset,'online':online}[path.name]
        def resolve(path, **kwargs):
            return Path('/elsewhere/online') if changed_path and path.name=='online' else path
        with mock.patch.object(policy.Path,'read_text',read), \
             mock.patch.object(policy.Path,'resolve',resolve), \
             mock.patch.object(policy.os,'readlink',side_effect=AssertionError('namespace ID is not CPU-pool proof')):
            return REAL_COMPLETE_ROOT_CPUS(Path('/synthetic/cpuset.cpus.effective'))

    def test_incomplete_or_mismatched_root_pool_refuses(self):
        for cpuset,online in (('0-15','0-31'),('1-31','0-31')):
            with self.subTest(cpuset=cpuset), self.assertRaisesRegex(policy.ResourcePolicyError,'ROOT_INCOMPLETE'):
                self.pool_proof(cpuset=cpuset,online=online)

    def test_complete_genuine_cpu_pool_does_not_depend_on_namespace_ids(self):
        self.assertEqual(self.pool_proof(),list(range(32)))

    def test_unrelated_nsfs_root_labels_do_not_change_the_common_cpu_pool(self):
        mounts = ('1 0 0:1 / /sys ro - sysfs sysfs ro\n'
                  '2 0 0:2 / /synthetic ro - cgroup2 cgroup ro\n'
                  '3 0 0:3 net:[123] /run/netns/fixture ro - nsfs nsfs ro\n'
                  '4 0 0:3 user:[456] /run/user/fixture ro - nsfs nsfs ro\n')
        self.assertEqual(self.pool_proof(mounts=mounts),list(range(32)))

    def test_fake_subtree_shadowed_ambiguous_or_redirected_pool_refuses(self):
        complete = ('1 0 0:1 / /sys ro - sysfs sysfs ro\n'
                    '2 0 0:2 / /synthetic ro - cgroup2 cgroup ro\n')
        for mounts in (complete.replace('/ /sys','/devices /sys'),
                       complete.replace('/ /synthetic','/user.slice /synthetic'),
                       complete.replace('- sysfs','- tmpfs'),
                       complete.replace('- cgroup2','- tmpfs'),
                       complete+'3 0 0:3 / /sys ro - sysfs sysfs ro\n',
                       complete+'3 0 0:3 / /sys/devices/system/cpu ro - tmpfs tmpfs ro\n',
                       complete+'3 0 0:3 net:[123] /sys/devices/system/cpu ro - nsfs nsfs ro\n',
                       '1 0 0:1 / / ro - ext4 disk ro\n'):
            with self.subTest(mounts=mounts), self.assertRaisesRegex(policy.ResourcePolicyError,'ROOT_MOUNT_INCOMPLETE'):
                self.pool_proof(mounts=mounts)
        with self.assertRaisesRegex(policy.ResourcePolicyError,'POOL_PATH_CHANGED'):
            self.pool_proof(changed_path=True)

    def test_fresh_lab_refuses_enforcement_before_identity_or_run_creation(self):
        lab = load_script('cec-lab')
        input_path = Path(self.temp.name) / 'input.json'
        input_path.write_text(json.dumps(dict(local=dict(initializer_proof_threads=8))))
        args = mock.Mock(input=input_path,generator='/public/generator',artifact_build=None,private_api_unix_root=None,
                         artifact_store=Path(self.temp.name)/'store',resource_config=None,
                         run_dir=ROOT/'.local/envelope-inert-test')
        with mock.patch.object(lab,'reference_guard_candidate',return_value=(None,{})), \
             mock.patch.object(lab,'reference_profile_identity',return_value=({},dict(binary_sha256='00'*32),b'')), \
             mock.patch.object(policy,'load_policy',return_value=self.snapshot), \
             mock.patch.object(lab,'validated_local_plan',return_value=(dict(local=dict(initializer_proof_threads=8)),{})), \
             mock.patch.object(lab,'apply_cpu_envelope',side_effect=lab.LabError('RESOURCE_ENVELOPE_APPLY_UNAVAILABLE')), \
             mock.patch.object(lab,'new_directory') as create, mock.patch.object(lab,'command') as command:
            with self.assertRaisesRegex(lab.LabError,'APPLY_UNAVAILABLE'):
                lab.initialize(args)
        create.assert_not_called()
        command.assert_not_called()

    def test_healthy_execution_refuses_before_measurement_marker(self):
        candidate = load_script('cec-llwr-benchmark-candidate.py')
        value = dict(measurement_profile=candidate.HEALTHY_PROFILE,resource_policy=self.snapshot,
                     initializer_proof_threads=30,
                     m4_preparation_resources=candidate.m4_resources(30,30),cpu_envelope=self.envelope)
        with mock.patch.object(candidate.rp,'apply_cpu_envelope',side_effect=candidate.rp.ResourcePolicyError('RESOURCE_ENVELOPE_APPLY_UNAVAILABLE')), \
             mock.patch.object(candidate,'atomic') as write:
            with self.assertRaisesRegex(candidate.Refused,'APPLY_UNAVAILABLE'):
                candidate.execute_profile(mock.Mock(),value,mock.Mock())
        write.assert_not_called()

    def test_frozen_validator_matches_maintained_and_authenticates_snapshot(self):
        lab = load_script('cec-lab')
        self.assertEqual(lab.validate_cpu_envelope(self.envelope,self.snapshot),self.envelope)
        changed = copy.deepcopy(self.snapshot)
        changed['config_sha256'] = 'f'*64
        with self.assertRaisesRegex(lab.LabError,'POLICY_BINDING'):
            lab.validate_cpu_envelope(self.envelope,changed)
        altered = copy.deepcopy(self.envelope)
        altered['selected_cpus'] = list(range(1,31))
        with self.assertRaisesRegex(lab.LabError,'MASK_INCOMPATIBLE'):
            lab.validate_cpu_envelope(altered,self.snapshot)

    def test_service_boundary_keeps_payload_and_reads_back_actual_mask(self):
        dev = load_script('cec-dev.py')
        payload = ['/usr/bin/unshare','--user','--net','/usr/bin/python3','-B','public-fixture.py','--parent']
        original = ['/usr/bin/systemd-run','--user','--wait','--property=TasksMax=64','--',*payload]
        command = dev.peer_process_command(original,self.envelope)
        separator = command.index('--')
        self.assertIn('--property=CPUAffinity='+' '.join(map(str,range(30))),command[:separator])
        self.assertEqual(command[separator+6:],payload)
        guard = command[separator+4]
        arguments = ['guard',json.dumps(list(range(30))),*payload]
        # Execute the guard in-process against disposable mocks. A manager's
        # wider actual affinity must refuse before any unshare/workload exec.
        with mock.patch.object(sys,'argv',arguments), \
             mock.patch.object(os,'sched_getaffinity',return_value=set(range(32))), \
             mock.patch.object(os,'execv') as launch:
            with self.assertRaisesRegex(SystemExit,'SERVICE_READBACK'):
                exec(guard,{})
            launch.assert_not_called()
        with mock.patch.object(sys,'argv',arguments), \
             mock.patch.object(os,'sched_getaffinity',return_value=set(range(30))), \
             mock.patch.object(os,'execv') as launch:
            exec(guard,{})
            launch.assert_called_once_with(payload[0],payload)
        self.assertEqual(original[-len(payload):],payload)

    def test_nested_lab_refuses_config_drift_before_identity(self):
        lab = load_script('cec-lab')
        changed = copy.deepcopy(self.snapshot)
        changed['config_sha256'] = 'f'*64
        args = mock.Mock(generator='/public/generator',artifact_build=None,input=self.path,
                         artifact_store=Path(self.temp.name)/'store',resource_config=None,
                         expected_resource_policy=self.snapshot)
        with mock.patch.object(lab,'reference_guard_candidate',return_value=(None,{})), \
             mock.patch.object(lab,'reference_profile_identity',return_value=({},dict(binary_sha256='00'*32),b'')), \
             mock.patch.object(lab,'validated_local_plan',return_value=(dict(local=dict(initializer_proof_threads=8)),{})), \
             mock.patch.object(policy,'load_policy',return_value=changed), \
             mock.patch.object(lab,'new_directory') as create, mock.patch.object(lab,'command') as command:
            with self.assertRaisesRegex(lab.LabError,'CONFIG_CHANGED_DURING_LAUNCH'):
                lab.initialize(args)
        create.assert_not_called()
        command.assert_not_called()

    def test_workload_guard_refuses_missing_envelope_and_checks_existing_children(self):
        lab = load_script('cec-lab')
        unsupported = mock.Mock(manifest=dict(immutable_files_sha256={}))
        with mock.patch.object(lab,'read_json') as read:
            with self.assertRaisesRegex(lab.LabError,'RESOURCE_ENVELOPE_REQUIRED'):
                lab.Run.enforce_workload_envelope(unsupported)
        read.assert_not_called()
        run = mock.Mock(manifest=dict(immutable_files_sha256={'cpu-envelope.json':'a','resource-policy.json':'b'}),
                        path=Path(self.temp.name))
        run.processes.return_value = []
        for child_width in (30,32):
            with self.subTest(child_width=child_width), \
                 mock.patch.object(lab,'read_json',side_effect=[self.envelope,self.snapshot]), \
                 mock.patch.object(lab,'_complete_root_cpus',return_value=list(range(32))), \
                 mock.patch.object(lab,'envelope_task_identity',return_value=('1',os.getpid(),1,1)), \
                 mock.patch.object(lab.Path,'iterdir',side_effect=[[Path('/proc/self/task/123')],[Path('/proc/456/task/456')]]), \
                 mock.patch.object(lab.Path,'read_text',return_value='456'), \
                 mock.patch.object(lab.os,'sched_getaffinity',side_effect=lambda pid:set(range(child_width if pid==456 else 30))), \
                 mock.patch.object(lab.os,'sched_setaffinity') as apply:
                if child_width == 30:
                    lab.Run.enforce_workload_envelope(run)
                else:
                    with self.assertRaisesRegex(lab.LabError,'EXISTING_PROCESS_CHANGED'):
                        lab.Run.enforce_workload_envelope(run)
                apply.assert_not_called()

    def test_start_verifies_preconfined_children_and_still_refuses_late_narrowing(self):
        lab = load_script('cec-lab')
        class BoundaryReached(Exception):
            pass
        for current_width in (30,32):
            run = mock.Mock(manifest=dict(immutable_files_sha256={
                'cpu-envelope.json':'a','resource-policy.json':'b'}),path=Path(self.temp.name))
            run._context = None
            run.lock.return_value = contextlib.nullcontext()
            run.processes.return_value = []
            run.enforce_workload_envelope.side_effect = lambda: lab.Run.enforce_workload_envelope(run)
            run._prepare_s28_node.side_effect = BoundaryReached('verified before native preparation')
            with self.subTest(current_width=current_width), \
                 mock.patch.object(lab,'read_json',side_effect=[self.envelope,self.snapshot]), \
                 mock.patch.object(lab,'_complete_root_cpus',return_value=list(range(32))), \
                 mock.patch.object(lab,'envelope_task_identity',return_value=('1',os.getpid(),1,1)), \
                 mock.patch.object(lab.Path,'iterdir',side_effect=[[Path('/proc/self/task/123')],[Path('/proc/456/task/456')]]), \
                 mock.patch.object(lab.Path,'read_text',return_value='456'), \
                 mock.patch.object(lab.os,'sched_getaffinity',side_effect=lambda pid:set(range(current_width if pid==0 else 30))) as masks, \
                 mock.patch.object(lab.os,'sched_setaffinity') as mutate, \
                 mock.patch.object(lab,'apply_cpu_envelope',wraps=lab.apply_cpu_envelope) as apply:
                if current_width == 30:
                    with self.assertRaises(BoundaryReached):
                        lab.Run.start(run)
                    self.assertIn(mock.call(456),masks.call_args_list)
                    apply.assert_not_called()
                else:
                    with self.assertRaisesRegex(lab.LabError,'LATE_LAUNCH_BOUNDARY'):
                        lab.Run.start(run)
                    apply.assert_called_once_with(self.envelope,self.snapshot)
                    run._prepare_s28_node.assert_not_called()
                mutate.assert_not_called()
                run.enforce_workload_envelope.assert_called_once_with()
                run.spawn.assert_not_called()

    def test_frozen_scenario_dispatch_refuses_before_child_launch(self):
        lab = load_script('cec-lab')
        run = mock.Mock(manifest=dict(binaries=dict(scenario={})))
        run.enforce_workload_envelope.side_effect = lab.LabError('RESOURCE_ENVELOPE_APPLY_UNAVAILABLE')
        with mock.patch.object(sys,'argv',['cec-lab','scenario','--run','/public/run','--name','vertical']), \
             mock.patch.object(lab,'Run',return_value=run), \
             mock.patch.object(lab.subprocess,'run') as launch, mock.patch('builtins.print'):
            self.assertEqual(lab.main(),1)
        run.enforce_workload_envelope.assert_called_once_with()
        launch.assert_not_called()

    def test_crypto_verification_refuses_before_readback_or_replay(self):
        lab = load_script('cec-lab')
        run = mock.Mock()
        run.lock.return_value = contextlib.nullcontext()
        run.enforce_workload_envelope.side_effect = lab.LabError('RESOURCE_ENVELOPE_APPLY_UNAVAILABLE')
        with mock.patch.object(lab,'command') as replay:
            with self.assertRaisesRegex(lab.LabError,'APPLY_UNAVAILABLE'):
                lab.Run.verify(run)
        run.status.assert_not_called()
        replay.assert_not_called()

    def test_retired_task_or_child_requires_repeated_absence_confirmation(self):
        lab = load_script('cec-lab')
        path = Path('/proc/456')
        before = ('1',os.getpid(),1,1)
        for failure in (None,FileNotFoundError(),ProcessLookupError()):
            callback = mock.Mock(return_value={0},side_effect=failure)
            with self.subTest(failure=type(failure).__name__), \
                 mock.patch.object(lab,'envelope_task_identity',side_effect=[before,None,None]):
                self.assertIsNone(lab.envelope_task_observation(path,callback))
        with mock.patch.object(lab,'envelope_task_identity',side_effect=[None,None]):
            observe = mock.Mock()
            self.assertIsNone(lab.envelope_task_observation(path,observe))
            observe.assert_not_called()
        with mock.patch.object(lab,'envelope_task_identity',side_effect=[before,None,None]), \
             mock.patch.object(lab.Path,'iterdir',side_effect=FileNotFoundError()):
            self.assertIsNone(lab.envelope_process_tasks(path,{0},parent_pid=os.getpid()))

    def test_live_unreadable_or_replaced_identity_refuses(self):
        lab = load_script('cec-lab')
        path = Path('/proc/456')
        before = ('1',os.getpid(),1,1)
        replacement = ('2',os.getpid(),1,2)
        for identities,error,code in (([before,before],ProcessLookupError(),'UNREADABLE'),
                ([before],PermissionError(),'UNREADABLE'),([before,replacement],None,'REPLACED'),
                ([before,replacement],ProcessLookupError(),'REPLACED'),([None,replacement],None,'REPLACED'),
                ([before,None,replacement],None,'REPLACED')):
            with self.subTest(code=code,identities=identities), \
                 mock.patch.object(lab,'envelope_task_identity',side_effect=identities):
                with self.assertRaisesRegex(lab.LabError,code):
                    lab.envelope_task_observation(path,mock.Mock(return_value={0},side_effect=error))
        with mock.patch.object(lab,'envelope_task_identity',return_value=replacement):
            observe = mock.Mock()
            with self.assertRaisesRegex(lab.LabError,'REPLACED'):
                lab.envelope_task_observation(path,observe,start_ticks='1')
            observe.assert_not_called()

    def test_real_retiring_python_child_is_confirmed_absent(self):
        # Disposable process only; never CEC native/key workload. Deferred with
        # every other test until the primary permits lightweight execution.
        lab = load_script('cec-lab')
        child = subprocess.Popen([sys.executable,'-B','-c','import time; time.sleep(20)'])
        def retire():
            child.terminate()
            child.wait(timeout=5)
            raise ProcessLookupError()
        try:
            self.assertIsNone(lab.envelope_task_observation(Path('/proc')/str(child.pid),retire,parent_pid=os.getpid()))
        finally:
            if child.poll() is None:
                child.kill()
                child.wait(timeout=5)

    def test_actual_child_and_grandchild_inherit_shared_capacity(self):
        # Executes only disposable Python observers, in a child process: unittest
        # and the host retain their original affinity. Run only when coordinated.
        self.path.write_text(json.dumps(dict(policy.BUILTIN,max_cpu_threads=3,cargo_jobs=3,
            initializer_proof_threads=3,llwr_preparation_cpu_threads=3)))
        code = """import json,os,subprocess,sys
sys.path.insert(0,sys.argv[1])
from cec_resource_policy import load_policy,cpu_envelope,apply_cpu_envelope
p=load_policy(sys.argv[2]);e=cpu_envelope(p);apply_cpu_envelope(e,p)
child='import os,json,subprocess,sys; grand=subprocess.check_output([sys.executable,"-c","import os,json;print(json.dumps(sorted(os.sched_getaffinity(0))))"],text=True);print(json.dumps([sorted(os.sched_getaffinity(0)),json.loads(grand)]))'
workers=[subprocess.Popen([sys.executable,'-c',child],stdout=subprocess.PIPE,text=True) for _ in range(2)]
print(json.dumps(dict(selected=e['selected_cpus'],workers=[json.loads(w.communicate(timeout=10)[0]) for w in workers])))
"""
        completed = subprocess.run([sys.executable,'-B','-c',code,str(ROOT/'scripts'),str(self.path)],
                                   text=True,capture_output=True,timeout=20,check=False)
        self.assertEqual(completed.returncode,0,
                         'inheritance child refusal (bounded stderr):\n'+completed.stderr[-4096:])
        result = json.loads(completed.stdout)
        self.assertEqual(len(result['selected']),3)
        for tree in result['workers']:
            self.assertEqual(tree,[result['selected'],result['selected']])


if __name__ == '__main__':
    unittest.main()
