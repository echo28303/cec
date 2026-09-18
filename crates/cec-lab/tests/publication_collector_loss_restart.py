#!/usr/bin/env python3
"""Public retained children and synthetic guards; native restart NOT_RUN."""
from __future__ import annotations
import copy
import json
import os
from pathlib import Path
import signal
import sys
import time
import unittest
from unittest.mock import patch
import importlib.util

ROOT = Path(__file__).resolve().parents[3]
spec = importlib.util.spec_from_file_location('collector_restart_lifecycle_fixture',
    ROOT/'crates/cec-lab/tests/publication_collector_loss_lifecycle.py')
F = importlib.util.module_from_spec(spec);sys.modules[spec.name] = F;spec.loader.exec_module(F)
S,L,D = F.S,F.L,F.D
R = D.load('collector_restart_tested',ROOT/'scripts/cec-collector-loss-restart.py')


def setUpModule():
    D.RESOURCES = D.resources()
    assert D.RESOURCES['cpus'] == list(range(16,20)) and D.RESOURCES['memory_max_bytes'] == 4*1024**3
    D.BEFORE = D.F.checked_resources(D.RESOURCES)
    assert D.BEFORE == {'max_bytes':0,'current_bytes':0,'peak_bytes':0,'events':{'high':0,'max':0,'fail':0}}


def tearDownModule():
    after = D.F.checked_resources(D.RESOURCES)
    assert after == D.BEFORE
    assert Path('/proc/self/task/'+str(os.getpid())+'/children').read_text().strip() == ''
    print(json.dumps({'schema':'cec-collector-restart-public-tests-v1','scope':__doc__,
        'children':D.CENSUS,'swap_before':D.BEFORE,'swap_after':after,'cgroup':D.RESOURCES['cgroup'],
        'remaining_direct_children':[]},sort_keys=True),flush=True)


class PublicLease:
    def __init__(self,run): self.run,self.path,self.valid = run,run.path,True
    def assert_held(self,run):
        if not self.valid or run is not self.run: raise RuntimeError('PUBLIC_LEASE_CHANGED')


class Tests(unittest.TestCase):
    close_children = F.Lifecycle.close_children
    def setUp(self):
        F.Lifecycle.setUp(self)
        self.run.manifest.update(validators=[{'operator_id':f'v{i:03}'} for i in range(4)],
                                 resources={'node_proof_threads':1,'engine_workers':1})
        S.PLAN['input']['binary_sha256']={'node':'11'*32,'engine_guard':'22'*32}
        self.state={'height':3,'round':0,'step':3,'state_sha256':'44'*32,'key_sha256':'55'*32,
                    'private_journal':{'sha256':'66'*32,'bytes':17}}
        self.run.guard_stopped = self.guard
        self.run.native_preflight = lambda _operator: copy.deepcopy(self.state)
        self.run.save_native_guard = self.save_guard
        self.run.launch_arguments = self.arguments
        S.new_file(self.run.path/'manifest.json',S.encoded(self.run.manifest))
        self.run.manifest_hash=S.sha(S.read(self.run.path/'manifest.json',65536))
        S.PLAN['input']['manifest_sha256']=self.run.manifest_hash
        S.new_file(self.run.path/'operation.lock',b'')
        self.lease=S.HeldRunLease(self.run.path,self.run.manifest['run_id'],self.run.manifest_hash,S.PLAN['work_deadline_ns'])
        self.lease.__enter__();self.addCleanup(self.close_lease)
        self.run.guard_path=lambda operator:self.directory/('public-guard-'+operator['operator_id']+'.json')
        self.helper=L.FixedV001Lifecycle(S,self.run,self.items)
        self.helper.stop(S.now_ns()+3*10**9)
        self.old=copy.deepcopy(self.run.processes())
        self.saved_guards=[]
        self.launches=[]
        self.early_error=None
        self.context=R.FixedV001Recovery(S,self.run,self.lease,self.items,self.helper)
        self.patcher=patch.object(S,'start_exec',side_effect=self.launch)
        self.patcher.start();self.addCleanup(self.patcher.stop)

    def guard(self,row):
        self.assertEqual(row['kind'],'engine')
        self.assertFalse(self.run.check_process(row))
        row['native_signing_state_after_stop']=copy.deepcopy(self.state)
        path=self.run.guard_path({'operator_id':row['operator']})
        value={'schema':'cec-native-signing-guard-v0','run_id':self.run.manifest['run_id'],
            'manifest_sha256':self.run.manifest_hash,'operator_id':row['operator'],'state':copy.deepcopy(self.state),
            'engine_may_have_signed':False,'event':'observed_stopped_state'}
        if path.exists():
            temporary=path.with_suffix('.next');S.new_file(temporary,S.encoded(value));os.replace(temporary,path)
        else:S.new_file(path,S.encoded(value))

    def close_lease(self):
        if self.lease.fd is not None:self.lease.__exit__(None,None,None)
        self.assertIsNone(self.lease.fd);self.assertIsNone(self.lease.parent_fd)

    def save_guard(self,operator,state,may_sign,event):
        self.saved_guards.append((operator['operator_id'],copy.deepcopy(state),may_sign,event))
        path=self.run.guard_path(operator);value=S.parsed(S.read(path,65536))
        value.update(state=copy.deepcopy(state),engine_may_have_signed=may_sign,event=event)
        temporary=path.with_suffix('.next');S.new_file(temporary,S.encoded(value));os.replace(temporary,path)

    def arguments(self,operator,kind):
        control=self.directory/(operator['operator_id']+'-'+kind+'.json')
        code=("import signal,time,sys,json\n"
              "def stop(a,b):\n"
              " code,delay=json.load(open(sys.argv[1]));time.sleep(delay);sys.exit(code)\n"
              "signal.signal(signal.SIGTERM,stop)\nprint('{}',flush=True)\n"
              "while True: time.sleep(.01)\n")
        return [str(Path(sys.executable).resolve()),'-I','-B','-c',code,str(control)]

    def launch(self,label,net_fd,user_fd,argv,sha,**kwargs):
        self.assertEqual((net_fd,user_fd,kwargs),(101,102,{'workers':1,'daemon_logs':True}))
        self.assertEqual(sha,S.PLAN['input']['binary_sha256']['node' if label.endswith('-node') else 'engine_guard'])
        self.launches.append(label)
        item=S.retain(label,argv)
        if self.early_error: raise self.early_error
        until=time.monotonic()+1
        while os.fstat(item['stdout'].fileno()).st_size == 0:
            self.assertLess(time.monotonic(),until);time.sleep(.005)
        item['record']['actual_argv']=list(argv)
        return item

    def restart(self): return self.context.restart(101,102,S.now_ns()+3*10**9)
    def retired_unchanged(self):
        original=[r for r in self.old if r['operator']=='v001']
        self.assertEqual([i['native_record'] for i in self.context.retired],original)

    def test_restart_preserves_two_and_final_stops_only_current_eight(self):
        result=self.restart();self.assertEqual(result['status'],'PASS')
        self.assertEqual(self.launches,['v001-node','v001-engine']);self.assertEqual(len(self.items),10)
        self.assertEqual(len(self.context.current),8);self.retired_unchanged()
        self.assertEqual(self.saved_guards,[('v001',self.state,True,'before_owned_collector_restart')])
        original_signals=[copy.deepcopy(i['record']['signals']) for i in self.context.retired]
        until=S.now_ns()+3*10**9
        with patch.object(S,'reap',wraps=S.reap) as reap:
            final=self.context.stop_all(until)
        self.assertEqual(final['status'],'PASS');self.assertEqual(len(reap.call_args_list),8)
        self.assertTrue(all(call.args[1]==until/10**9 for call in reap.call_args_list))
        self.assertEqual([i['record']['signals'] for i in self.context.retired],original_signals)
        self.assertTrue(all(r['terminal']=='EXIT_OBSERVED' and r['exit_code']==0 for r in self.run.processes()))
        self.retired_unchanged();self.context.continuity()

    def test_stopped_state_change_blocks_before_any_restart(self):
        self.state['height']=4
        with self.assertRaisesRegex(R.Failure,'STOPPED_HISTORY_CHANGED'):self.restart()
        self.assertTrue(self.context.failed);self.assertEqual(self.launches,[])

    def test_missing_or_h0_history_blocks_before_any_restart(self):
        old=next(i['native_record'] for i in self.context.retired if i['native_record']['kind']=='engine')
        old['native_signing_state_after_stop']['height']=0
        with self.assertRaisesRegex(R.Failure,'RETIRED_HISTORY_CHANGED'):self.restart()
        self.assertEqual(self.launches,[])

    def test_lost_lease_refuses_new_child(self):
        self.lease.__exit__(None,None,None)
        with self.assertRaisesRegex(S.Failure,'OPERATION_LEASE_OWNER'):self.restart()
        self.assertEqual(self.launches,[]);self.assertTrue(self.context.failed)

    def test_nested_deadline_not_extended_and_poisoned(self):
        until=S.now_ns()+2*10**9
        with S.deadline_scope(until):
            with self.assertRaisesRegex(R.Failure,'ABSOLUTE_DEADLINE'):
                self.context.restart(101,102,until+1)
        self.assertTrue(self.context.failed);self.assertEqual(self.launches,[])

    def test_cancellation_after_retain_keeps_cleanup_authority(self):
        original=KeyboardInterrupt('PUBLIC_CANCEL')
        self.early_error=original
        with self.assertRaises(KeyboardInterrupt) as caught:self.restart()
        self.assertIs(caught.exception,original);self.assertTrue(self.context.failed)
        self.assertEqual(len(S.OWNED),9);self.assertEqual(len(self.items),8)
        self.assertEqual(S.OWNED[-1]['record']['label'],'v001-node')

    def test_guard_failure_preserves_history_and_retained_node(self):
        original=RuntimeError('PUBLIC_GUARD_ERROR')
        with patch.object(self.run,'save_native_guard',side_effect=original):
            with self.assertRaises(RuntimeError) as caught:self.restart()
        self.assertIs(caught.exception,original);self.assertTrue(self.context.failed)
        self.assertEqual(len(self.items),9);self.retired_unchanged()

    def test_foreign_append_never_overwritten(self):
        before=self.run.processes()+[{'PUBLIC':'foreign'}]
        self.run.save_processes(before)
        with self.assertRaises(Exception):self.restart()
        self.assertEqual(self.run.processes(),before);self.assertEqual(self.launches,[])

    def test_replaced_pidfd_prevents_restart(self):
        item=self.items[0];fd=item['pidfd'];copy_fd=os.dup(fd)
        try:
            os.dup2(self.items[2]['pidfd'],fd)
            with self.assertRaisesRegex(R.Failure,'HANDLE_CHANGED'):self.restart()
        finally:os.dup2(copy_fd,fd);os.close(copy_fd)

    def test_second_restart_cannot_repeat_or_reset_bound(self):
        self.restart()
        with self.assertRaisesRegex(R.Failure,'RESTART_ONCE'):self.restart()
        self.assertEqual(self.launches,['v001-node','v001-engine'])

    def test_nonzero_final_exit_never_passes(self):
        self.restart();(self.directory/'v002-engine.json').write_text('[7,0]')
        with self.assertRaisesRegex(R.Failure,'FINAL_ORDINARY_EXIT'):
            self.context.stop_all(S.now_ns()+3*10**9)
        self.assertTrue(self.context.failed);self.retired_unchanged()

    def test_changed_saved_census_mid_restart_is_retained_as_failure(self):
        original=self.run.save_processes
        def bad(rows):
            original(rows)
            raise RuntimeError('PUBLIC_POST_SAVE_ERROR')
        with patch.object(self.run,'save_processes',side_effect=bad):
            with self.assertRaisesRegex(RuntimeError,'POST_SAVE_ERROR'):self.restart()
        self.assertEqual(len(self.items),9);self.assertEqual(len(self.run.processes()),9)
        self.assertTrue(self.context.failed);self.retired_unchanged()

    def test_retained_launch_argv_mutation_blocks_restart(self):
        self.items[0]['record']['argv'].append('PUBLIC_MUTATION')
        with self.assertRaises(R.Failure):self.restart()
        self.assertEqual(self.launches,[])

    def test_retired_terminal_bookkeeping_mutation_blocks_restart(self):
        self.context.retired[0]['record']['terminal_observed_ns']+=1
        with self.assertRaises(R.Failure):self.restart()
        self.assertEqual(self.launches,[])

    def test_restart_retains_old_private_guard_before_overwrite(self):
        self.restart()
        self.assertTrue((self.directory/'collector-v001-before-restart-guard.json').is_file())

    def test_reap_exception_after_actual_reap_mirrors_terminal_census(self):
        self.restart();original=RuntimeError('PUBLIC_AFTER_REAP')
        old_reap=S.reap
        def fail(item,until):
            old_reap(item,until)
            raise original
        with patch.object(S,'reap',side_effect=fail):
            with self.assertRaises(RuntimeError) as caught:self.context.stop_all(S.now_ns()+3*10**9)
        self.assertIs(caught.exception,original)
        for item,row in zip(self.items,self.run.processes()):
            if item['record']['reaped']:
                self.assertEqual(row['terminal'],'EXIT_OBSERVED')
                self.assertEqual(row['exit_code'],item['record']['exit_code'])


    def test_successful_guard_write_must_be_read_back_before_engine_launch(self):
        with patch.object(self.run,'save_native_guard',return_value=None):
            with self.assertRaisesRegex(R.Failure,'RESTART_GUARD_NOT_SAVED'):self.restart()
        self.assertEqual(self.launches,['v001-node']);self.assertEqual(len(self.items),9)
        self.assertTrue(self.context.failed);self.retired_unchanged()

    def test_replacement_lease_object_cannot_adopt_original_ownership(self):
        replacement=copy.copy(self.lease);self.context.lease=replacement
        with self.assertRaisesRegex(R.Failure,'FIXED_RECOVERY_CONTEXT'):self.restart()
        self.assertEqual(self.launches,[]);self.assertTrue(self.context.failed)

    def test_final_terminal_mutation_never_passes_continuity(self):
        self.restart();self.context.stop_all(S.now_ns()+3*10**9)
        row=self.items[0]['record'];original=row['exit_code'];row['exit_code']=False
        try:
            with self.assertRaisesRegex(R.Failure,'TERMINAL_CHANGED|RETIRED_HISTORY_CHANGED'):
                self.context.continuity()
        finally:row['exit_code']=original

    def test_failure_retention_error_does_not_replace_cancellation(self):
        primary=KeyboardInterrupt('PUBLIC_CANCEL');secondary=RuntimeError('PUBLIC_SAVE_FAILURE')
        self.early_error=primary
        with patch.object(self.run,'save_processes',side_effect=secondary):
            with self.assertRaises(KeyboardInterrupt) as caught:self.restart()
        self.assertIs(caught.exception,primary);self.assertIn(secondary,primary.cec_secondary_errors)
        self.assertEqual(len(S.OWNED),9);self.assertEqual(len(self.items),8)

    def test_missing_private_stopped_guard_prevents_restart(self):
        self.run.guard_path({'operator_id':'v001'}).unlink()
        with self.assertRaises(Exception):self.restart()
        self.assertEqual(self.launches,[]);self.assertTrue(self.context.failed)


if __name__=='__main__':unittest.main(verbosity=2)
