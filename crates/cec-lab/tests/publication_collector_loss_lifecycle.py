#!/usr/bin/env python3
"""Public Python children and synthetic run metadata; no native protocol claim."""
from __future__ import annotations
import copy
import importlib.util
import json
import os
from pathlib import Path
import signal
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]
spec = importlib.util.spec_from_file_location('fixed_stop_fixture', ROOT/'crates/cec-lab/tests/publication_delivery_adapter.py')
D = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = D
spec.loader.exec_module(D)
S, E, F = D.S, D.E, D.F
L = D.load('fixed_stop_tested',ROOT/'scripts/cec-collector-loss-lifecycle.py')


def setUpModule():
    D.RESOURCES = D.resources()
    assert D.RESOURCES['cpus'] == list(range(20,24))
    assert D.RESOURCES['memory_max_bytes'] == 4*1024**3
    D.BEFORE = F.checked_resources(D.RESOURCES)
    assert D.BEFORE == {'max_bytes':0,'current_bytes':0,'peak_bytes':0,'events':{'high':0,'max':0,'fail':0}}


def tearDownModule():
    assert D.BEFORE == F.checked_resources(D.RESOURCES)
    assert Path('/proc/self/task/'+str(os.getpid())+'/children').read_text().strip() == ''
    print(json.dumps({'schema':'cec-collector-loss-lifecycle-public-test-closeout-v1',
        'scope':__doc__,'children':D.CENSUS,'swap_before':D.BEFORE,
        'swap_after':F.checked_resources(D.RESOURCES),'remaining_direct_children':[],
        'cgroup':D.RESOURCES['cgroup']},sort_keys=True),flush=True)


class PublicRun:
    def __init__(self,path):
        self.path=path
        self.manifest_hash='22'*32
        self.manifest={'run_id':'11'*16}
        self.guards=[]
        self.saved=[]

    def processes(self):
        return json.loads((self.path/'processes.json').read_bytes())

    def save_processes(self,rows):
        self.saved.append(copy.deepcopy(rows))
        (self.path/'processes.json').write_bytes(S.encoded(rows))

    def check_process(self,row):
        if row.get('terminal') is not None:
            return False
        value=S.process(row['pid'])
        return (value['state'] not in ('Z','X') and str(value['start_ticks'])==row['start_ticks']
            and row['boot_id']==S.clock()['boot_id']
            and Path('/proc',str(row['pid']),'exe').resolve()==Path(row['executable'])
            and Path('/proc',str(row['pid']),'cmdline').read_bytes().split(b'\0')[:-1]
                == [arg.encode() for arg in row['argv']])

    def guard_stopped(self,row):
        assert row['operator']=='v001' and row['kind']=='engine'
        assert all(item['record']['reaped'] for item in S.OWNED if item['record']['label'] in L.VICTIMS)
        self.guards.append(row['operator'])
        row['native_signing_state_after_stop']={'public_fixture':True}


class Lifecycle(unittest.TestCase):
    close_children=D.Adapter.close_children

    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix='cec-stop-public-')
        self.directory=Path(self.temp.name)
        self.addCleanup(self.temp.cleanup)
        S.OWNED,S.STOP,S.CLEANING,S.AUXILIARY=[],False,False,False
        S.CLEANUP_UNTIL_NS=S.CALL_DEADLINE_NS=S.DRIVER_COMMON=None
        S.REPO,S.DIRECTORY=ROOT,self.directory
        S.MODULES={'cec-net-exec.py':E}
        S.CONTRACT=S.RuntimeContract('publication',extra_sources={k:'00'*32 for k in S.RuntimeContract.PUBLICATION_SOURCES})
        self.run=PublicRun(self.directory)
        S.RUN=self.run
        now=S.now_ns()
        S.PLAN={'input':{'run':str(self.directory),'run_id':self.run.manifest['run_id'],
                        'manifest_sha256':self.run.manifest_hash},'clock':S.clock(),'resources':D.RESOURCES,
                'work_deadline_ns':now+12*10**9,'stop_deadline_ns':now+20*10**9}
        self.items=[]
        self.addCleanup(self.close_children)
        for label in sorted(L.LABELS):
            # File content is only public fixture exit/delay controls.
            control=self.directory/(label+'.json')
            control.write_text('[0,0]')
            code=("import signal,time,sys,json\n"
                  "def stop(a,b):\n"
                  " code,delay=json.load(open(sys.argv[1]));time.sleep(delay);sys.exit(code)\n"
                  "signal.signal(signal.SIGTERM,stop)\nprint('{}',flush=True)\n"
                  "while True: time.sleep(.01)\n")
            argv=[sys.executable,'-I','-B','-c',code,str(control)]
            item=S.retain(label,argv,interactive=True)
            self.assertEqual(item['line'].receive(),{})
            role,kind=label.split('-')
            item['native_record']={'operator':role,'kind':kind,'pid':item['child'].pid,
                'start_ticks':str(item['record']['start_ticks']),'boot_id':S.clock()['boot_id'],
                'executable':str(Path(sys.executable).resolve()),'argv':argv,'log':'PUBLIC_ONLY',
                'started_utc':'PUBLIC_FIXTURE','terminal':None}
            if kind=='engine': item['native_record']['native_signing_state_before']={'public_fixture':True}
            self.items.append(item)
        self.run.save_processes([item['native_record'] for item in self.items])
        self.by={item['record']['label']:item for item in self.items}

    def helper(self): return L.FixedV001Lifecycle(S,self.run,self.items)
    def until(self): return S.now_ns()+3*10**9
    def controls(self,code=0,delay=0):
        (self.directory/'v001-engine.json').write_text(json.dumps([code,delay]))
    def unsignalled(self):
        self.assertTrue(all(not item['record']['signals'] for item in self.items))
    def survivors(self):
        for label,item in self.by.items():
            if label not in L.VICTIMS:
                self.assertFalse(item['record']['signals']);S.owned_identity(item,True)
    def failed(self,helper,operation,exception):
        with self.assertRaises(type(exception)) as caught: operation()
        self.assertIs(caught.exception,exception)
        self.assertTrue(helper.failed);self.assertFalse(helper.complete)
        self.assertEqual(len(S.OWNED),8);self.assertEqual(len(self.items),8)
        return caught.exception

    def test_positive_exact_engine_then_node_full_history_and_same_deadline(self):
        h=self.helper();original=copy.deepcopy(self.run.processes());until=self.until()
        with patch.object(S,'reap',wraps=S.reap) as reap:
            result=h.stop(until)
        self.assertEqual(result['status'],'PASS');self.assertLess(result['observed_ns'],until)
        self.assertEqual([call.args[0]['record']['label'] for call in reap.call_args_list],list(L.VICTIMS))
        self.assertEqual([call.args[1] for call in reap.call_args_list],[until/10**9]*2)
        self.assertEqual(h.expected_terminal_labels,L.VICTIMS);self.assertFalse(S.CLEANING)
        self.assertEqual(self.run.guards,['v001']);self.survivors()
        self.assertEqual(len(self.run.processes()),8);self.assertTrue(all(len(rows)==8 for rows in self.run.saved))
        self.assertEqual([L.native_identity(row) for row in original],
                         [L.native_identity(row) for row in self.run.processes()])
        self.assertEqual(h.continuity()['live_labels'],sorted(L.LABELS-set(L.VICTIMS)))
        # Re-publishing identical terminal bookkeeping is harmless.
        self.run.save_processes(self.run.processes());h.continuity()
        with self.assertRaisesRegex(L.Failure,'FIXED_STOP_ONCE'):h.stop(until)

    def test_wrong_initial_role_start_boot_and_missing_pidfd_refused(self):
        item=self.by['v001-engine']
        for mapping,key,value in [(item['native_record'],'operator','v002'),
            (item['record'],'start_ticks',item['record']['start_ticks']+1),
            (item['record'],'boot_id','00'*16),(item,'pidfd',None)]:
            prior=mapping[key];mapping[key]=value
            try:
                with self.subTest(key=key),self.assertRaises(Exception):self.helper()
            finally: mapping[key]=prior
        self.unsignalled()

    def test_wrong_pidfd_and_replaced_record_child_list_rejected(self):
        h=self.helper();item=self.by['v001-engine']
        changes=[(item,'pidfd',self.by['v000-node']['pidfd']),
                 (item,'record',dict(item['record'])),(item,'child',self.by['v000-node']['child'])]
        for mapping,key,value in changes:
            prior=mapping[key];mapping[key]=value
            try:
                with self.subTest(key=key),self.assertRaises(L.Failure):h.continuity()
            finally:mapping[key]=prior
        self.items.reverse()
        with self.assertRaisesRegex(L.Failure,'DAEMON_LIST_CHANGED'):h.continuity()
        self.items.reverse();self.unsignalled()

    def test_wrong_initial_pidfd_points_at_different_real_child(self):
        item=self.by['v001-engine'];prior=item['pidfd'];item['pidfd']=self.by['v000-node']['pidfd']
        try:
            with self.assertRaisesRegex(L.Failure,'PIDFD_IDENTITY'):self.helper()
        finally:item['pidfd']=prior
        self.unsignalled()

    def test_replaced_same_number_pidfd_rejected(self):
        h=self.helper();fd=self.by['v001-engine']['pidfd'];backup=os.dup(fd)
        try:
            os.dup2(self.by['v000-node']['pidfd'],fd)
            with self.assertRaisesRegex(L.Failure,'HANDLE_CHANGED'):h.continuity()
        finally:os.dup2(backup,fd);os.close(backup)
        self.unsignalled()

    def test_plan_and_unexpected_terminal_bookkeeping_changed(self):
        h=self.helper();S.PLAN['input']['run_id']='ff'*16
        with self.assertRaisesRegex(L.Failure,'CONTEXT_CHANGED'):h.continuity()
        S.PLAN['input']['run_id']=self.run.manifest['run_id']
        item=self.by['v000-node'];item['native_record']['exit_code']=0
        self.run.save_processes([i['native_record'] for i in self.items])
        with self.assertRaises(L.Failure):h.continuity()
        del item['native_record']['exit_code'];self.unsignalled()

    def test_no_additional_daemon_adoption_or_prior_restart_history(self):
        h=self.helper();extra=dict(self.items[0]);S.OWNED.append(extra)
        try:
            with self.assertRaisesRegex(L.Failure,'OWNED_CENSUS_CHANGED'):h.continuity()
        finally:S.OWNED.pop()
        with self.assertRaisesRegex(L.Failure,'INITIAL_EIGHT'):
            L.FixedV001Lifecycle(S,self.run,self.items+[extra,extra])
        self.unsignalled()

    def test_stale_victim_exit_is_not_an_ordinary_selected_stop(self):
        h=self.helper();item=self.by['v001-engine'];S.send_signal(item,signal.SIGTERM)
        S.reap(item,time.monotonic()+1)
        with self.assertRaises(L.Failure):h.stop(self.until())
        self.assertFalse(self.by['v001-node']['record']['signals']);self.survivors()

    def test_invalid_and_outer_deadline_no_signal(self):
        h=self.helper()
        for until in (True,S.now_ns()-1,S.PLAN['work_deadline_ns']+1):
            with self.assertRaisesRegex(L.Failure,'ABSOLUTE_DEADLINE'):h.stop(until)
        with S.deadline_scope(S.now_ns()+10**9):
            with self.assertRaisesRegex(L.Failure,'ABSOLUTE_DEADLINE'):h.stop(self.until())
        self.unsignalled()

    def test_late_exit_refuses_without_reset_or_node_signal(self):
        self.controls(delay=.3);h=self.helper();until=S.now_ns()+80_000_000
        with self.assertRaises(S.Failure):h.stop(until)
        self.assertGreaterEqual(S.now_ns(),until);self.assertFalse(h.complete)
        self.assertFalse(self.by['v001-node']['record']['signals']);self.survivors()

    def test_nonzero_victim_preserves_exit_and_complete_census(self):
        self.controls(code=7);h=self.helper()
        with self.assertRaisesRegex(L.Failure,'NONZERO_EXIT'):h.stop(self.until())
        row=next(r for r in self.run.processes() if r['operator']=='v001' and r['kind']=='engine')
        self.assertEqual(row['exit_code'],7);self.assertEqual(len(self.run.processes()),8)
        self.assertFalse(self.by['v001-node']['record']['signals']);self.survivors()

    def test_signal_failure_after_delivery_preserves_primary(self):
        h=self.helper();original=OSError('PUBLIC_SIGNAL');send=S.send_signal
        def broken(item,number):send(item,number);raise original
        with patch.object(S,'send_signal',side_effect=broken):
            self.failed(h,lambda:h.stop(self.until()),original)
        self.assertFalse(self.by['v001-node']['record']['signals']);self.survivors()

    def test_reap_failure_after_real_reap_mirrors_without_losing_ownership(self):
        h=self.helper();original=OSError('PUBLIC_REAP');reap=S.reap
        def broken(item,until):reap(item,until);raise original
        with patch.object(S,'reap',side_effect=broken):
            self.failed(h,lambda:h.stop(self.until()),original)
        self.assertEqual(self.by['v001-engine']['native_record']['exit_code'],0)
        self.assertEqual(self.run.processes(),[i['native_record'] for i in self.items]);self.survivors()

    def test_save_failure_before_write_preserves_primary_and_secondary(self):
        h=self.helper();original=OSError('PUBLIC_SAVE')
        with patch.object(self.run,'save_processes',side_effect=original):
            self.failed(h,lambda:h.stop(self.until()),original)
        self.assertEqual(len(self.run.processes()),8);self.survivors()

    def test_save_failure_after_write_accepts_only_own_exact_candidate(self):
        h=self.helper();original=OSError('PUBLIC_AFTER_SAVE');save=self.run.save_processes;calls=[]
        def broken(rows):
            save(rows);calls.append(1)
            if len(calls)==1:raise original
        with patch.object(self.run,'save_processes',side_effect=broken):
            self.failed(h,lambda:h.stop(self.until()),original)
        self.assertEqual(len(calls),2);self.assertIsNone(h.pending_save_raw)
        self.assertEqual(self.run.processes(),[i['native_record'] for i in self.items]);self.survivors()

    def test_guard_error_preserves_both_terminal_records_and_six_survivors(self):
        h=self.helper();original=OSError('PUBLIC_GUARD');guard=self.run.guard_stopped
        def broken(row):guard(row);raise original
        with patch.object(self.run,'guard_stopped',side_effect=broken):
            self.failed(h,lambda:h.stop(self.until()),original)
        self.assertEqual(h.expected_terminal_labels,L.VICTIMS);self.survivors()
        self.assertEqual(self.run.processes(),[i['native_record'] for i in self.items])

    def test_reap_failure_before_wait_preserves_unreaped_owned_handle(self):
        h=self.helper();original=OSError('PUBLIC_BEFORE_REAP')
        with patch.object(S,'reap',side_effect=original):
            self.failed(h,lambda:h.stop(self.until()),original)
        item=self.by['v001-engine']
        self.assertFalse(item['record']['reaped']);self.assertTrue(S.exit_observed(item))
        self.assertFalse(self.by['v001-node']['record']['signals']);self.survivors()

    def test_guard_silent_noop_cannot_pass(self):
        h=self.helper()
        with patch.object(self.run,'guard_stopped',return_value=None):
            with self.assertRaisesRegex(L.Failure,'GUARD_NOT_RETAINED'):h.stop(self.until())
        self.assertFalse(h.complete);self.survivors()

    def test_guard_primary_not_replaced_by_invalid_secondary_metadata(self):
        h=self.helper();original=OSError('PUBLIC_GUARD')
        def broken(row):
            row['native_signing_state_after_stop']=object()
            raise original
        with patch.object(self.run,'guard_stopped',side_effect=broken):
            error=self.failed(h,lambda:h.stop(self.until()),original)
        self.assertTrue(error.cec_secondary_errors);self.survivors()

    def test_foreign_appended_history_is_never_overwritten(self):
        h=self.helper();send=S.send_signal;foreign=None
        def changed(item,number):
            nonlocal foreign
            send(item,number)
            foreign=self.run.processes()+[{'public_foreign_history':True}]
            self.run.save_processes(foreign)
        with patch.object(S,'send_signal',side_effect=changed):
            with self.assertRaisesRegex(L.Failure,'PERSISTED_CHANGED'):h.stop(self.until())
        self.assertEqual(self.run.processes(),foreign);self.survivors()
        self.assertFalse(self.by['v001-node']['record']['signals'])

    def test_survivor_loss_during_wait_refuses_without_signalling_other_survivors(self):
        self.controls(delay=.15);h=self.helper();sleep=L.time.sleep;fired=[]
        def interrupted(seconds):
            if not fired:
                fired.append(1)
                # Test injects loss directly; selected-stop must never signal it.
                signal.pidfd_send_signal(self.by['v002-node']['pidfd'],signal.SIGKILL)
            sleep(seconds)
        with patch.object(L.time,'sleep',side_effect=interrupted):
            with self.assertRaises(Exception):h.stop(self.until())
        self.assertFalse(h.complete);self.assertFalse(self.by['v001-node']['record']['signals'])
        self.assertTrue(all(not self.by[label]['record']['signals'] for label in L.LABELS-set(L.VICTIMS)))

    def test_distinct_secondary_save_failure_does_not_replace_signal_error(self):
        h=self.helper();original=OSError('PUBLIC_PRIMARY');secondary=OSError('PUBLIC_SECONDARY')
        with patch.object(S,'send_signal',side_effect=original),patch.object(self.run,'save_processes',side_effect=secondary):
            error=self.failed(h,lambda:h.stop(self.until()),original)
        self.assertEqual(error.cec_secondary_errors,(secondary,));self.unsignalled()


if __name__=='__main__':unittest.main(verbosity=2)
