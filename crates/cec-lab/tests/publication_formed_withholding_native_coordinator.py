#!/usr/bin/env python3
"""Public F01 coordinator boundary tests, not native crypto/namespace evidence.

One retained ordinary Python child exercises actual SIGTERM/wait/pidfd ownership.
All API/checkpoint/fixture observations are explicitly synthetic structures.
"""
import checkpoint_fixture as CF
import base64
import contextlib
import copy
import importlib.util
import json
import os
from pathlib import Path
import signal
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest import mock
ROOT = Path(__file__).resolve().parents[3]
spec=importlib.util.spec_from_file_location('f01_coordinator_cases',ROOT/'crates/cec-lab/tests/publication_formed_withholding_orchestration.py')
O=importlib.util.module_from_spec(spec);spec.loader.exec_module(O)
F,S,H=O.F,O.S,O.H
CHILDREN=[]


def subject():
    value=object.__new__(F.NativeCoordinator)
    value.used=set();value.failed=False;value.freeze={'runtime_plan_sha256':H(1)}
    value.history={};value.history_bytes=0;value.history_staged_bytes=0;value.stages={}
    return value


def native(pid=987654321):
    argv=['/public/native','--fixed']
    record={'pid':pid,'start_ticks':100,'parent_pid':os.getpid(),'label':'v000-node',
        'argv':['/public/namespace-wrapper'],'actual_argv':argv,'signals':[{'signal':int(signal.SIGTERM),'at_ns':10}],
        'exit_code':0,'reaped':True,'identity_absent':True,'terminal_observed_ns':11}
    return {'child':SimpleNamespace(pid=pid,returncode=0),'record':record,
        'native_record':{'pid':pid,'start_ticks':'100','operator':'v000','kind':'node','argv':argv}}


class CoordinatorTests(unittest.TestCase):
    def setUp(self):
        patch=mock.patch.object(F,'S',S);patch.start();self.addCleanup(patch.stop)

    def reject(self,code,call):
        with self.assertRaisesRegex(F.Failure,'^'+code+'$'):call()

    def test_artifact_exact_context_and_canonical_encoding(self):
        body={'tx_id_hex':H(2),'kind':'receipt'}
        value={'ok':True,'code':None,'data':{**body,'artifact_b64':'YWJj'}}
        self.assertEqual(F.coordinator_artifact(value,body),b'abc')
        value['data']['kind']='payment'
        self.reject('F01_COORDINATOR_ARTIFACT_CONTEXT',lambda:F.coordinator_artifact(value,body))

    def test_base64_bad_type_empty_noncanonical_and_bound(self):
        for value in (None,True,'','YQ','YQ===','YR==','!!!!'):
            with self.subTest(value=value):
                self.reject('F01_COORDINATOR_BASE64',lambda:F.coordinator_b64(value,16))
        self.reject('F01_COORDINATOR_BASE64',lambda:F.coordinator_b64('YWJj',2))

    def test_real_request_error_is_not_absence(self):
        body={'tx_id_hex':H(2),'kind':'receipt'}
        self.reject('F01_COORDINATOR_ARTIFACT',lambda:F.coordinator_artifact({'ok':False,'code':'UNAVAILABLE','data':None},body))
        self.reject('F01_RECEIPT_MUST_BE_ABSENT',lambda:F.absence({'ok':False,'code':'UNAVAILABLE','data':None}))

    def test_native_actual_argv_and_sigterm_are_distinct_from_helper(self):
        item=native()
        self.assertEqual(F.native_terminal(item),(item['child'].pid,100))
        self.reject('F01_ORDINARY_OWNED_EXIT',lambda:F.terminal_identity(item,os.getpid(),item['record']['actual_argv']))

    def test_native_signal_or_image_graph_substitution_rejected(self):
        for change in ('argv','signal','none','twice','parent','start','exit','bool','absent'):
            item=native()
            if change=='argv':item['record']['actual_argv']=['/public/wrong']
            elif change=='signal':item['record']['signals'][0]['signal']=9
            elif change=='none':item['record']['signals']=[]
            elif change=='twice':item['record']['signals']*=2
            elif change=='parent':item['record']['parent_pid']+=1
            elif change=='start':item['native_record']['start_ticks']='101'
            elif change=='exit':item['record']['exit_code']=1
            elif change=='bool':item['record']['exit_code']=False
            else:item['record']['identity_absent']=False
            with self.subTest(change=change),self.assertRaises(F.Failure):F.native_terminal(item)

    def test_attempt_poison_precedes_preflight_failure(self):
        with O.environment() as (_,__,d):
            value=subject();original=F.Failure('PUBLIC_PREFLIGHT')
            with mock.patch.object(value,'check',side_effect=original):
                with self.assertRaises(F.Failure) as raised:
                    with value.stage('startup',S.now_ns()+F.NS):pass
            self.assertIs(raised.exception,original);self.assertTrue(value.failed)
            self.assertTrue((d/'formed-stage-startup-attempt.json').exists())
            self.assertFalse((d/'formed-stage-startup-complete.json').exists())
            self.reject('F01_COORDINATOR_ONCE',lambda:value.stage('startup',S.now_ns()+F.NS).__enter__())

    def test_success_stage_is_once_and_completion_is_retained(self):
        with O.environment() as (_,__,d):
            value=subject()
            with mock.patch.object(value,'check'):
                with value.stage('baseline',S.now_ns()+F.NS):pass
            row=json.loads((d/'formed-stage-baseline-complete.json').read_bytes())
            self.assertEqual(row['stage'],'baseline');self.assertFalse(value.failed)
            self.reject('F01_COORDINATOR_ONCE',lambda:value.stage('baseline',S.now_ns()+F.NS).__enter__())

    def test_deadline_is_not_rebased_and_bool_rejected(self):
        for until in (True,1):
            with O.environment() as (_,__,d):
                value=subject()
                self.reject('F01_COORDINATOR_STAGE_DEADLINE',lambda:value.stage('baseline',until).__enter__())
                self.assertTrue(value.failed)

    def test_stage_preserves_primary_body_error(self):
        with O.environment() as (_,__,d):
            value=subject();original=KeyboardInterrupt()
            with mock.patch.object(value,'check'):
                with self.assertRaises(KeyboardInterrupt) as raised:
                    with value.stage('baseline',S.now_ns()+F.NS):raise original
            self.assertIs(raised.exception,original);self.assertTrue(value.failed)

    def test_wait_refuses_late_fixed_slot(self):
        value=subject()
        with mock.patch.object(S,'now_ns',return_value=200),mock.patch.object(value,'check'):
            self.reject('F01_COORDINATOR_WAIT_DEADLINE',lambda:value.wait(100,150))

    def test_readiness_is_paced_and_counts_real_rounds(self):
        with O.environment() as (_,__,d):
            value=subject();now=[F.NS];value.times={'ready':45*F.NS}
            calls=[]
            def wait(target,until,**kw):now[0]=max(now[0],target);calls.append(target)
            health=[{r:{'ready':False,'height':1} for r in F.ROLES},{r:{'ready':True,'height':2} for r in F.ROLES}]
            with mock.patch.object(value,'wait',side_effect=wait),mock.patch.object(value,'health',side_effect=health),mock.patch.object(S,'now_ns',side_effect=lambda:now[0]):
                self.assertEqual(value.ready(),health[1])
            self.assertEqual(calls,[F.NS,2*F.NS])
            self.assertEqual(len(json.loads((d/'formed-readiness.json').read_bytes())),2)

    def test_readiness_fatal_is_not_retried(self):
        with O.environment():
            value=subject();value.times={'ready':S.now_ns()+40*F.NS}
            with mock.patch.object(value,'wait'),mock.patch.object(value,'health',side_effect=S.Failure('WRONG_CONTEXT')) as call:
                self.reject('F01_COORDINATOR_READINESS_FATAL',value.ready)
            self.assertEqual(call.call_count,1)

    def test_readiness_round_bound_does_not_become_pass(self):
        with O.environment():
            value=subject();value.times={'ready':S.now_ns()+45*F.NS}
            health={r:{'ready':False,'height':1} for r in F.ROLES}
            with mock.patch.object(value,'wait'),mock.patch.object(value,'health',return_value=health) as call:
                self.reject('F01_COORDINATOR_READINESS_BOUND',value.ready)
            self.assertEqual(call.call_count,40)

    def test_history_scopes_copy_identical_captured_prefix_and_extend(self):
        with O.environment() as (_,__,d):
            value=subject();value.fixture=SimpleNamespace(directory=d)
            calls=[]
            def data(role,body,until):
                calls.append((role,body['height']))
                return CF.checkpoint(body['height'],b'block',b'commit'),b''
            with mock.patch.object(value,'data',side_effect=data):
                value.history_prefix('signed-empty-history',dict.fromkeys(F.ROLES,1),S.now_ns()+F.NS)
                value.history_prefix('signed-history',dict.fromkeys(F.ROLES,2),S.now_ns()+F.NS)
            self.assertEqual(len(calls),8)
            for role in F.ROLES:
                self.assertEqual((d/'signed-empty-history'/role/'commit-1.json').read_bytes(),(d/'signed-history'/role/'commit-1.json').read_bytes())
            self.assertEqual(value.history_bytes,88);self.assertEqual(value.history_staged_bytes,132)
            self.assertEqual(json.loads(json.dumps(value.stages))["signed-history"]["replay"][F.ROLES[0]]["root_hex"], "8"*64)

    def test_history_refuses_mismatched_height(self):
        with O.environment() as (_,__,d):
            value=subject();value.fixture=SimpleNamespace(directory=d)
            with mock.patch.object(value,'data',return_value=(CF.checkpoint(2),b'')):
                self.reject('F01_COORDINATOR_CHECKPOINT',lambda:value.history_prefix('signed-history',dict.fromkeys(F.ROLES,1),S.now_ns()+F.NS))

    def test_history_unknown_scope_or_boolean_height(self):
        value=subject()
        for scope,heights in (('other',dict.fromkeys(F.ROLES,1)),('signed-history',dict.fromkeys(F.ROLES,True))):
            self.reject('F01_COORDINATOR_HISTORY_SCOPE',lambda:value.history_prefix(scope,heights,1))

    def test_qualified_fixture_cannot_accept_unbound_pass(self):
        value=subject();value.fixture=SimpleNamespace(coordinator=value)
        self.reject('F01_COORDINATOR_FIXTURE_JOIN',lambda:value.fixture_inputs('verify-inclusion',1,H(1)))

    def test_stop_group_refuses_incomplete_census_before_signal(self):
        value=subject();value.items=[];value.run=SimpleNamespace()
        with mock.patch.object(S,'persisted_owned'),mock.patch.object(S,'send_signal') as send:
            self.reject('F01_COORDINATOR_STOP_CENSUS',lambda:value.stop_group('engine',1))
        send.assert_not_called()

    def test_entry_success_returns_exit_zero_without_printing_result(self):
        with mock.patch.object(F,'main',return_value={'private':'not stdout'}):
            self.assertEqual(F.entrypoint(),0)

    def test_actual_client_v2_plan_shape_uses_projected_clock_and_sealed_signers(self):
        spec=importlib.util.spec_from_file_location('f01_coordinator_client_fixture',ROOT/'crates/cec-lab/tests/publication_formed_withholding_client.py')
        M=importlib.util.module_from_spec(spec);spec.loader.exec_module(M)
        with O.environment() as (_,__,d),tempfile.TemporaryDirectory() as tmp:
            cf=M.Fixture(tmp);cf.p['formation']['publish_signers']=[0,2,3];cf.former()
            plan=cf.p;value=subject();root=d/'formed-client';root.mkdir(mode=0o700)
            value.recipe=SimpleNamespace(root=root,signers=[0,2,3]);value.arm=plan['arm_ns']
            value.endpoints={r['operator_id']:r for r in plan['roster']}
            value.holders={'client':{'namespace':plan['namespace']}};value.net_fds={'client':9};value.user_fd=10
            value.freeze={k:plan[k] for k in ('run_id','manifest_sha256','config_hash_hex','profile_id_hex',
                'genesis_sha256','runtime_plan_sha256','client_sha256')}
            value.freeze.update(former_image={'sha256':plan['formation']['helper_sha256']},tracer_image=plan['formation']['tracer'])
            source=d/'source';source.mkdir();raw=(ROOT/'scripts/cec-formed-withholding-client.py').read_bytes()
            S.new_file(source/'cec-formed-withholding-client.py',raw);value.freeze['client_sha256']=F.sha(raw)
            value.fixture=SimpleNamespace(directory=d,seed={'conflicting_tx_id_hex':plan['u']['tx_id_hex'],
                'conflicting_payment_sha256':plan['u']['payment_sha256']})
            S.new_file(d/'exact-conflicting-payment.bin',cf.u)
            value.formation=object.__new__(F.RetainedFormation)
            f=value.formation;f.seal=value.recipe;f.parent=plan['parent']
            f.complete=json.loads((cf.root/'formation-completion.json').read_bytes())
            f.result=json.loads((cf.root/'former-result.json').read_bytes())
            f.job=json.loads((cf.root/'former-job.json').read_bytes())
            S.PLAN.update(clock={**plan['clock'],'clock_name':'CLOCK_MONOTONIC'},host_namespaces=plan['host_namespace'],
                resources={'cgroup':plan['cgroup']},work_deadline_ns=plan['work_deadline_ns'])
            S.PLAN['input']['tool_images']={'python':plan['parent']['image']}
            with mock.patch.object(F,'RetainedActions',side_effect=lambda *args:args) as constructor:
                args=value.action_plan()
            emitted=args[4]
            self.assertEqual(emitted['clock'],plan['clock'])
            self.assertEqual(emitted['formation']['publish_signers'],[0,2,3])
            self.assertEqual(emitted['schema'],'cec-formed-withholding-client-plan-v2')
            self.assertEqual(json.loads((root/'plan.json').read_bytes()),emitted)
            self.assertEqual(constructor.call_count,1)
            self.assertEqual((root/'ledger/lease').stat().st_mode & 0o777,0o600)
            self.assertEqual((root/'ledger/lease').stat().st_size,0)

    def test_readiness_persistence_failure_preserves_original(self):
        with O.environment():
            value=subject();value.times={'ready':S.now_ns()+40*F.NS}
            original=F.Failure('PUBLIC_HEALTH_CONTEXT')
            with mock.patch.object(value,'wait'),mock.patch.object(value,'health',side_effect=original), \
                 mock.patch.object(S,'save',side_effect=OSError('private diagnostic')):
                with self.assertRaises(F.Failure) as raised:value.ready()
            self.assertIs(raised.exception,original)
            self.assertEqual(len(original.cec_formed_secondary_failures),1)

    def test_real_partial_native_retention_stops_before_forwarders(self):
        with O.environment() as (run,freeze,d):
            S.CONTRACT.child_limit=8
            original=F.Failure('PUBLIC_EXEC_HANDSHAKE_REFUSED');captured=[];order=[]
            def save(rows):
                p=run.path/'processes.json';p.chmod(0o600);p.write_bytes(F.encoded({'processes':rows}))
            run.save_processes=save
            program='import signal,time\nsignal.signal(signal.SIGTERM,lambda *_:exit(0))\nprint("{\\"ready\\":true}",flush=True)\nwhile True:time.sleep(.01)\n'
            def execute():
                item=S.retain('v000-node',[sys.executable,'-I','-B','-c',program],interactive=True)
                captured.append(item);self.assertEqual(item['line'].receive(2),{'ready':True})
                raise original
            coordinator=SimpleNamespace(items=[],client=None,forwarders={'client':object()},stopped=False,
                run=run,execute=execute)
            phase=SimpleNamespace(__enter__=lambda:None,__exit__=lambda *args:None,close_failures=[])
            def forwarding(_):
                order.append(captured[0]['record']['reaped']);return {}
            real_mod=S.mod
            def module(name):
                return SimpleNamespace(checked_resources=lambda _: {}) if name=='forwarder' else real_mod(name)
            with mock.patch.object(F,'NativeCoordinator',return_value=coordinator), \
                 mock.patch.object(F,'FormedPhases',return_value=phase),mock.patch.object(S,'forwarders_stop',side_effect=forwarding), \
                 mock.patch.object(S,'mod',side_effect=module),mock.patch.object(S,'CLEANING',False), \
                 mock.patch.object(S,'CLEANUP_UNTIL_NS',None):
                with self.assertRaises(F.Failure) as raised:
                    F.compose_topology({'process':{},'clock':{},'cgroup':'public','controller_sha256':H(2)},{},freeze)
            self.assertIs(raised.exception,original)
            row=captured[0]['record']
            self.assertTrue(row['reaped']);self.assertTrue(row['identity_absent']);self.assertEqual(row['exit_code'],0)
            CHILDREN.append({k:row[k] for k in ('pid','start_ticks','exit_code','reaped','identity_absent','signals')})
            self.assertEqual(order,[True])
            closeout=json.loads((d/'formed-entry-closeout-private.json').read_bytes())
            self.assertTrue(closeout['native_launch_attempted']);self.assertIsNone(closeout['native_started'])

    def test_stopped_tail_missing_refuses_without_rpc(self):
        with O.environment() as (_,__,d):
            value=subject();value.fixture=SimpleNamespace(directory=d)
            with mock.patch.object(value,'data',side_effect=AssertionError('must not RPC stopped engine')) as call:
                self.reject('F01_STOPPED_TAIL_NOT_RETAINED',lambda:value.history_prefix(
                    'stopped-history',dict.fromkeys(F.ROLES,1),S.now_ns()+F.NS))
            call.assert_not_called();self.assertFalse((d/'stopped-history').exists())

    def test_async_u_backlog_and_failure_record_are_observed_before_credit(self):
        with O.environment() as (_,__,d):
            value=subject();value.fixture=SimpleNamespace(seed={'conflicting_tx_id_hex':H(8)})
            value.freeze.update(config_hash_hex=H(9),profile_id_hex=H(10))
            health={r:{'ready':True,'signing_halted':False,'reserve_count':1,'backlog':0,
                'config_hash_hex':H(9),'profile_id_hex':H(10)} for r in F.ROLES}
            pending=copy.deepcopy(health);pending['v000']['backlog']=1
            status={'tx_id_hex':H(8),'status':'PENDING_UNKNOWN','receipt_b64':None,'checkpoint_height':None,'last_error':None}
            final={**status,'last_error':'UNAVAILABLE'};waits=[]
            with mock.patch.object(value,'check'),mock.patch.object(value,'wait',side_effect=lambda t,u:waits.append(t)), \
                 mock.patch.object(value,'health',side_effect=[pending,health,health]), \
                 mock.patch.object(value,'data',side_effect=[(status,b''),(status,b''),(final,b'')]):
                rows=value.await_stall(0,S.now_ns()+20*F.NS)
            self.assertEqual(len(waits),3);self.assertEqual(waits[1]-waits[0],F.NS)
            self.assertEqual(rows['v000']['status']['last_error'],'UNAVAILABLE')
            self.assertEqual(len(list(d.glob('formed-u-0-poll-*.json'))),3)

    def test_async_u_final_receipt_never_becomes_stall(self):
        with O.environment():
            value=subject();value.fixture=SimpleNamespace(seed={'conflicting_tx_id_hex':H(8)})
            with mock.patch.object(value,'check'),mock.patch.object(value,'wait'),mock.patch.object(value,'health',return_value={}), \
                 mock.patch.object(value,'data',return_value=({'tx_id_hex':H(8),'status':'FINAL',
                 'receipt_b64':'YQ==','checkpoint_height':2,'last_error':None},b'')):
                self.reject('F01_COORDINATOR_U_BECAME_FINAL',lambda:value.await_stall(0,S.now_ns()+F.NS))

    def test_async_u_never_terminal_exhausts_exact_ten_paced_reads(self):
        with O.environment() as (_,__,d):
            value=subject();value.fixture=SimpleNamespace(seed={'conflicting_tx_id_hex':H(8)})
            status={'tx_id_hex':H(8),'status':'PENDING_UNKNOWN','receipt_b64':None,
                    'checkpoint_height':None,'last_error':None}
            until=S.now_ns()+20*F.NS
            with mock.patch.object(value,'check'),mock.patch.object(value,'wait') as waits, \
                 mock.patch.object(value,'health',return_value={r:{'backlog':0} for r in F.ROLES}) as health, \
                 mock.patch.object(value,'data',return_value=(status,b'')) as data:
                self.reject('F01_COORDINATOR_U_STALL_POLL_BOUND',lambda:value.await_stall(0,until))
            self.assertEqual((waits.call_count,health.call_count,data.call_count),(10,10,10))
            starts=[call.args[0] for call in waits.call_args_list]
            self.assertEqual(starts,[starts[0]+i*F.NS for i in range(10)])
            self.assertTrue(all(call.args[1]==until for call in waits.call_args_list))
            self.assertTrue(all(call.args[1]=={'operation':'get_payment_status','tx_id_hex':H(8)}
                                for call in data.call_args_list))
            self.assertEqual(len(list(d.glob('formed-u-0-poll-*.json'))),10)

    def test_signed_replay_matches_exact_prefix_not_stopped_height(self):
        inclusion={'signed_height':37,'root_hex':H(1),'tree_size':4}
        checkpoint=CF.cp.Replay(bytes.fromhex(H(2)),bytes.fromhex(H(1)),4,bytes.fromhex(H(3)))
        value={'status':'VERIFIED_SIGNED_FULL_REPLAY','height':37,'verified_blocks':37,
            'root_hex':H(1),'tree_size':4,'state_hash_hex':H(2),'native_tip_hex':H(3),
            # cec_lab::replay serializes native ledger u128 monetary counters
            # with .to_string(); spent_count remains a JSON integer.
            'engine_genesis_sha256':H(4),'spent_count':1,'issued_atomic':'200','burned_atomic':'1'}
        self.assertIs(F.coordinator_replay(value,inclusion,checkpoint,H(4)),value)
        for key,bad in (('height',40),('height',True),('verified_blocks',36),('tree_size',2),
                        ('native_tip_hex',H(9)),('engine_genesis_sha256',H(9)),('spent_count',False),
                        ('issued_atomic',200),('burned_atomic',True),('issued_atomic','01'),
                        ('issued_atomic','-1'),('issued_atomic','1.0'),('issued_atomic',''),
                        ('burned_atomic',str(2**128)),('issued_atomic','1'*40)):
            other={**value,key:bad}
            self.reject('F01_COORDINATOR_SIGNED_REPLAY',lambda:F.coordinator_replay(other,inclusion,checkpoint,H(4)))

    def test_inclusion_joins_each_typed_committed_replay(self):
        value=subject();value.fixture_inputs=mock.Mock()
        value.fixture=SimpleNamespace(seed={'pre_state_sha256':H(6)})
        replay=CF.cp.Replay(bytes.fromhex(H(2)),bytes.fromhex(H(1)),4,bytes.fromhex(H(3)))
        value.history={role:{37:(b'block',b'commit',replay)} for role in F.ROLES}
        job={'action':'verify-inclusion','signed_height':37,'receipt_sha256':H(7)}
        rows=[dict(operator=role,height=37,state_hash_hex=H(2),native_tip_hex=H(3),checkpoint_height=35,checkpoint_index=0) for role in F.ROLES]
        result=dict(schema='public-synthetic',action='verify-inclusion',status='PASS',run_id=H(4),manifest_sha256=H(5),config_hash_hex=H(6),
            pre_state_sha256=H(6),receipt_sha256=H(7),signed_height=37,root_hex=H(1),tree_size=4,
            checkpoint_height=35,checkpoint_index=0,t_entries=1,u_entries=0,validators=rows)
        value.fixture_result(result,job)
        value.history[F.ROLES[-1]][37]=(b'block',b'commit',replay._replace(state_hash=bytes.fromhex(H(9))))
        self.reject('F01_COORDINATOR_INCLUSION_REPLAY',lambda:value.fixture_result(result,job))

    def test_real_four_node_stop_group_uses_exact_retained_handles(self):
        with O.environment() as (run,__,d):
            S.CONTRACT.child_limit=8;value=subject();value.items=[];value.run=run
            def save(rows):
                path=run.path/'processes.json';path.chmod(0o600);path.write_bytes(F.encoded({'processes':rows}))
            run.save_processes=save
            program='import signal,time\nsignal.signal(signal.SIGTERM,lambda *_:exit(0))\nprint("{\\"ready\\":true}",flush=True)\nwhile True:time.sleep(.01)\n'
            try:
                for role in F.ROLES:
                    argv=[sys.executable,'-I','-B','-c',program]
                    item=S.retain(role+'-node',argv,interactive=True)
                    self.assertEqual(item['line'].receive(2),{'ready':True})
                    item['record']['actual_argv']=argv
                    item['native_record']={'operator':role,'kind':'node','pid':item['child'].pid,
                        'start_ticks':str(item['record']['start_ticks']),'argv':argv,'terminal':None}
                    value.items.append(item)
                save([i['native_record'] for i in value.items])
                value.stop_group('node',S.now_ns()+3*F.NS)
                self.assertTrue(all(r['terminal']=='EXIT_OBSERVED' and r['exit_code']==0 for r in run.processes()))
                for item in value.items:
                    CHILDREN.append({k:item['record'][k] for k in ('pid','start_ticks','exit_code','reaped','identity_absent','signals')})
            finally:S.close_all()

    @contextlib.contextmanager
    def eight_retained_stop_children(self):
        with O.environment() as (run,__,d):
            S.CONTRACT.child_limit=16;value=subject();value.items=[];value.run=run
            guard_calls=[];run.fail_save=False
            def save(rows):
                if run.fail_save:raise OSError('synthetic process-record storage failure')
                path=run.path/'processes.json';path.chmod(0o600);path.write_bytes(F.encoded({'processes':rows}))
            def guard(row):
                # Public synthetic metadata models the actual lab method's
                # documented mutation, not a native signing-history witness.
                guard_calls.append({'operator':row['operator'],
                    'all_stopped':all(i['record']['reaped'] for i in value.items)})
                row['native_signing_state_after_stop']={'state_sha256':H(8)}
            run.save_processes=save;run.guard_stopped=guard
            program='import signal,time\nsignal.signal(signal.SIGTERM,lambda *_:exit(0))\nprint("{\\"ready\\":true}",flush=True)\nwhile True:time.sleep(.01)\n'
            try:
                for kind in ('node','engine'):
                    for role in F.ROLES:
                        argv=[sys.executable,'-I','-B','-c',program]
                        item=S.retain(role+'-'+kind,argv,interactive=True)
                        self.assertEqual(item['line'].receive(2),{'ready':True})
                        item['record']['actual_argv']=argv
                        item['native_record']={'operator':role,'kind':kind,'pid':item['child'].pid,
                            'start_ticks':str(item['record']['start_ticks']),'argv':argv,'terminal':None}
                        value.items.append(item)
                save([i['native_record'] for i in value.items])
                yield value,run,guard_calls
            finally:
                S.close_all()
                for item in value.items:
                    CHILDREN.append({k:item['record'][k] for k in ('pid','start_ticks','exit_code','reaped','identity_absent','signals')})

    def test_real_engine_then_node_stop_persists_guard_metadata(self):
        with self.eight_retained_stop_children() as (value,run,guards):
            value.stop_group('engine',S.now_ns()+3*F.NS)
            # Original F05 fails here with FOREIGN_OR_CHANGED_PROCESS_RECORD:
            # guard_stopped mutated memory after the earlier disk save.
            S.persisted_owned(run,value.items)
            self.assertEqual(guards,[])
            value.stop_group('node',S.now_ns()+3*F.NS)
            S.persisted_owned(run,value.items)
            self.assertEqual([g['operator'] for g in guards],list(F.ROLES))
            self.assertTrue(all(g['all_stopped'] for g in guards))
            rows=run.processes()
            self.assertTrue(all(r['terminal']=='EXIT_OBSERVED' and r['exit_code']==0 for r in rows))
            self.assertTrue(all(('native_signing_state_after_stop' in r)==(r['kind']=='engine') for r in rows))

    def test_node_stop_rejects_live_engine_before_signaling_nodes(self):
        with self.eight_retained_stop_children() as (value,run,guards):
            with self.assertRaises(F.Failure):
                value.stop_group('node',S.now_ns()+3*F.NS)
            self.assertTrue(all(i['record']['signals']==[] for i in value.items))
            self.assertEqual(guards,[])

    def test_guard_failure_persists_observations_and_preserves_primary_on_save_failure(self):
        for fail_save in (False,True):
            with self.subTest(fail_save=fail_save),self.eight_retained_stop_children() as (value,run,guards):
                value.stop_group('engine',S.now_ns()+3*F.NS)
                original=OSError('synthetic stopped-guard failure')
                guard=run.guard_stopped
                def failing(row):
                    guard(row);run.fail_save=fail_save;raise original
                run.guard_stopped=failing
                with self.assertRaises(OSError) as raised:
                    value.stop_group('node',S.now_ns()+3*F.NS)
                self.assertIs(raised.exception,original)
                self.assertTrue(all(i['record']['reaped'] and i['record']['exit_code']==0 for i in value.items))
                if fail_save:
                    self.assertEqual(original.cec_formed_secondary_failures,('CLEANUP_OR_EVIDENCE_FAILED',))
                else:
                    S.persisted_owned(run,value.items)
                    self.assertTrue(any('native_signing_state_after_stop' in r for r in run.processes()))

    def test_real_retained_sigterm_child_and_old_native_join_counterexample(self):
        with O.environment() as (run,__,d):
            S.CONTRACT.child_limit=8
            program='import signal,time\nsignal.signal(signal.SIGTERM,lambda *_:exit(0))\nprint("{\\"ready\\":true}",flush=True)\nwhile True:time.sleep(.01)\n'
            argv=[sys.executable,'-I','-B','-c',program]
            item=None
            try:
                item=S.retain('v000-node',argv,interactive=True)
                self.assertEqual(item['line'].receive(2),{'ready':True})
                item['record']['actual_argv']=argv
                item['native_record']={'operator':'v000','kind':'node','pid':item['child'].pid,
                    'start_ticks':str(item['record']['start_ticks']),'argv':argv}
                S.send_signal(item,int(signal.SIGTERM));self.assertEqual(S.reap(item,time.monotonic()+3),0)
                self.assertEqual(F.native_terminal(item),(item['child'].pid,item['record']['start_ticks']))
                self.reject('F01_ORDINARY_OWNED_EXIT',lambda:F.terminal_identity(item,os.getpid(),argv))
                CHILDREN.append({k:item['record'][k] for k in ('pid','start_ticks','exit_code','reaped','identity_absent','signals')})
            finally:S.close_all()

if __name__=='__main__':
    assert os.sched_getaffinity(0)==set(range(16,20))
    suite=unittest.defaultTestLoader.loadTestsFromTestCase(CoordinatorTests)
    assert suite.countTestCases()==32
    result=unittest.TextTestRunner(verbosity=2).run(suite)
    print(json.dumps({'schema':'cec-f01-public-coordinator-test-census-v1','tests':result.testsRun,'children':CHILDREN},sort_keys=True))
    raise SystemExit(0 if result.wasSuccessful() and not result.skipped else 1)
