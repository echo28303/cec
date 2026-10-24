#!/usr/bin/env python3
"""Public synthetic phase/clock/API fixtures only; no native or namespace claim."""
from __future__ import annotations
import checkpoint_fixture as CF
import contextlib
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[3]
spec=importlib.util.spec_from_file_location('session_public_resources',ROOT/'crates/cec-lab/tests/publication_delivery_adapter.py')
D=importlib.util.module_from_spec(spec);sys.modules[spec.name]=D;spec.loader.exec_module(D)
M=D.load('collector_session_tested',ROOT/'scripts/cec-collector-loss-session.py')
NS=10**9


def setUpModule():
    D.RESOURCES=D.resources()
    assert D.RESOURCES['cpus']==[16,17,18,19] and D.RESOURCES['memory_max_bytes']==4*1024**3
    D.BEFORE=D.F.checked_resources(D.RESOURCES)
    assert D.BEFORE=={'max_bytes':0,'current_bytes':0,'peak_bytes':0,'events':{'high':0,'max':0,'fail':0}}


def tearDownModule():
    after=D.F.checked_resources(D.RESOURCES);assert after==D.BEFORE
    assert Path('/proc/self/task/'+str(os.getpid())+'/children').read_text().strip()==''
    print(json.dumps({'schema':'cec-collector-session-public-tests-v1','scope':__doc__,
        'children':[],'swap_before':D.BEFORE,'swap_after':after,'cgroup':D.RESOURCES['cgroup'],
        'remaining_direct_children':[]}),flush=True)


class PublicClock:
    def __init__(self):self.now=1000*NS
    def sleep(self,seconds):self.now+=max(1,round(seconds*NS))
    def advance(self,seconds):self.now+=round(seconds*NS)


class PublicRuntime:
    Failure=D.S.Failure
    encoded=staticmethod(D.S.encoded)
    parsed=staticmethod(D.S.parsed)
    sha=staticmethod(D.S.sha)
    new_file=staticmethod(D.S.new_file)
    read=staticmethod(D.S.read)
    integer=staticmethod(D.S.integer)
    hexdigest=staticmethod(D.S.hexdigest)
    def __init__(self,root,clock):
        self.DIRECTORY=root;self.clock_fixture=clock;self.CALL_DEADLINE_NS=None
        self.PLAN={'work_deadline_ns':clock.now+1000*NS,'input':{'profile_identity':{}}}
    def now_ns(self):return self.clock_fixture.now
    def remaining(self,seconds=1000):
        remaining=(min(self.CALL_DEADLINE_NS or self.PLAN['work_deadline_ns'],self.PLAN['work_deadline_ns'])-self.now_ns())/NS
        if remaining<=0:raise self.Failure('PUBLIC_ABSOLUTE_DEADLINE')
        return min(seconds,remaining)
    @contextlib.contextmanager
    def deadline_scope(self,until):
        old=self.CALL_DEADLINE_NS
        if type(until) is not int or until<=self.now_ns() or until>self.PLAN['work_deadline_ns'] or old is not None and until>old:
            raise self.Failure('PUBLIC_DEADLINE_SCOPE')
        self.CALL_DEADLINE_NS=until
        try:yield
        finally:self.CALL_DEADLINE_NS=old
    def health_context(self,value,manifest,profile):return value.get('ready') is True
    def failure_code(self,error):return 'PUBLIC_COMPONENT_FAILURE'


class PublicBase:
    def __init__(self,freeze_sha,S,root):
        self.value={'schema':'cec-collector-loss-namespace-freeze-v1'}
        self.directory=root/'publication-artifacts';self.directory.mkdir(mode=0o700)
        self.fixture_result={'tx_id_hex':'a'*64,'payment_sha256':S.sha(b'PUBLIC_T'),'rc_sha256':S.sha(b'PUBLIC_RC')}
        S.new_file(self.directory/'exact-payment.bin',b'PUBLIC_T');S.new_file(self.directory/'exact-rc.bin',b'PUBLIC_RC')
        self.run=types.SimpleNamespace(manifest={'validators':[{'operator_id':r,'api_address':r} for r in M.ROLES]})
        self.held=types.SimpleNamespace(assert_held=lambda run:None)
        self.items=[];self.holders={};self.net_fds={};self.user_fd=1;self.delivery=None


class PublicGuard:
    def __init__(self,S,clock,body=None):self.S,self.clock=S,clock;self.sequence=0;self.retained=0;self.calls=[];self.body=body
    def request(self,role,query,*,deadline_ns,timeout,max_bytes):
        self.calls.append((self.clock.now,role,dict(query),deadline_ns));self.sequence+=1
        if self.sequence==1:self.clock.advance(3)
        raw=self.S.encoded({'ok':False,'code':'NOT_FOUND','data':None}) if self.body is None else self.body
        self.retained+=len(raw);return raw


class Tests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix='cec-session-public-');self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name);self.clock=PublicClock();self.S=PublicRuntime(self.root,self.clock)
        p=types.SimpleNamespace(S=self.S,G=None,D=None,A=types.SimpleNamespace(MAX_BODY=65537),V=None,Session=PublicBase)
        self.kind=M.session_type(p,None,None,None);self.session=self.kind("f"*64,self.S,self.root)
        self.continuities=[];self.session.continuity=lambda:self.continuities.append(self.clock.now)
        self.time_patch=patch.object(M,'time',types.SimpleNamespace(sleep=self.clock.sleep));self.time_patch.start();self.addCleanup(self.time_patch.stop)

    def test_survivor_overdue_slots_are_skipped_not_burst_retried(self):
        guard=PublicGuard(self.S,self.clock);start=self.clock.now
        with self.assertRaises(M.Failure):self.session.survivors(guard,'before-loss',start+100*NS)
        self.assertGreaterEqual(len(guard.calls),18)
        self.assertEqual(guard.calls[9][0],start+4*NS)

    def test_receipt_overdue_slots_are_skipped_not_burst_retried(self):
        guard=PublicGuard(self.S,self.clock);start=self.clock.now
        with self.assertRaises(M.Failure):self.session.receipt(guard,start+100*NS)
        self.assertEqual(guard.calls[1][0],start+4*NS)

    def test_checkpoint_overdue_slots_are_skipped_not_burst_retried(self):
        calls=[];start=self.clock.now
        def request(address,body,**kwargs):
            calls.append((self.clock.now,address,body))
            if len(calls)==1:self.clock.advance(3)
            if body['operation']=='get_health':return {'ready':True,'height':2}
            return CF.checkpoint(2,metadata=CF.replay(root='b',tree_size=2))
        control=types.SimpleNamespace(request=request)
        with self.assertRaises(M.Failure):self.session.checkpoint_ready(control,start+100*NS)
        self.assertEqual(calls[8][0],start+4*NS)

    def test_invalid_candidate_root_never_completes_readiness(self):
        def request(address,body,**kwargs):
            if body['operation']=='get_health':return {'ready':True,'height':2}
            return CF.checkpoint(2,metadata=CF.replay(root='b',tree_size=4)._replace(root=b''))
        with self.assertRaises(M.Failure):self.session.checkpoint_ready(types.SimpleNamespace(request=request),self.clock.now+100*NS)

    def test_fixed_deadlines_and_strict_artifact_envelope(self):
        arm=self.clock.now;times=M.schedule(arm)
        self.assertEqual(times['release_ns'],arm+210*NS);self.assertLess(times['victim_stop_ns'],times['release_ns'])
        self.assertEqual(times['gate_end_ns'],arm+820*NS)
        for invalid in (True,0,-1):
            with self.assertRaises(M.Failure):M.schedule(invalid)
        raw=self.S.encoded({'ok':False,'code':'NOT_FOUND','data':None})
        self.assertIsNone(M.artifact(self.S,raw,'a'*64,'receipt'))
        for value in ({'ok':0,'code':'NOT_FOUND','data':None},{'ok':False,'code':'NOT_FOUND','data':None,'secret':'PUBLIC'},
                      {'ok':True,'code':None,'data':{'tx_id_hex':'a'*64,'kind':'payment','artifact_b64':'YQ=='}}):
            with self.assertRaises(M.Failure):M.artifact(self.S,self.S.encoded(value),'a'*64,'receipt')

    def good_guard(self, *, changed=False):
        import base64
        owner=self
        class Guard:
            sequence=0;retained=0
            def __init__(self):self.calls=[]
            def request(self,role,query,**options):
                self.calls.append((owner.clock.now,role,dict(query),dict(options)));self.sequence+=1
                if query['kind']=='receipt':value={'ok':False,'code':'NOT_FOUND','data':None}
                else:
                    body={'payment':b'PUBLIC_T','reservation_certificate':b'PUBLIC_RC','publish_vote':b'V'*101}[query['kind']]
                    if changed and query['kind']=='publish_vote':body=b'X'*101
                    value={'ok':True,'code':None,'data':{'tx_id_hex':query['tx_id_hex'],'kind':query['kind'],
                        'artifact_b64':base64.b64encode(body).decode()}}
                raw=owner.S.encoded(value);self.retained+=len(raw);return raw
        return Guard()

    def test_each_phase_refetches_all_survivors_and_retains_distinct_absence(self):
        first=self.good_guard();self.session.survivors(first,'before-loss',self.clock.now+40*NS)
        second=self.good_guard();self.session.survivors(second,'after-loss',self.clock.now+40*NS)
        self.assertEqual(len(first.calls),9);self.assertEqual(len(second.calls),12)
        self.assertEqual({(c[1],c[2]['kind']) for c in first.calls},{(r,k) for r in M.SURVIVORS for k in M.KINDS})
        self.assertEqual({c[1] for c in second.calls if c[2]['kind']=='receipt'},set(M.SURVIVORS))
        self.assertEqual(self.session.calls,21)

    def test_changed_post_loss_vote_is_rejected_and_failed_observations_retained(self):
        self.session.survivors(self.good_guard(),'before-loss',self.clock.now+40*NS)
        with self.assertRaisesRegex(M.Failure,'ARTIFACT_CHANGED'):
            self.session.survivors(self.good_guard(changed=True),'after-loss',self.clock.now+40*NS)
        rows=self.S.parsed(self.S.read(self.session.directory/'collector-after-loss/observations.json',65536))
        self.assertGreater(len(rows),0)

    def test_query_budget_and_late_deadline_fail_before_new_request(self):
        guard=self.good_guard();self.session.calls=M.MAX_ARTIFACT_CALLS
        with self.assertRaisesRegex(M.Failure,'FIXED_ARTIFACT_BUDGET'):
            self.session.query(guard,'v000','payment',self.clock.now+NS)
        self.assertEqual(guard.calls,[])
        self.session.calls=0
        with self.assertRaisesRegex(M.Failure,'ABSOLUTE_DEADLINE'):
            self.session.query(guard,'v000','payment',self.clock.now)
        self.assertEqual(guard.calls,[])
        with self.S.deadline_scope(self.clock.now+NS):
            with self.assertRaisesRegex(M.Failure,'ABSOLUTE_DEADLINE'):
                self.session.query(guard,'v000','payment',self.clock.now+2*NS)
        self.assertEqual(guard.calls,[])

    def test_retention_failure_preserves_original_exception_identity(self):
        primary=KeyboardInterrupt('PUBLIC_CANCEL');secondary=RuntimeError('PUBLIC_RETENTION')
        with patch.object(self.S,'new_file',side_effect=secondary):
            with self.assertRaises(KeyboardInterrupt) as caught:
                with self.session.observations(self.root/'uncreated.json',[]):raise primary
        self.assertIs(caught.exception,primary);self.assertEqual(primary.cec_secondary_errors,(secondary,))

    def test_release_binds_declaration_context_and_actual_arm_before_start(self):
        import copy
        arm=self.clock.now;deadlines=M.schedule(arm);plan={'context':{'public':'EXACT'}}
        self.clock.now=arm+211*NS
        live={'actual_release_ns':arm+210*NS,'events':[{'event':'ARMED','observed_ns':arm+NS},
            {'event':'RELEASED','observed_ns':arm+210*NS}]}
        delivery=types.SimpleNamespace(input_sha='a'*64,release_raw=self.S.encoded(live),release_evidence=b'PUBLIC_EXACT_EVENT')
        actual={'input_sha256':delivery.input_sha,'context':plan['context'],'scheduled_release_ns':arm+210*NS,
                'actual_release_ns':arm+210*NS,'evidence_sha256':self.S.sha(delivery.release_evidence)}
        args=(plan,deadlines,arm+2*NS,arm+3*NS,arm+100*NS,arm+10*NS)
        self.assertEqual(M.release_join(self.S,delivery,actual,*args),209*NS)
        for key,value in (('input_sha256','b'*64),('context',{'public':'CHANGED'}),('actual_release_ns',arm+209*NS),
                          ('scheduled_release_ns',arm+209*NS),('evidence_sha256','c'*64)):
            bad=copy.deepcopy(actual);bad[key]=value
            with self.assertRaises(M.Failure):M.release_join(self.S,delivery,bad,*args)
        live['events'][0]['observed_ns']=arm+4*NS;delivery.release_raw=self.S.encoded(live)
        with self.assertRaisesRegex(M.Failure,'ARM_START_STOP_RELEASE_ORDER'):M.release_join(self.S,delivery,actual,*args)

    def test_execute_is_consumed_on_cancellation_and_does_not_repeat(self):
        primary=KeyboardInterrupt('PUBLIC_CANCEL')
        with patch.object(self.session,'_execute',side_effect=primary) as execute:
            with self.assertRaises(KeyboardInterrupt) as caught:self.session.execute()
            self.assertIs(caught.exception,primary)
            self.assertTrue(self.session.failed);self.assertEqual(self.session.result['status'],'FAIL')
            with self.assertRaisesRegex(M.Failure,'SESSION_ONCE'):self.session.execute()
            self.assertEqual(execute.call_count,1)


class Composition(unittest.TestCase):
    setUp=Tests.setUp
    # Full concrete execute() under explicitly synthetic dependencies; the
    # separate restart suite exercises real retained children and real leases.
    def world(self, *, bad_replay=False, wallet_error=None, bad_release=False):
        import base64
        owner=self;S=self.S;clock=self.clock;trace=[];state={'admitted':False,'stopped':False,'replaced':False,'restarted':False}
        S.PLAN.update(routes={'context':{'public':'CONTEXT'},'routes':[{'namespace':'v001','service':'cec_peer','direction':d} for d in ('egress','egress','egress','ingress')]},
            clock={'public':'CLOCK'},plan_sha256='d'*64)
        S.clock=lambda:S.PLAN['clock'];S.fresh_run=lambda run:trace.append('fresh')
        S.mod=lambda name:types.SimpleNamespace(namespace_identity=lambda *args:None)
        S.start_daemon=lambda run,op,kind,*args:session.items.append({'record':{'role':op['operator_id'],'kind':kind,'reaped':False}})
        class Gate:
            def __init__(self,*args):
                declaration=S.parsed(args[4]);self.arm=declaration['start_ns'];self.input_sha=args[5]
                self.release_evidence=b'PUBLIC_RELEASE_EVIDENCE';self.closed=False
                self.release_raw=S.encoded({'actual_release_ns':self.arm+210*NS,'events':[{'event':'ARMED','observed_ns':self.arm+1},
                    {'event':'RELEASED','observed_ns':self.arm+210*NS}]})
            def __enter__(self):trace.append('gate-ready');clock.now+=2;return self
            def __exit__(self,*args):trace.append('gate-close');self.closed=True;return False
            def live_children(self):owner.assertFalse(self.closed)
            def await_release(self):
                owner.assertTrue(state['stopped']);clock.now=self.arm+211*NS;trace.append('release')
                return {'input_sha256':'0'*64 if bad_release else self.input_sha,'context':S.PLAN['routes']['context'],
                    'scheduled_release_ns':self.arm+210*NS,'actual_release_ns':self.arm+210*NS,'evidence_sha256':S.sha(self.release_evidence)}
            def require_post_readiness_failures(self,when):owner.assertFalse(self.closed);return [{'public_route':i} for i in range(4)]
        class Guard:
            def __init__(self,*args):self.sequence=self.retained=0
            def request(self,role,query,**kwargs):
                self.sequence+=1;kind=query['kind'];trace.append(('artifact',role,kind,state.copy()))
                if kind=='receipt' and not state['replaced']:value={'ok':False,'code':'NOT_FOUND','data':None}
                else:
                    raw={'payment':b'PUBLIC_T','reservation_certificate':b'PUBLIC_RC','publish_vote':b'V'*101,'receipt':b'PUBLIC_RECEIPT'}[kind]
                    value={'ok':True,'code':None,'data':{'tx_id_hex':query['tx_id_hex'],'kind':kind,'artifact_b64':base64.b64encode(raw).decode()}}
                raw=S.encoded(value);self.retained+=len(raw);return raw
        class Control:
            def __init__(self,guard):self.guard=guard;self.sequence=self.retained=0
            def request(self,address,body,**kwargs):
                self.sequence+=1
                if body['operation']=='get_health':return {'ready':True,'height':2}
                return CF.checkpoint(2,metadata=CF.replay(root='b',tree_size=4))
            def close(self,until):trace.append('control-close')
        class Life:
            def __init__(self,*args):pass
            def stop(self,until):
                owner.assertTrue(state['admitted']);state['stopped']=True;trace.append('victim-stop')
                return {'observed_ns':clock.now,'status':'PASS'}
        class Recovery:
            def __init__(self,*args):owner.assertTrue(state['stopped'])
            def restart(self,*args):
                owner.assertIn('receive-final',trace);state['restarted']=True;trace.append('restart')
                session.items.extend([{'record':{'reaped':False}} for _ in range(2)]);return {'status':'PASS'}
            def stop_all(self,until):
                owner.assertIn('signed-replay',trace);owner.assertEqual(len(session.items),10);trace.append('stop-ten')
                for item in session.items:item['record'].update(reaped=True,identity_absent=True,exit_code=0)
                return {'status':'PASS','history_entries':10}
        class Wallet:
            def __init__(self,*args):pass
            def invoke(self,step,until):
                trace.append(step)
                if wallet_error is not None and step=='receive-final':raise wallet_error
                if step=='admit-v001':owner.assertFalse(state['stopped']);state['admitted']=True
                elif step=='replace-v002':owner.assertTrue(state['stopped']);owner.assertIn('release',trace);state['replaced']=True
                elif step=='receive-final':owner.assertIn('fixture-verify-receipt',trace)
                elif step=='receive-checkpointed':owner.assertTrue(state['restarted'])
                return {'step':step,'result':{'state':'CHECKPOINTED','checkpoint_height_verified':2},'started_ns':clock.now,'finished_ns':clock.now}
        P=types.SimpleNamespace(S=S,G=types.SimpleNamespace(digest=lambda plan:'a'*64),
            D=types.SimpleNamespace(CollectorLossDeliverySession=Gate,NAME='delivery',SOURCES={}),
            A=types.SimpleNamespace(Client=Guard,MAX_BODY=65537),V=None,Session=PublicBase,Control=Control,
            PINS={'delivery':'c'*64},pre_engine=lambda *args:trace.append('pre-engine'))
        session=M.session_type(P,types.SimpleNamespace(FixedV001Lifecycle=Life),types.SimpleNamespace(WalletClient=Wallet),types.SimpleNamespace(FixedV001Recovery=Recovery))('f'*64,S,self.root/'composition')
        session.ops=types.SimpleNamespace();session.phases=types.SimpleNamespace(create_marker=lambda run:trace.append('marker'))
        session.before={};session.holders={'client':{}};session.net_fds={role:1 for role in (*M.ROLES,'client')}
        session.run.path=self.root/'public-run';session.run.path.mkdir(mode=0o700)
        def continuity():
            if session.delivery:session.delivery.live_children()
            return state.copy()
        session.continuity=continuity
        def ready(control,until):clock.advance(1);return {r:{'observed_ns':clock.now} for r in M.ROLES}
        session.ready=ready
        def fixture(action,until,**kwargs):
            trace.append('fixture-'+action+('-'+kwargs['phase'] if 'phase' in kwargs else ''))
            if action=='seed':
                session.fixture_result.update(payment_request_sha256='e'*64);return dict(session.fixture_result)
            if action=='inspect-takeover':
                owner.assertIn('stop-ten',trace)
                return {'root_hex':'b'*64,'tree_size':4,'signed_height':2,'checkpoint_height':2,'receipt_sha256':S.sha(b'PUBLIC_RECEIPT'),'pc_sha256':'c'*64,'validators':[{'operator':r,'height':3} for r in M.ROLES]}
            return {'status':'PASS','receipt_sha256':S.sha(b'PUBLIC_RECEIPT'),'receipt_bytes':len(b'PUBLIC_RECEIPT'),'pc_sha256':'c'*64}
        session.fixture=fixture
        def verify():
            trace.append('signed-replay');owner.assertIn('receive-checkpointed',trace)
            directory=session.run.path/'public-evidence';directory.mkdir(mode=0o700)
            for role in M.ROLES:
                out=directory/role;out.mkdir(mode=0o700)
                for height in (1,2):
                    for kind in ('block','commit'):S.new_file(out/f'{kind}-{height}.json',b'PUBLIC_SIGNED_PLACEHOLDER')
            return {'status':'FAIL' if bad_replay else 'PASS','validators':4,'height':2,'evidence':'public-evidence',
                'verified':{'status':'VERIFIED_SIGNED_FULL_REPLAY','root_hex':'b'*64,'tree_size':4}}
        session.run.verify=verify
        return session,trace,state

    def test_full_concrete_order_keeps_pre_and_post_loss_evidence_distinct(self):
        (self.root/'composition').mkdir(mode=0o700)
        session,trace,state=self.world();result=session.execute()
        self.assertEqual(result['status'],'STAGES_COMPLETE_NO_NATIVE_ACCEPTANCE')
        names=[v for v in trace if type(v) is str]
        self.assertEqual(names,['fresh','marker','fixture-seed','gate-ready','pre-engine','admit-v001',
            'fixture-verify-survivors-before-loss','victim-stop','fixture-verify-survivors-after-loss','release',
            'replace-v002','fixture-verify-receipt','receive-final','restart','receive-checkpointed','signed-replay',
            'control-close','stop-ten','fixture-inspect-takeover','gate-close'])
        receipt_calls=[v for v in trace if type(v) is tuple and v[2]=='receipt']
        self.assertEqual(len(receipt_calls),12)
        self.assertEqual([v[3]['admitted'] for v in receipt_calls[:4]],[False]*4)
        self.assertEqual([v[3]['admitted'] and not v[3]['stopped'] for v in receipt_calls[4:8]],[True]*4)
        self.assertEqual([v[3]['stopped'] and not v[3]['replaced'] for v in receipt_calls[8:11]],[True]*3)
        self.assertEqual(session.calls,30);self.assertEqual(result['signed_prefix_height'],2)
        self.assertEqual(set(result['stopped_heights'].values()),{3});self.assertTrue(session.delivery.closed)

    def test_candidate_readiness_does_not_substitute_for_signed_replay(self):
        (self.root/'composition').mkdir(mode=0o700)
        session,trace,state=self.world(bad_replay=True)
        with self.assertRaisesRegex(M.Failure,'SIGNED_REPLAY'):session.execute()
        self.assertNotIn('stop-ten',trace);self.assertNotIn('fixture-inspect-takeover',trace)
        self.assertEqual(session.result['status'],'FAIL');self.assertTrue(session.delivery.closed)

    def test_wrong_release_prevents_replacement_and_retains_gate_cleanup(self):
        (self.root/'composition').mkdir(mode=0o700)
        session,trace,state=self.world(bad_release=True)
        with self.assertRaisesRegex(M.Failure,'RELEASE_JOIN'):session.execute()
        self.assertNotIn('replace-v002',trace);self.assertTrue(session.delivery.closed)

    def test_wallet_cancellation_prevents_restart_and_keeps_original_error(self):
        (self.root/'composition').mkdir(mode=0o700)
        original=KeyboardInterrupt('PUBLIC_WALLET_CANCEL');session,trace,state=self.world(wallet_error=original)
        with self.assertRaises(KeyboardInterrupt) as caught:session.execute()
        self.assertIs(caught.exception,original);self.assertNotIn('restart',trace)
        self.assertTrue(session.delivery.closed);self.assertEqual(session.result['status'],'FAIL')



    def test_verified_receipt_must_equal_observed_bytes_before_wallet_receive(self):
        (self.root/'composition').mkdir(mode=0o700)
        session,trace,state=self.world();original=session.fixture
        def fixture(action,*args,**kwargs):
            value=original(action,*args,**kwargs)
            if action=='verify-receipt':value['receipt_sha256']='0'*64
            return value
        session.fixture=fixture
        with self.assertRaisesRegex(M.Failure,'OBSERVED_VERIFIED_RECEIPT_JOIN'):session.execute()
        self.assertNotIn('receive-final',trace);self.assertNotIn('restart',trace)
        self.assertTrue(session.delivery.closed)

    def test_stopped_checkpoint_must_be_within_wallet_verified_prefix(self):
        (self.root/'composition').mkdir(mode=0o700)
        session,trace,state=self.world();original=session.fixture
        def fixture(action,*args,**kwargs):
            value=original(action,*args,**kwargs)
            if action=='inspect-takeover':value['checkpoint_height']=3
            return value
        session.fixture=fixture
        with self.assertRaisesRegex(M.Failure,'SIGNED_STOPPED_JOIN'):session.execute()
        self.assertIn('stop-ten',trace);self.assertEqual(session.result['status'],'FAIL')
        self.assertTrue(session.delivery.closed)


class FrozenFixture(unittest.TestCase):
    setUp=Tests.setUp
    def world(self, *, changed_before=False, changed_after=False):
        import copy
        root=self.root/'frozen';root.mkdir(mode=0o700);commands=[];loads=[]
        owner=self;S=self.S
        freeze={'schema':'cec-collector-loss-namespace-freeze-v1','fixture_helper':{'path':'/PUBLIC/collector-helper','sha256':'2'*64}}
        def load_freeze(sha):
            self.assertEqual(sha,'f'*64);loads.append(sha)
            value=copy.deepcopy(freeze)
            if changed_before or changed_after and len(loads)>1:value['fixture_helper']['sha256']='3'*64
            return value
        class Base(PublicBase):
            def __init__(self,*args):super().__init__(*args);self.value=copy.deepcopy(freeze)
        def job(action,run,directory,seed,pre,**options):
            return {'output':str(directory/'verify-survivors-before-loss-result.json')}
        def validate(value,action,run,pre,prior,**options):
            self.assertEqual(value,{'PUBLIC':'RESULT'});self.assertEqual(pre,S.sha(b'PUBLIC_PRE'))
        P=types.SimpleNamespace(S=S,G=None,D=None,A=None,V=types.SimpleNamespace(collector_fixture_job=job,validate_collector_fixture_result=validate),
                              Session=Base,load_freeze=load_freeze,HELPER_SHA='1'*64)
        session=M.session_type(P,None,None,None)('f'*64,S,root)
        session.fixture_result['pre_state_sha256']=S.sha(b'PUBLIC_PRE')
        S.new_file(session.directory/'pre-state.json',b'PUBLIC_PRE')
        def command(label,argv,sha,*args,**kwargs):
            commands.append((label,argv,sha,args,kwargs))
            S.new_file(session.directory/'verify-survivors-before-loss-result.json',S.encoded({'PUBLIC':'RESULT'}))
            return b'PUBLIC_HELPER_LOG',{'record':{'reaped':True,'identity_absent':True,'exit_code':0}}
        S.command=command
        return session,commands,loads

    def test_collector_helper_pin_comes_from_reauthenticated_frozen_case(self):
        session,commands,loads=self.world()
        session.fixture('verify-survivors',self.clock.now+10*NS,phase='before-loss')
        self.assertEqual(len(commands),1);self.assertEqual(commands[0][2],'2'*64)
        self.assertEqual(commands[0][1][0],'/PUBLIC/collector-helper');self.assertEqual(len(loads),2)

    def test_changed_frozen_helper_rejected_before_command(self):
        session,commands,loads=self.world(changed_before=True)
        with self.assertRaisesRegex(M.Failure,'HELD_FREEZE_CHANGED'):
            session.fixture('verify-survivors',self.clock.now+10*NS,phase='before-loss')
        self.assertEqual(commands,[])

    def test_post_command_freeze_change_cannot_return_verified_stage(self):
        session,commands,loads=self.world(changed_after=True)
        with self.assertRaisesRegex(M.Failure,'HELD_FREEZE_CHANGED'):
            session.fixture('verify-survivors',self.clock.now+10*NS,phase='before-loss')
        self.assertEqual(len(commands),1);self.assertEqual(len(loads),2)


if __name__=='__main__':unittest.main(verbosity=2)
