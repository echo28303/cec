#!/usr/bin/env python3
"""Public F01 controller transport: structural namespace fixtures, real leases.

The retained pipe server below is a real ordinary Python child. Its namespace
and capability authority is explicitly synthetic, not NamespaceLaunch evidence.
"""
import contextlib
import copy
import importlib.util
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest import mock
ROOT=Path(__file__).resolve().parents[3]
def load(name,path):
 s=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(s);sys.modules[name]=m;s.loader.exec_module(m);return m
O=load('f01_transport_orchestration',ROOT/'crates/cec-lab/tests/publication_formed_withholding_orchestration.py')
F,S,E,H=O.F,O.S,O.E,O.H
RESPONSE=b'{ "ok":true,"code":null,"data":{"public":1} }'

@contextlib.contextmanager
def parent_context():
 with O.environment() as (run,freeze,d),contextlib.ExitStack() as st:
  S.PLAN.update(input_sha256=H(3),routes={'roster':[{'api':'127.0.0.1:1234','abci':'127.0.0.1:1235'}]})
  S.PLAN['input']['tool_images']={'python':{'sha256':H(4)}}
  st.enter_context(mock.patch.object(S,'CONTRACT',SimpleNamespace(kind='formed-withholding',checkpoint_limit=4096)))
  phases=st.enter_context(F.FormedPhases(run.path));phases.create_marker(run)
  phases.release_for_helper('seed',run);phases.acquire('live')
  own={'owner':{'pid':123,'start_ticks':456},'namespace':{'net':7,'user':8},'descriptors':{'net':{'device':1,'inode':7},'user':{'device':1,'inode':8}}}
  st.enter_context(mock.patch.object(S,'_namespace_holder',return_value=own))
  c=F.ReadOnlyClient(phases,{'namespace':own['namespace']},3,4)
  yield SimpleNamespace(client=c,phases=phases,run=run,directory=d,own=own,stack=st)

class FakeLine:
 def __init__(self,item):self.item=item;self.request=None;self.raw=bytearray();self.reader=-1;self.mutate=None
 def send(self,value):self.request=value
 def receive(self,seconds):
  ident={k:self.item['record'][k] for k in ('pid','start_ticks')}
  if self.request is None:return {'schema':'cec-formed-readonly-ready-v1','child':ident,'authority_sha256':H(9)}
  if self.request=={'op':'stop'}:return {'schema':'cec-formed-readonly-stopped-v1'}
  path=Path(self.request['path']);value=json.loads(path.read_bytes());response=path.with_suffix('.response')
  S.new_file(response,RESPONSE)
  result={'schema':'cec-formed-readonly-response-v1','sequence':value['sequence'],'input_sha256':self.request['sha256'],
   'bytes':len(RESPONSE),'sha256':S.sha(RESPONSE),'reason':None,'started_ns':S.now_ns(),'finished_ns':S.now_ns(),
   'child':ident,'authority_sha256':H(9)}
  if self.mutate:self.mutate(result)
  return result

@contextlib.contextmanager
def fake_server(x):
 item={'record':{'pid':987654321,'start_ticks':123,'formed_client_authority_sha256':H(9)},'pidfd':None}
 item['line']=FakeLine(item)
 def start(*args,**kwargs):S.OWNED.append(item);return item
 with mock.patch.object(S,'start_formed_client',side_effect=start) as launch,mock.patch.object(S,'owned_identity',return_value=item['record']),mock.patch.object(F,'readonly_close',side_effect=lambda i,u,p=None:p) as close:
  yield item,launch,close

def child_input(directory,sequence=0,**override):
 value={'schema':'cec-formed-readonly-request-v1','sequence':sequence,'runtime_plan_sha256':S.PLAN['plan_sha256'],
  'input_sha256':S.PLAN['input_sha256'],'deadline_ns':S.now_ns()+F.NS,'created_ns':S.now_ns(),
  'address':'127.0.0.1:1234','body':{'operation':'get_health'},'info':False,
  'parent':{k:S.process(os.getppid())[k] for k in ('pid','start_ticks')},'namespace':{'net':7,'user':8}}
 value.update(override);raw=S.encoded(value);path=directory/f'formed-readonly-{sequence:05}.json';S.new_file(path,raw)
 return path,S.sha(raw)

@contextlib.contextmanager
def leaf():
 with parent_context() as x:
  a=object.__new__(S.FormedClientAuthority);a._sha=H(9);a._net=3;a._user=4
  with mock.patch.object(S.FormedClientAuthority,'check',return_value={'namespace':x.own['namespace']}):
   yield x,a

class TransportTests(unittest.TestCase):
 def test_real_live_lease_is_required(self):
  with parent_context() as x:
   x.client.check();x.phases.state='fresh'
   with self.assertRaisesRegex(F.Failure,'F01_READONLY_LIVE_LEASE'):x.client.check()
   x.phases.state='live';x.phases.active.assert_held(x.run)

 def test_closed_unused_client_never_checks_or_creates(self):
  with parent_context() as x:
   before=set(x.directory.iterdir());x.client.close(S.now_ns()+F.NS)
   with mock.patch.object(x.phases,'check') as check,self.assertRaisesRegex(F.Failure,'F01_READONLY_CLOSED'):x.client.request('bad',{},deadline_ns=S.now_ns()+F.NS)
   check.assert_not_called();self.assertEqual(set(x.directory.iterdir()),before)

 def test_two_distinct_retained_requests_use_one_server(self):
  with parent_context() as x,fake_server(x) as (_,launch,_):
   for _ in range(2):self.assertEqual(x.client.request('127.0.0.1:1234',{'operation':'get_health'},deadline_ns=S.now_ns()+F.NS),RESPONSE)
   self.assertEqual(launch.call_count,1);self.assertEqual(x.client.sequence,2)
   self.assertEqual(len(list(x.directory.glob('formed-readonly-*.observation.json'))),2)
   x.client.close(S.now_ns()+F.NS);self.assertTrue(x.client.closed)

 def test_server_lifetime_is_not_first_request_deadline(self):
  with parent_context() as x,fake_server(x) as (_,launch,_):
   until=S.now_ns()+F.NS
   x.client.request('127.0.0.1:1234',{'operation':'get_health'},deadline_ns=until)
   self.assertEqual(launch.call_args.kwargs,{'server_deadline_ns':S.PLAN['work_deadline_ns']})
   self.assertGreater(x.client.server_deadline_ns,until)

 def test_original_enclosing_lifetime_survives_temporary_scope(self):
  with parent_context() as x:
   until=S.now_ns()+5*F.NS
   with S.deadline_scope(until):
    client=F.ReadOnlyClient(x.phases,x.client.holder,3,4)
   with fake_server(x) as (_,launch,_):
    client.request('127.0.0.1:1234',{'operation':'get_health'},deadline_ns=S.now_ns()+F.NS)
    self.assertEqual(launch.call_args.kwargs,{'server_deadline_ns':until})
    with self.assertRaisesRegex(F.Failure,'F01_READONLY_DEADLINE'):
     client.request('127.0.0.1:1234',{'operation':'get_health'},deadline_ns=until+1)

 def test_expired_enclosing_lifetime_rejected_before_holder_read(self):
  with parent_context() as x,mock.patch.object(S,'CALL_DEADLINE_NS',S.now_ns()-1),mock.patch.object(S,'_namespace_holder') as holder:
   with self.assertRaisesRegex(F.Failure,'F01_READONLY_SERVER_DEADLINE'):
    F.ReadOnlyClient(x.phases,x.client.holder,3,4)
   holder.assert_not_called()

 def test_consumed_claim_survives_failed_start_and_prevents_retry(self):
  with parent_context() as x,mock.patch.object(S,'start_formed_client',side_effect=RuntimeError('PRIMARY')):
   with self.assertRaisesRegex(RuntimeError,'PRIMARY'):x.client.request('127.0.0.1:1234',{'operation':'get_health'},deadline_ns=S.now_ns()+F.NS)
   self.assertTrue((x.directory/'formed-readonly-00000.json').is_file());self.assertEqual(x.client.sequence,1)
   with self.assertRaisesRegex(F.Failure,'F01_READONLY_CLOSED'):x.client.request('127.0.0.1:1234',{'operation':'get_health'},deadline_ns=S.now_ns()+F.NS)

 def test_claim_directory_sync_failure_consumes_ordinal_before_launch(self):
  with parent_context() as x,mock.patch.object(S,'start_formed_client') as launch:
   original=F.former_new_file
   def fail(runtime,path,raw):
    original(runtime,path,raw)
    raise OSError('PUBLIC_SYNC_FAILURE')
   with mock.patch.object(F,'former_new_file',side_effect=fail),self.assertRaisesRegex(OSError,'PUBLIC_SYNC_FAILURE'):
    x.client.request('127.0.0.1:1234',{'operation':'get_health'},deadline_ns=S.now_ns()+F.NS)
   launch.assert_not_called();self.assertTrue(x.client.closed);self.assertEqual(x.client.sequence,1)
   self.assertTrue((x.directory/'formed-readonly-00000.json').exists())

 def test_preflight_failure_is_terminal_and_has_no_child(self):
  with parent_context() as x,mock.patch.object(S,'start_formed_client') as launch:
   with self.assertRaises(S.Failure):x.client.request('127.0.0.1:1234',{'operation':'submit_payment'},deadline_ns=S.now_ns()+F.NS)
   self.assertTrue(x.client.closed);launch.assert_not_called()

 def test_independent_artifact_control_and_storage_caps(self):
  for attr,count,body in [('artifacts',F.MAX_ARTIFACT_CALLS,{'operation':'get_artifact','kind':'receipt','tx_id_hex':H(1)}),('controls',F.MAX_CONTROL_CALLS,{'operation':'get_health'}),('retained',F.MAX_CONTROL_BYTES,{'operation':'get_health'})]:
   with self.subTest(attr=attr),parent_context() as x,mock.patch.object(S,'start_formed_client') as launch:
    setattr(x.client,attr,count)
    with self.assertRaisesRegex(F.Failure,'F01_READONLY_BOUND'):x.client.request('127.0.0.1:1234',body,deadline_ns=S.now_ns()+F.NS)
    launch.assert_not_called()

 def test_response_child_pin_sequence_unknown_field_or_timestamp_mutation_fails(self):
  for key,value in [('child',{'pid':1,'start_ticks':123}),('sha256',H(8)),('input_sha256',H(8)),('sequence',True),('started_ns',1),('extra',0)]:
   with self.subTest(key=key),parent_context() as x,fake_server(x) as (item,_,close):
    item['line'].mutate=lambda r:r.update({key:value})
    with self.assertRaises(F.Failure):x.client.request('127.0.0.1:1234',{'operation':'get_health'},deadline_ns=S.now_ns()+F.NS)
    self.assertTrue(x.client.closed);self.assertEqual(close.call_count,1)

 def test_lease_recheck_after_response_detects_phase_change(self):
  with parent_context() as x,fake_server(x) as (item,_,close):
   item['line'].mutate=lambda _:setattr(x.phases,'state','fresh')
   with self.assertRaisesRegex(F.Failure,'F01_READONLY_LIVE_LEASE'):x.client.request('127.0.0.1:1234',{'operation':'get_health'},deadline_ns=S.now_ns()+F.NS)
   self.assertEqual(close.call_count,1);x.phases.state='live'

 def test_caller_deadline_cannot_extend_parent_scope(self):
  with parent_context() as x,mock.patch.object(S,'CALL_DEADLINE_NS',S.now_ns()+F.NS),mock.patch.object(S,'start_formed_client') as launch:
   with self.assertRaisesRegex(F.Failure,'F01_READONLY_DEADLINE'):x.client.request('127.0.0.1:1234',{'operation':'get_health'},deadline_ns=S.now_ns()+2*F.NS)
   launch.assert_not_called()

 def test_child_raw_success_and_input_hash_context(self):
  with leaf() as (x,a),mock.patch.object(S,'formed_request',return_value=RESPONSE):
   p,h=child_input(x.directory);reply,artifact=F.readonly_child(p,h,a)
   self.assertEqual(reply['input_sha256'],h);self.assertEqual(reply['child']['pid'],os.getpid());self.assertFalse(artifact)
   self.assertEqual(p.with_suffix('.response').read_bytes(),RESPONSE)

 def test_child_unknown_fields_wrong_plan_parent_and_endpoint_fail_before_request(self):
  for override in ({'extra':1},{'runtime_plan_sha256':H(6)},{'parent':{'pid':1,'start_ticks':1}},{'address':'127.0.0.1:9999'},{'sequence':True}):
   with self.subTest(override=override),leaf() as (x,a),mock.patch.object(S,'formed_request') as call:
    p,h=child_input(x.directory,**override)
    with self.assertRaises(Exception):F.readonly_child(p,h,a)
    call.assert_not_called()

 def test_child_transient_is_empty_response_and_fixed_reason_not_absence(self):
  with leaf() as (x,a),mock.patch.object(S,'formed_request',side_effect=S.Failure('API_CONNECTION_REFUSED')):
   p,h=child_input(x.directory);r,_=F.readonly_child(p,h,a)
   self.assertEqual(r['reason'],'API_CONNECTION_REFUSED');self.assertEqual(r['bytes'],0);self.assertEqual(p.with_suffix('.response').read_bytes(),b'')

 def test_child_fatal_error_preserved_and_no_response_created(self):
  error=S.Failure('AUTHORITY_CHANGED')
  with leaf() as (x,a),mock.patch.object(S,'formed_request',side_effect=error):
   p,h=child_input(x.directory)
   with self.assertRaises(S.Failure) as caught:F.readonly_child(p,h,a)
   self.assertIs(caught.exception,error);self.assertFalse(p.with_suffix('.response').exists())

 def test_child_closed_path_and_deadline_refused(self):
  with leaf() as (x,a),mock.patch.object(S,'formed_request') as call:
   p,h=child_input(x.directory,deadline_ns=S.now_ns()-1)
   with self.assertRaises(F.Failure):F.readonly_child(p,h,a)
   with self.assertRaises(F.Failure):F.readonly_child(x.directory/'arbitrary.json',h,a)
   call.assert_not_called()

 def test_cleanup_preserves_primary_and_attempts_all_descriptors(self):
  primary=RuntimeError('PRIMARY');streams=[mock.Mock(closed=False) for _ in range(5)]
  for stream in streams:stream.close.side_effect=OSError('CLOSE')
  item={'stdout':streams[0],'stderr':streams[1],'child':SimpleNamespace(stdin=streams[2],stdout=streams[3],stderr=streams[4]),'pidfd':987654321}
  with mock.patch.object(F,'S',S),mock.patch.object(S,'send_signal',side_effect=RuntimeError('SIGNAL')),mock.patch.object(F.os,'close',side_effect=OSError('FD')):
   self.assertIs(F.readonly_close(item,1,primary),primary)
  for stream in streams:stream.close.assert_called_once()
  self.assertIsNone(item['pidfd'])

 def test_server_rejects_duplicate_ordinal_before_second_exchange(self):
  with leaf() as (x,a):
   p,h=child_input(x.directory);v=json.loads(p.read_bytes());r={'op':'request','path':str(p),'sha256':h,'deadline_ns':v['deadline_ns']}
   line=SimpleNamespace(send=mock.Mock(),receive=mock.Mock(side_effect=[r,r]))
   with mock.patch.object(S,'Line',return_value=line),mock.patch.object(S,'formed_request',return_value=RESPONSE) as call,self.assertRaisesRegex(F.Failure,'F01_READONLY_SEQUENCE'):F.readonly_server(a)
   self.assertEqual(call.call_count,1)

 def test_server_refuses_nonrequest_and_wrong_declared_input_hash(self):
  for change in ({'op':'submit'},{'sha256':H(8)}):
   with leaf() as (x,a):
    p,h=child_input(x.directory);v=json.loads(p.read_bytes());r={'op':'request','path':str(p),'sha256':h,'deadline_ns':v['deadline_ns'],**change}
    line=SimpleNamespace(send=mock.Mock(),receive=lambda _:r)
    with mock.patch.object(S,'Line',return_value=line),mock.patch.object(S,'formed_request') as call,self.assertRaises(F.Failure):F.readonly_server(a)
    call.assert_not_called()

 def test_native_helper_still_requires_independent_qualifications(self):
  with mock.patch.object(F,'F01_INSPECTOR_QUALIFICATION_SHA256',None),mock.patch.object(F,'bootstrap') as bootstrap,self.assertRaises(F.Failure):F.helper_entry(['--formed-readonly-server','/public',H(1),'3','4',H(2)])
  bootstrap.assert_not_called()

 def test_exact_helper_entry_dispatch_and_argument_refusals(self):
  with parent_context() as x,contextlib.ExitStack() as st:
   for name,value in [('qualification_required',None),('install_signals',None)]:
    st.enter_context(mock.patch.object(F if name=='qualification_required' else S,name,return_value=value))
   st.enter_context(mock.patch.object(F,'ENTRY_DEPENDENCIES',{}))
   st.enter_context(mock.patch.object(F,'captured',return_value=b'public'))
   st.enter_context(mock.patch.object(F,'bootstrap',return_value=S.CONTRACT))
   st.enter_context(mock.patch.object(S,'context_from_plan'))
   with mock.patch.object(S,'FormedClientAuthority',return_value='public-typed-fixture') as authority,mock.patch.object(F,'readonly_server') as server:
    F.helper_entry(['--formed-readonly-server',str(x.directory),H(1),'3','4',H(9)])
    authority.assert_called_once_with(3,4,H(9));server.assert_called_once_with('public-typed-fixture')
    for tail in (['3','3',H(9)],['3','4','bad'],['3','4',H(9),'extra']):
     with self.assertRaisesRegex(F.Failure,'F01_READONLY_ARGUMENTS'):F.helper_entry(['--formed-readonly-server',str(x.directory),H(1),*tail])

 def test_server_own_artifact_budget_is_independent_of_parent(self):
  with leaf() as (x,a):
   op={'operation':'get_artifact','tx_id_hex':H(1),'kind':'receipt'}
   requests=[]
   for n in (0,1):
    p,h=child_input(x.directory,n,body=op);v=json.loads(p.read_bytes())
    requests.append({'op':'request','path':str(p),'sha256':h,'deadline_ns':v['deadline_ns']})
   line=SimpleNamespace(send=mock.Mock(),receive=mock.Mock(side_effect=requests))
   with mock.patch.object(F,'MAX_ARTIFACT_CALLS',1),mock.patch.object(S,'Line',return_value=line),mock.patch.object(S,'formed_request',return_value=RESPONSE) as call,self.assertRaisesRegex(F.Failure,'F01_READONLY_BOUND'):F.readonly_server(a)
   self.assertEqual(call.call_count,1)

 def test_real_public_pipe_server_request_and_ordinary_reap(self):
  with parent_context() as x:
   config=x.directory/'public-server.json';S.new_file(config,S.encoded(S.PLAN))
   child=subprocess.Popen([sys.executable,'-I','-B',str(Path(__file__).resolve()),'--public-server',str(x.directory)],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
   item=None
   try:
    identity=S.process(child.pid);record={**identity,'label':'public-formed-server','reaped':False,'exit_code':None,'signals':[],'formed_client_authority_sha256':H(9)}
    item={'child':child,'record':record,'pidfd':os.pidfd_open(child.pid),'stdout':None,'stderr':None,'line':S.Line(child.stdout.fileno(),child.stdin.fileno())}
    S.OWNED.append(item)
    with mock.patch.object(S,'start_formed_client',return_value=item),mock.patch.object(S,'check_logs'):
     first_until=S.now_ns()+2*F.NS
     raw=x.client.request('127.0.0.1:1234',{'operation':'get_health'},deadline_ns=first_until)
     self.assertEqual(raw,RESPONSE)
     time.sleep(max(0,(first_until-S.now_ns())/F.NS)+0.02)
     self.assertGreater(S.now_ns(),first_until)
     self.assertEqual(x.client.request('127.0.0.1:1234',{'operation':'get_health'},
       deadline_ns=S.now_ns()+2*F.NS),RESPONSE)
     x.client.close(S.now_ns()+2*F.NS)
    self.assertEqual(record['exit_code'],0);self.assertTrue(record['reaped']);self.assertTrue(record['identity_absent'])
    print('PUBLIC_READONLY_CHILD_CLOSED '+json.dumps(record,sort_keys=True),flush=True)
   finally:
    if child.poll() is None:child.kill();child.wait(timeout=3)
    for stream in (child.stdin,child.stdout,child.stderr):
     if stream and not stream.closed:stream.close()
    if item and item['pidfd'] is not None:os.close(item['pidfd']);item['pidfd']=None


def public_server(directory):
 # Structural authority substitute is confined to this public test entrypoint.
 F.S=S;S.DIRECTORY=directory;S.PLAN=json.loads((directory/'public-server.json').read_bytes());S.CONTRACT=SimpleNamespace(kind='formed-withholding',checkpoint_limit=4096)
 S.MODULES['cec-net-exec.py']=E;S.CALL_DEADLINE_NS=None;S.OWNED=[]
 a=object.__new__(S.FormedClientAuthority);a._net=3;a._user=4;a._sha=H(9)
 with mock.patch.object(S.FormedClientAuthority,'check',return_value={'namespace':{'net':7,'user':8}}),mock.patch.object(S,'formed_request',return_value=RESPONSE),mock.patch.object(S,'check_logs'):
  F.readonly_server(a)
if __name__=='__main__':
 if len(sys.argv)==3 and sys.argv[1]=='--public-server':public_server(Path(sys.argv[2]));raise SystemExit(0)
 result=unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(TransportTests))
 raise SystemExit(0 if result.wasSuccessful() and not result.skipped else 1)
