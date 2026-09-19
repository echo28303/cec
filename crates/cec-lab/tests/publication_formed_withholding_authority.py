#!/usr/bin/env python3
"""Public F01 authority/transport components; no native experiment or real oracle.

Host nsfs fds and loopback HTTP bytes are real. Isolated mapping, dropped caps,
namespace lineage and native run contexts are explicit structural fixtures.
"""
import contextlib
import copy
import importlib.util
import json
import os
from pathlib import Path
import socket
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest import mock
ROOT=Path(__file__).resolve().parents[3]
def load(name,path):
 s=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(s);sys.modules[name]=m;s.loader.exec_module(m);return m
C=load('f01_authority_existing',ROOT/'crates/cec-lab/tests/publication_formed_withholding_controller.py')
F,S,H=C.F,C.S,C.H
E=load('f01_authority_exec',ROOT/'scripts/cec-net-exec.py')
S.MODULES['cec-net-exec.py']=E

def contract(kind='formed-withholding'):
 names={'formed-withholding':S.RuntimeContract.FORMED_WITHHOLDING_SOURCES,'publication':S.RuntimeContract.PUBLICATION_SOURCES,'concurrent':S.RuntimeContract.CONCURRENT_SOURCES}.get(kind,())
 return S.RuntimeContract(kind,extra_sources={n:H(1) for n in names})

@contextlib.contextmanager
def authority_context():
 with tempfile.TemporaryDirectory(prefix='cec-f01-authority-') as tmp,contextlib.ExitStack() as st:
  d=Path(tmp);ns=S.namespaces();parent=S.process(os.getppid());owner=S.process(os.getpid())
  net=st.enter_context(open('/proc/self/ns/net','rb'));user=st.enter_context(open('/proc/self/ns/user','rb'))
  descriptors={k:S.probe_descriptor(fd,k,ns[k]) for k,fd in [('net',net.fileno()),('user',user.fileno())]}
  a={'schema':'cec-formed-client-authority-v1','role':'client','plan_sha256':H(2),'input_sha256':H(3),
     'parent':{k:parent[k] for k in ('pid','start_ticks')},'owner':{k:owner[k] for k in ('pid','start_ticks')},'namespace':ns,'descriptors':descriptors}
  plan={'plan_sha256':H(2),'input_sha256':H(3),'resources':{'cgroup':E.cgroup()},'routes':{'roster':[]},'work_deadline_ns':S.now_ns()+60*F.NS}
  for k,v in [('DIRECTORY',d),('PLAN',plan),('CONTRACT',contract()),('OWNED',[]),('CALL_DEADLINE_NS',None)]:st.enter_context(mock.patch.object(S,k,v))
  st.enter_context(mock.patch.object(F,'S',S));st.enter_context(mock.patch.object(S,'isolated',return_value=ns))
  original=E.small
  def small(path,maximum=65536):
   if path=='/proc/self/status':return b'CapInh: 0000000000000000\nCapPrm: 0000000000000000\nCapEff: 0000000000000000\nCapAmb: 0000000000000000\nNoNewPrivs: 1\n'
   return original(path,maximum)
  st.enter_context(mock.patch.object(E,'small',side_effect=small))
  st.enter_context(mock.patch.object(S,'namespaces',side_effect=AssertionError('remote namespace path forbidden')))
  S.new_file(d/'namespace-client.json',S.encoded({'role':'client','owner':a['owner'],'namespace':ns}))
  S.new_file(d/'namespace-bridge.json',S.encoded({'role':'bridge','owner':a['parent'],'namespace':ns}))
  path=d/'formed-client-authority.json'
  def write(value):
   if path.exists():path.chmod(0o600)
   raw=S.encoded(value);path.write_bytes(raw);path.chmod(0o400);return S.sha(raw)
  yield SimpleNamespace(directory=d,plan=plan,value=a,net=net.fileno(),user=user.fileno(),write=write,pin=write(a),stack=st)

@contextlib.contextmanager
def http_reply(raw,header=None):
 listener=socket.socket();listener.bind(('127.0.0.1',0));listener.listen(1);listener.settimeout(3)
 received=[];errors=[]
 def serve():
  try:
   conn,_=listener.accept()
   with conn:
    conn.settimeout(2);request=b''
    while b'\r\n\r\n' not in request:request+=conn.recv(4096)
    head,body=request.split(b'\r\n\r\n',1);length=int([r.split(b':',1)[1] for r in head.split(b'\r\n') if r.lower().startswith(b'content-length:')][0])
    while len(body)<length:body+=conn.recv(4096)
    received.append((head,body))
    outgoing=header if header is not None else b'HTTP/1.1 200 OK\r\nContent-Length: '+str(len(raw)).encode()+b'\r\n\r\n'+raw
    conn.sendall(outgoing)
  except Exception as e:errors.append(type(e).__name__)
 thread=threading.Thread(target=serve);thread.start()
 try:yield '127.0.0.1:'+str(listener.getsockname()[1]),received
 finally:
  thread.join(4);listener.close();assert not thread.is_alive(), 'public server thread unclosed'
  assert not errors,errors

@contextlib.contextmanager
def exchange(x,address):
 x.plan['routes']['roster']=[{'api':address,'abci':address}]
 routing=SimpleNamespace(loopback_port=lambda v:int(v.rsplit(':',1)[1]))
 original=S.mod
 with mock.patch.object(S,'mod',side_effect=lambda n:routing if n=='routing' else original(n)),mock.patch.object(S,'remaining',return_value=1),mock.patch.object(S,'check_logs'):
  yield

class AuthorityTests(unittest.TestCase):
 def test_real_nsfs_witnesses_pass_without_remote_holder_ns_read(self):
  with authority_context() as x:
   a=S.FormedClientAuthority(x.net,x.user,x.pin)
   self.assertEqual(a.check()['owner'],x.value['owner'])

 def test_wrong_schema_role_plan_input_and_unknown_field_refused(self):
  for key,bad in [('schema','cec-namespace-probe-authority-v1'),('role','v000'),('plan_sha256',H(7)),('input_sha256',H(7)),('extra',1)]:
   with self.subTest(key=key),authority_context() as x:
    a=copy.deepcopy(x.value);a[key]=bad
    with self.assertRaises(S.Failure):S.FormedClientAuthority(x.net,x.user,x.write(a))

 def test_holder_parent_descriptor_or_self_context_mutation_refused(self):
  for key in ('owner','parent','descriptors','namespace'):
   with self.subTest(key=key),authority_context() as x:
    a=copy.deepcopy(x.value)
    if key in ('owner','parent'):a[key]['start_ticks']+=1
    elif key=='descriptors':a[key]['net']['inode']+=1
    else:a[key]['net']+=1
    with self.assertRaises(Exception):S.FormedClientAuthority(x.net,x.user,x.write(a))

 def test_equal_swapped_and_closed_descriptors_refused(self):
  with authority_context() as x:
   for n,u in ((x.net,x.net),(x.user,x.net),(-1,x.user)):
    with self.subTest(n=n,u=u),self.assertRaises(Exception):S.FormedClientAuthority(n,u,x.pin)

 def test_authority_bytes_rechecked_each_request(self):
  with authority_context() as x:
   a=S.FormedClientAuthority(x.net,x.user,x.pin);v=copy.deepcopy(x.value);v['input_sha256']=H(8);x.write(v)
   with self.assertRaisesRegex(S.Failure,'PROBE_AUTHORITY_PIN'):a.check()

 def test_capabilities_and_cgroup_remain_required(self):
  with authority_context() as x:
   original=E.small
   with mock.patch.object(E,'small',side_effect=lambda p,m=65536:b'bad' if p=='/proc/self/status' else original(p,m)),self.assertRaisesRegex(S.Failure,'PROBE_DROPPED_CAPABILITIES_REQUIRED'):S.FormedClientAuthority(x.net,x.user,x.pin)
   x.plan['resources']['cgroup']='/forged'
   with self.assertRaisesRegex(S.Failure,'PROBE_PARENT_OR_HOLDER_CGROUP'):S.FormedClientAuthority(x.net,x.user,x.pin)

 def test_old_publication_and_validator_gates_stay_closed_to_formed(self):
  with authority_context() as x,mock.patch.object(S,'read',side_effect=AssertionError('no downstream read')):
   for action in (lambda:S.PublicationClientAuthority(x.net,x.user,x.pin),lambda:S.start_publication_client('publication-control-server',None,x.net,x.user,'--control-server'),lambda:S.dropped_probe_role('client',x.net,x.user,x.pin),lambda:S.probe_holder('client',None,x.net,x.user)):
    with self.assertRaises(S.Failure):action()

 def test_untyped_subclass_publication_authority_and_wrong_kind_rejected(self):
  class Derived(S.FormedClientAuthority):pass
  with authority_context() as x:
   good=S.FormedClientAuthority(x.net,x.user,x.pin)
   for bad in ({},object(),object.__new__(S.PublicationClientAuthority),object.__new__(Derived)):
    with self.assertRaisesRegex(S.Failure,'FORMED_CLIENT_TYPED_AUTHORITY'):S.formed_client_authority(bad)
   for kind in ('publication','smoke','concurrent'):
    with mock.patch.object(S,'CONTRACT',contract(kind)),self.assertRaises(S.Failure):good.check()

 def test_starter_exact_entry_tag_witness_fds_and_one_use(self):
  with authority_context() as x:
   (x.directory/'formed-client-authority.json').unlink();x.plan['input']={'tool_images':{'python':{'sha256':H(4)}}}
   observed={k:x.value[k] for k in ('owner','namespace','descriptors')};calls=[]
   def start(label,net,user,argv,pin,**kw):
    self.assertEqual(label,'formed-readonly-server');self.assertEqual(pin,H(4));self.assertTrue(kw['interactive'])
    self.assertEqual(argv[0],'--formed-readonly-server')
    self.assertEqual(tuple(argv[1:3]),kw['witness_fds'])
    for fd in kw['witness_fds']:os.fstat(fd)
    calls.append(argv);return {'record':{}}
   with mock.patch.object(S,'_namespace_holder',return_value=observed),mock.patch.object(S,'inner_args',side_effect=lambda *a:list(a)),mock.patch.object(S,'start_exec',side_effect=start):
    item=S.start_formed_client(None,x.net,x.user)
    self.assertEqual(item['record']['formed_client_authority_sha256'],S.sha((x.directory/'formed-client-authority.json').read_bytes()))
    with self.assertRaises(FileExistsError):S.start_formed_client(None,x.net,x.user)
   self.assertEqual(len(calls),1)
   for fd in calls[0][1:3]:
    with self.assertRaises(OSError):os.fstat(fd)

 def test_failed_start_preserves_primary_after_both_witness_closes_fail(self):
  with authority_context() as x:
   (x.directory/'formed-client-authority.json').unlink();x.plan['input']={'tool_images':{'python':{'sha256':H(4)}}}
   observed={k:x.value[k] for k in ('owner','namespace','descriptors')};closed=[];original=os.close
   primary=RuntimeError('PUBLIC_START_FAILURE')
   def fail_close(fd):
    closed.append(fd);original(fd);raise OSError('PUBLIC_CLOSE_FAILURE')
   with mock.patch.object(S,'_namespace_holder',return_value=observed),mock.patch.object(S,'inner_args',side_effect=lambda *a:list(a)),mock.patch.object(S,'start_exec',side_effect=primary):
    # new_file closes its own fd before witness cleanup is patched.
    new_file=S.new_file
    def create(*args,**kwargs):
     new_file(*args,**kwargs)
     return None
    with mock.patch.object(S,'new_file',side_effect=create):
     # Only witness closes use the injected error, not the authority file close.
     dup=os.dup;witnesses=[]
     def duplicate(fd):
      v=dup(fd);witnesses.append(v);return v
     def selected_close(fd):
      return fail_close(fd) if fd in witnesses else original(fd)
     with mock.patch.object(S.os,'dup',side_effect=duplicate),mock.patch.object(S.os,'close',side_effect=selected_close):
      with self.assertRaises(RuntimeError) as caught:S.start_formed_client(None,x.net,x.user)
      self.assertIs(caught.exception,primary)
   self.assertEqual(len(closed),2)
   self.assertEqual(len(getattr(primary,'cec_lease_close_errors',())),2)

 def test_starter_rejects_other_contract_before_holder_or_files(self):
  for kind in ('publication','smoke','concurrent'):
   with mock.patch.object(S,'CONTRACT',contract(kind)),mock.patch.object(S,'_namespace_holder') as holder,self.assertRaises(S.Failure):S.start_formed_client(None,3,4)
   holder.assert_not_called()

 def test_fixed_readonly_operations_exclude_submission_release_and_extra_fields(self):
  allowed=[{'operation':'get_health'},{'operation':'get_checkpoint','height':4096},{'operation':'get_payment_status','tx_id_hex':H(4)}]
  allowed += [{'operation':'get_artifact','tx_id_hex':H(4),'kind':k} for k in ('payment','reservation_certificate','publish_vote','receipt')]
  for op in allowed:S.formed_request_operation(op,4096)
  for op in ({'operation':'submit_payment','payment_b64':'AA=='},{'operation':'broadcast_tx_sync'},{'operation':'get_network'}, {'operation':'get_artifact','tx_id_hex':H(4),'kind':'secret'}, {'operation':'get_payment_status','tx_id_hex':'bad'}, {'operation':'get_checkpoint','height':True}, {**allowed[0],'extra':1}):
   with self.subTest(op=op),self.assertRaises(S.Failure):S.formed_request_operation(op,4096)

 def test_nonroster_destination_refused_before_socket(self):
  with authority_context() as x:
   a=S.FormedClientAuthority(x.net,x.user,x.pin)
   with mock.patch.object(S.socket,'socket') as sock,self.assertRaisesRegex(S.Failure,'API_FIXED_DESTINATION'):S.formed_request('127.0.0.1:1',{'operation':'get_health'},time.monotonic()+1,authority=a)
   sock.assert_not_called()

 def test_actual_loopback_preserves_raw_body_and_unavailable(self):
  for raw in (b'{ "ok": true, "code": null, "data": {"public": 1} }',b'{"ok":false,"code":"UNAVAILABLE","data":null}'):
   with authority_context() as x,http_reply(raw) as (address,received),exchange(x,address):
    a=S.FormedClientAuthority(x.net,x.user,x.pin);op={'operation':'get_artifact','kind':'receipt','tx_id_hex':H(6)}
    result=S.formed_request(address,op,time.monotonic()+2,authority=a)
    self.assertEqual(result,raw);self.assertEqual(json.loads(received[0][1]),op)
    self.assertTrue(received[0][0].startswith(b'POST /v0 HTTP/1.1'))

 def test_native_artifact_not_found_envelope_is_retained_only_for_artifacts(self):
  raw=b'{"ok":false,"code":"NOT_FOUND","data":null}'
  with authority_context() as x,http_reply(raw) as (address,_),exchange(x,address):
   a=S.FormedClientAuthority(x.net,x.user,x.pin)
   self.assertEqual(S.formed_request(address,{'operation':'get_artifact','kind':'receipt','tx_id_hex':H(6)},time.monotonic()+1,authority=a),raw)
  with authority_context() as x,http_reply(raw) as (address,_),exchange(x,address):
   a=S.FormedClientAuthority(x.net,x.user,x.pin)
   with self.assertRaisesRegex(S.Failure,'API_REJECTED'):S.formed_request(address,{'operation':'get_health'},time.monotonic()+1,authority=a)

 def test_actual_loopback_rejects_unknown_envelope_and_error(self):
  for raw in (b'{"ok":true,"code":null,"data":{},"extra":1}',b'{"ok":false,"code":"UNSUPPORTED","data":null}',b'{"ok":1,"code":null,"data":{}}'):
   with authority_context() as x,http_reply(raw) as (address,_),exchange(x,address):
    a=S.FormedClientAuthority(x.net,x.user,x.pin)
    with self.assertRaises(S.Failure):S.formed_request(address,{'operation':'get_health'},time.monotonic()+1,authority=a)

 def test_actual_loopback_rejects_oversized_or_trailing_body(self):
  for header in (b'HTTP/1.1 200 OK\r\nContent-Length: 65537\r\n\r\nx',b'HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\n{}'):
   with authority_context() as x,http_reply(b'',header) as (address,_),exchange(x,address):
    a=S.FormedClientAuthority(x.net,x.user,x.pin)
    with self.assertRaises(S.Failure):S.formed_request(address,{'operation':'get_health'},time.monotonic()+1,authority=a)

 def test_request_caps_and_postexchange_authority_recheck(self):
  with authority_context() as x:
   x.plan['routes']['roster']=[{'api':'127.0.0.1:1234','abci':'127.0.0.1:1235'}];a=S.FormedClientAuthority(x.net,x.user,x.pin)
   started=time.monotonic()
   with mock.patch.object(S,'_request_http',return_value=b'{}') as req:
    S.formed_request('127.0.0.1:1234',{'operation':'get_health'},started+100,authority=a)
    self.assertLessEqual(req.call_args.args[2]-started,1.1)
   def mutate(*_):
    v=copy.deepcopy(x.value);v['plan_sha256']=H(8);x.write(v);return b'{}'
   with mock.patch.object(S,'_request_http',side_effect=mutate),self.assertRaises(S.Failure):S.formed_request('127.0.0.1:1234',{'operation':'get_health'},time.monotonic()+1,authority=a)

 def test_info_uses_distinct_authority_and_retains_two_second_cap(self):
  with authority_context() as x:
   a=S.FormedClientAuthority(x.net,x.user,x.pin);begin=time.monotonic()
   with mock.patch.object(S,'_request_info',return_value={'height':0,'state_hash_hex':H(0)}) as req:
    self.assertEqual(S.formed_request_info('public',begin+100,authority=a)['height'],0)
    self.assertLessEqual(req.call_args.args[1]-begin,2.1)
   with self.assertRaises(S.Failure):S.request_info('public',time.monotonic()+1,publication_authority=a)

class PublicationExchangeTests(unittest.TestCase):
 def test_unchanged_publication_body_and_transient_semantics(self):
  for raw,expected in ((b'{"ok":true,"code":null,"data":{"public":1}}',{'public':1}),
                       (b'{"ok":false,"code":"UNAVAILABLE","data":null}',None)):
   with authority_context() as x,http_reply(raw) as (address,_),exchange(x,address):
    value=copy.deepcopy(x.value);value['schema']='cec-namespace-probe-authority-v1'
    S.new_file(x.directory/'probe-authority-client.json',S.encoded(value))
    with mock.patch.object(S,'CONTRACT',contract('publication')):
     a=S.PublicationClientAuthority(x.net,x.user,S.sha(S.encoded(value)))
     if expected is None:
      with self.assertRaisesRegex(S.Failure,'^API_UNAVAILABLE$'):S.request(address,{'operation':'get_health'},time.monotonic()+1,publication_authority=a)
     else:self.assertEqual(S.request(address,{'operation':'get_health'},time.monotonic()+1,publication_authority=a),expected)

if __name__=='__main__':
 result=unittest.TextTestRunner(verbosity=2).run(unittest.TestSuite([unittest.defaultTestLoader.loadTestsFromTestCase(c) for c in (AuthorityTests,PublicationExchangeTests)]))
 raise SystemExit(0 if result.wasSuccessful() and not result.skipped else 1)
