#!/usr/bin/env python3
"""Public contract/entry/timing tests; no native launch, proof or A4 acceptance."""
from __future__ import annotations
import contextlib
import copy
import hashlib
import importlib.util
import json
import io
import os
from pathlib import Path
import sys
import tempfile
import time
import types
import unittest
from unittest.mock import patch
ROOT=Path(__file__).resolve().parents[3]
def load(name,path):
 spec=importlib.util.spec_from_file_location(name,path);value=importlib.util.module_from_spec(spec);sys.modules[name]=value;spec.loader.exec_module(value);return value
K=load('publication_contract_component',ROOT/'scripts/ironwood-publication-namespace.py')
S=load('publication_runtime_component',ROOT/'scripts/ironwood-native-namespace-smoke.py')
F=load('publication_resources_component',ROOT/'scripts/cec-net-forwarder.py')
E=load('publication_exec_component',ROOT/'scripts/cec-net-exec.py')
S.MODULES['cec-net-exec.py']=E
CENSUS=None
class Tests(unittest.TestCase):
 def setUp(self):
  self.prior=K.S;K.S=S;self.addCleanup(setattr,K,'S',self.prior)
  self.sha=hashlib.sha256(K.SELF.read_bytes()).hexdigest()
  self.plan={'plan_sha256':'12'*32,'input':{'run_id':'ab'*16,'manifest_sha256':'cd'*32,'config_hash_hex':'ef'*32,
       'mode':'cec','build_freeze':{'sha256':K.RUNTIME_BUILD_SHA}},'resources':{'cgroup':'/public'}}
  self.value={'schema':'cec-publication-namespace-freeze-v1','runtime_plan_sha256':self.plan['plan_sha256'],
       'controller_sha256':self.sha,'run_id':'ab'*16,'manifest_sha256':'cd'*32,'network_id':'33'*32,
       'config_hash':'ef'*32,'profile_id':'CEC-IRONWOOD-V3','source_commit':K.RUNTIME_COMMIT,
       'sources':{**K.PINS,'ironwood-native-namespace-smoke.py':K.BASE_SHA,K.SELF.name:self.sha,**K.HELD_INPUTS},
       'fixture_build':{'path':'/public/build.json','sha256':K.FIXTURE_BUILD_SHA},
       'fixture_helper':{'path':'/public/helper','sha256':K.HELPER_SHA},'seed_input_sha256':'44'*32,'entry_authority_sha256':'55'*32}
 def test_publication_contract_is_distinct_and_closed(self):
  c=S.RuntimeContract('publication',extra_sources={name:'11'*32 for name in S.RuntimeContract.PUBLICATION_SOURCES})
  self.assertEqual(c.child_limit,1536);self.assertEqual(S.SMOKE_CONTRACT.child_limit,384)
  other=S.RuntimeContract('concurrent',extra_sources={name:'22'*32 for name in S.RuntimeContract.CONCURRENT_SOURCES})
  self.assertEqual(other.child_limit,384);self.assertNotEqual(c.input_schema,other.input_schema)
  self.assertEqual(c.entrypoint,'ironwood-publication-namespace.py')
  for kind,sources in [('publication',dict(other.extra_sources)),('concurrent',dict(c.extra_sources)),('smoke',dict(c.extra_sources))]:
   with self.subTest(kind=kind),self.assertRaises(S.Failure):S.RuntimeContract(kind,extra_sources=sources)
  with self.assertRaises(S.Failure):c.child_limit=2000
 def test_publication_holder_cannot_install_concurrent_callback(self):
  with patch.object(S,'CONTRACT',S.RuntimeContract('publication',extra_sources={name:'11'*32 for name in S.RuntimeContract.PUBLICATION_SOURCES})):
   with self.assertRaisesRegex(S.Failure,'HOLDER_CLIENT_SERVER'):S.holder('client',client_server=lambda:None)
 def test_declared_arm_does_not_claim_internal_gate_interval(self):
  d=K.schedule(100*K.NS)
  self.assertEqual(d['gate_ready_ns']-d['arm_ns'],5*K.NS)
  self.assertEqual(d['node_ready_ns']-d['arm_ns'],45*K.NS)
  self.assertEqual(d['release_ns']-d['arm_ns'],60*K.NS)
  self.assertEqual(d['observation_end_ns']-d['release_observed_ns'],60*K.NS)
  self.assertEqual(d['gate_end_ns']-d['arm_ns'],360*K.NS)
  for bad in (0,-1,True,1.5):
   with self.assertRaises(K.Failure):K.schedule(bad)
 def test_freeze_strict_source_runtime_profile_join(self):
  self.assertIs(K.freeze_shape(self.value,self.plan,self.sha),self.value)
  for key,val in [('schema','smoke'),('source_commit','0'*40),('profile_id','Orchard'),('runtime_plan_sha256','0'*64),
                  ('controller_sha256','0'*64),('manifest_sha256','0'*64),('network_id','bad')]:
   v=copy.deepcopy(self.value);v[key]=val
   with self.subTest(key=key),self.assertRaises(K.Failure):K.freeze_shape(v,self.plan,self.sha)
 def test_mixed_or_extra_sources_rejected(self):
  for action in ('extra','missing','changed'):
   v=copy.deepcopy(self.value)
   if action=='extra':v['sources']['unreviewed.py']='0'*64
   elif action=='missing':v['sources'].pop(K.ORIGINAL)
   else:v['sources'][K.ORIGINAL]='0'*64
   with self.subTest(action=action),self.assertRaises(K.Failure):K.freeze_shape(v,self.plan,self.sha)
 def test_wrong_helper_or_build_record_refused(self):
  for key in ('fixture_build','fixture_helper'):
   v=copy.deepcopy(self.value);v[key]['sha256']='0'*64
   with self.assertRaises(K.Failure):K.freeze_shape(v,self.plan,self.sha)
  p=copy.deepcopy(self.plan);p['input']['build_freeze']['sha256']='0'*64
  with self.assertRaises(K.Failure):K.freeze_shape(self.value,p,self.sha)
 def test_source_bytes_and_unchanged_original_are_pinned(self):
  for name,pin in K.PINS.items():self.assertEqual(hashlib.sha256((ROOT/'scripts'/name).read_bytes()).hexdigest(),pin)
  self.assertEqual(hashlib.sha256((ROOT/'scripts/ironwood-native-namespace-smoke.py').read_bytes()).hexdigest(),K.BASE_SHA)
  for name,pin in K.HELD_INPUTS.items():self.assertEqual(hashlib.sha256((ROOT/name).read_bytes()).hexdigest(),pin)
 def test_child_census_refuses_publication1536_without_spawn(self):
  contract=S.RuntimeContract('publication',extra_sources={name:'11'*32 for name in S.RuntimeContract.PUBLICATION_SOURCES})
  with patch.object(S,'CONTRACT',contract),patch.object(S,'OWNED',[None]*1536),patch.object(S,'remaining',return_value=1):
   with self.assertRaisesRegex(S.Failure,'PROCESS_CENSUS_BOUND'):S.retain('public-overflow',[sys.executable])
 def test_entry_pin_process_namespace_and_source_are_exact(self):
  actual=S.process(os.getpid());now=S.clock();ns=S.namespaces()
  authority={'schema':'cec-publication-entry-authority-v1','process':{k:actual[k] for k in ('pid','start_ticks','parent_pid')},
    'clock':now,'cgroup':'/public','namespace':ns,'runtime_plan_sha256':self.plan['plan_sha256'],'controller_sha256':self.sha}
  contract=S.RuntimeContract('publication',extra_sources={**K.PINS,K.SELF.name:self.sha})
  with patch.object(S,'PLAN',self.plan),patch.object(S,'CONTRACT',contract),patch.object(S,'isolated',return_value=ns):
   raw=S.encoded(authority);self.assertEqual(K.entry_authority(raw,S.sha(raw)),authority)
   for key in ('process','namespace','clock','runtime_plan_sha256','controller_sha256'):
    changed=copy.deepcopy(authority);changed[key]={} if type(changed[key]) is dict else '0'*64;raw=S.encoded(changed)
    with self.subTest(key=key),self.assertRaises(K.Failure):K.entry_authority(raw,S.sha(raw))
 def test_source_reader_rejects_changed_and_symlinked_file(self):
  with tempfile.TemporaryDirectory(prefix='cec-publication-source-') as name:
   path=Path(name)/'source.py';path.write_bytes(b'PUBLIC')
   self.assertEqual(K.held(path,hashlib.sha256(b'PUBLIC').hexdigest()),b'PUBLIC')
   with self.assertRaises(K.Failure):K.held(path,'0'*64)
   link=Path(name)/'link.py';link.symlink_to(path)
   with self.assertRaises(K.Failure):K.held(link,hashlib.sha256(b'PUBLIC').hexdigest())
 def test_publication_descriptor_authority_rejects_owner_pin_and_descriptor_mutations(self):
  # Public host nsfs descriptors are real; isolated mapping/capability/lineage
  # are explicit fixtures. This test makes no native namespace claim.
  with tempfile.TemporaryDirectory(prefix='cec-publication-authority-') as name, contextlib.ExitStack() as stack:
   directory=Path(name);ns=S.namespaces();parent=S.process(os.getppid());owner=S.process(os.getpid())
   net=stack.enter_context(open('/proc/self/ns/net','rb'));user=stack.enter_context(open('/proc/self/ns/user','rb'))
   descriptors={k:S.probe_descriptor(fd,k,ns[k]) for k,fd in [('net',net.fileno()),('user',user.fileno())]}
   authority={'schema':'cec-namespace-probe-authority-v1','role':'client','plan_sha256':'12'*32,'input_sha256':'23'*32,
    'parent':{k:parent[k] for k in ('pid','start_ticks')},'owner':{k:owner[k] for k in ('pid','start_ticks')},
    'namespace':ns,'descriptors':descriptors}
   group=Path('/proc/self/cgroup').read_text().strip()[3:]
   plan={'plan_sha256':'12'*32,'input_sha256':'23'*32,'resources':{'cgroup':group}}
   contract=S.RuntimeContract('publication',extra_sources={n:'11'*32 for n in S.RuntimeContract.PUBLICATION_SOURCES})
   for attr,val in [('DIRECTORY',directory),('PLAN',plan),('CONTRACT',contract)]:stack.enter_context(patch.object(S,attr,val))
   stack.enter_context(patch.object(S,'isolated',return_value=ns))
   original_small=E.small
   def small(path,maximum=65536):
    if path=='/proc/self/status':return b'CapInh: 0000000000000000\nCapPrm: 0000000000000000\nCapEff: 0000000000000000\nCapAmb: 0000000000000000\nNoNewPrivs: 1\n'
    return original_small(path,maximum)
   stack.enter_context(patch.object(E,'small',side_effect=small))
   # Any dropped-helper remote namespace read is an error, even on success.
   stack.enter_context(patch.object(S,'namespaces',side_effect=AssertionError('remote namespace read')))
   S.new_file(directory/'namespace-client.json',S.encoded({'role':'client','owner':authority['owner'],'namespace':ns}))
   S.new_file(directory/'namespace-bridge.json',S.encoded({'role':'bridge','owner':authority['parent'],'namespace':ns}))
   path=directory/'probe-authority-client.json'
   def write(value):
    if path.exists():path.chmod(0o600)
    raw=S.encoded(value);path.write_bytes(raw);return S.sha(raw)
   pin=write(authority)
   live=S.PublicationClientAuthority(net.fileno(),user.fileno(),pin)
   self.assertEqual(live.check()['owner'],authority['owner'])
   with self.assertRaises(S.Failure):S.PublicationClientAuthority(net.fileno(),net.fileno(),pin)
   with self.assertRaises(Exception):S.PublicationClientAuthority(user.fileno(),net.fileno(),pin)
   for field in ('owner','parent','descriptors','plan_sha256'):
    changed=copy.deepcopy(authority)
    if field in ('owner','parent'):changed[field]['start_ticks']+=1
    elif field=='descriptors':changed[field]['net']['inode']+=1
    else:changed[field]='99'*32
    pin=write(changed)
    with self.subTest(field=field),self.assertRaises(Exception):S.PublicationClientAuthority(net.fileno(),user.fileno(),pin)
   write(authority)
   with patch.object(S,'CONTRACT',S.SMOKE_CONTRACT),self.assertRaisesRegex(S.Failure,'PUBLICATION_CLIENT_CONTRACT'):live.check()
 def test_publication_parsed_transport_refuses_untyped_authority(self):
  contract=S.RuntimeContract('publication',extra_sources={n:'11'*32 for n in S.RuntimeContract.PUBLICATION_SOURCES})
  with patch.object(S,'CONTRACT',contract):
   with self.assertRaisesRegex(S.Failure,'PUBLICATION_CLIENT_TYPED_AUTHORITY'):S.request('127.0.0.1:1',{'operation':'get_health'},time.monotonic()+1,publication_authority={})
   with self.assertRaisesRegex(S.Failure,'PUBLICATION_CLIENT_TYPED_AUTHORITY'):S.request_info('127.0.0.1:1',time.monotonic()+1,publication_authority={})
 def test_publication_closeout1536_is_bounded_and_overflow_refused(self):
  row={'label':'x'*45,'pid':2**31-1,'start_ticks':2**64-1,'parent_pid':2**31-1,
   'exit_code':-9,'reaped':True,'identity_absent':True,'argv':['not in aggregate']}
  value=K.closure_summary([row]*1536)
  self.assertEqual(len(value),1536);self.assertNotIn('argv',value[0])
  self.assertLess(len(S.encoded(value)),1024**2)
  with self.assertRaises(K.Failure):K.closure_summary([row]*1537)
 def test_original_dedicated_unit_is_rejected_by_pinned_exec(self):
  # Preserve the exact preflight incompatibility without launching any service.
  group='/user.slice/public/cec-publication-r1-public.service'
  with patch.object(E,'small',return_value=('0::'+group+'\n').encode()):
   with self.assertRaisesRegex(E.ExecFailure,'NAMESPACE_CEC_SERVICE_REQUIRED'):E.cgroup()
 def test_dedicated_template_unit_is_accepted_by_pinned_exec(self):
  v={k:val for k,val in self.value.items() if k not in ('runtime_plan_sha256','entry_authority_sha256')}
  v.update(schema='cec-publication-namespace-template-v1',runtime_input_sha256='66'*32,
    seed_input=str(S.REPO/'.local/public-seed.json'),unit='cec-ram-publication-r1-public.service')
  group='/user.slice/public/'+v['unit']
  with patch.object(S,'PLAN',self.plan),patch.object(E,'small',return_value=('0::'+group+'\n').encode()):
   self.assertEqual(E.cgroup(),group)
   raw=S.encoded(v);self.assertEqual(K.template(raw,S.sha(raw),'66'*32,self.sha),v)
 def test_preparation_template_requires_independent_exact_inputs(self):
  v={k:val for k,val in self.value.items() if k not in ('runtime_plan_sha256','entry_authority_sha256')}
  v.update(schema='cec-publication-namespace-template-v1',runtime_input_sha256='66'*32,
    seed_input=str(S.REPO/'.local/public-seed.json'),unit='cec-ram-publication-r1-public.service')
  with patch.object(S,'PLAN',self.plan):
   raw=S.encoded(v);self.assertEqual(K.template(raw,S.sha(raw),'66'*32,self.sha),v)
   for key,val in [('runtime_input_sha256','77'*32),('unit','unrelated.service'),('unit','cec-publication-r1-public.service'),
                  ('unit','cec-ram-unrelated.service'),('unit','cec-bench-concurrent-public.service'),
                  ('unit','cec-ram-publication-r10-public.service'),('unit','cec-ram-publication-r1-.service'),('seed_input','/tmp/seed'),('schema','smoke')]:
    changed=copy.deepcopy(v);changed[key]=val;raw=S.encoded(changed)
    with self.subTest(key=key),self.assertRaises(K.Failure):K.template(raw,S.sha(raw),'66'*32,self.sha)
 def test_entry_refusal_prints_only_enumerated_codes(self):
  errors=[(K.Failure('PUBLICATION_TEMPLATE_PATHS'),'PUBLICATION_TEMPLATE_PATHS'),
          (K.Failure('PRIVATE_UPPERCASE_PAYLOAD'),'PUBLICATION_NAMESPACE_HELPER_REFUSED'),
          (K.Failure('PUBLICATION_TEMPLATE_PATHS','PRIVATE_PAYLOAD'),'PUBLICATION_NAMESPACE_HELPER_REFUSED'),
          (RuntimeError('/private/secret=value'),'PUBLICATION_NAMESPACE_HELPER_REFUSED'),
          (E.ExecFailure('PRIVATE_PAYLOAD'),'NAMESPACE_EXEC_FAILURE')]
  # Use the actual S mapper and E error class; provide only its preceding lab
  # type lookup, without loading private state or launching any process.
  with patch.dict(S.MODULES,{'cec-lab':types.SimpleNamespace(LabError=type('PublicLabError',(Exception,),{}))}):
   for error,expected in errors:
    stderr=io.StringIO()
    with self.subTest(kind=type(error).__name__,expected=expected),patch.object(K,'main',side_effect=error),contextlib.redirect_stderr(stderr):
     self.assertEqual(K.entrypoint(),1)
    self.assertEqual(stderr.getvalue(),expected+'\n')
  with patch.object(K,'S',None),patch.object(K,'main',side_effect=OSError('PRIVATE_PAYLOAD')),contextlib.redirect_stderr(io.StringIO()) as stderr:
   self.assertEqual(K.entrypoint(),1)
  self.assertEqual(stderr.getvalue(),'PUBLICATION_NAMESPACE_HELPER_REFUSED\n')
  with patch.object(K,'main',return_value=0),contextlib.redirect_stderr(io.StringIO()) as stderr:
   self.assertEqual(K.entrypoint(),0)
  self.assertEqual(stderr.getvalue(),'')
 def test_control_call_and_storage_bounds_reject_before_spawn(self):
  K.A=types.SimpleNamespace(Client=type('Guard',(),{'check':lambda self:None}))
  guard=K.A.Client();control=K.Control(guard)
  for sequence,retained in [(K.CONTROL_MAX_CALLS,0),(0,K.CONTROL_MAX_BYTES)]:
   control.sequence,control.retained=sequence,retained
   with self.assertRaisesRegex(K.Failure,'PUBLICATION_CONTROL_BOUND'):control.request('127.0.0.1:1',{'operation':'get_health'})
 def test_service_probe_reaps_on_mismatched_mainpid_without_launching_native(self):
  import subprocess
  with tempfile.TemporaryDirectory(prefix='cec-publication-service-') as name:
   unit='cec-ram-publication-r1-public.service'
   plan={'resources':{'cgroup':'/public/'+unit,'memory_max_bytes':32*1024**3,'tasks_max':256}}
   fields={'Id':unit,'ActiveState':'active','SubState':'running','MainPID':str(os.getpid()+1),
    'ControlGroup':plan['resources']['cgroup'],'InvocationID':'ab'*16,'MemoryMax':str(32*1024**3),
    'MemorySwapMax':'0','TasksMax':'256','KillMode':'control-group','SendSIGKILL':'yes',
    'RuntimeMaxUSec':'16min 40s','TimeoutStopUSec':'45s'}
   class Probe:
    pid=os.getpid();returncode=0;stdout=types.SimpleNamespace(close=lambda:None);stderr=types.SimpleNamespace(close=lambda:None)
    def communicate(self,timeout):return ('\n'.join(k+'='+v for k,v in fields.items()).encode(),b'')
    def poll(self):return 0
   with patch.object(S,'PLAN',plan),patch.object(S,'DIRECTORY',Path(name)),patch.dict(os.environ,{'INVOCATION_ID':'ab'*16}),patch.object(subprocess,'Popen',return_value=Probe()) as launch:
    with self.assertRaisesRegex(K.Failure,'PUBLICATION_SERVICE_IDENTITY_OR_BOUND'):K.service_identity(unit)
    self.assertEqual(launch.call_args.args[0][:4],['/usr/bin/systemctl','--user','show',unit])
    record=S.parsed(S.read(Path(name)/'publication-service-probe.json'))
    self.assertTrue(record['reaped']);self.assertFalse(record['identity_absent'])
 def test_entry_retains_verified_before_swap_before_template_or_namespace(self):
  with tempfile.TemporaryDirectory(prefix='cec-publication-entry-resources-') as name:
   directory=Path(name);target=directory/'publication-entry-resources.json'
   resources=copy.deepcopy(CENSUS['resources']);before=copy.deepcopy(CENSUS['swap_before'])
   contract=S.RuntimeContract('publication',extra_sources={**K.PINS,K.SELF.name:self.sha})
   with patch.object(S,'REPO',ROOT),patch.object(S,'DIRECTORY',directory),patch.object(S,'PLAN',{'resources':resources}),patch.object(S,'prepare',return_value=before) as prepare:
    with patch.object(S,'read',side_effect=RuntimeError('PUBLIC_ENTRY_TEST_STOP')) as read,patch.object(K,'service_identity',side_effect=AssertionError('service reached')) as service,patch.object(os,'execve',side_effect=AssertionError('namespace reached')) as execute:
     start=time.monotonic_ns()
     with self.assertRaisesRegex(RuntimeError,'PUBLIC_ENTRY_TEST_STOP'):
      K.enter(Path('/public/input'),'11'*32,self.sha,Path('/public/template'),'22'*32,contract)
     end=time.monotonic_ns();raw=target.read_bytes();value=json.loads(raw)
     self.assertEqual(set(value),{'schema','resources','swap','observed_ns'})
     self.assertEqual(value['schema'],'cec-publication-entry-resources-v1')
     self.assertEqual(value['resources'],resources);self.assertEqual(value['swap'],before)
     self.assertIs(type(value['observed_ns']),int);self.assertLessEqual(start,value['observed_ns']);self.assertLessEqual(value['observed_ns'],end)
     self.assertEqual(target.stat().st_mode & 0o777,0o400)
     prepare.assert_called_once_with(Path('/public/input'),'11'*32,K.BASE_SHA,contract=contract)
     read.assert_called_once_with(Path('/public/template'),65536)
     with self.assertRaises(FileExistsError):
      K.enter(Path('/public/input'),'11'*32,self.sha,Path('/public/template'),'22'*32,contract)
     self.assertEqual(target.read_bytes(),raw);self.assertEqual(read.call_count,1)
     service.assert_not_called();execute.assert_not_called()
 def test_service_identity_retains_exact_unit_invocation_and_resource_checks(self):
  import subprocess
  unit='cec-ram-publication-r1-public.service'
  plan={'resources':{'cgroup':'/public/'+unit,'memory_max_bytes':32*1024**3,'tasks_max':256}}
  original={'Id':unit,'ActiveState':'active','SubState':'running','MainPID':str(os.getpid()),
   'ControlGroup':plan['resources']['cgroup'],'InvocationID':'ab'*16,'MemoryMax':str(32*1024**3),
   'MemorySwapMax':'0','TasksMax':'256','KillMode':'control-group','SendSIGKILL':'yes',
   'RuntimeMaxUSec':'16min 40s','TimeoutStopUSec':'45s'}
  changes=[None,('Id','cec-ram-unrelated.service'),('MainPID',str(os.getpid()+1)),
   ('ControlGroup','/public/other'),('InvocationID','cd'*16),('MemoryMax',str(64*1024**3)),
   ('MemorySwapMax','1'),('TasksMax','512'),('KillMode','process'),('SendSIGKILL','no'),
   ('RuntimeMaxUSec','2000s'),('TimeoutStopUSec','90s'),('ActiveState','inactive'),('SubState','dead')]
  for change in changes:
   fields=dict(original)
   if change is not None:fields[change[0]]=change[1]
   class Probe:
    pid=os.getpid();returncode=0;stdout=types.SimpleNamespace(close=lambda:None);stderr=types.SimpleNamespace(close=lambda:None)
    def communicate(self,timeout):return ('\n'.join(k+'='+v for k,v in fields.items()).encode(),b'')
    def poll(self):return 0
   with self.subTest(field=None if change is None else change[0]),tempfile.TemporaryDirectory(prefix='cec-publication-service-binding-') as name:
    with patch.object(S,'PLAN',plan),patch.object(S,'DIRECTORY',Path(name)),patch.dict(os.environ,{'INVOCATION_ID':'ab'*16}),patch.object(subprocess,'Popen',return_value=Probe()):
     if change is None:self.assertEqual(K.service_identity(unit)['properties'],original)
     else:
      with self.assertRaisesRegex(K.Failure,'PUBLICATION_SERVICE_IDENTITY_OR_BOUND'):K.service_identity(unit)
 def test_bridge_refuses_changed_same_pid_before_namespace_or_exec(self):
  with tempfile.TemporaryDirectory(prefix='cec-publication-entry-') as name:
   actual=S.process(os.getpid());sha=self.sha
   value={'schema':'cec-publication-same-pid-entry-v1','process':{k:actual[k] for k in ('pid','start_ticks','parent_pid')},
    'clock':S.clock(),'cgroup':'/public','runtime_plan_sha256':self.plan['plan_sha256'],'controller_sha256':sha,
    'template_sha256':'12'*32,'invocation_id':'ab'*16,'python_fd':42,'python_image':{},'service':{}}
   value['process']['start_ticks']+=1;raw=S.encoded(value);S.new_file(Path(name)/'publication-same-pid-entry.json',raw)
   contract=S.RuntimeContract('publication',extra_sources={**K.PINS,K.SELF.name:sha})
   with patch.object(S,'DIRECTORY',Path(name)),patch.object(S,'PLAN',self.plan),patch.object(S,'CONTRACT',contract),patch.dict(os.environ,{'INVOCATION_ID':'ab'*16}):
    with self.assertRaisesRegex(K.Failure,'PUBLICATION_SAME_SERVICE_MAINPID'):K.bridge(['12'*32,S.sha(raw),'42'])
 def test_stage_primary_reaches_lease_exit_and_is_preserved(self):
  original=KeyboardInterrupt('PUBLIC_PRIMARY');received=[]
  @contextlib.contextmanager
  def lease(run):
   try:yield object()
   except BaseException as error:received.append(error);raise
  with tempfile.TemporaryDirectory(prefix='cec-publication-lease-') as name,patch.object(S,'DIRECTORY',Path(name)),patch.object(S,'lease',side_effect=lease):
   with self.assertRaises(KeyboardInterrupt) as caught:
    with K.publication_lease(object()):raise original
   self.assertIs(caught.exception,original);self.assertEqual(received,[original])
   self.assertEqual(S.parsed(S.read(Path(name)/'publication-lease-terminal.json'))['status'],'FAIL')
 def test_h0_evidence_distinguishes_seeded_publication_from_smoke(self):
  original='Genuine initializer checks reserve_count=0; later same-node ready H2 health must report reserve_count=0 and backlog=0. No pre-engine collector metric is fabricated.'
  run=types.SimpleNamespace(path=Path('/public'),manifest={'validators':[]})
  for kind,names in [('smoke',()),('concurrent',S.RuntimeContract.CONCURRENT_SOURCES),('publication',S.RuntimeContract.PUBLICATION_SOURCES)]:
   c=S.RuntimeContract(kind,extra_sources={n:'11'*32 for n in names})
   with patch.object(S,'CONTRACT',c),patch.object(S,'immutable_json',return_value={}),patch.object(S,'remaining',return_value=1),patch.object(S,'persist_readiness') as persist:
    with self.assertRaisesRegex(S.Failure,'H0_EXACT_NODE_CENSUS'):S.fresh_node_heads(run,[])
    evidence=persist.call_args.args[1]['reservation_evidence']
    if kind=='publication':self.assertIn('separately requires ready H2 reserve_count=1',evidence);self.assertNotEqual(evidence,original)
    else:self.assertEqual(evidence,original)
 def test_whole_tree_census_rejects_missing_terminal_and_live_identity(self):
  with tempfile.TemporaryDirectory(prefix='cec-publication-tree-') as name:
   d=Path(name);group=Path('/proc/self/cgroup').read_text().strip()[3:]
   contract=S.RuntimeContract('publication',extra_sources={n:'11'*32 for n in S.RuntimeContract.PUBLICATION_SOURCES})
   plan={'resources':{'cgroup':group},'clock':S.clock()}
   with patch.object(S,'DIRECTORY',d),patch.object(S,'PLAN',plan),patch.object(S,'CONTRACT',contract):
    self.assertEqual(K.whole_tree_census()['identities_absent'],0)
    actual=S.process(os.getpid());row={k:actual[k] for k in ('pid','start_ticks','parent_pid')}
    row.update(boot_id=plan['clock']['boot_id'],reaped=True,label='public',exit_code=0)
    S.new_file(d/'process-public.json',S.encoded(row))
    with self.assertRaisesRegex(K.Failure,'MISSING_TERMINAL_PROCESS_RECORD'):K.whole_tree_census()
    S.new_file(d/'terminal-public.json',S.encoded(row))
    with self.assertRaisesRegex(K.Failure,'OWNED_TERMINAL_IDENTITY_PRESENT'):K.whole_tree_census()
 def test_whole_tree_census_refuses1537_without_reading_records(self):
  with tempfile.TemporaryDirectory(prefix='cec-publication-tree-bound-') as name:
   d=Path(name)
   for n in range(1537):(d/f'terminal-{n}.json').write_bytes(b'{}')
   contract=S.RuntimeContract('publication',extra_sources={n:'11'*32 for n in S.RuntimeContract.PUBLICATION_SOURCES})
   with patch.object(S,'DIRECTORY',d),patch.object(S,'CONTRACT',contract),self.assertRaisesRegex(K.Failure,'TERMINAL_CENSUS_BOUND'):K.whole_tree_census()
 def test_all_changed_python_sources_compile(self):
  for name in ('ironwood-publication-namespace.py','cec-publication-artifact-transport.py','ironwood-native-namespace-smoke.py'):
   path=ROOT/'scripts'/name;compile(path.read_bytes(),str(path),'exec')

def setUpModule():
 global CENSUS
 group=Path('/proc/self/cgroup').read_text().strip()[3:];base=Path('/sys/fs/cgroup')/group.lstrip('/')
 resources={'cgroup':group,'cpus':sorted(os.sched_getaffinity(0)),'memory_max_bytes':int((base/'memory.max').read_text()),'tasks_max':int((base/'pids.max').read_text())}
 assert resources['cpus']==[16,17,18,19] and resources['memory_max_bytes']==4*1024**3
 CENSUS={'resources':resources,'swap_before':F.checked_resources(resources)}
def tearDownModule():
 assert Path(f'/proc/self/task/{os.getpid()}/children').read_text().strip()==''
 CENSUS.update(schema='cec-publication-controller-tests-v1',pid=os.getpid(),start_ticks=S.process(os.getpid())['start_ticks'],
      direct_children=[],swap_after=F.checked_resources(CENSUS['resources']),native_runs=0)
 print(json.dumps(CENSUS,sort_keys=True),flush=True)
if __name__=='__main__':unittest.main(verbosity=2)
