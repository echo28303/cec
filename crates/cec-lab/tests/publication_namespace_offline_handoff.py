#!/usr/bin/env python3
"""Public flock/marker interface tests; no Rust helper/native experiment.

The retained Python helper uses the Rust helper's exact exclusive operation.lock
and marker schema/run/manifest conditions. Public bytes only; no VERIFIED claim.
"""
import importlib.util,json,os,sys,unittest
from pathlib import Path
from unittest.mock import patch
import types
ROOT=Path(__file__).resolve().parents[3]
def load(name,path):
 spec=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(spec);sys.modules[name]=m;spec.loader.exec_module(m);return m
R=load('publication_offline_runtime_fixture',ROOT/'crates/cec-lab/tests/ironwood_namespace_runtime.py')
K=load('publication_offline_controller',ROOT/'scripts/ironwood-publication-namespace.py')
F=load('publication_offline_resources',ROOT/'scripts/cec-net-forwarder.py')
S=R.S;ITEMS=[]
HELPER="""import fcntl,json,os,sys
from pathlib import Path
path=Path(sys.argv[1]);fd=os.open(path/'operation.lock',os.O_RDONLY)
try:fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
except BlockingIOError:print('OPERATION_ALREADY_OWNED',flush=True);raise SystemExit(42)
marker=path/'PUBLICATION-CONFLICT-TEST.json'
if not marker.exists():print('NATIVE_ELIGIBLE_TEST_MARKER',flush=True);raise SystemExit(43)
v=json.loads(marker.read_bytes());manifest=json.loads((path/'manifest.json').read_bytes())
assert v=={'schema':'cec-publication-conflict-test-v0','run_id':manifest['run_id'],'manifest_sha256':sys.argv[2]}
print('PUBLIC_INTERFACE_PASS',flush=True)
"""
class Tests(unittest.TestCase):
 def setUp(self):
  self.fixture=R.RetainedRuntime();self.fixture.setUp();K.S=S
  self.addCleanup(self.cleanup)
  self.run=type('PublicRun',(),{'path':self.fixture.run_path,'manifest':self.fixture.manifest,'manifest_hash':self.fixture.manifest_hash,
   'processes':lambda run:S.parsed(S.read(run.path/'processes.json'))['processes']})()
  S.new_file(self.run.path/'processes.json',S.encoded({'processes':[]}))
 def cleanup(self):
  rows=list(S.OWNED)
  try:self.fixture.tearDown()
  finally:ITEMS.extend(rows)
 def helper(self):
  item=S.retain('public-offline-helper',[sys.executable,'-I','-B','-c',HELPER,str(self.run.path),self.run.manifest_hash])
  code=S.reap(item,__import__('time').monotonic()+2)
  print(json.dumps({'schema':'cec-publication-offline-interface-result-v1','code':code,'output':S.read_output(item,65536).decode()}),flush=True)
  return code
 def test_offline_helper_must_acquire_its_own_lock(self):
  with K.PublicationPhases(self.run.path) as phases:
   old=phases.active;phases.create_marker(self.run);phases.release_for_helper('seed',self.run)
   self.assertEqual(self.helper(),0,'Offline helper must own operation.lock without a nested controller lock')
   current=phases.reacquire('seed');self.assertIsNot(current,old)
   with self.assertRaisesRegex(S.Failure,'OPERATION_LEASE_OWNER'):old.assert_held(self.run)
   self.assertEqual(self.helper(),42,'Reacquired live controller lease must exclude another helper')
 def test_exact_publication_marker_must_exist_before_helper(self):
  with K.PublicationPhases(self.run.path) as phases:
   phases.create_marker(self.run)
   self.assertTrue((self.run.path/'PUBLICATION-CONFLICT-TEST.json').exists(),'Create-only native-eligible marker must precede helper invocation')
 def test_marker_is_create_only_and_refuses_existing_record(self):
  S.new_file(self.run.path/'PUBLICATION-CONFLICT-TEST.json',b'PUBLIC OLD MARKER')
  with self.assertRaises(FileExistsError):
   with K.PublicationPhases(self.run.path) as phases:phases.create_marker(self.run)
  self.assertEqual((self.run.path/'PUBLICATION-CONFLICT-TEST.json').read_bytes(),b'PUBLIC OLD MARKER')
 def test_replaced_operation_lock_during_handoff_rejects_before_acquire(self):
  with self.assertRaisesRegex(K.Failure,'PUBLICATION_PHASE_LOCK_REPLACED'):
   with K.PublicationPhases(self.run.path) as phases:
    phases.create_marker(self.run);phases.release_for_helper('seed',self.run)
    path=self.run.path/'operation.lock';path.rename(self.run.path/'old-public-operation.lock');S.new_file(path,b'')
    phases.reacquire('seed')
 def test_handoff_preserves_primary_and_closes_all_controller_descriptors(self):
  original=KeyboardInterrupt('PUBLIC HANDOFF PRIMARY');before=len(os.listdir('/proc/self/fd'))
  with self.assertRaises(KeyboardInterrupt) as caught:
   with K.PublicationPhases(self.run.path) as phases:
    phases.create_marker(self.run);phases.release_for_helper('seed',self.run);raise original
  self.assertIs(caught.exception,original);self.assertEqual(phases.state,'CLOSED')
  self.assertTrue(all(getattr(phases,n) is None for n in ('controller_fd','directory_fd','lock_fd')))
  self.assertEqual(len(os.listdir('/proc/self/fd')),before)
 def test_stopped_inspection_has_separate_helper_lease_and_reacquisition(self):
  with K.PublicationPhases(self.run.path) as phases:
   phases.create_marker(self.run);phases.release_for_helper('seed',self.run);self.assertEqual(self.helper(),0)
   live=phases.reacquire('seed')
   path=self.run.path/'processes.json';path.chmod(0o600)
   path.write_bytes(S.encoded({'processes':[{'terminal':'EXIT_OBSERVED','exit_code':0} for _ in range(8)]}))
   phases.release_for_helper('inspect',self.run);self.assertEqual(self.helper(),0)
   stopped=phases.reacquire('inspect');self.assertIsNot(stopped,live);stopped.assert_held(self.run)
 def test_changed_process_history_during_offline_gap_is_rejected(self):
  with K.PublicationPhases(self.run.path) as phases:
   phases.create_marker(self.run);phases.release_for_helper('seed',self.run)
   path=self.run.path/'processes.json';path.chmod(0o600);path.write_bytes(S.encoded({'processes':['PUBLIC MUTATION']}))
   with self.assertRaisesRegex(K.Failure,'PUBLICATION_OFFLINE_PROCESS_HISTORY_CHANGED'):phases.reacquire('seed')
 def test_session_seed_handoff_rebinds_fresh_context_after_actual_public_helper(self):
  # Actual Session.fixture sequencing, real leases/retained child. Native image,
  # cryptographic output parsing and Run construction are explicit public fakes.
  stage=K.Session.__new__(K.Session);stage.run=self.run;stage.items=[];stage.fixture_result=None
  stage.directory=self.fixture.root/'public-stage';stage.directory.mkdir()
  stage.value={'fixture_helper':{'path':sys.executable}}
  S.new_file(S.DIRECTORY/'publication-seed-input.json',b'{}')
  calls=[];original_manifest=self.run.manifest;original_hash=self.run.manifest_hash
  class PublicRun:
   def __init__(inner,path,context):
    inner.path=path;inner.manifest=original_manifest;inner.manifest_hash=original_hash
    inner.context=context;context.run=inner;context.held.assert_held(inner)
  def op(held):return types.SimpleNamespace(held=held)
  def job(action,run,directory,seed,pre):return {'output':str(directory/'public-output.json')}
  def command(label,argv,expected,seconds,maximum,workers):
   calls.append(stage.phases.state);self.assertEqual(stage.phases.state,'helper-seed')
   self.assertEqual(self.helper(),0)
   S.new_file(stage.directory/'public-output.json',S.encoded({'public_interface_only':True}))
   S.new_file(stage.directory/'pre-state.json',b'{}')
   return b'PUBLIC INTERFACE ONLY',S.OWNED[-1]
  validator=types.SimpleNamespace(fixture_job=job,validate_fixture_result=lambda value,*args:self.assertEqual(value,{'public_interface_only':True}))
  with K.PublicationPhases(self.run.path) as phases:
   phases.create_marker(self.run);stage.phases=phases;stage.held=phases.active;old=stage.held;stage.ops=object()
   with patch.object(K,'V',validator),patch.object(K,'operations',side_effect=op),patch.object(S,'command',side_effect=command),patch.dict(S.MODULES,{'cec-lab':types.SimpleNamespace(Run=PublicRun,RunContext=lambda ops:ops)}):
    result=stage.fixture('seed',S.now_ns()+5*10**9)
   self.assertEqual(result,{'public_interface_only':True});self.assertEqual(calls,['helper-seed'])
   self.assertIsNot(stage.run,self.run);self.assertIsNot(stage.held,old);self.assertIs(stage.held,phases.active)
   self.assertIs(stage.ops.run,stage.run);self.assertIs(stage.ops.held,stage.held)
   with self.assertRaisesRegex(S.Failure,'OPERATION_LEASE_OWNER'):old.assert_held(self.run)
if __name__=='__main__':
 group=Path('/proc/self/cgroup').read_text().strip()[3:];base=Path('/sys/fs/cgroup')/group.lstrip('/')
 resources={'cgroup':group,'cpus':sorted(os.sched_getaffinity(0)),'memory_max_bytes':int((base/'memory.max').read_text()),'tasks_max':int((base/'pids.max').read_text())}
 assert resources['cpus']==[16,17,18,19] and resources['memory_max_bytes']==4*1024**3
 before=F.checked_resources(resources)
 result=unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests))
 children=Path(f'/proc/self/task/{os.getpid()}/children').read_text().strip()
 print(json.dumps({'schema':'cec-publication-offline-interface-tests-v1','tests':result.testsRun,'failures':len(result.failures),'errors':len(result.errors),'children':[i['record'] for i in ITEMS],'pid':os.getpid(),'start_ticks':R.E.process_identity(os.getpid())['start_ticks'],'direct_children':children,'resources':resources,'swap_before':before,'swap_after':F.checked_resources(resources),'native_runs':0},sort_keys=True),flush=True)
 raise SystemExit(0 if result.wasSuccessful() and not children else 1)
