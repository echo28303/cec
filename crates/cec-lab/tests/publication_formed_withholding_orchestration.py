#!/usr/bin/env python3
"""Public F01 fixture/lease seam tests; no genuine helper, keys or namespaces.

Real flock and one ordinary Python child exercise the offline ownership seam.
Native results/terminal histories are explicitly synthetic structural fixtures.
"""
import contextlib
import copy
import fcntl
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[3]
def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module
C = load('f01_existing_cases', ROOT/'crates/cec-lab/tests/publication_formed_withholding_controller.py')
F, S, H = C.F, C.S, C.H
E = load('f01_public_execution', ROOT/'scripts/cec-net-exec.py')

@contextlib.contextmanager
def environment():
    with tempfile.TemporaryDirectory(prefix='cec-public-f01-orchestration-') as tmp:
        directory = Path(tmp)/'runtime'; directory.mkdir(mode=0o700)
        runpath = Path(tmp)/'run'; runpath.mkdir(mode=0o700)
        manifest = {'run_id':'b'*32}
        raw = F.encoded(manifest)
        S.new_file(runpath/'manifest.json', raw)
        S.new_file(runpath/'processes.json', F.encoded({'processes':[]}))
        S.new_file(runpath/'operation.lock', b'')
        run = SimpleNamespace(path=runpath, manifest=manifest, manifest_hash=F.sha(raw),
            processes=lambda:json.loads((runpath/'processes.json').read_bytes())['processes'])
        freeze = C.freeze(); freeze['manifest_sha256'] = run.manifest_hash
        plan = {'input':{'run':str(runpath),'run_id':manifest['run_id'],'manifest_sha256':run.manifest_hash},
            'resources':{'cgroup':E.cgroup()}, 'plan_sha256':H(8), 'clock':S.clock(),
            'work_deadline_ns':S.now_ns()+60*F.NS, 'stop_deadline_ns':S.now_ns()+65*F.NS}
        with mock.patch.object(F,'S',S), mock.patch.object(S,'PLAN',plan), mock.patch.object(S,'DIRECTORY',directory), \
             mock.patch.object(S,'CONTRACT',SimpleNamespace(kind='formed-withholding')), \
             mock.patch.object(S,'mod',side_effect=lambda name:E if name=='exec' else None), \
             mock.patch.object(S,'OWNED',[]), mock.patch.object(S,'RUN',run):
            yield run, freeze, directory

def seed_files(directory, job):
    value = {k:job[k] for k in ('run_id','manifest_sha256','config_hash_hex')}
    value.update(schema=F.FIXTURE_RESULT,status='PASS',action='seed',tx_id_hex=H(1),conflicting_tx_id_hex=H(2),
        root_hex=H(3),tree_size=2,exactly_one_overlapping_nullifier=True,real_input_overlap_seed_evidence=True,
        no_receipt_constructed=True,scope='formed_receipt_withholding_f01_seed',seed_reserve_operators=list(F.ROLES[:3]),
        seed_conflicting_reserve_operator='v003',seed_publisher='v000',wallet_input_locks_and_exact_payments_persisted=True,
        conflicting_nonoverlap_reservation_retained=True,native_engine_started=False,
        operator_signer_indexes=dict(zip(F.ROLES, (2,0,3,1))),wallets={k:H(10+i) for i,k in enumerate(
          ('sender_pending_sha256','fork_pending_sha256','sender_state_sha256','fork_state_sha256'))})
    for filename,key,raw in (('exact-payment.bin','payment',b'public-T'),('exact-conflicting-payment.bin','conflicting_payment',b'public-U'),('exact-rc.bin','rc',b'public-RC')):
        S.new_file(directory/filename,raw); value[key+'_sha256']=F.sha(raw); value[key+'_bytes']=len(raw)
    request=b'{"public_synthetic_request":true}'
    S.new_file(directory/'formed-payment-request.json',request);value['payment_request_sha256']=F.sha(request)
    pre={k:value[k] for k in ('run_id','manifest_sha256','config_hash_hex','tx_id_hex','conflicting_tx_id_hex',
        'payment_sha256','conflicting_payment_sha256','rc_sha256','payment_request_sha256','wallets')}
    pre.update(schema='cec-formed-withholding-pre-state-v1',sender='alice')
    raw=json.dumps(pre,indent=2).encode();S.new_file(directory/'pre-state.json',raw);value['pre_state_sha256']=F.sha(raw)
    return value

class OrchestrationTests(unittest.TestCase):
    def reject(self,code,call):
        with self.assertRaisesRegex(F.Failure,'^'+code+'$'):call()

    def test_pretty_result_hash_is_retained_without_reserialization(self):
        value={'schema':'cec-offline-formed-receipt-result-v1','status':'PASS_FORMATION_ONLY','receipt_sha256':H(7)}
        raw=json.dumps(value,indent=2).encode();completion={'finished_ns':170*F.NS,'result_sha256':F.sha(raw),'receipt_sha256':H(7)}
        ledger=F.OracleLedger(C.freeze(),F.NS)
        ledger.formed(completion,value,H(7),dict.fromkeys(F.ROLES,2),175*F.NS,result_raw=raw)
        self.assertNotEqual(F.sha(raw),F.sha(F.encoded(value)))
        self.assertEqual(ledger.rows['formed']['completion']['result_sha256'],F.sha(raw))

    def test_raw_result_mutation_and_boolean_alias_rejected(self):
        self.reject('F01_RESULT_CAPTURE',lambda:F.result_capture(b'{"a":2}',{'a':2},F.sha(b'{"a":1}')))
        raw=b'{"a":1}'
        self.reject('F01_RESULT_VALUE_CHANGED',lambda:F.result_capture(raw,{'a':True},F.sha(raw)))

    def test_duplicate_and_non_json_constants_rejected(self):
        for raw,code in ((b'{"a":1,"a":1}','F01_RESULT_DUPLICATE_FIELD'),(b'{"a":NaN}','F01_RESULT_JSON')):
            self.reject(code,lambda:F.result_capture(raw,{'a':1},F.sha(raw)))

    def test_genuine_empty_row_shape_and_raw_digest_join(self):
        ledger=F.OracleLedger(C.freeze(),F.NS);ledger.next_u=4;ledger.formation_height=2;ledger.rows['formed']={'receipt_sha256':H(7)}
        value={k:ledger.freeze[k] for k in ('run_id','manifest_sha256','config_hash_hex')}
        value.update(schema=F.FIXTURE_RESULT,action='verify-empty-prefixes',status='PASS',input_sha256=H(8),receipt_sha256=H(7),t_entries=0,u_entries=0,height=4,
            validators=[{'operator':r,'height':4,'state_hash_hex':H(9),'native_tip_hex':H(10)} for r in F.ROLES])
        raw=json.dumps(value,indent=2).encode()
        record={'result_sha256':F.sha(raw),'input_sha256':H(8),'image_sha256':ledger.freeze['fixture_image']['sha256']}
        ledger.pre_release(value,record,290*F.NS,result_raw=raw)
        self.assertIn('empty-prefixes',ledger.rows)

    def test_prefix_unknown_role_tip_height_or_fields_rejected(self):
        original=[{'operator':r,'height':4,'state_hash_hex':H(1),'native_tip_hex':H(2)} for r in F.ROLES]
        for key,bad in (('operator','v000'),('height',True),('height',5),('native_tip_hex',H(3)),('unknown',1)):
            rows=copy.deepcopy(original);rows[1][key]=bad
            with self.subTest(key=key),self.assertRaises(F.Failure):F.prefix_rows(rows,4)
        with self.assertRaises(F.Failure):F.prefix_rows(list(F.ROLES),4)

    def test_seed_job_fixed_recipe_and_paths(self):
        with environment() as (run,freeze,directory):
            job=F.fixture_job('seed',run,directory/'formed-artifacts',freeze)
            self.assertEqual((job['sender'],job['recipient'],job['amount'],job['conflicting_amount']),('alice','bob',40,150))
            self.assertEqual(job['output'],str(directory/'formed-artifacts/seed-result.json'))
            self.assertIsNone(job['expected_pre_state_sha256'])
            self.assertEqual(job['engine_genesis_sha256'],freeze['genesis_sha256'])

    def test_job_wrong_path_context_and_seed_phase_fields_refused(self):
        with environment() as (run,freeze,directory):
            self.reject('F01_FIXTURE_JOB_CONTEXT',lambda:F.fixture_job('seed',run,directory/'arbitrary',freeze))
            self.reject('F01_SEED_ONLY_FIELDS',lambda:F.fixture_job('seed',run,directory/'formed-artifacts',freeze,pre_state=H(1)))
            wrong={**freeze,'run_id':'c'*32}
            self.reject('F01_FIXTURE_JOB_CONTEXT',lambda:F.fixture_job('seed',run,directory/'formed-artifacts',wrong))

    def test_live_and_signed_jobs_are_separate_and_bounded(self):
        with environment() as (run,freeze,directory):
            args=(run,directory/'formed-artifacts',freeze)
            job=F.fixture_job('verify-live',*args,pre_state=H(1),observation='u-2')
            self.assertIsNone(job['sender']);self.assertIsNone(job['receipt_sha256'])
            F.fixture_job('verify-empty-prefixes',*args,pre_state=H(1),formation_height=2,signed_height=4,receipt_sha256=H(2))
            for height in (3,4097,True):
                with self.subTest(height=height),self.assertRaises(F.Failure):
                    F.fixture_job('verify-empty-prefixes',*args,pre_state=H(1),formation_height=2,signed_height=height,receipt_sha256=H(2))
            self.reject('F01_LIVE_ONLY_FIELDS',lambda:F.fixture_job('verify-live',*args,pre_state=H(1),observation='u-4'))

    def test_seed_artifacts_and_encrypted_wallet_state_names(self):
        with environment() as (run,freeze,directory):
            artifacts=directory/'formed-artifacts';artifacts.mkdir(mode=0o700)
            job=F.fixture_job('seed',run,artifacts,freeze);value=seed_files(artifacts,job)
            self.assertIs(F.seed_result(value,job,artifacts),value)
            self.assertIn('sender_state_sha256',value['wallets']);self.assertNotIn('sender_locks_sha256',value['wallets'])

    def test_seed_exact_request_or_payment_mutation_refused(self):
        for filename in ('formed-payment-request.json','exact-payment.bin'):
            with environment() as (run,freeze,directory):
                artifacts=directory/'formed-artifacts';artifacts.mkdir(mode=0o700)
                job=F.fixture_job('seed',run,artifacts,freeze);value=seed_files(artifacts,job)
                (artifacts/filename).chmod(0o600);(artifacts/filename).write_bytes(b'changed')
                with self.subTest(filename=filename),self.assertRaises(F.Failure):F.seed_result(value,job,artifacts)

    def test_marker_create_only_and_offline_lease_handoff(self):
        with environment() as (run,freeze,directory):
            with F.FormedPhases(run.path) as phases:
                phases.create_marker(run);original=phases.active
                self.assertEqual(json.loads((run.path/'FORMED-WITHHOLDING-TEST.json').read_bytes())['schema'],'cec-formed-withholding-test-v1')
                self.reject('F01_MARKER_ONCE',lambda:phases.create_marker(run))
                with (run.path/'operation.lock').open('rb') as rival:
                    with self.assertRaises(BlockingIOError):fcntl.flock(rival,fcntl.LOCK_EX|fcntl.LOCK_NB)
                phases.release_for_helper('seed',run)
                self.assertIsNone(original.fd)
                with (run.path/'operation.lock').open('rb') as helper:
                    fcntl.flock(helper,fcntl.LOCK_EX|fcntl.LOCK_NB)
                held=phases.reacquire('seed');self.assertIsNot(held,original);held.assert_held(run)
                with phases.controller_path.open('rb') as rival:
                    with self.assertRaises(BlockingIOError):fcntl.flock(rival,fcntl.LOCK_EX|fcntl.LOCK_NB)
            self.assertEqual(phases.state,'CLOSED');self.assertIsNone(held.fd)
            self.reject('F01_PHASE_OWNER',phases.check)

    def test_existing_marker_and_local_app_refused(self):
        for name in ('FORMED-WITHHOLDING-TEST.json','LOCAL-APP-TEST.json'):
            with environment() as (run,freeze,directory):
                S.new_file(run.path/name,b'{}')
                with self.assertRaises((F.Failure,FileExistsError)):
                    with F.FormedPhases(run.path) as phases:phases.create_marker(run)

    def test_history_drift_during_helper_refused(self):
        with environment() as (run,freeze,directory):
            with F.FormedPhases(run.path) as phases:
                phases.create_marker(run);phases.release_for_helper('seed',run)
                (run.path/'processes.json').chmod(0o600);(run.path/'processes.json').write_bytes(b'{"processes":[],"changed":true}')
                self.reject('F01_OFFLINE_PROCESS_HISTORY_CHANGED',lambda:phases.reacquire('seed'))

    def test_marker_lock_or_manifest_replacement_refused(self):
        for name in ('operation.lock','FORMED-WITHHOLDING-TEST.json','manifest.json'):
            with environment() as (run,freeze,directory):
                phases=F.FormedPhases(run.path).__enter__();phases.create_marker(run)
                path=run.path/name;raw=path.read_bytes();path.rename(run.path/(name+'.old'));S.new_file(path,raw if name=='operation.lock' else b'changed')
                error=F.Failure('PUBLIC_MUTATION')
                try:
                    with self.subTest(name=name),self.assertRaises((F.Failure,S.Failure)):phases.check()
                finally:phases.__exit__(F.Failure,error,None)
                self.assertEqual(phases.state,'CLOSED');self.assertIsNone(phases.controller_fd)

    def test_inspect_refuses_missing_eight_ordinary_history(self):
        with environment() as (run,freeze,directory):
            with F.FormedPhases(run.path) as phases:
                phases.create_marker(run);phases.release_for_helper('seed',run);phases.reacquire('seed')
                self.reject('F01_OFFLINE_PROCESS_HISTORY',lambda:phases.release_for_helper('inspect',run))

    def test_primary_error_survives_all_descriptor_close_attempts(self):
        with environment() as (run,freeze,directory):
            phases=F.FormedPhases(run.path).__enter__();phases.create_marker(run)
            original=F.Failure('PUBLIC_PRIMARY');close=os.close;closed=[]
            owned={fd:S.identity(os.fstat(fd)) for fd in (phases.controller_fd,phases.directory_fd,phases.lock_fd,phases.active.fd,phases.active.parent_fd)}
            def fails(fd):
                if fd in owned and S.identity(os.fstat(fd))==owned[fd]:
                    closed.append(fd);close(fd);raise OSError('synthetic private detail')
                close(fd)
            with mock.patch.object(F.os,'close',side_effect=fails):
                phases.__exit__(F.Failure,original,None)
            self.assertEqual(len(closed),5);self.assertEqual(len(set(closed)),5)
            self.assertEqual(phases.state,'CLOSED');self.assertIsNone(phases.active)
            phases.__exit__(None,None,None)

    def test_qualification_precedes_fixture_private_reads(self):
        with mock.patch.object(F,'F01_INSPECTOR_QUALIFICATION_SHA256',None), \
             mock.patch.object(F.Path,'mkdir',side_effect=AssertionError):
            self.reject('F01_GENUINE_STOPPED_INSPECTOR_NOT_QUALIFIED',lambda:F.FixtureStages(C.freeze(),None))

    def test_fixture_attempt_poison_after_preflight_failure(self):
        stage=object.__new__(F.FixtureStages);stage.failed=False;stage.used=set()
        stage.check=mock.Mock(side_effect=F.Failure('PUBLIC_PREFLIGHT'))
        self.reject('PUBLIC_PREFLIGHT',lambda:stage.invoke('seed',1))
        self.assertTrue(stage.failed);self.assertEqual(stage.used,{'seed'})
        self.reject('F01_FIXTURE_TERMINAL',lambda:stage.invoke('seed',2))

    def test_unsupported_postrelease_helpers_refuse_before_any_stage_work(self):
        stage=object.__new__(F.FixtureStages);stage.failed=False;stage.check=mock.Mock(side_effect=AssertionError)
        for action in ('verify-inclusion','inspect-stopped'):
            self.reject('F01_INCLUSION_STOPPED_TRANSPORT_JOIN_REQUIRED',lambda:stage.invoke(action,1))
        stage.check.assert_not_called()

    def test_failed_reacquisition_is_terminal_not_retryable(self):
        with environment() as (run,freeze,directory):
            with F.FormedPhases(run.path) as phases:
                phases.create_marker(run);phases.release_for_helper('seed',run)
                with (run.path/'operation.lock').open('rb') as helper:
                    fcntl.flock(helper,fcntl.LOCK_EX|fcntl.LOCK_NB)
                    with self.assertRaises(BlockingIOError):phases.reacquire('seed')
                self.assertEqual(phases.state,'FAILED')
                self.reject('F01_REACQUIRE_ORDER',lambda:phases.reacquire('seed'))
                self.assertIsNone(phases.active)

    def test_failed_handoff_close_poison_preserves_original(self):
        with environment() as (run,freeze,directory):
            phases=F.FormedPhases(run.path).__enter__();phases.create_marker(run)
            original=F.Failure('PUBLIC_LEASE_CLOSE');context=phases.context
            def close(*args):
                context.__exit__(*args);raise original
            phases.context=SimpleNamespace(__exit__=close)
            try:
                with self.assertRaises(F.Failure) as raised:phases.release_for_helper('seed',run)
                self.assertIs(raised.exception,original)
                self.assertEqual(phases.state,'FAILED');self.assertIsNone(phases.active)
                self.reject('F01_REACQUIRE_ORDER',lambda:phases.reacquire('seed'))
            finally:phases.__exit__(F.Failure,original,None)
            self.assertEqual(phases.state,'CLOSED')

    def history(self,run):
        rows=[]
        for index,(role,kind) in enumerate((r,k) for r in F.ROLES for k in ('node','engine')):
            row={'operator':role,'kind':kind,'pid':900000000+index,'start_ticks':str(100+index),
                 'boot_id':S.PLAN['clock']['boot_id'],'exit_code':0,'terminal':'EXIT_OBSERVED','argv':['/public/'+kind]}
            rows.append(row)
            record={'pid':row['pid'],'start_ticks':100+index,'parent_pid':os.getpid(),'label':role+'-'+kind,
                'boot_id':row['boot_id'],'argv':['/public/namespace-launcher'],'actual_argv':row['argv'],
                'signals':[{'signal':15,'at_ns':S.now_ns()-1}], 'reaped':True,
                'identity_absent':True,'exit_code':0,'terminal_observed_ns':S.now_ns()}
            S.OWNED.append({'native_record':row,'record':record,'child':SimpleNamespace(pid=row['pid'],returncode=0)})
        path=run.path/'processes.json';path.chmod(0o600);path.write_bytes(F.encoded({'processes':rows}))
        return rows

    def test_inspect_handoff_requires_all_eight_retained_ordinary_terminals(self):
        with environment() as (run,freeze,directory):
            with F.FormedPhases(run.path) as phases:
                phases.create_marker(run);phases.release_for_helper('seed',run);phases.reacquire('seed')
                self.history(run);phases.release_for_helper('inspect',run)
                self.assertIsNone(phases.active)
                held=phases.reacquire('inspect');held.assert_held(run)
                self.assertEqual(phases.state,'stopped')

    def test_inspect_rejects_forged_terminal_or_extra_restart(self):
        for variant in ('bool','unreaped','extra','missing_owned'):
            with environment() as (run,freeze,directory):
                with F.FormedPhases(run.path) as phases:
                    phases.create_marker(run);phases.release_for_helper('seed',run);phases.reacquire('seed')
                    rows=self.history(run)
                    if variant=='bool':rows[0]['exit_code']=False
                    elif variant=='unreaped':S.OWNED[0]['record']['reaped']=False
                    elif variant=='extra':rows.append(copy.deepcopy(rows[0]))
                    else:S.OWNED.pop()
                    (run.path/'processes.json').write_bytes(F.encoded({'processes':rows}))
                    with self.subTest(variant=variant),self.assertRaises(F.Failure):phases.release_for_helper('inspect',run)

    def test_stopped_oracle_uses_exact_encrypted_state_names(self):
        context={k:H(i+1) for i,k in enumerate(('run_id','manifest_sha256','config_hash_hex'))}
        wallets={k:H(i+10) for i,k in enumerate(('sender_pending_sha256','fork_pending_sha256','sender_state_sha256','fork_state_sha256'))}
        expected={'pre_state_sha256':H(4),'receipt_sha256':H(5),'rc_sha256':H(6),'payment_sha256':H(7),
            'tx_id_hex':H(8),'u_tx_id_hex':H(9),'wallets':wallets,'validators':{}}
        rows=[]
        for role in F.ROLES:
            before={k:H(i+20) for i,k in enumerate(('reserve_history_sha256','reserve_vote_sha256','publish_vote_sha256'))}
            expected['validators'][role]=before
            rows.append({**before,'operator':role,'reserve_count':1,'height':8,'rc_sha256':H(6),'payment_sha256':H(7),
                'certified_tx_id_hex':H(8),'u_only_reserved_to':H(9) if role=='v003' else None,
                'checkpoint_receipt_sha256':H(5),'t_inclusions':1,'u_inclusions':0})
        value={**context,'schema':F.FIXTURE_RESULT,'action':'inspect-stopped','status':'PASS','pre_state_sha256':H(4),
            'receipt_sha256':H(5),'signed_height':6,'root_hex':H(30),'tree_size':4,'validators':rows,'wallets':wallets}
        signed={'height':6,'root_hex':H(30),'tree_size':4}
        self.assertIs(F.inspected(value,context,expected,signed),value)
        value=copy.deepcopy(value);value['wallets']['sender_state_sha256']=H(99)
        self.reject('F01_PENDING_ENCRYPTED_STATE_UNCHANGED',lambda:F.inspected(value,context,expected,signed))

    def test_fixture_absolute_deadline_refuses_before_placement(self):
        with environment():
            for deadline in (True,1,S.PLAN['work_deadline_ns']+1):
                stage=object.__new__(F.FixtureStages);stage.failed=False;stage.used=set();stage.check=mock.Mock()
                self.reject('F01_FIXTURE_DEADLINE',lambda:stage.invoke('seed',deadline))
                self.assertTrue(stage.failed)

    def test_actual_public_child_offline_flock_and_raw_result_join(self):
        with environment() as (run,freeze,directory):
            with F.FormedPhases(run.path) as phases:
                phases.create_marker(run)
                artifacts=directory/'formed-artifacts';artifacts.mkdir(mode=0o700)
                job=F.fixture_job('seed',run,artifacts,freeze);value=seed_files(artifacts,job)
                freeze['seed_sha256']=F.sha(F.encoded(job))
                stage=object.__new__(F.FixtureStages)
                stage.freeze=freeze;stage.phases=phases;stage.run=run;stage.held=phases.active
                stage.directory=artifacts;stage.seed=None;stage.failed=False;stage.used=set()
                stage.ops=SimpleNamespace(check=lambda r:None)
                stage.bind_run=lambda:setattr(stage,'held',phases.active)
                expected=artifacts/'public-synthetic-helper-result.json';S.new_file(expected,json.dumps(value,indent=2).encode())
                program=('import fcntl,json,os,sys; from pathlib import Path; '
                    'job=json.loads(Path(sys.argv[1]).read_bytes()); '
                    'lock=open(Path(job["run"])/"operation.lock","rb");fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB);'
                    'print(os.getpid(),flush=True);sys.stdin.readline();'
                    'out=open(job["output"],"xb");out.write(Path(sys.argv[2]).read_bytes());out.close();'
                    'print("FORMED_WITHHOLDING_FIXTURE_PASS",flush=True)')
                retained=[]
                def command(label,argv,pin,seconds,**kwargs):
                    self.assertIsNone(phases.active);self.assertEqual(pin,freeze['fixture_image']['sha256'])
                    child=subprocess.Popen([sys.executable,'-I','-B','-c',program,argv[2],str(expected)],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
                    try:
                        pid=int(child.stdout.readline());identity=E.process_identity(pid)
                        child.stdin.write(b'continue\n');child.stdin.flush()
                        out,err=child.communicate(timeout=5)
                    finally:
                        if child.poll() is None:child.kill();child.wait(timeout=5)
                    self.assertEqual(child.returncode,0);self.assertEqual(err,b'')
                    item={'child':child,'record':{'pid':pid,'start_ticks':identity['start_ticks'],'parent_pid':os.getpid(),
                        'argv':argv,'exit_code':0,'reaped':True,'identity_absent':not Path('/proc',str(pid)).exists(),
                        'terminal_observed_ns':S.now_ns(),'signals':[]}}
                    S.OWNED.append(item);retained.append(item)
                    return out,item
                with mock.patch.object(F,'qualification_required'),mock.patch.object(S,'command',side_effect=command):
                    result,raw,record=stage.invoke('seed',S.now_ns()+10*F.NS)
                self.assertEqual(result,value);self.assertEqual(record['result_sha256'],F.sha(raw))
                self.assertNotEqual(raw,F.encoded(value));self.assertIs(stage.seed,result)
                self.assertEqual(len(retained),1);self.assertTrue(retained[0]['record']['identity_absent'])
                print('PUBLIC_FIXTURE_CHILD_CLOSED '+json.dumps(retained[0]['record'],sort_keys=True))

if __name__=='__main__':
    suite=unittest.defaultTestLoader.loadTestsFromTestCase(OrchestrationTests)
    assert suite.countTestCases()==26
    result=unittest.TextTestRunner(verbosity=2).run(suite)
    raise SystemExit(0 if result.wasSuccessful() and not result.skipped else 1)
