#!/usr/bin/env python3
"""Focused fixed-case contracts; no native network or proof generation."""
import importlib.util
import os
from pathlib import Path
import shutil
import sys
import tempfile
import time
import unittest
from types import SimpleNamespace
ROOT=Path(__file__).resolve().parents[3]
def module(relative):
    path=ROOT/relative;spec=importlib.util.spec_from_file_location(path.stem.replace('-','_'),path)
    value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value
M=module('crates/cec-lab/tests/a5_conflict_native.py')
I=module('scripts/cec-a5-successor-inputs.py')
B=module('scripts/cec-bench-concurrent.py')

class Contract(unittest.TestCase):
    def setUp(self):
        self.old=os.umask(0o077)
        self.root=Path(tempfile.mkdtemp(prefix='w09-component-',dir=ROOT/'.local'))
    def tearDown(self):
        shutil.rmtree(self.root);os.umask(self.old)
    def test_exact_conflict_schedule_rejects_changed_branch_and_count(self):
        value=I.workload('W09');self.assertEqual(M.validate_workload(value)['measured_actions'],4)
        value['actions'][2]['sender']='other'
        with self.assertRaisesRegex(M.Failure,'W09_FIXED_GROUPS'):M.validate_workload(value)
        value=I.workload('W09');value['schedule']['drain_seconds']=119
        with self.assertRaises(M.Failure):M.validate_workload(value)
    def test_measured_workload_and_authority_are_distinct_from_readiness(self):
        measured=I.workload('W09',True);self.assertEqual(M.workload_purpose(measured),M.MEASURED)
        self.assertEqual(M.validate_workload(measured)['measured_actions'],4)
        measured['schema']='cec-a5-w09-readiness-workload-v1'
        with self.assertRaisesRegex(M.Failure,'W09_WORKLOAD_SCHEMA'):M.validate_workload(measured)
        value={'schema':'cec-a5-w09-readiness-authority-v1',
            'state':'REVIEWED_COMPONENT_PASS_NATIVE_NOT_RUN',
            **{key:{} for key in ('source_commit','source_sha256','build_freeze','driver_freeze',
                'network_freeze','roles','qualification','independent_review')}}
        with self.assertRaisesRegex(M.Failure,'W09_AUTHORITY_SCHEMA'):
            M.authority(value,{}, {},None,M.MEASURED)
    def test_live_genuine_observation_requires_exact_context_and_shared_clock(self):
        import copy
        plan={'run_id':'a'*32,'manifest_sha256':'b'*64};action={'tx_id_hex':'c'*64}
        command={'started_ns':100,'finished_ns':200}
        value={'schema':'cec-a5-w09-live-observation-v1','state':'PASS','clock':'CLOCK_MONOTONIC',
            **plan,**action,'time_namespace_inode':os.stat('/proc/self/ns/time').st_ino,
            'started_ns':110,'checkpoint_verified_ns':120,'recipient_verification_started_ns':130,
            'recipient_verification_complete_ns':140,'recipient_respend_ready_ns':140,'finished_ns':150,
            'verified_height':3,'history_bytes':1000,'exact_committed_payment':True,
            'recipient_declared_value_verified':True,'recipient_witness_spendable':True}
        self.assertEqual(M.validate_live(value,action,plan,command)['checkpoint_verified_ns'],120)
        for key,replacement in (('time_namespace_inode',0),('tx_id_hex','d'*64),
                ('checkpoint_verified_ns',90),('recipient_verification_complete_ns',201),
                ('recipient_witness_spendable',False)):
            changed=copy.deepcopy(value);changed[key]=replacement
            with self.subTest(key=key),self.assertRaises(M.Failure):M.validate_live(changed,action,plan,command)
        changed={**value,'recipient_spendable':'PRIVATE_BALANCE_CANARY'}
        with self.assertRaises(M.Failure):M.validate_live(changed,action,plan,command)

    def stopped_fixture(self,mode='cec'):
        trace={'mode':mode,'run_id':'a'*32,'actions':[],'polls':[]}
        for i,g in enumerate(M.GROUPS):
            for j,b in enumerate(('a','b')):trace['actions'].append({'index':1+2*i+j,'group':g,'branch':b,'tx_id_hex':str(1+2*i+j)*64})
        validators=[]
        for i in range(4):
            groups=[]
            for g in M.GROUPS:
                branches=[]
                for b in ('a','b'):
                    tx=next(a['tx_id_hex'] for a in trace['actions'] if (a['group'],a['branch'])==(g,b))
                    committed=mode=='bft-control' and b=='a';cec=mode=='cec'
                    pending={'schema':'cec-a5-w09-pending-restore-oracle-v1','state':'PASS' if cec else 'NOT_APPLICABLE','tx_id_hex':tx}
                    if cec:pending.update({k:True for k in M.PENDING_RESTORE_FLAGS})
                    wallet={'recipient_declared_value_matches':True,'sender_value_consistent_with_signed_state':True,
                        'pending_journal_retained_before_scan':True,'signed_history_scan':True,
                        'recipient_spendable_again':committed,'unresolved_input_still_locked':cec,
                        'verified_conflict':not cec and not committed,'retained_noncheckpointed_operation':not committed,
                        'pending_restore_oracle':pending}
                    selected=(i in (0,1) if b=='a' else i in (2,3))
                    branches.append({'branch':b,'tx_id_hex':tx,'independently_committed':committed,'height':3 if committed else None,
                        'selected_reservation_retained':True if cec and selected else None,'wallet_value':wallet if i==0 else None})
                groups.append({'group':g,'included_branches':0 if cec else 1,'branches':branches})
            validators.append({'operator_id':f'v{i:03}','groups':groups})
        oracle={'schema':'cec-a5-w09-replay-oracle-v1','state':'PASS','run_id':trace['run_id'],
            'manifest_sha256':'b'*64,'mode':mode,'validators':validators}
        return oracle,trace

    def test_stopped_pending_restore_requires_every_true_flag_and_original_transaction(self):
        import copy
        oracle,trace=self.stopped_fixture();self.assertEqual(len(M.validate_stopped_oracle(oracle,trace,'b'*64)),4)
        for flag in M.PENDING_RESTORE_FLAGS:
            for kind in ('missing','false','numeric'):
                changed=copy.deepcopy(oracle);pending=changed['validators'][0]['groups'][0]['branches'][0]['wallet_value']['pending_restore_oracle']
                if kind=='missing':del pending[flag]
                else:pending[flag]=False if kind=='false' else 1
                with self.subTest(flag=flag,kind=kind),self.assertRaisesRegex(M.Failure,'W09_PENDING_RESTORE_ORACLE'):
                    M.validate_stopped_oracle(changed,trace,'b'*64)
        for key,value in (('tx_id_hex','f'*64),('state','NOT_APPLICABLE')):
            changed=copy.deepcopy(oracle);changed['validators'][0]['groups'][0]['branches'][0]['wallet_value']['pending_restore_oracle'][key]=value
            with self.assertRaises(M.Failure):M.validate_stopped_oracle(changed,trace,'b'*64)
        for key,value in (('mode','bft-control'),('state','FAIL')):
            changed=copy.deepcopy(oracle);changed[key]=value
            with self.assertRaises(M.Failure):M.validate_stopped_oracle(changed,trace,'b'*64)
        changed=copy.deepcopy(oracle);changed['validators'][2]['groups'][0]['branches'][1]['tx_id_hex']='f'*64
        with self.assertRaises(M.Failure):M.validate_stopped_oracle(changed,trace,'b'*64)
        changed=copy.deepcopy(oracle);changed['validators'][0]['groups'][0]['branches'][0]['wallet_value']['retained_noncheckpointed_operation']=False
        with self.assertRaises(M.Failure):M.validate_stopped_oracle(changed,trace,'b'*64)

    def test_bft_pending_restore_is_not_applicable_and_original_winner_loser_semantics_remain(self):
        oracle,trace=self.stopped_fixture('bft-control');actual=M.validate_stopped_oracle(oracle,trace,'b'*64)
        self.assertEqual(sum(b['independently_committed'] for b in actual.values()),2)
        pending=oracle['validators'][0]['groups'][0]['branches'][0]['wallet_value']['pending_restore_oracle']
        pending.update(state='PASS',**{k:True for k in M.PENDING_RESTORE_FLAGS})
        with self.assertRaisesRegex(M.Failure,'W09_PENDING_RESTORE_ORACLE'):M.validate_stopped_oracle(oracle,trace,'b'*64)

    def test_status_preserves_unselected_unknown_and_rejects_invented_status_or_wrong_tx(self):
        import copy
        oracle,trace=self.stopped_fixture();tx=trace['actions'][1]['tx_id_hex']
        response={'ok':True,'code':None,'data':{'tx_id_hex':tx,'status':'UNKNOWN','receipt_b64':None,
            'checkpoint_height':None,'last_error':None}}
        self.assertEqual(M.validate_status_response(response,tx)['status'],'UNKNOWN')
        trace['polls']=[{'index':2,'response':response}];M.validate_stopped_oracle(oracle,trace,'b'*64)
        for status in ('PENDING_UNKNOWN','FINAL_NOT_YET_SPENDABLE','CHECKPOINTED'):
            changed=copy.deepcopy(response);changed['data']['status']=status;self.assertEqual(M.validate_status_response(changed,tx)['status'],status)
        for key,value in (('status','PENDING'),('status','PRIVATE_CANARY'),('tx_id_hex','f'*64)):
            changed=copy.deepcopy(response);changed['data'][key]=value
            with self.assertRaises(M.Failure):M.validate_status_response(changed,tx)
        self.assertIsNone(M.validate_status_response(None,tx))
        self.assertIsNone(M.validate_status_response({'ok':False,'code':'NOT_FOUND','data':None},tx))

    def test_owned_command_retains_kernel_wait_and_final_io(self):
        plan={'output_directory':str(self.root),'run_directory':str(self.root),
            'repository':str(ROOT),'whole_deadline_ns':time.monotonic_ns()+15*10**9}
        row=M.command(plan,[sys.executable,'-I','-B','-c','print("public-component")'],'finite',5)
        self.assertTrue(row['wait4_reaped']);self.assertEqual(row['exit_code'],0)
        self.assertEqual(row['io_at_exit_unavailable_reason'],None if row['io_at_exit'] is not None else 'OS_COUNTER_UNAVAILABLE')
        self.assertGreaterEqual(row['rusage']['max_rss_kib'],0)
        self.assertGreaterEqual(row['rusage']['input_512b_units'],0)
        self.assertEqual(M.document(self.root/'finite.json'),row)
        self.assertEqual((self.root/'finite.stdout').read_text(),'public-component\n')
        with self.assertRaises(FileExistsError):M.command(plan,[sys.executable,'-V'],'finite',5)
    def test_fixed_driver_capability_has_no_generic_argv(self):
        python=self.root/'python';shutil.copyfile(sys.executable,python)
        source=self.root/'driver.py';source.write_bytes((ROOT/M.SOURCE).read_bytes())
        sources={M.SOURCE:M.sha(source)}
        capability=B.W09DriverExecution(python_image={'path':str(python),'sha256':M.sha(python),
            'bytes':python.stat().st_size},driver_source=source,source_sha256=sources,
            run_id='a'*32,manifest_sha256='b'*64)
        self.assertEqual(capability.argv(self.root/'plan.json'),
            [str(python),'-I','-B',str(source),'--plan',str(self.root/'plan.json')])
        source.write_text('print("changed")\n')
        run=type('Run',(),{'manifest':{'run_id':'a'*32},'manifest_hash':'b'*64})()
        plan={'schema':M.PLAN,'purpose':'READINESS_EXCLUDED_FROM_PERFORMANCE_POPULATION',
            'repository':str(ROOT),'run_id':'a'*32,'manifest_sha256':'b'*64,'source_sha256':sources,
            'roles':{'driver_source':{'path':str(source)}},'group_arrival_interval_ms':30000,
            'drain_seconds':120,'action_cutoff_seconds':120}
        with self.assertRaisesRegex(B.Failure,'W09_FIXED_SOURCE_CHANGED'):capability.validate(plan,run)
    def test_review_cannot_reuse_unrelated_successful_command(self):
        evidence=self.root/'evidence';evidence.mkdir(mode=0o700)
        qualification=evidence/'qualification.json';review=evidence/'review.json'
        binding={'source_commit':'a'*40,'source_sha256':{M.SOURCE:'b'*64},
            'build_freeze':{'path':'/public/build','sha256':'c'*64},
            'driver_freeze':{'path':'/public/driver','sha256':'d'*64},
            'network_freeze':{'path':'/public/network','sha256':'e'*64},
            'roles':{role:{'sha256':'f'*64} for role in M.ROLES}}
        fake=SimpleNamespace(SUPPORT=self.root,canonical=lambda path,root:path.resolve(strict=True),
            sha=M.sha,read_json=M.document,pinned_evidence=lambda records:None)
        M.new(qualification,{'state':'TERMINAL','exit_code':0,'timed_out':False})
        value={**binding,'qualification':{'path':str(qualification),'sha256':M.sha(qualification)},
            'independent_review':{'path':str(review),'sha256':'0'*64}}
        with self.assertRaisesRegex(M.Failure,'W09_QUALIFICATION_BINDINGS'):M.reviewed_roles(value,fake)
        qualification.unlink()
        bound={key:value[key] for key in ('source_commit','source_sha256','build_freeze','driver_freeze','network_freeze')}
        bound['role_sha256']={role:'f'*64 for role in M.ROLES}
        M.new(qualification,{**bound,'schema':'cec-a5-w09-component-qualification-v1','state':'PASS',
            'scope':'READINESS_EXCLUDED_FROM_PERFORMANCE_POPULATION','commands':{'public': '0'*64}})
        value['qualification']['sha256']=M.sha(qualification)
        text=evidence/'review.md';text.write_text('Public independent structural fixture.\n');text.chmod(0o600)
        M.new(review,{**bound,'schema':'cec-a5-w09-independent-review-v1','state':'ACCEPT',
            'scope':'READINESS_EXCLUDED_FROM_PERFORMANCE_POPULATION','qualification':value['qualification'],
            'findings':[],'review_evidence':{'path':str(text),'sha256':M.sha(text)}})
        value['independent_review']['sha256']=M.sha(review)
        M.reviewed_roles(value,fake)
        value['roles']['fixture']['sha256']='1'*64
        with self.assertRaisesRegex(M.Failure,'W09_QUALIFICATION_BINDINGS'):M.reviewed_roles(value,fake)

    def test_private_reader_refuses_links(self):
        path=self.root/'source.json';M.new(path,{'public':True})
        symlink=self.root/'link.json';symlink.symlink_to(path)
        with self.assertRaises(M.Failure):M.document(symlink)
        hard=self.root/'hard.json';os.link(path,hard)
        with self.assertRaises(M.Failure):M.document(path)

if __name__=='__main__':unittest.main()
