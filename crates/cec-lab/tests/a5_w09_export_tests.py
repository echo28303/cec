#!/usr/bin/env python3
"""Strict public W09 projection tests; synthetic data, no native claim.

The pure selected function is extracted from the actual exporter while its
bootstrap pins are owned by the primary. Full exporter bootstrap is separately
required against final frozen sources before any native collection.
"""
import ast
import copy
import importlib.util
import json
from pathlib import Path
import re
import unittest
from jsonschema import Draft202012Validator
ROOT=Path(__file__).resolve().parents[3]
path=ROOT/'scripts/cec-benchmark-summary.py'
spec=importlib.util.spec_from_file_location('w09_summary',path);H=importlib.util.module_from_spec(spec);spec.loader.exec_module(H)
source=ROOT/'scripts/cec-concurrent-export.py';tree=ast.parse(source.read_text())
function=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='w09_public_population')
context={name:getattr(H,name) for name in ('require','keys','integer','digest_value','sequence','boolean')}
context.update(re=re,NS=10**9,copy=copy)
exec(compile(ast.Module(body=[function],type_ignores=[]),str(source),'exec'),context)
project=context['w09_public_population']
SCHEMA=json.loads((ROOT/'crates/cec-lab/tests/fixtures/a5-w09-readiness.schema.json').read_text())
MEASURED_SCHEMA=json.loads((ROOT/'crates/cec-lab/tests/fixtures/a5-w09-measured.schema.json').read_text())
PENDING_FLAGS=('post_remote_journal_restored','same_owner_wrapping_identity','restored_reopened',
    'restored_exact_retry','restored_pending_intent','restored_full_original_input_locks',
    'restored_signed_history_scan','restored_zero_spendable_full_pending',
    'reselection_refused_insufficient','original_and_restored_journals_unchanged')


class W09Projection(unittest.TestCase):
    def fixture(self):
        tx=[f'{i:064x}' for i in range(1,5)]
        manifest={'run_id':'a'*32,'mode':'cec'};actions=[];groups=[]
        offsets={key:0 for key in H.COMMAND_STAGES if key.startswith(('wallet_prepare','wallet_inputs','wallet_native','wallet_local','wallet_journal','wallet_pending','native_'))}
        for i,group in enumerate(('g01','g02')):
            branches=[]
            for j,branch in enumerate(('a','b')):
                value={'recipient_declared_value_matches':True,'sender_value_consistent_with_signed_state':True,'recipient_spendable_again':False,'pending_journal_retained_before_scan':True,'signed_history_scan':True,'unresolved_input_still_locked':True,'verified_conflict':False,'retained_noncheckpointed_operation':True}
                value['pending_restore_oracle']={'schema':'cec-a5-w09-pending-restore-oracle-v1',
                    'state':'PASS','tx_id_hex':tx[2*i+j],**{name:True for name in PENDING_FLAGS}}
                branches.append({'branch':branch,'tx_id_hex':tx[2*i+j],'independently_committed':False,'height':None,'selected_reservation_retained':True if branch=='a' else None,'wallet_value':value})
                actions.append({'index':1+2*i+j,'group':group,'branch':branch,'tx_id_hex':tx[2*i+j],
                    'scheduled_ns':i*30*10**9,'deadline_ns':(120+i*30)*10**9,'first_submission_ns':i*30*10**9+j,
                    'prepared':True,'independently_committed':False,'verified_height':None,'wallet_value':value,
                    'outcome':'STALLED_UNRESOLVED','verified_outcome':'STALLED_UNRESOLVED',
                    'checkpoint_api_observed_ns':None,'checkpoint_api_height':None,
                    'preparation_timings':{'schema':'cec-wallet-preparation-timings-v1','clock':'shared-process-monotonic-offsets',
                        'tx_id_hex':tx[2*i+j],'offsets_ns':offsets}})
            groups.append({'group':group,'included_branches':0,'branches':branches})
        validators=[]
        for i in range(4):
            copied=copy.deepcopy(groups)
            if i:
                for group in copied:
                    for branch in group['branches']:branch['wallet_value']=None
            validators.append({'operator_id':f'v{i:03}','height':8,'state_hash_hex':'c'*64,'history_files':16,'history_bytes':2000,'groups':copied})
        oracle={'schema':'cec-a5-w09-replay-oracle-v1','state':'PASS','run_id':manifest['run_id'],'manifest_sha256':'b'*64,'mode':'cec',
            'validators':validators,'safety':'AT_MOST_ONE_COMMITTED_BRANCH_PER_GROUP','scope':'private scope text removed'}
        trace={'schema':'cec-a5-w09-driver-trace-v1','state':'PASS','purpose':'READINESS_EXCLUDED_FROM_PERFORMANCE_POPULATION',
            'run_id':manifest['run_id'],'manifest_sha256':'b'*64,'mode':'cec','kind':'real_wallet','plan_sha256':'d'*64,'actions':actions,
            'group_release_skew_ns':[{'group':g,'scheduled_ns':i*30*10**9,'actual_skew_ns':1} for i,g in enumerate(('g01','g02'))],
            'measured_start_ns':0,'offered_end_ns':60*10**9,'cutoff_ns':180*10**9,'finished_ns':180*10**9+1,
            'census':{'offered':4,'prepared':4,'submitted':4,'still_pending':4,'checkpoint_candidates':0,'stalled':4,'timed_out':4,
                'rejected':None,'reserved':4,'receipt_final':0,'checkpoint_final':0,'spendable_again':0,'unknown':0,'conflicted':0,'retained_noncommitted':4,'scope':'orthogonal'}}
        return trace,oracle,manifest
    def test_typed_private_restore_witness_projects_both_locations_for_both_exact_schemas_and_modes(self):
        for mode in ('cec','bft-control'):
            for measured in (False,True):
                trace,oracle,manifest=self.fixture() if mode=='cec' else self.bft_fixture()
                trace['purpose']='A5_MEASURED_POPULATION' if measured else 'READINESS_EXCLUDED_FROM_PERFORMANCE_POPULATION'
                before=copy.deepcopy((trace,oracle,manifest))
                value=project(trace,oracle,manifest,'d'*64)
                Draft202012Validator(MEASURED_SCHEMA if measured else SCHEMA).validate(value)
                self.assertEqual((trace,oracle,manifest),before)
                for row in value['actions']:self.assertNotIn('pending_restore_oracle',row['wallet_value'])
                for validator in value['signed_stopped_oracle']['validators']:
                    for group in validator['groups']:
                        for branch in group['branches']:
                            if branch['wallet_value'] is not None:
                                self.assertNotIn('pending_restore_oracle',branch['wallet_value'])
                self.assertIn('pending_restore_oracle',trace['actions'][0]['wallet_value'])
                self.assertIn('pending_restore_oracle',oracle['validators'][0]['groups'][0]['branches'][0]['wallet_value'])

    def test_projection_refuses_missing_failing_or_extra_restore_witness_before_public_projection(self):
        for flag in PENDING_FLAGS:
            for replacement in (None,False,1):
                trace,oracle,manifest=self.fixture();pending=oracle['validators'][0]['groups'][0]['branches'][0]['wallet_value']['pending_restore_oracle']
                if replacement is None:del pending[flag]
                else:pending[flag]=replacement
                with self.subTest(flag=flag,replacement=replacement),self.assertRaises(H.Invalid):
                    project(trace,oracle,manifest,'d'*64)
        for field,value in (('tx_id_hex','f'*64),('schema','wrong'),('state','NOT_APPLICABLE'),('private_diagnostic','PRIVATE_CANARY')):
            trace,oracle,manifest=self.fixture();oracle['validators'][0]['groups'][0]['branches'][0]['wallet_value']['pending_restore_oracle'][field]=value
            with self.subTest(field=field),self.assertRaises(H.Invalid):project(trace,oracle,manifest,'d'*64)
        trace,oracle,manifest=self.fixture()
        for action in trace['actions']:del action['wallet_value']['pending_restore_oracle']
        for group in oracle['validators'][0]['groups']:
            for branch in group['branches']:del branch['wallet_value']['pending_restore_oracle']
        with self.assertRaises(H.Invalid):project(trace,oracle,manifest,'d'*64)
        trace,oracle,manifest=self.fixture();del trace['actions'][0]['wallet_value']['pending_restore_oracle']
        with self.assertRaises(H.Invalid):project(trace,oracle,manifest,'d'*64)

    def test_bft_requires_exact_not_applicable_without_fake_restore_pass(self):
        for field,value in (('state','PASS'),('tx_id_hex','f'*64),('restored_exact_retry',True)):
            trace,oracle,manifest=self.bft_fixture();oracle['validators'][0]['groups'][0]['branches'][0]['wallet_value']['pending_restore_oracle'][field]=value
            with self.subTest(field=field),self.assertRaises(H.Invalid):project(trace,oracle,manifest,'d'*64)

    def test_safe_stall_retains_orthogonal_pending_and_timeout(self):
        trace,oracle,manifest=self.fixture();value=project(trace,oracle,manifest,'d'*64)
        Draft202012Validator(SCHEMA).validate(value)
        self.assertEqual(value['orthogonal_counts']['still_pending'],4)
        self.assertEqual(value['orthogonal_counts']['timed_out'],4)
        self.assertEqual(value['orthogonal_counts']['stalled'],4)
        self.assertEqual(value['orthogonal_counts']['offered'],4)
        self.assertNotIn('private scope text removed',json.dumps(value))
    def test_censored_clock_fields_always_reject_bool_negative_or_unverified_stamp(self):
        for replacement in (True,-1,1):
            trace,oracle,manifest=self.fixture()
            trace['actions'][0]['checkpoint_verified_ns']=replacement
            with self.subTest(replacement=replacement),self.assertRaises(H.Invalid):
                project(trace,oracle,manifest,'d'*64)
        trace,oracle,manifest=self.fixture();trace['cutoff_ns']+=1
        with self.assertRaisesRegex(H.Invalid,'W09_COMPLETE_OBSERVATION_CLOCK'):
            project(trace,oracle,manifest,'d'*64)
    def bft_fixture(self):
        trace,oracle,manifest=self.fixture();trace['mode']=oracle['mode']=manifest['mode']='bft-control'
        trace['purpose']='A5_MEASURED_POPULATION'
        for validator in oracle['validators']:
            for group in validator['groups']:
                group['included_branches']=1
                for branch in group['branches']:
                    winner=branch['branch']=='a';branch['independently_committed']=winner
                    branch['height']=3 if winner else None;branch['selected_reservation_retained']=None
                    if branch['wallet_value'] is not None:
                        branch['wallet_value']['pending_restore_oracle']={
                            'schema':'cec-a5-w09-pending-restore-oracle-v1','state':'NOT_APPLICABLE',
                            'tx_id_hex':branch['tx_id_hex']}
                        branch['wallet_value'].update(recipient_spendable_again=winner,
                            unresolved_input_still_locked=False,verified_conflict=not winner,
                            retained_noncheckpointed_operation=not winner)
        values={b['tx_id_hex']:b for g in oracle['validators'][0]['groups'] for b in g['branches']}
        for action in trace['actions']:
            row=values[action['tx_id_hex']];action.update(independently_committed=row['independently_committed'],
                verified_height=row['height'],wallet_value=row['wallet_value'])
            if row['independently_committed']:
                start=action['first_submission_ns'];action.update(checkpoint_verified_ns=start+2*10**9,
                    recipient_verification_started_ns=start+3*10**9,
                    recipient_verification_complete_ns=start+4*10**9,recipient_respend_ready_ns=start+4*10**9)
                action['verified_outcome']='CHECKPOINT_FINAL'
            else:action['verified_outcome']='CONFLICT_LOSER_RETAINED'
            action['outcome']='PENDING_UNKNOWN'
        trace['census'].update(still_pending=0,checkpoint_candidates=2,checkpoint_final=2,
            spendable_again=2,conflicted=2,retained_noncommitted=2,stalled=0,reserved=None,receipt_final=None)
        return trace,oracle,manifest
    def test_measured_identity_clock_and_population_do_not_relabel_readiness(self):
        trace,oracle,manifest=self.bft_fixture();value=project(trace,oracle,manifest,'d'*64)
        schema=json.loads((ROOT/'crates/cec-lab/tests/fixtures/a5-w09-measured.schema.json').read_text())
        Draft202012Validator(schema).validate(value)
        self.assertFalse(Draft202012Validator(SCHEMA).is_valid(value))
        self.assertEqual(value['orthogonal_counts']['offered'],4)
        self.assertEqual(value['orthogonal_counts']['still_pending'],0)
        self.assertEqual(value['orthogonal_counts']['conflicted'],2)
        self.assertEqual(value['actions'][0]['outcome'],'PENDING_UNKNOWN')
        self.assertEqual(value['actions'][1]['timing_censor_reason'],'BFT_CONFLICT_LOSER')
        for key,replacement in (('checkpoint_verified_ns',True),('recipient_verification_complete_ns',-1),
                ('recipient_respend_ready_ns',180*10**9+2)):
            changed=copy.deepcopy(trace);changed['actions'][0][key]=replacement
            with self.subTest(key=key),self.assertRaises(H.Invalid):project(changed,oracle,manifest,'d'*64)
    def test_late_live_observation_remains_censored_after_verified_stop(self):
        trace,oracle,manifest=self.bft_fixture()
        trace['actions'][0]['recipient_verification_complete_ns']=130*10**9
        trace['actions'][0]['recipient_respend_ready_ns']=130*10**9
        value=project(trace,oracle,manifest,'d'*64)
        self.assertEqual(value['actions'][0]['timing_censor_reason'],'AFTER_ACTION_DEADLINE')
        self.assertEqual(value['actions'][0]['outcome'],'PENDING_UNKNOWN')
        self.assertEqual(value['actions'][0]['verified_outcome'],'CHECKPOINT_FINAL')

    def test_finality_hint_cannot_override_signed_outcome(self):
        trace,oracle,manifest=self.fixture();trace['actions'][0]['independently_committed']=True
        with self.assertRaisesRegex(H.Invalid,'W09_FINAL_VALUE_JOIN'):project(trace,oracle,manifest,'d'*64)
    def test_unknown_fields_and_changed_population_are_refused(self):
        trace,oracle,manifest=self.fixture();oracle['private_diagnostic']='do not export'
        with self.assertRaises(H.Invalid):project(trace,oracle,manifest,'d'*64)
        trace,oracle,manifest=self.fixture();trace['actions'].pop()
        with self.assertRaises(H.Invalid):project(trace,oracle,manifest,'d'*64)
    def test_balance_canary_field_is_structurally_refused(self):
        trace,oracle,manifest=self.fixture()
        oracle['validators'][0]['groups'][0]['branches'][0]['wallet_value']['sender_spendable']='PRIVATE_BALANCE_CANARY'
        with self.assertRaises(H.Invalid):project(trace,oracle,manifest,'d'*64)

    def test_permission_denied_io_preserves_process_identity_and_censors_endpoints(self):
        resource=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='resource_projection')
        proc=next(n for n in resource.body if isinstance(n,ast.FunctionDef) and n.name=='proc')
        env={**context,'H':H,'members':['v000','v001','v002','v003'],'label':None}
        label=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='label')
        exec(compile(ast.Module(body=[label,proc],type_ignores=[]),str(source),'exec'),env)
        sample={'pid':100,'start_ticks':200,'cpu_ticks':3,'rss_bytes':4096,'lifetime_hwm_bytes':8192,
            'io':None,'threads':1,'state':'R'}
        row=env['proc'](sample)
        self.assertEqual(row['pid'],100);self.assertEqual(row['cpu_ticks'],3);self.assertEqual(row['rss_bytes'],4096)
        self.assertIsNone(row['io'])
        first={**sample,'io':{key:0 for key in H.IO_NAMES}}
        third={**sample,'io':{key:1 for key in H.IO_NAMES}}
        env['samples']=[{'elapsed_ns':i*10,'sample_finished_elapsed_ns':i*10+1,'nodes':[],
            'driver_processes':[],'supervisor_process':env['proc'](item)} for i,item in enumerate((first,sample,third))]
        begin=next(i for i,n in enumerate(resource.body) if isinstance(n,ast.Assign)
            and any(isinstance(t,ast.Name) and t.id=='endpoints' for t in n.targets))
        exec(compile(ast.Module(body=resource.body[begin:begin+2],type_ignores=[]),str(source),'exec'),env)
        endpoint=env['endpoints'][(100,200)]
        self.assertIsNone(endpoint['delta'])
        self.assertEqual(endpoint['unavailable_reason'],'OS_PROCESS_IO_PERMISSION_DENIED')

    def test_deadline_outcome_is_not_rewritten_by_later_verification(self):
        trace,oracle,manifest=self.fixture();trace['actions'][0]['outcome']='PENDING_UNKNOWN'
        value=project(trace,oracle,manifest,'d'*64)
        self.assertEqual(value['actions'][0]['outcome'],'PENDING_UNKNOWN')
        self.assertEqual(value['actions'][0]['verified_outcome'],'STALLED_UNRESOLVED')

if __name__=='__main__':unittest.main()
