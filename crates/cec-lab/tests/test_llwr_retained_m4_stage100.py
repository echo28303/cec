"""Inert retained R11 stage100 selection, accounting and refusal contracts."""
import copy
import importlib.util
import hashlib
import json
import os
import tempfile
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]
def load(path,name):
    spec=importlib.util.spec_from_file_location(name,ROOT/path)
    value=importlib.util.module_from_spec(spec);sys.modules[name]=value;spec.loader.exec_module(value);return value
O=load('crates/cec-lab/tests/test_llwr_completion_observation.py','retained_m4_test_helpers')
C=O.C
R=load('scripts/cec-llwr-runner.py','retained_m4_test_runner')
F=load('scripts/cec-llwr-native-finalizer.py','retained_m4_test_finalizer')


def fixture():
    original=O.value();old={};counter=0
    for cell in C.cells(original):
        rows=C.blank_rows(cell)
        for row in rows:
            prior=cell['cell']!='M4' or row['index']==0
            if prior:
                counter+=1;row.update(tx_id_hex=f'{counter:064x}',status='LATE',dispatched=True)
            else:row.update(status='NOT_DISPATCHED',constructed=True,offered=False,dispatched=False,tx_id_hex=f'{203+row["index"]:064x}',
                authenticated_final=False,checkpointed=False,spendable=False)
        old[cell['id']]=rows
    assert counter==203
    measured=[dict(index=i,sample='measured',tx_id_hex=f'{203+i:064x}',status='LATE',dispatched=True) for i in range(1,101)]
    data=dict(stage_payment_count=100,selected_action_indices=list(range(1,101)))
    contract=dict(original=original,old_rows=old,input=data)
    ids={f'{i:064x}':509 if i<=203 else 510 for i in range(1,304)}
    return contract,measured,ids


class RetainedStage100(unittest.TestCase):
    def test_original_frozen_driver_profile_identity_matches_its_bytes(self):
        # Use the real lab profile validator in distinct frozen/current modules;
        # no generator command, Run construction, API or key access is needed.
        with tempfile.TemporaryDirectory(prefix='retained-driver-identity-') as directory:
            run=Path(directory);run.chmod(0o700);(run/'bin').mkdir(mode=0o700)
            driver=run/'bin/cec-lab-driver.py'
            driver.write_bytes((ROOT/'scripts/cec-lab').read_bytes()+b'\n# frozen original fixture bytes\n');driver.chmod(0o500)
            sha=C.digest(driver)
            manifest=run/'manifest.json';C.atomic(manifest,dict(binaries={'driver':dict(file='bin/cec-lab-driver.py',sha256=sha)}))
            value=dict(run_directory=str(run),manifest_sha256=C.digest(manifest));runtime=dict(roles={'driver':dict(sha256=sha)})
            with patch.dict(os.environ,{'CEC_LAB_REPOSITORY':'/sentinel-caller-context'}):
                frozen=C.retained_lab(value,runtime)
                self.assertEqual(os.environ['CEC_LAB_REPOSITORY'],'/sentinel-caller-context')
            self.assertEqual(frozen.ROOT,ROOT)
            current=C.load('scripts/cec-lab','retained_identity_current_fixture')
            expected={name:'a'*64 for name in current.PROFILE_FILES}
            identity=dict(schema='cec-lab-profile-identity-v1',profile_name=current.ACTIVE_PROFILE_NAME,
                profile_id_hex='b'*64,artifact_sha256=expected,driver_sha256=sha)
            frozen.validate_profile_identity(identity,expected)
            with self.assertRaisesRegex(current.LabError,'REFERENCE_PROFILE_IDENTITY_MISMATCH'):
                current.validate_profile_identity(identity,expected)
            for mutation in (dict(driver_sha256='0'*64),dict(profile_name='unqualified'),dict(artifact_sha256={})):
                with self.subTest(mutation=mutation),self.assertRaises(frozen.LabError):
                    frozen.validate_profile_identity(dict(identity,**mutation),expected)

    def test_original_driver_role_bytes_and_path_refuse_before_import(self):
        with tempfile.TemporaryDirectory(prefix='retained-driver-refusal-') as directory:
            run=Path(directory);run.chmod(0o700);(run/'bin').mkdir(mode=0o700)
            driver=run/'bin/cec-lab-driver.py';driver.write_bytes(b'INERT_NO_IMPORT\n');driver.chmod(0o500)
            sha=C.digest(driver);manifest=run/'manifest.json'
            runtime=dict(roles={'driver':dict(sha256=sha)})
            for change in ('runtime_role','changed_bytes','escape','absolute','symlink'):
                driver.chmod(0o600);driver.write_bytes(b'INERT_NO_IMPORT\n');driver.chmod(0o500)
                entry=dict(file='bin/cec-lab-driver.py',sha256=sha);selected=copy.deepcopy(runtime)
                if change=='runtime_role':selected['roles']['driver']['sha256']='0'*64
                if change=='changed_bytes':
                    driver.chmod(0o600);driver.write_bytes(b'CHANGED_INERT_NO_IMPORT\n');driver.chmod(0o500)
                if change=='escape':entry['file']='bin/../bin/cec-lab-driver.py'
                if change=='absolute':entry['file']=str(driver)
                if change=='symlink':
                    (run/'bin/alias.py').symlink_to(driver);entry['file']='bin/alias.py'
                manifest.write_text(json.dumps(dict(binaries={'driver':entry})));manifest.chmod(0o600)
                value=dict(run_directory=str(run),manifest_sha256=C.digest(manifest))
                with self.subTest(change=change),patch.object(C,'load') as loader,self.assertRaises(C.Refused):
                    C.retained_lab(value,selected)
                loader.assert_not_called()

    def test_predebit_public_profile_refusal_is_fixed_and_cannot_launch(self):
        class ProfileError(Exception):pass
        from unittest.mock import Mock
        args=SimpleNamespace(plan=Path('/public/header'),attempt_ledger=Path('/public/ledger'))
        header=dict(run_directory='/public/run',manifest_sha256='a'*64,runtime_build='old',auxiliary_build='new',
            source_binding={'compiled_source_sha256':'b'*64})
        runtime=dict(roles={'driver':{'sha256':'c'*64}});auxiliary=dict(roles={C.ROLE:{'sha256':'d'*64}})
        contract=dict(input={'terminal_ledger':{'sha256':'a'*64},'new_auxiliary_role':{'sha256':'d'*64}})
        grant=SimpleNamespace(validate=Mock(),claim_invocation=Mock())
        store=SimpleNamespace(select=lambda build:(build,runtime if build=='old' else auxiliary))
        run=SimpleNamespace(path=Path('/public/run'),manifest_hash='a'*64,
            manifest={'binaries':{'driver':{'sha256':'c'*64}}},processes=lambda:[],check_process=Mock(),
            require_active_profile=Mock(side_effect=ProfileError('PRIVATE_VALUES_MUST_NOT_ESCAPE')))
        lab=SimpleNamespace(Run=lambda path:run,LabError=ProfileError)
        def helper(path,name):
            if path=='scripts/cec_llwr_healthy_grant.py':return grant
            if path=='scripts/cec_artifacts.py':return SimpleNamespace(Store=lambda path:store)
            self.fail('Profile refusal must precede other helpers')
        with patch.object(C,'private',side_effect=lambda path,*a:path),patch.object(C,'read',return_value=header),\
             patch.object(C,'digest',return_value='a'*64),patch.object(C,'retained_closure',return_value=contract),\
             patch.object(C,'load',side_effect=helper),patch.object(C,'retained_lab',return_value=lab),\
             patch.object(C,'provenance'),patch.object(C,'replay_images'),patch.object(C,'execute_profile') as launch:
            with self.assertRaisesRegex(C.Refused,'^RETAINED_ORIGINAL_PROFILE_REFUSED$') as caught:
                C.retained_preflight(args,charged=False)
        self.assertIsNone(caught.exception.__cause__)
        run.require_active_profile.assert_called_once_with();launch.assert_not_called();grant.claim_invocation.assert_not_called()

    def test_selection_refuses_warmup_full1000_partial_shift_and_boolean(self):
        good=dict(stage_payment_count=100,selected_action_indices=list(range(1,101)))
        self.assertEqual(C.retained_selection(good),100)
        for mutation in (dict(stage_payment_count=1000),dict(stage_payment_count=True),
                         dict(selected_action_indices=list(range(100))),dict(selected_action_indices=list(range(2,102))),
                         dict(selected_action_indices=list(range(1,100))),dict(selected_action_indices=[True,*range(2,101)])):
            with self.subTest(mutation=mutation),self.assertRaises(C.Refused):C.retained_selection(dict(good,**mutation))

    def test_bounds_prospective_sum_not_arbitrary_reopen_cap(self):
        good=dict(reopen_seconds=2200,age_seconds=120,release_seconds=7200,join_seconds=120,driver_max_seconds=9640)
        self.assertEqual(C.retained_bounds(good,39370),9640)
        for mutation in (dict(driver_max_seconds=9641),dict(reopen_seconds=True),dict(age_seconds=0),dict(driver_max_seconds=50000)):
            with self.subTest(mutation=mutation),self.assertRaises(C.Refused):C.retained_bounds(dict(good,**mutation),39370)

    def test_combined_accounting_retains_original900_and_old_warmup_by_reference(self):
        contract,new,ids=fixture();before=copy.deepcopy(contract)
        observed=C.retained_observed(contract,new)
        m4=next(rows for cell,rows in observed if cell['id']=='M4')
        self.assertEqual(len(m4),1001);self.assertIs(m4[0],contract['old_rows']['M4'][0])
        self.assertIs(m4[101],contract['old_rows']['M4'][101]);self.assertEqual(contract,before)
        self.assertEqual(sum(r['status']=='NOT_DISPATCHED' for r in m4),900)
        verified=dict(status='PASS',validators=9,verified=dict(issued_atomic='120089',burned_atomic='303',spent_count=2606,tree_size=2606))
        with patch.object(C,'validate_release_genesis_population'):
            got,_=C.monetary_census(contract['original'],observed,verified,ids,dict(tree_size=2000,issued_atomic='120089'))
        got.update(C.retained_effects(contract,new,ids))
        self.assertEqual(got['unique_effects'],303)
        self.assertEqual(got['partitions'],dict(measured=222,warmup=6,readiness=10,release_control=65))
        self.assertEqual(got['planned_partitions'],dict(measured=1122,warmup=6,readiness=10,release_control=65))
        self.assertEqual((got['burned_atomic'],got['conserved_unburned_atomic']),('303','119786'))
        self.assertEqual(got['full_m4_status'],'INCOMPLETE')

    def test_census_refuses_removed_old_extra_unselected_or_wrong_height_effect(self):
        contract,new,ids=fixture()
        for change in ('old_removed','unselected_extra','old_wrong_height','new_wrong_height','prior_as_new','wrong_selected_id','unexpected_id'):
            altered=dict(ids);rows=copy.deepcopy(new)
            if change=='old_removed':altered.pop(f'{1:064x}')
            if change=='unselected_extra':altered[f'{304:064x}']=510
            if change=='old_wrong_height':altered[f'{1:064x}']=510
            if change=='new_wrong_height':altered[f'{204:064x}']=509
            if change=='prior_as_new':rows[0]['tx_id_hex']=f'{1:064x}'
            if change=='wrong_selected_id':rows[0]['tx_id_hex']=f'{205:064x}'
            if change=='unexpected_id':altered[f'{9999:064x}']=510
            with self.subTest(change=change),self.assertRaises(C.Refused):C.retained_effects(contract,rows,altered)

    def test_new_rows_refuse_warmup1000_duplicate_and_missing(self):
        contract,new,_=fixture()
        for rows in ([*new,*new],new[:-1],[dict(new[0],sample='warmup'),*new[1:]],
                     [dict(new[0],index=2),*new[1:]]):
            with self.assertRaises(C.Refused):C.retained_observed(contract,rows)

    def test_trace_full_lineage_and_current_age100_clock(self):
        contract,_,_=fixture();cell=C.cells(contract['original'])[-1]
        contract['header']=dict(retained_input=dict(sha256='5'*64),manifest_sha256='3'*64)
        data=contract['input'];data.update(reference_plan=dict(sha256='1'*64),concurrent_plan=dict(sha256='2'*64),
            original_trace=dict(path='/public/oldtrace',sha256='6'*64),original_events=dict(path='/public/oldevents',sha256='7'*64),
            historical_preparation_clock=dict(epoch='OLD_M4_DRIVER_OFFSET_EPOCH',held_barrier_ns=400,age_phase_started_ns=500,binding=dict(path='/public/oldtrace',sha256='6'*64)))
        stage=dict(cell,actions=cell['actions'][1:101]);trace=O.trace(stage)
        for i,row in enumerate(trace['observations'],1):
            tx=contract['old_rows']['M4'][i]['tx_id_hex']
            row.update(index=i,tx_id_hex=tx,original_retained_tx_id_hex=tx,construction_origin='ORIGINAL_RETAINED_PROOF',new_proof_constructed=False)
            row.setdefault('offsets_ns',{})['proof_held']=None
            row.setdefault('offset_intervals_ns',{})['constructed_durable']=None
        trace['binding'].update(actual_sender_proof_jobs_bound=0,m4_preparation_workers=0,
            m4_preparation_proof_jobs_bound=0,m4_preparation_sender_submission_pool_threads_allocated_bound=0,
            m4_preparation_shared_rayon_pool_width=None,m4_preparation_resources=None,retained_preflight_workers=13,
            offered_interval_ms=25000,initializer_scope='HISTORICAL_DECLARATION_NO_INITIALIZATION_IN_CONTINUATION',
            stage_scope='OWNER_SELECTED_STAGE100_DIAGNOSTIC_ORIGINAL_FULL1000_PLAN_IMMUTABLE',retained_mode=True,retained_input_sha256='5'*64,original_trace=data['original_trace'],original_events=data['original_events'],
            retained_stage_payments=100,selected_action_indices=list(range(1,101)),warmup_status='NOT_RUN_IN_CONTINUATION',out_of_stage=900,
            historical_preparation_clock=data['historical_preparation_clock'])
        trace['release_capacity_observation']['public_age']=dict(status='PASS_NATIVE_ANCESTRY_AGE_ONLY',anchor_population=100,current_tip_bracket_equal=True,
            before_after_equal=True,max_suffix_checkpoints=3,max_all_raw_suffix_entries=0,helper_exit_code=0,helper_reaped=True,
            timing_policy=C.TIMING_POLICY,target_status='PASS',target_max_suffix_checkpoints=655,target_max_all_raw_suffix_entries=4,
            hard_max_authenticated_height=2048,authenticated_height=510,public_export_bytes=1000,helper_mode='FULL_FROM_GENESIS_NATIVE_V0',
            application_validation='NOT_PERFORMED_NATIVE_AGE_ONLY')
        C.validate_retained_trace(contract,trace,'4'*64)
        for change in ('selector','oldclock','age_population','warmup','inputpin','proof_jobs','workers','pool','offer_window','held_id',
                       'held_pin','constructed_missing','fresh_proof','construction_clock','proof_clock'):
            bad=copy.deepcopy(trace)
            if change=='selector':bad['binding']['selected_action_indices'][0]=0
            if change=='oldclock':bad['binding']['historical_preparation_clock']['held_barrier_ns']=1
            if change=='age_population':bad['release_capacity_observation']['public_age']['anchor_population']=1000
            if change=='warmup':bad['binding']['warmup_status']='PASS'
            if change=='inputpin':bad['binding']['retained_input_sha256']='0'*64
            if change=='proof_jobs':bad['binding']['actual_sender_proof_jobs_bound']=13
            if change=='workers':bad['binding']['m4_preparation_workers']=32
            if change=='pool':bad['binding']['m4_preparation_shared_rayon_pool_width']=32
            if change=='offer_window':bad['binding']['offered_interval_ms']=250000
            if change=='held_id':bad['observations'][0]['tx_id_hex']='0'*64
            if change=='held_pin':bad['observations'][0]['original_retained_tx_id_hex']='0'*64
            if change=='constructed_missing':bad['observations'][0]['constructed']=False
            if change=='fresh_proof':bad['observations'][0]['new_proof_constructed']=True
            if change=='construction_clock':bad['observations'][0]['offset_intervals_ns']['constructed_durable']=[0,1]
            if change=='proof_clock':bad['observations'][0]['offsets_ns']['proof_held']=1
            with self.subTest(change=change),self.assertRaises(C.Refused):C.validate_retained_trace(contract,bad,'4'*64)

    def test_execute_and_inner_cannot_reach_namespace_or_runtime_before_charged_gate(self):
        args=SimpleNamespace(plan=Path('/public/plan'),parent_netns='1:2')
        for function in (C.execute,C.inner):
            with patch.object(C,'read',return_value={'schema':C.RETAINED_SCHEMA}),\
                 patch.object(C,'retained_preflight',side_effect=C.Refused('GRANT_PRECHARGED_ROW_REQUIRED')) as gate,\
                 patch.object(C.b,'require_isolated_namespace') as namespace,\
                 patch.object(C,'execute_profile') as outer,patch.object(C,'profile_controller') as runtime:
                with self.assertRaises(C.Refused):function(args)
                self.assertTrue(gate.call_args.kwargs['charged']);namespace.assert_not_called();outer.assert_not_called();runtime.assert_not_called()

    def test_preflight_requires_exact_invocation_journal_before_artifact_selection(self):
        header={'schema':C.RETAINED_SCHEMA};args=SimpleNamespace(plan=Path('/public/plan'),attempt_ledger=Path('/public/ledger'))
        grant=SimpleNamespace(validate=lambda *a,**kw:dict(invocation_recorded=False))
        with patch.object(C,'private',side_effect=lambda p,*a:p),patch.object(C,'read',return_value=header),\
             patch.object(C,'retained_closure',return_value={}),patch.object(C,'digest',return_value='0'*64),\
             patch.object(C,'load',return_value=grant) as loader:
            with self.assertRaisesRegex(C.Refused,'RETAINED_INVOCATION_JOURNAL_REQUIRED'):C.retained_preflight(args,charged=True)
            self.assertEqual(loader.call_count,1)

    def test_serialized_pass_cannot_replace_authenticated_prefix_session(self):
        pilot=C.load('scripts/cec-llwr-two-payment-pilot.py','retained_test_pilot')
        capture=dict(height=509,validators=9)
        with self.assertRaises(pilot.Refused):pilot.retained_prefix(SimpleNamespace(path=Path('/public/run')),capture,capture,{'status':'PASS'})

    def test_stage_success_always_partial_and_requires_owner_stop(self):
        result=dict(status='FAIL',retained_stage_status='PASS',cells=[dict(target_status='PASS',execution_status='COMPLETE')])
        C.retained_stage_outcome(result)
        self.assertEqual((result['status'],result['retained_stage_status'],result['completion_status']),('PARTIAL','PASS','INCOMPLETE'))
        self.assertFalse(result['automatic_continuation_allowed']);self.assertTrue(result['owner_decision_required'])
        result['cleanup_details']=['FAILED'];C.retained_stage_outcome(result)
        self.assertEqual(result['status'],'FAIL')

    def test_runner_only_accepts_exact_scoped_stage100_and_refuses_full_or_automatic(self):
        result=dict(scope='RETAINED_M4_STAGE100_ONLY',retained_stage_status='PASS',controller_status='PARTIAL',original_status='FAIL',full_m4_status='INCOMPLETE',
            completion_status='INCOMPLETE',execution_status='COMPLETE',stage_payment_count=100,out_of_stage_payments=900,
            owner_decision_required=True,automatic_continuation_allowed=False,
            monetary_census=dict(unique_effects=303,expected_stage_effects=303,expected_full_effects=1203,prior_effects=203,new_m4_effects=100,known_producer_ids=1203,
                partitions=dict(measured=222,warmup=6,readiness=10,release_control=65),planned_partitions=dict(measured=1122,warmup=6,readiness=10,release_control=65),
                unknown_monetary_outcomes=0,issued_atomic='120089',burned_atomic='303',conserved_unburned_atomic='119786'),
            healthy_m5_independent_verification=dict(status='PASS',payments=16,dependent_edges=14),
            authenticated_retained_prefix=dict(status='PASS',validators=9,retained_height=509,final_height=510,
                compared_heights=4581,compared_files=9162,contract='INDEPENDENT_AUTHENTICATION_COMMON_PREFIX'))
        scenario=dict(schema=C.RETAINED_SCHEMA,attempt_kind='retained_continuation')
        R.retained_m4_result_contract(result,scenario)
        for mutation in (dict(scope=None),dict(stage_payment_count=1000),dict(full_m4_status='PASS'),dict(controller_status='PASS'),
                         dict(automatic_continuation_allowed=True),dict(owner_decision_required=False)):
            with self.subTest(mutation=mutation),self.assertRaises(R.Refused):R.retained_m4_result_contract(dict(result,**mutation),scenario)
        for mutation in (dict(schema=C.SCHEMA),dict(attempt_kind='fresh_initialization')):
            with self.assertRaises(R.Refused):R.retained_m4_result_contract(result,dict(scenario,**mutation))
        bad=copy.deepcopy(result);bad['monetary_census']['new_m4_effects']=1000
        with self.assertRaises(R.Refused):R.retained_m4_result_contract(bad,scenario)
        bad=copy.deepcopy(result);bad['monetary_census']['known_producer_ids']=303
        with self.assertRaises(R.Refused):R.retained_m4_result_contract(bad,scenario)

    def test_runner_preliminary_scope_requires_explicit_retained_mode(self):
        v=dict(schema=R.OBSERVATION_SCHEMA,timing_policy=C.TIMING_POLICY,attempt_kind='retained_continuation')
        with self.assertRaises(R.Refused):R.observation_plan(v)
        self.assertTrue(R.observation_plan(dict(v,retained_mode=C.RETAINED_MODE)))
        for change in (dict(retained_mode='FULL1000'),dict(attempt_kind='execution',retained_mode=C.RETAINED_MODE)):
            with self.assertRaises(R.Refused):R.observation_plan(dict(v,**change))

    def test_finalizer_reuses_original_m5_pins_without_new_execution(self):
        pin=dict(path='/public/original-finalizer-result.json',sha256='1'*64)
        contract=dict(input=dict(original_finalizer_result=pin))
        receipt=dict(status='PASS',payments=16,dependent_edges=14,input_files_sha256={'/public/m5-owner-projection.json':'2'*64})
        observed=[]
        sup=SimpleNamespace(read_json=lambda *a,**kw:({'healthy_m5_independent_verification':receipt},'1'*64),
                            observe=lambda path,sha,**kw:observed.append((str(path),sha)))
        got=F.retained_m4_m5(contract,sup)
        self.assertEqual(observed,[('/public/m5-owner-projection.json','2'*64)])
        self.assertEqual(got['original_finalizer_result'],pin)
        self.assertIn('NO_RERUN',got['scope'])
        with patch.object(sup,'observe',side_effect=F.Refused('INPUT_CHANGED')):
            with self.assertRaises(F.Refused):F.retained_m4_m5(contract,sup)

    def test_replay_applicability_exact_noncompiled_controls_only_for_retained_healthy(self):
        with tempfile.TemporaryDirectory(prefix='retained-replay-control-') as directory:
            root=Path(directory);root.chmod(0o700)
            def put(relative,raw):
                path=root/relative;path.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
                path.write_bytes(raw);path.chmod(0o600)
                return hashlib.sha256(raw).hexdigest()
            exceptions=('scripts/cec-llwr-runner.py','scripts/cec_resource_policy.py','scripts/cec-lab',
                        'scripts/cec-llwr-benchmark-candidate.py','scripts/cec-llwr-native-finalizer.py',
                        'crates/cec-wallet/examples/llwr_runtime_benchmark.rs',
                        'crates/cec-wallet/examples/llwr_fixture_support/m4_age.rs',
                        'crates/cec-wallet/examples/llwr_pilot/lifecycle.rs')
            compiled=('Cargo.toml','Cargo.lock','crates/cec-lab/src/main.rs','crates/cec-lab/src/lib.rs',
                      'crates/cec-abci/src/observer.rs','engine/observer/main.go',
                      'scripts/cec_artifacts.py','scripts/cec-llwr-owned-supervisor.py')
            historical={name:hashlib.sha256(('old '+name).encode()).hexdigest() for name in exceptions}
            changed={name:dict(historical=historical[name],current=put(name,('current '+name).encode())) for name in exceptions}
            unchanged={name:put(name,('unchanged '+name).encode()) for name in compiled}
            runtime=dict(roles=dict(generator=dict(sha256='1'*64,bytes=100),helper=dict(sha256='2'*64,bytes=200)))
            run=root/'.local/run';run.mkdir(parents=True,mode=0o700)
            driver_sha=put('.local/run/bin/driver',b'old scripts/cec-lab')
            manifest=dict(driver_sha256=driver_sha,binaries=dict(driver=dict(file='bin/driver',sha256=driver_sha)))
            put('.local/run/manifest.json',C.encoded(manifest))
            runtime_pin=dict(path=str(root/'.local/runtime.json'),sha256=put('.local/runtime.json',C.encoded(runtime)))
            config=dict(recipe='healthy_b1',retained_m4=True,run_directory=str(run),runtime_build='old-runtime',historical_runtime=runtime_pin)
            receipt=dict(schema='cec-llwr-offline-replay-applicability-v1',status='ROLE_CLOSURE_MATCH',runtime_build='old-runtime',
                historical_runtime_sha256=runtime_pin['sha256'],run_manifest_sha256='3'*64,roles=runtime['roles'],
                unchanged_source_sha256=unchanged,changed_source_sha256=changed)
            config['replay_applicability']=dict(path=str(root/'.local/applicability.json'),
                                               sha256=put('.local/applicability.json',C.encoded(receipt)))
            for pin in (runtime_pin,config['replay_applicability']):Path(pin['path']).chmod(0o400)
            observed=[]
            def observe(path,sha=None,**kwargs):
                got=hashlib.sha256(Path(path).read_bytes()).hexdigest()
                F.need(sha is None or sha==got,'TEST_SOURCE_PIN_CHANGED');observed.append((str(path),sha));return got,{}
            sup=SimpleNamespace(observe=observe,read_json=lambda p,**kw:(json.loads(Path(p).read_bytes()),observe(p)[0]))
            sources=dict(historical,**unchanged)
            with patch.object(F,'ROOT',root):
                F.replay_applicability(config,sup,runtime,sources,'3'*64)
                for name in exceptions:
                    self.assertIn((str(root/name),changed[name]['current']),observed)
                self.assertIn((str(run/'bin/driver'),historical['scripts/cec-lab']),observed)
                for mutation in (dict(retained_m4=False),dict(retained_m4='true'),dict(recipe='recovery_b1')):
                    with self.subTest(mutation=mutation),self.assertRaises(F.Refused):
                        F.replay_applicability(dict(config,**mutation),sup,runtime,sources,'3'*64)
                for name in compiled:
                    altered=copy.deepcopy(receipt);altered['unchanged_source_sha256'].pop(name)
                    altered['changed_source_sha256'][name]=dict(historical=sources[name],current='4'*64)
                    with patch.object(sup,'read_json',side_effect=lambda p,**kw:
                        (altered if Path(p).name=='applicability.json' else manifest if Path(p).name=='manifest.json' else runtime,'0'*64)):
                        with self.subTest(compiled=name),self.assertRaises(F.Refused):F.replay_applicability(config,sup,runtime,sources,'3'*64)
                for name in ('scripts/cec-llwr-runner.py','scripts/cec_resource_policy.py'):
                    altered=copy.deepcopy(receipt);altered['changed_source_sha256'][name]['historical']='4'*64
                    with patch.object(sup,'read_json',side_effect=lambda p,**kw:
                        (altered if Path(p).name=='applicability.json' else manifest if Path(p).name=='manifest.json' else runtime,'0'*64)):
                        with self.subTest(old_pin=name),self.assertRaisesRegex(F.Refused,'NATIVE_REPLAY_ROLE_SOURCE_CHANGED'):
                            F.replay_applicability(config,sup,runtime,sources,'3'*64)
                bad_manifest=dict(manifest,driver_sha256='4'*64)
                with patch.object(sup,'read_json',side_effect=lambda p,**kw:
                    (receipt if Path(p).name=='applicability.json' else bad_manifest if Path(p).name=='manifest.json' else runtime,'0'*64)):
                    with self.assertRaisesRegex(F.Refused,'NATIVE_RETAINED_FROZEN_DRIVER_SOURCE'):
                        F.replay_applicability(config,sup,runtime,sources,'3'*64)
                path=root/'scripts/cec_resource_policy.py';path.write_bytes(b'unpinned replacement')
                with self.assertRaisesRegex(F.Refused,'TEST_SOURCE_PIN_CHANGED'):F.replay_applicability(config,sup,runtime,sources,'3'*64)

    def test_finalizer_exact_stage_census_and_false_complete_refusal(self):
        contract,rows,ids=fixture();prefix=dict(status='PASS')
        output=Path('/public/run/evidence/newstage')
        native=dict(cells=[dict(id='M4',trace_sha256='a'*64,status='PASS')],retained_stage_status='PASS',status='PARTIAL',original_status='FAIL',
            full_m4_status='INCOMPLETE',stage_payment_count=100,out_of_stage_payments=900,owner_decision_required=True,automatic_continuation_allowed=False,
            authenticated_retained_prefix=prefix)
        contract['old_capture']={'height':509}
        verified=dict(status='PASS',validators=9,verified=dict(issued_atomic='120089',burned_atomic='303',spent_count=2606,tree_size=2606))
        generated=dict(tree_size=2000,issued_atomic='120089')
        with patch.object(C,'validate_release_genesis_population'):
            census,_=C.monetary_census(contract['original'],C.retained_observed(contract,rows),verified,ids,generated)
        census.update(C.retained_effects(contract,rows,ids));census.update(signed_input_closure_sha256='a'*64,census_inputs_sha256='a'*64)
        native['monetary_census']=census
        def doc(path,**kw):
            path=Path(path)
            if path.name=='private-observations.json':return rows,'a'*64
            if path.name=='aggregate.json':return {'stage':100},'a'*64
            return dict(status='PASS',before_after_equal=True,input_files_sha256={}), 'a'*64
        sup=SimpleNamespace(observe=lambda *a,**kw:('a'*64,{}),read_json=doc)
        cfg=dict(controller_output_directory=str(output));run=SimpleNamespace(path=Path('/public/run'))
        with patch.object(C,'retained_closure',return_value=contract),patch.object(C,'validate_retained_trace',return_value=rows),             patch.object(C,'read',side_effect=lambda p,*a:generated if Path(p).name=='generated-public.json' else {}),             patch.object(C,'export_result',return_value={'stage':100}),patch.object(C,'validate_release_genesis_population'),             patch.dict(sys.modules,{'llwr_m4_prefix':SimpleNamespace(retained_prefix=lambda *a:prefix)}):
            with patch.object(C,'trace_completed',return_value=True):
                got=F.retained_m4_census(cfg,sup,C,{},native,run,verified,ids,object())
                self.assertEqual(got['new_m4_effects'],100)
            with patch.object(C,'trace_completed',return_value=False):
                with self.assertRaisesRegex(F.Refused,'NATIVE_RETAINED_STAGE100_FALSE_PASS'):
                    F.retained_m4_census(cfg,sup,C,{},native,run,verified,ids,object())
            with self.assertRaisesRegex(F.Refused,'NATIVE_RETAINED_AUTHENTICATION_REQUIRED'):
                F.retained_m4_census(cfg,sup,C,{},native,run,verified,ids,None)

    def test_original_signed_capture_every_file_is_pinned_before_authentication(self):
        run=Path('/public/run');capture=dict(height=509,evidence='evidence/old-signed-capture')
        root=run/capture['evidence'];expected=[root/'result.json']+[root/f'v{node:03}'/f'{kind}-{h}.json'
            for node in range(9) for h in range(1,510) for kind in ('block','commit')]
        pins={str(path.relative_to(run)):'a'*64 for path in expected}
        contract=dict(old_capture=capture,input=dict(original_signed_input_closure={}))
        with patch.object(C,'retained_document',return_value={'input_files_sha256':pins}):
            recorded=C.retained_recorded_prefix(contract,run)
            self.assertEqual(len(recorded),9163)
            self.assertEqual(set(recorded),set(map(str,expected)))
            missing=pins.pop(str(expected[-1].relative_to(run)))
            with self.assertRaisesRegex(C.Refused,'RETAINED_RECORDED_CAPTURE_PIN_REQUIRED'):C.retained_recorded_prefix(contract,run)
            pins[str(expected[-1].relative_to(run))]='invalid'
            with self.assertRaises(C.Refused):C.retained_recorded_prefix(contract,run)

    def test_retained_finalizer_policy_header_dispatches_before_generic_profile_parser(self):
        header=dict(schema=C.RETAINED_SCHEMA,timing_policy=C.TIMING_POLICY)
        with self.assertRaises(C.Refused):C.declared_timing_policy(header)
        config=dict(recipe='healthy_b1',timing_policy=C.TIMING_POLICY,scenario=dict(path='/public/plan',sha256='a'*64),controller=dict(sha256='b'*64))
        sup=SimpleNamespace(read_json=lambda *a,**kw:(header,'a'*64),observe=lambda *a,**kw:('b'*64,{}))
        expected=C.completion_observation_durations()
        with patch.object(F,'load',return_value=C),patch.object(C,'retained_closure',return_value={'original':{'completion_observation_durations':expected}}):
            self.assertEqual(F.observation_contract(config,sup),expected)

    def test_charged_ledger_preserves_every_prior_row_and_only_one_retained_delta(self):
        grant=dict(authorization_id='public',fresh_initializations_consumed=11,retained_continuations_consumed=1,
            fresh_initializations_remaining=8,retained_continuations_remaining=23,lifetime_fresh_initializations_consumed=23,lifetime_retained_continuations_consumed=18)
        snapshot=dict(schema='public',goal='CEC-LLWR-v1',budget={'unchanged':True},authorization_extension={'closed':True},
            attempts=[dict(attempt_id='B1-N9-11',end='closed',outcome='FAIL'),dict(attempt_id='prior',end='closed',outcome='FAIL')],supplemental_grant=grant)
        ledger=copy.deepcopy(snapshot);ledger['attempts'].append(dict(attempt_id='stage100',kind='retained_continuation',network_attempt_id='B1-N9-11'))
        ledger['supplemental_grant'].update(retained_continuations_consumed=2,retained_continuations_remaining=22,lifetime_retained_continuations_consumed=19)
        header=dict(attempt_id='stage100',network_attempt_id='B1-N9-11')
        C.retained_ledger_prefix(header,ledger,snapshot)
        for change in ('old_outcome','old_end','extra_row','budget','grant_scope','grant_count'):
            bad=copy.deepcopy(ledger)
            if change=='old_outcome':bad['attempts'][1]['outcome']='PASS'
            if change=='old_end':bad['attempts'][1]['end']='changed'
            if change=='extra_row':bad['attempts'].append(dict(attempt_id='auto1000'))
            if change=='budget':bad['budget']['unchanged']=False
            if change=='grant_scope':bad['supplemental_grant']['authorization_id']='changed'
            if change=='grant_count':bad['supplemental_grant']['retained_continuations_consumed']=3
            with self.subTest(change=change),self.assertRaises(C.Refused):C.retained_ledger_prefix(header,bad,snapshot)

    def test_complete_inert_original_corpus_closure_and_original_profile_guard(self):
        oldmask=os.umask(0o077)
        try:
            with tempfile.TemporaryDirectory(prefix='retained-m4-inert-') as directory:
                root=Path(directory);root.chmod(0o700);run=root/'run';run.mkdir(mode=0o700)
                def put(path,value):
                    path.parent.mkdir(parents=True,mode=0o700,exist_ok=True)
                    if path.exists():self.assertEqual(C.read(path),value)
                    else:C.atomic(path,value)
                    return dict(path=str(path),sha256=C.digest(path))
                original=O.value();original.update(attempt_id='B1-N9-11',run_directory=str(run),output_directory=str(run/'evidence/original'),
                    socket_root=str(root/'ipc'),runtime_build='public-original-runtime')
                original_pin=put(root/'original-scenario.json',original)
                manifest=put(run/'manifest.json',dict(run_id='public-run',validators=[{}]*9,resources=C.expected_manifest_resources(original)))
                producer=put(root/'inert-producer.json',{'kind':'INERT_ONLY_NO_NATIVE'})
                cells=[];m4=None;events=[dict(index=1001,stage='all_genuine_proofs_held_before_offer',detail={'count':1000})]
                for cell in C.cells(original):
                    plans=Path(original['output_directory'])/cell['id']/'plans'
                    actions=[dict(sender_config=str(run/'wallet-configs'/f"{action['sender']}.json"),
                        recipient_config=str(run/'wallet-configs'/f"{action['recipient']}.json"),request_file=str(plans/'requests'/f'{i}.json'))
                        for i,action in enumerate(cell['actions'])]
                    reference=put(plans/'reference-plan.json',{'actions':actions})
                    concurrent=put(plans/'concurrent-plan.json',{}) if cell['cell'] in ('READINESS','M3','M4',C.CAPACITY_CELL) else None
                    trace=O.trace(cell);trace['binding'].update(reference_plan_sha256=reference['sha256'],concurrent_plan_sha256=concurrent['sha256'] if concurrent else None,
                        manifest_sha256=manifest['sha256'],adapter_sha256=producer['sha256'])
                    if cell['cell']=='M4':
                        trace.update(status='FAIL',target_status='FAIL',completion_status='INCOMPLETE',execution_status='FAILED',measured_timely_spendable=0)
                        for row in trace['observations'][1:]:row.update(status='NOT_DISPATCHED',constructed=True,offered=False,dispatched=False,tx_id_hex=f'{203+row["index"]:064x}',
                            authenticated_final=False,checkpointed=False,spendable=False,timely=False)
                        m4=(actions,plans,reference,concurrent,trace)
                    trace_pin=put(plans/'trace/trace.json',trace)
                    cells.append(dict(cell=cell['id'],reference_plan=reference,concurrent_plan=concurrent,trace=trace_pin,
                        observations=put(plans.parent/'private-observations.json',trace['observations']),summary=put(plans.parent/'summary.json',{}),producer=producer))
                actions,plans,reference,concurrent,trace=m4
                selected_entries=[];configs=sorted({a[k] for a in actions for k in ('sender_config','recipient_config')})
                for index in range(1,101):
                    action=actions[index];slot=configs.index(action['sender_config']);state=plans/'trace/clients'/str(slot)
                    sender=put(Path(action['sender_config']),{'kind':'public-inert'});recipient=put(Path(action['recipient_config']),{'kind':'public-inert'})
                    socket=root/'ipc/M4'/f'w{slot}.sock'
                    context=put(state/'context.json',dict(owner_uid=os.getuid(),socket_path_sha256_hex=hashlib.sha256(os.fsencode(socket)).hexdigest()))
                    prepare=put(state/f'prepare-{index}.json',dict(inert_index=index));request=put(Path(action['request_file']),dict(inert_index=index))
                    anchor=dict(index=index,slot_index=slot,config_path=action['sender_config'],config_sha256=sender['sha256'],snapshot_ns=10,stop_ns=20)
                    anchor_pin=put(plans/'trace'/f'anchor-{index}.json',dict(successful_stop=True,snapshot_scope='PRE_STOP',anchor=anchor))
                    command=f'{index:064x}';request_hash=f'{1000+index:064x}'
                    selected_entries.append(dict(action_index=index,slot_index=slot,client_state_directory=str(state),client_context=context,closed_anchor=anchor,
                        closed_anchor_file=anchor_pin,command_sha256=command,prepare_request_sha256=request_hash,original_action_request=request,
                        retained_prepare_request=prepare,sender_config=sender,recipient_config=recipient))
                    events.append(dict(index=index,stage='prepare_request_retained',detail=dict(command_sha256=command,request_sha256=request_hash)))
                events_path=plans/'trace/events.jsonl';events_path.write_text(''.join(json.dumps(e)+'\n' for e in events));events_path.chmod(0o600)
                census=dict(status='PASS',unique_effects=203,unknown_monetary_outcomes=0,partitions=dict(measured=122,readiness=10,release_control=65,warmup=6))
                result=put(root/'original-result.json',dict(attempt_id='B1-N9-11',status='FAIL',cleanup='STOPPED_REAPED',manifest_sha256=manifest['sha256'],monetary_census=census))
                final=put(root/'original-finalizer.json',dict(status='FAIL',source_closure='MATCH',signed_replay=dict(status='PASS',validators=9,height=509),
                    monetary_census=census,healthy_m5_independent_verification=dict(status='PASS',payments=16,dependent_edges=14)))
                cleanup_doc=dict(schema='cec-llwr-healthy-root-exit-v1',exit_code=1,exit_status='OBSERVED',root_deadline_expired=False,
                    within_envelope=True,resources_closed=True,cleanup=dict(remaining_owned=0,census_complete=True,errors=[]))
                cleanup=put(root/'root-exit-confirmation.json',cleanup_doc)
                runner=put(root/'runner-receipt.json',dict(schema='cec-llwr-native-watchdog-receipt-v2',status='FAIL',owned_remaining=0,census_complete=True,
                    finalization_errors=['FINAL_RESULT_REQUIRED'],phases={phase:dict(resources_closed=True,cleanup=dict(remaining_owned=0,census_complete=True,errors=[]))
                    for phase in ('workload','finalization')}))
                capture=put(Path(original['output_directory'])/'signed-replay.json',dict(status='PASS',validators=9,height=509,verified=dict(burned_atomic='203')))
                signed=put(root/'signed-closure.json',dict(status='PASS',before_after_equal=True,validators=9,height=509,
                    input_files_sha256={str(Path(capture['path']).relative_to(run)):capture['sha256']}))
                dummy=put(root/'public-closure.json',{})
                data=dict(schema=C.RETAINED_INPUT_SCHEMA,timing_policy=C.TIMING_POLICY,attempt_id='stage100',attempt_kind='retained_continuation',prior_attempt_id='B1-N9-11',
                    network_attempt_id='B1-N9-11',run_directory=str(run),run_id='public-run',manifest=manifest,reference_plan=reference,concurrent_plan=concurrent,
                    original_trace=cells[-1]['trace'],original_events=dict(path=str(events_path),sha256=C.digest(events_path)),original_scenario=original_pin,original_result=result,
                    original_finalizer_result=final,original_root_cleanup=cleanup,original_root_exit=put(root/'execution.outer-exit.json',dict(schema='cec-llwr-native-outer-exit-v1',actual_outer_exit=0,root_exit_confirmation_sha256=cleanup['sha256'])),
                    original_runner_cleanup=runner,original_signed_input_closure=signed,terminal_ledger=dummy,original_capacity_gate=dummy,historical_runtime=dummy,
                    new_auxiliary_role=producer,source_applicability=dummy,original_cells=cells,original_socket_root=str(root/'ipc/M4'),
                    new_output_directory=str(run/'evidence/new/M4/plans/trace'),historical_preparation_clock=dict(epoch='OLD_M4_DRIVER_OFFSET_EPOCH',held_barrier_ns=30,age_phase_started_ns=40,binding=cells[-1]['trace']),
                    bounds=dict(reopen_seconds=2200,age_seconds=120,release_seconds=7200,join_seconds=120,driver_max_seconds=9640),entries=selected_entries,
                    stage_payment_count=100,selected_action_indices=list(range(1,101)))
                header=dict(schema=C.RETAINED_SCHEMA,attempt_id='stage100',attempt_kind='retained_continuation',network_attempt_id='B1-N9-11',run_id='public-run',manifest_sha256=manifest['sha256'],
                    run_directory=str(run),output_directory=str(run/'evidence/new'),socket_root=original['socket_root'],original_scenario=original_pin,retained_input=put(root/'input.json',data),
                    runtime_build=original['runtime_build'],auxiliary_build='public-new-role',source_binding={'public':True},resource_policy=original['resource_policy'],cpu_envelope={},
                    authorization_grant=dummy,allowance_reference=dummy,timing_policy=C.TIMING_POLICY,deadlines=original['deadlines'])
                with patch.object(C,'source_binding',return_value=header['source_binding']),patch.object(C.rp,'validate_cpu_envelope'):
                    closed=C.retained_closure(header)
                    self.assertEqual(len(closed['input']['entries']),100);self.assertEqual(len(closed['old_rows']['M4']),1001)
                    bad=copy.deepcopy(header);bad['network_attempt_id']='B1-N9-10'
                    with self.assertRaises(C.Refused):C.retained_closure(bad)
        finally:os.umask(oldmask)

    def test_public_retained_export_uses_stage100_offer_window(self):
        contract,rows,_=fixture();cell=C.cells(contract['original'])[-1]
        summary=dict(id='M4',status='PASS',included_in_healthy=True,fixed_offer_ms=25000,
            **C.sample_populations(dict(cell,actions=cell['actions'][1:101]),rows))
        result=dict(status='PARTIAL',retained_mode=C.RETAINED_MODE,cleanup='STOPPED_REAPED',cells=[summary])
        got=C.export_result(result)
        self.assertEqual(got['cells'][0]['fixed_offer_ms'],25000)
        self.assertEqual(got['planned'],100);self.assertEqual(got['warmups'],0)
        self.assertEqual(got['full_m4_status'],'INCOMPLETE');self.assertFalse(got['automatic_continuation_allowed'])
        summary['fixed_offer_ms']=250000
        with self.assertRaises(C.Refused):C.export_result(result)

    def test_actual_historical_receipt_schemas_preserve_failed_result_and_require_closed_phases(self):
        root=dict(schema='cec-llwr-healthy-root-exit-v1',exit_code=1,exit_status='OBSERVED',resources_closed=True,
            cleanup=dict(remaining_owned=0,census_complete=True,errors=[]),root_deadline_expired=False,within_envelope=True)
        outer=dict(schema='cec-llwr-native-outer-exit-v1',actual_outer_exit=0,root_exit_confirmation_sha256='a'*64)
        runner=dict(schema='cec-llwr-native-watchdog-receipt-v2',status='FAIL',owned_remaining=0,census_complete=True,
            finalization_errors=['FINAL_RESULT_REQUIRED'],phases={phase:dict(resources_closed=True,cleanup=dict(remaining_owned=0,census_complete=True,errors=[]))
            for phase in ('workload','finalization')})
        docs={'root':root,'outer':outer,'runner':runner}
        pins={name:dict(path=key,sha256='a'*64) for name,key in
            (('original_root_cleanup','root'),('original_root_exit','outer'),('original_runner_cleanup','runner'))}
        before=copy.deepcopy(docs)
        with patch.object(C,'retained_document',side_effect=lambda pin:docs[pin['path']]):
            C.retained_prior_receipts(pins)
            self.assertEqual(docs,before);self.assertEqual(runner['finalization_errors'],['FINAL_RESULT_REQUIRED'])
            self.assertNotIn('resources_closed',runner);self.assertNotIn('cleanup',runner)
            for mutation in ('outer_digest','outer_exit','invented_outer','root_unobserved','root_deadline','root_envelope','root_cleanup',
                             'runner_owned','runner_census','runner_no_finalization','phase_open','phase_census','phase_errors','result_missing'):
                docs=copy.deepcopy(before)
                if mutation=='outer_digest':docs['outer']['root_exit_confirmation_sha256']='b'*64
                if mutation=='outer_exit':docs['outer']['actual_outer_exit']=1
                if mutation=='invented_outer':docs['outer']={'actual_outer_tool_exit_code':0,'observed_inner_runner_exit_code':1}
                if mutation=='root_unobserved':docs['root']['exit_status']='UNKNOWN'
                if mutation=='root_deadline':docs['root']['root_deadline_expired']=True
                if mutation=='root_envelope':docs['root']['within_envelope']=False
                if mutation=='root_cleanup':docs['root']['cleanup']['remaining_owned']=1
                if mutation=='runner_owned':docs['runner']['owned_remaining']=None
                if mutation=='runner_census':docs['runner']['census_complete']=False
                if mutation=='runner_no_finalization':del docs['runner']['phases']['finalization']
                if mutation=='phase_open':docs['runner']['phases']['workload']['resources_closed']=False
                if mutation=='phase_census':docs['runner']['phases']['finalization']['cleanup']['census_complete']=False
                if mutation=='phase_errors':docs['runner']['phases']['finalization']['cleanup']['errors']=['CLEANUP_FAILED']
                if mutation=='result_missing':docs['runner']['finalization_errors']=[]
                with self.subTest(mutation=mutation),self.assertRaises(C.Refused):C.retained_prior_receipts(pins)

    def test_constructed_held_ids_never_enter_prior_financial_baseline(self):
        contract,rows,ids=fixture()
        prior,selected,unselected=C.retained_id_partition(contract,rows)
        self.assertEqual((len(prior),len(selected),len(unselected)),(203,100,900))
        self.assertEqual(len({row['tx_id_hex'] for part in contract['old_rows'].values() for row in part}),1203)
        self.assertFalse(prior & selected);self.assertFalse(prior & unselected)
        before_ids={tx:height for tx,height in ids.items() if tx in prior}
        pending=[dict(row,status='NOT_DISPATCHED',dispatched=False) for row in rows]
        self.assertEqual(C.retained_effects(contract,pending,before_ids)['new_m4_effects'],0)
        verified=dict(status='PASS',validators=9,verified=dict(issued_atomic='120089',burned_atomic='203',spent_count=2406,tree_size=2406))
        with patch.object(C,'validate_release_genesis_population'):
            got,_=C.monetary_census(contract['original'],C.retained_observed(contract,pending),verified,before_ids,dict(tree_size=2000,issued_atomic='120089'))
        self.assertEqual(got['known_producer_ids'],1203);self.assertEqual(got['unique_effects'],203)
        self.assertEqual(got['unknown_monetary_outcomes'],0)
        self.assertEqual(got['partitions'],dict(measured=122,warmup=6,readiness=10,release_control=65))

    def test_original_held_population_refuses_missing_duplicate_ids_or_financial_success(self):
        contract,_,_=fixture();old=contract['old_rows']['M4']
        self.assertEqual(len(C.retained_held_ids(old)),1000)
        for mutation in ('missing','malformed','duplicate','offered','dispatched','authenticated_final','checkpointed','spendable'):
            bad=copy.deepcopy(old)
            if mutation=='missing':bad[1]['tx_id_hex']=None
            elif mutation=='malformed':bad[1]['tx_id_hex']='noncanonical'
            elif mutation=='duplicate':bad[1]['tx_id_hex']=bad[2]['tx_id_hex']
            else:bad[1][mutation]=True
            with self.subTest(mutation=mutation),self.assertRaises(C.Refused):C.retained_held_ids(bad)

    def test_incomplete_raw_rows_keep_original_identity_only_in_transient_view(self):
        contract,rows,ids=fixture()
        raw=[dict(row,tx_id_hex=None,status='UNKNOWN',dispatched=None,constructed=False,
                  authenticated_final=False,checkpointed=False,spendable=False) for row in rows]
        before=copy.deepcopy(raw)
        observed=C.retained_observed(contract,raw)
        combined=next(part for cell,part in observed if cell['id']=='M4')
        for index,row in enumerate(raw,1):
            self.assertEqual(combined[index],dict(row,tx_id_hex=contract['old_rows']['M4'][index]['tx_id_hex']))
        self.assertEqual(raw,before)
        prior,_,_=C.retained_id_partition(contract,raw)
        before_ids={tx:height for tx,height in ids.items() if tx in prior}
        verified=dict(status='PASS',validators=9,verified=dict(issued_atomic='120089',burned_atomic='203',spent_count=2406,tree_size=2406))
        with patch.object(C,'validate_release_genesis_population'):
            got,_=C.monetary_census(contract['original'],observed,verified,before_ids,dict(tree_size=2000,issued_atomic='120089'))
        self.assertEqual(got['known_producer_ids'],1203)
        self.assertEqual(got['unique_effects'],203)
        self.assertEqual(got['unknown_monetary_outcomes'],100)
        self.assertEqual(C.retained_effects(contract,raw,before_ids)['new_m4_effects'],0)


if __name__=='__main__':unittest.main()
