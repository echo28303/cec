#!/usr/bin/env python3
"""Public boundary fixtures; no native initialization, API or helper execution."""
import copy, hashlib, importlib.util, json, os, tempfile, types, unittest
from pathlib import Path
from unittest.mock import patch
ROOT=Path(__file__).resolve().parents[3]
def load(relative,name):
    spec=importlib.util.spec_from_file_location(name,ROOT/relative);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
M=load('crates/cec-lab/tests/a4_successor_privacy_native.py','privacy_boundary_controller')
I=load('scripts/cec-a4-privacy-inputs.py','privacy_boundary_inputs')
W=load('scripts/cec-ram-only.py','privacy_boundary_wrapper')
P=load('scripts/cec-namespace-benchmark-prepare.py','privacy_boundary_preparer')
X=load('scripts/qualification/native-validation/export.py','privacy_boundary_scanner')
E=load('scripts/cec-concurrent-export.py','privacy_boundary_exporter')
K=load('scripts/ironwood-concurrent-namespace.py','privacy_boundary_runner')
F=load('crates/cec-lab/tests/namespace_benchmark_prepare.py','privacy_boundary_base_fixture')
S=load('scripts/ironwood-native-namespace-smoke.py','privacy_boundary_runtime_contract')
A=load('scripts/cec-api-matrix.py','privacy_boundary_current_matrix')
REF={'path':str(ROOT/'.local/public-boundary.json'),'sha256':'a'*64}

def declaration():
    return {'schema':M.SCHEMA,'case':M.CASE,'run_id':'a'*32,'manifest_sha256':'b'*64,'authority':dict(REF),
        'wallet_binary_sha256':'c'*64,'sender_config':dict(REF),'recipient_config':dict(REF),
        'payment_request':dict(REF),'schedule':dict(M.SCHEDULE)}

def native_capture():
    rows=[]
    for i in range(4):
        for kind in ('node','engine'):
            for stream in ('stdout','stderr'):
                label=f'v{i:03}-{kind}.{stream}';size=0 if stream=='stderr' else 1
                rows.append({'source':{'path':str(ROOT/'.local/runs/public/logs'/label),'sha256':'a'*64},
                    'class':kind+'_'+stream,'bytes':size,'label':label,'empty_observed':size==0})
    captures=[{'source':{'path':str(ROOT/'.local'/f'metrics-{i}.json'),'sha256':'a'*64},'class':'metrics','bytes':1,'operation':'get_metrics','available':True} for i in range(12)]
    captures += [{'source':{'path':str(ROOT/'.local'/f'api-{i}.json'),'sha256':'a'*64},'class':'api','bytes':1,'operation':'get_health','available':True} for i in range(2)]
    replay={'status':'PASS','validators':4,'height':3,'verified':{'status':'VERIFIED_SIGNED_FULL_REPLAY'}}
    native={'schema':'cec-a4-privacy-memo-native-result-v1','status':'NATIVE_CAPTURE_PASS_SUPPLEMENTAL_SCAN_NOT_RUN','performance_population':False,'native_gate_promotion':False,
        'daemon_surfaces':rows,'client_surfaces':[{'source':{'path':str(ROOT/'.local'/f'client-{i}'),'sha256':'a'*64},'class':'wallet_output','bytes':1,'empty_observed':False} for i in range(2)],
        'tx_id_hex':'d'*64,'verified_height':3,'amount_context':'PASS_FINITE_FIELDS','stages':{'api_captures':captures,'live_metrics_phases':['before_payment','after_receipt','after_inclusion'],
            'native_prepared':{'tx_id_hex':'d'*64,'nonzero_memo_verified':True,'unpublished_witness_verified':True,'ovk_scopes':4,'pending_journal_retained':True},
            'recipient_observations':[{'tx_id_hex':'d'*64,'receipt_independently_verified':True,'state':'FINAL_NOT_YET_SPENDABLE','checkpoint_height_verified':2},
                {'tx_id_hex':'d'*64,'receipt_independently_verified':True,'state':'CHECKPOINTED','checkpoint_height_verified':3}], 'full_signed_replay':replay}}
    return native,replay

def metrics():
    context={'run_id':'a'*32,'mode':'cec','network_id_hex':'b'*64,'config_hash_hex':'c'*64,'profile_id_hex':'d'*64,'transport_peer_id':'1'*32,'native_engine_node_id':'e'*40}
    def gauge():return {'value':'0','unavailable_reason':None}
    storage={key:'public aggregate scope' for key in A.STORAGE_FIELDS}
    storage.update(schema_version='cec-storage-metrics-v1',context=context,db_open_epoch_hex='f'*32,sample_started_ns='0',sample_finished_ns='1',statistics_available=True,
        counter_units=A.STORAGE_COUNTER_UNITS,column_family_gauge_units=A.STORAGE_CF_UNITS,counters={key:gauge() for key in A.STORAGE_COUNTER_UNITS},
        db_gauges={key:gauge() for key in ('running_compactions','running_flushes')},column_families=[{'name':name,**{key:gauge() for key in A.STORAGE_CF_UNITS}} for name in A.STORAGE_CF_NAMES])
    diagnostics={key:'public aggregate scope' for key in A.DIAGNOSTIC_FIELDS};diagnostics.update(schema_version='cec-node-diagnostics-v1',available=True,context=context,
        db_open_epoch_hex='f'*32,capacity=128,last_sequence='0',evicted='0',sequence_exhausted=False,lock_losses='0',events=[])
    admission={key:0 for key in ('queued_bytes','queued_bytes_peak','queued_bytes_limit','byte_budget_refused','active_read_streams','read_streams_peak','read_streams_limit','admitted_requests','admitted_requests_peak','admitted_requests_limit','per_peer_requests_peak','per_peer_requests_limit')}
    for key in tuple(admission):
        if key.endswith('limit'):admission[key]=1
    admission.update(schema='cec-network-admission-v1',scope='aggregate CEC frame allocations and codec read streams since transport start; counters sampled independently; excludes kernel/Noise/Yamux buffers and caller-owned bytes')
    work={key:0 for key in ('active','active_peak','available','limit','admission_refused')};work.update(limit=1,schema='cec-node-verification-work-pool-v1',scope='bounded blocking proof and durable work submitted by this node; active, active_peak, and available are sampled independently; excludes the writer verification gate')
    data={key:0 for key in ('submitted','rejected','collector_completed','collector_unresolved')}
    data.update({key:{'samples':0,'p50_us':None,'p95_us':None,'p99_us':None} for key in ('reserve','publish','collector','verify')})
    data.update(timing_scope='public aggregate scope',transport={'logical_frame_bytes_sent':0,'logical_frame_bytes_received':0,'rejected':0,'scope':'public aggregate scope'},storage=storage,diagnostics=diagnostics,network_admission=admission,verification_work_pool=work)
    context={**context,'matrix_source_sha256':hashlib.sha256((ROOT/'scripts/cec-api-matrix.py').read_bytes()).hexdigest()}
    return {'ok':True,'code':None,'data':data},context

def authority_fixture(root, *, formal=False, privacy=False):
    # Synthetic issuer/source documents only. Real private JSON files and exact
    # source/checksum joins execute; this is not full physical binding evidence.
    support=root/'evidence';support.mkdir();checkout=root/'checkout';checkout.mkdir()
    sources={f'public/{i:03}':'a'*64 for i in range(621)}
    for relative in ('scripts/qualification/native-validation/build.py','scripts/qualification/native-validation/publish.py'):
        raw=(ROOT/relative).read_bytes();path=checkout/relative;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(raw);path.chmod(0o400)
        sources[relative]=hashlib.sha256(raw).hexdigest()
    def put(name,value):
        path=support/(name+'.json');raw=P.encoded(value);path.write_bytes(raw);path.chmod(0o600)
        return {'path':str(path),'sha256':hashlib.sha256(raw).hexdigest()}
    map_sha=hashlib.sha256((json.dumps(sources,sort_keys=True,indent=2,allow_nan=False)+'\n').encode()).hexdigest()
    view={'canonical_repo':str(W.CANONICAL_REPO),'state_directory':str(W.CANONICAL_REPO/'.local'),
        'source_checkout':str(checkout),'source_checkout_identity':{'device':1,'inode':2},'state_directory_identity':{'device':1,'inode':3},
        'system_tool_origins':{'synthetic_unit_only':True}}
    binding={'schema':W.FORMAL_VIEW_SCHEMA if formal else W.PRIVACY_VIEW_SCHEMA if privacy else W.RECOVERY_VIEW_SCHEMA,
        'state':'REVIEWED_FORMAL_QUALIFICATION_SOURCE_ONLY' if formal else 'REVIEWED_A4_PRIVACY_MEMO_SOURCE_DELIVERY' if privacy else 'REVIEWED_A4_SUCCESSOR_RECOVERY_SOURCE_DELIVERY',
        'purpose':'fixed-nineteen-stage-public-qualification' if formal else 'A4_PRIVACY_MEMO' if privacy else 'NET_TESTS_RECOVERY',
        'source_commit':'c'*40,'source_tree':'d'*40,'source_count':623,'source_sha256':sources,'source_map_sha256':map_sha,
        'operational_source_archive':{'path':str(root/'synthetic-source.tar'),'sha256':'e'*64},'operational_source_view':view}
    if formal:
        review={'schema':'cec-current-source-review-v1','scope':'SOURCE_QUALIFICATION_ONLY','source_commit':'c'*40,'source_tree':'d'*40,
            'source_map_sha256':map_sha,'review_result':'PASS: SYNTHETIC_UNIT_ONLY','primary_review':'PASS: SYNTHETIC_UNIT_ONLY'}
        binding['issuer']=put('formal-review',review);return binding,support,put
    Pub=load('scripts/qualification/native-validation/publish.py','privacy_census_fixture_publisher')
    Build=load('scripts/qualification/native-validation/build.py','privacy_census_fixture_build')
    scope_key='privacy_scope' if privacy else 'recovery_scope';scope=Pub.PRIVACY_SCOPE if privacy else Pub.RECOVERY_SCOPE
    route={'source_commit':'c'*40,'source_tree':'d'*40,'operational_source_sha256':sources};route_ref=put('route',route)
    relative='scripts/qualification/native-validation/build.py';producer={'path':str(W.CANONICAL_REPO/relative),'sha256':sources[relative],'bytes':(checkout/relative).stat().st_size}
    bundles={name:{'candidate':{},'retained_images':{}} for name in ('w07','w08')}
    delivery={key:binding[key] for key in ('source_map_sha256','operational_source_archive','operational_source_view')}
    qualification={'path':str(support/'synthetic-qualification.json'),'sha256':'f'*64}
    review={'schema':'cec-current-source-artifact-review-v1','state':'ACCEPT','review_result':'PASS: SYNTHETIC_UNIT_ONLY',
        'source_commit':'c'*40,'source_tree':'d'*40,'route':route_ref,'producer':producer,'qualification':qualification,'actual_freeze':{},
        'qualification_stage_count':19,'qualification_stages':list(Build.STAGES),'bundles':bundles,scope_key:copy.deepcopy(scope),'source_delivery':delivery}
    adoption={'schema':'cec-current-source-artifact-adoption-v1','state':Pub.PRIVACY_STATE if privacy else Pub.RECOVERY_STATE,
        'native':'NOT_RUN','requirements_promoted':[],'source_commit':'c'*40,'source_tree':'d'*40,'route':route_ref,'producer':producer,
        'qualification':qualification,'actual_freeze':{},'bundles':bundles,scope_key:copy.deepcopy(scope),'source_delivery':delivery,
        'independent_artifact_review':put('artifact-review',review)}
    binding['issuer']=put('adoption',adoption);return binding,support,put


class PrivacyBoundaries(unittest.TestCase):
    def test_declaration_exact_case_schedule_and_no_recovery_alias(self):
        M.shape(declaration())
        for key,value in [('case','a4-recovery-01'),('schema','cec-a4-successor-recovery-native-v1'),('schedule',{**M.SCHEDULE,'whole_seconds':601})]:
            changed=declaration();changed[key]=value
            with self.subTest(key=key),self.assertRaises(M.Failure):M.shape(changed)
        changed=declaration();changed['extra']=True
        with self.assertRaises(M.Failure):M.shape(changed)
    def test_legacy_owner_count_selection_and_physical_private_root_guard_order(self):
        owner={key:None for key in W.OWNER_BINDING_FIELDS};owner.update(schema=W.OWNER_BINDING_V2,state='REVIEWED_OPERATIONAL_MEASUREMENT_ONLY',requirements_promoted=[],source_sha256={f'public/{i:03}':'a'*64 for i in range(622)})
        self.assertNotIn('source_count',owner);self.assertEqual(W.source_view_census(owner),622)
        changed=copy.deepcopy(owner);changed['source_sha256']['new-file']='b'*64
        with self.assertRaises(ValueError):W.source_view_census(changed)
        self.assertIn('source_view_census',W.validate_source_view.__code__.co_names)
        self.assertNotEqual(W.ROOT,W.CANONICAL_REPO)
        # Observe order without changing a source/root/authentication guard.
        with patch.object(W,'source_view_file',side_effect=AssertionError('SOURCE_READ_BEFORE_LOCATION_GUARD')) as reader:
            with self.assertRaisesRegex(ValueError,'SOURCE_VIEW_WRAPPER_LOCATION'):W.validate_source_view(ROOT/'.local/missing-binding.json','a'*64)
            reader.assert_not_called()
    def test_formal_authority_real_json_checksum_and_added_source_refusals(self):
        with tempfile.TemporaryDirectory(dir=ROOT/'.local/test-temp') as tmp:
            binding,support,put=authority_fixture(Path(tmp),formal=True)
            W.validate_formal_source_view_authority(binding,support)
            for value in (622,True,623.0,'623',1025):
                with self.subTest(count=value),self.assertRaises(ValueError):W.validate_formal_source_view_authority({**binding,'source_count':value},support)
            with self.assertRaises(ValueError):W.validate_formal_source_view_authority({**binding,'source_map_sha256':'0'*64},support)
            with self.assertRaises(ValueError):W.validate_formal_source_view_authority({**binding,'source_commit':'0'*40},support)
            issuer=Path(binding['issuer']['path']);issuer.write_bytes(issuer.read_bytes()+b' ')
            with self.assertRaises(ValueError):W.validate_formal_source_view_authority(binding,support)
    def test_typed_authority_real_issuer_code_map_and_census_refusals(self):
        for privacy in (False,True):
            with self.subTest(privacy=privacy),tempfile.TemporaryDirectory(dir=ROOT/'.local/test-temp') as tmp:
                binding,support,put=authority_fixture(Path(tmp),privacy=privacy)
                def validate(value):
                    if privacy:W.validate_approved_source_delivery(value,support,'APPROVED_BUILD_FOR_A4_PRIVACY_MEMO_NATIVE')
                    else:W.validate_recovery_source_view_authority(value,support)
                validate(binding)
                for count in (622,623.0,'623',True,1025):
                    with self.subTest(count=count),self.assertRaises(ValueError):validate({**binding,'source_count':count})
                changed=copy.deepcopy(binding);changed['source_sha256'].pop('public/000')
                with self.assertRaises(ValueError):validate(changed)
                with self.assertRaises(ValueError):validate({**binding,'source_tree':'0'*40})
                with self.assertRaises(ValueError):validate({**binding,'source_map_sha256':'0'*64})
                issuer=Path(binding['issuer']['path']);issuer.write_bytes(issuer.read_bytes()+b' ')
                with self.assertRaises(ValueError):validate(binding)
    def test_actual_supervisor_wrapper_and_adapter_consumers_have_final_pins(self):
        B=load('scripts/cec-bench-concurrent.py','privacy_census_supervisor')
        actual=B.load_ram_only();self.assertEqual(actual.ROOT,ROOT)
        self.assertEqual(B.RAM_ONLY_SHA,hashlib.sha256((ROOT/'scripts/cec-ram-only.py').read_bytes()).hexdigest())
        Adapter=load('crates/cec-lab/tests/ironwood_n02_positive_adapter.py','privacy_census_adapter')
        self.assertIs(Adapter.module_pin(B,'scripts/cec-bench-concurrent.py'),B)
        self.assertIs(Adapter.module_pin(K,'scripts/ironwood-concurrent-namespace.py'),K)
        self.assertIs(Adapter.module_pin(S,'scripts/ironwood-native-namespace-smoke.py'),S)
    def test_fixed_initializer_one_payment_and_no_native_authority(self):
        self.assertEqual(I.WALLETS,['s00','r00','s01','r01']);self.assertEqual(I.initializer()['validator_count'],4)
        self.assertEqual(I.SCHEDULE,M.SCHEDULE);self.assertEqual(P.PRIVACY_SCOPE['maximum_initializations'],1)
        self.assertEqual(P.PRIVACY_SCOPE['actual_payments'],1);self.assertFalse(P.PRIVACY_SCOPE['performance_population'])
    def test_typed_privacy_plan_and_600_420_contract(self):
        plan=F.plan();plan.update(schema=P.PRIVACY_PLAN_SCHEMA,name=M.CASE,freeze_output=str(P.SUPPORT/'evidence/privacy-descriptors'))
        refs=P.PRIVACY_REFS|P.VALIDATION_REFS
        for key in refs:plan['references'][key]={'path':str(P.SUPPORT/'evidence'/(key+'.json')),'sha256':'a'*64}
        plan['references']['freeze_producer']['path']=str(P.ROOT/P.VALIDATION_PUBLISHER)
        plan['references']['workload']['path']=str(Path(plan['run'])/'evidence/privacy-memo-inputs/workload.json')
        plan['references']['privacy_declaration']['path']=str(Path(plan['run'])/'evidence/privacy-memo-inputs/privacy-memo-declaration.json')
        P.plan_shape(plan);self.assertTrue(P.is_validation(plan));self.assertEqual(P.runtime_deadline_profile(plan),'privacy-memo')
        self.assertEqual(S.RuntimeContract.DEADLINE_PROFILES['privacy-memo'],(600,420))
        for key,value in [('name','a4-privacy-memo-02'),('mode','bft-control'),('kind','consensus_only')]:
            changed=copy.deepcopy(plan);changed[key]=value
            with self.subTest(key=key),self.assertRaises(P.Refused):P.plan_shape(changed)
    def test_census_preserves_622_and_accepts_added_tracked_file(self):
        sources={f'source-{i}':'a'*64 for i in range(622)};W.tracked_source_census(list(sources),sources,622)
        sources['new-source']='b'*64;W.tracked_source_census(list(sources),sources,623)
    def test_census_rejects_mismatch_omission_types_and_over_bound(self):
        sources={'source':'a'*64}
        for count in (0,2,True,'1',1025):
            with self.subTest(count=count),self.assertRaises(ValueError):W.source_census(sources,count)
        with self.assertRaises(ValueError):W.source_census({str(i):'a'*64 for i in range(1025)},1025)
        for names in ([],['other'],['source','source']):
            with self.subTest(names=names),self.assertRaises(ValueError):W.tracked_source_census(names,sources,1)
    def test_exact_native_streams_and_explicit_zero_stderr(self):
        native,replay=native_capture();result=I.projection(native,replay)
        self.assertEqual(result['daemon_streams'],16);self.assertEqual(result['status'],'CAPTURE_PASS_SCANS_PENDING')
        self.assertFalse(result['native_gate_promotion']);self.assertEqual(result['supplemental_surface_scan'],'NOT_RUN')
        for mutate in ('missing','duplicate','empty_stdout','unknown'):
            n=copy.deepcopy(native)
            if mutate=='missing':n['daemon_surfaces'].pop()
            elif mutate=='duplicate':n['daemon_surfaces'][1]=n['daemon_surfaces'][0]
            elif mutate=='empty_stdout':n['daemon_surfaces'][0].update(bytes=0,empty_observed=True)
            else:n['daemon_surfaces'][0]['class']='merged_log'
            with self.subTest(mutate=mutate),self.assertRaises(I.Refused):I.projection(n,replay)
    def test_receipt_only_or_missing_live_metrics_cannot_pass(self):
        native,replay=native_capture()
        for mutate in ('receipt_only','metrics','unavailable','material'):
            n=copy.deepcopy(native)
            if mutate=='receipt_only':n['stages']['recipient_observations'][-1]['state']='FINAL_NOT_YET_SPENDABLE'
            elif mutate=='metrics':n['stages']['api_captures'].pop(0)
            elif mutate=='unavailable':n['stages']['api_captures'][0]['available']=False
            else:n['stages']['native_prepared']['pending_journal_retained']=False
            with self.subTest(mutate=mutate),self.assertRaises(I.Refused):I.projection(n,replay)
    def test_available_metrics_complete_current_shape_and_private_amount_context(self):
        value,context=metrics();M.api_shape('get_metrics',value,context)
        for mutate in ('missing','unavailable','amount','false_statistics'):
            v=copy.deepcopy(value)
            if mutate=='missing':del v['data']['verification_work_pool']
            elif mutate=='unavailable':v['data']['diagnostics']={'schema_version':'cec-node-diagnostics-v1','available':False,'context':v['data']['storage']['context'],'db_open_epoch_hex':'f'*32,'unavailable_reason':'LOCK_POISONED'}
            elif mutate=='amount':v['data']['storage']['private_amount_atomic']=40
            else:v['data']['storage']['statistics_available']=False
            with self.subTest(mutate=mutate),self.assertRaises(Exception):M.api_shape('get_metrics',v,context)
    def test_amount_or_balance_context_is_separate_from_public_counters(self):
        for value in ({'amount':40},{'data':{'balance':'40'}},{'data':{'value':'40'}},{'data':{'memo':'public fixture'}}):
            with self.subTest(field=list(value)),self.assertRaises(M.Failure):M.amount_context(value)
        self.assertTrue(M.amount_context({'submitted':40,'receipt_independently_verified':True}))
    def test_actual_native_separated_files_are_authenticated_by_handles(self):
        (ROOT/'.local/runs').mkdir(parents=True,exist_ok=True)
        with tempfile.TemporaryDirectory(dir=ROOT/'.local/runs') as tmp:
            run=types.SimpleNamespace(path=Path(tmp));(run.path/'logs').mkdir();items=[];fds=[]
            try:
                for i in range(4):
                    for kind in ('node','engine'):
                        item={'record':{'reaped':True,'identity_absent':True,'exit_code':0},'native_record':{'operator':f'v{i:03}','kind':kind}}
                        for stream in ('stdout','stderr'):
                            path=run.path/'logs'/f'public-v{i:03}-{kind}.{stream}';path.write_bytes(b'PUBLIC\n' if stream=='stdout' else b'');path.chmod(0o600)
                            item[stream]=path.open('rb');fds.append(item[stream])
                            if stream=='stdout':item['native_record']['log']=str(path.relative_to(run.path))
                        items.append(item)
                rows=M.daemon_surfaces(run,items);self.assertEqual(len(rows),16);self.assertEqual(sum(row['bytes']==0 for row in rows),8)
                items[0]['native_record']['log']='logs/wrong.stdout'
                with self.assertRaises(M.Failure):M.daemon_surfaces(run,items)
            finally:
                for fd in fds:fd.close()
    def test_probe_retains_actual_raw_body_before_decode_failure(self):
        (ROOT/'.local/runs').mkdir(parents=True,exist_ok=True)
        with tempfile.TemporaryDirectory(dir=ROOT/'.local/runs') as tmp:
            run=Path(tmp);runtime=run/'evidence'/('concurrent-'+M.CASE)/'runtime';runtime.mkdir(parents=True)
            class Connection:
                def __init__(self,*args,**kwargs):pass
                def request(self,*args,**kwargs):pass
                def getresponse(self):return types.SimpleNamespace(status=200,read=lambda count:b'invalid-json')
                def close(self):pass
            job={'schema':'cec-a4-privacy-api-probe-v1','operation':'get_network','address':'127.0.0.1:1234','parameters':{},'token':None,
                'context':{'run_directory':str(run),'run_id':'a'*32,'network_id_hex':'b'*64,'config_hash_hex':'c'*64,'profile_id_hex':'d'*64,'matrix_source_sha256':'e'*64,'checkpoint_source_sha256':'f'*64},'raw_output':str(runtime/'raw.json'),'summary_output':str(runtime/'summary.json'),
                'source_sha256':hashlib.sha256((ROOT/M.SELF).read_bytes()).hexdigest()}
            with patch.object(M.http.client,'HTTPConnection',Connection),self.assertRaises(ValueError):M.probe(job)
            self.assertEqual((runtime/'raw.json').read_bytes(),b'invalid-json');self.assertFalse((runtime/'summary.json').exists())
    def test_typed_helper_job_exact_selector_and_surface_roots(self):
        run=ROOT/'.local/runs/public-job';private=run/'evidence'/('concurrent-'+M.CASE)/'private'
        config={'path':str(run/'wallet-configs/s00.json'),'sha256':'a'*64}
        job={'schema':'cec-native-privacy-memo-job-v1','action':'prepare','run_directory':str(run),'manifest_sha256':'a'*64,
            'sender_config':config,'recipient_config':{**config,'path':str(run/'wallet-configs/r00.json')},'request':{**config,'path':str(private/'payment-request.json')},
            'private_directory':str(private),'output':str(private/'prepare-result.json'),'closed_marker':None,'surfaces':[]}
        M.helper_job_shape(job);self.assertEqual(len(M.SELECTORS),2)
        for key,value in [('action','recovery'),('output',str(run/'outside.json')),('closed_marker',config)]:
            changed=copy.deepcopy(job);changed[key]=value
            with self.subTest(key=key),self.assertRaises(M.Failure):M.helper_job_shape(changed)
        job.update(action='stopped_scan',closed_marker={**config,'path':str(private/'closed.json')},surfaces=[])
        with self.assertRaises(M.Failure):M.helper_job_shape(job)
    def test_qualified_role_rejects_selector_source_or_image_alias(self):
        role={'path':str(ROOT/'.local/qualified-lib-test'),'sha256':'a'*64,'bytes':1,'source':M.HELPER,'selectors':list(M.SELECTORS),'scanner_descriptor':dict(REF)}
        B=types.SimpleNamespace(ROOT=ROOT)
        for key,value in [('selectors',['private_output_tests::wallet_private_outputs']),('source','crates/cec-wallet/src/lib.rs'),('bytes',True),('extra',True)]:
            changed={**role,key:value}
            with self.subTest(key=key),self.assertRaises(M.Failure):M.image(changed,changed['path'],{M.HELPER:'b'*64},B)
    def test_privacy_publisher_scope_is_distinct_from_recovery_and_n02(self):
        Pub=load('scripts/qualification/native-validation/publish.py','privacy_boundary_publisher')
        self.assertEqual(Pub.expected_adoption_scope(Pub.PRIVACY_STATE),('privacy_scope',P.PRIVACY_SCOPE))
        self.assertNotEqual(Pub.PRIVACY_SCOPE,P.RECOVERY_SCOPE)
        self.assertEqual(P.N02_READINESS_SCOPE['maximum_initializations'],6)
        self.assertEqual(P.PRIVACY_SCOPE['test_images'],[{'role':M.ROLE,'source':M.HELPER}])
    def test_export_only_fixed_typed_payloads_and_original_four_wallets(self):
        self.assertEqual(E.export_payloads('privacy-memo'),I.PAYLOADS)
        identity={'schema':'cec-a4-privacy-memo-identity-v1','kind':'real_wallet','mode':'cec','performance_population':False,'required_wallet_scan_groups':[4]}
        self.assertEqual(X.public_wallet_groups(identity,I.WALLETS,E),[('original',I.WALLETS)])
        with self.assertRaises(X.Refused):X.public_wallet_groups({**identity,'required_wallet_scan_groups':[4,1]},I.WALLETS,E)
        with self.assertRaises(E.Failure):E.export_payloads('privacy-memo',drain=True)
    def test_missing_scan_or_wrong_material_cannot_finalize(self):
        native,_=native_capture();surfaces=[{'source':r['source'],'class':r['class']} for r in I.surface_roster(native)]
        surfaces.append({'source':dict(REF),'class':'export'})
        job={'surfaces':surfaces};counts={kind:sum(row['class']==kind for row in surfaces) for kind in M.CLASSES}
        receipt={'run_id':'a'*32,'argv':['public-fixture'],'surfaces':len(surfaces),'surface_bytes':1}
        command={'command':receipt['argv'],'cwd':str(ROOT),'result':'PASS','exit_code':0,'timeout_seconds':90,'timed_out_or_interrupted':False,'output_limit_exceeded':False,'output_limit_bytes':64*1024**2}
        result={'schema':'cec-native-privacy-memo-surfaces-result-v1','status':'PASS','run_id':'a'*32,'tx_id_hex':native['tx_id_hex'],'scanned_files':len(surfaces),'scanned_bytes':1,'surface_counts':counts,
            'nonzero_memo_positive':True,'ovk_positive':4,'unpublished_witness_positive':True,'private_values_exported':False,'amount_context':'SEPARATE_REQUIRED','native_gate_promotion':False}
        self.assertTrue(I.supplemental_result(result,command,receipt,job,native))
        for key,value in [('status','NOT_RUN'),('ovk_positive',3),('native_gate_promotion',True),('private_values_exported',True),('scanned_files',len(surfaces)-1)]:
            with self.subTest(key=key),self.assertRaises(I.Refused):I.supplemental_result({**result,key:value},command,receipt,job,native)
        with self.assertRaises(I.Refused):I.supplemental_result(result,{**command,'exit_code':1},receipt,job,native)
if __name__=='__main__':unittest.main()
