"""Synthetic public contract DATA; no wallet/native/API or throughput evidence."""
import copy
import base64
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[3]
def load(relative,name):
    spec=importlib.util.spec_from_file_location(name,ROOT/relative)
    module=importlib.util.module_from_spec(spec);sys.modules[name]=module;spec.loader.exec_module(module);return module
T=load('crates/cec-lab/tests/test_llwr_m4_release_capacity.py','observation_release_helpers')
C=T.C
F=load('scripts/cec-llwr-native-finalizer.py','observation_finalizer')
R=load('scripts/cec-llwr-runner.py','observation_runner')
S=load('scripts/cec-llwr-owned-supervisor.py','observation_supervisor')

def value():
    v=T.prospective(30);v['m4_release_profile']=C.release_profile(13,3);v['timing_policy']=C.TIMING_POLICY
    v.update(C.shape(v));return v

def trace(cell,**kwargs):
    t=T.control_trace(cell,**kwargs);b=t['binding'];seconds=C.release_action_seconds(cell)
    b.update(timing_policy=C.TIMING_POLICY,action_seconds=seconds,max_polls_per_action_per_role=None,
        late_census_polls_per_original_per_role_max=None,target_max_polls_per_action_per_role=seconds,
        target_late_census_polls_per_original_per_role_max=600,execution_deadline_ns=10**13,
        execution_deadline_monotonic_ns=10**15,operational_poll_attempt_ceiling_per_loop=10000,
        operational_poll_bound_scope='per_loop;actual_per_role_counts_in_rows.query_counts;errors_count;no_rearm')
    for row in t['observations']:row.update(first_genuine_error_code=None,observed_error_codes=[])
    t.update(genuine_failure_seen=False,target_status='PASS',completion_status='COMPLETE',execution_status='COMPLETE',execution_safety_end_ns=10**13,finished_ns=100*10**9)
    return t

def pin(p):return dict(path=str(p),sha256=C.digest(p))
def put(p,v,mode=0o600):
    C.atomic(p,v);p.chmod(mode);return pin(p)

class CompletionContracts(unittest.TestCase):
    def test_actual_all_population_prepared_roundtrip_and_semantic_refusals(self):
        with tempfile.TemporaryDirectory(prefix='observation-prepared-') as directory:
            root=Path(directory);root.chmod(0o700);v=value()
            run=SimpleNamespace(path=root/'run',manifest={'run_id':'1'*32},manifest_hash='2'*64)
            out=run.path/'evidence/llwr-runtime-healthy';out.mkdir(parents=True,mode=0o700)
            v['output_directory']=str(out);plan=root/'plan.json';C.atomic(plan,v)
            C.atomic(out/'preparation-once.json',dict(schema='cec-llwr-b1-preparation-once-v1',status='ATTEMPTED_NO_AUTORETRY',plan_sha256=C.digest(plan),manifest_sha256=run.manifest_hash))
            pins=C.prepare_all(v,run,out,lambda _:'public-component-address')
            receipt=dict(schema='cec-llwr-b1-prepared-v1',status='PREPARED',plan_sha256=C.digest(plan),manifest_sha256=run.manifest_hash,
                files_sha256=pins,address_commands_sha256=hashlib.sha256(C.encoded([])).hexdigest(),all_prepared_before_runtime_open=True)
            C.atomic(out/'prepared.json',receipt)
            self.assertEqual(C.validate_prepared(v,plan,run),receipt)
            self.assertEqual(sum(len(C.read(out/c['id']/'plans/reference-plan.json')['actions']) for c in C.cells(v)),1203)
            for cell in C.cells(v):
                p=out/cell['id']/'plans/reference-plan.json';original=C.read(p)
                self.assertEqual((original['schema'],original['timing_policy']),('cec-wallet-end-to-end-plan-v6',C.TIMING_POLICY))
                for mutation in (dict(schema='cec-wallet-end-to-end-plan-v5'),dict(timing_policy=None),dict(max_polls_per_action=299)):
                    changed=copy.deepcopy(original);changed.update(mutation);C.atomic(p,changed,replace=True)
                    receipt['files_sha256'][str(p.relative_to(out))]=C.digest(p);C.atomic(out/'prepared.json',receipt,replace=True)
                    with self.assertRaises(C.Refused):C.validate_prepared(v,plan,run)
                    C.atomic(p,original,replace=True);receipt['files_sha256'][str(p.relative_to(out))]=C.digest(p);C.atomic(out/'prepared.json',receipt,replace=True)
            self.assertEqual(C.validate_prepared(v,plan,run),receipt)

    def test_late_completion_is_not_timely_unknown_or_beyond_execution(self):
        cell=C.cells(value())[-2];t=trace(cell)
        row=t['observations'][1];row.update(status='LATE',timely=False,observed_in_late_census=True,finished_ns=row['deadline_ns']+1)
        t.update(status='FAIL',target_status='FAIL',measured_timely_spendable=63)
        C.validate_trace(cell,t,'1'*64,'2'*64,'3'*64,'4'*64)
        self.assertTrue(C.trace_completed(t));self.assertTrue(C.continuation_allowed(t));self.assertFalse(C.timely(row))
        for mutation in (dict(status='UNKNOWN'),dict(authenticated_final=False),dict(finished_ns=10**13+1),dict(error_code='RUNTIME_REFUSED')):
            altered=copy.deepcopy(t);altered['observations'][1].update(mutation)
            self.assertFalse(C.trace_completed(altered));self.assertFalse(C.continuation_allowed(altered))

    def test_only_elapsed_explicit_safety_unknown_can_continue(self):
        t=trace(C.cells(value())[0]);t.update(status='FAIL',target_status='FAIL',completion_status='INCOMPLETE',execution_status='SAFETY_LIMIT',finished_ns=10**13)
        t['observations'][0].update(status='UNKNOWN',error_code='EXECUTION_SAFETY_LIMIT_UNKNOWN',authenticated_final=None,spendable=None)
        self.assertTrue(C.continuation_allowed(t))
        for mutation in (dict(finished_ns=10**13-1),dict(run_error='RUNTIME_ADMISSION_UNKNOWN'),dict(execution_status='FAILED')):
            altered=copy.deepcopy(t);altered.update(mutation);self.assertFalse(C.continuation_allowed(altered))
        t['observations'][0]['error_code']='COMMAND_STATUS_UNKNOWN';self.assertFalse(C.continuation_allowed(t))

    def test_control_requires_complete_held_corpus_and_sticky_failure_is_never_erased(self):
        t=trace(C.cells(value())[-2]);self.assertTrue(C.control_continuation_allowed(t))
        altered=copy.deepcopy(t);altered['release_capacity_observation']['held_count']=63
        self.assertFalse(C.control_continuation_allowed(altered))
        altered=copy.deepcopy(t);altered['observations'][4]['constructed']=None
        self.assertFalse(C.control_continuation_allowed(altered))
        t.update(completion_status='INCOMPLETE',execution_status='SAFETY_LIMIT',finished_ns=10**13)
        row=t['observations'][4];row.update(status='UNKNOWN',error_code='EXECUTION_SAFETY_LIMIT_UNKNOWN',authenticated_final=None,
            first_genuine_error_code='RUNTIME_REFUSED',observed_error_codes=['RUNTIME_REFUSED','EXECUTION_SAFETY_LIMIT_UNKNOWN'])
        t['genuine_failure_seen']=True
        self.assertFalse(C.continuation_allowed(t));self.assertFalse(C.control_continuation_allowed(t))
        t['genuine_failure_seen']=False
        self.assertFalse(C.continuation_allowed(t));self.assertFalse(C.trace_completed(t))

    def test_completion_latencies_include_late_preserve_timely_and_counts(self):
        cell=C.cells(value())[-2];t=trace(cell);rows=t['observations']
        rows[1].update(status='LATE',timely=False,observed_in_late_census=True,finished_ns=rows[1]['started_ns']+5*10**9)
        rows[2].update(status='UNKNOWN',authenticated_final=None);rows[3].update(status='NOT_DISPATCHED',authenticated_final=None)
        population=C.sample_populations(cell,rows,10**13)['control'];stats=population['authenticated_completion_elapsed_ns']
        self.assertEqual((stats['sample_count'],stats['completed_count'],stats['incomplete_count'],stats['unresolved_count'],stats['censored_count']),(62,62,2,1,2))
        self.assertEqual((stats['maximum'],stats['p99']),(5*10**9,5*10**9));self.assertEqual(population['terminal_partition']['PASS'],61)
        self.assertNotIn('authenticated_completion_elapsed_ns',C.sample_populations(cell,rows)['control'])

    def test_public_completion_statistics_never_export_private_rows_or_extra_fields(self):
        v=value();cell=C.cells(v)[-2];t=trace(cell)
        summary=dict(id=cell['id'],status='PASS',included_in_healthy=False,**C.sample_populations(cell,t['observations'],10**13))
        stats=summary['control']['authenticated_completion_elapsed_ns'];stats['private_id']='DO_NOT_EXPORT'
        stats['scope']='DO_NOT_EXPORT'
        result=dict(v,status='PASS',cleanup='STOPPED_REAPED',cells=[summary],target_status='FAIL',completion_status='COMPLETE',execution_status='COMPLETE')
        result.pop('m3_phase_selection',None)
        public=C.export_result(result)
        self.assertNotIn('DO_NOT_EXPORT',json.dumps(public));self.assertNotIn('tx_id_hex',json.dumps(public))
        stats['samples']=['PRIVATE_VALUE']
        with self.assertRaisesRegex(C.Refused,'SAFE_COMPLETION_LATENCY_EXPORT'):C.export_result(result)

    def test_absent_stored_policy_remains_strict_and_declared_budgets_are_exact(self):
        v=value();v.pop('timing_policy')
        strict=C.shape(v);self.assertNotIn('timing_policy',strict)
        self.assertEqual(strict['deadlines']['whole_seconds'],31636)
        d=C.completion_observation_durations()
        self.assertEqual(d['episode_seconds'],d['setup_seconds']+d['root_seconds'])
        self.assertEqual(d['root_seconds'],d['runner_seconds']+180+20)
        self.assertEqual(d['release_extra_reserve_seconds'],1184+6350)
        self.assertEqual(value()['deadlines']['workload_seconds'],35990)
        self.assertEqual(d['runner_seconds']-(d['workload_seconds']+d['finalization_seconds']+2*d['cleanup_seconds']+d['publication_seconds']),1234)

    def test_m3_keeps_original_schedule_even_slow_late_readiness(self):
        v=value();v['source_binding']={}
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);p=root/'concurrent-plan.json';C.atomic(p,{});t=trace(C.cells(v)[0])
            for r in t['observations']:r.update(status='LATE',timely=False,finished_ns=r['started_ns']+5000*10**9)
            ready=root/'readiness.json';C.atomic(ready,t)
            cell=next(c for c in C.cells(v) if c['cell']=='M3')
            selected,_,receipt=C.select_m3_profile(v,cell,ready,p,root)
            self.assertEqual((selected['arrival_interval_ms'],selected['offered_interval_ms']),(250,25000));self.assertFalse(receipt['amended'])

    def test_observational_age_keeps_authentication_and_hard_bounds(self):
        cell=C.cells(value())[-1];t=trace(cell)
        age=dict(status="PASS_NATIVE_ANCESTRY_AGE_ONLY",anchor_population=1000,current_tip_bracket_equal=True,before_after_equal=True,
            max_suffix_checkpoints=800,max_all_raw_suffix_entries=30,helper_exit_code=0,helper_reaped=True,timing_policy=C.TIMING_POLICY,
            target_status="FAIL",target_max_suffix_checkpoints=655,target_max_all_raw_suffix_entries=4,hard_max_authenticated_height=2048,
            authenticated_height=900,public_export_bytes=100000,helper_mode="FULL_FROM_GENESIS_NATIVE_V0",application_validation="NOT_PERFORMED_NATIVE_AGE_ONLY")
        t["release_capacity_observation"]["public_age"]=age
        self.assertEqual(len(C.validate_trace(cell,t,"1"*64,"2"*64,"3"*64,"4"*64)),1001)
        for mutation in (dict(status="FAIL"),dict(anchor_population=999),dict(helper_exit_code=1),dict(current_tip_bracket_equal=False),
                         dict(authenticated_height=2049),dict(target_status="PASS"),dict(public_export_bytes=4*1024**3+1),dict(timing_policy=None)):
            altered=copy.deepcopy(t);altered["release_capacity_observation"]["public_age"].update(mutation)
            with self.assertRaises(C.Refused):C.validate_trace(cell,altered,"1"*64,"2"*64,"3"*64,"4"*64)
        t["release_capacity_observation"].pop("public_age")
        with self.assertRaises(C.Refused):C.validate_trace(cell,t,"1"*64,"2"*64,"3"*64,"4"*64)

    def test_genuine_failure_takes_precedence_over_safety_expiry(self):
        result=dict(status="FAIL",cells=[dict(target_status="FAIL",execution_status="SAFETY_LIMIT")])
        self.assertEqual(C.observation_outcome(result)["execution_status"],"SAFETY_LIMIT")
        for key in ("failure_code","census_failure_code","cleanup_details"):
            altered=dict(result,**{key:"GENUINE_FAILURE"})
            self.assertEqual(C.observation_outcome(altered)["execution_status"],"FAILED")
        result['cells'].append(dict(target_status='FAIL',execution_status='FAILED'))
        self.assertEqual(C.observation_outcome(result)["execution_status"],"FAILED")

    def test_late_target_cutoff_may_precede_actual_start_without_promoting_target(self):
        cell=C.cells(value())[-2];t=trace(cell);row=t['observations'][1]
        row.update(started_ns=1000*10**9,deadline_ns=850*10**9,finished_ns=1001*10**9,status='LATE',timely=False,observed_in_late_census=True)
        t.update(status='FAIL',target_status='FAIL',measured_timely_spendable=63)
        C.validate_trace(cell,t,'1'*64,'2'*64,'3'*64,'4'*64)
        self.assertTrue(C.trace_completed(t));self.assertFalse(C.timely(row))

class GenuineMetadataBoundaries(unittest.TestCase):
    """Actual configuration/runner guards; injected Store selects synthetic roles only."""
    def fixture(self,base):
        run=base/'run';run.mkdir();out=run/'evidence/healthy';out.mkdir(parents=True)
        scenario=value();scenario.update(schema=C.SCHEMA,run_directory=str(run),output_directory=str(out),attempt_id='PUBLIC-OBSERVATION',runtime_build='d'*64,
            source_sha256={'scripts/cec-llwr-benchmark-candidate.py':C.digest(ROOT/'scripts/cec-llwr-benchmark-candidate.py')})
        scenario_pin=put(base/'scenario.json',scenario)
        roles={}
        for role,file in [('controller','scripts/cec-llwr-benchmark-candidate.py'),('finalizer','scripts/cec-llwr-native-finalizer.py')]:
            p=base/role;p.write_bytes((ROOT/file).read_bytes());p.chmod(0o444);roles[role]=pin(p)
        for role in ('generator','helper'):
            p=run/role;p.write_bytes(('public synthetic '+role).encode());p.chmod(0o444);roles[role]=pin(p)
        sentinel=put(run/'RUN-SENTINEL.json',dict(run_id='component',canonical_path=str(run)),0o400)
        manifest=put(run/'manifest.json',dict(run_id='component',sentinel_sha256=sentinel['sha256'],validators=[dict(operator_id=f'v{i:03}') for i in range(9)],
            binaries={role:dict(file=role,sha256=roles[role]['sha256']) for role in ('generator','helper')}),0o400)
        runtime=dict(roles={role:dict(sha256=roles[role]['sha256'],bytes=(run/role).stat().st_size) for role in ('generator','helper')},
            provenance=dict(source_manifest=scenario['source_sha256']))
        historical=put(base/'historical.json',runtime,0o400)
        applicability=put(base/'applicability.json',dict(schema='cec-llwr-offline-replay-applicability-v1',status='ROLE_CLOSURE_MATCH',runtime_build=scenario['runtime_build'],
            historical_runtime_sha256=historical['sha256'],run_manifest_sha256=manifest['sha256'],roles=runtime['roles'],unchanged_source_sha256=scenario['source_sha256'],changed_source_sha256={}),0o400)
        source_pins=[pin(ROOT/p) for p in sorted(set(F.HELPERS)|{'scripts/cec-llwr-benchmark-candidate.py'})]
        config=dict(schema='cec-llwr-complete-native-config-v1',recipe='healthy_b1',context='PUBLIC-OBSERVATION',run_directory=str(run),run_id='component',
            controller=roles['controller'],scenario=scenario_pin,attempt_ledger=put(base/'ledger.json',{}),auxiliary_inputs={'descriptor_preflight':put(base/'descriptor.json',{})},
            namespace_parent=None,namespace_launcher=None,controller_output_directory=str(out),expected_validators=9,immutable_roles=roles,source_pins=source_pins,
            replay_seconds=5400,historical_runtime=historical,replay_applicability=applicability,timing_policy=C.TIMING_POLICY)
        config_pin=put(base/'config.json',config)
        output=base/'watchdog';output.mkdir(mode=0o700)
        interpreter=pin(Path(sys.executable).resolve());unshare=pin(Path('/usr/bin/unshare'))
        pins=F.configuration_pins(config)+[interpreter,unshare]
        unique={r['path']:r for r in pins}
        plan=dict(schema=R.OBSERVATION_SCHEMA,timing_policy=C.TIMING_POLICY,id=config['context'],attempt_kind='fresh_initialization',run_directory=str(run),run_id='component',
            argv=F.workload_argv(config,Path(interpreter['path'])),finalization_argv=[interpreter['path'],'-B',roles['finalizer']['path'],'finalize','--config',config_pin['path'],'--output-dir',str(output/'consumer')],
            whole_seconds=46334,workload_seconds=39370,finalization_seconds=5400,cleanup_seconds=150,publication_seconds=30,max_log_bytes=16*1024**2,
            output_directory=str(output),required_result=dict(path=str(output/'consumer/result.json'),schema='cec-llwr-complete-native-result-v1',status='PASS'),
            helper_pins={'owned_supervisor':pin(ROOT/'scripts/cec-llwr-owned-supervisor.py')},pins=list(unique.values())+[config_pin],artifact_roles=dict(interpreter=interpreter,workload=roles['controller'],finalizer=roles['finalizer']),configuration=config_pin,command_schema='cec-llwr-complete-native-command-v1')
        return config,plan,runtime

    def test_actual_configuration_and_watchdog_v3_bound_admission_and_refusals(self):
        with tempfile.TemporaryDirectory(prefix='observation-configuration-',dir=ROOT/'.local') as d:
            base=Path(d);base.chmod(0o700);config,plan,runtime=self.fixture(base)
            actual_load=F.load
            def supplied(path,name):
                if Path(path).name=='cec_artifacts.py':return SimpleNamespace(Store=lambda _:SimpleNamespace(select=lambda _:('d'*64,runtime)))
                return actual_load(path,name)
            with patch.object(F,'load',side_effect=supplied),patch.object(R,'load_finalizer',return_value=F):
                config_path=Path(plan['configuration']['path'])
                self.assertEqual(F.configuration(config_path,S),config)
                path=base/'watchdog-plan.json';put(path,plan)
                self.assertEqual(R.validate(path,S),plan)
                for mutation in (dict(whole_seconds=46333),dict(workload_seconds=39369),dict(schema=R.SCHEMA),dict(timing_policy='unknown')):
                    altered=copy.deepcopy(plan);altered.update(mutation);path.unlink();put(path,altered)
                    with self.assertRaises(R.Refused):R.validate(path,S)
                altered=copy.deepcopy(plan);altered.update(schema=R.SCHEMA);altered.pop('timing_policy')
                path.unlink();put(path,altered)
                with self.assertRaisesRegex(R.Refused,'DEADLINE_SCHEMA'):R.validate(path,S)
                # A retired experiment header cannot select another controller
                # branch even with freshly rebound fixture DATA pins.
                current_scenario = C.read(config['scenario']['path'])
                old = dict(current_scenario, schema='cec-llwr-retained-m4-controller-plan-v1')
                p = Path(config['scenario']['path']); p.unlink(); config['scenario'] = put(p, old)
                config_path.unlink(); put(config_path, config)
                with self.assertRaisesRegex(F.Refused, 'NATIVE_CURRENT_SCENARIO_REQUIRED'):
                    F.configuration(config_path, S)
                p.unlink(); config['scenario'] = put(p, current_scenario)
                config_path.unlink(); put(config_path, config)
                # Re-pin wrong scenario data: this must fail canonical binding,
                # not a stale outer digest or patched successful configuration.
                scenario=C.read(config['scenario']['path']);scenario['completion_observation_durations']['controller_seconds']-=1
                p=Path(config['scenario']['path']);p.unlink();config['scenario']=put(p,scenario)
                config_path.unlink();put(config_path,config)
                with self.assertRaisesRegex(F.Refused,'CANONICAL_SCENARIO'):F.configuration(config_path,S)


    def test_actual_runner_completed_late_result_exact_financial_census(self):
        with tempfile.TemporaryDirectory(prefix='observation-result-',dir=ROOT/'.local') as d:
            base=Path(d);base.chmod(0o700);config,plan,runtime=self.fixture(base)
            actual_load=F.load
            def supplied(path,name):
                if Path(path).name=='cec_artifacts.py':return SimpleNamespace(Store=lambda _:SimpleNamespace(select=lambda _:('d'*64,runtime)))
                return actual_load(path,name)
            path=Path(plan['required_result']['path']);path.parent.mkdir(mode=0o700)
            result=dict(schema='cec-llwr-complete-native-result-v1',status='PASS',context=config['context'],run_id=config['run_id'],recipe='healthy_b1',
                cleanup='STOPPED_REAPED',cleanup_errors=[],controller_status='PASS',source_closure='MATCH',export_status='PASS',native_result_sha256='1'*64,
                timing_policy=C.TIMING_POLICY,target_status='FAIL',completion_status='COMPLETE',execution_status='COMPLETE',
                signed_replay=dict(status='PASS',kind='ACTUAL_SIGNED_OFFLINE',validators=9,height=10,before_after_equal=True,final_capture_present=True,capture_roles=['final']),
                healthy_m5_independent_verification=dict(status='PASS',payments=16,dependent_edges=14),
                monetary_census=dict(status='PASS',unique_effects=1203,expected_full_effects=1203,known_producer_ids=1203,unknown_monetary_outcomes=0,
                    planned_partitions=dict(measured=1122,warmup=6,readiness=10,release_control=65),partitions=dict(measured=1122,warmup=6,readiness=10,release_control=65)))
            put(path,result)
            with patch.object(F,'load',side_effect=supplied),patch.object(R,'load_finalizer',return_value=F):
                self.assertEqual(R.result_contract(S,plan),result)
                mutations=[lambda r:r.update(completion_status='INCOMPLETE'),lambda r:r.update(timing_policy=None),
                    lambda r:r['monetary_census'].update(unique_effects=1202),lambda r:r['monetary_census'].update(unknown_monetary_outcomes=1),
                    lambda r:r['monetary_census']['partitions'].update(release_control=64),lambda r:r['healthy_m5_independent_verification'].update(dependent_edges=13)]
                for mutate in mutations:
                    altered=copy.deepcopy(result);mutate(altered);path.unlink();put(path,altered)
                    with self.assertRaises(R.Refused):R.result_contract(S,plan)


    def test_actual_finalizer_census_binds_all_completion_traces_and_rejects_unknown(self):
        with tempfile.TemporaryDirectory(prefix='observation-census-') as d:
            root=Path(d);v=value();out=root/'evidence/controller';out.mkdir(parents=True,mode=0o700)
            run=SimpleNamespace(path=root,manifest={'run_id':'1'*32},manifest_hash='3'*64)
            v['output_directory']=str(out);C.prepare_all(v,run,out,lambda _:'public-component-address')
            (out/'bin').mkdir();adapter=out/'bin'/C.ROLE;adapter.write_bytes(b'public synthetic adapter DATA')
            ids={};observed=[];summaries=[];counter=0
            for cell in C.cells(v):
                plans=out/cell['id']/'plans';concurrent=plans/'concurrent-plan.json'
                t=trace(cell,reference=C.digest(plans/'reference-plan.json'),concurrent=C.digest(concurrent) if concurrent.exists() else None,manifest=run.manifest_hash,adapter=C.digest(adapter))
                for row in t['observations']:
                    counter+=1;row['tx_id_hex']=f'{counter:064x}';ids[row['tx_id_hex']]=1
                if cell['cell']=='M4':
                    t['release_capacity_observation']['public_age']=dict(status='PASS_NATIVE_ANCESTRY_AGE_ONLY',anchor_population=1000,current_tip_bracket_equal=True,before_after_equal=True,
                        max_suffix_checkpoints=800,max_all_raw_suffix_entries=30,helper_exit_code=0,helper_reaped=True,timing_policy=C.TIMING_POLICY,target_status='FAIL',
                        target_max_suffix_checkpoints=655,target_max_all_raw_suffix_entries=4,hard_max_authenticated_height=2048,authenticated_height=900,public_export_bytes=100000,
                        helper_mode='FULL_FROM_GENESIS_NATIVE_V0',application_validation='NOT_PERFORMED_NATIVE_AGE_ONLY')
                target=plans/'trace';target.mkdir();C.atomic(target/'trace.json',t)
                C.atomic(out/cell['id']/'private-observations.json',t['observations']);observed.append((cell,t['observations']))
                summaries.append(dict(id=cell['id'],status='PASS',timing_policy=C.TIMING_POLICY,target_status='PASS',completion_status='COMPLETE',execution_status='COMPLETE',
                    included_in_healthy=cell['cell'] not in ('READINESS',C.CAPACITY_CELL),trace_sha256=C.digest(target/'trace.json'),
                    execution_deadline_monotonic_ns=t['binding']['execution_deadline_monotonic_ns'],**C.sample_populations(cell,t['observations'],t['execution_safety_end_ns'])))
            generated=dict(tree_size=1190,issued_atomic='120089',capacity=dict(genesis_allocation_count=1189));C.atomic(root/'generated-public.json',generated)
            verified=dict(status='PASS',validators=9,height=2,evidence='evidence/signed',verified=dict(issued_atomic='120089',burned_atomic='1203',spent_count=3596,tree_size=3596))
            monetary,_=C.monetary_census(v,observed,verified,ids,generated)
            signed=root/verified['evidence']/'v000';signed.mkdir(parents=True)
            ordered=list(ids)
            for height,subset in ((1,ordered[:1000]),(2,ordered[1000:])):
                C.atomic(signed/f'block-{height}.json',dict(block=dict(data=dict(txs=[base64.b64encode(tx.encode()).decode() for tx in subset]))))
            for name,field in (('signed-input-closure.json','signed_input_closure_sha256'),('census-inputs-sha256.json','census_inputs_sha256')):
                C.atomic(out/name,dict(status='PASS',before_after_equal=True,input_files_sha256={}));monetary[field]=C.digest(out/name)
            native=dict(v,status='PASS',cleanup='STOPPED_REAPED',cells=summaries,monetary_census=monetary,target_status='PASS',completion_status='COMPLETE',execution_status='COMPLETE')
            native.pop('m3_phase_selection',None)
            C.atomic(out/'aggregate.json',C.export_result(native))
            supervisor=SimpleNamespace(read_json=lambda path,**_:(C.read(path),C.digest(path)),observe=lambda path,*args,**_:(C.digest(path),))
            config=dict(recipe='healthy_b1',controller_output_directory=str(out),timing_policy=C.TIMING_POLICY)
            with patch.object(C.k,'native_entry_id',side_effect=lambda raw:raw.decode()):
                self.assertEqual(F.census(config,supervisor,C,v,native,run,verified)['unique_effects'],1203)
                native['cells'].append(copy.deepcopy(native['cells'][0]))
                C.atomic(out/'aggregate.json',C.export_result(native),replace=True)
                with self.assertRaisesRegex(F.Refused,'NATIVE_COMPLETION_CELL_ROSTER'):F.census(config,supervisor,C,v,native,run,verified)
                native['cells'].pop()
                native['cells'][0]['target_status']='FAIL'
                C.atomic(out/'aggregate.json',C.export_result(native),replace=True)
                with self.assertRaisesRegex(F.Refused,'NATIVE_AUTHENTICATED_COMPLETION_TRACE'):F.census(config,supervisor,C,v,native,run,verified)
                native['cells'][0]['target_status']='PASS'
                # Rebind edited DATA so refusal demonstrates false completion,
                # rather than merely the immutable hash disagreement.
                cell=next(c for c in C.cells(v) if c['cell']=='M1');path=out/cell['id']/'plans/trace/trace.json';t=C.read(path)
                t['observations'][0]['status']='UNKNOWN';t['measured_timely_spendable']-=1
                C.atomic(path,t,replace=True);C.atomic(out/cell['id']/'private-observations.json',t['observations'],replace=True)
                next(s for s in native['cells'] if s['id']==cell['id'])['trace_sha256']=C.digest(path)
                C.atomic(out/'aggregate.json',C.export_result(native),replace=True)
                with self.assertRaisesRegex(C.Refused,'FALSE_AUTHENTICATED_COMPLETION'):F.census(config,supervisor,C,v,native,run,verified)

    def test_old_cap_is_not_globally_enlarged(self):
        self.assertEqual(R.deadline_ceiling(dict(schema=R.SCHEMA)),43200)
        self.assertEqual(R.deadline_ceiling(dict(schema=R.OBSERVATION_SCHEMA,timing_policy=C.TIMING_POLICY,attempt_kind='fresh_initialization')),46334)
        with self.assertRaises(R.Refused):R.deadline_ceiling(dict(schema=R.OBSERVATION_SCHEMA,timing_policy=C.TIMING_POLICY,attempt_kind='retained_continuation'))

if __name__=='__main__':
    os.umask(0o077);unittest.main()
