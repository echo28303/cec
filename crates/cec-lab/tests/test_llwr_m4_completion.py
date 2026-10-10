"""Selected C accounting and the real outer process-classification path."""
import contextlib
import copy
import importlib.util
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[3]
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,ROOT/path)
    module=importlib.util.module_from_spec(spec);sys.modules[name]=module;spec.loader.exec_module(module)
    return module
C=load('m4_c_component_controller','scripts/cec-llwr-benchmark-candidate.py')
M=C.completion_module()
S=load('m4_c_component_supervisor','scripts/cec-llwr-owned-supervisor.py')
R=load('m4_c_component_runner','scripts/cec-llwr-runner.py')
O=load('m4_c_prior_fixtures','crates/cec-lab/tests/test_llwr_retained_m4_stage100.py')


def positive():
    return dict(status='PARTIAL',cleanup='STOPPED_REAPED',cleanup_details=[],retained_mode=M.MODE,
        retained_stage_status='PASS',stage_payment_count=100,completed_before_c_count=1,new_offer_population=99,
        monetary_census=dict(status='PASS',unique_effects=303,new_m4_effects=100,unknown_monetary_outcomes=0,
            completed_before_c_effects=1,remaining99_effects=99,unselected900_effects=0))


class ScopedOuterProcess(unittest.TestCase):
    def invoke(self, inner=None, code=0, cleanup_unknown=False):
        with tempfile.TemporaryDirectory(prefix='m4-c-outer-component-') as temporary:
            root=Path(temporary);(root/'evidence').mkdir();output=root/'controller';output.mkdir()
            plan=root/'plan.json';C.atomic(plan,{})
            C.atomic(output/'result.json',positive() if inner is None else inner)
            value=dict(attempt_id='component-c-exit',attempt_kind='retained_continuation',output_directory=str(output),
                deadlines=dict(whole_seconds=2500),_retained_stage_mode=M.MODE)
            args=SimpleNamespace(plan=plan,attempt_ledger=root/'ledger.json',descriptor_preflight=root/'descriptor.json')
            def supervise(argv,env,cwd,logs,*a,**kw):
                result=S.supervise([sys.executable,'-c',f'raise SystemExit({code})'],
                    {'PATH':'/usr/bin:/bin'},root,logs,5,2,publication_seconds=.5)
                if cleanup_unknown: result['cleanup']['census_complete']=False
                return result
            adapter=SimpleNamespace(supervise=supervise);actual_load=C.load
            def select(path,name):
                return adapter if path=='scripts/cec-llwr-owned-supervisor.py' else actual_load(path,name)
            argv=['candidate','execute','--plan',str(plan),'--attempt-ledger',str(args.attempt_ledger),
                '--descriptor-preflight',str(args.descriptor_preflight)]
            stream=io.StringIO()
            with patch.object(C,'enforce_declared_cpu_envelope'),patch.object(C,'runtime_environment',return_value={}), \
                patch.object(C,'load',side_effect=select),patch.object(sys,'argv',argv),contextlib.redirect_stdout(stream), \
                patch.object(C,'execute',side_effect=lambda parsed:C.execute_profile(parsed,value,SimpleNamespace(path=root))):
                exit_code=C.main()
            return exit_code,json.loads(stream.getvalue())

    def test_successful_c_with_broader_partial_exits_zero(self):
        code,result=self.invoke();self.assertEqual(code,0);self.assertEqual(result['status'],'PARTIAL')

    def test_incomplete_c_is_not_success(self):
        inner=positive();inner['retained_stage_status']='FAIL'
        self.assertEqual(self.invoke(inner)[0],1)

    def test_inner_nonzero_is_not_success(self):
        self.assertEqual(self.invoke(code=7)[0],1)

    def test_missing_financial_census_is_not_success(self):
        inner=positive();del inner['monetary_census']
        self.assertEqual(self.invoke(inner)[0],1)

    def test_failed_cleanup_is_not_success(self):
        inner=positive();inner['cleanup']='FAILED'
        self.assertEqual(self.invoke(inner)[0],1)

    def test_unknown_descendant_census_is_not_success(self):
        self.assertEqual(self.invoke(cleanup_unknown=True)[0],1)

    def test_arbitrary_partial_is_not_success(self):
        self.assertEqual(self.invoke(dict(status='PARTIAL',cleanup='STOPPED_REAPED'))[0],1)


class CompletedCohort(unittest.TestCase):
    def test_prior_c_observations_export_without_reoffering_action1(self):
        summary=dict(id='M4',status='PASS',included_in_healthy=True,fixed_offer_ms=24000,
            new_offer_population=99,prior_offer_observation_population=0,newly_offered_selected=96,
            current_planned_offer_count=96,prior_c_offered_count=3,
            previously_offered_selected_observed=3,selected_completion_count=100,
            current_offer_completion_latency_samples=96,measured=C.population(
                [dict(sample='measured',status='NOT_RUN') for _ in range(100)], 'measured',100,1000),
            warmup=C.population([], 'warmup',0,1000))
        result=dict(status='PARTIAL',retained_mode=M.MODE,cleanup='STOPPED_REAPED',cells=[summary])
        got=C.export_result(result)['cells'][0]
        self.assertEqual((got['newly_offered_selected'],got['previously_offered_selected_observed']),(96,3))
        summary['previously_offered_selected_observed']=100
        with self.assertRaises(C.Refused):C.export_result(result)

    def test_completed1_has_no_current_latency_sample(self):
        row=dict(index=1,sample='measured',status='LATE',completed_before_c=True,completion_evidence={'sha256':'a'*64},
            authenticated_final=True,checkpointed=True,spendable=True,started_ns=None,deadline_ns=None,finished_ns=None)
        stats=C.population([row],'measured',1,100)['authenticated_completion_elapsed_ns']
        self.assertEqual((stats['completed_count'],stats['sample_count'],stats['latency_unavailable_completed_count']),(1,0,1))

    def test_cumulative_and_current_financial_partitions(self):
        contract,rows,ids=O.fixture();contract['input']['execution_phase']=M.PHASE
        ids[rows[0]['tx_id_hex']]=655
        for row in rows[1:]:ids[row['tx_id_hex']]=657
        census=C.retained_effects(contract,rows,ids)
        self.assertEqual((census['completed_before_c_effects'],census['remaining99_effects'],census['new_m4_effects']),(1,99,100))
        self.assertEqual(census['new_since_b2_effects'],99)
        ids[contract['old_rows']['M4'][101]['tx_id_hex']]=658
        with self.assertRaisesRegex(C.Refused,'RETAINED_STAGE_DELTA_ASSOCIATION'):C.retained_effects(contract,rows,ids)

    def test_runner_exact_mode_and_finite_reserves(self):
        self.assertEqual(R.retained_action_mode(dict(execution_phase=M.PHASE)),M.MODE)
        d=M.durations();b=M.driver_bounds()
        self.assertEqual(sum(b[k] for k in b if k!='driver_max_seconds'),b['driver_max_seconds'])
        self.assertLessEqual(d['workload_seconds']+d['finalization_seconds']+2*d['cleanup_seconds']+d['publication_seconds'],d['runner_seconds'])


class InnerDriverLaunchConstruction(unittest.TestCase):
    """Real inner launch and supervisor, with no network or wallet capability."""
    def test_c_generated_input_launch_is_supervised_and_missing_trace_fails(self):
        import time
        from contextlib import ExitStack

        class NoPreparationDeadlines(dict):
            def __init__(self, value):
                super().__init__(value);self.reads=[]
            def __getitem__(self, key):
                self.reads.append(key)
                if key in ('preparation_seconds', 'capacity_preparation_seconds'):
                    raise AssertionError('C read a legacy preparation budget')
                return super().__getitem__(key)

        with tempfile.TemporaryDirectory(prefix='m4-c-inner-launch-component-') as temporary:
            root=Path(temporary);root.chmod(0o700)
            output=root/'controller';output.mkdir(mode=0o700)
            runroot=root/'run';runroot.mkdir(mode=0o700)
            sockets=root/'ipc';sockets.mkdir(mode=0o700);(sockets/'M4').mkdir(mode=0o700)
            value=O.fixture()[0]['original']
            value.update(execution_phase=M.PHASE,attempt_id='component-c-inner-launch',
                output_directory=str(output),socket_root=str(sockets),deadlines=M.deadlines())
            plan=root/'plan.json';C.atomic(plan,value)
            # Read the generated JSON rather than supplying invented legacy budgets.
            value=C.read(plan);value['deadlines']=NoPreparationDeadlines(value['deadlines'])
            def put(name, document):
                path=root/name;C.atomic(path,document)
                return dict(path=str(path),sha256=C.digest(path))
            data=dict(execution_phase=M.PHASE,bounds=M.driver_bounds(),
                original_result=put('original-result.json',{'status':'FAIL'}),
                reference_plan=put('reference-plan.json',{'fixture':'inert-original-reference'}),
                concurrent_plan=put('concurrent-plan.json',{'fixture':'inert-original-concurrent'}),
                completed_action1={'signed_capture':put('b2-capture.json',{'fixture':'capture-seam'})},
                prior_continuations=[])
            input_pin=put('retained-input.json',data)
            retained=dict(input=C.read(Path(input_pin['path'])),header={'retained_input':input_pin},
                old_capture={'fixture':'old-capture-seam'})
            driver=root/'harmless-driver.py'
            driver.write_text('#!'+sys.executable+'\nimport sys\nraise SystemExit(0)\n')
            driver.chmod(0o700)
            role=C.ROLE
            auxiliary={'roles':{role:{'sha256':C.digest(driver),'bytes':driver.stat().st_size}}}
            def materialize(sha, destination, size):
                self.assertEqual((sha,size),(C.digest(driver),driver.stat().st_size))
                destination.write_bytes(driver.read_bytes());destination.chmod(0o700)
            store=SimpleNamespace(materialize=materialize)
            run=SimpleNamespace(path=runroot,manifest_hash='a'*64,start=lambda:None,
                status=lambda:dict(ready=True,nodes=[{'health':{'height':670}}]))
            auth=SimpleNamespace(set_phase_deadline=lambda _:None)
            pilot=SimpleNamespace(retained_prefix=lambda *a:dict(fixture='no-authentication-capability'))
            verified=dict(status='PASS',validators=9,height=670,fixture='no-verification-capability')
            launches=[]
            actual_command=C.isolated_command
            def harmless_command(supervisor,argv,logs,label,deadline,final_deadline,records,**kw):
                launches.append(dict(argv=list(argv),deadline=deadline,final_deadline=final_deadline,
                    called=time.monotonic(),label=label))
                # Only replace the executable; retain constructed flags and deadlines.
                code=actual_command(supervisor,[str(driver),*argv[1:]],logs,label,
                    deadline,final_deadline,records,**kw)
                self.assertEqual(code,0)
                raise C.Refused('COMPONENT_DRIVER_CAPTURED')
            actual_load=C.load
            def select_load(path,name):
                if path=='scripts/cec-nsr.py':
                    return SimpleNamespace(check_timers=lambda *a:{'fixture':'no-native-timers'})
                return actual_load(path,name)
            observer=C.observation_module()
            with ExitStack() as stack:
                stack.enter_context(patch.object(C,'enforce_declared_cpu_envelope'))
                stack.enter_context(patch.object(C,'load',side_effect=select_load))
                stack.enter_context(patch.object(C,'observation_module',return_value=observer))
                stack.enter_context(patch.object(observer,'state_inventory',return_value={'fixture':'no-wallets'}))
                stack.enter_context(patch.object(C,'LiveVerification',return_value=SimpleNamespace(verified=verified)))
                stack.enter_context(patch.object(C,'retained_authentication',return_value=(pilot,auth)))
                stack.enter_context(patch.object(C,'stop_owned',return_value=[]))
                stack.enter_context(patch.object(C,'census_files',side_effect=C.Refused('COMPONENT_NO_PAYMENT_TRACE')))
                stack.enter_context(patch.object(C,'isolated_command',side_effect=harmless_command))
                result=C.profile_controller(value,run,store,auxiliary,SimpleNamespace(plan=plan),S,retained=retained)
            raw=C.read(output/'result.json')
            self.assertEqual(len(launches),1,dict(failure=raw.get('failure_code'),deadline_reads=value['deadlines'].reads,cleanup=result['cleanup']))
            launch=launches[0];argv=launch['argv']
            self.assertEqual(launch['label'],'driver')
            self.assertEqual(argv[argv.index('--delivery-authenticated-height')+1],'670')
            self.assertEqual(argv[argv.index('--retained-m4-input')+1],input_pin['path'])
            self.assertEqual(argv[argv.index('--retained-m4-input-sha256')+1],input_pin['sha256'])
            self.assertEqual(argv[argv.index('--concurrent-plan')+1],data['concurrent_plan']['path'])
            self.assertAlmostEqual(launch['deadline']-launch['called'],M.driver_bounds()['driver_max_seconds'],delta=.5)
            self.assertLessEqual(launch['deadline'],launch['final_deadline']-35)
            self.assertAlmostEqual(int(argv[argv.index('--execution-deadline-monotonic-ns')+1])/1e9,
                launch['deadline']-120,delta=1e-6)
            self.assertFalse({'preparation_seconds','capacity_preparation_seconds'} & set(value['deadlines'].reads))
            receipt=C.read(output/'M4/logs/driver/receipt.json')
            self.assertEqual(receipt['exit_code'],0)
            self.assertIs(receipt['resources_closed'],True)
            self.assertEqual(receipt['cleanup']['remaining_owned'],0)
            self.assertIs(receipt['cleanup']['census_complete'],True)
            self.assertIsNone(receipt['failure'])
            self.assertEqual((result['status'],result['cleanup']),('FAIL','STOPPED_REAPED'))
            self.assertEqual(raw['failure_code'],'COMPONENT_DRIVER_CAPTURED')
            self.assertEqual(raw['census_failure_code'],'COMPONENT_NO_PAYMENT_TRACE')
            self.assertEqual(raw['retained_stage_status'],'FAIL')
            self.assertEqual(raw['execution_status'],'FAILED')
            self.assertFalse((output/'M4/plans/trace/trace.json').exists())
            self.assertNotIn('monetary_census',raw)


if __name__=='__main__':unittest.main()
