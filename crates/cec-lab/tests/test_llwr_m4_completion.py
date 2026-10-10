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


if __name__=='__main__':unittest.main()
