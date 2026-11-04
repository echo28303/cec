"""Closed S10 startup selection; no identities, grants or native consensus."""
import copy
import hashlib
import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]
os.environ['CEC_LAB_REPOSITORY'] = str(ROOT)
loader = importlib.machinery.SourceFileLoader('nam_s10_lab', str(ROOT/'scripts/cec-lab'))
spec = importlib.util.spec_from_loader('nam_s10_lab', loader)
lab = importlib.util.module_from_spec(spec)
loader.exec_module(lab)

class NamS10Startup(unittest.TestCase):
    def test_closed_topology_and_fresh_root(self):
        selected = dict(validator_count=4,nam_s10={})
        self.assertTrue(lab._current_local_topology(selected))
        for count in (1,3,9):
            self.assertFalse(lab._current_local_topology(dict(selected,validator_count=count)))
        for profile in ('dpos_i5','dpos_p3','dpos_p5','dpos_p6','dpos_p7','dpos_p9','dpos_p10','dpos_p11'):
            self.assertFalse(lab._current_local_topology(dict(selected,**{profile:{}})))
        self.assertTrue(lab.nam_s10_run_path(ROOT/'.local/CEC-NAM/S10/run-01/native'))
        self.assertTrue(lab.nam_s10_run_path(ROOT/'.local/CEC-NAM/S10/preflight-03/native'))
        for path in (ROOT/'.local/CEC-NAM/S09/run-01/native',ROOT/'.local/CEC-NAM/S10/run-02/native',
                     ROOT/'.local/CEC-NAM/S10/preflight-01/native',ROOT/'.local/CEC-NAM/S10/preflight-02/native',
                     ROOT/'.local/CEC-NAM/S10/preflight-04/native'):
            self.assertFalse(lab.nam_s10_run_path(path))

    def test_actual_guard_selection_and_distinct_prior_profile(self):
        lock = ROOT/'.local/engine-guard-builds/nam-s10-fees-01/evidence/candidate-lock.json'
        if not lock.exists():self.skipTest('local reviewed S10 guard absent')
        selected, candidate = lab.reference_guard_candidate(lock,nam_s10=True)
        self.assertEqual(selected,lock)
        self.assertEqual(candidate['binary_sha256'],lab.NAM_S10_GUARD_BINARY_SHA256)
        with self.assertRaises(lab.LabError):lab.reference_guard_candidate(lock,dpos_p5=True)
        with self.assertRaises(lab.LabError):lab.reference_guard_candidate(nam_s10=True)
        provenance = lab.guarded_engine_provenance(nam_s10=True)
        self.assertTrue(lab.matches_guarded_engine_provenance(provenance,nam_s10=True))
        self.assertFalse(lab.matches_guarded_engine_provenance(provenance,dpos_p5=True))
        self.assertFalse(lab.matches_guarded_engine_provenance(provenance,nam_s10=True,dpos_p5=True))
        altered=copy.deepcopy(provenance);altered['native_storage_observation']['read_only']=1
        self.assertFalse(lab.matches_guarded_engine_provenance(altered,nam_s10=True))

    def test_native_pause_preserves_node_processes_and_checks_scope_first(self):
        import contextlib
        run=object.__new__(lab.Run);run._nam_s10=True
        run.manifest=dict(run_id='component',validators=[dict(operator_id=f'v{i:03}') for i in range(4)])
        records=[dict(kind=kind,operator=f'v{i:03}',pid=10*i+offset,alive=True)
                 for i in range(4) for offset,kind in enumerate(('node','engine'),1)]
        run.lock=lambda:contextlib.nullcontext();run.processes=lambda:records
        run.check_process=lambda record:record['alive']
        run.latest=lambda values,operator,kind:next(row for row in values if row['operator']==operator and row['kind']==kind)
        terminated=[];guarded=[]
        def terminate(record):terminated.append(record['kind']);record['alive']=False
        def guard(record):self.assertFalse(record['alive']);guarded.append(record['operator'])
        run.terminate=terminate;run.guard_stopped=guard;run.save_processes=lambda rows:None
        result=run.pause_native()
        self.assertEqual(result['status'],'NATIVE_PAUSED')
        self.assertEqual(terminated,['engine']*4);self.assertEqual(len(guarded),4)
        self.assertTrue(all(row['alive'] for row in records if row['kind']=='node'))
        run._nam_s10=False;terminated.clear()
        with self.assertRaises(lab.LabError):run.pause_native()
        self.assertEqual(terminated,[])

    def test_bound_s10_controller_retains_original_context_gate(self):
        run=object.__new__(lab.Run);run._nam_s10=True;run._context=None
        run.runtime_selection=None;run._s28_node_selection=None
        run.manifest_hash='manifest'
        run.manifest=dict(run_id='original-run',binaries=dict(generator=dict(sha256='generator'),driver=dict(sha256='driver')))
        build=dict(schema='cec-artifact-build-v1',roles=dict(controller=dict(sha256='a'*64,bytes=1)),
            provenance=dict(native_manifest_sha256='manifest',run_id='original-run',
                original_generator_sha256='generator',original_driver_sha256='driver',original_runtime_sha256='foreign'))
        run._nam_supply_controller=(hashlib.sha256((json.dumps(build,sort_keys=True,separators=(',',':'))+'\n').encode()).hexdigest(),build)
        with patch.object(lab,'digest',side_effect=lambda path:'runtime' if path.name=='runtime.json' else 'manifest'):
            for suffix in ('preflight-03','run-01'):
                run.path=ROOT/'.local/CEC-NAM/S10'/suffix/'native'
                with self.assertRaisesRegex(lab.LabError,'NAM_SUPPLY_CONTROLLER_ORIGINAL_CONTEXT'):
                    run._check_nam_supply_controller()
            for suffix in ('preflight-01','preflight-02','preflight-04'):
                run.path=ROOT/'.local/CEC-NAM/S10'/suffix/'native'
                with self.assertRaisesRegex(lab.LabError,'NAM_SUPPLY_CONTROLLER_SCOPE'):
                    run._check_nam_supply_controller()

if __name__ == '__main__':unittest.main()
