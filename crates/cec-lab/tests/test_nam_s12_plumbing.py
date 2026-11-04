"""Closed S12 startup selection; no identities, grants or native consensus."""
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
loader = importlib.machinery.SourceFileLoader('nam_s12_lab', str(ROOT/'scripts/cec-lab'))
spec = importlib.util.spec_from_loader('nam_s12_lab', loader)
lab = importlib.util.module_from_spec(spec)
loader.exec_module(lab)

class NamS12Startup(unittest.TestCase):
    def test_closed_topology_and_fresh_root(self):
        selected = dict(validator_count=4,nam_s12={})
        self.assertTrue(lab._current_local_topology(selected))
        for count in (1,3,9):
            self.assertFalse(lab._current_local_topology(dict(selected,validator_count=count)))
        for profile in ('dpos_i5','dpos_p3','dpos_p5','dpos_p6','dpos_p7','dpos_p9','dpos_p10','dpos_p11','nam_s10'):
            self.assertFalse(lab._current_local_topology(dict(selected,**{profile:{}})))
        self.assertTrue(lab.nam_s12_run_path(ROOT/'.local/CEC-NAM/S12/run-01/native'))
        self.assertTrue(lab.nam_s12_run_path(ROOT/'.local/CEC-NAM/S12/preflight-04/native'))
        for path in (ROOT/'.local/CEC-NAM/S09/run-01/native',ROOT/'.local/CEC-NAM/S12/run-02/native',
                     ROOT/'.local/CEC-NAM/S12/preflight-03/native',ROOT/'.local/CEC-NAM/S12/preflight-02/native',ROOT/'.local/CEC-NAM/S12/preflight-01/native',
                     ROOT/'.local/CEC-NAM/S12/preflight-05/native'):
            self.assertFalse(lab.nam_s12_run_path(path))

    def test_actual_guard_selection_and_distinct_prior_profile(self):
        lock = ROOT/'.local/engine-guard-builds/nam-s12-current-01/evidence/candidate-lock.json'
        if not lock.exists():self.skipTest('local reviewed S12 guard absent')
        selected, candidate = lab.reference_guard_candidate(lock,nam_s12=True)
        self.assertEqual(selected,lock)
        self.assertEqual(candidate['binary_sha256'],lab.NAM_S12_GUARD_BINARY_SHA256)
        with self.assertRaises(lab.LabError):lab.reference_guard_candidate(lock,dpos_p5=True)
        with self.assertRaises(lab.LabError):lab.reference_guard_candidate(lock,nam_s10=True)
        with self.assertRaises(lab.LabError):lab.reference_guard_candidate(nam_s12=True)
        provenance = lab.guarded_engine_provenance(nam_s12=True)
        self.assertTrue(lab.matches_guarded_engine_provenance(provenance,nam_s12=True))
        self.assertFalse(lab.matches_guarded_engine_provenance(provenance,dpos_p5=True))
        self.assertFalse(lab.matches_guarded_engine_provenance(provenance,nam_s12=True,dpos_p5=True))
        altered=copy.deepcopy(provenance);altered['native_storage_observation']['read_only']=1
        self.assertFalse(lab.matches_guarded_engine_provenance(altered,nam_s12=True))

    def test_native_pause_preserves_node_processes_and_checks_scope_first(self):
        import contextlib
        run=object.__new__(lab.Run);run._nam_s12=True;run._nam_s10=False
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
        run._nam_s12=False;terminated.clear()
        with self.assertRaises(lab.LabError):run.pause_native()
        self.assertEqual(terminated,[])

    def test_bound_s12_controller_retains_original_context_gate(self):
        run=object.__new__(lab.Run);run._nam_s12=True;run._nam_s10=False;run._context=None
        run.runtime_selection=None;run._s28_node_selection=None
        run.manifest_hash='manifest'
        run.manifest=dict(run_id='original-run',binaries=dict(generator=dict(sha256='generator'),driver=dict(sha256='driver')))
        build=dict(schema='cec-artifact-build-v1',roles=dict(controller=dict(sha256='a'*64,bytes=1)),
            provenance=dict(native_manifest_sha256='manifest',run_id='original-run',
                original_generator_sha256='generator',original_driver_sha256='driver',original_runtime_sha256='foreign'))
        run._nam_supply_controller=(hashlib.sha256((json.dumps(build,sort_keys=True,separators=(',',':'))+'\n').encode()).hexdigest(),build)
        with patch.object(lab,'digest',side_effect=lambda path:'runtime' if path.name=='runtime.json' else 'manifest'):
            for suffix in ('preflight-04','run-01'):
                run.path=ROOT/'.local/CEC-NAM/S12'/suffix/'native'
                with self.assertRaisesRegex(lab.LabError,'NAM_SUPPLY_CONTROLLER_ORIGINAL_CONTEXT'):
                    run._check_nam_supply_controller()
            for suffix in ('preflight-03','preflight-02','preflight-01','preflight-05'):
                run.path=ROOT/'.local/CEC-NAM/S12'/suffix/'native'
                with self.assertRaisesRegex(lab.LabError,'NAM_SUPPLY_CONTROLLER_SCOPE'):
                    run._check_nam_supply_controller()

    def test_compiled_identity_requires_both_distinct_s12_fields(self):
        hashes={name:hashlib.sha256(name.encode()).hexdigest() for name in lab.PROFILE_FILES}
        identity=dict(schema='cec-lab-profile-identity-v1',profile_name=lab.ACTIVE_PROFILE_NAME,
                      profile_id_hex='11'*32,artifact_sha256=hashes,
                      driver_sha256=lab.digest(Path(lab.__file__)),
                      nam_s10_local_profile_hex='aa'*32,nam_s12_local_profile_hex='bb'*32,
                      nam_s12_service_capacity_hex='cc'*32,
                      **{f'dpos_{name}_local_profile_hex':f'{i:02x}'*32
                         for i,name in enumerate(('i5','p3','p5','p6','p7','p9','p10','p11'),2)})
        lab.validate_profile_identity(identity,hashes)
        for key in ('nam_s12_local_profile_hex','nam_s12_service_capacity_hex'):
            for invalid in (None,True,'ab'*31,'GG'*32):
                bad=copy.deepcopy(identity);bad[key]=invalid
                with self.assertRaises(lab.LabError):lab.validate_profile_identity(bad,hashes)
            bad=copy.deepcopy(identity);del bad[key]
            with self.assertRaises(lab.LabError):lab.validate_profile_identity(bad,hashes)

    def test_current_profile_context_capacity_and_descriptor_are_independent(self):
        identity = dict(artifact_sha256={}, profile_id_hex='a'*64,
                        nam_s12_local_profile_hex='b'*64, nam_s12_service_capacity_hex='c'*64)
        plan = dict(nam_s12=dict(local_profile_hex='b'*64),
                    nam_s12_binding=dict(capacity_id_hex='c'*64), resource_policy={},
                    pndr_local_authorization=True)
        generated = dict(nam_s12=True, profile_id_hex='a'*64, genesis_artifact_hex='d'*64,
                         resource_policy_id_hex='e'*64, descriptor_id_hex='f'*64,
                         pndr_local_authorization=True)
        descriptor = dict(schema_version='cec-network-nam-s12-local-v1',
                          staking=plan['nam_s12'], resource_policy={}, profile_id='a'*64,
                          genesis_artifact='d'*64)
        trust = dict(proof='a'*64, genesis_artifact='d'*64, policy='e'*64, descriptor='f'*64)
        app = dict(schema_version='cec-engine-app-state-nam-v1',
                   network_descriptor_hex=b'descriptor'.hex(), nam_genesis_hex=b'genesis'.hex())
        values = {'generated-public.json':generated, 'network-descriptor.json':descriptor,
                  'app-state.json':app, 'initialization-trust.json':trust, 'normalized-plan.json':plan}
        def read(path, *args):return values[path.name]
        def raw(path):return b'descriptor' if path.name=='network-descriptor.json' else b'genesis'
        with patch.object(lab,'profile_artifact_hashes',return_value={}), patch.object(lab,'read_json',side_effect=read), patch.object(lab,'profile_file',side_effect=raw):
            self.assertEqual(lab.require_generated_profile(ROOT,identity),generated)
            for target, key, bad in ((descriptor,'schema_version','cec-network-nam-s10-local-v1'),
                                     (generated,'nam_s12',False),
                                     (plan['nam_s12_binding'],'capacity_id_hex','0'*64),
                                     (descriptor,'resource_policy',{'foreign':True})):
                saved=target[key];target[key]=bad
                with self.assertRaisesRegex(lab.LabError,'RUN_CURRENT_NAM_IDENTITY_MISMATCH'):
                    lab.require_generated_profile(ROOT,identity)
                target[key]=saved
            plan['nam_s10']={}
            with self.assertRaisesRegex(lab.LabError,'RUN_CURRENT_NAM_IDENTITY_MISMATCH'):
                lab.require_generated_profile(ROOT,identity)

if __name__ == '__main__':unittest.main()
