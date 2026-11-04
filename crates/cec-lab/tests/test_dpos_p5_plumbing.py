"""Focused public P5 routing and finite private assembly boundary checks."""
import copy
import hashlib
import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[3]
os.environ['CEC_LAB_REPOSITORY']=str(ROOT)
def load(name,path):
    loader=importlib.machinery.SourceFileLoader(name,str(path));spec=importlib.util.spec_from_loader(name,loader)
    value=importlib.util.module_from_spec(spec);loader.exec_module(value);return value
lab=load('p5_plumbing_lab',ROOT/'scripts/cec-lab')
driver=load('p5_plumbing_driver',ROOT/'scripts/dpos-p5.py')

class P5Plumbing(unittest.TestCase):
    def test_distinct_compiled_profile_field_is_mandatory(self):
        hashes={name:hashlib.sha256(name.encode()).hexdigest() for name in lab.PROFILE_FILES}
        value={'schema':'cec-lab-profile-identity-v1','profile_name':lab.ACTIVE_PROFILE_NAME,
            'profile_id_hex':'11'*32,'dpos_i5_local_profile_hex':'22'*32,'dpos_p3_local_profile_hex':'33'*32,
            'dpos_p5_local_profile_hex':'44'*32,'dpos_p6_local_profile_hex':'55'*32,'dpos_p7_local_profile_hex':'66'*32,'dpos_p9_local_profile_hex':'77'*32,'dpos_p10_local_profile_hex':'88'*32,'dpos_p11_local_profile_hex':'99'*32,'nam_s10_local_profile_hex':'aa'*32,
            'nam_s12_local_profile_hex':'bb'*32,'nam_s12_service_capacity_hex':'cc'*32,'artifact_sha256':hashes,'driver_sha256':lab.digest(Path(lab.__file__))}
        lab.validate_profile_identity(value,hashes)
        for bad_value in (None,1,'44'*31,'GG'*32):
            bad=copy.deepcopy(value);bad['dpos_p5_local_profile_hex']=bad_value
            with self.assertRaises(lab.LabError):lab.validate_profile_identity(bad,hashes)
        del value['dpos_p5_local_profile_hex']
        with self.assertRaises(lab.LabError):lab.validate_profile_identity(value,hashes)

    def test_fixed_four_is_exclusive_and_uses_separate_root_and_guard(self):
        self.assertTrue(lab._current_local_topology({'validator_count':4,'dpos_p5':{}}))
        for count in (True,1,3,9):self.assertFalse(lab._current_local_topology({'validator_count':count,'dpos_p5':{}}))
        for old in ('dpos_i5','dpos_p3'):
            self.assertFalse(lab._current_local_topology({'validator_count':4,'dpos_p5':{},old:{}}))
        self.assertTrue(lab.p5_run_path(driver.ROOT/'native'))
        self.assertFalse(lab.p3_run_path(driver.ROOT/'native'))
        for i5,p3 in ((False,False),(True,False),(False,True)):
            self.assertFalse(lab.matches_guarded_engine_provenance(lab.guarded_engine_provenance(i5,p3),dpos_p5=True))
        self.assertTrue(lab.matches_guarded_engine_provenance(lab.guarded_engine_provenance(dpos_p5=True),dpos_p5=True))

    def test_prospective_plan_uses_practical_cadence_and_disjoint_identity(self):
        owners={name:f'{i:064x}' for i,name in enumerate(('alice','bob','carol','dave','reserve'),1)}
        plan=driver.plan({'dpos_p5_local_profile_hex':'55'*32},{'owners':owners,'admission_key_hex':'66'*32})
        self.assertNotIn('dpos_p3',plan)
        self.assertEqual(plan['dpos_p5']['local_profile_hex'],'55'*32)
        self.assertEqual(plan['local']['checkpoint_interval_ms'],3000)
        self.assertEqual(plan['validator_count'],4)
        self.assertEqual(driver.BUDGETS['max_height'],4096)
        self.assertEqual(driver.BUDGETS['max_handovers'],8)

    def test_submission_waits_for_signed_prefix_to_cover_included_dependency(self):
        # Reproduce the native H40/F39 boundary: CHECKPOINTED alone is earlier
        # than the authenticated prefix used by the next owner proof.
        journey=object.__new__(driver.Journey)
        journey.labels={'B':{'api_address':'127.0.0.1:1'}}
        class Runtime:
            def public_request(self,address,request,timeout):
                return {'status':'CHECKPOINTED','checkpoint_height':40}
        journey.run=Runtime()
        journey.certificate=lambda *args,**kwargs:'AA=='
        journey.assemble=lambda *args,**kwargs:{'receipt_hex':'00'}
        journey.deliver_receipt=lambda *args,**kwargs:{}
        checked=[]
        def wait(predicate,label):
            if label=='SIGNED_DEPENDENCY_COVERAGE':
                self.assertFalse(predicate({},[40,40,40,40]))
                self.assertFalse(predicate({},[41,41,40,41]))
                self.assertTrue(predicate({},[41,41,41,41]))
                checked.append(label)
            else:
                self.assertTrue(predicate({},[40,40,40,40]))
        journey.wait=wait
        journey.submit({'candidate_b64':'AA==','transaction_hex':'11'*32})
        self.assertEqual(checked,['SIGNED_DEPENDENCY_COVERAGE'])

    def test_receipt_not_ready_retry_preserves_bytes_and_queries_actual_effects(self):
        journey=object.__new__(driver.Journey)
        journey.labels={'B':{'operator_id':'v001','api_address':'127.0.0.1:1'}}
        journey.nodes={f'v{i:03}':{'operator_id':f'v{i:03}','api_address':f'127.0.0.1:{i+1}'} for i in range(4)}
        queried=[]
        class Runtime:
            def public_request(self,address,request,timeout):
                queried.append(request['tx_id_hex']);return {'status':'UNKNOWN'}
        journey.run=Runtime()
        budgets=[]
        def remaining(seconds):
            budgets.append(seconds);return seconds
        journey.remaining=remaining
        journey.health=lambda:({'nodes':[{'operator_id':'v001','health':{'consensus_ready':True}}]},[532]*4)
        records=[];journey.record=lambda label,value:records.append((label,value))
        sent=[]
        def control(node,kind,**fields):
            sent.append((kind,fields['receipt_b64']))
            return {'code':'NOT_READY','ok':False} if len(sent)==1 else {'tx_id_hex':'11'*32,'status':'SUBMITTED_UNKNOWN'}
        journey.control=control
        with patch.object(driver.time,'sleep'):
            result=journey.deliver_receipt({'transaction_hex':'11'*32},'AA==')
        self.assertEqual(result['status'],'SUBMITTED_UNKNOWN')
        self.assertEqual(budgets[0],driver.BUDGETS['control_seconds'])
        self.assertNotIn(driver.BUDGETS['progress_seconds'],budgets)
        self.assertEqual(sent,[('learn_receipt','AA=='),('learn_receipt','AA==')])
        self.assertEqual(queried,['11'*32]*4)
        self.assertEqual(records[0][1]['receipt_sha256'],hashlib.sha256(b'\x00').hexdigest())
        journey.control=lambda *args,**kwargs:(_ for _ in ()).throw(ValueError('CONTROL_FAILED'))
        with self.assertRaisesRegex(ValueError,'CONTROL_FAILED'):
            journey.deliver_receipt({'transaction_hex':'11'*32},'AA==')

    def test_private_assembly_accepts_large_complete_envelope_without_global_widening(self):
        with tempfile.TemporaryDirectory() as temp:
            path=Path(temp)/'assembly.json'
            value={'completion_hex':'ab'*(3*1024*1024)}
            path.write_text(json.dumps(value))
            self.assertEqual(driver.private_read(path),value)
            with self.assertRaises(ValueError):driver.read(path)
            alias=Path(temp)/'alias.json';alias.symlink_to(path)
            with self.assertRaises(ValueError):driver.private_read(alias)

if __name__=='__main__':unittest.main()
