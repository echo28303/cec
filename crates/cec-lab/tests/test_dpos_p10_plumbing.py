"""P10 native launcher boundaries; no identities, enrollment or native startup."""
import base64
import copy
import hashlib
import importlib.machinery
import importlib.util
import os
from pathlib import Path
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]
os.environ['CEC_LAB_REPOSITORY'] = str(ROOT)
loader = importlib.machinery.SourceFileLoader('p10_plumbing_lab', str(ROOT/'scripts/cec-lab'))
spec = importlib.util.spec_from_loader(loader.name, loader)
lab = importlib.util.module_from_spec(spec)
loader.exec_module(lab)


def recovered_driver():
    loader = importlib.machinery.SourceFileLoader('p10_recovered_driver_test', str(ROOT/'scripts/dpos-p10.py'))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    driver = importlib.util.module_from_spec(spec)
    loader.exec_module(driver)
    return driver


class P10Plumbing(unittest.TestCase):
    def test_recovered_owner_refuses_existing_realization_intent_without_a_claim(self):
        driver = recovered_driver()
        pending = {'current_protection_verified':True, 'claims':[], 'plans':[{'action':11}],
                   'candidates':[{'action':11}], 'reserve_results':[{'realized_height':None}]}
        driver.require_unrealized_recovered_owner(pending)
        for key in ('plans', 'candidates'):
            existing = copy.deepcopy(pending)
            existing[key].append({'action':12})
            with self.assertRaisesRegex(ValueError,'NO_REALIZATION_INTENT_OR_CLAIM'):
                driver.require_unrealized_recovered_owner(existing)
        existing = copy.deepcopy(pending)
        existing['reserve_results'][0]['realized_height'] = 100
        with self.assertRaises(ValueError):driver.require_unrealized_recovered_owner(existing)
        pending['current_protection_verified'] = False
        with self.assertRaises(ValueError):driver.require_unrealized_recovered_owner(pending)

    def test_fixed_four_root_and_profile_exclusion(self):
        self.assertTrue(lab._current_local_topology({'validator_count':4, 'dpos_p10':{}}))
        for count in (True, 1, 3, 9):
            self.assertFalse(lab._current_local_topology({'validator_count':count, 'dpos_p10':{}}))
        for previous in ('dpos_i5','dpos_p3','dpos_p5','dpos_p6','dpos_p7','dpos_p9'):
            self.assertFalse(lab._current_local_topology({'validator_count':4, 'dpos_p10':{}, previous:{}}))
        self.assertTrue(lab.p10_run_path(ROOT/'.local/CEC-DPoS/S05-P10/run-04/native'))
        for scope in ('S04-I5/run-r3-01','S05-P9/run-01','S05-P10/run-01','S05-P10/run-02','S05-P10/run-03','S05-P10/run-05'):
            self.assertFalse(lab.p10_run_path(ROOT/'.local/CEC-DPoS'/scope/'native'))

    def test_original_native_power_requires_complete_key_and_pool_mapping(self):
        keys=[bytes([i])*32 for i in range(1,5)]
        amounts=[4_000_000,3_000_000,2_000_000,1_000_000]
        genesis={'validators':[{'pub_key':{'value':base64.b64encode(key).decode()}, 'power':'10'} for key in keys]}
        generated={'native_genesis_powers':[{'consensus_hex':key.hex(), 'power':str(amount)} for key,amount in zip(keys,amounts)],
            'native_genesis_pools':[{'consensus_hex':key.hex(), 'initial_power':amount} for key,amount in zip(keys,amounts)]}
        generated['native_genesis_powers'].reverse()
        lab.bind_dpos_native_initial_powers(genesis, generated, {'dpos_p10':{}})
        self.assertEqual([row['power'] for row in genesis['validators']],list(map(str,amounts)))
        before=copy.deepcopy(genesis)
        generated['native_genesis_pools'][0]['initial_power']+=1
        with self.assertRaises(lab.LabError):
            lab.bind_dpos_native_initial_powers(genesis, generated, {'dpos_p10':{}})
        self.assertEqual(genesis,before)

    def test_guard_pins_do_not_inherit_an_earlier_profile(self):
        with patch.object(lab,'DPOS_P10_GUARD_CANDIDATE_SHA256','aa'*32), \
             patch.object(lab,'DPOS_P10_GUARD_BINARY_SHA256','bb'*32):
            p10=lab.guarded_engine_provenance(dpos_p10=True)
            self.assertTrue(lab.matches_guarded_engine_provenance(p10,dpos_p10=True))
            for earlier in ('dpos_i5','dpos_p3','dpos_p5','dpos_p6','dpos_p7','dpos_p9'):
                previous=lab.guarded_engine_provenance(**{earlier:True})
                self.assertFalse(lab.matches_guarded_engine_provenance(previous,dpos_p10=True))
                self.assertFalse(lab.matches_guarded_engine_provenance(p10,**{earlier:True}))
                self.assertFalse(lab.matches_guarded_engine_provenance(p10,dpos_p10=True,**{earlier:True}))
        with patch.object(lab,'DPOS_P10_GUARD_CANDIDATE_SHA256',None),patch.object(lab,'read_json') as read:
            with self.assertRaisesRegex(lab.LabError,'REVIEWED_GUARD_PIN_REQUIRED'):
                lab.reviewed_guard_candidate(Path('/does-not-exist'),dpos_p10=True)
            read.assert_not_called()
        with self.assertRaisesRegex(lab.LabError,'DPOS_REVIEWED_GUARD_CANDIDATE_REQUIRED'):
            lab.reference_guard_candidate(dpos_p10=True)

    def test_compiled_identity_requires_p10_and_exact_driver(self):
        hashes={name:hashlib.sha256(name.encode()).hexdigest() for name in lab.PROFILE_FILES}
        identity={'schema':'cec-lab-profile-identity-v1','profile_name':lab.ACTIVE_PROFILE_NAME,'nam_s10_local_profile_hex':'aa'*32,
            'nam_s12_local_profile_hex':'bb'*32,'nam_s12_service_capacity_hex':'cc'*32,
            'profile_id_hex':'11'*32,'artifact_sha256':hashes,'driver_sha256':lab.digest(Path(lab.__file__)),
            **{f'dpos_{name}_local_profile_hex':f'{i:02x}'*32 for i,name in enumerate(('i5','p3','p5','p6','p7','p9','p10','p11'),2)}}
        lab.validate_profile_identity(identity,hashes)
        for invalid in (None,True,'ab'*31,'GG'*32):
            bad=copy.deepcopy(identity);bad['dpos_p10_local_profile_hex']=invalid
            with self.assertRaises(lab.LabError):lab.validate_profile_identity(bad,hashes)
        bad=copy.deepcopy(identity);del bad['dpos_p10_local_profile_hex']
        with self.assertRaises(lab.LabError):lab.validate_profile_identity(bad,hashes)
        bad=copy.deepcopy(identity);bad['driver_sha256']='00'*32
        with self.assertRaises(lab.LabError):lab.validate_profile_identity(bad,hashes)

    def test_generated_p10_context_cannot_use_old_schema_or_binding(self):
        # Check the real generated-profile validator using public synthetic bytes;
        # this establishes launcher context handling, not crypto or native history.
        plan={'dpos_p10':{'local_profile_hex':'aa'*32},'pndr_local_authorization':True}
        hashes={name:hashlib.sha256(name.encode()).hexdigest() for name in lab.PROFILE_FILES}
        identity={'artifact_sha256':hashes,'profile_id_hex':'11'*32,'dpos_p10_local_profile_hex':'aa'*32}
        generated={'dpos_p10':True,'pndr_local_authorization':True,'profile_id_hex':'11'*32,
            'genesis_artifact_hex':'22'*32,'resource_policy_id_hex':'33'*32,'descriptor_id_hex':'44'*32}
        descriptor={'schema_version':'cec-network-dpos-s05-p10-local-v1','staking':plan['dpos_p10'],
            'profile_id':'11'*32,'genesis_artifact':'22'*32}
        state={'schema_version':'cec-engine-app-state-nam-v1','network_descriptor_hex':b'descriptor'.hex(),
            'nam_genesis_hex':b'genesis'.hex()}
        trust={'proof':'11'*32,'genesis_artifact':'22'*32,'policy':'33'*32,'descriptor':'44'*32}
        values={'generated-public.json':generated,'network-descriptor.json':descriptor,'app-state.json':state,
            'initialization-trust.json':trust,'normalized-plan.json':plan}
        def read(path,*args):return values[path.name]
        def profile(path):return b'descriptor' if path.name=='network-descriptor.json' else b'genesis'
        with patch.object(lab,'read_json',side_effect=read),patch.object(lab,'profile_file',side_effect=profile), \
             patch.object(lab,'profile_artifact_hashes',return_value=hashes):
            lab.require_generated_profile(Path('/public-component'),identity)
            descriptor['schema_version']='cec-network-dpos-s05-p9-local-v1'
            with self.assertRaises(lab.LabError):lab.require_generated_profile(Path('/public-component'),identity)
            descriptor['schema_version']='cec-network-dpos-s05-p10-local-v1'
            descriptor['staking']={'local_profile_hex':'bb'*32}
            with self.assertRaises(lab.LabError):lab.require_generated_profile(Path('/public-component'),identity)
            descriptor['staking']=plan['dpos_p10'];plan['dpos_p9']={}
            with self.assertRaises(lab.LabError):lab.require_generated_profile(Path('/public-component'),identity)


if __name__=='__main__':unittest.main()
