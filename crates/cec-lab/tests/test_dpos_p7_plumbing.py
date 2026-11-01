"""P7 startup selection refusals; no native keys, proofs, or services."""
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
loader = importlib.machinery.SourceFileLoader('p7_plumbing_lab', str(ROOT/'scripts/cec-lab'))
spec = importlib.util.spec_from_loader(loader.name, loader)
lab = importlib.util.module_from_spec(spec)
loader.exec_module(lab)

class P7Plumbing(unittest.TestCase):
    def test_p7_exact_topology_root_and_profile_exclusion(self):
        self.assertTrue(lab._current_local_topology({'validator_count':4,'dpos_p7':{}}))
        for count in (True,1,3,9):
            self.assertFalse(lab._current_local_topology({'validator_count':count,'dpos_p7':{}}))
        for profile in ('dpos_i5','dpos_p3','dpos_p5','dpos_p6'):
            self.assertFalse(lab._current_local_topology({'validator_count':4,'dpos_p7':{},profile:{}}))
            self.assertFalse(lab.matches_guarded_engine_provenance(lab.guarded_engine_provenance(**{profile:True}),dpos_p7=True))
        self.assertTrue(lab.p7_run_path(ROOT/'.local/CEC-DPoS/S05-P7/run-01/native'))
        for profile in ('S05-P3','S05-P5','S05-P6'):
            self.assertFalse(lab.p7_run_path(ROOT/'.local/CEC-DPoS'/profile/'run-01/native'))

    def test_absent_guard_pin_refuses_before_candidate_read(self):
        with patch.object(lab,'DPOS_P7_GUARD_CANDIDATE_SHA256',None):
            with self.assertRaisesRegex(lab.LabError,'REVIEWED_GUARD_PIN_REQUIRED'):
                lab.reviewed_guard_candidate(Path('/does-not-exist'),dpos_p7=True)

    def test_current_compiled_profile_field_is_required(self):
        hashes={name:hashlib.sha256(name.encode()).hexdigest() for name in lab.PROFILE_FILES}
        value={'schema':'cec-lab-profile-identity-v1','profile_name':lab.ACTIVE_PROFILE_NAME,
            'profile_id_hex':'11'*32,'dpos_i5_local_profile_hex':'22'*32,
            'dpos_p3_local_profile_hex':'33'*32,'dpos_p5_local_profile_hex':'44'*32,
            'dpos_p6_local_profile_hex':'55'*32,'dpos_p7_local_profile_hex':'66'*32,
            'artifact_sha256':hashes,'driver_sha256':lab.digest(Path(lab.__file__))}
        lab.validate_profile_identity(value,hashes)
        for invalid in (None,True,'ab'*31,'GG'*32):
            bad=copy.deepcopy(value);bad['dpos_p7_local_profile_hex']=invalid
            with self.assertRaises(lab.LabError):lab.validate_profile_identity(bad,hashes)
        del value['dpos_p7_local_profile_hex']
        with self.assertRaises(lab.LabError):lab.validate_profile_identity(value,hashes)

if __name__=='__main__':unittest.main()
