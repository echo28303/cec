"""P9 startup trust boundaries; no native identities or enrollment."""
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
loader = importlib.machinery.SourceFileLoader('p9_plumbing_lab', str(ROOT/'scripts/cec-lab'))
spec = importlib.util.spec_from_loader(loader.name, loader)
lab = importlib.util.module_from_spec(spec)
loader.exec_module(lab)


class P9Plumbing(unittest.TestCase):
    def test_exact_fixed_four_profile_and_fresh_root(self):
        self.assertTrue(lab._current_local_topology({'validator_count':4, 'dpos_p9':{}}))
        for count in (True, 1, 3, 9):
            self.assertFalse(lab._current_local_topology({'validator_count':count, 'dpos_p9':{}}))
        for profile in ('dpos_i5', 'dpos_p3', 'dpos_p5', 'dpos_p6', 'dpos_p7'):
            self.assertFalse(lab._current_local_topology({'validator_count':4, 'dpos_p9':{}, profile:{}}))
        self.assertTrue(lab.p9_run_path(ROOT/'.local/CEC-DPoS/S05-P9/run-01/native'))
        for scope in ('S04-I5/run-r3-01', 'S05-P3/run-01', 'S05-P5/run-01',
                      'S05-P6/run-01', 'S05-P7/run-01', 'S05-P9/run-02'):
            self.assertFalse(lab.p9_run_path(ROOT/'.local/CEC-DPoS'/scope/'native'))

    def test_previous_guard_profiles_cannot_open_p9(self):
        with patch.object(lab, 'DPOS_P9_GUARD_CANDIDATE_SHA256', '77'*32), \
             patch.object(lab, 'DPOS_P9_GUARD_BINARY_SHA256', '88'*32):
            selected = lab.guarded_engine_provenance(dpos_p9=True)
            self.assertTrue(lab.matches_guarded_engine_provenance(selected, dpos_p9=True))
            for profile in ('dpos_i5', 'dpos_p3', 'dpos_p5', 'dpos_p6', 'dpos_p7'):
                previous = lab.guarded_engine_provenance(**{profile:True})
                self.assertFalse(lab.matches_guarded_engine_provenance(previous, dpos_p9=True))
                self.assertFalse(lab.matches_guarded_engine_provenance(selected, **{profile:True}))
                self.assertFalse(lab.matches_guarded_engine_provenance(selected, dpos_p9=True, **{profile:True}))
            self.assertFalse(lab.matches_guarded_engine_provenance(selected))

    def test_missing_guard_authority_refuses_before_candidate_read(self):
        with patch.object(lab, 'DPOS_P9_GUARD_CANDIDATE_SHA256', None):
            with self.assertRaisesRegex(lab.LabError, 'REVIEWED_GUARD_PIN_REQUIRED'):
                lab.reviewed_guard_candidate(Path('/does-not-exist'), dpos_p9=True)
        with self.assertRaisesRegex(lab.LabError, 'DPOS_REVIEWED_GUARD_CANDIDATE_REQUIRED'):
            lab.reference_guard_candidate(dpos_p9=True)

    def test_current_compiled_profile_identity_requires_p9(self):
        hashes = {name:hashlib.sha256(name.encode()).hexdigest() for name in lab.PROFILE_FILES}
        value = {'schema':'cec-lab-profile-identity-v1', 'profile_name':lab.ACTIVE_PROFILE_NAME,
            'profile_id_hex':'11'*32, 'dpos_i5_local_profile_hex':'22'*32,
            'dpos_p3_local_profile_hex':'33'*32, 'dpos_p5_local_profile_hex':'44'*32,
            'dpos_p6_local_profile_hex':'55'*32, 'dpos_p7_local_profile_hex':'66'*32,
            'dpos_p9_local_profile_hex':'77'*32, 'artifact_sha256':hashes,
            'driver_sha256':lab.digest(Path(lab.__file__))}
        lab.validate_profile_identity(value, hashes)
        for invalid in (None, True, 'ab'*31, 'GG'*32):
            bad = copy.deepcopy(value)
            bad['dpos_p9_local_profile_hex'] = invalid
            with self.assertRaises(lab.LabError):
                lab.validate_profile_identity(bad, hashes)
        del value['dpos_p9_local_profile_hex']
        with self.assertRaises(lab.LabError):
            lab.validate_profile_identity(value, hashes)


if __name__ == '__main__':
    unittest.main()
