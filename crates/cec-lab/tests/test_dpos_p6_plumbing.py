"""P6 startup binding refusals; no native identities, proofs, or services."""
import copy
import hashlib
import importlib.machinery
import importlib.util
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]
os.environ['CEC_LAB_REPOSITORY'] = str(ROOT)
loader = importlib.machinery.SourceFileLoader('p6_plumbing_lab', str(ROOT/'scripts/cec-lab'))
spec = importlib.util.spec_from_loader(loader.name, loader)
lab = importlib.util.module_from_spec(spec)
loader.exec_module(lab)


class P6Plumbing(unittest.TestCase):
    def test_p6_exact_topology_and_independent_root(self):
        self.assertTrue(lab._current_local_topology({'validator_count': 4, 'dpos_p6': {}}))
        for count in (True, 1, 3, 9):
            self.assertFalse(lab._current_local_topology({'validator_count': count, 'dpos_p6': {}}))
        for profile in ('dpos_i5', 'dpos_p3', 'dpos_p5'):
            self.assertFalse(lab._current_local_topology({'validator_count': 4, 'dpos_p6': {}, profile: {}}))
            self.assertFalse(lab.matches_guarded_engine_provenance(
                lab.guarded_engine_provenance(**{profile: True}), dpos_p6=True))
        self.assertTrue(lab.p6_run_path(ROOT/'.local/CEC-DPoS/S05-P6/run-01/native'))
        for profile in ('S05-P3', 'S05-P5'):
            self.assertFalse(lab.p6_run_path(ROOT/'.local/CEC-DPoS'/profile/'run-01/native'))

    def test_reviewed_guard_pin_absence_refuses_before_candidate_read(self):
        with patch.object(lab, 'DPOS_P6_GUARD_CANDIDATE_SHA256', None):
            with self.assertRaisesRegex(lab.LabError, 'REVIEWED_GUARD_PIN_REQUIRED'):
                lab.reviewed_guard_candidate(Path('/does-not-exist'), dpos_p6=True)

    def test_compiled_p6_profile_field_is_required(self):
        hashes = {name: hashlib.sha256(name.encode()).hexdigest() for name in lab.PROFILE_FILES}
        value = {'schema': 'cec-lab-profile-identity-v1', 'profile_name': lab.ACTIVE_PROFILE_NAME,
                 'profile_id_hex': '11'*32, 'dpos_i5_local_profile_hex': '22'*32,
                 'dpos_p3_local_profile_hex': '33'*32, 'dpos_p5_local_profile_hex': '44'*32,
                 'dpos_p6_local_profile_hex': '55'*32, 'dpos_p7_local_profile_hex': '66'*32, 'dpos_p9_local_profile_hex': '77'*32, 'dpos_p10_local_profile_hex': '88'*32, 'dpos_p11_local_profile_hex': '99'*32, 'nam_s10_local_profile_hex': 'aa'*32,
            'nam_s12_local_profile_hex':'bb'*32,'nam_s12_service_capacity_hex':'cc'*32, 'artifact_sha256': hashes,
                 'driver_sha256': lab.digest(Path(lab.__file__))}
        lab.validate_profile_identity(value, hashes)
        for invalid in (None, True, 'ab'*31, 'GG'*32):
            bad = copy.deepcopy(value)
            bad['dpos_p6_local_profile_hex'] = invalid
            with self.assertRaises(lab.LabError):
                lab.validate_profile_identity(bad, hashes)
        del value['dpos_p6_local_profile_hex']
        with self.assertRaises(lab.LabError):
            lab.validate_profile_identity(value, hashes)

    def test_all_seven_worker_objects_are_exact_and_immutable(self):
        roles = ('provider', 'archive', 'envelope', 'seal', 'contact', 'verifier', 'current_discovery')
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary).resolve()
            workers = {}
            for role in roles:
                path = directory/role
                path.write_bytes(role.encode())
                workers[role] = {'path': str(path), 'sha256_hex': lab.digest(path), 'abi': role}
            binding = {'workers': workers}
            lab.validate_owner_worker_files(binding)
            bad = copy.deepcopy(binding)
            del bad['workers']['contact']
            with self.assertRaisesRegex(lab.LabError, 'WORKER_ROLES'):
                lab.validate_owner_worker_files(bad)
            (directory/'seal').write_bytes(b'changed')
            with self.assertRaisesRegex(lab.LabError, 'IMMUTABLE_BINDING'):
                lab.validate_owner_worker_files(binding)


if __name__ == '__main__':
    unittest.main()
