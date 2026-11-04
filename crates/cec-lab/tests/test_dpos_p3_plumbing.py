"""Public canonical-byte parser/mapping checks; no keys, genesis proofs or services."""
import copy
import hashlib
import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[3]
os.environ['CEC_LAB_REPOSITORY'] = str(ROOT)
loader = importlib.machinery.SourceFileLoader('cec_lab_p3_test', str(ROOT / 'scripts/cec-lab'))
spec = importlib.util.spec_from_loader(loader.name, loader)
lab = importlib.util.module_from_spec(spec)
loader.exec_module(lab)


class P3Plumbing(unittest.TestCase):
    def test_canonical_profile_bytes_require_distinct_p3_field(self):
        hashes = {name: hashlib.sha256(name.encode()).hexdigest() for name in lab.PROFILE_FILES}
        identity = {'schema': 'cec-lab-profile-identity-v1', 'profile_name': lab.ACTIVE_PROFILE_NAME,
                    'profile_id_hex': '11'*32, 'dpos_i5_local_profile_hex': '22'*32,
                    'dpos_p3_local_profile_hex': '33'*32, 'dpos_p5_local_profile_hex': '44'*32, 'dpos_p6_local_profile_hex': '55'*32, 'dpos_p7_local_profile_hex': '66'*32, 'dpos_p9_local_profile_hex': '77'*32, 'dpos_p10_local_profile_hex': '88'*32, 'dpos_p11_local_profile_hex': '99'*32, 'nam_s10_local_profile_hex': 'aa'*32,
            'nam_s12_local_profile_hex':'bb'*32,'nam_s12_service_capacity_hex':'cc'*32, 'artifact_sha256': hashes,
                    'driver_sha256': lab.digest(Path(lab.__file__))}
        raw = json.dumps(identity, sort_keys=True, separators=(',', ':')).encode()
        lab.validate_profile_identity(json.loads(raw), hashes)
        bad = json.loads(raw)
        del bad['dpos_p3_local_profile_hex']
        with self.assertRaises(lab.LabError):
            lab.validate_profile_identity(bad, hashes)
        bad = json.loads(raw)
        bad['dpos_p3_local_profile_hex'] = 3
        with self.assertRaises(lab.LabError):
            lab.validate_profile_identity(bad, hashes)

    def test_exact_fixed_membership_and_disjoint_root(self):
        self.assertTrue(lab._current_local_topology({'validator_count': 4, 'dpos_p3': {}}))
        for count in (True, 1, 3, 9):
            self.assertFalse(lab._current_local_topology({'validator_count': count, 'dpos_p3': {}}))
        self.assertFalse(lab._current_local_topology({'validator_count': 4, 'dpos_p3': {}, 'dpos_i5': {}}))
        self.assertTrue(lab.p3_run_path(ROOT / '.local/CEC-DPoS/S05-P3/run-01/native'))
        self.assertFalse(lab.p3_run_path(ROOT / '.local/CEC-DPoS/S04-I5/run-r3-01/native'))

    def test_permuted_pool_bytes_map_by_complete_consensus_key(self):
        nodes = [{'comet_public_key_hex': f'{i:064x}'} for i in range(1, 5)]
        pools = [{'consensus_hex': f'{i:064x}', 'pool_id_hex': f'{i+10:064x}',
                  'operator_public_key_hex': f'{i+20:064x}', 'initial_power': i*400_000_000_000}
                 for i in reversed(range(1, 5))]
        # Exercise the real output JSON types/bytes, not Python-only tuples.
        pools = json.loads(json.dumps(pools, sort_keys=True, separators=(',', ':')).encode())
        lab.bind_p3_pool_authorization(nodes, pools)
        for index, node in enumerate(nodes, 1):
            self.assertEqual(node['pool_id_hex'], f'{index+10:064x}')
            self.assertEqual(node['initial_power'], index*400_000_000_000)
        for bad in (pools[:-1], [pools[0], pools[0], *pools[2:]]):
            with self.assertRaises(lab.LabError):
                lab.bind_p3_pool_authorization(copy.deepcopy(nodes), bad)
        for value in (0, True, -1, 2**63):
            bad = copy.deepcopy(pools)
            bad[2]['initial_power'] = value
            with self.assertRaises(lab.LabError):
                lab.bind_p3_pool_authorization(copy.deepcopy(nodes), bad)

    def test_p3_cannot_reuse_i5_or_ordinary_guard_provenance(self):
        self.assertFalse(lab.matches_guarded_engine_provenance(lab.guarded_engine_provenance(), dpos_p3=True))
        self.assertFalse(lab.matches_guarded_engine_provenance(lab.guarded_engine_provenance(True), dpos_p3=True))
        self.assertFalse(lab.matches_guarded_engine_provenance(lab.guarded_engine_provenance(True, True), True, True))


if __name__ == '__main__':
    unittest.main()
