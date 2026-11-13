"""Service-free S08 selection checks; no native admission or payment claim."""
import importlib.machinery
import importlib.util
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]
os.environ['CEC_LAB_REPOSITORY'] = str(ROOT)
loader = importlib.machinery.SourceFileLoader('swaps_s08_lab', str(ROOT / 'scripts/cec-lab'))
spec = importlib.util.spec_from_loader('swaps_s08_lab', loader)
lab = importlib.util.module_from_spec(spec)
loader.exec_module(lab)
RUN = Path('/media/echo/WD4TB1/privacy_coin/cec_subagents/swaps-s01-source/.local/CEC-SWAPS/S08/r2/native')


class SwapsS08Startup(unittest.TestCase):
    def test_single_exact_root_and_four_member_selection(self):
        self.assertTrue(lab.swaps_s08_run_path(RUN))
        self.assertFalse(lab.swaps_s06_run_path(RUN))
        for run in (RUN.parent / 'other', RUN.parent.parent / 'r1/native',
                    RUN.parent.parent / 'r3/native', RUN.parents[2] / 'S06/r3/native'):
            self.assertFalse(lab.swaps_s08_run_path(run))
        selected = dict(validator_count=4, swaps_s08={})
        self.assertTrue(lab._current_local_topology(selected))
        for count in (1, 3, 5, 9, True):
            self.assertFalse(lab._current_local_topology(dict(selected, validator_count=count)))
        for profile in ('dpos_s06', 'swaps_s04', 'swaps_s05', 'swaps_s06', 'nam_s12'):
            self.assertFalse(lab._current_local_topology(dict(selected, **{profile: {}})))

    def test_unset_pins_refuse_and_distinct_guard_provenance(self):
        with patch.object(lab, 'SWAPS_S08_GUARD_CANDIDATE_SHA256', None), \
             patch.object(lab, 'SWAPS_S08_GUARD_BINARY_SHA256', None):
            with self.assertRaisesRegex(lab.LabError, 'DPOS_I5_REVIEWED_GUARD_PIN_REQUIRED'):
                lab.reviewed_guard_candidate(Path('/missing'), swaps_s08=True)
        with self.assertRaisesRegex(lab.LabError, 'DPOS_REVIEWED_GUARD_CANDIDATE_REQUIRED'):
            lab.reference_guard_candidate(swaps_s08=True)
        with patch.object(lab, 'SWAPS_S08_GUARD_CANDIDATE_SHA256', 'a' * 64), \
             patch.object(lab, 'SWAPS_S08_GUARD_BINARY_SHA256', 'b' * 64):
            selected = lab.guarded_engine_provenance(swaps_s08=True)
            self.assertTrue(lab.matches_guarded_engine_provenance(selected, swaps_s08=True))
            self.assertFalse(lab.matches_guarded_engine_provenance(selected, swaps_s06=True))
            self.assertFalse(lab.matches_guarded_engine_provenance(selected, swaps_s08=True, swaps_s06=True))
            selected['native_storage_observation']['read_only'] = 1
            self.assertFalse(lab.matches_guarded_engine_provenance(selected, swaps_s08=True))

    def test_workers_require_exact_escrow_and_pinned_bytes(self):
        roles = ('provider', 'archive', 'envelope', 'seal', 'contact', 'verifier', 'current_discovery', 'escrow')
        with tempfile.TemporaryDirectory() as temporary:
            workers = {}
            for role in roles:
                path = Path(temporary) / role
                path.write_bytes(role.encode())
                path.chmod(0o500)
                workers[role] = dict(path=str(path), sha256_hex=lab.digest(path),
                                     abi='pndr-s04-escrow-stdio-v1' if role == 'escrow' else role)
            binding = dict(workers=workers)
            lab.validate_owner_worker_files(binding, swaps_s08=True)
            workers['escrow']['abi'] = 'other'
            with self.assertRaisesRegex(lab.LabError, 'SWAPS_S08_ESCROW_WORKER_ABI'):
                lab.validate_owner_worker_files(binding, swaps_s08=True)
            del workers['escrow']
            with self.assertRaisesRegex(lab.LabError, 'DPOS_OWNER_WORKER_ROLES'):
                lab.validate_owner_worker_files(binding, swaps_s08=True)


if __name__ == '__main__':
    unittest.main()
