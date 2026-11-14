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

    def test_ns5_selection_is_one_closed_r19_path_and_clock(self):
        run = object.__new__(lab.Run)
        run.path = RUN
        run._swaps_s08 = True
        run._context = run.runtime_selection = run._s28_node_selection = None
        run._p7_node_selection = run._s04_application_selection = run._nam_supply_controller = None
        selected = RUN.parent / 's08-operational-extension-selection-r19-checked.json'
        # Stop at the DATA loader: path admission must not open a service or
        # accept another suffix/slot before any selection bytes are considered.
        with patch.object(lab, 's28_node_selection_json', side_effect=lab.LabError('SELECTED_DATA_BOUNDARY')) as loader:
            with self.assertRaisesRegex(lab.LabError, 'SELECTED_DATA_BOUNDARY'):
                run.select_s08_operational_extension(selected, 'a' * 64)
            loader.assert_called_once_with(selected, 'a' * 64)
            for name in ('s08-operational-extension-selection-r19.json',
                         's08-operational-extension-selection-r19-ready.json',
                         's08-operational-extension-selection-r20.json'):
                with self.assertRaisesRegex(lab.LabError, 'S08_EXTENSION_SELECTION_PATH'):
                    run.select_s08_operational_extension(RUN.parent / name, 'a' * 64)
            self.assertEqual(loader.call_count, 1)
        run._s08_operational_selection = dict(path=selected, sha256='a' * 64,
            value=dict(permit=dict(path=str(RUN.parent / 's08-operational-extension-tail-permit.json'))))
        with patch.object(lab, 'digest', return_value='a' * 64):
            environment = run.s08_operational_environment()
        self.assertEqual(environment['CEC_SWAPS_S08_OPERATIONAL_EXTENSION_SELECTION'], str(selected))
        self.assertEqual(environment['CEC_SWAPS_S08_OPERATIONAL_EXTENSION_CLOCK'],
            str(RUN.parent / 's08-operational-extension-started-r19.json'))

    def test_ns7_selection_is_one_closed_r21_path_and_clock(self):
        run = object.__new__(lab.Run)
        run.path = RUN
        run._swaps_s08 = True
        run._context = run.runtime_selection = run._s28_node_selection = None
        run._p7_node_selection = run._s04_application_selection = run._nam_supply_controller = None
        selected = RUN.parent / 's08-operational-extension-selection-r21-checked.json'
        with patch.object(lab, 's28_node_selection_json', side_effect=lab.LabError('SELECTED_DATA_BOUNDARY')) as loader:
            with self.assertRaisesRegex(lab.LabError, 'SELECTED_DATA_BOUNDARY'):
                run.select_s08_operational_extension(selected, 'a' * 64)
            loader.assert_called_once_with(selected, 'a' * 64)
            for name in ('s08-operational-extension-selection-r21.json',
                         's08-operational-extension-selection-r21-ready.json',
                         's08-operational-extension-selection-r26-checked.json'):
                with self.assertRaisesRegex(lab.LabError, 'S08_EXTENSION_SELECTION_PATH'):
                    run.select_s08_operational_extension(RUN.parent / name, 'a' * 64)
            self.assertEqual(loader.call_count, 1)
        run._s08_operational_selection = dict(path=selected, sha256='a' * 64,
            value=dict(permit=dict(path=str(RUN.parent / 's08-operational-extension-tail-permit.json'))))
        with patch.object(lab, 'digest', return_value='a' * 64):
            environment = run.s08_operational_environment()
        self.assertEqual(environment['CEC_SWAPS_S08_OPERATIONAL_EXTENSION_SELECTION'], str(selected))
        self.assertEqual(environment['CEC_SWAPS_S08_OPERATIONAL_EXTENSION_CLOCK'],
            str(RUN.parent / 's08-operational-extension-started-r21.json'))

    def test_ns8_selection_is_one_closed_r22_path_and_clock(self):
        run = object.__new__(lab.Run)
        run.path = RUN
        run._swaps_s08 = True
        run._context = run.runtime_selection = run._s28_node_selection = None
        run._p7_node_selection = run._s04_application_selection = run._nam_supply_controller = None
        selected = RUN.parent / 's08-operational-extension-selection-r22-checked.json'
        with patch.object(lab, 's28_node_selection_json', side_effect=lab.LabError('SELECTED_DATA_BOUNDARY')) as loader:
            with self.assertRaisesRegex(lab.LabError, 'SELECTED_DATA_BOUNDARY'):
                run.select_s08_operational_extension(selected, 'a' * 64)
            loader.assert_called_once_with(selected, 'a' * 64)
            for name in ('s08-operational-extension-selection-r22.json',
                         's08-operational-extension-selection-r22-ready.json',
                         's08-operational-extension-selection-r26-checked.json'):
                with self.assertRaisesRegex(lab.LabError, 'S08_EXTENSION_SELECTION_PATH'):
                    run.select_s08_operational_extension(RUN.parent / name, 'a' * 64)
            self.assertEqual(loader.call_count, 1)
        run._s08_operational_selection = dict(path=selected, sha256='a' * 64,
            value=dict(permit=dict(path=str(RUN.parent / 's08-operational-extension-tail-permit.json'))))
        with patch.object(lab, 'digest', return_value='a' * 64):
            environment = run.s08_operational_environment()
        self.assertEqual(environment['CEC_SWAPS_S08_OPERATIONAL_EXTENSION_SELECTION'], str(selected))
        self.assertEqual(environment['CEC_SWAPS_S08_OPERATIONAL_EXTENSION_CLOCK'],
            str(RUN.parent / 's08-operational-extension-started-r22.json'))

    def test_ns8_r1_selection_is_one_closed_r23_path_and_clock(self):
        run = object.__new__(lab.Run)
        run.path = RUN
        run._swaps_s08 = True
        run._context = run.runtime_selection = run._s28_node_selection = None
        run._p7_node_selection = run._s04_application_selection = run._nam_supply_controller = None
        selected = RUN.parent / 's08-operational-extension-selection-r23-checked.json'
        with patch.object(lab, 's28_node_selection_json', side_effect=lab.LabError('SELECTED_DATA_BOUNDARY')) as loader:
            with self.assertRaisesRegex(lab.LabError, 'SELECTED_DATA_BOUNDARY'):
                run.select_s08_operational_extension(selected, 'a' * 64)
            loader.assert_called_once_with(selected, 'a' * 64)
            for name in ('s08-operational-extension-selection-r23.json',
                         's08-operational-extension-selection-r23-ready.json',
                         's08-operational-extension-selection-r26-checked.json'):
                with self.assertRaisesRegex(lab.LabError, 'S08_EXTENSION_SELECTION_PATH'):
                    run.select_s08_operational_extension(RUN.parent / name, 'a' * 64)
            self.assertEqual(loader.call_count, 1)
        run._s08_operational_selection = dict(path=selected, sha256='a' * 64,
            value=dict(permit=dict(path=str(RUN.parent / 's08-operational-extension-tail-permit.json'))))
        with patch.object(lab, 'digest', return_value='a' * 64):
            environment = run.s08_operational_environment()
        self.assertEqual(environment['CEC_SWAPS_S08_OPERATIONAL_EXTENSION_SELECTION'], str(selected))
        self.assertEqual(environment['CEC_SWAPS_S08_OPERATIONAL_EXTENSION_CLOCK'],
            str(RUN.parent / 's08-operational-extension-started-r23.json'))

    def test_obs2_selection_is_one_closed_r24_path_and_clock(self):
        run = object.__new__(lab.Run)
        run.path = RUN
        run._swaps_s08 = True
        run._context = run.runtime_selection = run._s28_node_selection = None
        run._p7_node_selection = run._s04_application_selection = run._nam_supply_controller = None
        selected = RUN.parent / 's08-operational-extension-selection-r24-checked.json'
        with patch.object(lab, 's28_node_selection_json', side_effect=lab.LabError('OBS2_DATA_BOUNDARY')) as loading:
            with self.assertRaisesRegex(lab.LabError, 'OBS2_DATA_BOUNDARY'):
                run.select_s08_operational_extension(selected, 'a' * 64)
            loading.assert_called_once_with(selected, 'a' * 64)
            for name in ('r24', 'r24-ready', 'r26-checked'):
                with self.assertRaisesRegex(lab.LabError, 'S08_EXTENSION_SELECTION_PATH'):
                    run.select_s08_operational_extension(RUN.parent / f's08-operational-extension-selection-{name}.json', 'a' * 64)
            self.assertEqual(loading.call_count, 1)
        run._s08_operational_selection = dict(path=selected, sha256='a' * 64,
            value=dict(permit=dict(path=str(RUN.parent / 's08-operational-extension-tail-permit.json'))))
        with patch.object(lab, 'digest', return_value='a' * 64):
            environment = run.s08_operational_environment()
        self.assertEqual(environment['CEC_SWAPS_S08_OPERATIONAL_EXTENSION_CLOCK'],
                         str(RUN.parent / 's08-operational-extension-started-r24.json'))

    def test_obs3_selection_is_one_closed_r25_path_and_clock(self):
        run = object.__new__(lab.Run)
        run.path = RUN
        run._swaps_s08 = True
        run._context = run.runtime_selection = run._s28_node_selection = None
        run._p7_node_selection = run._s04_application_selection = run._nam_supply_controller = None
        selected = RUN.parent / 's08-operational-extension-selection-r25-checked.json'
        with patch.object(lab, 's28_node_selection_json', side_effect=lab.LabError('OBS3_DATA_BOUNDARY')) as loading:
            with self.assertRaisesRegex(lab.LabError, 'OBS3_DATA_BOUNDARY'):
                run.select_s08_operational_extension(selected, 'a' * 64)
            loading.assert_called_once_with(selected, 'a' * 64)
            for name in ('r25', 'r25-ready', 'r26-checked'):
                with self.assertRaisesRegex(lab.LabError, 'S08_EXTENSION_SELECTION_PATH'):
                    run.select_s08_operational_extension(RUN.parent / f's08-operational-extension-selection-{name}.json', 'a' * 64)
            self.assertEqual(loading.call_count, 1)
        run._s08_operational_selection = dict(path=selected, sha256='a' * 64,
            value=dict(permit=dict(path=str(RUN.parent / 's08-operational-extension-tail-permit.json'))))
        with patch.object(lab, 'digest', return_value='a' * 64):
            environment = run.s08_operational_environment()
        self.assertEqual(environment['CEC_SWAPS_S08_OPERATIONAL_EXTENSION_CLOCK'],
                         str(RUN.parent / 's08-operational-extension-started-r25.json'))

    @unittest.skipUnless(os.environ.get('CEC_SWAPS_S08_OBS2_RETAINED_DATA') == '1',
                         'explicit read-only original DATA check')
    def test_obs2_reuses_owning_controller_with_original_pinned_data(self):
        root = RUN.parent
        selection_path = root / 's08-operational-extension-selection-r24-checked.json'
        selection = lab.read_json(selection_path)
        roles = lab.read_json(Path(selection['roles']['path']), 1048576)
        excluded = ('s08-operational-extension-started-r24.json',
                    's08-original-transfer-successor-started-r24.json',
                    's08-obs2-original-abort-admitted-r24.json',
                    's08-obs2-original-abort-dispatched-r24.used',
                    's08-intake-core-freshness-r24.used', 's08-intake-core-freshness-r24.json')
        self.assertTrue(all(not os.path.lexists(root / name) for name in excluded))
        lab.s08_obs2_selection_authority(root, selection_path, selection, roles)
        crossed = dict(selection, stopped_reconciliation_sha256='00' * 32)
        with self.assertRaisesRegex(lab.LabError, 'S08_OBS2_SELECTED_AUTHORITY_AND_STOPPED_BINDING'):
            lab.s08_obs2_selection_authority(root, selection_path, crossed, roles)
        self.assertTrue(all(not os.path.lexists(root / name) for name in excluded))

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
