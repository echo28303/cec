#!/usr/bin/env python3
"""Finite controller scope and original-deadline regression; no native state."""
import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

SOURCE = Path(__file__).with_name('wallet-w03-s03.py')
spec = importlib.util.spec_from_file_location('wallet_w03_controller_test',SOURCE)
controller = importlib.util.module_from_spec(spec)
spec.loader.exec_module(controller)

class ControllerContract(unittest.TestCase):
    def test_exact_two_roots_and_sockets(self):
        parent=controller.EXPECTED_C/'.local/w03-s03'
        roots=tuple(parent/name for name in ('r1','r2'))
        # Model the authorized checkout without broadening production scope.
        with patch.object(controller,'C',controller.EXPECTED_C),patch.object(controller,'ROOTS',roots):
            for root in roots:
                self.assertLessEqual(controller.preflight(root)['maximum_socket_bytes'],107)
            for root in (parent,parent/'r3',roots[0]/'nested',Path('/tmp/r1')):
                with self.assertRaises(RuntimeError): controller.preflight(root)

    def test_retained_deadline_survives_reopen_and_r2(self):
        with tempfile.TemporaryDirectory() as directory:
            parent=Path(directory)
            first=controller.original_deadline(parent,now=100,boot='original-boot')
            second=controller.original_deadline(parent,now=100+3600*10**9,boot='original-boot')
            self.assertEqual(first,second)
            self.assertEqual(first,100+7200*10**9)
            with self.assertRaises(RuntimeError): controller.original_deadline(parent,now=first,boot='original-boot')
            with self.assertRaises(RuntimeError): controller.original_deadline(parent,now=1000,boot='another-boot')

    def test_journey_constructor_uses_original_parent(self):
        end=100+7200*10**9
        self.assertEqual(controller.s06.controller_deadline(7200,end,now=100),end)
        self.assertEqual(controller.s06.controller_deadline(7200,end,now=100+3600*10**9),end)
        with self.assertRaises(RuntimeError): controller.s06.controller_deadline(7200,end,now=end)

    def test_original_before_snapshot_never_rebaselines(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            (root/'results').mkdir();(root/'requests').mkdir()
            (root/'requests/w03-payment-approval.json').write_text('{}')
            journey=unittest.mock.Mock()
            with self.assertRaises(RuntimeError): controller.original_before_snapshot(journey,root)
            journey.snapshot.assert_not_called()
            for n in (0,1):
                (root/f'results/snapshot-w03-before-{n}.json').write_text('{}')
                (root/f's06-w03-before-owner-{n}-snapshot.json').write_text('{}')
            controller.original_before_snapshot(journey,root)
            journey.snapshot.assert_not_called()

    def test_resume_protect_only_still_runs_authority_and_kit(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            (root/'setup-result.json').write_text('{}')
            journey=unittest.mock.Mock()
            controller.resume_protection(journey,root)
            self.assertEqual(journey.step.call_args_list,[unittest.mock.call('recovery-authority-preflight',1),unittest.mock.call('recovery-save-kit',1)])

    def test_duplicate_endpoint_refuses_before_bind(self):
        with self.assertRaises(RuntimeError): controller.free_endpoints(['127.0.0.1:12345']*21)

    def test_conditional_r2_requires_diagnosis(self):
        with self.assertRaises(RuntimeError): controller.corrected_r2(None)

    def test_owner_correction_keeps_exact_fixture_and_unaffected_source(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)/'r2';(root/'native').mkdir(parents=True)
            (root/'runtime.json').write_text('{}')
            (root/'native/manifest.json').write_text('{}')
            names=['scripts/wallet-w03-s03.py','crates/cec-wallet/src/pndr_owner_runtime.rs',
                   'crates/cec-core/src/pndr_dpos_s06_binding.rs']
            current={name:dict(sha256=controller.sha(controller.C/name)) for name in names}
            original=dict(build_metadata=dict(wallet_w03_s03_driver_sha256='11'*32),
                          current_source_files={**current,names[0]:dict(sha256='11'*32)})
            provenance=dict(scope='W03 S03 same-state owner correction',root=str(root),
                original_runtime_sha256=controller.sha(root/'runtime.json'),
                native_manifest_sha256=controller.sha(root/'native/manifest.json'),
                original_controller_sha256='11'*32,controller_sha256=controller.sha(SOURCE),
                current_source_files=current,diagnosis='selected account directory differs from service root')
            supplement=dict(roles=dict(wallet_test={}),provenance=provenance)
            with patch.object(controller,'ROOTS',(root.parent/'r1',root)):
                controller.check_owner_correction(root,original,supplement)
                provenance['original_runtime_sha256']='22'*32
                with self.assertRaises(RuntimeError): controller.check_owner_correction(root,original,supplement)
                provenance['original_runtime_sha256']=controller.sha(root/'runtime.json')
                original['current_source_files'][names[2]]=dict(sha256='33'*32)
                with self.assertRaises(RuntimeError): controller.check_owner_correction(root,original,supplement)

    def test_initializer_exact_scope(self):
        lab=controller.base.module('w03_scope_test_lab',controller.C/'scripts/cec-lab')
        parent=controller.EXPECTED_C/'.local/w03-s03'
        for name in ('r1','r2'): self.assertTrue(lab.dpos_s06_run_path(parent/name/'native'))
        self.assertFalse(lab.dpos_s06_run_path(parent/'r3/native'))
        self.assertFalse(lab.dpos_s06_run_path(parent/'r1/nested/native'))

if __name__ == '__main__': unittest.main()
