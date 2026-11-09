#!/usr/bin/env python3
"""Focused S07 prospective-policy and lossless fixture-money checks."""
import copy
from decimal import Decimal
import importlib.util
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

SCRIPTS = Path(__file__).resolve().parent

def module(name,filename):
    spec = importlib.util.spec_from_file_location(name,SCRIPTS/filename)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value

core = module('s07_test_core','cec-swap-btc-local.py')
journey = module('s07_test_journey','swaps-s07.py')

class S07PolicyTests(unittest.TestCase):
    def selected(self,plan):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)/'plan.json'
            path.write_bytes(journey.base.encoded(plan))
            return journey.policy(path)

    def test_complete_tail_fits_original_parent(self):
        plan = self.selected(journey.default_plan())
        budget = plan['prospective_budget']
        self.assertEqual(sum(budget.values()),plan['controller_seconds'])
        self.assertEqual(budget['cleanup'],480)
        self.assertGreater(plan['controller_seconds'],6755.11+480)
        self.assertEqual((plan['checkpoint_interval_ms'],plan['epoch_blocks']),(12000,5))

    def test_changed_amount_and_renewed_budget_refuse(self):
        for field,value in [('external_atoms','999999'),('external_fee_ceiling','10001'),
                            ('principal_atoms',39),('epoch_blocks',240),('controller_seconds',14401)]:
            with self.subTest(field=field):
                plan = copy.deepcopy(journey.default_plan()); plan[field] = value
                with self.assertRaises(RuntimeError): self.selected(plan)

    def test_integer_satoshis_preserve_extremes_and_subsatoshi_refuses(self):
        for value,expected in [('0.00000001',1),(Decimal('0.01000000'),1000000),
                               ('21000000',2100000000000000)]:
            self.assertEqual(core.sats(value),expected)
        for value in ['0.000000001','21000000.00000001','-0.00000001',0.01]:
            with self.subTest(value=value):
                with self.assertRaises(RuntimeError): core.sats(value)

    def test_wallet_identity_ignores_mutable_derivation_cursors_only(self):
        original = dict(wallet_name='s07-fixture',descriptors=[dict(desc='wpkh(pub)#checksum',active=True,internal=False,next=0)])
        changed = copy.deepcopy(original); changed['descriptors'][0]['next'] = 100
        self.assertEqual(core.descriptor_digest('s07-fixture',original),core.descriptor_digest('s07-fixture',changed))
        changed['descriptors'][0]['desc'] = 'wpkh(other)#checksum'
        self.assertNotEqual(core.descriptor_digest('s07-fixture',original),core.descriptor_digest('s07-fixture',changed))
        self.assertNotEqual(core.descriptor_digest('other-wallet',original),core.descriptor_digest('s07-fixture',original))

class S07OfflineCorrectionTests(unittest.TestCase):
    def scaffold(self,directory):
        root = Path(directory)
        run = root/'native'
        for name in ['logs','native-signing-guards']:
            (run/name).mkdir(parents=True)
        for name in ['requests','results']:
            (root/name).mkdir()
        for device in ('p','q','r','s','reserve'):
            (root/'w'/device).mkdir(parents=True)
            for name in ('setup-secrets','setup.lock'): (root/'w'/device/name).write_bytes(b'unit-only')
        (run/'INIT-FAILED.json').write_bytes(journey.base.encoded(dict(status='FAIL',error_type='LabError',history_retained=True,never_reinitialize_this_run=True)))
        (run/'logs/native-writer-initialization.log').write_text('CEC_LAB_FAILURE: NATIVE_VERIFIER_BINARY_PIN_MISMATCH\n')
        (run/'processes.json').write_bytes(journey.base.encoded(dict(processes=[])))
        manifest = dict(canonical_path=str(run),validators=[dict(operator_id=f'v{n:03}') for n in range(4)])
        states = [dict(height=0,round=0,step=0) for _ in range(4)]
        return root,manifest,states

    def test_original_offline_failure_admitted_and_used_state_refused(self):
        for changed in ('none','writer','signing_guard','signed','wallet_store','controller','seed_missing'):
            with self.subTest(changed=changed), tempfile.TemporaryDirectory() as directory:
                root,manifest,states = self.scaffold(directory)
                if changed == 'writer': (root/'native/validators/v000/cec-data').mkdir(parents=True)
                if changed == 'signing_guard': (root/'native/native-signing-guards/v000.json').write_text('{}')
                if changed == 'signed': states[0]['height'] = 1
                if changed == 'wallet_store': (root/'w/q/store').write_text('used')
                if changed == 'controller': (root/'controller-parent.json').write_text('{}')
                if changed == 'seed_missing': (root/'w/q/setup-secrets').unlink()
                with mock.patch.object(journey,'ROOT',root):
                    if changed == 'none': journey.preparation_state_guard(root,manifest,states)
                    else:
                        with self.assertRaises(RuntimeError): journey.preparation_state_guard(root,manifest,states)

    def test_rebind_changes_only_workers_and_retains_owner_selection(self):
        abis = journey.native.worker_abis()
        binding = dict(owners=[dict(owner='original')],capacity_id_hex='11'*32,
            workers={role:dict(path='/old/'+role,sha256_hex='01'*32,abi=abi) for role,abi in abis.items()})
        roles = {role:dict(path='/new/'+role,sha256_hex='02'*32) for role in abis}
        changed = journey.replace_s07_workers(binding,roles)
        self.assertEqual(changed['owners'],binding['owners'])
        self.assertEqual(changed['capacity_id_hex'],binding['capacity_id_hex'])
        self.assertNotEqual(changed['workers'],binding['workers'])
        binding['workers']['verifier']['abi'] = 'unselected'
        with self.assertRaises(RuntimeError): journey.replace_s07_workers(binding,roles)

    def test_nested_metadata_preservation_is_private_and_cannot_escape(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root/'original-continuity'
            source.write_bytes(b'original-private-history'); source.chmod(0o600)
            original = source.stat()
            correction = root/'preparation-correction'
            destination = correction/'original/native/validators/v000/identity/cec-continuity.bin'
            with mock.patch.object(journey,'ROOT',root):
                journey.preserve_preparation_file(correction,source,destination)
                self.assertEqual(destination.read_bytes(),source.read_bytes())
                self.assertEqual(source.stat().st_ino,original.st_ino)
                self.assertEqual(destination.stat().st_mode & 0o777,0o600)
                current = destination.parent
                while current != root:
                    self.assertEqual(current.stat().st_mode & 0o777,0o700)
                    current = current.parent
                with self.assertRaises(RuntimeError):
                    journey.correction_parent(correction,correction/'original/../../escaped/file')
                (correction/'linked').symlink_to(root,target_is_directory=True)
                with self.assertRaises(RuntimeError):
                    journey.correction_parent(correction,correction/'linked/file')

    def test_frozen_native_guard_observer_and_driver_roles_cannot_change(self):
        old_runtime = dict(roles={r:dict(sha256='01'*32,bytes=1) for r in journey.RUNTIME})
        old_workers = dict(roles={r:dict(sha256='02'*32,bytes=2) for r in journey.WORKERS})
        new_runtime,new_workers = copy.deepcopy(old_runtime),copy.deepcopy(old_workers)
        new_runtime['roles']['generator']['sha256'] = '03'*32
        new_workers['roles']['verifier']['sha256'] = '04'*32
        self.assertEqual(journey.preparation_role_guard(old_runtime,old_workers,new_runtime,new_workers),(['generator'],['verifier']))
        for role in ('engine','engine_guard','helper','driver','artifact_helper'):
            changed = copy.deepcopy(new_runtime); changed['roles'][role]['sha256'] = '05'*32
            with self.subTest(role=role),self.assertRaises(RuntimeError):
                journey.preparation_role_guard(old_runtime,old_workers,changed,new_workers)

    def test_protected_system_agents_do_not_hide_native_processes(self):
        self.assertTrue(journey.unrelated_preparation_process('ssh-agent',b'/usr/bin/ssh-agent\0'))
        self.assertFalse(journey.unrelated_preparation_process('cec-node',b'/usr/bin/ssh-agent\0'))
        self.assertFalse(journey.unrelated_preparation_process('ssh-agent',os.fsencode(str(journey.ROOT/'native/bin/cec-node'))+b'\0'))
        self.assertFalse(journey.unrelated_preparation_process('ssh-agent',b'/usr/bin/ssh-agent\0'+os.fsencode(str(journey.ROOT))))
        self.assertFalse(journey.unrelated_preparation_process('unclassified',b'/unknown\0'))

if __name__ == '__main__': unittest.main()
