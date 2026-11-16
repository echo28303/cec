"""Standing authority fixtures only: no services, keys, admission of retained R3."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

spec=importlib.util.spec_from_file_location('s18_authority_tested',Path(__file__).with_name('swaps_s18_authority.py'))
authority=importlib.util.module_from_spec(spec);spec.loader.exec_module(authority)


class StandingAuthority(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix='cec-s18-authority-');self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)/'r3';self.root.mkdir(mode=0o700)
        (self.root/'native').mkdir(mode=0o700);(self.root.parent/'authority').mkdir(mode=0o700)
        self.root_patch=patch.object(authority,'R3_ROOT',self.root);self.root_patch.start();self.addCleanup(self.root_patch.stop)
        self.now=10**9
        timer=patch.object(authority.time,'monotonic_ns',side_effect=lambda:self.now);timer.start();self.addCleanup(timer.stop)
        self.pin_patch=patch.object(authority,'AUTHORITY_SHA256',authority.AUTHORITY_SHA256);self.pin_patch.start();self.addCleanup(self.pin_patch.stop)
        names=('artifact-bindings.json','native/engine-genesis.json','native/manifest.json','native/pndr-local-authorization.json',
               'offline-validation.json','reviewed-plan.json')
        for n in names:self.put(self.root/n,dict(public_metadata=n))
        self.put(self.root/'runtime.json',dict(schema='cec-swaps-s18-runtime-v1',native_directory=str(self.root/'native'),
            runtime_build='11'*32,worker_build='22'*32))
        keys=('compatible_prelaunch_controller_and_sdk_selection','do_not_renew_already_admitted_signed_terms',
            'fresh_r3_uses_retained_prepared_identity_and_genesis','fresh_terms_after_prerequisites',
            'full_tail_forecast_before_funding_and_disclosure','manual_first_protective_claim','no_monitor_enrollment',
            'no_public_activation_real_funds_or_paid_services','preserve_all_r1_r2_state_and_failures',
            'preserve_original_operation_on_uncertainty','preserve_protocol_accounting_privacy_and_signing_guards',
            'same_local_btc_cec_goal_only')
        self.grant=dict(schema='cec-swaps-s18-standing-operational-authorization-v1',goal='CEC-SWAPS-S18-P2-v0.1.0',
            current_root=str(self.root),root_parent=str(self.root.parent),preserved_roots=[str(self.root.parent/'r1'),str(self.root.parent/'r2')],
            attempt_limit=None,fresh_journey_limit=None,reset_limit=None,next_combined_invocation=21,fresh_instance_ordinal=2,
            initial_additional_reset_ordinal=2,window_seconds=28800,cleanup_reserve_seconds=1800,constraints={k:True for k in keys},
            economics=dict(bitcoin_action_fee_satoshis=1000,external_principal_satoshis=1000000,native_action_fee_atoms=1,
                native_principal_atoms=40,signed_external_action_fee_ceiling=10000),
            prepared=dict(runtime_build='11'*32,worker_build='22'*32,files_sha256={n:self.sha(self.root/n) for n in names}))
        self.grant_path=self.root.parent/'authority/standing-0001.json';self.pin()
        f=self.grant['prepared']['files_sha256']
        self.selection=dict(schema='cec-swaps-s18-r3-prelaunch-selection-v1',root=str(self.root),authority_sha256=authority.AUTHORITY_SHA256,
            original=dict(runtime_build='11'*32,worker_build='22'*32,manifest_sha256=f['native/manifest.json'],
                engine_genesis_sha256=f['native/engine-genesis.json'],permit_sha256=f['native/pndr-local-authorization.json'],
                artifact_bindings_sha256=f['artifact-bindings.json'],runtime_sha256=self.sha(self.root/'runtime.json')),
            controller_build='33'*32,wallet_test_build='44'*32,corrected_source={},selected_monotonic_ns=self.now)
        self.selection_path=self.root/'prelaunch-selection-0001.json';self.put(self.selection_path,self.selection)
        env=patch.dict(os.environ,{'CEC_SWAPS_S18_PRELAUNCH_SELECTION':str(self.selection_path),
            'CEC_SWAPS_S18_PRELAUNCH_SELECTION_SHA256':self.sha(self.selection_path)})
        env.start();self.addCleanup(env.stop)

    @staticmethod
    def put(path,value):
        path.write_bytes(json.dumps(value,sort_keys=True,separators=(',',':')).encode());path.chmod(0o600)

    @staticmethod
    def sha(path):return hashlib.sha256(path.read_bytes()).hexdigest()

    def pin(self):
        self.put(self.grant_path,self.grant);authority.AUTHORITY_SHA256=self.sha(self.grant_path)

    def admit_parent(self):
        fresh=authority.fresh_attempt_binding(self.root,activate=True)
        parent={k:fresh[k] for k in ('boot_id','started_monotonic_ns','started_unix_seconds','work_deadline_monotonic_ns',
                                    'deadline_monotonic_ns','budget_seconds','cleanup_reserve_seconds')}
        parent.update(schema='cec-swaps-s18-parent-v1',root=str(self.root),fresh_instance_authorization_sha256=authority.AUTHORITY_SHA256,
            prelaunch_selection=dict(path=str(self.selection_path),sha256=self.sha(self.selection_path)),
            prelaunch_selection_sha256=self.sha(self.selection_path),fresh_attempt_authority=fresh,attempt_admitted_monotonic_ns=self.now)
        self.put(self.root/'controller-parent.json',parent)
        return parent

    def test_read_only_validation_does_not_start_window_and_admission_never_restarts_it(self):
        context=authority.validate(self.root);self.assertIsNone(context['grant']['attempt_limit'])
        self.assertIsNone(authority.fresh_attempt_binding(self.root))
        self.assertFalse((self.root/'operational-windows').exists());self.assertFalse((self.root/'live-uses').exists())
        self.admit_parent();window=self.root/'operational-windows/window-0001.json';raw=window.read_bytes()
        checked=authority.validate(self.root,require_parent=True)
        self.assertEqual(checked['last_use']['ordinal'],21)
        self.assertEqual(checked['window']['deadline_monotonic_ns']-checked['window']['started_monotonic_ns'],28800*10**9)
        with self.assertRaisesRegex(RuntimeError,'ORIGINAL_PARENT_EXISTS'):authority.fresh_attempt_binding(self.root,activate=True)
        self.assertEqual(window.read_bytes(),raw)
        self.assertFalse((self.root.parent/'fresh-attempts').exists())

    def test_changed_grant_symlink_or_public_mode_refuses(self):
        raw=self.grant_path.read_bytes();self.grant_path.write_bytes(raw+b' ')
        with self.assertRaisesRegex(RuntimeError,'HASH_PIN'):authority.validate(self.root)
        self.grant_path.write_bytes(raw);self.grant_path.chmod(0o644)
        with self.assertRaisesRegex(RuntimeError,'PRIVATE_FILE'):authority.validate(self.root)
        self.grant_path.chmod(0o600);target=self.grant_path.with_name('retained-grant');self.grant_path.rename(target);self.grant_path.symlink_to(target)
        with self.assertRaisesRegex(RuntimeError,'CANONICAL_FILE'):authority.validate(self.root)

    def test_wrong_root_or_old_authority_cannot_be_used(self):
        with self.assertRaisesRegex(RuntimeError,'EXACT_R3_ONLY'):authority.validate(self.root.parent/'r2')
        self.admit_parent();p=self.root/'controller-parent.json';parent=json.loads(p.read_bytes())
        parent['fresh_instance_authorization_sha256']='bf2a5b5d18f1090e583d340374e23b1581c69748458a5eaf26c939e8fbb23fab';self.put(p,parent)
        with self.assertRaisesRegex(RuntimeError,'ADMITTED_PARENT'):authority.validate(self.root,True)

    def test_scope_economics_and_original_prepared_bytes_are_required(self):
        self.grant['attempt_limit']=40;self.pin()
        with self.assertRaisesRegex(RuntimeError,'STANDING_SCOPE'):authority.validate(self.root)
        self.grant['attempt_limit']=None;self.pin()
        (self.root/'native/engine-genesis.json').write_bytes(b'replaced genesis')
        with self.assertRaisesRegex(RuntimeError,'PREPARED_CONTEXT'):authority.validate(self.root)

    def test_selection_alias_and_changed_original_context_refuse(self):
        with self.assertRaisesRegex(RuntimeError,'PRELAUNCH_EXACT_PATH'):
            authority.validate_prelaunch(self.root,self.root/'prelaunch-selection.json',self.sha(self.selection_path))
        self.selection['original']['runtime_build']='55'*32;self.put(self.selection_path,self.selection)
        with self.assertRaisesRegex(RuntimeError,'PRELAUNCH_CONTEXT'):
            authority.validate_prelaunch(self.root,self.selection_path,self.sha(self.selection_path))

    def test_parent_deadline_and_controller_join_required_before_service(self):
        self.admit_parent();f=self.grant['prepared']['files_sha256']
        expected=dict(manifest_sha256=f['native/manifest.json'],engine_genesis_sha256=f['native/engine-genesis.json'],
            permit_sha256=f['native/pndr-local-authorization.json'],controller_build_id='33'*32)
        authority.validate_start(self.root,**expected)
        with self.assertRaisesRegex(RuntimeError,'START_CONTEXT'):
            authority.validate_start(self.root,**dict(expected,controller_build_id='66'*32))
        self.now+=27000*10**9
        with self.assertRaisesRegex(RuntimeError,'ADMITTED_PARENT'):authority.validate_start(self.root,**expected)

    def test_cleanup_after_work_and_total_deadlines_keeps_all_original_joins(self):
        self.admit_parent()
        paths=[self.root/n for n in ('controller-parent.json','operational-windows/window-0001.json','live-uses/use-0021.json')]
        original={p:p.read_bytes() for p in paths}
        self.now+=27000*10**9
        with self.assertRaisesRegex(RuntimeError,'ADMITTED_PARENT'):authority.validate(self.root,True)
        context=authority.validate_cleanup(self.root)
        self.assertEqual(context['window']['deadline_monotonic_ns'],10**9+28800*10**9)
        self.now+=2000*10**9
        authority.validate_cleanup(self.root)
        self.assertEqual({p:p.read_bytes() for p in paths},original)
        use=paths[-1];row=json.loads(use.read_bytes());row['window_sha256']='00'*32;self.put(use,row)
        with self.assertRaisesRegex(RuntimeError,'ADMITTED_PARENT'):authority.validate_cleanup(self.root)


if __name__=='__main__':unittest.main()
