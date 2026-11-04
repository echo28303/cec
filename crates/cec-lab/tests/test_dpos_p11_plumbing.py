"""P11 orchestration and profile refusals; no native startup or cryptography."""
import base64
import copy
import hashlib
import importlib.machinery
import importlib.util
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]
os.environ['CEC_LAB_REPOSITORY'] = str(ROOT)


def load(name, path):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    value = importlib.util.module_from_spec(spec)
    loader.exec_module(value)
    return value


lab = load('p11_plumbing_lab', ROOT / 'scripts/cec-lab')
driver = load('p11_plumbing_driver', ROOT / 'scripts/dpos-p11.py')


def confirmed_owner():
    claim = dict(claim='11'*32, opening_sha256='22'*32, owner_nullifier_sha256='33'*32,
                 owner='44'*32, pool='55'*32, units=17, origin_height=1, source='66'*32,
                 predecessor=0, through_height=9, inclusion_height=20, unspent=True)
    return dict(current_protection_verified=True, claims=[dict(claim=claim['claim'])],
                plans=[dict(action=1)], candidates=[dict(action=1)], reserve_results=[],
                share_recovery_audit=dict(claims=[claim], pools=[dict(pool=claim['pool'],
                    cursor=9, claimed_units=17, minted_units=29)]))


class P11Plumbing(unittest.TestCase):
    def test_recovered_c1_requires_exact_opening_and_consumed_cursor(self):
        state = confirmed_owner()
        audit = driver.materialized_audit(state, 1)
        oracle = dict(claims=copy.deepcopy(audit['claims']), consumed_pools=driver.consumed_pools(audit))
        driver.require_recovered_c1(state, oracle)
        state['share_recovery_audit']['pools'][0]['minted_units'] += 1
        driver.require_recovered_c1(state, oracle)  # Ordinary later reward growth is allowed.
        for field, changed in [('opening_sha256','aa'*32), ('owner_nullifier_sha256','bb'*32),
                               ('owner','cc'*32), ('pool','dd'*32), ('units',18),
                               ('source','ee'*32), ('predecessor',1), ('inclusion_height',21)]:
            bad = copy.deepcopy(state)
            bad['share_recovery_audit']['claims'][0][field] = changed
            with self.assertRaisesRegex(ValueError, 'EXACT_RECOVERED_C1'):
                driver.require_recovered_c1(bad, oracle)
        for field in ('cursor', 'claimed_units'):
            bad = copy.deepcopy(state)
            bad['share_recovery_audit']['pools'][0][field] = 0
            with self.assertRaisesRegex(ValueError, 'EXACT_RECOVERED_C1'):
                driver.require_recovered_c1(bad, oracle)

    def test_empty_public_or_unresolved_state_cannot_stand_in_for_private_c1(self):
        state = confirmed_owner()
        for key in ('plans', 'candidates', 'claims'):
            bad = copy.deepcopy(state)
            bad[key] = []
            with self.assertRaises(ValueError):driver.materialized_audit(bad, 1)
        for key in ('plans', 'candidates'):
            bad = copy.deepcopy(state)
            bad[key][0]['action'] = 11
            with self.assertRaises(ValueError):driver.materialized_audit(bad, 1)
        for mutation in ('unspent', 'audit', 'protection', 'reserve'):
            bad = copy.deepcopy(state)
            if mutation == 'unspent':bad['share_recovery_audit']['claims'][0]['unspent'] = False
            if mutation == 'audit':bad['share_recovery_audit'] = None
            if mutation == 'protection':bad['current_protection_verified'] = False
            if mutation == 'reserve':bad['reserve_results'] = [{}]
            with self.assertRaises(ValueError):driver.materialized_audit(bad, 1)

    def test_shared_p10_transport_keeps_its_old_shape_and_p11_hides_all_history(self):
        p10 = object.__new__(driver.recovery.Journey)
        p10.check_pre_loss_state(dict(claims=[], candidates=[dict(action=11)]))
        with self.assertRaises(ValueError):p10.check_pre_loss_state(confirmed_owner())
        journey = object.__new__(driver.Journey)
        journey.check_pre_loss_state(confirmed_owner())
        journey.roles = {role:dict(path=str(driver.ROOT/'native/bin'/role)) for role in ('wallet','helper')}
        argv = journey.sandbox(['/usr/bin/true'])
        self.assertIn(str(ROOT/'.local/CEC-DPoS'), argv)
        for private in ('evidence-only-c1.json', 'original-kit-digests.json', 'history',
                        'handover-history', 'observer-history', 'observer-handover-history', 'w'):
            self.assertNotIn(str(driver.ROOT/private), argv)
        self.assertIn(str(driver.ROOT/'saved-recovery/operator-original-kit'), argv)
        self.assertIn(str(driver.ROOT/'restored'), argv)
        self.assertNotEqual(p10.isolation_root(), journey.isolation_root())

    def test_restore_request_has_no_controller_selectors_and_uses_p11_command(self):
        with tempfile.TemporaryDirectory(prefix='p11-transport-test-') as tmp:
            journey = object.__new__(driver.Journey)
            journey.root = Path(tmp)
            journey.roles = {'wallet':dict(path='/public/immutable-wallet')}
            journey.lost, journey.serial = True, 0
            journey.sandbox = lambda argv, **kwargs: argv
            seen = []
            def call(stage, argv, seconds):
                seen.append((stage, argv, seconds))
                self.assertEqual(driver.read(argv[-2]), {})
                driver.save(argv[-1], {'restored':True})
            journey.call = call
            self.assertEqual(journey.phase('restore'), {'restored':True})
            self.assertEqual(seen[0][1][1], 'dpos-p11-journey')
            with self.assertRaisesRegex(ValueError,'NO_RECOVERY_SELECTOR'):
                journey.phase('restore', command={'claim':'forbidden'})
            with self.assertRaisesRegex(ValueError,'NO_RECOVERY_SELECTOR'):
                journey.phase('restore', height=7)

    def test_measured_preflight_cannot_skip_changed_frozen_boundaries(self):
        keys = ('source_revision','artifact_build','worker_build','controller_sha256',
                'shared_journey_sha256','recovery_transport_sha256','normalized_template_sha256')
        before = {key:'11'*32 for key in keys}
        checks = {gate:'PASS' for gate in driver.PREPARATION_GATES}
        checks['observed_seconds'] = {key:1 for key in driver.STAGE_SECONDS if key!='correction_margin'}
        review = dict(before, focused_checks='PASS', independent_review='PASS', preparation_checks=checks)
        driver.verify_review(before, review)
        for gate in driver.PREPARATION_GATES:
            bad = copy.deepcopy(review);bad['preparation_checks'][gate] = 'NOT_RUN'
            with self.assertRaisesRegex(ValueError,'FROZEN_CHANGED_BOUNDARIES'):
                driver.verify_review(before, bad)
        bad = copy.deepcopy(review);bad['preparation_checks']['observed_seconds']['recovery'] = 2701
        with self.assertRaisesRegex(ValueError,'MEASURED_PREPARATION'):
            driver.verify_review(before, bad)

    def test_exact_current_claim_values_and_outstanding_use_authenticated_cutoffs(self):
        pool = '55'*32
        def summary(height, minted, claimed):
            return dict(height=height, state_hash_hex=f'{height:064x}', staking=dict(pools=[dict(
                pool_id_hex=pool, commission_units=minted, commission_materialized_units=claimed,
                backing_quanta=str(9*4096), supply_units='4')]))
        final = summary(30, 7, 5)
        cutoffs = [summary(9, 2, 0), summary(22, 5, 2)]
        operations = dict(C1=dict(candidate=dict(units=2, output_commitment='11'*32,
                                                selection=dict(through_height=9))),
                          C2=dict(candidate=dict(units=3, output_commitment='22'*32,
                                                selection=dict(through_height=22))))
        result = driver.claim_accounting(final, cutoffs, operations, pool)
        self.assertEqual(result['claims']['C1']['current_asset_value_atoms'],
                         dict(numerator='9',denominator='2'))
        self.assertEqual(result['claims']['C2']['current_asset_value_atoms'],
                         dict(numerator='27',denominator='4'))
        self.assertEqual((result['claimed_units'],result['outstanding_units']), (5,2))
        self.assertEqual(result['authenticated_state_hash'], final['state_hash_hex'])
        self.assertEqual([row['state_hash'] for row in result['cutoff_minted_units']],
                         [row['state_hash_hex'] for row in cutoffs])
        bad = copy.deepcopy(cutoffs);bad[1]['staking']['pools'][0]['commission_units'] += 1
        with self.assertRaisesRegex(ValueError,'EXACT_M_H2_MINUS_M_H1'):
            driver.claim_accounting(final,bad,operations,pool)
        bad = copy.deepcopy(final);bad['staking']['pools'][0]['commission_materialized_units'] = 4
        with self.assertRaisesRegex(ValueError,'CLAIMED_AND_OUTSTANDING'):
            driver.claim_accounting(bad,cutoffs,operations,pool)

    def test_native_audit_uses_exact_latest_reopen_config_and_immutable_test_pin(self):
        with tempfile.TemporaryDirectory(prefix='p11-native-audit-config-') as temporary:
            root = Path(temporary)
            (root/'restore-control').mkdir()
            restored = root/'restored/operator'
            restored.mkdir(parents=True)
            reopened = {'state_hash':'new-state'}
            config = restored/'owner-open-22-publichash.json'
            driver.save(config,dict(owner_root=str(restored),open_mode='published',history_target=22))
            driver.save(root/'restore-control/1-restored-reopen-output.json',{'state_hash':'old-state'})
            driver.save(root/'restore-control/2-restored-reopen-input.json',dict(height=22,command=None))
            driver.save(root/'restore-control/2-restored-reopen-output.json',reopened)
            self.assertEqual(driver.restored_reopen_config(root,reopened),config)
            with self.assertRaisesRegex(ValueError,'EXACT_POST_C2_REOPEN_OBSERVATION'):
                driver.restored_reopen_config(root,{'state_hash':'old-state'})
            binary = root/'frozen-libtest';binary.write_bytes(b'public-test-artifact');binary.chmod(0o500)
            digest = lambda path:hashlib.sha256(path.read_bytes()).hexdigest()
            lab_stub = SimpleNamespace(digest=digest)
            pin = dict(path=str(binary),sha256=digest(binary))
            self.assertEqual(driver.verify_native_audit_test(pin,lab_stub),pin)
            binary.chmod(0o700)
            with self.assertRaisesRegex(ValueError,'IMMUTABLE_NATIVE_AUDIT'):
                driver.verify_native_audit_test(pin,lab_stub)

    def test_native_audit_success_exit_cannot_hide_an_empty_ignored_filter(self):
        with tempfile.TemporaryDirectory(prefix='p11-native-audit-output-') as temporary:
            root = Path(temporary)
            config = root/'public-config';config.write_bytes(b'{}')
            journey = object.__new__(driver.Journey)
            journey.root = root
            journey.native_audit_test = dict(path='/immutable/libtest',sha256='aa'*32)
            journey.lab = SimpleNamespace(digest=lambda path:'bb'*32)
            journey.sandbox = lambda argv:list(map(str,argv))
            journey.left = lambda seconds:seconds
            journey.record = lambda label,value:value
            serial, empty_filter = [0], [False]
            def spawn(label,argv):
                serial[0] += 1
                folder = root/str(serial[0]);folder.mkdir()
                case = argv[argv.index('--ignored')-1]
                output = 'running 0 tests\n' if empty_filter[0] else f'running 1 test\ntest {case} ... ok\n'
                (folder/'stdout').write_text(output)
                return SimpleNamespace(returncode=0,poll=lambda:0),folder
            journey.spawn = spawn
            with patch.object(driver,'verify_native_audit_test',return_value=journey.native_audit_test), \
                 patch.object(driver,'restored_reopen_config',return_value=config):
                self.assertEqual(len(journey.native_audit({})['cases']),2)
                empty_filter[0] = True
                with self.assertRaisesRegex(ValueError,'EXACT_CASE_NOT_EXECUTED'):
                    journey.native_audit({})

    def test_fixed_four_root_and_profile_exclusion(self):
        self.assertTrue(lab._current_local_topology({'validator_count':4, 'dpos_p11':{}}))
        for count in (True,1,3,9):
            self.assertFalse(lab._current_local_topology({'validator_count':count,'dpos_p11':{}}))
        for previous in ('dpos_i5','dpos_p3','dpos_p5','dpos_p6','dpos_p7','dpos_p9','dpos_p10'):
            self.assertFalse(lab._current_local_topology({'validator_count':4,'dpos_p11':{},previous:{}}))
        self.assertTrue(lab.p11_run_path(driver.ROOT/'native'))
        for scope in ('S05-P7/run-01','S05-P10/run-04','S05-P11/run-02','S05-P11/run-03'):
            self.assertFalse(lab.p11_run_path(ROOT/'.local/CEC-DPoS'/scope/'native'))

    def test_native_power_mapping_is_complete_before_mutation(self):
        keys = [bytes([i])*32 for i in range(1,5)]
        amounts = [400_000_000_000,800_000_000_000,1_200_000_000_000,1_600_000_000_000]
        genesis = {'validators':[{'pub_key':{'value':base64.b64encode(key).decode()},'power':'10'} for key in keys]}
        generated = {'native_genesis_powers':[{'consensus_hex':key.hex(),'power':str(n)} for key,n in zip(keys,amounts)],
                     'native_genesis_pools':[{'consensus_hex':key.hex(),'initial_power':n} for key,n in zip(keys,amounts)]}
        generated['native_genesis_powers'].reverse()
        lab.bind_dpos_native_initial_powers(genesis, generated, {'dpos_p11':{}})
        self.assertEqual([row['power'] for row in genesis['validators']], list(map(str,amounts)))
        before = copy.deepcopy(genesis)
        generated['native_genesis_pools'][0]['initial_power'] += 1
        with self.assertRaises(lab.LabError):lab.bind_dpos_native_initial_powers(genesis,generated,{'dpos_p11':{}})
        self.assertEqual(genesis,before)

    def test_guard_and_compiled_profile_cannot_inherit_p10(self):
        with patch.object(lab,'DPOS_P11_GUARD_CANDIDATE_SHA256','aa'*32), \
             patch.object(lab,'DPOS_P11_GUARD_BINARY_SHA256','bb'*32):
            selected = lab.guarded_engine_provenance(dpos_p11=True)
            self.assertTrue(lab.matches_guarded_engine_provenance(selected,dpos_p11=True))
            self.assertFalse(lab.matches_guarded_engine_provenance(selected,dpos_p10=True))
            self.assertFalse(lab.matches_guarded_engine_provenance(selected,dpos_p11=True,dpos_p10=True))
        hashes = {name:hashlib.sha256(name.encode()).hexdigest() for name in lab.PROFILE_FILES}
        identity = dict(schema='cec-lab-profile-identity-v1',profile_name=lab.ACTIVE_PROFILE_NAME,nam_s10_local_profile_hex='aa'*32,
                        nam_s12_local_profile_hex='bb'*32,nam_s12_service_capacity_hex='cc'*32,
                        profile_id_hex='11'*32,artifact_sha256=hashes,driver_sha256=lab.digest(Path(lab.__file__)),
                        **{f'dpos_{name}_local_profile_hex':f'{i:02x}'*32 for i,name in enumerate(
                            ('i5','p3','p5','p6','p7','p9','p10','p11'),2)})
        lab.validate_profile_identity(identity, hashes)
        for invalid in (None,True,'ab'*31,'GG'*32):
            bad = copy.deepcopy(identity);bad['dpos_p11_local_profile_hex'] = invalid
            with self.assertRaises(lab.LabError):lab.validate_profile_identity(bad,hashes)
        del identity['dpos_p11_local_profile_hex']
        with self.assertRaises(lab.LabError):lab.validate_profile_identity(identity,hashes)


if __name__ == '__main__':unittest.main()
