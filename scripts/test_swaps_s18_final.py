"""Finite final-source joins on public fixtures; no Git, wallets or replay."""
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch


spec = importlib.util.spec_from_file_location('s18_final_boundary', Path(__file__).with_name('swaps_s18_final.py'))
final = importlib.util.module_from_spec(spec)
with patch.object(sys, 'path', [str(Path(__file__).parent), *sys.path]):
    spec.loader.exec_module(final)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def selected(root):
    return dict(schema='cec-swaps-s18-r3-funded-continuation-v1', root=str(root),
                sequence=22, stage='restored-ready-before-claims', parent_sha256='f' * 64)


def write(path, value):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    raw = json.dumps(value, sort_keys=True, separators=(',', ':')).encode()
    path.write_bytes(raw)
    path.chmod(0o600)
    return digest(raw)


def confirmed_claim_fixture(root):
    value = dict(selected(root), sequence=25, stage='bitcoin-claim-confirmed-before-native-claim', trade_id_hex='a' * 64)
    attempt, tx = 'b' * 64, 'c' * 64
    delivery = dict(transaction=list(bytes.fromhex(tx)), paid=1000, principal_sats=1000000)
    paths = dict(prepare_result='results/primary-24-external-claim-prepare.json',
        sign_result='results/external-claim-sign.json', submit_result='results/external-claim-submit.json',
        terminal_result='results/external-terminal-external-claim.json', delivery_result='results/external-claim-delivery.json')
    value['bitcoin_claim'] = dict(paths, attempt_id_hex=attempt, transaction_id_hex=tx)
    def response(**fields):
        return dict(schema='cec-wallet-runtime-client-output-v1', response=dict(
            schema='cec-wallet-runtime-ipc-v1', status='observed', error_code=None,
            swap=dict(trade_id_hex=value['trade_id_hex'], backend='bitcoin', **fields)))
    rows = dict(prepare_result=response(attempt_id_hex=attempt),
        sign_result=response(transaction_id_hex=tx), submit_result=response(transaction_id_hex=tx),
        delivery_result=response(checked_delivery=delivery),
        terminal_result=dict(owner=2, action='Claim', attempt_id_hex=attempt, transaction_id_hex=tx,
            canonical_charge=dict(transaction=list(bytes.fromhex(tx)), paid=1000), checked_delivery=delivery))
    value['retained'] = {path: write(root / path, rows[name]) for name, path in paths.items()}
    value['bob_observe_refusal'] = refusal = 'resident-1/results/000019.json'
    value['retained'][refusal] = write(root / refusal, dict(schema='cec-swaps-s18-resident-result-v1',
        owner=1, sequence=19, label='bob-public-secret', request_sha256='f' * 64,
        outcome=dict(ok=True, result=dict(command_request_sha256='e' * 64, local_request_id='prior-refusal',
            response=dict(schema='cec-wallet-runtime-ipc-v1', status='refused', error_code='RUNTIME_REFUSED',
                          command_id=None, swap=None)))))
    label = 'primary-25-bob-public-secret'
    value['bob_public_observation'] = dict(label=label, result='resident-1/results/000021.json')
    request_sha = write(root / 'resident-1/inbox/000021.json', dict(schema='cec-swaps-s18-resident-request-v1',
        sequence=21, label=label, action='swap', approve=True,
        operation=dict(op='external', trade_id_hex=value['trade_id_hex'], operation=dict(operation='observe'))))
    observation = dict(schema='cec-swaps-s18-resident-result-v1', owner=1, sequence=21, label=label,
        request_sha256=request_sha, outcome=dict(ok=True, result=dict(command_request_sha256='e' * 64,
            local_request_id='current-observation', response=response(observed_preimage_transaction_id_hex=tx)['response'])))
    write(root / value['bob_public_observation']['result'], observation)
    return value, observation


def observed_and_denied_fixture(root):
    value, observation = confirmed_claim_fixture(root)
    value.update(sequence=26, stage='public-secret-observed-manual-denial-before-native-review')
    value['manual_denial'] = dict(report='manual-claim-refusal.json', observed=value['bob_public_observation'])
    for path in ('resident-1/results/000021.json', 'resident-1/inbox/000021.json'):
        value['retained'][path] = digest((root / path).read_bytes())
    stop_path = 'recovery-view-live-0025/public-root/s18-recovered-bob-stop.json'
    stopped = dict(schema='cec-pndr-owner-runtime-v3', outcome='stopped',
                   proof_jobs_started=0, unfinished_workers=0, terminal_error=None)
    stop_sha = write(root / stop_path, stopped)
    refusal = dict(status='PASS', denied=dict(approved=False, dispatched=False, retained=False, state='OWNER_DENIED'),
        actor_stop_report=stop_path, actor_stop_report_sha256=stop_sha, monitor_enrolled=False,
        activity_before=dict(commands=0), activity_after=dict(commands=0))
    value['retained'][stop_path] = stop_sha
    value['retained']['manual-claim-refusal.json'] = write(root / 'manual-claim-refusal.json', refusal)
    return value, refusal, stopped


class Journey(SimpleNamespace):
    pass


class FinalContinuationBoundaries(unittest.TestCase):
    def test_only_selected_r3_funded_uses_avoid_legacy_window(self):
        with patch.object(final, 'ROOT', final.R3):
            value = selected(final.R3)
            self.assertFalse(final._uses_renewal_window(value))
            self.assertIsNone(final._primary_window_paths(value))
            self.assertFalse(final._uses_renewal_window({**value, 'sequence': 23}))
            self.assertFalse(final._uses_renewal_window({**value, 'sequence': 24}))
            self.assertFalse(final._uses_renewal_window({**value, 'sequence': 1001}))
            self.assertFalse(final._uses_renewal_window({**value, 'sequence': 25,
                'stage': 'bitcoin-claim-confirmed-before-native-claim'}))
            with self.assertRaises(RuntimeError):
                final._uses_renewal_window({**value, 'sequence': 24,
                    'stage': 'bitcoin-claim-confirmed-before-native-claim'})
            self.assertFalse(final._uses_renewal_window({**value, 'sequence': 26,
                'stage': 'public-secret-observed-manual-denial-before-native-review'}))
            with self.assertRaises(RuntimeError):
                final._uses_renewal_window({**value, 'sequence': 25,
                    'stage': 'public-secret-observed-manual-denial-before-native-review'})
            for changed in (dict(sequence=21), dict(sequence=True), dict(sequence=24.0), dict(sequence='24'),
                    dict(root=str(final.R2)), dict(stage='captured-inactive-recovery')):
                with self.subTest(changed=changed), self.assertRaises(RuntimeError):
                    final._uses_renewal_window({**value, **changed})
            with self.assertRaisesRegex(RuntimeError, 'R2_CONTINUATION_SCOPE'):
                final._uses_renewal_window(dict(schema='cec-swaps-s18-controller-continuation-v1', sequence=22))
        with patch.object(final, 'ROOT', final.R2):
            self.assertTrue(final._uses_renewal_window(dict(schema='cec-swaps-s18-controller-continuation-v1', sequence=6)))

    def test_confirmed_claim_joins_original_five_receipts_and_current_bob_observation(self):
        with tempfile.TemporaryDirectory(prefix='s18-final-confirmed-claim-') as temporary:
            root = Path(temporary)
            value, _ = confirmed_claim_fixture(root)
            journey = SimpleNamespace(continuation_selection=value)
            with patch.multiple(final, ROOT=root, R3=root):
                inputs = final.Inputs()
                association = final._confirmed_bitcoin_claim_association(journey, inputs)
                self.assertEqual(association['transaction_id_hex'], value['bitcoin_claim']['transaction_id_hex'])
                self.assertEqual(len(inputs.files), 8)
                self.assertEqual(association['files']['bob_public_observation']['path'],
                                 'resident-1/results/000021.json')
                self.assertEqual(association['files']['bob_public_request']['path'], 'resident-1/inbox/000021.json')
                self.assertEqual(association['files']['prior_bob_refusal']['path'], 'resident-1/results/000019.json')
                self.assertFalse((root / 'results/bob-public-secret.json').exists())

    def test_confirmed_claim_refuses_missing_current_observation_and_crossed_transaction(self):
        with tempfile.TemporaryDirectory(prefix='s18-final-claim-refusals-') as temporary:
            root = Path(temporary)
            value, observation = confirmed_claim_fixture(root)
            journey = SimpleNamespace(continuation_selection=value)
            path = root / value['bob_public_observation']['result']
            with patch.multiple(final, ROOT=root, R3=root):
                path.unlink()
                write(root / 'results/bob-public-secret.json', observation)
                with self.assertRaises(FileNotFoundError):
                    final._confirmed_bitcoin_claim_association(journey, final.Inputs())
                observation['outcome']['result']['response']['swap']['observed_preimage_transaction_id_hex'] = 'd' * 64
                write(path, observation)
                with self.assertRaisesRegex(RuntimeError, 'CURRENT_BOB_PUBLIC_SECRET_RECEIPT'):
                    final._confirmed_bitcoin_claim_association(journey, final.Inputs())

    def test_current_bob_receipt_refuses_crossed_request_and_host_failure(self):
        with tempfile.TemporaryDirectory(prefix='s18-final-bob-request-') as temporary:
            root = Path(temporary)
            value, observation = confirmed_claim_fixture(root)
            journey = SimpleNamespace(continuation_selection=value)
            path = root / value['bob_public_observation']['result']
            with patch.multiple(final, ROOT=root, R3=root):
                for changed in (dict(request_sha256='0' * 64), dict(owner=2), dict(sequence=22),
                        dict(label='bob-public-secret'), dict(outcome=dict(ok=False, error_class='RUNTIME_REFUSED'))):
                    write(path, {**observation, **changed})
                    with self.subTest(changed=changed), self.assertRaisesRegex(RuntimeError, 'CURRENT_BOB_OBSERVATION_REQUEST'):
                        final._confirmed_bitcoin_claim_association(journey, final.Inputs())
                value['bitcoin_claim']['transaction_id_hex'] = 'e' * 64
                with self.assertRaisesRegex(RuntimeError, 'ORIGINAL_DELIVERED_BITCOIN_CLAIM'):
                    final._confirmed_bitcoin_claim_association(journey, final.Inputs())

    def test_observed_and_denied_stage_reuses_actual_prior_observation_and_zero_proof_stop(self):
        with tempfile.TemporaryDirectory(prefix='s18-final-observed-denied-') as temporary:
            root = Path(temporary)
            value, _, _ = observed_and_denied_fixture(root)
            with patch.multiple(final, ROOT=root, R3=root):
                inputs = final.Inputs()
                result = final._confirmed_bitcoin_claim_association(SimpleNamespace(continuation_selection=value), inputs)
                self.assertEqual(len(inputs.files), 10)
                self.assertEqual(result['files']['bob_public_observation']['path'], 'resident-1/results/000021.json')
                self.assertEqual(result['files']['manual_claim_denial']['path'], 'manual-claim-refusal.json')
                self.assertFalse((root / 'results/primary-26-bob-public-secret.json').exists())

    def test_observed_and_denied_stage_refuses_dispatch_and_proof_jobs(self):
        with tempfile.TemporaryDirectory(prefix='s18-final-denial-refusal-') as temporary:
            root = Path(temporary)
            value, refusal, stopped = observed_and_denied_fixture(root)
            journey = SimpleNamespace(continuation_selection=value)
            with patch.multiple(final, ROOT=root, R3=root):
                refusal['denied']['dispatched'] = True
                value['retained']['manual-claim-refusal.json'] = write(root / 'manual-claim-refusal.json', refusal)
                with self.assertRaisesRegex(RuntimeError, 'ORIGINAL_MANUAL_CLAIM_DENIAL'):
                    final._confirmed_bitcoin_claim_association(journey, final.Inputs())
                refusal['denied']['dispatched'] = False
                stopped['proof_jobs_started'] = 1
                stop_path = refusal['actor_stop_report']
                value['retained'][stop_path] = refusal['actor_stop_report_sha256'] = write(root / stop_path, stopped)
                value['retained']['manual-claim-refusal.json'] = write(root / 'manual-claim-refusal.json', refusal)
                with self.assertRaisesRegex(RuntimeError, 'ORIGINAL_MANUAL_DENIAL_NO_PROOF'):
                    final._confirmed_bitcoin_claim_association(journey, final.Inputs())

    def test_current_view_joins_original_imports_and_activation_without_new_record(self):
        with tempfile.TemporaryDirectory(prefix='s18-final-old-activation-') as temporary:
            root = Path(temporary)
            value = selected(root)
            records = {
                'recovery-view/public-root/package-import.json': dict(inactive=True,
                    fence_or_signature_or_dispatch=False, source_denial=dict(original_sources_denied=True)),
                'recovery-view/public-root/inactive-native-import.json': dict(actors=0, financial_operations=0, fence=False),
                'recovery-view/public-root/native-activation-complete.json': dict(disk_reopened=True,
                    writer_generation=2, actors_started=0),
            }
            value['retained'] = {name: write(root / name, row) for name, row in records.items()}
            value['retained']['recovery-inputs/final-selection.json'] = write(
                root / 'recovery-inputs/final-selection.json', dict(original='financial selection'))
            readiness = dict(schema='cec-swaps-s18-protective-ready-v1', actual_open_resident=True,
                activation_sha256=value['retained']['recovery-view/public-root/native-activation-complete.json'],
                final_selection_sha256=value['retained']['recovery-inputs/final-selection.json'])
            write(root / 'recovery-protection-ready.json', readiness)
            original_ready = (root / 'recovery-protection-ready.json').read_bytes()
            journey = SimpleNamespace(continuation_selection=value, recovery_view=SimpleNamespace(
                public_root=root / 'recovery-view-live-0022/public-root',
                result_path=lambda name: self.fail('new activation requested')), continuation_sha256='d' * 64)
            with patch.multiple(final, ROOT=root, R3=root):
                inputs = final.Inputs()
                association = final._recovery_association(journey, inputs)
                self.assertEqual(len(inputs.files), 4)
                self.assertEqual(association['activation']['path'], 'recovery-view/public-root/native-activation-complete.json')
                self.assertFalse((root / 'recovery-view-live-0022').exists())
                value['sequence'] = 23
                journey.recovery_view.public_root = root / 'recovery-view-live-0023/public-root'
                self.assertEqual(final._recovery_association(journey, final.Inputs()), association)
                self.assertFalse((root / 'recovery-view-live-0023').exists())
                value['sequence'] = 24
                journey.recovery_view.public_root = root / 'recovery-view-live-0024/public-root'
                with self.assertRaises(FileNotFoundError):
                    final._recovery_association(journey, final.Inputs())
                current_ready = dict(readiness, continuation_sequence=24,
                    continuation_selection_sha256=journey.continuation_sha256,
                    original_parent_sha256=value['parent_sha256'])
                write(root / 'recovery-protection-ready-0024.json', current_ready)
                current = final._recovery_association(journey, final.Inputs())
                self.assertEqual(current['activation'], association['activation'])
                self.assertEqual(current['readiness']['path'], 'recovery-protection-ready-0024.json')
                self.assertEqual((root / 'recovery-protection-ready.json').read_bytes(), original_ready)
                write(root / 'recovery-protection-ready-0024.json', {**current_ready, 'continuation_sequence': 23})
                with self.assertRaisesRegex(RuntimeError, 'CURRENT_CONTINUATION_READINESS'):
                    final._recovery_association(journey, final.Inputs())
                write(root / association['activation']['path'], dict(disk_reopened=True, writer_generation=3, actors_started=0))
                with self.assertRaisesRegex(RuntimeError, 'ORIGINAL_ACTIVATION_PIN'):
                    final._recovery_association(journey, final.Inputs())

    def test_source_supplement_is_selected_once_and_changed_bytes_refuse(self):
        with tempfile.TemporaryDirectory(prefix='s18-final-supplement-') as temporary:
            root = Path(temporary)
            value = selected(root)
            value['retained'] = {name: write(root / name, dict(original=name)) for name in
                ('operational-windows/window-0001.json', 'live-uses/use-0021.json', 'prelaunch-selection-0001.json')}
            raw = json.dumps(value, sort_keys=True, separators=(',', ':')).encode()
            sha = digest(raw)
            path = root / f'live-continuations/selection-0022-{sha[:16]}.json'
            self.assertEqual(write(path, value), sha)
            journey = SimpleNamespace(continuation_selection=value, continuation_path=path, continuation_sha256=sha)
            with patch.multiple(final, ROOT=root, R3=root):
                inputs = final.Inputs()
                final._r3_source_supplement(journey, inputs)
                final._r3_source_supplement(journey, inputs)
                self.assertEqual(len(inputs.files), 4)
                write(path, {**value, 'changed': True})
                with self.assertRaisesRegex(RuntimeError, 'R3_SOURCE_SUPPLEMENT_PIN'):
                    final._r3_source_supplement(journey, final.Inputs())
                successor = {**value, 'sequence': 23}
                next_sha = digest(json.dumps(successor, sort_keys=True, separators=(',', ':')).encode())
                next_path = root / f'live-continuations/selection-0023-{next_sha[:16]}.json'
                write(next_path, successor)
                journey.continuation_selection, journey.continuation_path, journey.continuation_sha256 = successor, next_path, next_sha
                final._r3_source_supplement(journey, final.Inputs())
                journey.continuation_path = path
                with self.assertRaisesRegex(RuntimeError, 'R3_SOURCE_SUPPLEMENT_PATH'):
                    final._r3_source_supplement(journey, final.Inputs())

    def test_bindings_keep_original_provenance_with_separate_checked_correction(self):
        with tempfile.TemporaryDirectory(prefix='s18-final-source-') as temporary:
            base = Path(temporary)
            root, source_dir = base / 'r3', base / 'source'
            source_dir.mkdir()
            (source_dir / 'patch.py').write_bytes(b'checked controller correction')
            (source_dir / 'Cargo.lock').write_bytes(b'original compiled lock')
            locks = {'Cargo.lock': digest(b'original compiled lock')}
            original = dict(source_head='1' * 40, source_tree='2' * 40, support_head='3' * 40,
                design_head=final.DESIGN, cargo_locks=locks)
            current = dict(source_head='4' * 40, source_tree='5' * 40, support_head='6' * 40,
                patch_sha256=digest(b'new patch'), cargo_locks=locks,
                source_files={'patch.py': dict(sha256=digest(b'checked controller correction'), bytes=29)})
            value = dict(selected(root), corrected_source=current)
            journey = Journey(provenance=original, continuation_selection=value,
                continuation_path=root / 'live-continuations/selected.json', continuation_sha256='a' * 64)
            values = {'controller-parent.json': dict(source=original, native_genesis_sha256='b' * 64),
                'native/manifest.json': dict(canonical_path=str(root / 'native'), engine_genesis_sha256='b' * 64, config_hash_hex='c' * 64),
                'native/pndr-local-authorization.json': dict(schema_version='cec-swaps-s18-local-network-authorization-v1',
                    engine_genesis_sha256_hex='b' * 64, config_hash_hex='c' * 64)}
            def git(argv, cwd, text=False):
                if argv[1] == 'diff':
                    return b'new patch'
                self.assertEqual(argv[:2], ['git', 'rev-parse'])
                key = 'support_head' if cwd == source_dir.parent / 'swaps-s01-support' else (
                    'source_tree' if argv[2] == 'HEAD^{tree}' else 'source_head')
                return current[key] + '\n'
            with patch.multiple(final, ROOT=root, R3=root, C=source_dir), \
                    patch.object(sys.modules[__name__], 'continuation_binding', create=True, return_value=value) as binding, \
                    patch.object(final.subprocess, 'check_output', side_effect=git):
                result = final._bindings(journey, values)
                self.assertEqual(result, {name: original[name] for name in ('source_head', 'source_tree', 'support_head', 'design_head')})
                binding.assert_called_once_with(journey.continuation_path, journey.continuation_sha256, admission=False)
                journey.provenance = current
                with self.assertRaisesRegex(RuntimeError, 'ORIGINAL_SOURCE_SELECTION'):
                    final._bindings(journey, values)
                journey.provenance = original
                current['source_files']['patch.py']['sha256'] = '0' * 64
                with self.assertRaisesRegex(RuntimeError, 'SELECTED_SOURCE_FILE'):
                    final._bindings(journey, values)


if __name__ == '__main__':
    unittest.main()
