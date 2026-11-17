"""Finite final-source joins on public fixtures; no Git, wallets or replay."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch, MagicMock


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


def accepted_native_fixture(root, already_settled=False, resume_status='observed', unpaused_poll=None,
                            initial_busy=0, settled_busy=0, continuation_sequence=27):
    value = dict(selected(root), sequence=continuation_sequence, stage='accepted-native-claim-uncertain-before-payout')
    command = digest(b'CEC-SWAPS-S18-P2\0native-claim')[:32]
    request_sha, transaction = 'a' * 64, 'b' * 64
    original = dict(command_id_hex=command, original_label='native-claim', local_request_id=command,
        command_request_sha256=request_sha, review='requests/native-claim-review.json', request='resident-1/inbox/000034.json',
        accepted_result='resident-1/results/000034.json', observed_query='resident-1/results/000035.json',
        failed_query='resident-1/results/000036.json')
    value['native_claim'] = original
    value['retained'] = {path: 'c' * 64 for path in (original['review'], original['request'],
        'resident-1/inbox/000035.json', 'resident-1/inbox/000036.json')}
    def response(status='observed', paused=None, transaction_id=None, same=False):
        row = dict(schema='cec-wallet-runtime-ipc-v1', status=status, error_code=None,
            command_id=command if same else None, swap=None)
        if paused is not None:
            row['payload'] = dict(paused=paused)
        if transaction_id is not None:
            row['swap'] = dict(transaction_id_hex=transaction_id)
        return row
    for number, label, status in ((34, 'native-claim', 'accepted'), (35, 'native-claim-query-1', 'observed'),
            (36, 'native-claim-query-2', None)):
        outcome = dict(ok=False) if status is None else dict(ok=True, result=dict(local_request_id=command,
            command_request_sha256=request_sha, response=response(status=status, same=True)))
        path = f'resident-1/results/{number:06}.json'
        value['retained'][path] = write(root / path, dict(schema='cec-swaps-s18-resident-result-v1', owner=1,
            sequence=number, label=label, request_sha256='c' * 64, outcome=outcome))
    prior = dict(path='cleanup-primary-26.json', sha256=write(root / 'cleanup-primary-26.json', dict(
        success=False, native_stop_complete=True, owner_stop_errors=['OWNER_1_RuntimeError'])))
    value['retained'][prior['path']] = prior['sha256']
    value['cleanup_reconciliation'] = dict(prior_cleanup=prior, required_mode='paused-owning-original-query')
    selection_sha = 'd' * 64
    ready_path = 'resident-1/ready-000037.json'
    ready_ref = dict(path=ready_path, sha256=write(root / ready_path, dict(
        schema='cec-swaps-s18-resident-ready-v1', owner=1, next_sequence=37, managed_one_use_authority=True,
        paused_start=True, paused=True, operation_selection_sha256=selection_sha, accepted_command_id_hex=command,
        accepted_local_request_id=command, accepted_command_request_sha256=request_sha)))
    def control(number, suffix, action, result_response, same=False):
        label = f'primary-{continuation_sequence:02}-accepted-native-' + suffix
        request = dict(schema='cec-swaps-s18-resident-request-v1', sequence=number, label=label, action=action)
        if action in ('query', 'resume'):
            request['original_label'] = 'native-claim'
        if action == 'resume':
            request['approve'] = True
        sha = write(root / f'resident-1/inbox/{number:06}.json', request)
        result = dict(response=result_response)
        if same:
            result.update(local_request_id=command, command_request_sha256=request_sha)
        path = f'resident-1/results/{number:06}.json'
        return dict(path=path, sha256=write(root / path, dict(schema='cec-swaps-s18-resident-result-v1',
            owner=1, sequence=number, label=label, request_sha256=sha, outcome=dict(ok=True, result=result))))
    first_query = control(38 + initial_busy, 'first-query' if not initial_busy else f'first-query-busy-{initial_busy}', 'query', response(same=True,
        transaction_id=transaction if already_settled else None), same=True)
    audit = dict(schema='cec-swaps-s18-native-claim-reconciliation-v1', root=str(root), sequence=continuation_sequence,
        original_command_id=command, original_request_sha256=request_sha, prior_cleanup=prior,
        actual_current_ready=ready_ref, actual_paused_status=control(37, 'paused-status', 'status', response(paused=True)),
        actual_same_original_query=first_query, actual_normal_resume=control(39 + initial_busy, 'resume', 'resume', response(resume_status)),
        actual_unpaused_status=control((40 if unpaused_poll is None else 39 + unpaused_poll) + initial_busy,
            'unpaused-status' if unpaused_poll is None else f'unpaused-status-{unpaused_poll}', 'status', response(paused=False)),
        actual_settled_query=first_query if already_settled else control(42 + initial_busy + settled_busy,
            'query-1' if not settled_busy else f'query-1-busy-{settled_busy}', 'query',
            response(same=True, transaction_id=transaction), same=True),
        node_checkpointed=dict(transaction_id_hex=transaction, observation=dict(status='CHECKPOINTED',
            tx_id_hex=transaction, checkpoint_height=123)))
    write(root / f'native-claim-reconciliation-{continuation_sequence:04}.json', audit)
    return SimpleNamespace(continuation_selection=value, continuation_sha256=selection_sha), transaction, audit


def terminal_collection_fixture(root):
    journey, transaction, audit = accepted_native_fixture(root, already_settled=True, continuation_sequence=40)
    old = journey.continuation_selection
    old.update(native_fund_transaction='e' * 64, bitcoin_fund_transaction='a' * 64, trade_id_hex='c' * 64,
        completed_payout=dict(onward_transaction_id='a' * 64), native_settlement=dict(transaction_id_hex=transaction))
    for name, value in {
        'recovery-view/public-root/package-import.json': dict(inactive=True, fence_or_signature_or_dispatch=False,
            source_denial=dict(original_sources_denied=True)),
        'recovery-view/public-root/inactive-native-import.json': dict(actors=0, financial_operations=0, fence=False),
        'recovery-view/public-root/native-activation-complete.json': dict(disk_reopened=True, writer_generation=2, actors_started=0),
        'recovery-inputs/final-selection.json': dict(original='financial selection'),
    }.items():
        old['retained'][name] = write(root / name, value)
    sha = digest(json.dumps(old, sort_keys=True, separators=(',', ':')).encode())
    selection_path = root / f'live-continuations/selection-0040-{sha[:16]}.json'
    write(selection_path, old)
    current = {**old, 'retained': dict(old['retained']), 'sequence': 41, 'terminal_observations': dict(
        bob='resident-1/results/000262.json', carol='resident-2/results/000113.json')}
    retained = current['retained']
    retained[str(selection_path.relative_to(root))] = sha
    retained['live-uses/use-0040.json'] = write(root / 'live-uses/use-0040.json', dict(
        schema='cec-swaps-s18-r3-funded-use-v1', root=str(root), ordinal=40, parent_sha256=old['parent_sha256'],
        selection=dict(path=str(selection_path), sha256=sha)))
    ready_ref = audit['actual_current_ready']
    ready = json.loads((root / ready_ref['path']).read_bytes())
    ready['operation_selection_sha256'] = sha
    ready_ref['sha256'] = write(root / ready_ref['path'], ready)
    for ref in (value for value in audit.values() if isinstance(value, dict) and 'path' in value):
        retained[ref['path']] = ref['sha256']
        if ref['path'].startswith('resident-1/results/'):
            name = str(Path('resident-1/inbox') / Path(ref['path']).name)
            retained[name] = digest((root / name).read_bytes())
    retained['native-claim-reconciliation-0040.json'] = write(root / 'native-claim-reconciliation-0040.json', audit)
    retained['recovery-protection-ready-0040.json'] = write(root / 'recovery-protection-ready-0040.json', dict(
        schema='cec-swaps-s18-protective-ready-v1', actual_open_resident=True,
        activation_sha256=retained['recovery-view/public-root/native-activation-complete.json'],
        final_selection_sha256=retained['recovery-inputs/final-selection.json'], continuation_sequence=40,
        continuation_selection_sha256=sha, original_parent_sha256=old['parent_sha256']))
    for owner, actor, number in ((1, 'bob', 262), (2, 'carol', 113)):
        for offset in (0, 1):
            label = f'primary-40-terminal-external-{actor}' if offset == 0 else 'final-financial-owner-stop'
            request = dict(schema='cec-swaps-s18-resident-request-v1', sequence=number + offset,
                label=label, action='swap' if offset == 0 else 'stop')
            result = dict(state='STOP_REQUESTED')
            if offset == 0:
                request.update(approve=True, operation=dict(op='external', trade_id_hex=old['trade_id_hex'],
                    operation=dict(operation='abort')))
                result = dict(response=dict(schema='cec-wallet-runtime-ipc-v1', status='observed', error_code=None,
                    swap=dict(backend='bitcoin', trade_id_hex=old['trade_id_hex'], abort_observation=dict(
                        decision='native_resolved', financial_effects=False,
                        native_funding_transaction_id_hex=old['native_fund_transaction'],
                        native_consumed_by_transaction_id_hex=transaction))))
            inbox, output = f'resident-{owner}/inbox/{number + offset:06}.json', f'resident-{owner}/results/{number + offset:06}.json'
            retained[inbox] = write(root / inbox, request)
            retained[output] = write(root / output, dict(schema='cec-swaps-s18-resident-result-v1', owner=owner,
                sequence=number + offset, label=label, request_sha256=retained[inbox], outcome=dict(ok=True, result=result)))
    return SimpleNamespace(continuation_selection=current, continuation_sha256='a' * 64,
        recovery_view=SimpleNamespace(public_root=root / 'recovery-view-live-0041/public-root')), transaction


class Journey(SimpleNamespace):
    pass


class FinalContinuationBoundaries(unittest.TestCase):
    def test_reserve_authority_uses_weighted_certificate_domain_and_exact_historical_slots(self):
        # Actual public height137 snapshot/keys/powers: funding.authority_hex is
        # deliberately not the Reserve's weighted certificate AuthorityTag.
        keys = [
            ('28c5edbd3a73126a93d5f749c325d7c376724eeb59d7696f1403f89151d2edd4',
             'dcfb4a5a2831e09d4217548cebbbcf8dc8b62501588c5943444b2c4acf4dc720',
             '44b6ce74d5f26402240d77d921cc67f640b931bd4824eb53a709296d3c036c25', 1600216000001),
            ('ea38dd10b25d61e7d5e6f16f1768d5c8b7a7186339f8f3288fcaa08b608a5201',
             '2c47cb70c0c083f8e3475723b586a8c8eb2f8043969dbf5290f3de94706e1733',
             '8ee18792208e96c6707e189b88e6759b241ff7a667c3d7b88c1a3bbc7f2996bd', 1200162000000),
            ('c1f549239befe21996eac483f51469afd540d75ddad1766db5a58c1ba3cecf6f',
             '79e322dc6c04731b446c10daa44867c899e6078e4c779c85c6fb061c39a92c80',
             '3c54d0aa3558cbae51ba81f0499146116b2ba2f863d2ae76d84ef2a02ee2a1a5', 800108000000),
            ('ce2c9ff0f44cfa00ed9fe142c386139fd42ff9ef0920567792794f7d8d23371c',
             'f71d61bcdf0e3a3431f53be43dad7de034dedcd97e00d250feeb8f3e395bea4a',
             '33ebe643d449976996c6ac1594483c83d682c666aae17ffd34574388860b7bbd', 400054000000),
        ]
        nodes = [dict(cec_public_key_hex=key, comet_public_key_hex=consensus, pool_id_hex=pool)
                 for key, consensus, pool, _ in keys]
        funding = dict(height=137, authority_hex='51e7258e9e13865171ed8fa5e89cf51d2dbf7d056081cd3bab7adb73ec753c21',
            effective=[dict(consensus_hex=consensus, pool_id_hex=pool, power=power)
                       for _, consensus, pool, power in reversed(keys)])
        source = dict(effective_height=137,
            identity=list(bytes.fromhex('7d4d2d90ffe4aa583f86f39d6ef150b0dd237c02cccbbfd56482ea333de3f29a')))
        reserve = b'\x81' + (137).to_bytes(8, 'little') + bytes(source['identity'])
        predecessor = dict(effective_height=147)
        self.assertNotEqual(funding['authority_hex'], bytes(source['identity']).hex())
        final._source_authority(reserve, source, predecessor, dict(staking=dict(funding_records=[funding])), nodes)
        for height, snapshot, identity, powers in (
            (147, '2a59f9d0e68e300d82600e4a871f63c76393351253f8425f06ac494d562ba0a4',
             '760a00f6816e303a627ef74166c2b27c121150c84d9feaf8751c1c5055118316',
             (1600232000001, 1200174000000, 800116000000, 400058000000)),
            (152, 'a3e72284fcf559825966e638174930723b82ccd641580cb3de9efc88b5ea5af7',
             '988782f1399e2fa16a05d6ecd09a56329326fa5b90736093eee7742f29e36141',
             (1600240000002, 1200180000000, 800120000000, 400059999999)),
        ):
            row = dict(height=height, authority_hex=snapshot, effective=[dict(pool_id_hex=key[2],
                consensus_hex=key[1], power=power) for key, power in zip(keys, powers)])
            self.assertEqual(final._replay_authority(dict(effective_height=height, identity=list(bytes.fromhex(identity))),
                dict(staking=dict(funding_records=[row])), nodes), row)
        import copy
        for fault in ('snapshot', 'power', 'slot_order', 'pool', 'consensus', 'duplicate_pool', 'missing_height', 'tag', 'reserve'):
            with self.subTest(fault=fault):
                row, roster, tag, certificate = copy.deepcopy(funding), copy.deepcopy(nodes), copy.deepcopy(source), reserve
                if fault == 'snapshot':
                    row['authority_hex'] = 'f' * 64
                elif fault == 'power':
                    row['effective'][0]['power'] += 1
                elif fault == 'slot_order':
                    roster.reverse()
                elif fault == 'pool':
                    roster[0]['pool_id_hex'] = 'f' * 64
                elif fault == 'consensus':
                    roster[0]['comet_public_key_hex'] = 'f' * 64
                elif fault == 'duplicate_pool':
                    row['effective'][0]['pool_id_hex'] = row['effective'][1]['pool_id_hex']
                elif fault == 'missing_height':
                    row['height'] = 138
                elif fault == 'tag':
                    tag['identity'][0] ^= 1
                else:
                    certificate = b'\x80' + reserve[1:]
                with self.assertRaisesRegex(RuntimeError, 'REPLAY_|EXACT_HISTORICAL_RESERVE_AUTHORITY'):
                    final._source_authority(certificate, tag, predecessor, dict(staking=dict(funding_records=[row])), roster)

    def test_collection_only_reuses_exact_terminal_audit_and_readiness_without_new_actor(self):
        for fault in (None, 'context', 'cursor', 'use_pin', 'terminal_refused', 'stop', 'readiness', 'audit_pin'):
            with self.subTest(fault=fault), tempfile.TemporaryDirectory(prefix='s18-terminal-collection-') as temporary:
                root = Path(temporary)
                journey, transaction = terminal_collection_fixture(root)
                selected = journey.continuation_selection
                if fault == 'context':
                    selected['completed_payout'] = dict(onward_transaction_id='b' * 64)
                elif fault == 'cursor':
                    selected['terminal_observations']['bob'] = 'resident-1/results/000219.json'
                elif fault == 'use_pin':
                    selected['retained']['live-uses/use-0040.json'] = 'f' * 64
                elif fault in ('terminal_refused', 'stop'):
                    name = 'resident-1/results/000262.json' if fault == 'terminal_refused' else 'resident-1/results/000263.json'
                    row = json.loads((root / name).read_bytes())
                    if fault == 'terminal_refused':
                        row['outcome']['result']['response'].update(status='refused', error_code='AUTHORITY_GUARDED')
                    else:
                        row['outcome']['result'] = dict(state='UNKNOWN')
                    selected['retained'][name] = write(root / name, row)
                elif fault == 'readiness':
                    name = 'recovery-protection-ready-0040.json'
                    row = json.loads((root / name).read_bytes())
                    row['continuation_selection_sha256'] = journey.continuation_sha256
                    selected['retained'][name] = write(root / name, row)
                elif fault == 'audit_pin':
                    selected['retained']['resident-1/ready-000037.json'] = 'f' * 64
                with patch.multiple(final, ROOT=root, R3=root):
                    inputs = final.Inputs()
                    if fault:
                        with self.assertRaisesRegex(RuntimeError, 'RETAINED_TERMINAL_|CURRENT_CONTINUATION_READINESS'):
                            if fault == 'readiness':
                                final._recovery_association(journey, inputs)
                            else:
                                final._accepted_native_claim_association(journey, inputs, transaction)
                    else:
                        terminal = final._terminal_evidence(journey, inputs)
                        self.assertEqual(set(terminal['observations']), {'bob', 'carol'})
                        accepted = final._accepted_native_claim_association(journey, inputs, transaction)
                        recovery = final._recovery_association(journey, inputs)
                        self.assertEqual(accepted['audit']['path'], 'native-claim-reconciliation-0040.json')
                        self.assertEqual(recovery['readiness']['path'], 'recovery-protection-ready-0040.json')
                        self.assertFalse((root / 'native-claim-reconciliation-0041.json').exists())
                        self.assertFalse((root / 'recovery-protection-ready-0041.json').exists())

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
            self.assertFalse(final._uses_renewal_window({**value, 'sequence': 27,
                'stage': 'accepted-native-claim-uncertain-before-payout'}))
            with self.assertRaises(RuntimeError):
                final._uses_renewal_window({**value, 'sequence': 26, 'stage': 'accepted-native-claim-uncertain-before-payout'})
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

    def test_accepted_native_claim_joins_same_original_query_checkpoint_without_relabeling_cleanup(self):
        for already_settled in (False, True):
            with self.subTest(already_settled=already_settled), tempfile.TemporaryDirectory(prefix='s18-native-audit-') as temporary:
                root = Path(temporary)
                journey, transaction, _ = accepted_native_fixture(root, already_settled)
                prior = (root / 'cleanup-primary-26.json').read_bytes()
                with patch.multiple(final, ROOT=root, R3=root):
                    result = final._accepted_native_claim_association(journey, final.Inputs(), transaction)
                    self.assertEqual(result['transaction_id_hex'], transaction)
                    self.assertEqual(result['command_id_hex'], journey.continuation_selection['native_claim']['command_id_hex'])
                    self.assertEqual((root / 'cleanup-primary-26.json').read_bytes(), prior)
                    self.assertFalse((root / 'requests/native-claim-review.json').exists())

    def test_accepted_native_claim_refuses_pending_as_settlement_and_healthy_cleanup_rewrite(self):
        with tempfile.TemporaryDirectory(prefix='s18-native-audit-refusal-') as temporary:
            root = Path(temporary)
            journey, transaction, audit = accepted_native_fixture(root)
            with patch.multiple(final, ROOT=root, R3=root):
                audit['actual_settled_query'] = audit['actual_same_original_query']
                write(root / 'native-claim-reconciliation-0027.json', audit)
                with self.assertRaisesRegex(RuntimeError, 'ACCEPTED_NATIVE_OWNING_QUERY_CHECKPOINTED_TRANSACTION'):
                    final._accepted_native_claim_association(journey, final.Inputs(), transaction)
                prior = audit['prior_cleanup']
                prior['sha256'] = write(root / prior['path'], dict(success=True, native_stop_complete=True, owner_stop_errors=[]))
                journey.continuation_selection['retained'][prior['path']] = prior['sha256']
                write(root / 'native-claim-reconciliation-0027.json', audit)
                with self.assertRaisesRegex(RuntimeError, 'PRIOR_CLEANUP_ERROR_PRESERVED'):
                    final._accepted_native_claim_association(journey, final.Inputs(), transaction)

    def test_retained_native_candidate_is_same_original_data_and_binds_final_transaction(self):
        command = '8a5cbf94f599df1c70838bfba9640856'
        request_sha = 'b09fc496455cf95d4ec8683ba37912ca9f0d10d41808fcd9fb0f9145d9aa291c'
        transaction = '8d126f27a5eb0dbfc0c50d50fd39307dd42c7db4434b55c3bf71f3133d22f111'
        original = dict(original_label='native-claim', local_request_id=command, command_id_hex=command,
            command_request_sha256=request_sha)
        for changed in (None, 'settled_transaction', 'original_request', 'unknown', 'candidate_transaction', 'source_pin'):
            with self.subTest(changed=changed), tempfile.TemporaryDirectory(prefix='s18-native-candidate-') as temporary:
                root = Path(temporary)
                path, request_path = 'resident-1/results/000055.json', 'resident-1/inbox/000055.json'
                request = dict(schema='cec-swaps-s18-resident-request-v1', sequence=55,
                    label='primary-31-accepted-native-query-5', action='query', original_label='native-claim')
                request_pin = write(root / request_path, request)
                response = dict(schema='cec-wallet-runtime-ipc-v1', status='observed', error_code=None, command_id=command,
                    contact_payment=dict(operation=dict(transaction_id_hex=transaction)))
                result = dict(local_request_id=command, command_request_sha256=request_sha, response=response)
                if changed == 'original_request':
                    result['command_request_sha256'] = 'f' * 64
                if changed == 'unknown':
                    response.update(status='unknown', error_code='QUERY_COMMAND')
                if changed == 'candidate_transaction':
                    response['contact_payment']['operation']['transaction_id_hex'] = 'f' * 64
                row = dict(schema='cec-swaps-s18-resident-result-v1', owner=1, sequence=55, label=request['label'],
                    request_sha256=request_pin, outcome=dict(ok=True, result=result))
                value = dict(native_candidate=dict(transaction_id_hex=transaction, source_result=path),
                    retained={path: write(root / path, row), request_path: request_pin})
                if changed == 'source_pin':
                    value['retained'][path] = 'f' * 64
                with patch.multiple(final, ROOT=root, R3=root):
                    self.assertIsNone(final._native_candidate_association({}, final.Inputs(), original, transaction))
                    if changed:
                        with self.assertRaisesRegex(RuntimeError, 'NATIVE_CANDIDATE_'):
                            final._native_candidate_association(value, final.Inputs(), original,
                                'f' * 64 if changed == 'settled_transaction' else transaction)
                    else:
                        inputs = final.Inputs()
                        association = final._native_candidate_association(value, inputs, original, transaction)
                        self.assertEqual(association['transaction_id_hex'], transaction)
                        self.assertEqual(association['source_result']['sha256'], value['retained'][path])
                        self.assertEqual(association['source_request']['sha256'], request_pin)
                        self.assertEqual(len(inputs.files), 2)

    def test_accepted_resume_still_requires_observed_query_and_unpaused_status(self):
        cases = ((None, None, None), ('actual_normal_resume', 'status', 'unknown'),
                 ('actual_normal_resume', 'status', 'refused'), ('actual_normal_resume', 'error_code', 'RUNTIME_REFUSED'),
                 ('actual_same_original_query', 'status', 'accepted'), ('actual_unpaused_status', 'status', 'accepted'),
                 ('actual_unpaused_status', 'paused', True))
        for reference, field, changed in cases:
            with self.subTest(reference=reference, field=field, changed=changed), tempfile.TemporaryDirectory(
                    prefix='s18-native-resume-') as temporary:
                root = Path(temporary)
                journey, transaction, audit = accepted_native_fixture(root, resume_status='accepted')
                if reference:
                    ref = audit[reference]
                    row = json.loads((root / ref['path']).read_bytes())
                    response = row['outcome']['result']['response']
                    (response['payload'] if field == 'paused' else response)[field] = changed
                    ref['sha256'] = write(root / ref['path'], row)
                    write(root / 'native-claim-reconciliation-0027.json', audit)
                with patch.multiple(final, ROOT=root, R3=root):
                    if reference:
                        with self.assertRaisesRegex(RuntimeError, 'ACCEPTED_NATIVE_CURRENT_RESPONSE|ACCEPTED_NATIVE_QUERY_BEFORE_NORMAL_RESUME'):
                            final._accepted_native_claim_association(journey, final.Inputs(), transaction)
                    else:
                        self.assertEqual(final._accepted_native_claim_association(journey, final.Inputs(), transaction)[
                            'transaction_id_hex'], transaction)

    def test_unpaused_status_poll_has_actual_label_and_sequence(self):
        with tempfile.TemporaryDirectory(prefix='s18-native-status-poll-') as temporary:
            root = Path(temporary)
            journey, transaction, audit = accepted_native_fixture(root, resume_status='accepted', unpaused_poll=2)
            with patch.multiple(final, ROOT=root, R3=root):
                final._accepted_native_claim_association(journey, final.Inputs(), transaction)
                ref = audit['actual_unpaused_status']
                row = json.loads((root / ref['path']).read_bytes())
                for suffix in ('01', '0', '3'):
                    row['label'] = f'primary-27-accepted-native-unpaused-status-{suffix}'
                    request_path = root / f"resident-1/inbox/{row['sequence']:06}.json"
                    request = json.loads(request_path.read_bytes())
                    request['label'] = row['label']
                    row['request_sha256'] = write(request_path, request)
                    ref['sha256'] = write(root / ref['path'], row)
                    write(root / 'native-claim-reconciliation-0027.json', audit)
                    with self.assertRaisesRegex(RuntimeError, 'ACCEPTED_NATIVE_UNPAUSED_STATUS_LABEL|ACCEPTED_NATIVE_QUERY_BEFORE_NORMAL_RESUME'):
                        final._accepted_native_claim_association(journey, final.Inputs(), transaction)

    def test_busy_queries_require_actual_observed_original_and_canonical_order(self):
        for already_settled in (False, True):
            with self.subTest(already_settled=already_settled), tempfile.TemporaryDirectory(prefix='s18-final-busy-') as temporary:
                root = Path(temporary)
                journey, transaction, _ = accepted_native_fixture(root, already_settled=already_settled,
                    initial_busy=2, settled_busy=3, unpaused_poll=2)
                with patch.multiple(final, ROOT=root, R3=root):
                    final._accepted_native_claim_association(journey, final.Inputs(), transaction)
        changes = (('actual_same_original_query', 'suffix', 'first-query-busy-1'),
                   ('actual_same_original_query', 'suffix', 'first-query-busy-02'),
                   ('actual_same_original_query', 'status', 'deferred'),
                   ('actual_same_original_query', 'status', 'refused'),
                   ('actual_settled_query', 'suffix', 'query-1-busy-0'),
                   ('actual_settled_query', 'suffix', 'query-01-busy-3'),
                   ('actual_settled_query', 'suffix', 'query-1-busy-03'),
                   ('actual_normal_resume', 'number', 42))
        for field, changed, value in changes:
            with self.subTest(field=field, changed=changed, value=value), tempfile.TemporaryDirectory(prefix='s18-final-busy-refusal-') as temporary:
                root = Path(temporary)
                journey, transaction, audit = accepted_native_fixture(root, initial_busy=2, settled_busy=3, unpaused_poll=2)
                ref = audit[field]
                row = json.loads((root / ref['path']).read_bytes())
                request = json.loads((root / f"resident-1/inbox/{row['sequence']:06}.json").read_bytes())
                if changed == 'suffix':
                    row['label'] = request['label'] = 'primary-27-accepted-native-' + value
                elif changed == 'status':
                    row['outcome']['result']['response']['status'] = value
                else:
                    row['sequence'] = request['sequence'] = value
                    ref['path'] = f'resident-1/results/{value:06}.json'
                row['request_sha256'] = write(root / f"resident-1/inbox/{row['sequence']:06}.json", request)
                ref['sha256'] = write(root / ref['path'], row)
                write(root / 'native-claim-reconciliation-0027.json', audit)
                with patch.multiple(final, ROOT=root, R3=root), self.assertRaisesRegex(RuntimeError,
                        'ACCEPTED_NATIVE_CURRENT_CONTROL|ACCEPTED_NATIVE_CURRENT_RESPONSE|ACCEPTED_NATIVE_SETTLED_QUERY_LABEL|ACCEPTED_NATIVE_QUERY_BEFORE_NORMAL_RESUME'):
                    final._accepted_native_claim_association(journey, final.Inputs(), transaction)

    def test_r3_selected_scheduling_window_pins_use_and_active_cleanup_without_rewriting_original(self):
        with tempfile.TemporaryDirectory(prefix='s18-final-scheduling-') as temporary:
            root = Path(temporary)
            original = dict(path=str(root / 'operational-windows/window-0001.json'),
                sha256=write(root / 'operational-windows/window-0001.json', dict(deadline_monotonic_ns=100)))
            active = dict(started_monotonic_ns=200, deadline_monotonic_ns=300)
            ref = dict(path=str(root / 'operational-windows/window-0002.json'),
                sha256=write(root / 'operational-windows/window-0002.json', active))
            value = dict(selected(root), sequence=30, scheduling_window=ref)
            journey = Journey(continuation_selection=value, continuation_path=root / 'live-continuations/selected.json',
                continuation_sha256='a' * 64)
            context = dict(window_path=original['path'], window_sha256=original['sha256'], parent_sha256='b' * 64,
                parent=dict(deadline_monotonic_ns=100), active_window=active, active_window_path=ref['path'],
                active_window_sha256=ref['sha256'], active_window_chain=[original, ref])
            use = dict(schema='cec-swaps-s18-r3-funded-use-v1', root=str(root), ordinal=30, scheduling_window=ref,
                selection=dict(path=str(journey.continuation_path), sha256=journey.continuation_sha256),
                parent_sha256=context['parent_sha256'], window_sha256=original['sha256'])
            use_path = root / 'live-uses/use-0030.json'
            write(use_path, use)
            cleanup = dict(operational_window_sha256=ref['sha256'], operational_deadline_monotonic_ns=300,
                original_parent_deadline_ns=100, cleanup_finished_monotonic_ns=299)
            authority = SimpleNamespace(validate_cleanup=lambda selected_root, scheduling_window: context)
            original_bytes = Path(original['path']).read_bytes()
            with patch.multiple(final, ROOT=root, R3=root), patch.object(sys.modules[__name__], 'authority', authority, create=True):
                self.assertIsNone(final._r3_scheduling_inputs(Journey(continuation_selection=selected(root)), final.Inputs()))
                for invalid in (None, {**ref, 'path': str(root.parent / 'r2/operational-windows/window-0002.json')}):
                    with self.subTest(invalid=invalid), self.assertRaisesRegex(RuntimeError, 'R3_SCHEDULING_SELECTION|R3_SCHEDULING_PATH'):
                        final._r3_scheduling_inputs(Journey(continuation_selection={**value, 'scheduling_window': invalid}),
                            final.Inputs())
                inputs = final.Inputs()
                association = final._r3_scheduling_inputs(journey, inputs, cleanup)
                self.assertEqual(association['window'], ref)
                self.assertEqual(association['original_window'], original)
                self.assertEqual(len(inputs.files), 3)
                for changed in (dict(original_parent_deadline_ns=300), dict(operational_deadline_monotonic_ns=100),
                        dict(cleanup_finished_monotonic_ns=301), dict(operational_window_sha256=original['sha256'])):
                    with self.subTest(changed=changed), self.assertRaisesRegex(RuntimeError, 'ACTUAL_R3_SCHEDULING_WINDOW_CLEANUP'):
                        final._r3_scheduling_inputs(journey, final.Inputs(), {**cleanup, **changed})
                write(use_path, {**use, 'scheduling_window': original})
                with self.assertRaisesRegex(RuntimeError, 'R3_SCHEDULING_CONSUMED_USE'):
                    final._r3_scheduling_inputs(journey, final.Inputs(), cleanup)
                write(use_path, use)
                write(Path(ref['path']), {**active, 'changed': True})
                with self.assertRaisesRegex(RuntimeError, 'R3_SCHEDULING_WINDOW_PIN'):
                    final._r3_scheduling_inputs(journey, final.Inputs(), cleanup)
                self.assertEqual(Path(original['path']).read_bytes(), original_bytes)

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




class DetachedVerifierCorrection(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.folder=Path(self.temp.name);self.root=self.folder/'r3';self.root.mkdir()
        self.source=self.folder/'source';self.source.mkdir();self.support=self.folder/'swaps-s01-support';self.support.mkdir()
        self.old_raw={'scripts/swaps_s18_final.py':b'original accounting code',
            'scripts/test_swaps_s18_final.py':b'original accounting checks','crates/compiled.rs':b'unchanged compiled source',
            'Cargo.lock':b'original compiled lock'}
        for name,raw in self.old_raw.items():
            file=self.source/name;file.parent.mkdir(parents=True,exist_ok=True);file.write_bytes(raw)
        self.old=dict(final.VERIFIER_CORRECTION_SOURCE,source_files={name:dict(sha256=digest(raw),bytes=len(raw))
            for name,raw in self.old_raw.items() if name!='Cargo.lock'},cargo_locks={'Cargo.lock':digest(self.old_raw['Cargo.lock'])})
        for name in final.VERIFIER_CORRECTION_FILES:(self.source/name).write_bytes(b'corrected verifier-only '+name.encode())
        self.original=dict(self.old)
        self.selected=dict(schema='cec-swaps-s18-r3-funded-continuation-v1',sequence=42,
            root=str(self.root),parent_sha256='',window_sha256='b'*64,scheduling_window=dict(path='original-window',sha256='c'*64),
            terminal_observations=dict(bob='actual-Bob',carol='actual-Carol'),captured_financial=dict(fund='actual-Fund',claim='actual-Claim'),
            corrected_source=self.old,host_correction=dict(sha256='d'*64),controller_correction=dict(sha256='e'*64),
            provider_correction=dict(worker=dict(path=str(self.folder/'objects'/('f'*64)),sha256_hex='f'*64)))
        parent=dict(source=self.original,native_genesis_sha256='1'*64)
        self.selected['parent_sha256']=write(self.root/'controller-parent.json',parent)
        self.selected_sha=write(self.root/'live-continuations/selection-0042-fixture.json',self.selected)
        self.selection_path=self.root/'live-continuations'/f'selection-0042-{self.selected_sha[:16]}.json'
        (self.root/'live-continuations/selection-0042-fixture.json').rename(self.selection_path)
        self.journey=SimpleNamespace(continuation_selection=self.selected,continuation_path=self.selection_path,
            continuation_sha256=self.selected_sha,provenance=self.original,cleanup_result_path=self.root/'cleanup-primary-42.json')
        self.manifest_path=self.root/'verifier-corrections/correction-0042.json'
        self.inputs=None
        for patcher in (patch.object(final,'ROOT',self.root),patch.object(final,'R3',self.root),
                patch.object(final,'C',self.source),patch.object(final,'VERIFIER_CORRECTION_SELECTION_SHA256',self.selected_sha),
                patch.object(final.subprocess,'check_output',side_effect=self.git)):
            patcher.start();self.addCleanup(patcher.stop)
        files=final._verifier_required_files(self.selection_path)
        for name in files:
            if not (self.root/name).exists():write(self.root/name,{})
        native=dict(canonical_path=str(self.root/'native'),engine_genesis_sha256='1'*64,config_hash_hex='2'*64,
            binaries=dict(generator=dict(file='bin/cec-lab',sha256=digest(b'original replay generator'))))
        write(self.root/'native/manifest.json',native)
        write(self.root/'native/pndr-local-authorization.json',dict(schema_version='cec-swaps-s18-local-network-authorization-v1',
            engine_genesis_sha256_hex='1'*64,config_hash_hex='2'*64))
        write(self.root/'journey-completion.json',dict(checked_height=1481))
        write(self.root/'live-uses/use-0042.json',dict(schema='cec-swaps-s18-r3-funded-use-v1',root=str(self.root),ordinal=42,
            selection=dict(path=str(self.selection_path),sha256=self.selected_sha),parent_sha256=self.selected['parent_sha256'],
            window_sha256='b'*64,scheduling_window=self.selected['scheduling_window']))
        write(self.root/'captures/s18-final-signed-replay/process.json',dict(argv=[str(self.root/'native/bin/cec-lab'),
            '__replay',str(self.root/'native'),str(self.root/'history'),'1481']))
        write(self.root/'captures/s18-final-signed-replay/wait.json',dict(actual_exit=0,timed_out=False))
        write(self.root/'captures/s18-final-signed-replay/stdout',dict(status='VERIFIED_SIGNED_FULL_REPLAY',height=1481))
        binaries={}
        for name,ref in final._verifier_binary_refs({'native/manifest.json':native},self.selected).items():
            file=Path(ref['path']);file.parent.mkdir(parents=True,exist_ok=True)
            raw=b'original replay generator' if name=='native/generator' else ('actual '+name).encode()
            file.write_bytes(raw);file.chmod(0o444)
            # Fixture selected object IDs match real bytes through the normal
            # independent digest check; there is no executable or service.
            if name!='native/generator':
                new=file.with_name(digest(raw));file.rename(new)
                if name in ('host','controller'):self.selected[name+'_correction']['sha256']=digest(raw)
                else:self.selected['provider_correction']['worker']=dict(path=str(new),sha256_hex=digest(raw))
        # Repin immutable selection/use because fixture object hashes are now known.
        old_path=self.selection_path
        self.selected_sha=write(old_path,self.selected)
        self.selection_path=old_path.with_name(f'selection-0042-{self.selected_sha[:16]}.json');old_path.rename(self.selection_path)
        self.journey.continuation_path=self.selection_path;self.journey.continuation_sha256=self.selected_sha
        self.extra_pin=patch.object(final,'VERIFIER_CORRECTION_SELECTION_SHA256',self.selected_sha)
        self.extra_pin.start();self.addCleanup(self.extra_pin.stop)
        use=json.loads((self.root/'live-uses/use-0042.json').read_bytes());use['selection']=dict(path=str(self.selection_path),sha256=self.selected_sha)
        write(self.root/'live-uses/use-0042.json',use)
        files=final._verifier_required_files(self.selection_path)
        for name,ref in final._verifier_binary_refs({'native/manifest.json':native},self.selected).items():
            binaries[name]=dict(ref,bytes=Path(ref['path']).stat().st_size)
        self.record=dict(schema='cec-swaps-s18-retained-verifier-correction-v1',root=str(self.root),sequence=42,
            selection=dict(path=str(self.selection_path),sha256=self.selected_sha),original_source=final.VERIFIER_CORRECTION_SOURCE,
            current_source=dict(source_head='3'*40,source_tree='4'*40,support_head='5'*40,patch_sha256=digest(b'verifier patch')),
            correction_files={name:dict(sha256=digest((self.source/name).read_bytes()),bytes=(self.source/name).stat().st_size)
                              for name in final.VERIFIER_CORRECTION_FILES},
            files={name:dict(sha256=digest((self.root/name).read_bytes()),bytes=(self.root/name).stat().st_size) for name in files},binaries=binaries)
        self.sha=write(self.manifest_path,self.record)
        self.changed=['scripts/swaps_s18_final.py','scripts/test_swaps_s18_final.py',final.VERIFIER_SOURCE_DOCUMENT]

    def git(self,argv,*,cwd,**kwargs):
        args=argv[1:]
        if args[0]=='rev-parse':
            expected=('5'*40 if Path(cwd)==self.support else '3'*40 if args[1]=='HEAD' else
                      '4'*40 if args[1]=='HEAD^{tree}' else final.VERIFIER_CORRECTION_SOURCE['source_tree'])
            return expected.encode()+b'\n'
        if args[:2]==['diff','--binary']:return b'verifier patch'
        if args[:2]==['diff','--name-only']:return (final.VERIFIER_SUPPORT_DOCUMENT+'\n' if Path(cwd)==self.support else '\n'.join(self.changed)+'\n').encode()
        if args[:2]==['cat-file','blob']:return self.old_raw[args[2].split(':',1)[1]]
        raise AssertionError(argv)

    def load(self):
        self.inputs=final.Inputs()
        return final._load_verifier_correction(self.journey,self.inputs,self.manifest_path,self.sha)

    def test_detached_correction_preserves_executed_source_and_reuses_successful_replay(self):
        context=self.load()
        source=final._bindings(self.journey,self.inputs.values,context)
        self.assertEqual(source,{key:self.original[key] for key in ('source_head','source_tree','support_head','design_head')})
        self.assertEqual(context['manifest']['original_source'],final.VERIFIER_CORRECTION_SOURCE)
        self.assertEqual(self.inputs.values['captures/s18-final-signed-replay/wait.json']['actual_exit'],0)

    def test_legitimate_first_read_atime_is_not_a_source_or_authority_change(self):
        info=self.manifest_path.stat();os.utime(self.manifest_path,ns=(1,info.st_mtime_ns))
        for pin in self.record['binaries'].values():
            file=Path(pin['path']);info=file.stat();os.utime(file,ns=(1,info.st_mtime_ns))
        self.load()

    def test_changed_sdk_replay_and_final_inputs_refuse(self):
        for name in ('host','replay','input'):
            with self.subTest(name=name):
                path=(Path(self.record['binaries']['host']['path']) if name=='host' else
                    self.root/('captures/s18-final-signed-replay/stdout' if name=='replay' else 'journey-completion.json'))
                raw=path.read_bytes();mode=path.stat().st_mode&0o777;path.chmod(0o600)
                path.write_bytes(b'changed');path.chmod(mode)
                with self.assertRaises((RuntimeError,json.JSONDecodeError)):self.load()
                path.chmod(0o600);path.write_bytes(raw);path.chmod(mode)

    def test_changed_lock_compiled_source_or_extra_code_refuse(self):
        context=self.load()
        for name,code in (('Cargo.lock','UNCHANGED_COMPILED_LOCK'),('crates/compiled.rs','UNCHANGED_EXECUTED_SOURCE'),
                          ('scripts/swaps_s18_final.py','CORRECTION_CODE_CHANGED')):
            with self.subTest(name=name):
                path=self.source/name;raw=path.read_bytes();path.write_bytes(b'changed code')
                with self.assertRaisesRegex(RuntimeError,code):final._bindings(self.journey,self.inputs.values,context)
                path.write_bytes(raw)
        self.changed.append('crates/unlisted.rs')
        with self.assertRaisesRegex(RuntimeError,'ONLY_SOURCE_CHANGE'):final._bindings(self.journey,self.inputs.values,context)

    def test_wrong_correction_path_and_missing_successful_replay_cannot_spawn(self):
        with self.assertRaisesRegex(RuntimeError,'CORRECTION_PATH'):
            final._load_verifier_correction(self.journey,final.Inputs(),self.manifest_path.with_name('other.json'),self.sha)
        (self.root/'captures/s18-final-signed-replay/wait.json').unlink()
        with self.assertRaises(FileNotFoundError):self.load()


if __name__ == '__main__':
    unittest.main()
