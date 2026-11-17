#!/usr/bin/env python3
"""S18 finite final joins; the caller owns services, approvals and cleanup.

collect(..., observations=...) consumes actual terminal observations made before
owner Stop. Initial/final arguments are the three snapshots or their exact paths.
verify(journey) runs one normal signed replay after cleanup. Neither function
opens a source wallet, dispatches a financial command or starts a service.
"""
from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import time

import swaps_s18_accounting as accountant

C = Path(__file__).resolve().parents[1]
_roots_spec = importlib.util.spec_from_file_location('s18_final_roots', Path(__file__).with_name('swaps_s18_roots.py'))
_roots = importlib.util.module_from_spec(_roots_spec)
_roots_spec.loader.exec_module(_roots)
C, R2, R3 = _roots.C, _roots.R2, _roots.R3
ROOT = _roots.selected_root()
DESIGN = '4a673c87f0e84fb5ffa4fa323fb8faefa9110cbf'
PRIMARY_WINDOW_AUTHORIZATION_SHA256 = '9447e519bb3be6426d7a6125a21ad6b46b6e91e24409fbd7bce51dcdadb01a0c'
PRIMARY_ADDITIONAL_AUTHORIZATION_SHA256 = '7acc5664e91854ab1bd10cc038c985cf75663c74b9019fcbf909b1db72766638'


def need(value, code):
    if not value:
        raise RuntimeError('S18_FINAL_' + code)


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        need(key not in result, 'DUPLICATE_JSON_FIELD')
        result[key] = value
    return result


def _digest(raw):
    return hashlib.sha256(raw).hexdigest()


class Inputs:
    """One bounded read per selected immutable DATA file within this join."""
    def __init__(self):
        self.files, self.values = {}, {}

    def read(self, path):
        path = Path(path)
        if not path.is_absolute():
            path = ROOT / path
        external_grant = ROOT == R2 and path == ROOT.parent / 'fresh-attempts/primary-0005.json'
        need((path.is_relative_to(ROOT) or external_grant) and path.resolve(strict=True) == path, 'EXACT_INPUT_PATH')
        relative = str(path if external_grant else path.relative_to(ROOT))
        if relative not in self.values:
            info = path.lstat()
            need(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
                 and stat.S_IMODE(info.st_mode) in (0o400, 0o600) and info.st_nlink == 1
                 and info.st_size <= (2 * 1024 * 1024 if external_grant else 64 * 1024 * 1024), 'PRIVATE_SELECTED_INPUT')
            raw = path.read_bytes()
            value = json.loads(raw, object_pairs_hook=_pairs)
            self.files[relative] = dict(sha256=_digest(raw), bytes=len(raw))
            self.values[relative] = value
        return self.values[relative]


def _save(name, value):
    raw = json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()
    fd = os.open(ROOT / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as output:
        output.write(raw)
        output.flush()
        os.fsync(output.fileno())
    return _digest(raw)


class Bytes:
    """Read only the maintained S06-capacity handover DATA associations.

    These checks do not replace the compiled producer's signature/authority
    validation or the normal replay's monetary and native receipt verification.
    """
    def __init__(self, raw, tag=b''):
        need(type(raw) is bytes and raw.startswith(tag), 'HANDOVER_DATA_TAG')
        self.raw, self.at = raw, len(tag)

    def take(self, size):
        need(0 <= size <= len(self.raw) - self.at, 'HANDOVER_DATA_LENGTH')
        result = self.raw[self.at:self.at + size]
        self.at += size
        return result

    def number(self, size):
        return int.from_bytes(self.take(size), 'little')

    def blob(self):
        return self.take(self.number(4))

    def end(self):
        need(self.at == len(self.raw), 'HANDOVER_DATA_TRAILING')


def _blob(raw):
    return len(raw).to_bytes(4, 'little') + raw


def _claim(reader):
    kind = reader.number(1)
    need(kind in (1, 2, 3, 4), 'AUTHORITY_CLAIM_KIND')
    reader.take(32 + (8 if kind in (2, 4) else 0))


def _projection(raw, transaction, nullifiers):
    r = Bytes(raw, b'CEC-HANDOVER-SAFETY-v3\0')
    r.take(17)  # reserve count, obligated leaves and halt observation
    facts, restrictions = [], set()
    for _ in range(r.number(4)):
        tx = r.take(32).hex()
        nfs = [r.take(32).hex() for _ in range(r.number(1))]
        has_authority = r.number(1)
        need(has_authority in (0, 1), 'FACT_AUTHORITY_FLAG')
        if has_authority:
            _claim(r)
        outputs = r.number(1)
        if tx == transaction:
            need(set(nfs) == set(nullifiers) and len(nfs) == len(nullifiers) and outputs == 2,
                 'CARRIED_FUND_FACT')
            facts.append(tx)
    for _ in range(r.number(4)):
        kind, scope = r.number(1), r.number(1)
        need(scope in (0, 1), 'RESTRICTION_SCOPE')
        nf = r.take(32).hex() if scope == 0 else None
        if scope == 1:
            _claim(r)
        owner = r.take(32).hex()
        if owner == transaction and nf is not None and kind in (1, 2, 3, 5):
            restrictions.add(nf)
    # Remaining intents and conditional rows are owned by the compiled decoder.
    return bool(facts), restrictions


def _replay_authority(tag, replay, nodes):
    height = tag['effective_height']
    rows = [row for row in replay['staking']['funding_records'] if row['height'] == height]
    need(type(height) is int and height > 0 and len(rows) == 1, 'REPLAY_AUTHORITY_HEIGHT')
    funding = rows[0]
    powers = funding['effective']
    need(len(nodes) == len(powers) == 4
         and len({row['pool_id_hex'] for row in powers}) == len(powers)
         and len({row['consensus_hex'] for row in powers}) == len(powers)
         and len({node['pool_id_hex'] for node in nodes}) == len(nodes)
         and len({node['cec_public_key_hex'] for node in nodes}) == len(nodes)
         and len({node['comet_public_key_hex'] for node in nodes}) == len(nodes), 'REPLAY_AUTHORITY_FIXED_SLOTS')
    snapshot = bytes.fromhex(funding['authority_hex'])
    need(len(snapshot) == 32 and snapshot != bytes(32), 'REPLAY_AUTHORITY_SNAPSHOT')
    weighted = b'CEC-DPOS-WEIGHTED-AUTHORITY-v1\0' + height.to_bytes(8, 'little') + snapshot + len(nodes).to_bytes(8, 'little')
    for node in nodes:
        power = next((row for row in powers if row['pool_id_hex'] == node['pool_id_hex']), None)
        key = bytes.fromhex(node['cec_public_key_hex'])
        need(power is not None and power['consensus_hex'] == node['comet_public_key_hex']
             and type(power['power']) is int and 0 < power['power'] < 2**64 and len(key) == 32,
             'REPLAY_AUTHORITY_POOL_KEY_POWER')
        weighted += key + power['power'].to_bytes(8, 'little')
    # funding.authority_hex is the immutable staking snapshot identity. The
    # certificate roster additionally binds its effective height and descriptor
    # ordered financial keys/powers (Roster::from_weighted_keys).
    need(_digest(weighted) == bytes(tag['identity']).hex(), 'REPLAY_WEIGHTED_CERTIFICATE_AUTHORITY')
    return funding


def _source_authority(reserve, source, predecessor, replay, nodes):
    # A carried certificate may predate the immediate handover predecessor.
    # Match the maintained certificate tag layout and authenticated historical
    # snapshot; native consumers still verify its signatures with that roster.
    height = source['effective_height']
    identity = bytes(source['identity'])
    need(0 < height <= predecessor['effective_height'] and len(identity) == 32
         and len(reserve) >= 41 and reserve[0] == 0x81
         and reserve[1:9] == height.to_bytes(8, 'little') and reserve[9:41] == identity,
         'EXACT_HISTORICAL_RESERVE_AUTHORITY')
    _replay_authority(source, replay, nodes)


def _carry(values, replay, completion):
    held, pin, handover, boundary = (values[n] for n in ('held-fund.json', 'held-fund-identities.json',
        'held-handover.json', 'dpos-effective-boundary.json'))
    fund = values['results/native-fund-financial.json']
    candidate = base64.b64decode(held['candidate_b64'], validate=True)
    reserve = base64.b64decode(held['reserve_b64'], validate=True)
    need(held['schema'] == 'cec-swaps-s18-held-fund-v1' and candidate and reserve
         and held['transaction_hex'] == fund['transaction'] == completion['native_transactions'][0]
         and _digest(candidate) == pin['candidate_sha256'] == fund['candidate_sha256']
         and _digest(reserve) == pin['old_reserve_sha256'] and fund['fee'] == 1
         and len(fund['proof_sha256']) == 64, 'SAME_HELD_CANDIDATE_PROOF_AND_OLD_RESERVE')
    manifest = handover['manifest']
    old, target = manifest['old_members'], manifest['target_members']
    permit = values['native/pndr-local-authorization.json']
    nodes = permit['nodes']
    need(len(old) == len(target) == len(nodes) == 4
         and [r['cec_key_hex'] for r in old] == [r['cec_key_hex'] for r in target]
         and {r['cec_key_hex'] for r in old} == {r['cec_public_key_hex'] for r in nodes}, 'SAME_KEYS_ACTUAL_POWER_TRANSITION')
    _source_authority(reserve, held['source_authority'], manifest['old_authority'], replay, nodes)
    # Commission issuance and real subsidies may also move backing between the
    # two cuts. Authenticate the actual vector; do not subtract an exit from an
    # old power vector as though no intervening funded rewards existed.
    need([r['power'] for r in old] != [r['power'] for r in target]
         and all(r['power'] > 0 for r in target), 'REAL_COMMITTED_POWER_REWEIGHT')
    reports = [base64.b64decode(raw, validate=True) for raw in handover['reports_b64']]
    need(len(reports) == 4 and bytes.fromhex(manifest['manifest_hex'])
         == b'CEC-HANDOVER-MANIFEST-v2\0' + b'\x04' + b''.join(_blob(r) for r in reports), 'EXACT_ALL_OLD_REPORTS')
    carried, restricted, transitions, signers = False, set(), set(), []
    for raw in reports:
        r = Bytes(raw, b'CEC-HANDOVER-REPORT-v2\0')
        transitions.add(r.blob())
        signers.append(r.number(4))
        need(r.number(8) > 0, 'ORIGINAL_REPORT_CUT')
        has_fact, restrictions = _projection(r.blob(), held['transaction_hex'], fund['inputs'])
        restricted.update(restrictions)
        for _ in range(r.number(4)):
            dependency = Bytes(r.blob(), b'CEC-P4-DEPENDENCY-1\0')
            payment = dependency.blob()
            certs = {}
            for _ in range(dependency.number(1)):
                phase = dependency.number(1)
                need(phase not in certs, 'DUPLICATE_DEPENDENCY_CERTIFICATE')
                certs[phase] = dependency.blob()
            dependency.end()
            if payment == candidate:
                need(has_fact, 'DEPENDENCY_RETAINS_OWN_FACT')
                carried |= certs.get(1) == reserve
        r.take(64)
        r.end()
    need(signers == [0, 1, 2, 3] and transitions
         == {base64.b64decode(handover['transition']['transition_b64'], validate=True)} and carried
         and set(fund['inputs']) <= restricted, 'EXACT_ORIGINAL_DEPENDENCY_AND_RESTRICTIONS')
    acks = [base64.b64decode(raw, validate=True) for raw in handover['acks_b64']]
    encoded_manifest = bytes.fromhex(manifest['manifest_hex'])
    need(len(acks) == 4 and bytes.fromhex(handover['completion']['completion_hex'])
         == b'CEC-HANDOVER-COMPLETE-v2\0' + _blob(encoded_manifest) + b'\x04' + b''.join(_blob(a) for a in acks),
         'EXACT_ALL_TARGET_ACKS')
    exit_effect = next(e for e in values['dpos-effects.json']['dpos_effects'] if e['action'] == 'RequestExit')
    record = next(r for r in replay['monetary_records'] if r['transaction'] == exit_effect['transaction'])
    fund_record = next(r for r in replay['monetary_records'] if r['transaction'] == fund['transaction'])
    need(boundary['transaction'] == record['transaction'] and boundary['inclusion_height'] == record['height']
         and boundary['effective_height'] == record['height'] + 2
         and boundary['actually_observed_height'] >= boundary['effective_height']
         and fund_record['height'] >= boundary['effective_height']
         and handover['original_transaction'] == fund['transaction']
         and handover['withheld_ack_index'] == 3 and handover['after_height'] >= handover['before_height'] + 2
         and 0 < handover['completed_monotonic_ns'] - handover['withhold_started_monotonic_ns'] <= 120 * 10**9
         and len(handover['states_while_withheld']) == len(handover['states_after_native_progress']) == 4
         and all(row['financial_ready'] is False for row in handover['states_while_withheld']
                 + handover['states_after_native_progress']), 'REAL_H_PLUS_TWO_AND_CLOSED_WITHHOLD')
    mapping = {n['cec_public_key_hex']: n['comet_public_key_hex'] for n in nodes}
    for tag, members in ((manifest['old_authority'], old), (manifest['target_authority'], target)):
        funding = _replay_authority(tag, replay, nodes)
        need({r['consensus_hex']: r['power'] for r in funding['effective']}
             == {mapping[r['cec_key_hex']]: r['power'] for r in members}, 'REPLAY_AUTHENTICATED_HANDOVER_ROSTER')
    return dict(candidate_sha256=pin['candidate_sha256'], old_reserve_sha256=pin['old_reserve_sha256'],
                original_fund=fund['transaction'], exit_transaction=record['transaction'],
                effective_height=boundary['effective_height'], manifest_root=manifest['root_hex'],
                source_authority=held['source_authority'], immediate_predecessor_authority=manifest['old_authority'],
                scope='exact producer-byte joins; native/signature authentication belongs to normal consumers')


def _snapshot(inputs, rows, label):
    need(len(rows) == 3, 'THREE_SELECTED_SNAPSHOTS')
    paths, checked = [], []
    for n, row in enumerate(rows):
        default = (ROOT / 'recovery-results' if n == 1 and label == 'final' else ROOT) / f's18-{label}-reopened-owner-{n}-snapshot.json'
        path = Path(row) if isinstance(row, (str, Path)) else default
        value = inputs.read(path)
        need(isinstance(row, (str, Path)) or value == row, 'ACTUAL_SNAPSHOT_BYTES')
        need(value['owner'] == ('p', 'q', 'r')[n], 'SNAPSHOT_OWNER_ORDER')
        paths.append(str(path.relative_to(ROOT) if path.is_absolute() else path))
        checked.append(value)
    return paths, checked


def _terminal_evidence(journey, inputs):
    selected = getattr(journey, 'continuation_selection', None) or {}
    if 'terminal_observations' not in selected:
        return None
    paths = dict(bob='resident-1/results/000262.json', carol='resident-2/results/000113.json')
    need(_r3_funded_continuation(selected) and selected['sequence'] >= 41
         and selected['stage'] == 'accepted-native-claim-uncertain-before-payout'
         and type(selected.get('completed_payout')) is dict and selected['terminal_observations'] == paths,
         'RETAINED_TERMINAL_SELECTION')
    def pinned(path):
        value = inputs.read(path)
        need(inputs.files[path]['sha256'] == selected['retained'][path], 'RETAINED_TERMINAL_PIN')
        return value
    use_path = 'live-uses/use-0040.json'
    use = pinned(use_path)
    ref = use['selection']; path = Path(ref['path'])
    need(use['schema'] == 'cec-swaps-s18-r3-funded-use-v1' and use['root'] == str(ROOT)
         and use['ordinal'] == 40 and use['parent_sha256'] == selected['parent_sha256']
         and path.parent == ROOT / 'live-continuations'
         and path.name == f"selection-0040-{ref['sha256'][:16]}.json", 'RETAINED_TERMINAL_ADMISSION')
    relative = str(path.relative_to(ROOT))
    original = pinned(relative)
    need(inputs.files[relative]['sha256'] == ref['sha256'] and _r3_funded_continuation(original)
         and original['sequence'] == 40 and 'terminal_observations' not in original
         and all(original.get(key) == selected.get(key) for key in (
             'stage', 'parent_sha256', 'native_fund_transaction', 'bitcoin_fund_transaction', 'trade_id_hex',
             'native_claim', 'native_candidate', 'native_settlement', 'completed_payout',
             'bitcoin_claim', 'bob_public_observation', 'manual_denial', 'cleanup_reconciliation')),
         'RETAINED_TERMINAL_ORIGINAL_CONTEXT')
    observations, files = {}, {use_path: inputs.files[use_path], relative: inputs.files[relative]}
    for owner, actor, number in ((1, 'bob', 262), (2, 'carol', 113)):
        for offset, action in ((0, 'swap'), (1, 'stop')):
            result_path = f'resident-{owner}/results/{number + offset:06}.json'
            request_path = f'resident-{owner}/inbox/{number + offset:06}.json'
            row, request = pinned(result_path), pinned(request_path)
            label = f'primary-40-terminal-external-{actor}' if offset == 0 else 'final-financial-owner-stop'
            need(row['schema'] == 'cec-swaps-s18-resident-result-v1' and row['owner'] == owner
                 and row['sequence'] == number + offset and row['label'] == request['label'] == label
                 and row['request_sha256'] == inputs.files[request_path]['sha256']
                 and request['schema'] == 'cec-swaps-s18-resident-request-v1'
                 and request['sequence'] == number + offset and request['action'] == action
                 and row['outcome']['ok'] is True, 'RETAINED_TERMINAL_OWNING_RECEIPT')
            result = row['outcome']['result']
            if offset:
                need(result == dict(state='STOP_REQUESTED'), 'RETAINED_TERMINAL_NORMAL_STOP')
            else:
                need(request['approve'] is True and request['operation'] == dict(op='external',
                     trade_id_hex=selected['trade_id_hex'], operation=dict(operation='abort')),
                     'RETAINED_TERMINAL_ORIGINAL_REQUEST')
                response = result['response']; swap = response['swap']; observation = swap['abort_observation']
                need(response['schema'] == 'cec-wallet-runtime-ipc-v1' and response['status'] == 'observed'
                     and response['error_code'] is None and swap['backend'] == 'bitcoin'
                     and swap['trade_id_hex'] == selected['trade_id_hex']
                     and observation['decision'] == 'native_resolved' and observation['financial_effects'] is False
                     and observation['native_funding_transaction_id_hex'] == selected['native_fund_transaction']
                     and observation['native_consumed_by_transaction_id_hex'] == selected['native_settlement']['transaction_id_hex'],
                     'RETAINED_TERMINAL_NATIVE_RESOLUTION')
                observations[actor] = swap
            files[result_path], files[request_path] = inputs.files[result_path], inputs.files[request_path]
    return dict(selection=original, selection_sha256=ref['sha256'], observations=observations, files=files)


def _recovery_association(journey, inputs):
    selected = getattr(journey, 'continuation_selection', None) or {}
    r3 = _r3_funded_continuation(selected)
    if not r3 and selected.get('schema') != 'cec-swaps-s18-recovery-continuation-v1':
        return None
    need(r3 or (ROOT == R2 and type(selected.get('sequence')) is int and 5 <= selected['sequence'] <= 20
         and selected.get('stage') == 'captured-inactive-recovery'
         and selected.get('root') == str(ROOT)), 'EXACT_RECOVERY_CONTINUATION')
    paths = dict(package_import='recovery-view/public-root/package-import.json',
        inactive_native_import='recovery-view/public-root/inactive-native-import.json')
    records, association = {}, {}
    for name, relative in paths.items():
        records[name] = inputs.read(relative)
        pin = inputs.files[relative]['sha256']
        need(pin == (selected['retained'][relative] if r3 else selected[name + '_sha256']),
             'ORIGINAL_INACTIVE_IMPORT_PIN')
        association[name] = dict(path=relative, sha256=pin)
    package, inactive = records['package_import'], records['inactive_native_import']
    need(package['inactive'] is True and package['fence_or_signature_or_dispatch'] is False
         and package['source_denial']['original_sources_denied'] is True,
         'ORIGINAL_SWAP_IMPORT_INACTIVE')
    need(inactive['actors'] == 0 and inactive['financial_operations'] == 0
         and inactive['fence'] is False, 'ORIGINAL_NATIVE_IMPORT_INACTIVE')
    if r3:
        need(Path(journey.recovery_view.public_root) == ROOT / f"recovery-view-live-{selected['sequence']:04}/public-root",
             'CURRENT_RESTORED_VIEW_PATH')
        activation_path = ROOT / 'recovery-view/public-root/native-activation-complete.json'
    else:
        activation_path = Path(journey.recovery_view.result_path('native-activation-complete.json'))
        expected_view = ROOT / f"recovery-view-primary-{selected['sequence']:02}"
        need(activation_path == expected_view / 'public-root/native-activation-complete.json',
             'CURRENT_RECOVERY_ACTIVATION_PATH')
    activation = inputs.read(activation_path)
    need(activation['disk_reopened'] is True and type(activation['writer_generation']) is int
         and activation['writer_generation'] > 0 and activation['actors_started'] == 0,
         'CURRENT_RECOVERY_ACTIVATION')
    relative = str(activation_path.relative_to(ROOT))
    if r3:
        need(inputs.files[relative]['sha256'] == selected['retained'][relative], 'ORIGINAL_ACTIVATION_PIN')
    association['activation'] = dict(path=relative, sha256=inputs.files[relative]['sha256'])
    if r3:
        terminal = _terminal_evidence(journey, inputs)
        evidence_sequence = 40 if terminal is not None else selected['sequence']
        evidence_sha = terminal['selection_sha256'] if terminal is not None else journey.continuation_sha256
        relative = ('recovery-protection-ready.json' if evidence_sequence < 24 else
                    f'recovery-protection-ready-{evidence_sequence:04}.json')
        readiness = inputs.read(relative)
        if terminal is not None:
            need(inputs.files[relative]['sha256'] == selected['retained'][relative], 'RETAINED_TERMINAL_READINESS_PIN')
        need(readiness['schema'] == 'cec-swaps-s18-protective-ready-v1'
             and readiness['actual_open_resident'] is True
             and readiness['activation_sha256'] == association['activation']['sha256']
             and readiness['final_selection_sha256'] == selected['retained']['recovery-inputs/final-selection.json'],
             'SAME_CURRENT_RESTORED_READINESS')
        if evidence_sequence >= 24:
            need(type(readiness['continuation_sequence']) is int
                 and readiness['continuation_sequence'] == evidence_sequence
                 and readiness['continuation_selection_sha256'] == evidence_sha
                 and readiness['original_parent_sha256'] == selected['parent_sha256'],
                 'CURRENT_CONTINUATION_READINESS')
        association['readiness'] = dict(path=relative, sha256=inputs.files[relative]['sha256'])
    return association


def _r3_funded_continuation(continuation):
    if continuation.get('schema') != 'cec-swaps-s18-r3-funded-continuation-v1':
        return False
    need(ROOT == R3 and continuation.get('root') == str(ROOT)
         and type(continuation.get('sequence')) is int and continuation['sequence'] >= 22
         and (continuation.get('stage') == 'restored-ready-before-claims'
              or (continuation.get('stage') == 'bitcoin-claim-confirmed-before-native-claim'
                  and continuation['sequence'] >= 25)
              or (continuation.get('stage') == 'public-secret-observed-manual-denial-before-native-review'
                  and continuation['sequence'] >= 26)
              or (continuation.get('stage') == 'accepted-native-claim-uncertain-before-payout'
                  and continuation['sequence'] >= 27)), 'EXACT_R3_FUNDED_CONTINUATION')
    return True


def _uses_renewal_window(continuation):
    if _r3_funded_continuation(continuation):
        return False
    need(not continuation or ROOT == R2, 'R2_CONTINUATION_SCOPE')
    return (continuation.get('schema') == 'cec-swaps-s18-controller-continuation-v1'
            and continuation.get('sequence', 0) > 5)


def _r3_source_supplement(journey, inputs):
    selected = getattr(journey, 'continuation_selection', None) or {}
    if not _r3_funded_continuation(selected):
        return
    path = Path(journey.continuation_path)
    need(path.parent == ROOT / 'live-continuations'
         and path.name == f"selection-{selected['sequence']:04}-{journey.continuation_sha256[:16]}.json",
         'R3_SOURCE_SUPPLEMENT_PATH')
    need(inputs.read(path) == selected
         and inputs.files[str(path.relative_to(ROOT))]['sha256'] == journey.continuation_sha256,
         'R3_SOURCE_SUPPLEMENT_PIN')
    for relative in ('operational-windows/window-0001.json', 'live-uses/use-0021.json',
                     'prelaunch-selection-0001.json'):
        inputs.read(relative)
        need(inputs.files[relative]['sha256'] == selected['retained'][relative], 'ORIGINAL_R3_ADMISSION_PIN')


def _confirmed_bitcoin_claim_association(journey, inputs):
    selected = getattr(journey, 'continuation_selection', None) or {}
    if not _r3_funded_continuation(selected) or selected['stage'] not in (
            'bitcoin-claim-confirmed-before-native-claim', 'public-secret-observed-manual-denial-before-native-review',
            'accepted-native-claim-uncertain-before-payout'):
        return None
    retained_observation = selected['stage'] in ('public-secret-observed-manual-denial-before-native-review',
                                               'accepted-native-claim-uncertain-before-payout')
    claim = selected['bitcoin_claim']
    paths = dict(prepare_result='results/primary-24-external-claim-prepare.json',
        sign_result='results/external-claim-sign.json', submit_result='results/external-claim-submit.json',
        terminal_result='results/external-terminal-external-claim.json', delivery_result='results/external-claim-delivery.json')
    need(set(claim) == set(paths) | {'attempt_id_hex', 'transaction_id_hex'}
         and all(claim[name] == path for name, path in paths.items()), 'ORIGINAL_BITCOIN_CLAIM_PATHS')
    for name in ('attempt_id_hex', 'transaction_id_hex'):
        value = claim[name]
        need(type(value) is str and len(value) == 64 and all(c in '0123456789abcdef' for c in value),
             'ORIGINAL_BITCOIN_CLAIM_ID')
    records, files = {}, {}
    for name, path in paths.items():
        records[name] = inputs.read(path)
        need(inputs.files[path]['sha256'] == selected['retained'][path], 'ORIGINAL_BITCOIN_CLAIM_PIN')
        files[name] = dict(path=path, sha256=inputs.files[path]['sha256'])
    terminal = records['terminal_result']
    need(terminal['owner'] == 2 and terminal['action'] == 'Claim'
         and terminal['attempt_id_hex'] == claim['attempt_id_hex']
         and terminal['transaction_id_hex'] == claim['transaction_id_hex']
         and bytes(terminal['canonical_charge']['transaction']).hex() == claim['transaction_id_hex']
         and terminal['canonical_charge']['paid'] == 1000
         and bytes(terminal['checked_delivery']['transaction']).hex() == claim['transaction_id_hex']
         and terminal['checked_delivery']['paid'] == 1000
         and terminal['checked_delivery']['principal_sats'] == 1000000, 'ORIGINAL_DELIVERED_BITCOIN_CLAIM')
    for name in ('prepare_result', 'sign_result', 'submit_result', 'delivery_result'):
        record = records[name]
        response = record['response']
        swap = response['swap']
        need(record['schema'] == 'cec-wallet-runtime-client-output-v1'
             and response['schema'] == 'cec-wallet-runtime-ipc-v1'
             and response['status'] == 'observed' and response['error_code'] is None
             and swap['trade_id_hex'] == selected['trade_id_hex'] and swap['backend'] == 'bitcoin',
             'OWNING_BITCOIN_CLAIM_RECEIPT')
        if name == 'prepare_result':
            need(swap['attempt_id_hex'] == claim['attempt_id_hex'], 'SAME_BITCOIN_CLAIM_ATTEMPT')
        elif name in ('sign_result', 'submit_result'):
            need(swap['transaction_id_hex'] == claim['transaction_id_hex'], 'SAME_BITCOIN_CLAIM_TRANSACTION')
        else:
            need(swap['checked_delivery'] == terminal['checked_delivery'], 'SAME_BITCOIN_CLAIM_DELIVERY')
    refusal = selected['bob_observe_refusal']
    need(refusal == 'resident-1/results/000019.json', 'ORIGINAL_BOB_OBSERVE_REFUSAL_PATH')
    refused = inputs.read(refusal)
    refusal_response = refused['outcome']['result']['response']
    need(inputs.files[refusal]['sha256'] == selected['retained'][refusal]
         and refused['schema'] == 'cec-swaps-s18-resident-result-v1'
         and refused['owner'] == 1 and refused['sequence'] == 19
         and refused['label'] == 'bob-public-secret' and refused['outcome']['ok'] is True
         and refusal_response['schema'] == 'cec-wallet-runtime-ipc-v1'
         and refusal_response['status'] == 'refused' and refusal_response['error_code'] == 'RUNTIME_REFUSED'
         and refusal_response['command_id'] is None and refusal_response['swap'] is None,
         'ORIGINAL_BOB_OBSERVE_REFUSAL')
    files['prior_bob_refusal'] = dict(path=refusal, sha256=inputs.files[refusal]['sha256'])
    label = 'primary-25-bob-public-secret' if retained_observation else f"primary-{selected['sequence']:02}-bob-public-secret"
    observation_path = selected['bob_public_observation']['result']
    path = Path(observation_path)
    need(type(observation_path) is str and str(path) == observation_path
         and path.parent == Path('resident-1/results') and path.stem.isdecimal()
         and int(path.stem) > 0 and path.name == f'{int(path.stem):06}.json'
         and selected['bob_public_observation'] == dict(label=label, result=observation_path),
         'CURRENT_BOB_OBSERVATION_PATH')
    sequence = int(path.stem)
    request_path = str(Path('resident-1/inbox') / path.name)
    request = inputs.read(request_path)
    observed = inputs.read(observation_path)
    if retained_observation:
        need(observation_path == 'resident-1/results/000021.json'
             and inputs.files[observation_path]['sha256'] == selected['retained'][observation_path]
             and inputs.files[request_path]['sha256'] == selected['retained'][request_path],
             'RETAINED_BOB_PUBLIC_OBSERVATION_PIN')
    need(request['schema'] == 'cec-swaps-s18-resident-request-v1'
         and type(request['sequence']) is int and request['sequence'] == sequence and request['label'] == label
         and request['action'] == 'swap' and request['approve'] is True
         and request['operation'] == dict(op='external', trade_id_hex=selected['trade_id_hex'], operation=dict(operation='observe'))
         and observed['schema'] == 'cec-swaps-s18-resident-result-v1'
         and type(observed['owner']) is int and observed['owner'] == 1
         and type(observed['sequence']) is int and observed['sequence'] == sequence
         and observed['label'] == label and observed['request_sha256'] == inputs.files[request_path]['sha256']
         and observed['outcome']['ok'] is True, 'CURRENT_BOB_OBSERVATION_REQUEST')
    response = observed['outcome']['result']['response']
    swap = response['swap']
    need(response['schema'] == 'cec-wallet-runtime-ipc-v1'
         and response['status'] == 'observed' and response['error_code'] is None
         and swap['backend'] == 'bitcoin' and swap['trade_id_hex'] == selected['trade_id_hex']
         and swap['observed_preimage_transaction_id_hex'] == claim['transaction_id_hex'],
         'CURRENT_BOB_PUBLIC_SECRET_RECEIPT')
    files['bob_public_observation'] = dict(path=observation_path, sha256=inputs.files[observation_path]['sha256'])
    files['bob_public_request'] = dict(path=request_path, sha256=inputs.files[request_path]['sha256'])
    if retained_observation:
        refusal_path = 'manual-claim-refusal.json'
        need(selected['manual_denial'] == dict(report=refusal_path, observed=selected['bob_public_observation']),
             'SELECTED_ORIGINAL_MANUAL_DENIAL')
        refusal = inputs.read(refusal_path)
        need(inputs.files[refusal_path]['sha256'] == selected['retained'][refusal_path]
             and refusal['status'] == 'PASS' and refusal['monitor_enrolled'] is False
             and refusal['denied'] == dict(approved=False, dispatched=False, retained=False, state='OWNER_DENIED')
             and refusal['activity_before'] == refusal['activity_after'], 'ORIGINAL_MANUAL_CLAIM_DENIAL')
        stop_path = 'recovery-view-live-0025/public-root/s18-recovered-bob-stop.json'
        need(refusal['actor_stop_report'] == stop_path, 'ORIGINAL_MANUAL_DENIAL_STOP_PATH')
        stopped = inputs.read(stop_path)
        need(inputs.files[stop_path]['sha256'] == selected['retained'][stop_path] == refusal['actor_stop_report_sha256']
             and stopped['schema'] == 'cec-pndr-owner-runtime-v3' and stopped['outcome'] == 'stopped'
             and stopped['proof_jobs_started'] == 0 and stopped['unfinished_workers'] == 0
             and stopped['terminal_error'] is None, 'ORIGINAL_MANUAL_DENIAL_NO_PROOF')
        files['manual_claim_denial'] = dict(path=refusal_path, sha256=inputs.files[refusal_path]['sha256'])
        files['manual_claim_actor_stop'] = dict(path=stop_path, sha256=inputs.files[stop_path]['sha256'])
    return dict(attempt_id_hex=claim['attempt_id_hex'], transaction_id_hex=claim['transaction_id_hex'], files=files)


def _native_candidate_association(selected, inputs, original, transaction):
    if 'native_candidate' not in selected:
        return None
    candidate = selected['native_candidate']
    path, request_path = 'resident-1/results/000055.json', 'resident-1/inbox/000055.json'
    need(type(candidate) is dict and set(candidate) == {'transaction_id_hex', 'source_result'}
         and candidate['source_result'] == path and type(candidate['transaction_id_hex']) is str
         and len(candidate['transaction_id_hex']) == 64
         and all(c in '0123456789abcdef' for c in candidate['transaction_id_hex']), 'NATIVE_CANDIDATE_SELECTION')
    row, request = inputs.read(path), inputs.read(request_path)
    need(inputs.files[path]['sha256'] == selected['retained'][path]
         and inputs.files[request_path]['sha256'] == selected['retained'][request_path]
         and row['schema'] == 'cec-swaps-s18-resident-result-v1' and row['owner'] == 1 and row['sequence'] == 55
         and row['label'] == request['label'] == 'primary-31-accepted-native-query-5'
         and row['request_sha256'] == inputs.files[request_path]['sha256']
         and request['schema'] == 'cec-swaps-s18-resident-request-v1' and request['sequence'] == 55
         and request['action'] == 'query' and request['original_label'] == original['original_label']
         and row['outcome']['ok'] is True, 'NATIVE_CANDIDATE_SOURCE_RECEIPT')
    result = row['outcome']['result']; response = result['response']
    need(result['local_request_id'] == original['local_request_id']
         and result['command_request_sha256'] == original['command_request_sha256']
         and response['schema'] == 'cec-wallet-runtime-ipc-v1' and response['status'] == 'observed'
         and response['error_code'] is None and response['command_id'] == original['command_id_hex']
         and response['contact_payment']['operation']['transaction_id_hex'] == candidate['transaction_id_hex'],
         'NATIVE_CANDIDATE_SAME_ORIGINAL')
    need(transaction == candidate['transaction_id_hex'], 'NATIVE_CANDIDATE_SETTLED_TRANSACTION')
    return dict(transaction_id_hex=transaction, source_result=dict(path=path, sha256=inputs.files[path]['sha256']),
                source_request=dict(path=request_path, sha256=inputs.files[request_path]['sha256']))


def _accepted_native_claim_association(journey, inputs, transaction):
    selected = getattr(journey, 'continuation_selection', None) or {}
    if not _r3_funded_continuation(selected) or selected['stage'] != 'accepted-native-claim-uncertain-before-payout':
        return None
    original = selected['native_claim']
    command = hashlib.sha256(b'CEC-SWAPS-S18-P2\0native-claim').digest()[:16].hex()
    paths = dict(review='requests/native-claim-review.json', request='resident-1/inbox/000034.json',
        accepted_result='resident-1/results/000034.json', observed_query='resident-1/results/000035.json',
        failed_query='resident-1/results/000036.json')
    need(set(original) == set(paths) | {'command_id_hex', 'original_label', 'local_request_id', 'command_request_sha256'}
         and all(original[name] == path for name, path in paths.items())
         and original['command_id_hex'] == original['local_request_id'] == command
         and original['original_label'] == 'native-claim'
         and type(original['command_request_sha256']) is str and len(original['command_request_sha256']) == 64
         and all(c in '0123456789abcdef' for c in original['command_request_sha256']), 'ACCEPTED_NATIVE_ORIGINAL')
    # The controller reauthenticates retained review/request bytes. Keep those
    # hash-only here; decode only original result DATA and the current audit.
    references = {path: selected['retained'][path] for path in (*paths.values(),
        'resident-1/inbox/000035.json', 'resident-1/inbox/000036.json')}
    for pin in references.values():
        need(type(pin) is str and len(pin) == 64 and all(c in '0123456789abcdef' for c in pin), 'ACCEPTED_NATIVE_REFERENCE_PIN')
    for name, label, number in (('accepted_result', 'native-claim', 34),
            ('observed_query', 'native-claim-query-1', 35), ('failed_query', 'native-claim-query-2', 36)):
        path = paths[name]
        row = inputs.read(path)
        need(inputs.files[path]['sha256'] == references[path]
             and row['schema'] == 'cec-swaps-s18-resident-result-v1' and row['owner'] == 1
             and row['sequence'] == number and row['label'] == label
             and row['request_sha256'] == references[f'resident-1/inbox/{number:06}.json'], 'ACCEPTED_NATIVE_ORIGINAL_RECEIPT')
        if name == 'failed_query':
            need(row['outcome']['ok'] is False, 'ACCEPTED_NATIVE_ORIGINAL_UNCERTAINTY')
            continue
        result = row['outcome']['result']; response = result['response']
        need(row['outcome']['ok'] is True and result['local_request_id'] == original['local_request_id']
             and result['command_request_sha256'] == original['command_request_sha256']
             and response['schema'] == 'cec-wallet-runtime-ipc-v1' and response['command_id'] == command
             and response['error_code'] is None and response['status'] == ('accepted' if name == 'accepted_result' else 'observed')
             and not (response.get('swap') or {}).get('transaction_id_hex')
             and not ((response.get('contact_payment') or {}).get('operation') or {}).get('transaction_id_hex'),
             'ACCEPTED_NATIVE_ORIGINAL_NOT_SETTLEMENT')
    candidate = _native_candidate_association(selected, inputs, original, transaction)
    terminal = _terminal_evidence(journey, inputs)
    evidence_sequence = 40 if terminal is not None else selected['sequence']
    evidence_sha = terminal['selection_sha256'] if terminal is not None else journey.continuation_sha256
    prior = dict(path='cleanup-primary-26.json', sha256=selected['retained']['cleanup-primary-26.json'])
    need(selected['cleanup_reconciliation'] == dict(prior_cleanup=prior, required_mode='paused-owning-original-query'),
         'ACCEPTED_NATIVE_CLEANUP_CONTEXT')
    cleanup = inputs.read(prior['path'])
    need(inputs.files[prior['path']]['sha256'] == prior['sha256'] and cleanup['success'] is False
         and cleanup['native_stop_complete'] is True and bool(cleanup['owner_stop_errors']), 'PRIOR_CLEANUP_ERROR_PRESERVED')
    path = f'native-claim-reconciliation-{evidence_sequence:04}.json'
    audit = inputs.read(path)
    if terminal is not None:
        need(inputs.files[path]['sha256'] == selected['retained'][path], 'RETAINED_TERMINAL_RECONCILIATION_PIN')
    need(audit['schema'] == 'cec-swaps-s18-native-claim-reconciliation-v1' and audit['root'] == str(ROOT)
         and type(audit['sequence']) is int and audit['sequence'] == evidence_sequence
         and audit['original_command_id'] == command and audit['original_request_sha256'] == original['command_request_sha256']
         and audit['prior_cleanup'] == prior, 'ACCEPTED_NATIVE_RECONCILIATION_CONTEXT')
    def reference(ref, ready=False):
        relative = ref['path']; item = Path(relative)
        digits = item.stem.removeprefix('ready-') if ready else item.stem
        need(type(relative) is str and str(item) == relative and digits.isdecimal() and int(digits) > 0
             and item.parent == Path('resident-1' if ready else 'resident-1/results')
             and item.name == (f'ready-{int(digits):06}.json' if ready else f'{int(digits):06}.json'),
             'ACCEPTED_NATIVE_AUDIT_REFERENCE_PATH')
        row = inputs.read(relative)
        need(inputs.files[relative]['sha256'] == ref['sha256'], 'ACCEPTED_NATIVE_AUDIT_REFERENCE_PIN')
        if terminal is not None:
            need(inputs.files[relative]['sha256'] == selected['retained'][relative], 'RETAINED_TERMINAL_AUDIT_PIN')
        return row, int(digits), relative
    ready, first, _ = reference(audit['actual_current_ready'], ready=True)
    need(ready['schema'] == 'cec-swaps-s18-resident-ready-v1' and ready['owner'] == 1
         and ready['next_sequence'] == first and ready['managed_one_use_authority'] is True
         and ready['paused_start'] is True and ready['paused'] is True
         and ready['operation_selection_sha256'] == evidence_sha
         and ready['accepted_command_id_hex'] == command and ready['accepted_local_request_id'] == original['local_request_id']
         and ready['accepted_command_request_sha256'] == original['command_request_sha256'], 'ACCEPTED_NATIVE_PAUSED_READY')
    prefix = f'primary-{evidence_sequence:02}-accepted-native-'
    def control(ref, suffix, action, query=False):
        row, number, _ = reference(ref)
        request_path = f'resident-1/inbox/{number:06}.json'
        request = inputs.read(request_path)
        if terminal is not None:
            need(inputs.files[request_path]['sha256'] == selected['retained'][request_path], 'RETAINED_TERMINAL_AUDIT_REQUEST_PIN')
        need(row['schema'] == 'cec-swaps-s18-resident-result-v1' and row['owner'] == 1
             and row['sequence'] == number and row['label'] == request['label'] == prefix + suffix
             and row['request_sha256'] == inputs.files[request_path]['sha256']
             and request['schema'] == 'cec-swaps-s18-resident-request-v1' and request['sequence'] == number
             and request['action'] == action and row['outcome']['ok'] is True,
             'ACCEPTED_NATIVE_CURRENT_CONTROL')
        result = row['outcome']['result']; response = result['response']
        statuses = ('accepted', 'observed') if action == 'resume' else ('observed',)
        need(response['schema'] == 'cec-wallet-runtime-ipc-v1' and response['status'] in statuses
             and response['error_code'] is None, 'ACCEPTED_NATIVE_CURRENT_RESPONSE')
        if query:
            need(request['original_label'] == 'native-claim' and result['local_request_id'] == original['local_request_id']
                 and result['command_request_sha256'] == original['command_request_sha256']
                 and response['command_id'] == command, 'ACCEPTED_NATIVE_SAME_OWNING_QUERY')
        elif action == 'resume':
            need(request['original_label'] == 'native-claim' and request['approve'] is True, 'ACCEPTED_NATIVE_NORMAL_RESUME')
        return response, number
    paused, paused_number = control(audit['actual_paused_status'], 'paused-status', 'status')
    _, query_number, _ = reference(audit['actual_same_original_query'])
    need(query_number >= first + 1, 'ACCEPTED_NATIVE_INITIAL_QUERY_ORDER')
    first_suffix = 'first-query' if query_number == first + 1 else f'first-query-busy-{query_number - first - 1}'
    control(audit['actual_same_original_query'], first_suffix, 'query', query=True)
    _, resumed_number = control(audit['actual_normal_resume'], 'resume', 'resume')
    active_row, _, _ = reference(audit['actual_unpaused_status'])
    active_suffix = active_row['label'].removeprefix(prefix)
    poll = active_suffix.removeprefix('unpaused-status-')
    legacy_status = active_suffix == 'unpaused-status'
    need(legacy_status or (active_suffix.startswith('unpaused-status-') and poll.isdecimal()
         and str(int(poll)) == poll and int(poll) > 0), 'ACCEPTED_NATIVE_UNPAUSED_STATUS_LABEL')
    unpaused, active_number = control(audit['actual_unpaused_status'], active_suffix, 'status')
    need(paused['payload']['paused'] is True and unpaused['payload']['paused'] is False
         and paused_number == first and resumed_number == query_number + 1
         and active_number == resumed_number + (1 if legacy_status else int(poll)),
         'ACCEPTED_NATIVE_QUERY_BEFORE_NORMAL_RESUME')
    settled_ref = audit['actual_settled_query']
    settled_row, settled_number, _ = reference(settled_ref)
    suffix = settled_row['label'].removeprefix(prefix)
    need(settled_row['label'].startswith(prefix) and (
         (settled_number == query_number and suffix == first_suffix)
         or (settled_number > active_number and re.fullmatch(r'query-[1-9][0-9]*(?:-busy-[1-9][0-9]*)?', suffix) is not None)),
         'ACCEPTED_NATIVE_SETTLED_QUERY_LABEL')
    settled, _ = control(settled_ref, suffix, 'query', query=True)
    actual_transaction = (settled.get('swap') or {}).get('transaction_id_hex') or (
        (settled.get('contact_payment') or {}).get('operation') or {}).get('transaction_id_hex')
    checkpoint = audit['node_checkpointed']
    need((settled_number == query_number or settled_number > active_number)
         and actual_transaction == checkpoint['transaction_id_hex'] == transaction
         and checkpoint['observation']['status'] == 'CHECKPOINTED'
         and checkpoint['observation']['tx_id_hex'] == transaction
         and type(checkpoint['observation']['checkpoint_height']) is int and checkpoint['observation']['checkpoint_height'] > 0,
         'ACCEPTED_NATIVE_OWNING_QUERY_CHECKPOINTED_TRANSACTION')
    association = dict(command_id_hex=command, command_request_sha256=original['command_request_sha256'],
        transaction_id_hex=transaction, original_references=references, prior_cleanup=prior,
        audit=dict(path=path, sha256=inputs.files[path]['sha256']), settled_query=settled_ref)
    if candidate is not None:
        association['retained_candidate'] = candidate
    return association


def _primary_window_paths(continuation):
    if 'operational_window' not in continuation or continuation.get('schema') != 'cec-swaps-s18-recovery-continuation-v1':
        return None
    number = next((n for n in (2, 3, 4) if continuation['operational_window']
                   == str(ROOT / f'primary-continuations/window-{n:04}.json')), None)
    need(number is not None, 'EXACT_PRIMARY_WINDOW_PATH')
    window = ROOT / f'primary-continuations/window-{number:04}.json'
    authorization = (ROOT / 'primary-continuations/authorization-window-0002.json' if number == 2
                     else ROOT.parent / 'fresh-attempts/primary-0005.json')
    authorization_sha = PRIMARY_WINDOW_AUTHORIZATION_SHA256 if number == 2 else PRIMARY_ADDITIONAL_AUTHORIZATION_SHA256
    need(ROOT == R2 and type(continuation.get('sequence')) is int and 8 <= continuation['sequence'] <= 20
         and (number == 2 or continuation['sequence'] >= 11)
         and continuation.get('operational_authorization') == str(authorization)
         and continuation.get('operational_authorization_sha256') == authorization_sha
         and type(continuation.get('reset_operational_window')) is bool,
         'EXACT_PRIMARY_WINDOW_SELECTION')
    return window, authorization


def _r3_scheduling_inputs(journey, inputs, cleanup=None):
    selected = getattr(journey, 'continuation_selection', None) or {}
    if 'scheduling_window' not in selected:
        return None
    ref = selected['scheduling_window']
    need(_r3_funded_continuation(selected) and type(ref) is dict and set(ref) == {'path', 'sha256'},
         'R3_SCHEDULING_SELECTION')
    path = Path(ref['path'])
    number = path.stem.removeprefix('window-')
    need(path.parent == ROOT / 'operational-windows' and number.isdecimal()
         and int(number) >= 2 and path.name == f'window-{int(number):04}.json', 'R3_SCHEDULING_PATH')
    import sys
    controller = sys.modules[type(journey).__module__]
    checked = controller.authority.validate_cleanup(ROOT, scheduling_window=ref)
    original = dict(path=checked['window_path'], sha256=checked['window_sha256'])
    chain = checked['active_window_chain']
    need(checked['active_window_path'] == ref['path'] and checked['active_window_sha256'] == ref['sha256']
         and chain[0] == original and chain[-1] == ref, 'R3_SCHEDULING_CONTEXT')
    for entry in chain:
        window_path = Path(entry['path'])
        relative = str(window_path.relative_to(ROOT))
        value = inputs.read(window_path)
        need(inputs.files[relative]['sha256'] == entry['sha256'], 'R3_SCHEDULING_WINDOW_PIN')
        if entry == ref:
            need(value == checked['active_window'], 'R3_SCHEDULING_WINDOW_CONTEXT')
    use_path = f"live-uses/use-{selected['sequence']:04}.json"
    use = inputs.read(use_path)
    need(use['schema'] == 'cec-swaps-s18-r3-funded-use-v1' and use['root'] == str(ROOT)
         and use['ordinal'] == selected['sequence'] and use['scheduling_window'] == ref
         and use['selection'] == dict(path=str(journey.continuation_path), sha256=journey.continuation_sha256)
         and use['parent_sha256'] == checked['parent_sha256'] and use['window_sha256'] == checked['window_sha256'],
         'R3_SCHEDULING_CONSUMED_USE')
    if cleanup is not None:
        active = checked['active_window']
        need(cleanup['operational_window_sha256'] == ref['sha256']
             and cleanup['operational_deadline_monotonic_ns'] == active['deadline_monotonic_ns']
             and cleanup['original_parent_deadline_ns'] == checked['parent']['deadline_monotonic_ns']
             and type(cleanup['cleanup_finished_monotonic_ns']) is int
             and active['started_monotonic_ns'] <= cleanup['cleanup_finished_monotonic_ns'] <= active['deadline_monotonic_ns'],
             'ACTUAL_R3_SCHEDULING_WINDOW_CLEANUP')
    return dict(window=ref, original_window=original, window_chain=chain,
                admitted_use=dict(path=use_path, sha256=inputs.files[use_path]['sha256']))


def _primary_window_inputs(journey, inputs):
    continuation = getattr(journey, 'continuation_selection', None) or {}
    paths = _primary_window_paths(continuation)
    if paths is None:
        return None
    import sys
    controller = sys.modules[type(journey).__module__]
    window, authorization = paths
    active = controller.renewal.primary_operational_window(ROOT, window)
    need(active is not None and Path(active['path']) == window, 'ACTIVE_PRIMARY_WINDOW')
    value = inputs.read(window)
    inputs.read(authorization)
    relative = str(window.relative_to(ROOT))
    authorization_key = str(authorization.relative_to(ROOT)) if authorization.is_relative_to(ROOT) else str(authorization)
    need(active['sha256'] == inputs.files[relative]['sha256']
         and value == active['window'] == journey.operational_window
         and inputs.files[authorization_key]['sha256'] == continuation['operational_authorization_sha256'],
         'SAME_APPROVED_PRIMARY_WINDOW')
    if continuation['sequence'] >= 11:
        grant = ROOT.parent / 'fresh-attempts/primary-0005.json'
        inputs.read(grant)
        need(inputs.files[str(grant)]['sha256'] == PRIMARY_ADDITIONAL_AUTHORIZATION_SHA256,
             'ADDITIONAL_PRIMARY_AUTHORIZATION')
    if continuation['reset_operational_window']:
        need('operational_window_sha256' not in continuation
             and ((window.name == 'window-0002.json' and continuation['sequence'] == 8)
                  or (window.name in ('window-0003.json', 'window-0004.json')
                      and continuation['sequence'] >= 11
                      and type(continuation.get('previous_operational_window_sha256')) is str
                      and len(continuation['previous_operational_window_sha256']) == 64
                      and all(c in '0123456789abcdef' for c in continuation['previous_operational_window_sha256']))),
             'PRIMARY_RESET_WITHOUT_FUTURE_HASH')
    else:
        need(continuation.get('operational_window_sha256') == active['sha256'], 'PRIMARY_WINDOW_PIN')
    return value


def collect(journey, setup, trade, fund_tx, claim_tx, onward, initial, final, *, observations):
    """Collect actual accounting DATA after all resident owners have stopped."""
    need(Path(journey.native_directory) == ROOT / 'native' and not journey.residents, 'OWNERS_STOPPED_EXACT_ROOT')
    inputs = Inputs()
    initial_paths, initial_rows = _snapshot(inputs, initial, 'initial')
    final_paths, final_rows = _snapshot(inputs, final, 'final')
    cut = final_rows[0]['height']
    need(0 < cut <= journey.plan['final_cut_ceiling'] and len({r['height'] for r in final_rows}) == 1,
         'FINAL_SHARED_CUT')
    need(inputs.read('core/setup.json') == setup, 'ACTUAL_CORE_SETUP')
    fixed = ('controller-parent.json', 'artifact-bindings.json', 'native/manifest.json',
        'native/pndr-local-authorization.json', 'identities.json', 'trade.json', 'genesis-inputs.json',
        'results/native-fund-financial.json', 'recovery-results/native-claim-financial.json',
        'recovery-results/onward.json', 'recovery-results/onward-inputs.json', 'dpos-effects.json',
        'held-fund.json', 'held-fund-identities.json', 'held-handover.json', 'dpos-effective-boundary.json',
        'receipt-verification.json')
    for name in fixed:
        inputs.read(name)
    _r3_source_supplement(journey, inputs)
    confirmed_bitcoin_claim = _confirmed_bitcoin_claim_association(journey, inputs)
    accepted_native_claim = _accepted_native_claim_association(journey, inputs, claim_tx)
    recovery = _recovery_association(journey, inputs)
    _primary_window_inputs(journey, inputs)
    scheduling = _r3_scheduling_inputs(journey, inputs)
    continuation = getattr(journey, 'continuation_selection', None) or {}
    if _uses_renewal_window(continuation):
        inputs.read('continuations/authorization-0002.json')
        window_path = Path(continuation.get('operational_window', ROOT / 'continuations/window-0002.json'))
        inputs.read(window_path)
        if continuation['sequence'] > 10:
            inputs.read('continuations/authorization-0003.json')
    for n in range(3):
        audit = inputs.read(('recovery-results' if n == 1 else 'results') + f'/state-final-{n}.json')
        need(audit['height'] == cut and audit['disk_reopened'] is True
             and audit['trade_closure_audited'] is True, 'ACTUAL_FINAL_OWNER_AUDIT')
    receipts = [inputs.read(f'results/external-terminal-{label}.json') for label in ('external-fund', 'external-claim')]
    need(set(observations) == {'bob', 'carol'}, 'BOTH_ACTUAL_TERMINAL_OBSERVATIONS')
    terminal = _terminal_evidence(journey, inputs)
    if terminal is not None:
        need(observations == terminal['observations'], 'SAME_RETAINED_TERMINAL_OBSERVATIONS')
    for row in observations.values():
        observed = row['abort_observation']
        need(observed['decision'] == 'native_resolved'
             and observed['native_funding_transaction_id_hex'] == fund_tx
             and observed['native_consumed_by_transaction_id_hex'] == claim_tx, 'TERMINAL_SAME_ORIGINAL')
    payout = [n for n in final_rows[1]['notes'] if n['origin'] == claim_tx and n['index'] == 0]
    need(len(payout) == 1 and int(payout[0]['amount']) == 40 and payout[0]['spent'] is True
         and payout[0]['eligible'] is False, 'EXACT_SPENT_HISTORICAL_PAYOUT')
    onward_tx = onward['transaction']
    exact_onward = inputs.values['recovery-results/onward-inputs.json']
    need(exact_onward['transaction'] == onward_tx and exact_onward['inputs'] == [payout[0]['nullifier']]
         and exact_onward['amount'] == 39 and exact_onward['fee'] == 1, 'PAYOUT_ONLY_ONWARD_CAPTURE')
    mapping = [dict(actor=actor, owner=owner, index=n) for n, (actor, owner) in enumerate(zip(accountant.ACTORS, accountant.OWNER_HANDLES))]
    bitcoin = accountant.verify_bitcoin(journey.core, setup, receipts, observations, 10000, mapping)
    backing = bitcoin['native_backing']
    completion = dict(schema='cec-swaps-s18-journey-completion-v1', status='COMPLETE_PENDING_REPLAY',
        checked_height=cut, signed_successor=cut + 1, native_transactions=[fund_tx, claim_tx, onward_tx],
        trade_id_hex=accountant.identity(trade), original_payout=payout[0]['nullifier'],
        native_escrow_commitment=backing['native_escrow_commitment_hex'],
        native_escrow_consumption=backing['native_consumption_hex'], initial_snapshots=initial_paths,
        final_snapshots=final_paths, external_accounting=bitcoin, terminal_observations=observations)
    if recovery is not None:
        completion['recovery'] = recovery
    if confirmed_bitcoin_claim is not None:
        completion['confirmed_bitcoin_claim'] = confirmed_bitcoin_claim
    if accepted_native_claim is not None:
        completion['accepted_native_claim'] = accepted_native_claim
    if scheduling is not None:
        completion['scheduling_window'] = scheduling
    if terminal is not None:
        completion['retained_terminal_observations'] = terminal['files']
    selection = dict(schema='cec-swaps-s18-final-inputs-v1', root=str(ROOT), checked_height=cut,
                     files=inputs.files)
    completion['selection_sha256'] = _save('final-input-selection.json', selection)
    _save('journey-completion.json', completion)
    return completion



VERIFIER_CORRECTION_SELECTION_SHA256 = '0bdbd2b012a6ab2b771735601b0ded3a6d68fa16fb54249fe2e1528be1acb52d'
VERIFIER_CORRECTION_SOURCE = dict(source_head='4f3dc9e18cf83594939418a94aa1ce93099a57b7',
    source_tree='19d620b7bfde33e9e504a139ca3981865fe5e272',
    support_head='953305252c20a51e3ce07e0c350c2da33893fabd', design_head=DESIGN,
    patch_sha256=hashlib.sha256(b'').hexdigest())
VERIFIER_CORRECTION_FILES = {'scripts/swaps_s18_final.py', 'scripts/test_swaps_s18_final.py'}
VERIFIER_SOURCE_DOCUMENT = 'docs/swaps/s18-integration.md'
VERIFIER_SUPPORT_DOCUMENT = 'reports/CEC-SWAPS/S18-P2/SUMMARY.md'


def _verifier_required_files(selection_path):
    return {'controller-parent.json', 'artifact-bindings.json', 'runtime.json', 'prelaunch-selection-0001.json',
        'native/manifest.json', 'native/engine-genesis.json', 'native/pndr-local-authorization.json',
        'live-uses/use-0042.json', str(selection_path.relative_to(ROOT)), 'cleanup-primary-42.json',
        'journey-completion.json', 'final-input-selection.json',
        *(f'captures/s18-final-signed-replay/{leaf}' for leaf in ('process.json', 'wait.json', 'stdout'))}


def _verifier_binary_refs(values, selected):
    refs = {f'native/{role}': dict(path=str(ROOT / 'native' / row['file']), sha256=row['sha256'])
            for role, row in values['native/manifest.json']['binaries'].items()}
    provider = selected['provider_correction']['worker']
    folder = Path(provider['path']).parent
    for name in ('host', 'controller'):
        row = selected[name + '_correction']
        refs[name] = dict(path=str(folder / row['sha256']), sha256=row['sha256'])
    refs['provider'] = dict(path=provider['path'], sha256=provider['sha256_hex'])
    return refs



def _verifier_file_identity(info):
    # Reading may legitimately update atime; it cannot change these identities.
    return (info.st_dev,info.st_ino,info.st_mode,info.st_uid,info.st_gid,info.st_nlink,
            info.st_size,info.st_mtime_ns,info.st_ctime_ns)


def _verifier_binary_digest(path, expected_bytes):
    before = path.lstat()
    need(type(expected_bytes) is int and 0 < expected_bytes <= 512 * 1024 * 1024
         and before.st_size == expected_bytes and path.resolve(strict=True) == path and stat.S_ISREG(before.st_mode)
         and before.st_uid == os.geteuid() and before.st_mode & 0o222 == 0,
         'VERIFIER_IMMUTABLE_BINARY')
    identity = _verifier_file_identity(before)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    digest = hashlib.sha256()
    with os.fdopen(fd, 'rb') as stream:
        need(_verifier_file_identity(os.fstat(stream.fileno())) == identity, 'VERIFIER_BINARY_IDENTITY')
        remaining = expected_bytes + 1
        while remaining:
            raw = stream.read(min(1024 * 1024,remaining))
            if not raw:
                break
            digest.update(raw);remaining -= len(raw)
        need(remaining == 1, 'VERIFIER_BINARY_LENGTH')
        need(_verifier_file_identity(os.fstat(stream.fileno())) == identity
             and _verifier_file_identity(path.lstat()) == identity, 'VERIFIER_BINARY_CHANGED')
    return dict(sha256=digest.hexdigest(), bytes=before.st_size)


def _load_verifier_correction(journey, inputs, path, expected):
    # This exact stopped accounting repair grants no admission, actor, signing,
    # SDK or replay permission. It never reaches the normal effect selectors.
    need(ROOT == R3 and str(path) == str(ROOT / 'verifier-corrections/correction-0042.json')
         and type(expected) is str and re.fullmatch('[0-9a-f]{64}', expected), 'VERIFIER_CORRECTION_PATH')
    path = Path(path);before = path.lstat()
    need(path.resolve(strict=True) == path and stat.S_ISREG(before.st_mode) and before.st_uid == os.geteuid()
         and stat.S_IMODE(before.st_mode) == 0o600 and before.st_nlink == 1 and 0 < before.st_size <= 262144,
         'VERIFIER_CORRECTION_PRIVATE_FILE')
    identity = _verifier_file_identity(before)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, 'rb') as stream:
        need(_verifier_file_identity(os.fstat(stream.fileno())) == identity, 'VERIFIER_CORRECTION_IDENTITY')
        raw = stream.read(262145)
        need(_verifier_file_identity(os.fstat(stream.fileno())) == identity
             and _verifier_file_identity(path.lstat()) == identity, 'VERIFIER_CORRECTION_CHANGED')
    need(_digest(raw) == expected, 'VERIFIER_CORRECTION_HASH')
    value = json.loads(raw, object_pairs_hook=_pairs)
    need(raw == json.dumps(value,sort_keys=True,separators=(',', ':'),allow_nan=False).encode(), 'VERIFIER_CORRECTION_CANONICAL')
    need(set(value) == {'schema','root','sequence','selection','original_source','current_source',
                        'correction_files','files','binaries'}
         and value['schema'] == 'cec-swaps-s18-retained-verifier-correction-v1'
         and value['root'] == str(ROOT) and type(value['sequence']) is int and value['sequence'] == 42,
         'VERIFIER_CORRECTION_SCOPE')
    need(Path(journey.cleanup_result_path) == ROOT/'cleanup-primary-42.json', 'VERIFIER_EXACT_CLEANUP')
    selected = journey.continuation_selection;selection_path = Path(journey.continuation_path)
    need(selected['sequence'] == 42 and selected['schema'] == 'cec-swaps-s18-r3-funded-continuation-v1'
         and selected['terminal_observations'] and selected['captured_financial']
         and journey.continuation_sha256 == VERIFIER_CORRECTION_SELECTION_SHA256
         and value['selection'] == dict(path=str(selection_path),sha256=journey.continuation_sha256)
         and value['original_source'] == VERIFIER_CORRECTION_SOURCE
         and {key:selected['corrected_source'][key] for key in VERIFIER_CORRECTION_SOURCE} == VERIFIER_CORRECTION_SOURCE,
         'VERIFIER_EXACT_CONSUMED_SELECTION')
    need(set(value['files']) == _verifier_required_files(selection_path), 'VERIFIER_EXACT_INPUT_SET')
    for name, pin in value['files'].items():
        inputs.read(name)
        need(inputs.files[name] == pin, 'VERIFIER_RETAINED_INPUT_CHANGED')
    need(inputs.values[str(selection_path.relative_to(ROOT))] == selected, 'VERIFIER_CONSUMED_SELECTION_BYTES')
    use = inputs.values['live-uses/use-0042.json'];parent = inputs.values['controller-parent.json']
    need(use['schema'] == 'cec-swaps-s18-r3-funded-use-v1' and use['root'] == str(ROOT)
         and use['ordinal'] == 42 and use['selection'] == value['selection']
         and use['parent_sha256'] == selected['parent_sha256'] == inputs.files['controller-parent.json']['sha256']
         and use['window_sha256'] == selected['window_sha256'] and parent['source'] == journey.provenance
         and use['scheduling_window'] == selected['scheduling_window'], 'VERIFIER_ORIGINAL_ADMISSION_CONTEXT')
    replay = inputs.values['captures/s18-final-signed-replay/process.json']
    wait = inputs.values['captures/s18-final-signed-replay/wait.json']
    completion = inputs.values['journey-completion.json']
    generator = str(ROOT / 'native' / inputs.values['native/manifest.json']['binaries']['generator']['file'])
    need(replay['argv'] == [generator,'__replay',str(ROOT/'native'),str(ROOT/'history'),str(completion['checked_height'])]
         and type(wait['actual_exit']) is int and wait['actual_exit'] == 0 and wait['timed_out'] is False,
         'VERIFIER_EXISTING_SUCCESSFUL_REPLAY')
    refs = _verifier_binary_refs(inputs.values, selected)
    need(set(value['binaries']) == set(refs), 'VERIFIER_EXACT_BINARY_SET')
    for name, ref in refs.items():
        pin = value['binaries'][name]
        need(set(pin) == {'path','sha256','bytes'} and all(pin[key] == item for key,item in ref.items())
             and _verifier_binary_digest(Path(ref['path']),pin['bytes']) == {key:pin[key] for key in ('sha256','bytes')},
             'VERIFIER_ORIGINAL_BINARY_CHANGED')
    return dict(path=str(path.relative_to(ROOT)),sha256=expected,manifest=value)


def _verifier_source_binding(journey, values, correction):
    selected = journey.continuation_selection;old = selected['corrected_source'];value = correction['manifest']
    need(values['controller-parent.json']['source'] == journey.provenance
         and old['cargo_locks'] == journey.provenance['cargo_locks'], 'VERIFIER_ORIGINAL_PROVENANCE')
    def git(directory, *args):
        return subprocess.check_output(['git', *args], cwd=directory)
    current = value['current_source']
    need(set(current) == {'source_head','source_tree','support_head','patch_sha256'}
         and all(re.fullmatch('[0-9a-f]{40}', current[k]) for k in ('source_head','source_tree','support_head'))
         and re.fullmatch('[0-9a-f]{64}',current['patch_sha256']), 'VERIFIER_CURRENT_GIT_IDENTITY')
    for directory, expression, expected in ((C,'HEAD',current['source_head']), (C,'HEAD^{tree}',current['source_tree']),
            (C.parent/'swaps-s01-support','HEAD',current['support_head']), (C,old['source_head']+'^{tree}',old['source_tree'])):
        need(git(directory,'rev-parse',expression).decode().strip() == expected, 'VERIFIER_GIT_IDENTITY')
    need(_digest(git(C,'diff','--binary','HEAD')) == current['patch_sha256'], 'VERIFIER_CURRENT_PATCH')
    for directory, head in ((C,old['source_head']), (C.parent/'swaps-s01-support',old['support_head'])):
        changed = git(directory,'diff','--name-only',head).decode().splitlines()
        allowed = (VERIFIER_CORRECTION_FILES | {VERIFIER_SOURCE_DOCUMENT} if directory == C else {VERIFIER_SUPPORT_DOCUMENT})
        need(set(changed) <= allowed,
             'VERIFIER_ONLY_SOURCE_CHANGE')
    need(set(value['correction_files']) == VERIFIER_CORRECTION_FILES, 'VERIFIER_EXACT_CORRECTION_FILES')
    for name, row in old['source_files'].items():
        need(not Path(name).is_absolute() and '..' not in Path(name).parts, 'VERIFIER_ORIGINAL_SOURCE_PATH')
        raw = git(C,'cat-file','blob',old['source_head']+':'+name)
        need(dict(sha256=_digest(raw),bytes=len(raw)) == row, 'VERIFIER_ORIGINAL_GIT_OBJECT')
        if name not in VERIFIER_CORRECTION_FILES:
            file = C/name
            need(file.resolve(strict=True) == file and dict(sha256=_digest(file.read_bytes()),bytes=file.stat().st_size) == row,
                 'VERIFIER_UNCHANGED_EXECUTED_SOURCE')
    for name, pin in value['correction_files'].items():
        file = C/name
        need(file.resolve(strict=True) == file and set(pin) == {'sha256','bytes'} and pin['bytes'] > 0
             and dict(sha256=_digest(file.read_bytes()),bytes=file.stat().st_size) == pin, 'VERIFIER_CORRECTION_CODE_CHANGED')
    for name, expected in old['cargo_locks'].items():
        need(_digest(git(C,'cat-file','blob',old['source_head']+':'+name)) == expected
             and _digest((C/name).read_bytes()) == expected, 'VERIFIER_UNCHANGED_COMPILED_LOCK')
    parent, manifest, permit = (values[n] for n in ('controller-parent.json','native/manifest.json','native/pndr-local-authorization.json'))
    need(permit['schema_version'] == 'cec-swaps-s18-local-network-authorization-v1'
         and manifest['canonical_path'] == str(ROOT/'native')
         and permit['engine_genesis_sha256_hex'] == manifest['engine_genesis_sha256'] == parent['native_genesis_sha256']
         and permit['config_hash_hex'] == manifest['config_hash_hex'], 'VERIFIER_ORIGINAL_PROFILE_CONTEXT')
    return {key:journey.provenance[key] for key in ('source_head','source_tree','support_head','design_head')}


def _bindings(journey, values, verifier_correction=None):
    if verifier_correction is not None:
        return _verifier_source_binding(journey, values, verifier_correction)
    parent, manifest, permit = (values[n] for n in ('controller-parent.json', 'native/manifest.json',
        'native/pndr-local-authorization.json'))
    source = parent['source']
    need(source == journey.provenance and source['design_head'] == DESIGN, 'ORIGINAL_SOURCE_SELECTION')
    for key in ('source_head', 'source_tree', 'support_head', 'design_head'):
        value = source[key]
        need(type(value) is str and len(value) == 40 and all(c in '0123456789abcdef' for c in value), 'FULL40_SOURCE_PIN')
    continuation = getattr(journey, 'continuation_selection', None)
    if continuation is not None:
        r3 = _r3_funded_continuation(continuation)
        need(ROOT == R2 or r3, 'R2_CONTINUATION_SCOPE')
        # The original compiled roles and original parent remain immutable.
        # A separately hash-selected controller correction owns only its
        # declared Python source and current checkout/patch identities.
        import sys
        controller = sys.modules[type(journey).__module__]
        checked = controller.continuation_binding(journey.continuation_path,
            journey.continuation_sha256, admission=False)
        need(checked == continuation, 'SAME_CONTROLLER_CONTINUATION_SELECTION')
        if _uses_renewal_window(continuation):
            window = controller.renewal.window(ROOT, journey.continuation_path)
            relative = str(controller.operational_window_path(continuation).relative_to(ROOT))
            need(window == values[relative]
                 == journey.operational_window, 'SAME_AUTHORIZED_OPERATIONAL_WINDOW')
        elif _primary_window_paths(continuation) is not None:
            window_path = _primary_window_paths(continuation)[0]
            active = controller.renewal.primary_operational_window(ROOT, window_path)
            relative = str(window_path.relative_to(ROOT))
            need(active is not None and Path(active['path']) == window_path
                 and active['window'] == values[relative] == journey.operational_window,
                 'SAME_AUTHORIZED_PRIMARY_WINDOW')
        current = continuation['corrected_source']
        if r3:
            need(current['cargo_locks'] == source['cargo_locks'], 'ORIGINAL_COMPILED_LOCKS')
    else:
        current = source
    for directory, expression, expected in ((C, 'HEAD', current['source_head']),
            (C, 'HEAD^{tree}', current['source_tree']), (C.parent / 'swaps-s01-support', 'HEAD', current['support_head'])):
        need(subprocess.check_output(['git', 'rev-parse', expression], cwd=directory, text=True).strip() == expected,
             'CURRENT_SOURCE_PIN')
    need(_digest(subprocess.check_output(['git', 'diff', '--binary', 'HEAD'], cwd=C)) == current['patch_sha256'],
         'SELECTED_SOURCE_PATCH')
    for relative, row in current['source_files'].items():
        need(_digest((C / relative).read_bytes()) == row['sha256'], 'SELECTED_SOURCE_FILE')
    for relative, digest in source['cargo_locks'].items():
        need(_digest((C / relative).read_bytes()) == digest, 'SELECTED_CARGO_LOCK')
    need(permit['schema_version'] == 'cec-swaps-s18-local-network-authorization-v1'
         and manifest['canonical_path'] == str(ROOT / 'native')
         and permit['engine_genesis_sha256_hex'] == manifest['engine_genesis_sha256'] == parent['native_genesis_sha256']
         and permit['config_hash_hex'] == manifest['config_hash_hex'], 'EXACT_PROFILE_GENESIS_PERMIT')
    return {key: source[key] for key in ('source_head', 'source_tree', 'support_head', 'design_head')}


def verify(journey, *, verifier_correction=None, verifier_correction_sha256=None):
    """After cleanup, perform one normal compiled F/F+1 replay and finite joins."""
    need(Path(journey.native_directory) == ROOT / 'native' and not journey.residents, 'STOPPED_EXACT_JOURNEY')
    for process in (journey.provider, journey.history_server, getattr(journey.core, 'process', None)):
        need(process is None or process.poll() is not None, 'OWNED_SERVICES_STOPPED')
    clock = getattr(journey, 'clock_thread', None)
    need(clock is None or not clock.is_alive(), 'OWNED_CLOCK_STOPPED')
    cleanup_path = Path(getattr(journey, 'cleanup_result_path', ROOT / 'cleanup.json'))
    inputs = Inputs()
    correction = None
    if verifier_correction is not None or verifier_correction_sha256 is not None:
        need(verifier_correction is not None and verifier_correction_sha256 is not None, 'VERIFIER_CORRECTION_PAIR')
        correction = _load_verifier_correction(journey, inputs, verifier_correction, verifier_correction_sha256)
    cleanup = inputs.read(cleanup_path)
    need(cleanup['success'] is True and cleanup['native_stop_complete'] is True
         and not cleanup['owner_stop_errors'] and cleanup['cleanup_overrun_seconds'] == 0, 'ACTUAL_OWNED_CLEANUP')
    completion = inputs.read('journey-completion.json')
    selection = inputs.read('final-input-selection.json')
    need(inputs.files['final-input-selection.json']['sha256'] == completion['selection_sha256']
         and selection['root'] == str(ROOT) and selection['checked_height'] == completion['checked_height'], 'FINAL_SELECTION_BINDING')
    for relative, expected in selection['files'].items():
        inputs.read(relative)
        need(inputs.files[relative] == expected, 'RETAINED_INPUT_CHANGED')
    values = inputs.values
    _r3_source_supplement(journey, inputs)
    scheduling = _r3_scheduling_inputs(journey, inputs, cleanup)
    if scheduling is not None:
        need(completion['scheduling_window'] == scheduling, 'SAME_R3_SCHEDULING_WINDOW')
    terminal = _terminal_evidence(journey, inputs)
    if terminal is not None:
        need(completion['retained_terminal_observations'] == terminal['files']
             and completion['terminal_observations'] == terminal['observations'], 'SAME_RETAINED_TERMINAL_OBSERVATIONS')
    continuation = getattr(journey, 'continuation_selection', None) or {}
    if _uses_renewal_window(continuation):
        relative = str(Path(continuation.get('operational_window',
            ROOT / 'continuations/window-0002.json')).relative_to(ROOT))
        window = values[relative]
        need(cleanup['operational_window_sha256'] == inputs.files[relative]['sha256']
             and cleanup['operational_deadline_monotonic_ns'] == window['deadline_monotonic_ns']
             and cleanup['cleanup_finished_monotonic_ns'] <= window['deadline_monotonic_ns'],
             'ACTUAL_AUTHORIZED_WINDOW_CLEANUP')
    elif _primary_window_paths(continuation) is not None:
        window = _primary_window_inputs(journey, inputs)
        relative = str(_primary_window_paths(continuation)[0].relative_to(ROOT))
        need(cleanup['operational_window_sha256'] == inputs.files[relative]['sha256']
             and cleanup['operational_deadline_monotonic_ns'] == window['deadline_monotonic_ns']
             and cleanup['cleanup_finished_monotonic_ns'] <= window['deadline_monotonic_ns'],
             'ACTUAL_APPROVED_PRIMARY_WINDOW_CLEANUP')
    parent = values['controller-parent.json']
    need(inputs.files['native/manifest.json']['sha256'] == parent['manifest_sha256']
         and inputs.files['native/pndr-local-authorization.json']['sha256'] == parent['permit_sha256']
         and inputs.files['artifact-bindings.json']['sha256'] == parent['artifact_bindings_sha256'], 'ORIGINAL_PARENT_BINDINGS')
    held, permit = values['held-fund.json'], values['native/pndr-local-authorization.json']
    need(inputs.files['held-fund.json']['sha256'] == values['held-fund-identities.json']['request_sha256']
         and held['native_genesis_hex'] == parent['native_genesis_sha256']
         and held['genesis_hex'] == permit['genesis_hash_hex']
         and held['context'] == dict(network_hex=permit['network_id_hex'], config_hex=permit['config_hash_hex'],
                                     profile_hex=permit['proof_profile_id_hex']), 'ORIGINAL_HELD_REQUEST_CONTEXT')
    source = _bindings(journey, values, correction)
    confirmed_bitcoin_claim = _confirmed_bitcoin_claim_association(journey, inputs)
    if confirmed_bitcoin_claim is not None:
        need(completion['confirmed_bitcoin_claim'] == confirmed_bitcoin_claim, 'SAME_CONFIRMED_BITCOIN_CLAIM_ASSOCIATION')
    accepted_native_claim = _accepted_native_claim_association(journey, inputs, completion['native_transactions'][1])
    if accepted_native_claim is not None:
        need(completion['accepted_native_claim'] == accepted_native_claim, 'SAME_ACCEPTED_NATIVE_CLAIM_ASSOCIATION')
    recovery = _recovery_association(journey, inputs)
    if recovery is not None:
        need(completion['recovery'] == recovery, 'SAME_RECOVERY_ASSOCIATION')
    # This finite read-only process does not create another live-service window.
    capture = None if correction is not None else type(journey.capture)(ROOT / 'captures')
    if capture is not None:
        capture.deadline_ns = time.monotonic_ns() + 1800 * 10**9
    try:
        generator = (ROOT/'native'/values['native/manifest.json']['binaries']['generator']['file']
                     if correction is not None else journey.run.binary('generator'))
        argv = list(map(str, [generator, '__replay', ROOT / 'native', ROOT / 'history', completion['checked_height']]))
        folder = ROOT / 'captures/s18-final-signed-replay'
        prior = list((ROOT / 'captures').glob('s18-final-signed-replay*'))
        need(not prior or prior == [folder], 'ONE_ORIGINAL_NORMAL_REPLAY')
        reused = folder.exists()
        need(correction is None or reused, 'VERIFIER_REPLAY_MUST_ALREADY_EXIST')
        if reused:
            process, wait = inputs.read(folder / 'process.json'), inputs.read(folder / 'wait.json')
            need(process['argv'] == argv and wait['actual_exit'] == 0 and wait['timed_out'] is False,
                 'QUERY_RETAINED_ORIGINAL_REPLAY')
        else:
            folder = capture.call('s18-final-signed-replay', argv,
                {**os.environ, 'RAYON_NUM_THREADS': '2'}, timeout=1800)
        replay = inputs.read(folder / 'stdout')
        need(replay['engine_genesis_sha256'] == parent['native_genesis_sha256'], 'NORMAL_REPLAY_GENESIS')
        dpos = values['dpos-effects.json']
        need(dpos['height'] <= completion['checked_height'] and dpos['remaining_exit_obligation_atoms'] == 1
             and dpos['later_exit_completion'] == 'NOT_RUN_NOT_AUTHORIZED', 'RETAINED_EXIT_OBLIGATION')
        selections = dict(genesis_inputs=values['genesis-inputs.json'],
            fund=values['results/native-fund-financial.json'], claim=values['recovery-results/native-claim-financial.json'],
            dpos_effects=dpos['dpos_effects'], dpos_fee_stock=dpos['dpos_fee_stock'],
            validator_financial_owners={name: values['identities.json']['owners'][name] for name in accountant.VALIDATORS})
        native = accountant.verify_native(replay, [values[p] for p in completion['initial_snapshots']],
            [values[p] for p in completion['final_snapshots']], completion, selections)
        external = completion['external_accounting']
        need(native['trade_id_hex'] == external['trade_id_hex'] and native['native_backing'] == external['native_backing'],
             'NATIVE_BITCOIN_SAME_ORIGINAL')
        carried = _carry(values, replay, completion)
        receipt = values['receipt-verification.json']['verifier_result']
        payout = native['output_associations']['payout']
        need(receipt['status'] == 'AUTHENTICATED_RECEIPT' and receipt['transaction_id'] == completion['native_transactions'][1]
             and receipt['output_index'] == 0 and receipt['atomic_amount'] == '40'
             and receipt['commitment'] == payout['commitment'] and receipt['engine_genesis_sha256'] == parent['native_genesis_sha256'],
             'SAME_SELECTED_HISTORICAL_RECEIPT')
        result = dict(status='S18_FINAL_ACCOUNTING_PASS', scope='native/BTC accounting, held-original and selected historical receipt joins',
            source=source, completion_sha256=inputs.files['journey-completion.json']['sha256'],
            selection_sha256=completion['selection_sha256'], replay_file=str((folder / 'stdout').relative_to(ROOT)),
            replay_sha256=inputs.files[str((folder / 'stdout').relative_to(ROOT))]['sha256'],
            cleanup_file=str(cleanup_path.relative_to(ROOT)), cleanup_sha256=inputs.files[str(cleanup_path.relative_to(ROOT))]['sha256'],
            native=native, bitcoin=external, held_original=carried, remaining_dpos_exit_obligation_atoms=1,
            deferred='Later DPoS exit completion and broader public qualification remain outside this join')
        if scheduling is not None:
            result['scheduling_window'] = scheduling
        if correction is not None:
            result['replay_reused'] = True
            result['verifier_correction'] = dict(path=correction['path'],sha256=correction['sha256'],
                original_selection=correction['manifest']['selection'],
                original_source=correction['manifest']['original_source'],
                verifier_source=correction['manifest']['current_source'],
                correction_files=correction['manifest']['correction_files'])
        if (ROOT / 'final-accounting.json').exists():
            need(inputs.read('final-accounting.json') == result, 'ORIGINAL_FINAL_RESULT_CHANGED')
        else:
            _save('final-accounting.json', result)
        return dict(result, replay_reused=reused)
    finally:
        if capture is not None:
            capture.stop()
