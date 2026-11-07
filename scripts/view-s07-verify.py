#!/usr/bin/env python3
"""S07's four standalone positives and bounded refusals, after owned services stop.

Approved expectations are frozen by the owner action before grant generation.
Only public history/trust, selected evidence and the applicable audit key are
supplied to the genuine verifier. This input boundary is not an OS sandbox.
The verifier strictly decodes the authenticated bundle; this harness never
decrypts a bundle or writes a plaintext snapshot intermediate.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import socket
import stat
import subprocess

SOURCE = Path(__file__).resolve().parents[1]
ROOTS = tuple(SOURCE / '.local/view-s07' / name for name in ('r1', 'r2'))
CEC, TOKEN = '00' * 32, '01' * 32
ENVIRONMENT = {'PATH': '/usr/bin:/bin', 'LANG': 'C', 'RAYON_NUM_THREADS': '4'}


def need(condition, label):
    if not condition:
        raise RuntimeError(label)


def read(path):
    return json.loads(path.read_text())


def digest(path):
    with path.open('rb') as source:
        return hashlib.file_digest(source, 'sha256').hexdigest()


def private_directory(path):
    path.mkdir(mode=0o700)
    need(path.resolve() == path and stat.S_IMODE(path.stat().st_mode) == 0o700,
         'VIEW_PRIVATE_DIRECTORY')


def private_file(path, contents):
    with path.open('xb') as output:
        os.chmod(path, 0o600)
        output.write(contents)
        output.flush()
        os.fsync(output.fileno())
    return path


def regular(path, maximum=None):
    need(path.is_absolute() and path.resolve(strict=True) == path,
         'VIEW_CANONICAL_INPUT')
    metadata = path.lstat()
    need(stat.S_ISREG(metadata.st_mode), 'VIEW_REGULAR_INPUT')
    if maximum is not None:
        need(0 < metadata.st_size <= maximum, 'VIEW_INPUT_LENGTH')
    return path


def key_public(key):
    """Derive the age X25519 recipient in memory; never print either identity.

    Strict age-key grammar is checked again by the production verifier. Bech32
    checksum and padding are checked here before deriving the public identity.
    Uses the workstation's already installed cryptography package, not age CLI.
    """
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    line = key.decode('ascii')
    need(line.endswith('\n') and line.count('\n') == 1, 'VIEW_KEY_GRAMMAR')
    line = line[:-1]
    need(line == line.upper(), 'VIEW_KEY_CASE')
    hrp, encoded = line.lower().rsplit('1', 1)
    need(hrp == 'age-secret-key-' and len(encoded) == 58, 'VIEW_KEY_GRAMMAR')
    alphabet = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l'
    values = [alphabet.index(character) for character in encoded]
    expanded = [ord(character) >> 5 for character in hrp] + [0]
    expanded += [ord(character) & 31 for character in hrp]
    checksum = 1
    for value in expanded + values:
        top = checksum >> 25
        checksum = ((checksum & 0x1ffffff) << 5) ^ value
        for index, generator in enumerate((0x3b6a57b2, 0x26508e6d, 0x1ea119fa,
                                           0x3d4233dd, 0x2a1462b3)):
            if (top >> index) & 1:
                checksum ^= generator
    need(checksum == 1, 'VIEW_KEY_CHECKSUM')
    accumulator = bits = 0
    secret = bytearray()
    for value in values[:-6]:
        accumulator = (accumulator << 5) | value
        bits += 5
        while bits >= 8:
            bits -= 8
            secret.append((accumulator >> bits) & 255)
    need(len(secret) == 32 and bits < 5 and (accumulator & ((1 << bits) - 1)) == 0,
         'VIEW_KEY_PADDING')
    try:
        return X25519PrivateKey.from_private_bytes(bytes(secret)).public_key().public_bytes(
            Encoding.Raw, PublicFormat.Raw)
    finally:
        secret[:] = b'\0' * len(secret)


def closed_services(root):
    stops = sorted(root.glob('view-s07-stop-*.json'))
    need(stops and read(stops[-1])['success'] is True
         and read(stops[-1])['clock_error'] is None, 'VIEW_SERVICES_CLOSED_MARKER')
    # Exclude this process and ancestors (the caller may name --root). A stale
    # socket file is harmless; only an active listener or live owned process fails.
    ancestors = set()
    pid = os.getpid()
    while pid > 1:
        ancestors.add(pid)
        pid = int(Path(f'/proc/{pid}/stat').read_text().rsplit(')', 1)[1].split()[1])
    for process in Path('/proc').iterdir():
        if not process.name.isdigit() or int(process.name) in ancestors:
            continue
        try:
            command = (process / 'cmdline').read_bytes()
        except (FileNotFoundError, PermissionError, ProcessLookupError):
            continue
        need(os.fsencode(root) not in command, 'VIEW_OWNED_PROCESS_STILL_LIVE')
    checked = 0
    for path in root.glob('owner-*.sock*'):
        if not stat.S_ISSOCK(path.lstat().st_mode):
            continue
        with socket.socket(socket.AF_UNIX) as connection:
            connection.settimeout(0.2)
            need(connection.connect_ex(str(path)) != 0, 'VIEW_OWNER_SOCKET_LIVE')
        checked += 1
    return {'stop_marker': str(stops[-1]), 'no_live_owned_processes': True,
            'inactive_owner_socket_paths_checked': checked}


def approved(root, label):
    path = regular(root / f'results/view-s07-expected-{label}.json')
    expectation = read(path)
    need(expectation['status'] == 'APPROVED' and expectation['mode'] == 'nullifier',
         'VIEW_INDEPENDENT_APPROVAL')
    for name in ('expected_manifest', 'challenge', 'transaction'):
        value = expectation[name]
        need(len(value) == 64 and value == bytes.fromhex(value).hex(), 'VIEW_EXPECTED_HEX')
    need(int(expectation['replay_height']) == int(expectation['cut']) + 1,
         'VIEW_SIGNED_SUCCESSOR')
    need(len(expectation['records']) == 2
         and {row['asset'] for row in expectation['records']} == {CEC, TOKEN}
         and all(int(row['quantity']) == 5 for row in expectation['records']),
         'VIEW_EXPECTED_TWO_SELECTED_ROWS')
    blocks = Path(expectation['blocks'])
    need(blocks == root / f'history-{label}' and blocks.resolve(strict=True) == blocks,
         'VIEW_INDEPENDENT_CUT_HISTORY')
    return expectation, path


def inventory(path):
    if path.is_file():
        paths = [regular(path)]
    else:
        need(path.is_dir() and path.resolve(strict=True) == path, 'VIEW_PUBLIC_DIRECTORY')
        entries = list(path.rglob('*'))
        need(all(not p.is_symlink() for p in entries), 'VIEW_PUBLIC_INPUT_SYMLINK')
        paths = sorted(regular(p) for p in entries if not p.is_dir())
    return [{'path': str(p), 'bytes': p.stat().st_size, 'sha256': digest(p)} for p in paths]


def row_identity(row):
    return row['transaction_id'], int(row['output_index']), row['asset_id']


def check_report(report, expectation, spent, later):
    need(report['status'] == 'AUTHENTICATED_SNAPSHOT' and report['mode'] == 'nullifier'
         and report['manifest_digest'] == expectation['expected_manifest']
         and report['coverage'] == report['verified_coverage'] == 'SelectedRecords'
         and report['plaintext'] is False and report['input_format'] == 'CECVAG01'
         and report['input_encryption']['status'] == 'AUTHENTICATED_AGE_ENVELOPE'
         and report['owner_control'] == 'KNOWLEDGE_AT_PROOF_GENERATION'
         and report['spent_totals_status'] == 'CHECKED_AT_CUT', 'VIEW_GRANT_REPORT')
    cut, replay = int(expectation['cut']), int(expectation['replay_height'])
    need(int(report['cut_height']) == cut and int(report['anchor_height']) == replay
         and int(report['creation_start']) == int(report['creation_end'])
         == int(expectation['creation_height']), 'VIEW_REPORT_SCOPE')
    expected_rows = {(expectation['transaction'], int(row['index']), row['asset'])
                     for row in expectation['records']}
    rows = report['rows']
    need(len(rows) == 2 and {row_identity(row) for row in rows} == expected_rows,
         'VIEW_EXACT_ORIGINAL_ROWS_NO_CHANGE')
    for row in rows:
        need(int(row['atomic_amount']) == 5 and row['asserted_role'] == 'incoming_output'
             and int(row['inclusion_height']) == int(expectation['creation_height']),
             'VIEW_ROW_AMOUNT_OR_ROLE')
        status = row['spent_status']
        need(int(status['cut_height']) == cut, 'VIEW_ROW_SPENT_CUT')
        if later and row['asset_id'] == CEC:
            need(status['status'] == 'SPENT_AT_CUT'
                 and int(status['height']) == int(spent['height'])
                 and int(status['transaction_index']) == int(spent['transaction_index'])
                 and status['transaction_id'] == spent['transaction'],
                 'VIEW_EXACT_AUTHENTICATED_CONSUMER')
        else:
            need(status['status'] == 'UNSPENT_AT_CUT', 'VIEW_SELECTED_UNSPENT')
    totals = report['assets']
    need(len(totals) == 2 and {item['asset_id'] for item in totals} == {CEC, TOKEN},
         'VIEW_EXACT_ASSET_TOTALS')
    for total in totals:
        consumed = 5 if later and total['asset_id'] == CEC else 0
        need(int(total['selected_output_total']) == 5
             and int(total['selected_unspent_at_cut']) == 5 - consumed
             and int(total['selected_spent_by_cut']) == consumed, 'VIEW_SELECTED_ACCOUNTING')
    fees = report['represented_creation_components']
    need(len(fees) == 1 and fees[0]['transaction_id'] == expectation['transaction']
         and int(fees[0]['public_cec_fee']) == int(report['public_cec_fee_total']) == 1,
         'VIEW_UNIQUE_CREATING_COMPONENT_FEE')


def bounded_capture_scan(root, secrets):
    """Scan only owned captures, never wallet stores or unrelated host paths."""
    total = 0
    files = 0
    for path in sorted((root / 'captures').rglob('*')):
        if not path.is_file():
            continue
        regular(path)
        size = path.stat().st_size
        need(size <= 32 * 1024 * 1024, 'VIEW_PRIVACY_CAPTURE_FILE_BOUND')
        total += size
        need(total <= 128 * 1024 * 1024, 'VIEW_PRIVACY_CAPTURE_TOTAL_BOUND')
        contents = path.read_bytes()
        need(all(secret not in contents for secret in secrets), 'VIEW_PRIVATE_CAPTURE_LEAK')
        files += 1
    return {'scope': 'owned captures only; exact audit keys and selected opening binary/hex probes',
            'files': files, 'bytes': total, 'status': 'PASS'}


def run(args):
    root = args.root
    need(root in ROOTS and root.resolve(strict=True) == root, 'VIEW_EXACT_ROOT')
    need(read(root / 'result.json')['status'] == 'PASS', 'VIEW_GENUINE_JOURNEY_REQUIRED')
    services = closed_services(root)
    expectations, expected_paths = zip(*(approved(root, label) for label in ('F1', 'F2')))
    first, second = expectations
    need(first['transaction'] == second['transaction']
         and first['creation_height'] == second['creation_height']
         and first['records'] == second['records']
         and first['expected_manifest'] != second['expected_manifest'], 'VIEW_SAME_ORIGINAL_INVENTORY')
    spent = read(root / 'results/view-s07-spend.json')
    need(spent['status'] == 'PASS'
         and int(first['creation_height']) <= int(first['cut']) < int(spent['height'])
         <= int(second['cut']), 'VIEW_ACTUAL_SPEND_BETWEEN_CUTS')
    exported = [read(root / f'results/view-s07-export-{label}.json') for label in ('F1', 'F2')]
    need(all(item['status'] == 'PASS' and item['actual_owner_ipc'] for item in exported),
         'VIEW_GENUINE_OWNER_EXPORT_REQUIRED')
    manifest, runtime = read(root / 'native/manifest.json'), read(root / 'runtime.json')
    binary = regular(args.verifier.resolve(strict=True))
    frozen = read(root / 'artifact-bindings.json')['provenance']['build_metadata']
    need(digest(binary) == frozen['disclosure_verifier_sha256'], 'VIEW_STANDALONE_VERIFIER_PIN')
    helper = regular(Path(runtime['roles']['helper']['path']))
    need(digest(helper) == runtime['roles']['helper']['sha256_hex'], 'VIEW_HELPER_PIN')
    public = root / 'viewer-inputs'
    keys = root / 'viewer-audit-keys'
    private_directory(public)
    private_directory(keys)
    trust = [root / 'native/profile', helper, root / 'native/engine-genesis.json',
             root / 'native/pndr-local-authorization.json']
    supplied = {'public_trust': [entry for path in trust for entry in inventory(path)],
                'approved_expectations': [entry for path in expected_paths for entry in inventory(path)],
                'histories': [inventory(Path(item['blocks'])) for item in expectations],
                'per_process': []}
    key_bytes, grant_paths, key_paths, receipts = [], [], [], []
    for label, item, expectation in zip(('F1', 'F2'), exported, expectations):
        need(int(item['cut']) == int(expectation['cut'])
             and int(item['replay_height']) == int(expectation['replay_height']), 'VIEW_EXPORT_CUT')
        need(item['financial_nonmutation'] is True
             and item['financial_before'] == item['financial_after']
             and item['proof_jobs_started'] == 1 and item['network_jobs_started'] == 0
             and item['worker_failures'] == 0 and item['unexported_positive_change_count'] > 0,
             'VIEW_EXPORT_FINANCIAL_ISOLATION')
        original_grant = regular(Path(item['grant_file']), 32768)
        original_key = regular(Path(item['audit_key_file']), 256)
        approved_path = root / f'results/view-s07-expected-{label}.json'
        need(approved_path.stat().st_mtime_ns <= original_grant.stat().st_mtime_ns,
             'VIEW_APPROVAL_BEFORE_GRANT_PUBLICATION')
        need(original_grant.parent != original_key.parent
             and not original_grant.is_relative_to(original_key.parent)
             and not original_key.is_relative_to(original_grant.parent), 'VIEW_SEPARATE_EXPORT_PARENTS')
        for path, mode in ((original_grant.parent, 0o700), (original_key.parent, 0o700),
                           (original_grant, 0o600), (original_key, 0o600)):
            need(path.stat().st_uid == os.geteuid()
                 and stat.S_IMODE(path.stat().st_mode) == mode, 'VIEW_EXPORT_PRIVATE_PERMISSIONS')
        raw_grant = original_grant.read_bytes()
        need(raw_grant.startswith(b'CECVAG01age-encryption.org/v1\n'), 'VIEW_GRANT_FRAMING')
        grant_paths.append(private_file(public / f'{label}.grant', raw_grant))
        private_directory(keys / label)
        key_bytes.append(original_key.read_bytes())
        key_paths.append(private_file(keys / label / 'audit.key', key_bytes[-1]))
        if label == 'F1':
            need(len(item['records']) == 2, 'VIEW_TWO_RECEIPTS')
            for row in item['records']:
                recipient = regular(Path(row['file']), 274).read_bytes()
                payer = regular(Path(row['payer_file']), 274).read_bytes()
                need(len(recipient) == 274 and recipient == payer, 'VIEW_PAYER_RECIPIENT_IDENTICAL')
                approved_row = next(r for r in expectation['records'] if r['asset'] == row['asset'])
                need(int(row['index']) == int(approved_row['index']), 'VIEW_SELECTED_RECEIPT_INDEX')
                receipts.append((row, private_file(public / f'{row["asset"]}.cecv', recipient)))
    need(key_bytes[0] != key_bytes[1] and key_public(key_bytes[0]) != key_public(key_bytes[1]),
         'VIEW_FRESH_IDENTITIES_AND_PUBLIC_RECIPIENTS')

    def execute(kind, expectation, evidence, key=None, replacements=(), refusal=None):
        command = [str(binary), kind, '--profile', str(trust[0]), '--native-helper', str(helper),
                   '--genesis', str(trust[2]), '--genesis-sha256', manifest['engine_genesis_sha256'],
                   '--config-hash', manifest['config_hash_hex'], '--blocks', expectation['blocks'],
                   '--height', str(expectation['replay_height']), '--local-authorization', str(trust[3])]
        if kind == 'verify':
            command += ['--disclosure', str(evidence)]
        else:
            command += ['--grant', str(evidence), '--audit-key-file', str(key),
                        '--expected-manifest', expectation['expected_manifest'],
                        '--mode', expectation['mode'], '--challenge', expectation['challenge']]
        for flag, value in replacements:
            command[command.index(flag) + 1] = str(value)
        result = subprocess.run(command, env=ENVIRONMENT, capture_output=True, timeout=180,
                                cwd=public, stdin=subprocess.DEVNULL)
        supplied['per_process'].append({'operation': kind, 'expected_result': refusal or 'PASS',
                                        'argv': command, 'environment': ENVIRONMENT,
                                        'selected_input': inventory(evidence),
                                        'audit_key': inventory(key) if key else []})
        if refusal:
            need(result.returncode != 0 and not result.stdout
                 and result.stderr.startswith(b'VERIFICATION_FAILED ')
                 and refusal.encode() in result.stderr, 'VIEW_EXPECTED_REFUSAL_' + refusal)
            return refusal
        need(result.returncode == 0 and not result.stderr, 'VIEW_STANDALONE_VERIFIER_FAILED')
        return json.loads(result.stdout)

    receipt_reports = []
    for row, path in receipts:
        report = execute('verify', first, path)
        need(report['status'] == 'AUTHENTICATED_RECEIPT' and row_identity(report)
             == (first['transaction'], int(row['index']), row['asset'])
             and int(report['atomic_amount']) == 5
             and int(report['inclusion_height']) == int(first['creation_height'])
             and int(report['cut_height']) == int(first['cut'])
             and int(report['anchor_height']) == int(first['replay_height']), 'VIEW_RECEIPT_REPORT')
        receipt_reports.append(report)
    reports = []
    for index, expectation in enumerate(expectations):
        report = execute('verify-grant', expectation, grant_paths[index], key_paths[index])
        check_report(report, expectation, spent, later=index == 1)
        reports.append(report)
    for field in ('cut_state_hash', 'anchor_hash', 'network', 'configuration', 'profile',
                  'engine_genesis_sha256'):
        need(all(report[field] == reports[0][field] for report in receipt_reports),
             'VIEW_RECEIPT_GRANT_CONTEXT')
    changed = bytearray(grant_paths[0].read_bytes())
    changed[-1] ^= 1  # authenticated payload, preserving outer and age header framing
    altered = private_file(public / 'altered.grant', changed)
    refusals = {
        'F1_with_F2_key': execute('verify-grant', first, grant_paths[0], key_paths[1], refusal='GRANT_Authentication'),
        'F2_with_F1_key': execute('verify-grant', second, grant_paths[1], key_paths[0], refusal='GRANT_Authentication'),
        'altered_ciphertext': execute('verify-grant', first, altered, key_paths[0], refusal='GRANT_Authentication'),
        'wrong_expected_M': execute('verify-grant', first, grant_paths[0], key_paths[0],
                                    [('--expected-manifest', second['expected_manifest'])], 'ExpectedManifest'),
        'wrong_configuration': execute('verify-grant', first, grant_paths[0], key_paths[0],
                                       [('--config-hash', 'ff' * 32)], 'TRUST'),
        'F1_with_later_replay': execute('verify-grant', first, grant_paths[0], key_paths[0],
                                      [('--height', second['replay_height']), ('--blocks', second['blocks'])],
                                      'Control(Proof(Binding))'),
    }
    probes = [key.rstrip(b'\n') for key in key_bytes]
    for _, path in receipts:
        receipt = path.read_bytes()
        opening = receipt[170:]  # CECVSP01 + four NAM IDs + transaction ID + u16 index
        probes += [receipt, receipt.hex().encode(), opening, opening.hex().encode()]
    scan = bounded_capture_scan(root, probes)
    result = {'status': 'PASS', 'scope': 'S07 independent selected-record verification',
              'public_only_distinct_process': True, 'os_sandbox_claimed': False,
              'services_closed': services, 'verifier_sha256': digest(binary),
              'strict_authenticated_bundle_decode': True, 'exact_two_original_rows': True,
              'fresh_key_identities_and_public_recipients': True,
              'receipt_reports': receipt_reports, 'grant_reports': reports,
              'refusals': refusals, 'supplied_inputs': supplied, 'privacy_scan': scan}
    private_file(root / 'results/view-s07-verification.json',
                 (json.dumps(result, sort_keys=True, indent=2) + '\n').encode())
    print('VIEW_S07_INDEPENDENT_VERIFICATION_PASS')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, required=True)
    parser.add_argument('--verifier', type=Path, required=True)
    run(parser.parse_args())
