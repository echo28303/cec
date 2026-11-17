#!/usr/bin/env python3
"""Exact S18-P2 continuation grants and explicitly selected local windows."""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
from pathlib import Path
import stat
import time

_roots_spec = importlib.util.spec_from_file_location('s18_continuation_roots', Path(__file__).with_name('swaps_s18_roots.py'))
roots = importlib.util.module_from_spec(_roots_spec)
_roots_spec.loader.exec_module(roots)
ROOT = roots.selected_root()
AUTHORITY_MESSAGES = ['I authorize 5 more continuations.', 'Start a new deadline.']
AUTHORITY_MESSAGES_3 = ['I authorize 10 more continuations for a total of 20, and 2 deadline resets if needed.']
BUDGET_NS = 28_800 * 10**9
CLEANUP_NS = 1_800 * 10**9
WINDOW_FIELDS = {'schema', 'root', 'parent_sha256', 'authorization_sha256', 'boot_id',
    'first_sequence', 'maximum_continuations', 'started_monotonic_ns', 'started_unix_seconds',
    'deadline_monotonic_ns', 'work_deadline_monotonic_ns', 'budget_seconds',
    'cleanup_reserve_seconds', 'first_selection_sha256'}
AUTHORIZATION_FIELDS_3 = {'schema', 'root', 'parent_sha256', 'previous_authorization_sha256',
    'previous_cleanup_sha256', 'used_prefix', 'first_sequence', 'maximum_continuations',
    'additional_continuations', 'budget_seconds', 'cleanup_reserve_seconds', 'authority_messages',
    'additional_deadline_resets', 'maximum_operational_window_sequence',
    'current_operational_window_sha256', 'deadline_reset_used', 'recorded_monotonic_ns'}
AUTHORIZATION_FIELDS = {'schema', 'root', 'parent_sha256', 'previous_authorization_sha256',
    'previous_cleanup_sha256', 'used_prefix', 'first_sequence', 'maximum_continuations',
    'additional_continuations', 'budget_seconds', 'cleanup_reserve_seconds', 'authority_messages'}
PRIMARY_AUTHORIZATION_SHA256 = '0cfce20bf571d722d2c26d4c21e3cbd799b317b6c7fa3dc3444d9e19cbe13c2c'
PRIMARY_ORIGINAL_AUTHORIZATION_SHA256 = 'bf2a5b5d18f1090e583d340374e23b1581c69748458a5eaf26c939e8fbb23fab'
PRIMARY_MESSAGE = 'I authorize 5 more attempts and a new deadline if needed.'
PRIMARY_RETENTION_REPORT_BYTES = 64 * 1024 * 1024
PREVIOUS_RECOVERY_AUTHORIZATION_SHA256 = '99ae1bb2614a5079368c178441abff0df43670f0bb6e32ad66058e3dcc334791'
RECOVERY_AUTHORIZATION_SHA256 = 'bde0caf90256d5a8de73d412a436c65b9ba8f30fe24c0034e308bb019db94b10'
ADDITIONAL_RECOVERY_AUTHORIZATION_SHA256 = 'bd9f087c4f2ba9966fef858633c3fb49a2b84b495b62cc6b991a8df87443c314'
STOPPED_RECOVERY_CUT_SHA256 = '3779a68f306fc4ef4ddee078968ed9322f3216e2c3ef316672c74c9a7398fe45'
INACTIVE_RESTORE_CUT_SHA256 = '8034a387f47e690d1f92eb6f11266603ae015e465d13bc82cf80932144ccd154'
REBIND_RESTORE_CUT_SHA256 = 'c857cf8a7e0bc99a68c6e0f3408702d08287cec9eeac7192f56b9da8bddf98e4'
PREARCHIVE_RESTORE_CUT_SHA256 = '6db0d23a045e35d036c3d46bd0fe227f65960d6c9aa95087d378b73507802571'
POST_FENCE_AUTHORIZATION_SHA256 = '7acc5664e91854ab1bd10cc038c985cf75663c74b9019fcbf909b1db72766638'
POST_FENCE_INITIAL_METADATA_ENTRIES = 4961
POST_FENCE_METADATA_ENTRIES = 65536
TERMINAL_STARTUP_18_SHA256 = 'a0d3fdd2b476019e15816b7584daeb4318a805bd69930ad0305e57ddb3f31ddf'
TERMINAL_STARTUP_19_SHA256 = '2f85eedf1e7b38ef44a38687059529829910762006131f1050aa46f11caa5b02'
PRIMARY_OPERATIONAL_AUTHORIZATION_SHA256 = '9447e519bb3be6426d7a6125a21ad6b46b6e91e24409fbd7bce51dcdadb01a0c'
RECOVERY_SCOPE_CORRECTION = ('Original P2-A04 requires actual stale-writer refusal. The existing bounded '
    'negative authenticates original protected custody only after real FENCE; it cannot open a financial '
    'wallet/actor, dispatch an operation, or change source control metadata. Restoration and all financial '
    'use remain destination-only.')


def _need(value, code):
    if not value:
        raise RuntimeError('S18_RENEWAL_' + code)


def _root(root):
    _need(ROOT != roots.R3, 'R2_CONTINUATION_ONLY')
    root = Path(root)
    _need(root == ROOT and root.resolve(strict=True) == root, 'EXACT_ROOT')
    info = root.lstat()
    _need(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid()
          and stat.S_IMODE(info.st_mode) == 0o700, 'PRIVATE_ROOT')
    return root


def _pairs(pairs):
    value = {}
    for name, item in pairs:
        _need(name not in value, 'DUPLICATE_FIELD')
        value[name] = item
    return value


def _bytes(path, maximum=262144):
    _need(path.resolve(strict=True) == path, 'CANONICAL_FILE')
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(descriptor, 'rb') as stream:
        info = os.fstat(stream.fileno())
        _need(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
              and stat.S_IMODE(info.st_mode) in (0o400, 0o600) and info.st_nlink == 1
              and info.st_size <= maximum, 'PRIVATE_FILE')
        raw = stream.read(maximum + 1)
        _need(len(raw) == info.st_size, 'FILE_BOUND')
        return raw


def _read(path):
    value = json.loads(_bytes(path), object_pairs_hook=_pairs)
    _need(type(value) is dict, 'OBJECT')
    return value


def _sha(path):
    return hashlib.sha256(_bytes(path)).hexdigest()


def _primary_manifest(path, digest=None):
    raw = _bytes(path, PRIMARY_RETENTION_REPORT_BYTES)
    if digest is not None:
        _need(hashlib.sha256(raw).hexdigest() == digest, 'PRIMARY_MANIFEST_SHA256')
    value = json.loads(raw, object_pairs_hook=_pairs)
    _need(type(value) is dict, 'OBJECT')
    return value


def _digest(value):
    return type(value) is str and len(value) == 64 and all(c in '0123456789abcdef' for c in value)


def _write(path, value, maximum=None):
    raw = json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()
    _need(maximum is None or len(raw) <= maximum, 'WRITE_BOUND')
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, 'wb') as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    descriptor = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _private_metadata(path, maximum=PRIMARY_RETENTION_REPORT_BYTES, directory=False):
    path = Path(path)
    _need(path.resolve(strict=True) == path, 'PRIMARY_CANONICAL_PATH')
    info = path.lstat()
    _need(info.st_uid == os.geteuid(), 'PRIMARY_PRIVATE_OWNER')
    if directory:
        _need(stat.S_ISDIR(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o700,
              'PRIMARY_PRIVATE_DIRECTORY')
    else:
        _need(stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) in (0o400, 0o600)
              and info.st_nlink == 1 and info.st_size <= maximum, 'PRIMARY_PRIVATE_FILE')
    return info


def _primary_sha(path):
    """Hash a bounded retention report without decoding its private inventory."""
    before = _private_metadata(path)
    digest = hashlib.sha256()
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(descriptor, 'rb') as stream:
        held = os.fstat(stream.fileno())
        _need((held.st_dev, held.st_ino) == (before.st_dev, before.st_ino),
              'PRIMARY_FILE_CHANGED')
        count = 0
        while chunk := stream.read(65536):
            count += len(chunk)
            _need(count <= PRIMARY_RETENTION_REPORT_BYTES, 'PRIMARY_FILE_BOUND')
            digest.update(chunk)
        after = os.fstat(stream.fileno())
    _need(count == before.st_size and
          (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns)
          == (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns),
          'PRIMARY_FILE_CHANGED')
    return digest.hexdigest()


def _primary_selection(root, path, digest):
    path = Path(path)
    _need(path.is_absolute() and path.parent == root / 'primary-continuations'
          and _digest(digest), 'PRIMARY_SELECTION_PATH')
    _private_metadata(path.parent, directory=True)
    _need(_sha(path) == digest, 'PRIMARY_SELECTION_SHA256')
    return path


def _additional_recovery_authorization(root, primary, prefix, window_sha256):
    directory = root.parent / 'fresh-attempts'
    path = directory / 'primary-0004.json'
    _need(_sha(path) == ADDITIONAL_RECOVERY_AUTHORIZATION_SHA256,
          'ADDITIONAL_RECOVERY_AUTHORIZATION_SHA256')
    grant = _read(path)
    previous = _original_recovery_authorization(root)
    _need(grant['schema'] == 'cec-swaps-s18-additional-recovery-authorization-v1'
          and grant['authority_message'] == 'I authorize 5 more attempts.'
          and grant['root'] == str(root) and grant['allowed_stage'] == 'captured-inactive-recovery'
          and all(type(grant[name]) is int and grant[name] == expected for name, expected in
                  (('first_sequence', 6), ('additional_attempts', 5), ('maximum_combined_attempts', 10)))
          and grant['deadline_renewed'] is False
          and grant['original_authorization_sha256'] == PRIMARY_ORIGINAL_AUTHORIZATION_SHA256
          and grant['primary_authorization_sha256'] == PRIMARY_AUTHORIZATION_SHA256
          and grant['previous_recovery_authorization_sha256'] == RECOVERY_AUTHORIZATION_SHA256
          and grant['original_parent_sha256'] == previous['original_parent_sha256']
              == primary['original_parent_sha256']
          and grant['window_sha256'] == previous['window_sha256'] == window_sha256
          and set(prefix) == {f'use-{n:04}.json' for n in range(1, 6)}
          and grant['used_prefix'] == prefix
          and all(grant[name] == previous[name] == primary[name] for name in
                  ('native_fund_transaction', 'bitcoin_fund_transaction'))
          and all(grant[name] == previous[name] for name in
                  ('retained_files_sha256', 'restored_master_inventory', 'original_owner_offline_sha256',
                   'recovery_view_prepared_sha256', 'constraints'))
          and grant['initial_cleanup'] == 'cleanup-primary-05.json'
          and grant['initial_cleanup_sha256'] == _sha(root / 'cleanup-primary-05.json')
          and grant['initial_service_retention'] == dict(sequence=5, report='retained-services-5.json',
              sha256=_primary_sha(root / 'retained-services-5.json')),
          'ADDITIONAL_RECOVERY_ORIGINAL_CONTEXT')
    fifth = _read(directory / 'use-0005.json')
    _need(fifth.get('stage') == 'captured-inactive-recovery'
          and fifth.get('recovery_authorization_sha256') == RECOVERY_AUTHORIZATION_SHA256,
          'ADDITIONAL_RECOVERY_ORIGINAL_FIFTH_USE')
    return grant


def _post_fence_authorization(root):
    path = root.parent / 'fresh-attempts/primary-0005.json'
    grant = _primary_manifest(path, POST_FENCE_AUTHORIZATION_SHA256)
    _need(_sha(root.parent / 'fresh-attempts/primary-0004.json') == ADDITIONAL_RECOVERY_AUTHORIZATION_SHA256,
          'POST_FENCE_PREVIOUS_AUTHORIZATION')
    previous = _read(root.parent / 'fresh-attempts/primary-0004.json')
    prefix = {f'use-{n:04}.json': _sha(root.parent / 'fresh-attempts' / f'use-{n:04}.json')
              for n in range(1, 11)}
    constraints = ('no_new_payment_or_credential', 'no_second_fence', 'operational_resets_only',
        'original_clock_origin_terms_fees_services_limits_unchanged', 'owning_locked_reconciliation_required',
        'preserve_uncertain_history_publication')
    _need(grant['schema'] == 'cec-swaps-s18-post-fence-continuation-authorization-v1'
          and grant['root'] == str(root) and grant['allowed_stage'] == 'captured-inactive-recovery'
          and grant['authority_message'] == 'I authorize 10 more attempts and 2 deadline resets.'
          and all(type(grant[k]) is int and grant[k] == n for k, n in
                  (('first_sequence', 11), ('additional_attempts', 10), ('maximum_combined_attempts', 20),
                   ('additional_deadline_resets', 2), ('maximum_operational_window_sequence', 4),
                   ('budget_seconds', 28800), ('cleanup_reserve_seconds', 1800)))
          and grant['previous_recovery_authorization_sha256'] == ADDITIONAL_RECOVERY_AUTHORIZATION_SHA256
          and grant['original_authorization_sha256'] == PRIMARY_ORIGINAL_AUTHORIZATION_SHA256
          and grant['primary_authorization_sha256'] == PRIMARY_AUTHORIZATION_SHA256
          and grant['original_parent_sha256'] == _sha(root / 'controller-parent.json')
          and grant['window_sha256'] == _sha(root.parent / 'fresh-attempts/window-0001.json')
          and grant['used_prefix'] == prefix
          and all(grant[k] == previous[k] for k in ('native_fund_transaction', 'bitcoin_fund_transaction',
              'constraints', 'retained_files_sha256', 'restored_master_inventory',
              'original_owner_offline_sha256', 'recovery_view_prepared_sha256'))
          and grant['additional_constraints'] == {k: True for k in constraints}
          and grant['financial_claims_started'] is False
          and grant['retained_phase'] == 'verified-fence-history-publication-pending'
          and grant['native_fence_outcome'] == 'VERIFIED_RETAINED_OWNING_API_MUST_RECONCILE'
          and grant['native_restore_operation'] == 'PRESERVE_ORIGINAL_PENDING_CUSTODY_FENCE_AND_PUBLICATION'
          and grant['previous_cleanup'] == 'cleanup-primary-10.json'
          and grant['previous_cleanup_sha256'] == _sha(root / 'cleanup-primary-10.json')
          and grant['service_retention'] == dict(sequence=10, report='retained-services-10.json',
              sha256=_primary_sha(root / 'retained-services-10.json'))
          and grant['current_operational_window'] == dict(path=str(root / 'primary-continuations/window-0002.json'),
              sha256=_sha(root / 'primary-continuations/window-0002.json'))
          and type(grant['restored_destination_inventory']) is dict
          and len(grant['restored_destination_inventory']) == POST_FENCE_INITIAL_METADATA_ENTRIES,
          'POST_FENCE_AUTHORIZATION_CONTEXT')
    return grant


def _primary_operational_authorization(root):
    path = root / 'primary-continuations/authorization-window-0002.json'
    _need(_sha(path) == PRIMARY_OPERATIONAL_AUTHORIZATION_SHA256, 'PRIMARY_OPERATIONAL_AUTHORIZATION_SHA256')
    value = _read(path)
    prefix = {f'use-{n:04}.json': _sha(root.parent / 'fresh-attempts' / f'use-{n:04}.json')
              for n in range(1, 8)}
    _need(value['schema'] == 'cec-swaps-s18-primary-operational-reset-authorization-v1'
          and value['root'] == str(root)
          and value['authority_answer'] == 'Start a new operational window'
          and value['authority_question'] == ('The original window now has less time left than the required '
              '4h50 full-tail reserve. May I start a new eight-hour operational window for the remaining '
              'three attempts, retaining the 30-minute cleanup reserve and all original payments, terms, '
              'fees and service limits?')
          and value['attempt_authorization_sha256'] == ADDITIONAL_RECOVERY_AUTHORIZATION_SHA256
          and value['parent_sha256'] == _sha(root / 'controller-parent.json')
          and value['previous_window_sha256'] == _sha(root.parent / 'fresh-attempts/window-0001.json')
          and value['used_prefix'] == prefix
          and all(type(value[k]) is int and value[k] == n for k, n in
                  (('first_sequence', 8), ('maximum_combined_attempts', 10), ('remaining_attempts', 3),
                   ('budget_seconds', 28800), ('cleanup_reserve_seconds', 1800)))
          and all(value[k] is True for k in ('native_clock_origin_unchanged', 'no_new_funds_or_credentials',
                  'original_grants_and_parent_unchanged', 'terms_fees_service_limits_unchanged'))
          and value['supersedes_only'] == 'no_deadline_reset_for_operational_stop',
          'PRIMARY_OPERATIONAL_AUTHORIZATION_CONTEXT')
    return value


def primary_operational_window(root, path=None):
    """Read an exact historical window, or the latest; never start its clock."""
    root = _root(root)
    present = [n for n in (2, 3, 4) if os.path.lexists(root / f'primary-continuations/window-{n:04}.json')]
    if not present:
        _need(path is None or Path(path) == root / 'primary-continuations/window-0002.json', 'PRIMARY_WINDOW_PATH')
        return None
    _need(present == list(range(2, max(present) + 1)), 'PRIMARY_CONTIGUOUS_WINDOWS')
    number = max(present) if path is None else _primary_window_number(root, Path(path))
    _need(number in present, 'PRIMARY_MISSING_SELECTED_WINDOW')
    return _checked_primary_window(root, number)


def _primary_window_number(root, path):
    for number in (2, 3, 4):
        if path == root / f'primary-continuations/window-{number:04}.json':
            return number
    raise RuntimeError('S18_RENEWAL_PRIMARY_WINDOW_PATH')


def _checked_primary_window(root, number):
    path = root / f'primary-continuations/window-{number:04}.json'
    value = _read(path)
    _window_limits(value)
    _need(value['schema'] == 'cec-swaps-s18-operational-window-v1'
          and value['root'] == str(root) and value['parent_sha256'] == _sha(root / 'controller-parent.json')
          and value['boot_id'] == Path('/proc/sys/kernel/random/boot_id').read_text().strip()
          and type(value['first_sequence']) is int and type(value['maximum_continuations']) is int
          and _digest(value['first_selection_sha256']), 'PRIMARY_OPERATIONAL_WINDOW_CONTEXT')
    if number == 2:
        _primary_operational_authorization(root)
        _need(value['authorization_sha256'] == PRIMARY_OPERATIONAL_AUTHORIZATION_SHA256
              and value['first_sequence'] == 8 and value['maximum_continuations'] == 10,
              'PRIMARY_OPERATIONAL_WINDOW_CONTEXT')
    else:
        grant = _post_fence_authorization(root)
        previous = _checked_primary_window(root, number - 1)
        _need(value['authorization_sha256'] == POST_FENCE_AUTHORIZATION_SHA256
              and 11 <= value['first_sequence'] <= 20 and value['maximum_continuations'] == 20
              and value['first_sequence'] > previous['window']['first_sequence']
              and value['started_monotonic_ns'] >= previous['window']['started_monotonic_ns']
              and value['started_monotonic_ns'] >= grant['recorded_monotonic_ns'],
              'PRIMARY_OPERATIONAL_RESET_WINDOW')
    return dict(path=str(path), sha256=_sha(path), window=value)


def primary_context(root, admission=True):
    """Bind the next or consumed primary use without starting a window."""
    return _primary_context(root, admission)


def _terminal_startup_resolution(root, completed, cleanup, cleanup_sha256):
    _need(type(completed) is int and completed in (18, 19), 'TERMINAL_STARTUP_EXACT_COMPLETED')
    digest = TERMINAL_STARTUP_18_SHA256 if completed == 18 else TERMINAL_STARTUP_19_SHA256
    capture_name = 's18-resident-bob-07' if completed == 18 else 's18-resident-bob-08'
    path = root / f'primary-continuations/terminal-startup-{completed:04}.json'
    _need(_sha(path) == digest, 'TERMINAL_STARTUP_RESOLUTION_SHA256')
    value = _read(path)
    use_path = root.parent / 'fresh-attempts' / f'use-{completed:04}.json'
    used = _read(use_path)
    selection = _primary_selection(root, used['selection'], used['selection_sha256'])
    selected = _read(selection)
    folder = root / 'captures' / capture_name
    _need(value['schema'] == 'cec-swaps-s18-terminal-startup-resolution-v1'
          and value['root'] == str(root) and type(value['sequence']) is int and value['sequence'] == completed
          and value['reconciled_error'] == 'OWNER_1_RuntimeError'
          and value['terminal_stage'] == 'S18_FRESH_RECOVERED_START_PREVIEW'
          and cleanup['owner_stop_errors'] == ['OWNER_1_RuntimeError']
          and cleanup['native_stop_complete'] is True and cleanup['service_state_active'] is True
          and len(cleanup['owned_children']) == 11
          and all(row['actual_exit'] is not None or row['actual_signal'] is not None
                  for row in cleanup['owned_children'])
          and value['cleanup'] == dict(path=str(root / f'cleanup-primary-{completed:02}.json'), sha256=cleanup_sha256)
          and value['use'] == dict(path=str(use_path), sha256=_sha(use_path))
          and value['selection'] == dict(path=str(selection), sha256=used['selection_sha256'])
          and value['parent_sha256'] == _sha(root / 'controller-parent.json')
          and value['operational_window'] == dict(path=used['operational_window'], sha256=used['operational_window_sha256'])
          and cleanup['operational_window_sha256'] == used['operational_window_sha256']
          and value['service_retention'] == dict(sequence=completed, report=f'retained-services-{completed}.json',
              sha256=_primary_sha(root / f'retained-services-{completed}.json'))
          and cleanup['retained_services'] == f'retained-services-{completed}.json'
          and value['capture'] == dict(path=str(folder), **{name + '_sha256': _sha(folder / name)
              for name in ('process.json', 'wait.json', 'stdout', 'stderr')}), 'TERMINAL_STARTUP_EXACT_CONTEXT')
    process, wait = _read(folder / 'process.json'), _read(folder / 'wait.json')
    stdout, stderr = _bytes(folder / 'stdout'), _bytes(folder / 'stderr')
    bob = [row for row in cleanup['owned_children'] if row['label'] == 's18-resident-bob']
    prefix = (b'' if completed == 18 else b'S23_HISTORY_STAGE stage=S18_START_PREVIEW_CHECKPOINT class=NETWORK\n')
    _need(process['label'] == 's18-resident-bob' and process['capture'] == capture_name
          and type(process['pid']) is int and process['pid'] > 1
          and process['boot_id'] == _read(root / 'controller-parent.json')['boot_id']
          and type(process['start_ticks']) is str and process['start_ticks'].isdecimal()
          and int(process['start_ticks']) > 0
          and bob == [dict(label='s18-resident-bob', pid=process['pid'], actual_exit=101, actual_signal=None)]
          and wait == dict(actual_exit=101, completed_without_native_ready=True, timed_out=False)
          and stdout.startswith(b'\nrunning 1 test\n')
          and b'test nam_payments_native::swaps_s18::native_swaps_s18_phase ... FAILED' in stdout
          and b'test result: FAILED. 0 passed; 1 failed;' in stdout
          and b'SWAPS_S18_PHASE_PASS' not in stdout
          and stderr.startswith(prefix + b'SWAPS_S18_PHASE_FAIL class=S18_FRESH_RECOVERED_START_PREVIEW\n')
          and stderr.count(b'S23_HISTORY_STAGE') == int(completed == 19)
          and stderr.count(b'SWAPS_S18_PHASE_FAIL class=') == 1,
          'TERMINAL_STARTUP_BEFORE_ACTOR_START')
    source = dict(path='crates/cec-wallet/src/swaps_s18_recovered_resident.rs', bytes=8951,
        sha256='346ab351525bb40e9fe34b4509311222cd172440116f9e608693ca466976974f',
        preview_start=3312, preview_propagation=3471, recovered_start_call=3766)
    host_path, controller_path = Path(value['host_build']['path']), Path(value['controller_build']['path'])
    _need(value['host_build']['sha256'] == selected['host_build'] == _sha(host_path)
          and value['controller_build']['sha256'] == selected['controller_build'] == _sha(controller_path)
          and value['compiled_source'] == source, 'TERMINAL_STARTUP_COMPILED_SOURCE')
    host, controller = _read(host_path), _read(controller_path)
    pin = dict(bytes=source['bytes'], sha256=source['sha256'])
    artifact = value['wallet_test']
    binary = Path(artifact['path']); info = binary.lstat()
    _need(host['roles'] == {'wallet_test': dict(bytes=artifact['bytes'], sha256=artifact['sha256'])}
          and controller['roles']['wallet_test'] == host['roles']['wallet_test']
          and host['provenance']['parent_sha256'] == value['parent_sha256']
          and host['provenance']['compiled_changed_source'][source['path']]
              == host['provenance']['source_files'][source['path']]
              == selected['corrected_source']['source_files'][source['path']] == pin
          and binary.resolve(strict=True) == binary and binary.name == artifact['sha256']
          and stat.S_ISREG(info.st_mode)
          and dict(device=info.st_dev, inode=info.st_ino, mode=stat.S_IMODE(info.st_mode),
              uid=_primary_mapped_id(info.st_uid, '/proc/self/uid_map'),
              nlink=info.st_nlink, mtime_ns=info.st_mtime_ns, ctime_ns=info.st_ctime_ns, bytes=info.st_size)
              == {name: artifact[name] for name in ('device', 'inode', 'mode', 'uid', 'nlink', 'mtime_ns', 'ctime_ns', 'bytes')}
          and process['argv'][-6:] == [str(binary), 'nam_payments_native::swaps_s18::native_swaps_s18_phase',
              '--ignored', '--exact', '--nocapture', '--test-threads=1'], 'TERMINAL_STARTUP_EXECUTED_HOST')
    return dict(path=str(path), sha256=digest)


def _primary_context(root, admission=True, check_cutoff=True):
    """Same funded r2 only; consumed invocations share their original cut.

    Admission selects the next unused ordinal. Read-only binding returns the
    current consumed ordinal, including ten, and its preceding stopped cut.
    The entry controller owns the retained financial-context and stage checks.
    """
    root = _root(root)
    _need(type(admission) is bool, 'PRIMARY_ADMISSION_BOOLEAN')
    directory = root.parent / 'fresh-attempts'
    _private_metadata(directory, directory=True)
    primary = directory / 'primary-0001.json'
    original = directory / 'authorization-0001.json'
    _need(_sha(primary) == PRIMARY_AUTHORIZATION_SHA256
          and _sha(original) == PRIMARY_ORIGINAL_AUTHORIZATION_SHA256,
          'PRIMARY_AUTHORIZATION_SHA256')
    grant, old = _read(primary), _read(original)
    roots = [str(root.parent / f'r{n}') for n in range(2, 7)]
    _need(grant['schema'] == 'cec-swaps-s18-same-funded-primary-authorization-v1'
          and grant['root'] == str(root) and grant['authority_message'] == PRIMARY_MESSAGE
          and grant['allowed_stage'] == 'funded-before-source-denial'
          and type(grant['first_sequence']) is int and grant['first_sequence'] == 2
          and type(grant['maximum_attempts']) is int and grant['maximum_attempts'] == 5
          and grant['used_prefix'] == [1]
          and grant['original_authorization_sha256'] == PRIMARY_ORIGINAL_AUTHORIZATION_SHA256
          and _digest(grant['native_fund_transaction'])
          and _digest(grant['bitcoin_fund_transaction'])
          and old['schema'] == 'cec-swaps-s18-fresh-attempt-authorization-v1'
          and old['authority_message'] == PRIMARY_MESSAGE and old['root_parent'] == str(root.parent)
          and old['attempt_roots'] == roots and old['maximum_attempts'] == 5
          and old['budget_seconds'] == 28800 and old['cleanup_reserve_seconds'] == 1800
          and old['preserved_root'] == str(root.parent / 'r1'), 'PRIMARY_AUTHORIZATION_CONTEXT')
    parent_path = root / 'controller-parent.json'
    _need(_sha(parent_path) == grant['original_parent_sha256'], 'PRIMARY_ORIGINAL_PARENT_PIN')
    parent = _read(parent_path)
    window_path = directory / 'window-0001.json'
    window_sha256 = _sha(window_path)
    _need(window_sha256 == grant['window_sha256'], 'PRIMARY_ORIGINAL_WINDOW_PIN')
    window = _read(window_path)
    boot = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
    start, work, end = (window[k] for k in
                       ('started_monotonic_ns', 'work_deadline_monotonic_ns', 'deadline_monotonic_ns'))
    _need(all(type(n) is int for n in (start, work, end)) and start >= 0
          and window['schema'] == 'cec-swaps-s18-fresh-window-v1'
          and window['authorization_sha256'] == PRIMARY_ORIGINAL_AUTHORIZATION_SHA256
          and window['boot_id'] == boot and window['budget_seconds'] == 28800
          and window['cleanup_reserve_seconds'] == 1800
          and end == start + BUDGET_NS and work == end - CLEANUP_NS
          and parent['schema'] == 'cec-swaps-s18-parent-v1' and parent['boot_id'] == boot
          and all(parent[k] == window[k] for k in
                  ('started_monotonic_ns', 'work_deadline_monotonic_ns', 'deadline_monotonic_ns',
                   'budget_seconds', 'cleanup_reserve_seconds')),
          'PRIMARY_ORIGINAL_WINDOW_CONTEXT')
    paths = sorted(directory.glob('use-*.json'))
    _need(1 <= len(paths) <= 20 and [p.name for p in paths]
          == [f'use-{n:04}.json' for n in range(1, len(paths) + 1)], 'PRIMARY_CONTIGUOUS_USES')
    sequence = len(paths) + int(admission)
    current = _read(paths[-1])
    selected_window = (current.get('operational_window') if sequence >= 11 and not admission else
                       str(root / 'primary-continuations/window-0002.json') if not admission else None)
    operational = primary_operational_window(root, selected_window) if sequence >= 8 else None
    windows = {operational['path']: operational} if operational is not None else {}
    _need(_sha(paths[0]) == grant['first_use_sha256'], 'PRIMARY_FIRST_USE_PIN')
    rows = []
    for ordinal, path in enumerate(paths, 1):
        value = _read(path)
        _need(value['ordinal'] == ordinal and type(value['ordinal']) is int
              and value['root'] == str(root) and value['window_sha256'] == window_sha256
              and type(value['admitted_monotonic_ns']) is int,
              'PRIMARY_BOUND_USE')
        if ordinal >= 8:
            _need(operational is not None, 'PRIMARY_MISSING_OPERATIONAL_WINDOW')
            use_path = (str(root / 'primary-continuations/window-0002.json') if ordinal <= 10
                        else value.get('operational_window'))
            _need(type(use_path) is str, 'PRIMARY_CONSUMED_WINDOW_PATH')
            if use_path not in windows:
                windows[use_path] = primary_operational_window(root, use_path)
            use_window = windows[use_path]
            _need(value.get('operational_window_sha256') == use_window['sha256'],
                  'PRIMARY_CONSUMED_OPERATIONAL_WINDOW')
        limits = use_window['window'] if ordinal >= 8 else window
        _need(limits['started_monotonic_ns'] <= value['admitted_monotonic_ns']
              < limits['work_deadline_monotonic_ns'], 'PRIMARY_BOUND_USE')
        if ordinal == 1:
            _need(value['schema'] == 'cec-swaps-s18-fresh-attempt-use-v1'
                  and value['authorization_sha256'] == PRIMARY_ORIGINAL_AUTHORIZATION_SHA256,
                  'PRIMARY_FIRST_USE_CONTEXT')
        else:
            _need(value['schema'] == 'cec-swaps-s18-same-funded-primary-use-v1'
                  and value['primary_authorization_sha256'] == PRIMARY_AUTHORIZATION_SHA256
                  and value['original_authorization_sha256'] == PRIMARY_ORIGINAL_AUTHORIZATION_SHA256,
                  'PRIMARY_USE_CONTEXT')
            _primary_selection(root, value['selection'], value['selection_sha256'])
            if ordinal >= 6:
                _need(value.get('stage') == 'captured-inactive-recovery'
                      and value.get('recovery_authorization_sha256') == (POST_FENCE_AUTHORIZATION_SHA256
                          if ordinal >= 11 else ADDITIONAL_RECOVERY_AUTHORIZATION_SHA256),
                      'ADDITIONAL_RECOVERY_USE_CONTEXT')
            if ordinal == 7:
                _need(value.get('stopped_recovery_cut_sha256') == STOPPED_RECOVERY_CUT_SHA256,
                      'STOPPED_RECOVERY_CONSUMED_CUT')
            if ordinal == 8:
                _need(value.get('stopped_recovery_cut_sha256') == INACTIVE_RESTORE_CUT_SHA256,
                      'INACTIVE_RESTORE_CONSUMED_CUT')
            if ordinal == 9:
                _need(value.get('stopped_recovery_cut_sha256') == REBIND_RESTORE_CUT_SHA256,
                      'REBIND_RESTORE_CONSUMED_CUT')
            if ordinal == 10:
                _need(value.get('stopped_recovery_cut_sha256') == PREARCHIVE_RESTORE_CUT_SHA256,
                      'PREARCHIVE_RESTORE_CONSUMED_CUT')
        rows.append(value)
    prefix = {path.name: _sha(path) for path in paths}
    additional = (_additional_recovery_authorization(root, grant,
        {path.name: prefix[path.name] for path in paths[:5]}, window_sha256)
        if sequence > 5 and (directory / 'primary-0004.json').exists() else None)
    maximum = 10 if additional is not None else 5
    post_fence = (_post_fence_authorization(root) if sequence > 10
        and os.path.lexists(directory / 'primary-0005.json') else None)
    if post_fence is not None:
        maximum = 20
    limits = operational['window'] if operational is not None else window
    _need(sequence <= maximum and (not admission or not check_cutoff
          or limits['started_monotonic_ns'] <= time.monotonic_ns() < limits['work_deadline_monotonic_ns']),
          'PRIMARY_ORIGINAL_WORK_CUTOFF_OR_LIMIT')
    previous_cleanup = 'cleanup.json' if sequence <= 2 else f'cleanup-primary-{sequence - 1:02}.json'
    cleanup_path = root / previous_cleanup
    cleanup_sha256 = _sha(cleanup_path)
    if sequence <= 2:
        _need(cleanup_sha256 == grant['initial_cleanup_sha256'], 'PRIMARY_INITIAL_CLEANUP_PIN')
    cleanup = _read(cleanup_path)
    reconciliation = None
    if cleanup['owner_stop_errors'] != []:
        _need(sequence in (19, 20), 'PRIMARY_PREVIOUS_SIGNERS_STOPPED')
        reconciliation = _terminal_startup_resolution(root, sequence - 1, cleanup, cleanup_sha256)
    _need(cleanup['native_stop_complete'] is True
          and not (root / 'retention-pending.json').exists()
          and type(cleanup['owned_children']) is list
          and all(row['actual_exit'] is not None or row['actual_signal'] is not None
                  for row in cleanup['owned_children']), 'PRIMARY_PREVIOUS_SIGNERS_STOPPED')
    if sequence == 11:
        _need(cleanup.get('service_state_active') is True, 'POST_FENCE_ACTIVE_PREVIOUS_CUT')
    source = 0 if sequence <= 2 else sequence - 1
    report = 'retained-services.json' if source == 0 else f'retained-services-{source}.json'
    result = dict(sequence=sequence, used_count=len(paths),
        used_prefix=prefix, maximum_combined_attempts=maximum,
        authorization_sha256=PRIMARY_AUTHORIZATION_SHA256,
        original_authorization_sha256=PRIMARY_ORIGINAL_AUTHORIZATION_SHA256,
        authorization=grant, window=window, window_sha256=window_sha256,
        additional_recovery_authorization=additional,
        post_fence_authorization=post_fence,
        previous_cleanup=previous_cleanup, previous_cleanup_sha256=cleanup_sha256,
        operational_window=operational)
    if reconciliation is not None:
        result['terminal_startup_reconciliation'] = reconciliation
    if sequence == 8:
        cut, _ = _inactive_restore_cut(root, result, cleanup)
        result['stopped_recovery_cut'] = cut
        result['service_retention'] = _read(Path(cut['path']))['service_retention']
    elif sequence >= 12 and cleanup.get('service_state_active') is False:
        retention, carry = _post_fence_inactive_carry(root, result, cleanup)
        result['service_retention'] = retention
        result['inactive_service_carry'] = carry
    else:
        if sequence >= 12:
            _need(cleanup.get('service_state_active') is True, 'POST_FENCE_ACTIVE_PREVIOUS_CUT')
        _need(cleanup['retained_services'] == report, 'PRIMARY_IMMEDIATE_RETENTION_CUT')
        result['service_retention'] = dict(sequence=source, report=report, sha256=_primary_sha(root / report))
    return result


def _primary_relative(root, name):
    relative = Path(name)
    _need(type(name) is str and not relative.is_absolute()
          and str(relative) == name and all(part not in ('', '.', '..') for part in name.split('/')),
          'RECOVERY_RETAINED_PATH')
    path = root / relative
    _need(path.resolve(strict=True) == path, 'RECOVERY_CANONICAL_PATH')
    return path


def _primary_mapped_id(value, path):
    # Admission runs both on the host and in its one-ID controller namespace.
    # Kernel maps preserve the original host owner; they grant no file access.
    rows = [list(map(int, line.split())) for line in Path(path).read_text().splitlines()]
    _need(len(rows) == 1 and len(rows[0]) == 3, 'RECOVERY_METADATA_OWNER_MAP')
    inside, outside, count = rows[0]
    _need(inside <= value < inside + count, 'RECOVERY_METADATA_OWNER_MAP')
    return outside + value - inside


def _primary_master_metadata(path):
    info = path.lstat()
    _need(stat.S_ISREG(info.st_mode) or stat.S_ISDIR(info.st_mode), 'RECOVERY_MASTER_FILE_KIND')
    return dict(device=info.st_dev, inode=info.st_ino,
        kind='directory' if stat.S_ISDIR(info.st_mode) else 'file',
        mode=stat.S_IMODE(info.st_mode), nlink=info.st_nlink,
        uid=_primary_mapped_id(info.st_uid, '/proc/self/uid_map'),
        gid=_primary_mapped_id(info.st_gid, '/proc/self/gid_map'),
        size=info.st_size, mtime_ns=info.st_mtime_ns, ctime_ns=info.st_ctime_ns)


def _original_recovery_authorization(root):
    previous_path = root.parent / 'fresh-attempts/primary-0002.json'
    _need(_sha(previous_path) == PREVIOUS_RECOVERY_AUTHORIZATION_SHA256,
          'RECOVERY_PREVIOUS_AUTHORIZATION_SHA256')
    previous = _read(previous_path)
    path = root.parent / 'fresh-attempts/primary-0003.json'
    _need(_sha(path) == RECOVERY_AUTHORIZATION_SHA256, 'RECOVERY_AUTHORIZATION_SHA256')
    grant = _read(path)
    changed_fields = {'constraints', 'recorded_monotonic_ns',
                      'previous_recovery_authorization_sha256', 'scope_correction'}
    _need(grant['previous_recovery_authorization_sha256'] == PREVIOUS_RECOVERY_AUTHORIZATION_SHA256
          and grant['scope_correction'] == RECOVERY_SCOPE_CORRECTION
          and type(grant['recorded_monotonic_ns']) is int
          and type(previous['recorded_monotonic_ns']) is int
          and grant['recorded_monotonic_ns'] >= previous['recorded_monotonic_ns']
          and {k: v for k, v in grant.items() if k not in changed_fields}
              == {k: v for k, v in previous.items() if k not in changed_fields},
          'RECOVERY_SCOPE_CORRECTION_CONTEXT')
    return grant


def _stopped_recovery_cut(root, context, grant):
    path = root.parent / 'fresh-attempts/recovery-cut-0006.json'
    _need(_sha(path) == STOPPED_RECOVERY_CUT_SHA256, 'STOPPED_RECOVERY_CUT_SHA256')
    cut = _read(path)
    prefix = {f'use-{n:04}.json': context['used_prefix'][f'use-{n:04}.json'] for n in range(1, 7)}
    _need(cut['schema'] == 'cec-swaps-s18-stopped-recovery-cut-v1'
          and cut['root'] == str(root) and context['sequence'] == 7
          and all(type(cut[name]) is int and cut[name] == expected for name, expected in
                  (('completed_sequence', 6), ('next_sequence', 7), ('maximum_combined_attempts', 10)))
          and cut['authorization_sha256'] == ADDITIONAL_RECOVERY_AUTHORIZATION_SHA256
          and cut['parent_sha256'] == grant['original_parent_sha256']
          and cut['window_sha256'] == context['window_sha256']
          and cut['used_prefix'] == prefix
          and cut['previous_cleanup'] == context['previous_cleanup'] == 'cleanup-primary-06.json'
          and cut['previous_cleanup_sha256'] == context['previous_cleanup_sha256']
          and cut['service_retention'] == context['service_retention']
          and cut['service_retention']['sequence'] == 6
          and cut['deadline_renewed'] is False and cut['financial_claims_started'] is False
          and cut['native_fence_outcome'] == 'OWNING_API_MUST_RECONCILE'
          and cut['native_restore_operation'] == 'PRESERVE_ORIGINAL_PENDING_AND_CUSTODY'
          and cut['observed_failure'] == 'COORDINATOR_OWN_RECEIVE_ENROLLMENT/WALLET_IO_ERROR'
          and all(cut[name] == grant[name] for name in
                  ('native_fund_transaction', 'bitcoin_fund_transaction', 'constraints',
                   'retained_files_sha256')), 'STOPPED_RECOVERY_ORIGINAL_CONTEXT')
    inventory = cut['destination_inventory']
    expected = set(grant['restored_master_inventory']) | {'restored/bob', 'restored/bob/custody-v1',
        'restored/bob/engine-genesis.json', 'restored/bob/recovered-owner-pending',
        'restored/bob/recovered-owner-pending.authority-lock'}
    _need(type(inventory) is dict and len(inventory) == 27 and set(inventory) == expected,
          'STOPPED_RECOVERY_EXACT_DESTINATIONS')
    return dict(path=str(path), sha256=STOPPED_RECOVERY_CUT_SHA256), inventory


def _inactive_restore_cut(root, context, cleanup):
    path = root.parent / 'fresh-attempts/recovery-cut-0007.json'
    _need(_sha(path) == INACTIVE_RESTORE_CUT_SHA256, 'INACTIVE_RESTORE_CUT_SHA256')
    cut = _read(path)
    grant = context['additional_recovery_authorization']
    retention = dict(sequence=6, report='retained-services-6.json',
                     sha256=_primary_sha(root / 'retained-services-6.json'))
    previous, inventory = _stopped_recovery_cut(root, dict(context, sequence=7,
        previous_cleanup='cleanup-primary-06.json',
        previous_cleanup_sha256=_sha(root / 'cleanup-primary-06.json'), service_retention=retention), grant)
    used = _read(root.parent / 'fresh-attempts/use-0007.json')
    selection = _primary_selection(root, used['selection'], used['selection_sha256'])
    selected = _read(selection)
    _need(cut['schema'] == 'cec-swaps-s18-inactive-restore-cut-v1'
          and cut['root'] == str(root) and context['sequence'] == 8
          and all(type(cut[k]) is int and cut[k] == n for k, n in
                  (('completed_sequence', 7), ('next_sequence', 8), ('maximum_combined_attempts', 10)))
          and cut['authorization_sha256'] == ADDITIONAL_RECOVERY_AUTHORIZATION_SHA256
          and cut['parent_sha256'] == grant['original_parent_sha256']
          and cut['window_sha256'] == context['window_sha256']
          and cut['used_prefix'] == {f'use-{n:04}.json': context['used_prefix'][f'use-{n:04}.json']
                                    for n in range(1, 8)}
          and cut['previous_cleanup'] == context['previous_cleanup'] == 'cleanup-primary-07.json'
          and cut['previous_cleanup_sha256'] == context['previous_cleanup_sha256']
          and cleanup.get('service_state_active') is False and 'retained_services' not in cleanup
          and all(row['label'] in ('s18-restore-retained-services', 's18-public-history')
                  for row in cleanup['owned_children'])
          and cut['service_state_active'] is False
          and cut['previous_stopped_cut'] == previous
          and cut['failed_selection'] == dict(path=str(selection), sha256=used['selection_sha256'])
          and selected['schema'] == 'cec-swaps-s18-recovery-continuation-v1'
          and selected['root'] == str(root) and type(selected['sequence']) is int and selected['sequence'] == 7
          and selected['stage'] == 'captured-inactive-recovery'
          and selected['stopped_recovery_cut'] == previous
          and selected['service_retention'] == cut['service_retention'] == retention
          and cut['destination_inventory'] == inventory
          and cut['deadline_renewed'] is False and cut['financial_claims_started'] is False
          and cut['native_fence_outcome'] == 'OWNING_API_MUST_RECONCILE'
          and cut['native_restore_operation'] == 'PRESERVE_ORIGINAL_PENDING_AND_CUSTODY'
          and cut['observed_failure'] == 'CURRENT_PROFILE/Run::load before phase dispatch'
          and all(cut[k] == grant[k] for k in ('native_fund_transaction', 'bitcoin_fund_transaction',
                  'constraints', 'retained_files_sha256')), 'INACTIVE_RESTORE_EXACT_CONTEXT')
    return dict(path=str(path), sha256=INACTIVE_RESTORE_CUT_SHA256), inventory


def _rebind_restore_cut(root, context, grant):
    path = root.parent / 'fresh-attempts/recovery-cut-0008.json'
    previous_path = root.parent / 'fresh-attempts/recovery-cut-0007.json'
    _need(_sha(path) == REBIND_RESTORE_CUT_SHA256
          and _sha(previous_path) == INACTIVE_RESTORE_CUT_SHA256, 'REBIND_RESTORE_CUT_SHA256')
    cut, previous = _read(path), _read(previous_path)
    inventory, original_inventory = cut['destination_inventory'], previous['destination_inventory']
    expected = set(grant['restored_master_inventory']) | {'restored/bob', 'restored/bob/custody-v1',
        'restored/bob/engine-genesis.json', 'restored/bob/recovered-owner-pending',
        'restored/bob/recovered-owner-pending.authority-lock'}
    _need(type(inventory) is dict and type(original_inventory) is dict
          and len(inventory) == 27 and set(inventory) == set(original_inventory) == expected
          and cut['directory_metadata_delta'] == ['restored/bob']
          and {name for name in inventory if inventory[name] != original_inventory[name]} == {'restored/bob'}
          and {k: v for k, v in inventory['restored/bob'].items() if k not in ('mtime_ns', 'ctime_ns')}
              == {k: v for k, v in original_inventory['restored/bob'].items() if k not in ('mtime_ns', 'ctime_ns')}
          and all(type(inventory['restored/bob'][k]) is int
                  and inventory['restored/bob'][k] >= original_inventory['restored/bob'][k]
                  for k in ('mtime_ns', 'ctime_ns')), 'REBIND_RESTORE_EXACT_DESTINATIONS')
    used = _read(root.parent / 'fresh-attempts/use-0008.json')
    selection = _primary_selection(root, used['selection'], used['selection_sha256'])
    selected = _read(selection)
    operational = context['operational_window']
    cleanup = _read(root / context['previous_cleanup'])
    _need(cut['schema'] == 'cec-swaps-s18-rebind-restore-cut-v1'
          and cut['root'] == str(root) and context['sequence'] == 9
          and all(type(cut[k]) is int and cut[k] == n for k, n in
                  (('completed_sequence', 8), ('next_sequence', 9), ('maximum_combined_attempts', 10)))
          and cut['authorization_sha256'] == ADDITIONAL_RECOVERY_AUTHORIZATION_SHA256
          and cut['parent_sha256'] == grant['original_parent_sha256']
          and cut['window_sha256'] == context['window_sha256']
          and operational is not None
          and cut['operational_window_sha256'] == used['operational_window_sha256'] == operational['sha256']
          and cut['used_prefix'] == {f'use-{n:04}.json': context['used_prefix'][f'use-{n:04}.json']
                                    for n in range(1, 9)}
          and cut['previous_cleanup'] == context['previous_cleanup'] == 'cleanup-primary-08.json'
          and cut['previous_cleanup_sha256'] == context['previous_cleanup_sha256']
          and cleanup.get('service_state_active') is True
          and cut['service_retention'] == context['service_retention']
          and cut['service_retention']['sequence'] == 8
          and cut['previous_recovery_cut'] == dict(path=str(previous_path), sha256=INACTIVE_RESTORE_CUT_SHA256)
          and cut['failed_selection'] == dict(path=str(selection), sha256=used['selection_sha256'])
          and selected['schema'] == 'cec-swaps-s18-recovery-continuation-v1'
          and selected['root'] == str(root) and type(selected['sequence']) is int and selected['sequence'] == 8
          and selected['stage'] == 'captured-inactive-recovery'
          and selected['stopped_recovery_cut'] == cut['previous_recovery_cut']
          and selected['service_retention'] == previous['service_retention']
          and cut['deadline_renewed'] is False and cut['financial_claims_started'] is False
          and cut['native_fence_outcome'] == 'OWNING_API_MUST_RECONCILE'
          and cut['native_restore_operation'] == 'PRESERVE_ORIGINAL_PENDING_AND_CUSTODY'
          and cut['observed_failure'] == 'COORDINATOR_REBIND/RECOVERY_NOT_AUTHORIZED_OR_GUARDED'
          and all(cut[k] == grant[k] for k in ('native_fund_transaction', 'bitcoin_fund_transaction',
                  'constraints', 'retained_files_sha256')), 'REBIND_RESTORE_EXACT_CONTEXT')
    _primary_operational_selection(root, selected, used['selection_sha256'], operational)
    return dict(path=str(path), sha256=REBIND_RESTORE_CUT_SHA256), inventory


def _prearchive_restore_cut(root, context, grant):
    path = root.parent / 'fresh-attempts/recovery-cut-0009.json'
    previous_path = root.parent / 'fresh-attempts/recovery-cut-0008.json'
    _need(_sha(path) == PREARCHIVE_RESTORE_CUT_SHA256
          and _sha(previous_path) == REBIND_RESTORE_CUT_SHA256, 'PREARCHIVE_RESTORE_CUT_SHA256')
    cut, previous = _read(path), _read(previous_path)
    inventory, old = cut['destination_inventory'], previous['destination_inventory']
    added = ['restored/bob/history-cache', 'restored/bob/reconstruction',
             'restored/bob/reconstruction/custody-v1']
    expected_old = set(grant['restored_master_inventory']) | {'restored/bob', 'restored/bob/custody-v1',
        'restored/bob/engine-genesis.json', 'restored/bob/recovered-owner-pending',
        'restored/bob/recovered-owner-pending.authority-lock'}
    _need(type(inventory) is dict and type(old) is dict and len(old) == 27 and set(old) == expected_old
          and len(inventory) == 30 and set(inventory) == set(old) | set(added)
          and cut['new_prearchive_paths'] == added and cut['directory_metadata_delta'] == ['restored/bob']
          and {name for name in old if inventory[name] != old[name]} == {'restored/bob'}
          and {k: v for k, v in inventory['restored/bob'].items() if k not in ('mtime_ns', 'ctime_ns', 'nlink')}
              == {k: v for k, v in old['restored/bob'].items() if k not in ('mtime_ns', 'ctime_ns', 'nlink')}
          and type(inventory['restored/bob']['nlink']) is int
          and inventory['restored/bob']['nlink'] == old['restored/bob']['nlink'] + 2
          and all(type(inventory['restored/bob'][k]) is int and inventory['restored/bob'][k] >= old['restored/bob'][k]
                  for k in ('mtime_ns', 'ctime_ns'))
          and all(inventory[name]['kind'] == kind and inventory[name]['mode'] == mode
                  and inventory[name]['nlink'] == links for name, kind, mode, links in
                  ((added[0], 'directory', 0o700, 2), (added[1], 'directory', 0o700, 2),
                   (added[2], 'file', 0o600, 1))), 'PREARCHIVE_RESTORE_EXACT_DESTINATIONS')
    used = _read(root.parent / 'fresh-attempts/use-0009.json')
    selection = _primary_selection(root, used['selection'], used['selection_sha256'])
    selected = _read(selection)
    operational = context['operational_window']
    cleanup = _read(root / context['previous_cleanup'])
    _need(cut['schema'] == 'cec-swaps-s18-prearchive-restore-cut-v1'
          and cut['root'] == str(root) and context['sequence'] == 10
          and all(type(cut[k]) is int and cut[k] == n for k, n in
                  (('completed_sequence', 9), ('next_sequence', 10), ('maximum_combined_attempts', 10)))
          and cut['authorization_sha256'] == ADDITIONAL_RECOVERY_AUTHORIZATION_SHA256
          and cut['parent_sha256'] == grant['original_parent_sha256']
          and cut['window_sha256'] == context['window_sha256'] and operational is not None
          and cut['operational_window_sha256'] == used['operational_window_sha256'] == operational['sha256']
          and cut['used_prefix'] == {f'use-{n:04}.json': context['used_prefix'][f'use-{n:04}.json']
                                    for n in range(1, 10)}
          and cut['previous_cleanup'] == context['previous_cleanup'] == 'cleanup-primary-09.json'
          and cut['previous_cleanup_sha256'] == context['previous_cleanup_sha256']
          and cleanup.get('service_state_active') is True
          and cut['service_retention'] == context['service_retention']
          and cut['service_retention']['sequence'] == 9
          and cut['previous_recovery_cut'] == dict(path=str(previous_path), sha256=REBIND_RESTORE_CUT_SHA256)
          and cut['failed_selection'] == dict(path=str(selection), sha256=used['selection_sha256'])
          and selected['schema'] == 'cec-swaps-s18-recovery-continuation-v1'
          and selected['root'] == str(root) and type(selected['sequence']) is int and selected['sequence'] == 9
          and selected['stage'] == 'captured-inactive-recovery'
          and selected['stopped_recovery_cut'] == cut['previous_recovery_cut']
          and selected['service_retention'] == previous['service_retention']
          and cut['deadline_renewed'] is False and cut['financial_claims_started'] is False
          and cut['native_fence_outcome'] == 'OWNING_API_MUST_RECONCILE'
          and cut['native_restore_operation'] == 'PRESERVE_ORIGINAL_PENDING_AND_CUSTODY'
          and cut['observed_failure'] == 'ARCHIVE_SELECTED_RECOVERY/RECOVERY_NOT_AUTHORIZED_OR_GUARDED before archive worker'
          and all(cut[k] == grant[k] for k in ('native_fund_transaction', 'bitcoin_fund_transaction',
                  'constraints', 'retained_files_sha256')), 'PREARCHIVE_RESTORE_EXACT_CONTEXT')
    _primary_operational_selection(root, selected, used['selection_sha256'], operational)
    return dict(path=str(path), sha256=PREARCHIVE_RESTORE_CUT_SHA256), inventory


def recovery_context(root, admission=True):
    return _recovery_context(root, admission)


def recovery_selection_context(root, reset=False):
    """Permit prospective selection eight under its approved unstarted window."""
    root = _root(root)
    _need(type(reset) is bool, 'PRIMARY_RESET_BOOLEAN')
    if reset:
        _primary_next_reset(root)
        return _recovery_context(root, admission=True, check_cutoff=False)
    if (len(list((root.parent / 'fresh-attempts').glob('use-*.json'))) == 7
            and not os.path.lexists(root / 'primary-continuations/window-0002.json')):
        context = _recovery_context(root, admission=True, check_cutoff=False)
        _need(context['sequence'] == 8 and context['used_count'] == 7
              and context['operational_window'] is None, 'PRIMARY_OPERATIONAL_PROSPECTIVE_EIGHT')
        _primary_operational_authorization(root)
        return context
    return recovery_context(root)


def _post_fence_inventory(root, inventory, verify=False):
    _need(type(inventory) is dict and 2 <= len(inventory) <= POST_FENCE_METADATA_ENTRIES
          and {'restored/master', 'restored/bob'} <= set(inventory), 'POST_FENCE_DESTINATION_INVENTORY')
    fields = {'device', 'inode', 'kind', 'mode', 'nlink', 'uid', 'gid', 'size', 'mtime_ns', 'ctime_ns'}
    uid = _primary_mapped_id(os.geteuid(), '/proc/self/uid_map')
    gid = _primary_mapped_id(os.getegid(), '/proc/self/gid_map')
    for name, metadata in inventory.items():
        relative = Path(name)
        _need(type(name) is str and not relative.is_absolute() and str(relative) == name
              and all(part not in ('', '.', '..') for part in name.split('/'))
              and any(relative == Path(base) or relative.is_relative_to(base)
                      for base in ('restored/master', 'restored/bob'))
              and type(metadata) is dict and set(metadata) == fields
              and metadata['kind'] in ('file', 'directory')
              and (metadata['mode'] in (0o400, 0o444, 0o600) if metadata['kind'] == 'file'
                   else metadata['mode'] == 0o700)
              and metadata['uid'] == uid and metadata['gid'] == gid
              and all(type(metadata[k]) is int and metadata[k] >= 0 for k in fields - {'kind'})
              and metadata['nlink'] >= 1
              and (metadata['kind'] != 'file' or metadata['nlink'] == 1
                   or metadata['mode'] == 0o400 and metadata['nlink'] == 2), 'POST_FENCE_DESTINATION_PATH')
        if verify:
            selected = _primary_relative(root, name)
            _need(_primary_master_metadata(selected) == metadata, 'RECOVERY_STOPPED_MASTER_METADATA')


def _post_fence_inactive_carry(root, context, cleanup):
    previous = context['sequence'] - 1
    used = _read(root.parent / 'fresh-attempts' / f'use-{previous:04}.json')
    selection_path = _primary_selection(root, used['selection'], used['selection_sha256'])
    selected = _read(selection_path)
    retention = selected.get('service_retention')
    _need(context['post_fence_authorization'] is not None and 11 <= previous <= 19
          and cleanup.get('service_state_active') is False and 'retained_services' not in cleanup
          and all(row['label'] in ('s18-restore-retained-services', 's18-public-history')
                  for row in cleanup['owned_children'])
          and selected.get('schema') == 'cec-swaps-s18-recovery-continuation-v1'
          and selected.get('root') == str(root) and type(selected.get('sequence')) is int
          and selected['sequence'] == previous and selected.get('stage') == 'captured-inactive-recovery'
          and selected.get('recovery_authorization_sha256') == POST_FENCE_AUTHORIZATION_SHA256
          and selected.get('post_fence_authorization') == str(root.parent / 'fresh-attempts/primary-0005.json')
          and selected.get('post_fence_authorization_sha256') == POST_FENCE_AUTHORIZATION_SHA256
          and type(retention) is dict and set(retention) == {'sequence', 'report', 'sha256'}
          and type(retention['sequence']) is int and 10 <= retention['sequence'] < previous
          and retention['report'] == f"retained-services-{retention['sequence']}.json"
          and retention['sha256'] == _primary_sha(root / retention['report']),
          'POST_FENCE_INACTIVE_CARRY_CONTEXT')
    cut = selected.get('stopped_recovery_cut')
    _need(type(cut) is dict and set(cut) == {'path', 'sha256'}
          and cut['sha256'] == used.get('stopped_recovery_cut_sha256') and _digest(cut['sha256'])
          and cut['path'] == str(root.parent / 'fresh-attempts/primary-0005.json'
              if previous == 11 else root / f'primary-continuations/stopped-cut-{previous - 1:04}.json'),
          'POST_FENCE_INACTIVE_CARRY_CUT')
    return retention, dict(schema='cec-swaps-s18-inactive-service-carry-v1',
        previous_sequence=previous, previous_selection=dict(path=str(selection_path), sha256=used['selection_sha256']),
        previous_stopped_cut=cut)


def _post_fence_inactive_inventory(root, context):
    carry = context['inactive_service_carry']
    cut = carry['previous_stopped_cut']
    previous = carry['previous_sequence']
    value = _primary_manifest(Path(cut['path']), cut['sha256'])
    if previous == 11:
        _need(cut['sha256'] == POST_FENCE_AUTHORIZATION_SHA256, 'POST_FENCE_INACTIVE_ORIGINAL_INVENTORY')
    else:
        _need(value['schema'] == 'cec-swaps-s18-post-fence-stopped-cut-v1'
              and value['root'] == str(root) and type(value['next_sequence']) is int
              and value['next_sequence'] == previous and value['authorization_sha256'] == POST_FENCE_AUTHORIZATION_SHA256
              and value['used_prefix'] == {f'use-{n:04}.json': context['used_prefix'][f'use-{n:04}.json']
                                          for n in range(1, previous)}, 'POST_FENCE_INACTIVE_ORIGINAL_INVENTORY')
    inventory = value['restored_destination_inventory']
    _post_fence_inventory(root, inventory)
    return inventory


def _post_fence_cut_value(root, context, inventory):
    grant = context['post_fence_authorization']
    result = dict(schema='cec-swaps-s18-post-fence-stopped-cut-v1', root=str(root),
        completed_sequence=context['sequence'] - 1, next_sequence=context['sequence'],
        authorization_sha256=POST_FENCE_AUTHORIZATION_SHA256,
        used_prefix={f'use-{n:04}.json': context['used_prefix'][f'use-{n:04}.json']
                     for n in range(1, context['sequence'])},
        parent_sha256=grant['original_parent_sha256'], window_sha256=context['window_sha256'],
        operational_window=dict(path=context['operational_window']['path'],
                                sha256=context['operational_window']['sha256']),
        previous_cleanup=context['previous_cleanup'], previous_cleanup_sha256=context['previous_cleanup_sha256'],
        service_retention=context['service_retention'], retained_files_sha256=grant['retained_files_sha256'],
        native_fund_transaction=grant['native_fund_transaction'], bitcoin_fund_transaction=grant['bitcoin_fund_transaction'],
        constraints=grant['constraints'], additional_constraints=grant['additional_constraints'],
        native_fence_outcome=grant['native_fence_outcome'], native_restore_operation=grant['native_restore_operation'],
        retained_phase=grant['retained_phase'], restored_destination_inventory=inventory)
    if 'inactive_service_carry' in context:
        result['inactive_service_carry'] = context['inactive_service_carry']
    return result


def _post_fence_current_cut(root, context):
    sequence = context['sequence']
    path = root / f'primary-continuations/stopped-cut-{sequence - 1:04}.json'
    value = _primary_manifest(path)
    inventory = value['restored_destination_inventory']
    # A reset can be activated after this stopped cut was prepared. The cut
    # remains bound to the preceding consumed use's clock, never the new clock.
    prior = _read(root.parent / 'fresh-attempts' / f'use-{sequence - 1:04}.json')
    prior_window = primary_operational_window(root, prior['operational_window'])
    expected_context = dict(context, operational_window=prior_window)
    _need(value == _post_fence_cut_value(root, expected_context, inventory), 'POST_FENCE_STOPPED_CUT_CONTEXT')
    if 'inactive_service_carry' in context:
        _need(inventory == _post_fence_inactive_inventory(root, context), 'POST_FENCE_INACTIVE_UNCHANGED_INVENTORY')
    _post_fence_inventory(root, inventory)
    return dict(path=str(path), sha256=_primary_sha(path)), inventory


def prepare_post_fence_cut(root, reset=False):
    """Snapshot stopped metadata DATA only; the locked native API owns trust."""
    root = _root(root)
    _need(type(reset) is bool, 'PRIMARY_RESET_BOOLEAN')
    if reset:
        _primary_next_reset(root)
    context = _primary_context(root, admission=True, check_cutoff=not reset)
    _need(context['post_fence_authorization'] is not None and 11 <= context['sequence'] <= 20,
          'POST_FENCE_PREPARE_SEQUENCE')
    if context['sequence'] == 11:
        return None
    path = root / f"primary-continuations/stopped-cut-{context['sequence'] - 1:04}.json"
    if os.path.lexists(path):
        result, inventory = _post_fence_current_cut(root, context)
        _post_fence_inventory(root, inventory, verify=True)
        return result
    inventory = _post_fence_inactive_inventory(root, context) if 'inactive_service_carry' in context else {}
    if 'inactive_service_carry' not in context:
        for base in ('restored/master', 'restored/bob'):
            for directory, dirs, files in os.walk(root / base, followlinks=False):
                for selected in (Path(directory), *(Path(directory) / name for name in files)):
                    _need(len(inventory) < POST_FENCE_METADATA_ENTRIES, 'POST_FENCE_METADATA_BOUND')
                    inventory[str(selected.relative_to(root))] = _primary_master_metadata(selected)
                _need(not any((Path(directory) / name).is_symlink() for name in dirs), 'POST_FENCE_NO_SYMLINK')
    _post_fence_inventory(root, inventory, verify=True)
    prior = _read(root.parent / 'fresh-attempts' / f"use-{context['sequence'] - 1:04}.json")
    prior_window = primary_operational_window(root, prior['operational_window'])
    _write(path, _post_fence_cut_value(root, dict(context, operational_window=prior_window), inventory),
           maximum=PRIMARY_RETENTION_REPORT_BYTES)
    return dict(path=str(path), sha256=_primary_sha(path))


def _recovery_context(root, admission=True, check_cutoff=True):
    """Captured/inactive destination DATA, under the exact consumed grant.

    Admission checks the original stopped master by lstat on every attempt;
    changed destination progress refuses without an owning current-state guard.
    Post-activation read-only inspection intentionally permits master changes.
    """
    root = _root(root)
    context = _primary_context(root, admission=admission, check_cutoff=check_cutoff)
    sequence = context['sequence']
    _need(5 <= sequence <= context['maximum_combined_attempts']
          and context['used_count'] == sequence - int(admission), 'RECOVERY_ONLY_FINAL_COMBINED_USE')
    additional = context['additional_recovery_authorization']
    grant = (context['post_fence_authorization'] if sequence >= 11 else
             additional if sequence >= 6 else _original_recovery_authorization(root))
    authorization_digest = (POST_FENCE_AUTHORIZATION_SHA256 if sequence >= 11 else
        ADDITIONAL_RECOVERY_AUTHORIZATION_SHA256 if sequence >= 6 else RECOVERY_AUTHORIZATION_SHA256)
    original = context['authorization']
    if sequence == 5:
        prefix = {f'use-{n:04}.json': context['used_prefix'][f'use-{n:04}.json'] for n in range(1, 5)}
        _need(grant['schema'] == 'cec-swaps-s18-captured-recovery-authorization-v1'
              and grant['root'] == str(root) and grant['authority_message'] == PRIMARY_MESSAGE
              and grant['allowed_stage'] == 'captured-inactive-recovery'
              and all(type(grant[name]) is int and grant[name] == 5 for name in
                      ('first_sequence', 'last_sequence', 'maximum_combined_attempts'))
              and grant['original_authorization_sha256'] == PRIMARY_ORIGINAL_AUTHORIZATION_SHA256
              and grant['primary_authorization_sha256'] == PRIMARY_AUTHORIZATION_SHA256
              and grant['original_parent_sha256'] == original['original_parent_sha256']
              and grant['window_sha256'] == context['window_sha256']
              and grant['used_prefix'] == prefix
              and grant['previous_cleanup'] == context['previous_cleanup'] == 'cleanup-primary-04.json'
              and grant['previous_cleanup_sha256'] == context['previous_cleanup_sha256']
              and grant['service_retention'] == context['service_retention']
              and grant['service_retention']['sequence'] == 4
              and all(grant[name] == original[name] and _digest(grant[name]) for name in
                      ('native_fund_transaction', 'bitcoin_fund_transaction')),
              'RECOVERY_EXACT_ORIGINAL_CONTEXT')
    expected_constraints = ('no_catalog_recover_redispatch', 'no_credential_replacement',
        'no_deadline_reset', 'no_fund_redispatch', 'no_history_reset', 'no_recapture', 'no_reimport',
        'no_source_bob_financial_actor_open', 'bounded_stale_source_refusal_only_after_real_fence',
        'no_terms_fee_or_clock_changes',
        'reconcile_original_native_restore_through_owning_api', 'reopen_original_catalog_through_owning_api')
    _need(grant['constraints'] == {name: True for name in expected_constraints},
          'RECOVERY_CONSTRAINTS')
    retained, inventory = grant['retained_files_sha256'], grant['restored_master_inventory']
    _need(type(retained) is dict and len(retained) == 58
          and all(type(name) is str and _digest(digest) for name, digest in retained.items())
          and retained['original-owner-offline.json'] == grant['original_owner_offline_sha256']
          and retained['recovery-view/prepared.json'] == grant['recovery_view_prepared_sha256']
          and type(inventory) is dict and len(inventory) == 22
          and 'restored/master' in inventory, 'RECOVERY_COMPLETE_RETAINED_SELECTION')
    stopped = None
    if sequence == 7:
        stopped, inventory = _stopped_recovery_cut(root, context, grant)
    elif sequence == 8:
        stopped = context['stopped_recovery_cut']
        inventory = _read(Path(stopped['path']))['destination_inventory']
    elif sequence == 9:
        stopped, inventory = _rebind_restore_cut(root, context, grant)
    elif sequence == 10:
        stopped, inventory = _prearchive_restore_cut(root, context, grant)
    elif sequence == 11:
        stopped = dict(path=str(root.parent / 'fresh-attempts/primary-0005.json'), sha256=POST_FENCE_AUTHORIZATION_SHA256)
        inventory = grant['restored_destination_inventory']
        _post_fence_inventory(root, inventory)
    elif sequence >= 12:
        stopped, inventory = _post_fence_current_cut(root, context)
    if admission:
        for name, digest in retained.items():
            _need(_primary_sha(_primary_relative(root, name)) == digest, 'RECOVERY_RETAINED_SHA256')
        for name, metadata in inventory.items():
            selected = _primary_relative(root, name)
            _need(any(selected == root / name or selected.is_relative_to(root / name)
                      for name in (('restored/master', 'restored/bob') if stopped else ('restored/master',))),
                  'RECOVERY_MASTER_PATH')
            _need(_primary_master_metadata(selected) == metadata, 'RECOVERY_STOPPED_MASTER_METADATA')
    else:
        used = _read(root.parent / 'fresh-attempts' / f'use-{sequence:04}.json')
        _need(used.get('stage') == 'captured-inactive-recovery'
              and used.get('recovery_authorization_sha256') == authorization_digest,
              'RECOVERY_CONSUMED_USE_BINDING')
    result = dict(context, recovery_authorization=grant,
                  recovery_authorization_sha256=authorization_digest)
    if stopped:
        result['stopped_recovery_cut'] = stopped
    return result


def _primary_next_reset(root):
    context = _primary_context(root, admission=True, check_cutoff=False)
    _need(11 <= context['sequence'] <= 20 and context['post_fence_authorization'] is not None,
          'PRIMARY_POST_FENCE_RESET_SEQUENCE')
    previous = context['operational_window']
    _need(previous is not None, 'PRIMARY_RESET_PREVIOUS_WINDOW')
    number = _primary_window_number(root, Path(previous['path'])) + 1
    _need(number in (3, 4) and context['sequence'] > previous['window']['first_sequence'],
          'PRIMARY_TWO_OPTIONAL_RESETS_ONLY')
    return context, number, previous


def primary_reset_selection(root, reset=False):
    root = _root(root)
    _need(type(reset) is bool, 'PRIMARY_RESET_BOOLEAN')
    if reset:
        context, number, previous = _primary_next_reset(root)
        return dict(operational_window=str(root / f'primary-continuations/window-{number:04}.json'),
            operational_authorization=str(root.parent / 'fresh-attempts/primary-0005.json'),
            operational_authorization_sha256=POST_FENCE_AUTHORIZATION_SHA256,
            reset_operational_window=True, previous_operational_window_sha256=previous['sha256'])
    context = primary_context(root)
    _need(11 <= context['sequence'] <= 20 and context['post_fence_authorization'] is not None,
          'PRIMARY_POST_FENCE_RESET_SEQUENCE')
    current = context['operational_window']
    number = _primary_window_number(root, Path(current['path']))
    authorization = (root / 'primary-continuations/authorization-window-0002.json' if number == 2
                     else root.parent / 'fresh-attempts/primary-0005.json')
    return dict(operational_window=current['path'], operational_window_sha256=current['sha256'],
        operational_authorization=str(authorization), operational_authorization_sha256=(
            PRIMARY_OPERATIONAL_AUTHORIZATION_SHA256 if number == 2 else POST_FENCE_AUTHORIZATION_SHA256),
        reset_operational_window=False)


def _primary_operational_selection(root, selected, selection_sha, operational):
    number = _primary_window_number(root, Path(selected.get('operational_window', '')))
    authorization = (root / 'primary-continuations/authorization-window-0002.json' if number == 2
                     else root.parent / 'fresh-attempts/primary-0005.json')
    _need(type(selected.get('operational_window')) is str
          and selected['operational_window'] == str(root / f'primary-continuations/window-{number:04}.json')
          and selected.get('operational_authorization') == str(authorization)
          and selected.get('operational_authorization_sha256') == (PRIMARY_OPERATIONAL_AUTHORIZATION_SHA256
              if number == 2 else POST_FENCE_AUTHORIZATION_SHA256)
          and type(selected.get('reset_operational_window')) is bool,
          'PRIMARY_OPERATIONAL_SELECTION')
    if selected['reset_operational_window']:
        _need('operational_window_sha256' not in selected
              and (operational is None or operational['path'] == selected['operational_window']
                   and operational['window']['first_selection_sha256'] == selection_sha),
              'PRIMARY_OPERATIONAL_FIRST_SELECTION')
        if number == 2:
            _need(type(selected.get('sequence')) is int and selected['sequence'] == 8,
                  'PRIMARY_OPERATIONAL_FIRST_SELECTION')
        else:
            _post_fence_authorization(root)
            previous = primary_operational_window(root, root / f'primary-continuations/window-{number - 1:04}.json')
            _need(type(selected.get('sequence')) is int and 11 <= selected['sequence'] <= 20
                  and selected['sequence'] > previous['window']['first_sequence']
                  and selected.get('previous_operational_window_sha256') == previous['sha256'],
                  'PRIMARY_OPERATIONAL_RESET_PREVIOUS')
    else:
        _need(operational is not None and selected['operational_window'] == operational['path']
              and selected.get('operational_window_sha256') == operational['sha256'],
              'PRIMARY_OPERATIONAL_SELECTED_SHA256')


def activate_operational_window(root, selection_path, selection_sha):
    """Activate only an approved immutable reset selection; never restart one."""
    root = _root(root)
    selection_path = _primary_selection(root, selection_path, selection_sha)
    selected = _read(selection_path)
    number = _primary_window_number(root, Path(selected.get('operational_window', '')))
    target = root / f'primary-continuations/window-{number:04}.json'
    if number >= 3 and not os.path.lexists(target):
        _, expected, _ = _primary_next_reset(root)
        _need(number == expected, 'PRIMARY_NEXT_RESET_ONLY')
    context = _recovery_context(root, admission=True, check_cutoff=False)
    sequence = context['sequence']
    _need((sequence == 8 if number == 2 else 11 <= sequence <= 20)
          and context['used_count'] == sequence - 1
          and selected.get('schema') == 'cec-swaps-s18-recovery-continuation-v1'
          and selected.get('root') == str(root) and type(selected.get('sequence')) is int
          and selected['sequence'] == sequence and selected.get('stage') == 'captured-inactive-recovery'
          and selected.get('recovery_authorization_sha256') == context['recovery_authorization_sha256']
          and selected.get('stopped_recovery_cut') == context['stopped_recovery_cut'],
          'PRIMARY_OPERATIONAL_ACTIVATION_SELECTION')
    if number == 2:
        _primary_operational_authorization(root)
    else:
        _need(selected.get('post_fence_authorization') == str(root.parent / 'fresh-attempts/primary-0005.json')
              and selected.get('post_fence_authorization_sha256') == POST_FENCE_AUTHORIZATION_SHA256,
            'POST_FENCE_SELECTED_AUTHORIZATION')
    operational = primary_operational_window(root, target) if os.path.lexists(target) else None
    if operational is not None:
        _need(operational['path'] == context['operational_window']['path'], 'PRIMARY_CURRENT_RESET_ONLY')
    _primary_operational_selection(root, selected, selection_sha, operational)
    if operational is None:
        _need(selected['reset_operational_window'] is True, 'PRIMARY_OPERATIONAL_ACTIVATION_RESET')
        started = time.monotonic_ns()
        if number >= 3:
            _need(started >= context['post_fence_authorization']['recorded_monotonic_ns'], 'PRIMARY_RESET_AFTER_GRANT')
        value = dict(schema='cec-swaps-s18-operational-window-v1', root=str(root),
            parent_sha256=context['authorization']['original_parent_sha256'],
            authorization_sha256=(PRIMARY_OPERATIONAL_AUTHORIZATION_SHA256 if number == 2 else POST_FENCE_AUTHORIZATION_SHA256),
            boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(), first_sequence=sequence,
            maximum_continuations=10 if number == 2 else 20, started_monotonic_ns=started,
            started_unix_seconds=int(time.time()), deadline_monotonic_ns=started + BUDGET_NS,
            work_deadline_monotonic_ns=started + BUDGET_NS - CLEANUP_NS,
            budget_seconds=28800, cleanup_reserve_seconds=1800, first_selection_sha256=selection_sha)
        _write(target, value)
    return primary_operational_window(root, target)


def primary_admit(root, selected_path, selection_sha):
    """Consume one combined invocation before any restarted service or actor."""
    root = _root(root)
    selected_path = _primary_selection(root, selected_path, selection_sha)
    selected = _read(selected_path)
    recovery = selected.get('schema') == 'cec-swaps-s18-recovery-continuation-v1'
    context = recovery_context(root) if recovery else primary_context(root)
    fields = {}
    if recovery:
        _need(selected.get('sequence') == context['sequence'] and type(selected.get('sequence')) is int
              and selected.get('root') == str(root)
              and selected.get('stage') == 'captured-inactive-recovery'
              and selected.get('recovery_authorization_sha256') == context['recovery_authorization_sha256'],
              'RECOVERY_SELECTION_BINDING')
        fields = dict(stage='captured-inactive-recovery',
                      recovery_authorization_sha256=context['recovery_authorization_sha256'])
        if context['sequence'] >= 7:
            _need(selected.get('stopped_recovery_cut') == context['stopped_recovery_cut'],
                  'STOPPED_RECOVERY_SELECTION_CUT')
            fields['stopped_recovery_cut_sha256'] = context['stopped_recovery_cut']['sha256']
        if context['sequence'] >= 11:
            _need(selected.get('post_fence_authorization') == str(root.parent / 'fresh-attempts/primary-0005.json')
                  and selected.get('post_fence_authorization_sha256') == POST_FENCE_AUTHORIZATION_SHA256,
                'POST_FENCE_SELECTED_AUTHORIZATION')
    _need(recovery or context['sequence'] <= 5, 'ADDITIONAL_RECOVERY_SELECTION_ONLY')
    sequence = context['sequence']
    if 'terminal_startup_reconciliation' in context:
        _need(selected.get('terminal_startup_reconciliation') == context['terminal_startup_reconciliation'],
              'TERMINAL_STARTUP_SELECTED_RECONCILIATION')
        fields['terminal_startup_reconciliation_sha256'] = context['terminal_startup_reconciliation']['sha256']
    admitted = time.monotonic_ns()
    operational = context['operational_window']
    if sequence >= 8:
        _need(operational is not None, 'PRIMARY_MISSING_OPERATIONAL_WINDOW')
        _primary_operational_selection(root, selected, selection_sha, operational)
        fields['operational_window_sha256'] = operational['sha256']
        if sequence >= 11:
            fields['operational_window'] = operational['path']
    limits = operational['window'] if operational is not None else context['window']
    _need(limits['started_monotonic_ns'] <= admitted
          < limits['work_deadline_monotonic_ns'], 'PRIMARY_ORIGINAL_WORK_CUTOFF_OR_LIMIT')
    _write(root.parent / 'fresh-attempts' / f'use-{sequence:04}.json', dict(
        schema='cec-swaps-s18-same-funded-primary-use-v1', ordinal=sequence, root=str(root),
        primary_authorization_sha256=PRIMARY_AUTHORIZATION_SHA256,
        original_authorization_sha256=PRIMARY_ORIGINAL_AUTHORIZATION_SHA256,
        window_sha256=context['window_sha256'], selection=str(selected_path),
        selection_sha256=selection_sha, admitted_monotonic_ns=admitted, **fields))
    return recovery_context(root, admission=False) if recovery else primary_context(root, admission=False)


def _old(root):
    parent_path = root / 'controller-parent.json'
    parent = _read(parent_path)
    _need(parent['schema'] == 'cec-swaps-s18-parent-v1'
          and type(parent['started_monotonic_ns']) is int and parent['started_monotonic_ns'] >= 0
          and type(parent['deadline_monotonic_ns']) is int
          and type(parent['work_deadline_monotonic_ns']) is int
          and parent['deadline_monotonic_ns'] == parent['started_monotonic_ns'] + BUDGET_NS
          and parent['work_deadline_monotonic_ns'] == parent['deadline_monotonic_ns'] - CLEANUP_NS
          and type(parent['budget_seconds']) is int and parent['budget_seconds'] == 28800
          and type(parent['cleanup_reserve_seconds']) is int and parent['cleanup_reserve_seconds'] == 1800,
          'ORIGINAL_PARENT')
    old_path = root / 'continuations/authorization.json'
    old = _read(old_path)
    _need(old['schema'] == 'cec-swaps-s18-owner-continuation-authorization-v1'
          and old['root'] == str(root) and old['parent_sha256'] == _sha(parent_path)
          and type(old['maximum_continuations']) is int and old['maximum_continuations'] == 5,
          'ORIGINAL_AUTHORIZATION')
    return parent, old


def _use_paths(root):
    paths = sorted((root / 'continuations').glob('use-*.json'))
    _need(len(paths) <= 20 and [p.name for p in paths]
          == [f'use-{n:04}.json' for n in range(1, len(paths) + 1)], 'CONTIGUOUS_USES')
    parent_sha = _sha(root / 'controller-parent.json')
    for sequence, path in enumerate(paths, 1):
        value = _read(path)
        _need(value['schema'] == 'cec-swaps-s18-continuation-use-v1'
              and type(value['sequence']) is int and value['sequence'] == sequence
              and value['parent_sha256'] == parent_sha
              and _digest(value['selection_sha256']), 'BOUND_USE')
    return paths


def _renewal(root, paths):
    _old(root)
    path = root / 'continuations/authorization-0002.json'
    value = _read(path)
    _need(set(value) == AUTHORIZATION_FIELDS
          and value['schema'] == 'cec-swaps-s18-owner-renewal-v1'
          and value['root'] == str(root)
          and value['parent_sha256'] == _sha(root / 'controller-parent.json')
          and value['previous_authorization_sha256'] == _sha(root / 'continuations/authorization.json')
          and value['previous_cleanup_sha256'] == _sha(root / 'cleanup-continuation-05.json')
          and len(paths) >= 5
          and value['used_prefix'] == {p.name: _sha(p) for p in paths[:5]}
          and value['authority_messages'] == AUTHORITY_MESSAGES, 'BOUND_AUTHORIZATION')
    for name, expected in (('first_sequence', 6), ('maximum_continuations', 10),
                           ('additional_continuations', 5), ('budget_seconds', 28800),
                           ('cleanup_reserve_seconds', 1800)):
        _need(type(value[name]) is int and value[name] == expected, 'AUTHORIZATION_LIMITS')
    cleanup = _read(root / 'cleanup-continuation-05.json')
    _need(cleanup['native_stop_complete'] is True and cleanup['owner_stop_errors'] == [],
          'PREVIOUS_SIGNERS_STOPPED')
    return value


def record_authorization(root):
    """Record the explicit owner grant once; selection never calls this implicitly."""
    root = _root(root)
    _old(root)
    paths = _use_paths(root)
    _need(len(paths) == 5 and not os.path.lexists(root / 'continuations/window-0002.json'),
          'EXACT_EXHAUSTED_ORIGINAL_GRANT')
    cleanup = _read(root / 'cleanup-continuation-05.json')
    _need(cleanup['native_stop_complete'] is True and cleanup['owner_stop_errors'] == [],
          'PREVIOUS_SIGNERS_STOPPED')
    value = dict(schema='cec-swaps-s18-owner-renewal-v1', root=str(root),
        parent_sha256=_sha(root / 'controller-parent.json'),
        previous_authorization_sha256=_sha(root / 'continuations/authorization.json'),
        previous_cleanup_sha256=_sha(root / 'cleanup-continuation-05.json'),
        used_prefix={p.name: _sha(p) for p in paths}, first_sequence=6,
        maximum_continuations=10, additional_continuations=5, budget_seconds=28800,
        cleanup_reserve_seconds=1800, authority_messages=AUTHORITY_MESSAGES)
    _write(root / 'continuations/authorization-0002.json', value)
    return value


def _third_authorization(root, paths):
    _renewal(root, paths)
    value = _read(root / 'continuations/authorization-0003.json')
    prefix = value['used_prefix']
    _need(type(prefix) is dict and len(prefix) in (9, 10)
          and set(prefix) == {f'use-{n:04}.json' for n in range(1, len(prefix) + 1)}
          and len(paths) >= len(prefix), 'THIRD_RECORDED_PREFIX')
    _need(set(value) == AUTHORIZATION_FIELDS_3
          and value['schema'] == 'cec-swaps-s18-owner-renewal-v2'
          and value['root'] == str(root)
          and value['parent_sha256'] == _sha(root / 'controller-parent.json')
          and value['previous_authorization_sha256'] == _sha(root / 'continuations/authorization-0002.json')
          and value['previous_cleanup_sha256'] == _sha(root / f'cleanup-continuation-{len(prefix):02}.json')
          and prefix == {p.name: _sha(p) for p in paths[:len(prefix)]}
          and value['current_operational_window_sha256'] == _sha(root / 'continuations/window-0002.json')
          and value['authority_messages'] == AUTHORITY_MESSAGES_3
          and value['deadline_reset_used'] is False
          and type(value['recorded_monotonic_ns']) is int and value['recorded_monotonic_ns'] >= 0,
          'BOUND_THIRD_AUTHORIZATION')
    for name, expected in (('first_sequence', 11), ('maximum_continuations', 20),
                           ('additional_continuations', 10), ('additional_deadline_resets', 2),
                           ('maximum_operational_window_sequence', 4), ('budget_seconds', 28800),
                           ('cleanup_reserve_seconds', 1800)):
        _need(type(value[name]) is int and value[name] == expected, 'THIRD_AUTHORIZATION_LIMITS')
    cleanup = _read(root / f'cleanup-continuation-{len(prefix):02}.json')
    _need(cleanup['native_stop_complete'] is True and cleanup['owner_stop_errors'] == [],
          'PREVIOUS_SIGNERS_STOPPED')
    return value


def authorization(root, sequence):
    root = _root(root)
    _need(type(sequence) is int and 1 <= sequence <= 20, 'SEQUENCE')
    _, old = _old(root)
    if sequence <= 5:
        return old
    paths = _use_paths(root)
    if sequence <= 10:
        return _renewal(root, paths)
    _need(len(paths) >= 10, 'ORIGINAL_TEN_USES_REQUIRED')
    return _third_authorization(root, paths)


def uses(root):
    root = _root(root)
    _old(root)
    paths = _use_paths(root)
    if os.path.lexists(root / 'continuations/authorization-0003.json'):
        _third_authorization(root, paths)
    elif os.path.lexists(root / 'continuations/authorization-0002.json'):
        _renewal(root, paths)
        _need(len(paths) <= 10, 'TEN_USES_WITHOUT_THIRD_AUTHORIZATION')
    else:
        _need(len(paths) <= 5, 'FIVE_USES_WITHOUT_RENEWAL')
    return paths


def _window_limits(value):
    _need(set(value) == WINDOW_FIELDS
          and type(value['started_monotonic_ns']) is int
          and 0 <= value['started_monotonic_ns'] <= time.monotonic_ns()
          and type(value['started_unix_seconds']) is int and value['started_unix_seconds'] > 0
          and type(value['deadline_monotonic_ns']) is int
          and type(value['work_deadline_monotonic_ns']) is int
          and value['deadline_monotonic_ns'] == value['started_monotonic_ns'] + BUDGET_NS
          and value['work_deadline_monotonic_ns'] == value['deadline_monotonic_ns'] - CLEANUP_NS,
          'WINDOW_DEADLINES')
    for name, expected in (('budget_seconds', 28800), ('cleanup_reserve_seconds', 1800)):
        _need(type(value[name]) is int and value[name] == expected, 'WINDOW_LIMITS')


def _checked_window(root, number, paths):
    path = root / f'continuations/window-{number:04}.json'
    value = _read(path)
    _window_limits(value)
    first = value['first_sequence']
    _need(type(first) is int and len(paths) >= first > 0, 'WINDOW_FIRST_USE')
    first_use = _read(paths[first - 1])
    _need(value['schema'] == 'cec-swaps-s18-operational-window-v1'
          and value['root'] == str(root)
          and value['parent_sha256'] == _sha(root / 'controller-parent.json')
          and value['boot_id'] == Path('/proc/sys/kernel/random/boot_id').read_text().strip()
          and value['first_selection_sha256'] == first_use['selection_sha256'], 'BOUND_WINDOW')
    if number == 2:
        _renewal(root, paths)
        _need(first == 6 and type(value['maximum_continuations']) is int
              and value['maximum_continuations'] == 10
              and value['authorization_sha256'] == _sha(root / 'continuations/authorization-0002.json'),
              'WINDOW_LIMITS')
    else:
        _need(number in (3, 4), 'TWO_DEADLINE_RESETS_ONLY')
        _third_authorization(root, paths)
        previous = _checked_window(root, number - 1, paths)
        first_path = Path(first_use['selection'])
        _need(first_path.parent == root / 'continuations'
              and _sha(first_path) == first_use['selection_sha256'], 'RESET_FIRST_SELECTION')
        selected = _read(first_path)
        _need(11 <= first <= 20 and type(value['maximum_continuations']) is int
              and value['maximum_continuations'] == 20
              and value['authorization_sha256'] == _sha(root / 'continuations/authorization-0003.json')
              and selected['schema'] == 'cec-swaps-s18-controller-continuation-v1'
              and selected['root'] == str(root) and selected['parent_sha256'] == value['parent_sha256']
              and type(selected['sequence']) is int and selected['sequence'] == first
              and selected['authorization_sha256'] == value['authorization_sha256']
              and selected['reset_deadline'] is True and selected['operational_window'] == str(path)
              and selected['previous_operational_window_sha256']
                  == _sha(root / f'continuations/window-{number - 1:04}.json')
              and value['started_monotonic_ns'] >= previous['started_monotonic_ns']
              and first > previous['first_sequence'], 'RESET_WINDOW_BINDING')
    return value


def _window_number(root, path):
    for number in (2, 3, 4):
        if path == root / f'continuations/window-{number:04}.json':
            return number
    raise RuntimeError('S18_RENEWAL_EXACT_WINDOW_PATH')


def _latest_window_number(root):
    present = [number for number in (2, 3, 4)
               if os.path.lexists(root / f'continuations/window-{number:04}.json')]
    _need(present and present == list(range(2, max(present) + 1)), 'CONTIGUOUS_WINDOWS')
    return max(present)


def reset_selection(root, sequence, reset=False):
    """Select the existing window or explicitly request its next permitted reset.

    This creates neither a grant nor a window and never changes the protocol
    clock, original parent, expiry or service enrollment.
    """
    root = _root(root)
    _need(type(reset) is bool, 'RESET_BOOLEAN')
    authorization(root, sequence)
    _need(type(sequence) is int and 11 <= sequence <= 20, 'RESET_SELECTION_SEQUENCE')
    paths = uses(root)
    _need(sequence == len(paths) + 1 <= 20, 'NEXT_UNUSED_SEQUENCE')
    previous_cleanup = _read(root / f'cleanup-continuation-{sequence - 1:02}.json')
    _need(previous_cleanup['native_stop_complete'] is True
          and previous_cleanup['owner_stop_errors'] == [], 'PREVIOUS_SIGNERS_STOPPED')
    latest = _latest_window_number(root)
    _checked_window(root, latest, paths)
    target = latest + int(reset)
    _need(target <= 4, 'TWO_DEADLINE_RESETS_ONLY')
    fields = dict(operational_window=str(root / f'continuations/window-{target:04}.json'),
                  reset_deadline=reset)
    if reset:
        previous = root / f'continuations/window-{latest:04}.json'
        fields['previous_operational_window_sha256'] = _sha(previous)
    else:
        fields['operational_window_sha256'] = _sha(root / f'continuations/window-{latest:04}.json')
    return fields


def _create_window(root, path, selected, selection, first, maximum, grant_path):
    started = time.monotonic_ns()
    value = dict(schema='cec-swaps-s18-operational-window-v1', root=str(root),
        parent_sha256=selected['parent_sha256'], authorization_sha256=_sha(grant_path),
        boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(), first_sequence=first,
        maximum_continuations=maximum, started_monotonic_ns=started,
        started_unix_seconds=int(time.time()), deadline_monotonic_ns=started + BUDGET_NS,
        work_deadline_monotonic_ns=started + BUDGET_NS - CLEANUP_NS,
        budget_seconds=28800, cleanup_reserve_seconds=1800,
        first_selection_sha256=_sha(selection))
    _write(path, value)


def window(root, selection: Path, activate=False):
    """Authenticate a selected window; only an explicit consumed reset starts one.

    Read-only authentication after expiry is allowed. Admission must compare the
    returned work cutoff, and None denotes an explicitly selected unstarted
    window. Retrying without reset=True never extends a deadline.
    """
    root = _root(root)
    _need(type(activate) is bool, 'ACTIVATION_BOOLEAN')
    selection = Path(selection)
    _need(selection.is_absolute() and selection.parent == root / 'continuations', 'SELECTION_PATH')
    selected = _read(selection)
    sequence = selected['sequence']
    authorization(root, sequence)
    grant_name = ('authorization.json' if sequence <= 5 else
                  'authorization-0002.json' if sequence <= 10 else 'authorization-0003.json')
    grant_path = root / 'continuations' / grant_name
    _need(selected['schema'] == 'cec-swaps-s18-controller-continuation-v1'
          and selected['root'] == str(root)
          and selected['parent_sha256'] == _sha(root / 'controller-parent.json')
          and selected['authorization_sha256'] == _sha(grant_path), 'SELECTION_BINDING')
    if sequence <= 5:
        _need(not activate, 'ORIGINAL_WINDOW_IMMUTABLE')
        return _old(root)[0]
    paths = uses(root)
    if sequence <= 10:
        path = root / 'continuations/window-0002.json'
        if not os.path.lexists(path):
            if not activate:
                _need(sequence == 6 and len(paths) == 5, 'MISSING_STARTED_WINDOW')
                return None
            _need(sequence == 6 and len(paths) == 6, 'WINDOW_START_ONLY_AT_SIX')
            _need(_read(paths[5])['selection_sha256'] == _sha(selection), 'FIRST_SELECTION_USE')
            _create_window(root, path, selected, selection, 6, 10, grant_path)
        value = _checked_window(root, 2, paths)
        _need(sequence != 6 or value['first_selection_sha256'] == _sha(selection), 'BOUND_WINDOW')
        return value
    _need(type(selected['reset_deadline']) is bool, 'RESET_BOOLEAN')
    path = Path(selected['operational_window'])
    number = _window_number(root, path)
    latest = _latest_window_number(root)
    if selected['reset_deadline']:
        _need('operational_window_sha256' not in selected, 'RESET_NO_FUTURE_WINDOW_HASH')
        if not os.path.lexists(path):
            _checked_window(root, latest, paths)
            _need(number == latest + 1 <= 4
                  and selected['previous_operational_window_sha256']
                      == _sha(root / f'continuations/window-{latest:04}.json'), 'NEXT_RESET_ONLY')
            if not activate:
                _need(len(paths) + 1 == sequence, 'NEXT_UNUSED_SEQUENCE')
                return None
            _need(len(paths) == sequence
                  and _read(paths[-1])['selection_sha256'] == _sha(selection), 'RESET_CONSUMED_USE')
            previous_cleanup = _read(root / f'cleanup-continuation-{sequence - 1:02}.json')
            _need(previous_cleanup['native_stop_complete'] is True
                  and previous_cleanup['owner_stop_errors'] == [], 'PREVIOUS_SIGNERS_STOPPED')
            _create_window(root, path, selected, selection, sequence, 20, grant_path)
        value = _checked_window(root, number, paths)
        _need(number in (3, 4) and value['first_sequence'] == sequence
              and value['first_selection_sha256'] == _sha(selection), 'RESET_SELECTION_REISSUE')
        return value
    if number != latest:
        # A completed use remains readable after a later explicit reset. This
        # exception is never an admission or activation of a stale window.
        _need(not activate and sequence <= len(paths)
              and _read(paths[sequence - 1])['selection_sha256'] == _sha(selection)
              and _checked_window(root, number + 1, paths)['first_sequence'] > sequence,
              'CURRENT_WINDOW_ONLY')
    _need(selected['operational_window_sha256'] == _sha(path), 'SELECTED_WINDOW_SHA256')
    return _checked_window(root, number, paths)
