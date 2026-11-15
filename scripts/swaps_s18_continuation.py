#!/usr/bin/env python3
"""Exact S18-P2 continuation grants and explicitly selected local windows."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import stat
import time

ROOT = Path(__file__).resolve().parents[1] / '.local/CEC-SWAPS/S18-P2/r2'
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
RECOVERY_SCOPE_CORRECTION = ('Original P2-A04 requires actual stale-writer refusal. The existing bounded '
    'negative authenticates original protected custody only after real FENCE; it cannot open a financial '
    'wallet/actor, dispatch an operation, or change source control metadata. Restoration and all financial '
    'use remain destination-only.')


def _need(value, code):
    if not value:
        raise RuntimeError('S18_RENEWAL_' + code)


def _root(root):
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


def _bytes(path):
    _need(path.resolve(strict=True) == path, 'CANONICAL_FILE')
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(descriptor, 'rb') as stream:
        info = os.fstat(stream.fileno())
        _need(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
              and stat.S_IMODE(info.st_mode) in (0o400, 0o600) and info.st_nlink == 1
              and info.st_size <= 262144, 'PRIVATE_FILE')
        raw = stream.read(262145)
        _need(len(raw) == info.st_size, 'FILE_BOUND')
        return raw


def _read(path):
    value = json.loads(_bytes(path), object_pairs_hook=_pairs)
    _need(type(value) is dict, 'OBJECT')
    return value


def _sha(path):
    return hashlib.sha256(_bytes(path)).hexdigest()


def _digest(value):
    return type(value) is str and len(value) == 64 and all(c in '0123456789abcdef' for c in value)


def _write(path, value):
    raw = json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()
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


def primary_context(root, admission=True):
    """Same funded r2 only; five combined invocations share their original cut.

    Admission selects the next unused ordinal. Read-only binding returns the
    current consumed ordinal, including five, and its preceding stopped cut.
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
    _need(1 <= len(paths) <= 5 and [p.name for p in paths]
          == [f'use-{n:04}.json' for n in range(1, len(paths) + 1)], 'PRIMARY_CONTIGUOUS_USES')
    _need(_sha(paths[0]) == grant['first_use_sha256'], 'PRIMARY_FIRST_USE_PIN')
    rows = []
    for ordinal, path in enumerate(paths, 1):
        value = _read(path)
        _need(value['ordinal'] == ordinal and type(value['ordinal']) is int
              and value['root'] == str(root) and value['window_sha256'] == window_sha256
              and type(value['admitted_monotonic_ns']) is int
              and start <= value['admitted_monotonic_ns'] < work,
              'PRIMARY_BOUND_USE')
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
        rows.append(value)
    sequence = len(paths) + int(admission)
    _need(sequence <= 5 and (not admission or start <= time.monotonic_ns() < work),
          'PRIMARY_ORIGINAL_WORK_CUTOFF_OR_LIMIT')
    previous_cleanup = 'cleanup.json' if sequence <= 2 else f'cleanup-primary-{sequence - 1:02}.json'
    cleanup_path = root / previous_cleanup
    cleanup_sha256 = _sha(cleanup_path)
    if sequence <= 2:
        _need(cleanup_sha256 == grant['initial_cleanup_sha256'], 'PRIMARY_INITIAL_CLEANUP_PIN')
    cleanup = _read(cleanup_path)
    _need(cleanup['native_stop_complete'] is True and cleanup['owner_stop_errors'] == []
          and not (root / 'retention-pending.json').exists()
          and type(cleanup['owned_children']) is list
          and all(row['actual_exit'] is not None or row['actual_signal'] is not None
                  for row in cleanup['owned_children']), 'PRIMARY_PREVIOUS_SIGNERS_STOPPED')
    source = 0 if sequence <= 2 else sequence - 1
    report = 'retained-services.json' if source == 0 else f'retained-services-{source}.json'
    _need(cleanup['retained_services'] == report, 'PRIMARY_IMMEDIATE_RETENTION_CUT')
    return dict(sequence=sequence, used_count=len(paths),
        used_prefix={path.name: _sha(path) for path in paths},
        authorization_sha256=PRIMARY_AUTHORIZATION_SHA256,
        original_authorization_sha256=PRIMARY_ORIGINAL_AUTHORIZATION_SHA256,
        authorization=grant, window=window, window_sha256=window_sha256,
        previous_cleanup=previous_cleanup, previous_cleanup_sha256=cleanup_sha256,
        service_retention=dict(sequence=source, report=report, sha256=_primary_sha(root / report)))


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


def recovery_context(root, admission=True):
    """Exact final invocation reuses captured/inactive destination DATA only.

    Admission checks the stopped master by lstat, never by opening its records.
    Current native APIs still own authentication, Catalog authority and FENCE.
    Post-activation read-only inspection intentionally permits master changes.
    """
    root = _root(root)
    context = primary_context(root, admission=admission)
    _need(context['sequence'] == 5 and context['used_count'] == (4 if admission else 5),
          'RECOVERY_ONLY_FINAL_COMBINED_USE')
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
    original = context['authorization']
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
    if admission:
        for name, digest in retained.items():
            _need(_primary_sha(_primary_relative(root, name)) == digest, 'RECOVERY_RETAINED_SHA256')
        for name, metadata in inventory.items():
            selected = _primary_relative(root, name)
            _need(selected == root / 'restored/master'
                  or selected.is_relative_to(root / 'restored/master'), 'RECOVERY_MASTER_PATH')
            _need(_primary_master_metadata(selected) == metadata, 'RECOVERY_STOPPED_MASTER_METADATA')
    else:
        used = _read(root.parent / 'fresh-attempts/use-0005.json')
        _need(used.get('stage') == 'captured-inactive-recovery'
              and used.get('recovery_authorization_sha256') == RECOVERY_AUTHORIZATION_SHA256,
              'RECOVERY_CONSUMED_USE_BINDING')
    return dict(context, recovery_authorization=grant,
                recovery_authorization_sha256=RECOVERY_AUTHORIZATION_SHA256)


def primary_admit(root, selected_path, selection_sha):
    """Consume one combined invocation before any restarted service or actor."""
    root = _root(root)
    selected_path = _primary_selection(root, selected_path, selection_sha)
    selected = _read(selected_path)
    recovery = selected.get('schema') == 'cec-swaps-s18-recovery-continuation-v1'
    context = recovery_context(root) if recovery else primary_context(root)
    fields = {}
    if recovery:
        _need(selected.get('sequence') == 5 and type(selected.get('sequence')) is int
              and selected.get('root') == str(root)
              and selected.get('stage') == 'captured-inactive-recovery'
              and selected.get('recovery_authorization_sha256') == RECOVERY_AUTHORIZATION_SHA256,
              'RECOVERY_SELECTION_BINDING')
        fields = dict(stage='captured-inactive-recovery',
                      recovery_authorization_sha256=RECOVERY_AUTHORIZATION_SHA256)
    sequence = context['sequence']
    admitted = time.monotonic_ns()
    _need(context['window']['started_monotonic_ns'] <= admitted
          < context['window']['work_deadline_monotonic_ns'], 'PRIMARY_ORIGINAL_WORK_CUTOFF_OR_LIMIT')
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
