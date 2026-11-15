#!/usr/bin/env python3
"""Exact S18-P2 continuation grants and explicitly selected local windows."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import stat
import time

ROOT = Path(__file__).resolve().parents[1] / '.local/CEC-SWAPS/S18-P2/r1'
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
