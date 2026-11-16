"""Exact R3 standing authority and first admission; selection grants no money."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import stat
import time

# This independently pinned reader executes no adjacent Python before checking
# authority. The entrypoint's selector chooses DATA; this reader admits R3 only.
R3_ROOT = Path(__file__).resolve().parents[1] / '.local/CEC-SWAPS/S18-P2/r3'
AUTHORITY_SHA256 = '6e7df53d7747be8727140c2744d63e66145d8c4bfc2fd63c10ae45ad12089b82'
WINDOW_NS = 28800 * 10**9
CLEANUP_NS = 1800 * 10**9


def need(value, code):
    if not value:
        raise RuntimeError('S18_AUTHORITY_' + code)


def _root(root):
    need(str(root) == str(R3_ROOT), 'EXACT_R3_ONLY')
    root = Path(root)
    need(root.resolve(strict=True) == root, 'CANONICAL_ROOT')
    _directory(root)
    return root


def _directory(path):
    info = path.lstat()
    need(path.resolve(strict=True) == path and stat.S_ISDIR(info.st_mode)
         and info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o700, 'PRIVATE_DIRECTORY')


def _raw(path, maximum=4 * 1024 * 1024, strict=False):
    need(path.resolve(strict=True) == path, 'CANONICAL_FILE')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        before = os.fstat(stream.fileno())
        need(stat.S_ISREG(before.st_mode) and before.st_uid == os.geteuid() and before.st_nlink == 1
             and stat.S_IMODE(before.st_mode) in ((0o600,) if strict else (0o400, 0o600))
             and 0 < before.st_size <= maximum, 'PRIVATE_FILE')
        raw = stream.read(maximum + 1)
        after = os.fstat(stream.fileno())
    identity = lambda value: (value.st_dev, value.st_ino, value.st_size, value.st_mtime_ns, value.st_ctime_ns)
    need(len(raw) == before.st_size and identity(before) == identity(after), 'FILE_CHANGED')
    return raw


def _pairs(rows):
    value = {}
    for name, item in rows:
        need(name not in value, 'DUPLICATE_FIELD')
        value[name] = item
    return value


def read(path, expected=None, strict=False):
    raw = _raw(Path(path), strict=strict)
    digest = hashlib.sha256(raw).hexdigest()
    need(expected is None or digest == expected, 'HASH_PIN')
    value = json.loads(raw, object_pairs_hook=_pairs)
    need(type(value) is dict, 'OBJECT')
    return value, digest


def _sha(path):
    return hashlib.sha256(_raw(path)).hexdigest()


def _write(path, value):
    raw = json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as out:
        out.write(raw); out.flush(); os.fsync(out.fileno())
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _window(root):
    path = root / 'operational-windows/window-0001.json'
    value, digest = read(path, strict=True)
    start, work, end = (value[k] for k in ('started_monotonic_ns', 'work_deadline_monotonic_ns', 'deadline_monotonic_ns'))
    need(value['schema'] == 'cec-swaps-s18-r3-operational-window-v1' and value['root'] == str(root)
         and value['authorization_sha256'] == AUTHORITY_SHA256
         and type(value['sequence']) is int and value['sequence'] == 1
         and type(value['first_combined_invocation']) is int and value['first_combined_invocation'] == 21
         and value['boot_id'] == Path('/proc/sys/kernel/random/boot_id').read_text().strip()
         and all(type(n) is int for n in (start, work, end)) and 0 < start <= time.monotonic_ns()
         and end == start + WINDOW_NS and work == end - CLEANUP_NS
         and type(value['started_unix_seconds']) is int and value['started_unix_seconds'] > 0
         and value['budget_seconds'] == 28800 and value['cleanup_reserve_seconds'] == 1800,
         'WINDOW_CONTEXT')
    return path, value, digest


def validate(root, require_parent=False):
    """Authenticate the standing grant; never create a clock or consume a use."""
    return _validate(root, require_parent, require_work=True)


def validate_cleanup(root):
    """Retain exact admitted context after work ends; grant no new work."""
    return _validate(root, True, require_work=False)


def _validate(root, require_parent, require_work):
    root = _root(root)
    need(type(require_parent) is bool, 'PARENT_BOOLEAN')
    path = root.parent / 'authority/standing-0001.json'
    _directory(path.parent)
    grant, _ = read(path, AUTHORITY_SHA256, strict=True)
    constraints = ('compatible_prelaunch_controller_and_sdk_selection', 'do_not_renew_already_admitted_signed_terms',
        'fresh_r3_uses_retained_prepared_identity_and_genesis', 'fresh_terms_after_prerequisites',
        'full_tail_forecast_before_funding_and_disclosure', 'manual_first_protective_claim', 'no_monitor_enrollment',
        'no_public_activation_real_funds_or_paid_services', 'preserve_all_r1_r2_state_and_failures',
        'preserve_original_operation_on_uncertainty', 'preserve_protocol_accounting_privacy_and_signing_guards',
        'same_local_btc_cec_goal_only')
    need(grant['schema'] == 'cec-swaps-s18-standing-operational-authorization-v1'
         and grant['goal'] == 'CEC-SWAPS-S18-P2-v0.1.0' and grant['current_root'] == str(root)
         and grant['root_parent'] == str(root.parent)
         and grant['preserved_roots'] == [str(root.parent / 'r1'), str(root.parent / 'r2')]
         and all(grant[k] is None for k in ('attempt_limit', 'fresh_journey_limit', 'reset_limit'))
         and grant['next_combined_invocation'] == 21 and grant['fresh_instance_ordinal'] == 2
         and grant['initial_additional_reset_ordinal'] == 2
         and grant['window_seconds'] == 28800 and grant['cleanup_reserve_seconds'] == 1800
         and grant['constraints'] == {k: True for k in constraints}
         and grant['economics'] == dict(bitcoin_action_fee_satoshis=1000, external_principal_satoshis=1000000,
             native_action_fee_atoms=1, native_principal_atoms=40, signed_external_action_fee_ceiling=10000),
         'STANDING_SCOPE')
    for name, digest in grant['prepared']['files_sha256'].items():
        need(name in ('artifact-bindings.json', 'native/engine-genesis.json', 'native/manifest.json',
             'native/pndr-local-authorization.json', 'offline-validation.json', 'reviewed-plan.json')
             and _sha(root / name) == digest, 'PREPARED_CONTEXT')
    need(len(grant['prepared']['files_sha256']) == 6, 'PREPARED_COMPLETE')
    runtime, runtime_sha = read(root / 'runtime.json')
    need(runtime['schema'] == 'cec-swaps-s18-runtime-v1' and runtime['native_directory'] == str(root / 'native')
         and all(runtime[k] == grant['prepared'][k] for k in ('runtime_build', 'worker_build')), 'ORIGINAL_RUNTIME')
    result = dict(grant=grant, authorization_path=str(path), authorization_sha256=AUTHORITY_SHA256,
                  prepared=grant['prepared'], runtime_sha256=runtime_sha)
    if require_parent:
        parent, parent_sha = read(root / 'controller-parent.json', strict=True)
        window_path, window, window_sha = _window(root)
        use, use_sha = read(root / 'live-uses/use-0021.json', strict=True)
        selection = _validate_prelaunch(root, parent['prelaunch_selection']['path'], parent['prelaunch_selection']['sha256'], result)
        need(parent['schema'] == 'cec-swaps-s18-parent-v1' and parent['root'] == str(root)
             and parent['fresh_instance_authorization_sha256'] == AUTHORITY_SHA256
             and parent['prelaunch_selection_sha256'] == parent['prelaunch_selection']['sha256']
             and parent['prelaunch_selection_sha256'] == window['prelaunch_selection_sha256']
             and all(parent[k] == window[k] for k in ('boot_id', 'started_monotonic_ns', 'started_unix_seconds',
                 'work_deadline_monotonic_ns', 'deadline_monotonic_ns', 'budget_seconds', 'cleanup_reserve_seconds'))
             and parent['fresh_attempt_authority'] == dict(window, ordinal=21, fresh_instance_ordinal=2,
                 window_sha256=window_sha, window_path=str(window_path))
             and use['schema'] == 'cec-swaps-s18-r3-live-use-v1' and use['ordinal'] == 21
             and use['root'] == str(root) and use['authorization_sha256'] == AUTHORITY_SHA256
             and use['window_sha256'] == window_sha and use['prelaunch_selection'] == parent['prelaunch_selection']
             and type(use['admitted_monotonic_ns']) is int
             and window['started_monotonic_ns'] <= use['admitted_monotonic_ns'] < window['work_deadline_monotonic_ns']
             and type(parent['attempt_admitted_monotonic_ns']) is int
             and use['admitted_monotonic_ns'] <= parent['attempt_admitted_monotonic_ns'] < window['work_deadline_monotonic_ns']
             and selection['selected_monotonic_ns'] <= window['started_monotonic_ns'], 'ADMITTED_PARENT')
        need(not require_work or time.monotonic_ns() < window['work_deadline_monotonic_ns'], 'ADMITTED_PARENT')
        result.update(parent=parent, parent_sha256=parent_sha, window=window, window_path=str(window_path),
                      window_sha256=window_sha, last_use=use, last_use_sha256=use_sha, prelaunch=selection)
    return result


def validate_prelaunch(root, path, expected_sha):
    root = _root(root)
    return _validate_prelaunch(root, path, expected_sha, validate(root))


def _validate_prelaunch(root, path, expected_sha, context):
    path = Path(path)
    need(type(expected_sha) is str and len(expected_sha) == 64
         and all(c in '0123456789abcdef' for c in expected_sha), 'PRELAUNCH_HASH')
    need(path == root / 'prelaunch-selection-0001.json', 'PRELAUNCH_EXACT_PATH')
    value, _ = read(path, expected_sha, strict=True)
    original = value['original']
    files = context['prepared']['files_sha256']
    need(value['schema'] == 'cec-swaps-s18-r3-prelaunch-selection-v1' and value['root'] == str(root)
         and value['authority_sha256'] == AUTHORITY_SHA256
         and original == dict(runtime_build=context['prepared']['runtime_build'], worker_build=context['prepared']['worker_build'],
             manifest_sha256=files['native/manifest.json'], engine_genesis_sha256=files['native/engine-genesis.json'],
             permit_sha256=files['native/pndr-local-authorization.json'], artifact_bindings_sha256=files['artifact-bindings.json'],
             runtime_sha256=context['runtime_sha256'])
         and all(type(value[k]) is str and len(value[k]) == 64
                 and all(c in '0123456789abcdef' for c in value[k]) for k in ('controller_build', 'wallet_test_build'))
         and type(value['corrected_source']) is dict and type(value['selected_monotonic_ns']) is int
         and 0 < value['selected_monotonic_ns'] <= time.monotonic_ns(), 'PRELAUNCH_CONTEXT')
    return value


def validate_start(root, *, manifest_sha256, engine_genesis_sha256, permit_sha256,
                   runtime_build=None, controller_build_id=None):
    result = validate(root, require_parent=True)
    prepared = result['prepared']
    need(manifest_sha256 == prepared['files_sha256']['native/manifest.json']
         and engine_genesis_sha256 == prepared['files_sha256']['native/engine-genesis.json']
         and permit_sha256 == prepared['files_sha256']['native/pndr-local-authorization.json']
         and (runtime_build is None or runtime_build == prepared['runtime_build'])
         and (controller_build_id is None or controller_build_id == result['prelaunch']['controller_build']),
         'START_CONTEXT')
    return result


def fresh_attempt_binding(root, activate=False):
    root = _root(root)
    need(type(activate) is bool, 'ACTIVATE_BOOLEAN')
    context = validate(root)
    selected_path = os.environ.get('CEC_SWAPS_S18_PRELAUNCH_SELECTION')
    selected_sha = os.environ.get('CEC_SWAPS_S18_PRELAUNCH_SELECTION_SHA256')
    need(selected_path is not None and selected_sha is not None, 'PRELAUNCH_PAIR')
    _validate_prelaunch(root, selected_path, selected_sha, context)
    window_path = root / 'operational-windows/window-0001.json'
    if not os.path.lexists(window_path):
        if not activate:
            return None
        need(not os.path.lexists(root / 'controller-parent.json'), 'ORIGINAL_PARENT_EXISTS')
        for directory in (window_path.parent, root / 'live-uses'):
            if not directory.exists():
                directory.mkdir(mode=0o700)
            _directory(directory)
        need(not any((root / 'live-uses').iterdir()), 'QUERY_ORIGINAL_ADMISSION')
        start = time.monotonic_ns()
        _write(window_path, dict(schema='cec-swaps-s18-r3-operational-window-v1', root=str(root),
            authorization_sha256=AUTHORITY_SHA256, sequence=1, first_combined_invocation=21,
            prelaunch_selection_sha256=selected_sha, boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
            started_monotonic_ns=start, started_unix_seconds=int(time.time()),
            work_deadline_monotonic_ns=start + WINDOW_NS - CLEANUP_NS, deadline_monotonic_ns=start + WINDOW_NS,
            budget_seconds=28800, cleanup_reserve_seconds=1800))
    window_path, window, digest = _window(root)
    need(window['prelaunch_selection_sha256'] == selected_sha
         and time.monotonic_ns() < window['work_deadline_monotonic_ns'], 'CURRENT_WORK_WINDOW')
    if activate:
        need(not os.path.lexists(root / 'controller-parent.json'), 'ORIGINAL_PARENT_EXISTS')
        _write(root / 'live-uses/use-0021.json', dict(schema='cec-swaps-s18-r3-live-use-v1', ordinal=21,
            root=str(root), authorization_sha256=AUTHORITY_SHA256, window_sha256=digest,
            prelaunch_selection=dict(path=str(selected_path), sha256=selected_sha), admitted_monotonic_ns=time.monotonic_ns()))
    return dict(window, ordinal=21, fresh_instance_ordinal=2, authorization_sha256=AUTHORITY_SHA256,
                window_sha256=digest, window_path=str(window_path))
