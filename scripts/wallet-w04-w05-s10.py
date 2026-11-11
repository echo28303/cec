#!/usr/bin/env python3
"""Bounded Linux S10 hardware recovery and its exact stopped saved-file continuation.

Run in the ready trusted terminal. PINs are entered only through /dev/tty.
--check-only authenticates public selections and starts no process or factor.
The native host and source-denied child receive actual desktop revocation over
independent anonymous pipes; no host session bus or source tree enters recovery.
"""
from __future__ import annotations
import argparse
import importlib.util
import json
import os
from pathlib import Path
import re
import signal
import stat
import sys
import subprocess
import tempfile
import time

C = Path(__file__).resolve().parents[1]
EXPECTED_C = Path('/media/echo/WD4TB1/privacy_coin/cec_subagents/wallet-w04-w05/cec')
ROOT = EXPECTED_C / '.local/w10r1'
SCHEMA = 'cec-wallet-w04-w05-s10-artifacts-v1'
LOCK = 'f46b824e2e5a5af811546df4c8e2d74bd1fde3d89ee9f9fff36ca22c5df98527'
SELECTOR = 'wallet_w04_w05_s10_native::journey::password_free_master_recovery'
RELAY = 'wallet_w04_w05_s10_native::desktop_lifecycle_relay'
RESUME_SELECTOR = 'wallet_w04_w05_s10_native::journey::continue_saved_fullwallet_readback'
RESUME_SUFFIX = '-saved-fullwallet-continuation'
EMPTY_PIN_SUFFIX = RESUME_SUFFIX + '-empty-pin-retry'
COMPLETE_SUFFIX = '-complete-saved-set-continuation'
COMPLETE_SELECTOR = 'wallet_w04_w05_s10_native::journey::continue_complete_saved_set'
HOST_ONLY_FIX = 'crates/cec-wallet/src/native_catalog_recovery_set.rs'
PRE_FENCE_SUFFIX = '-pre-fence-owner-continuation'
PRE_FENCE_SELECTOR = 'wallet_w04_w05_s10_native::journey::continue_pre_fence_owner'
CONFIGURATION_HOST_FIXES = {'crates/cec-wallet/src/interactive_authority.rs',
                            'crates/cec-wallet/src/native_session_recovered_master.rs'}
ROLES = {'wallet_test', 'signed_fixture', 'helper', 'archive', 'provider', 'coordinator',
         'envelope', 'seal', 'contact', 'verifier', 'current_discovery', 'history',
         'engine', 'engine_guard', 'view_crypto', 'view_scopes', 'view_reader'}
# Current source-including workers must be rebuilt when their closed S10
# admission changes. The unchanged role objects remain individually immutable.
REQUIRED_SOURCES = {
    'Cargo.lock', 'crates/cec-core/src/lib.rs',
    'crates/cec-core/src/pndr_wallet_s10_binding.rs',
    'crates/cec-core/src/pndr_dpos_s06_binding.rs', 'crates/cec-core/src/pndr_s28_grant.rs',
    'crates/cec-core/src/pndr_catalog_authority.rs',
    'crates/cec-ledger/src/local_authorization.rs',
    'crates/cec-wallet-catalog/src/lineage.rs',
    'crates/cec-wallet/src/lib.rs', 'crates/cec-wallet/src/native_hardware.rs',
    'crates/cec-wallet/src/native_hardware/ffi.rs',
    'crates/cec-wallet/src/interactive_authority.rs',
    'crates/cec-wallet/src/native_hardware_package.rs',
    'crates/cec-wallet/src/native_hardware_recovery_set.rs',
    'crates/cec-wallet/src/wallet_recovery_set.rs',
    'crates/cec-wallet/src/native_desktop_lifecycle.rs',
    'crates/cec-wallet/src/native_catalog.rs',
    'crates/cec-wallet/src/native_catalog_opening.rs',
    'crates/cec-wallet/src/native_catalog_recovery_set.rs',
    'crates/cec-wallet/src/native_desktop_lifecycle/transport.rs',
    'crates/cec-wallet/src/catalog_client.rs',
    'crates/cec-wallet/src/protected_catalog.rs',
    'crates/cec-wallet/src/protected_catalog_source.rs',
    'crates/cec-wallet/src/protected_master_recovery.rs',
    'crates/cec-wallet/src/native_session_recovered_master.rs',
    'crates/cec-wallet/src/wallet_w04_w05_s10_journey.rs',
    'crates/cec-wallet/src/wallet_w04_w05_s10_native.rs',
    'crates/cec-wallet/src/wallet_w04_w05_s01b_native.rs',
    'crates/cec-wallet/src/protected_recovered_owner.rs',
    'crates/cec-wallet/src/pndr_owner_restore.rs',
    'crates/cec-wallet/src/pndr_owner_services.rs',
    'crates/cec-wallet/src/pndr_owner_runtime.rs',
    'crates/cec-wallet/src/pndr_recovery.rs',
    'crates/cec-wallet/src/pndr_sender_restore.rs',
    'crates/cec-wallet/src/protected_worker.rs',
    'crates/cec-wallet/src/protected_setup.rs',
    'crates/cec-wallet/src/wallet_recovery_package.rs',
    'experiments/pndr-mailbox/src/catalog_authority.rs',
    'experiments/pndr-mailbox/src/store.rs', 'experiments/pndr-mailbox/src/laboratory.rs',
    'experiments/pndr-mailbox/src/bin/s17_coordinator/mod.rs',
    'experiments/pndr-mailbox/src/bin/s17_coordinator/wallet_s01b.rs',
    'experiments/pndr-mailbox/src/bin/s17_coordinator/w03_staged.rs',
    'experiments/pndr-mailbox/src/bin/s17_coordinator/multi_routes.rs',
    'experiments/pndr-mailbox/src/bin/s17_coordinator/publication.rs',
    'experiments/pndr-mailbox/src/bin/s17_coordinator/current_local.rs',
    'experiments/pndr-mailbox/src/bin/s17_coordinator/s26.rs',
    'experiments/pndr-private/src/bin/s17-archive-owner.rs',
    'scripts/wallet-w04-w05-s10.py', 'scripts/wallet-w04-w05-s01b.py',
}
spec = importlib.util.spec_from_file_location('s10_isolation_primitives', C / 'scripts/wallet-w04-w05-s01b.py')
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
need, sha, private_dir = base.need, base.sha, base.private_dir


def regular(path, maximum, *, private=False):
    info = path.lstat()
    need(path.is_absolute() and path.resolve(strict=True) == path
         and stat.S_ISREG(info.st_mode) and 0 < info.st_size <= maximum,
         'canonical bounded regular input required')
    if private:
        need(info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o600,
             'owner-private selected input required')
    return info


def selection(path):
    need(C == EXPECTED_C, 'exact S10 checkout required')
    regular(path, 262144, private=True)
    need(sha(C / 'Cargo.lock') == LOCK, 'reviewed proof lock changed')
    value = json.loads(path.read_bytes())
    need(set(value) == {'schema', 'roles', 'source_files_sha256', 'native_libraries'}
         and value['schema'] == SCHEMA and set(value['roles']) == ROLES,
         'complete fresh S10 role selection required')
    sources = value['source_files_sha256']
    need(type(sources) is dict and REQUIRED_SOURCES <= set(sources),
         'S10 consumed source closure required')
    for relative, digest in sources.items():
        relative = Path(relative)
        target = C / relative
        need(not relative.is_absolute() and '..' not in relative.parts
             and target.resolve(strict=True) == target and sha(target) == digest,
             'selected S10 source closure changed')
    for row in value['roles'].values():
        need(set(row) == {'path', 'sha256_hex'}, 'exact immutable role pin required')
        target = Path(row['path'])
        regular(target, 4 * 1024**3)
        need(re.fullmatch('[0-9a-f]{64}', row['sha256_hex']) is not None
             and target.name == row['sha256_hex'] and sha(target) == row['sha256_hex'],
             'role must be the selected immutable artifact-store object')
    need(set(value['native_libraries']) == {'libfido2'}, 'one explicit native FIDO implementation required')
    library = value['native_libraries']['libfido2']
    need(set(library) == {'path', 'sha256_hex'}, 'exact native library pin required')
    target = Path(library['path'])
    info = regular(target, 32 * 1024**2)
    need(str(target).startswith('/usr/lib/') and info.st_uid == 0 and not info.st_mode & 0o022
         and re.fullmatch('[0-9a-f]{64}', library['sha256_hex']) is not None
         and sha(target) == library['sha256_hex']
         and (target.parent / 'libfido2.so.1').resolve(strict=True) == target,
         'exact trusted libfido2 SONAME implementation required')
    return value


def write(path, raw):
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    with os.fdopen(descriptor, 'wb') as output:
        output.write(raw)
        output.flush()
        os.fsync(output.fileno())
    descriptor = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def native_inputs(args):
    regular(args.hardware_descriptor, 4096, private=True)
    need(args.device.parent == Path('/dev')
         and re.fullmatch('hidraw[0-9]+', args.device.name) is not None,
         'one exact Linux USB HID route required')
    info = args.device.lstat()
    need(stat.S_ISCHR(info.st_mode) and args.device.resolve(strict=True) == args.device
         and os.access(args.device, os.R_OK | os.W_OK), 'ordinary-user HID access required')
    if args.check_only:
        return None
    need(args.ready and os.isatty(0), 'explicit readiness in the trusted PIN terminal required')
    tty = Path(os.ttyname(0))
    info = tty.lstat()
    need(tty.parent == Path('/dev/pts') and tty.name.isdecimal()
         and stat.S_ISCHR(info.st_mode) and info.st_uid == os.getuid(),
         'the current user-owned concrete PIN terminal is required')
    return tty


def runtime_files(selected):
    files = {}
    for path in ('/usr/bin/bwrap', '/bin/bash', '/usr/bin/ldd'):
        target = Path(path).resolve(strict=True)
        info = target.stat()
        need(info.st_uid == 0 and not info.st_mode & 0o022, 'trusted sandbox runtime required')
        files[path] = target
    need(files['/usr/bin/ldd'].read_bytes().startswith(b'#!/bin/bash\n'), 'reviewed ldd interpreter required')
    for row in selected['roles'].values():
        files[row['path']] = Path(row['path'])
    fido = Path(selected['native_libraries']['libfido2']['path'])
    files[str(fido)] = fido
    files[str(fido.parent / 'libfido2.so.1')] = fido
    for program in list(set(files.values())):
        if program == files['/usr/bin/ldd']:
            continue
        result = subprocess.run([str(files['/usr/bin/ldd']), str(program)],
                                env={'LANG': 'C', 'LC_ALL': 'C'}, capture_output=True, timeout=30)
        if result.returncode == 0:
            files.update(base.libraries(program))
        else:
            need(b'not a dynamic executable' in result.stderr or b'statically linked' in result.stdout,
                 'S10 executable dependency inspection failed')
    return files


def stop(process):
    if process.poll() is None:
        os.killpg(process.pid, signal.SIGTERM)
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait(timeout=10)


def bounded_json(path):
    regular(path, 262144, private=True)
    return json.loads(path.read_bytes())


def saved_fullwallet_inputs(args, selected):
    """Authenticate one stopped original; this never creates a fresh allowance."""
    private_dir(ROOT)
    launch = bounded_json(ROOT / 'launch.json')
    stopped = bounded_json(ROOT / 'stop.json')
    original = bounded_json(ROOT / 'roles.json')
    need(launch.get('schema') == 'cec-wallet-w04-w05-s10-launch-v1'
         and launch.get('selector') == SELECTOR and launch.get('new_payments') == 0
         and launch.get('block_interval_ms') == 12000 and launch.get('epoch_blocks') == 5
         and launch.get('cleanup_seconds') == 90 and sha(ROOT / 'roles.json') == launch['roles_sha256']
         and stopped.get('status') == 'STOPPED' and stopped.get('result') == 'FAIL'
         and stopped.get('test_process_returncode') == 101,
         'exact stopped failed original S10 launch required')
    need(original.get('schema') == SCHEMA and set(original.get('roles', {})) == ROLES,
         'original S10 artifact manifest changed')
    for name in ROLES - {'wallet_test'}:
        need(original['roles'][name] == selected['roles'][name],
             'continuation preserves every original worker/service pin')
    need(original['native_libraries'] == selected['native_libraries'],
         'original native factor implementation must remain unchanged')
    changed_caller = {'scripts/wallet-w04-w05-s10.py',
                      'crates/cec-wallet/src/wallet_w04_w05_s10_native.rs',
                      'crates/cec-wallet/src/wallet_w04_w05_s10_journey.rs',
                      'crates/cec-wallet/src/wallet_w04_w05_s01b_native.rs'}
    if args.resume_complete_set or args.resume_pre_fence:
        changed_caller.add(HOST_ONLY_FIX)
    if args.resume_pre_fence:
        changed_caller |= CONFIGURATION_HOST_FIXES
    need(set(original['source_files_sha256']) == set(selected['source_files_sha256']),
         'original source snapshot inventory changed')
    for relative, digest in original['source_files_sha256'].items():
        if relative not in changed_caller:
            need(selected['source_files_sha256'][relative] == digest and sha(C / relative) == digest,
                 'an unchanged original source/worker dependency changed')
    scratch = Path(launch['scratch'])
    need(scratch.parent == Path('/dev/shm') and re.fullmatch('cec-w10-[A-Za-z0-9_-]+', scratch.name)
         and stopped.get('private_runtime_retained') == str(scratch),
         'exact original private runtime required')
    for directory in (scratch, scratch / 'run', scratch / 'inputs', ROOT / 'c', ROOT / 'recovery'):
        private_dir(directory)
    if not args.resume_pre_fence:
        need(not any((ROOT / 'c').iterdir()), 'destination custody or financial FENCE already exists')
    need(launch['device'] == str(args.device)
         and launch['descriptor_sha256'] == sha(args.hardware_descriptor)
         and launch['descriptor_sha256'] == sha(scratch / 'inputs/s10-hardware-descriptor')
         and sha(scratch / 'inputs/s10-roles.json') == sha(ROOT / 'roles.json'),
         'original descriptor/device/input selections changed')
    deadline = launch['deadline_monotonic_ns']
    need(type(deadline) is int and deadline - time.monotonic_ns() >= 900 * 10**9,
         'original S10 deadline lacks continuation headroom; no renewal permitted')
    fixed = {'fullwallet.cec', 'intended', 'approval', 'enrollment', 'receive-bundle', 'change-bundle'}
    if args.resume_complete_set or args.resume_pre_fence:
        fixed |= {'continuity.cec', 'opening.cec', 'set-expectation', 'expected-latest'}
    names = {item.name for item in (ROOT / 'recovery').iterdir()}
    sidecars = names - fixed
    if args.resume_complete_set or args.resume_pre_fence:
        portable = {name for name in sidecars if name.startswith('portable-recovery-')}
        complete = sidecars - portable
        need(fixed <= names and len(portable) == len(complete) == 3
             and all(re.fullmatch(r'portable-recovery-[0-9a-f]{64}\.(plan|candidate|seal-attempt)', name)
                     for name in portable)
             and all(re.fullmatch(r'complete-recovery-[0-9a-f]{64}\.(plan|candidate|seal-attempt)', name)
                     for name in complete)
             and len({name.rsplit('.', 1)[0] for name in portable}) == 1
             and len({name.rsplit('.', 1)[0] for name in complete}) == 1,
             'exact complete saved-set framing and six original sidecars required')
    else:
        need(fixed <= names and len(sidecars) == 3
             and all(re.fullmatch(r'portable-recovery-[0-9a-f]{64}\.(plan|candidate|seal-attempt)', name)
                     for name in sidecars)
             and len({name.rsplit('.', 1)[0] for name in sidecars}) == 1,
             'exact saved FullWallet prefix required; companion/opening or unknown continuation state refused')
    files = {}
    paths = {f'recovery/{name}': ROOT / 'recovery' / name for name in names}
    paths.update({name: scratch / 'run' / name for name in ('catalog-provider-enrollment', 'services.plan')})
    for name, path in paths.items():
        metadata = regular(path, 16 * 1024**2, private=True)
        files[name] = {'sha256_hex': sha(path), 'length': metadata.st_size}
    checkpoint = {'schema': ('cec-w10-complete-saved-set-checkpoint-v1' if args.resume_complete_set
                              else 'cec-w10-saved-fullwallet-checkpoint-v1'), 'files': files}
    source = {}
    for name in ('a/vault/custody-v1', 'a/vault/vault-v1/CURRENT'):
        regular(ROOT / name, 16 * 1024**2, private=True)
        source[name] = sha(ROOT / name)
    if args.resume_pre_fence:
        checkpoint = pre_fence_inputs(selected, scratch, deadline, checkpoint, source)
    elif args.resume_complete_set:
        complete_set_inputs(selected, scratch, deadline, checkpoint, source)
    elif args.retry_empty_pin:
        empty_pin_retry_inputs(selected, scratch, deadline, checkpoint, source)
    else:
        need(not any(os.path.lexists(ROOT / (prefix + RESUME_SUFFIX + '.json'))
                     for prefix in ('launch', 'roles', 'stop'))
             and not os.path.lexists(ROOT / 'saved-fullwallet-checkpoint.json'),
             'one exact saved-file continuation only; existing result cannot be replayed')
    return scratch, deadline, checkpoint, source


def empty_pin_retry_inputs(selected, scratch, deadline, checkpoint, source):
    """Only the observed local empty-PIN refusal before material or source open."""
    prior_launch = bounded_json(ROOT / ('launch' + RESUME_SUFFIX + '.json'))
    prior_stop = bounded_json(ROOT / ('stop' + RESUME_SUFFIX + '.json'))
    prior_roles = bounded_json(ROOT / ('roles' + RESUME_SUFFIX + '.json'))
    need(prior_launch.get('schema') == 'cec-wallet-w04-w05-s10-saved-fullwallet-continuation-v1'
         and prior_launch.get('original_launch_sha256') == sha(ROOT / 'launch.json')
         and prior_launch.get('original_stop_sha256') == sha(ROOT / 'stop.json')
         and prior_launch.get('original_roles_sha256') == sha(ROOT / 'roles.json')
         and prior_launch.get('corrected_roles_sha256') == sha(ROOT / ('roles' + RESUME_SUFFIX + '.json'))
         and prior_launch.get('original_deadline_monotonic_ns') == deadline
         and prior_launch.get('scratch') == str(scratch) and prior_launch.get('new_payments') == 0
         and prior_stop.get('status') == 'STOPPED' and prior_stop.get('result') == 'FAIL'
         and prior_stop.get('test_process_returncode') == 101
         and prior_stop.get('private_runtime_retained') == str(scratch),
         'exact stopped first saved-file continuation required')
    need(prior_roles.get('schema') == SCHEMA
         and prior_roles.get('roles') == selected['roles']
         and prior_roles.get('native_libraries') == selected['native_libraries'],
         'empty-PIN restart preserves the corrected caller and every immutable role')
    need(set(prior_roles['source_files_sha256']) == set(selected['source_files_sha256']),
         'corrected caller source snapshot inventory changed')
    for relative, digest in prior_roles['source_files_sha256'].items():
        if relative != 'scripts/wallet-w04-w05-s10.py':
            need(selected['source_files_sha256'][relative] == digest,
                 'only the launcher may change for the local empty-PIN restart')
    saved_checkpoint = ROOT / 'saved-fullwallet-checkpoint.json'
    need(prior_launch.get('checkpoint_sha256') == sha(saved_checkpoint)
         and bounded_json(saved_checkpoint) == checkpoint
         and prior_launch.get('original_source_custody_sha256') == source,
         'original eleven-file checkpoint or source custody changed after empty PIN')
    error = scratch / ('stderr' + RESUME_SUFFIX)
    output = scratch / ('stdout' + RESUME_SUFFIX)
    regular(error, 4096, private=True)
    regular(output, 4096, private=True)
    stderr_pattern = (
        r"\nthread '" + re.escape(RESUME_SELECTOR)
        + r"' \([0-9]+\) panicked at crates/cec-wallet/src/wallet_w04_w05_s10_journey\.rs:171:6:\n"
        + r"called `Result::unwrap\(\)` on an `Err` value: PinInput \{ problem: Empty \}\n"
        + r"note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace\n")
    stdout_pattern = (
        r"\nrunning 1 test\ntest " + re.escape(RESUME_SELECTOR)
        + r" \.\.\. FAILED\n\nfailures:\n\nfailures:\n    " + re.escape(RESUME_SELECTOR)
        + r"\n\ntest result: FAILED\. 0 passed; 1 failed; 0 ignored; 0 measured; [0-9]+ filtered out; "
        + r"finished in [0-9]+\.[0-9]+s\n\n")
    need(re.fullmatch(stderr_pattern, error.read_text()) is not None
         and re.fullmatch(stdout_pattern, output.read_text()) is not None,
         'only the exact local Empty PIN failure with no later stage messages may restart')
    need(not any(os.path.lexists(ROOT / (prefix + EMPTY_PIN_SUFFIX + '.json'))
                 for prefix in ('launch', 'roles', 'stop')),
         'single local empty-PIN restart already consumed')


def failed_test_output(path, selector):
    regular(path, 4096, private=True)
    pattern = (r"\nrunning 1 test\ntest " + re.escape(selector)
               + r" \.\.\. FAILED\n\nfailures:\n\nfailures:\n    " + re.escape(selector)
               + r"\n\ntest result: FAILED\. 0 passed; 1 failed; 0 ignored; 0 measured; [0-9]+ filtered out; "
               + r"finished in [0-9]+\.[0-9]+s\n\n")
    need(re.fullmatch(pattern, path.read_text()) is not None, 'exact single failed native selector required')


def complete_set_inputs(selected, scratch, deadline, checkpoint, source):
    prior = bounded_json(ROOT / ('launch' + EMPTY_PIN_SUFFIX + '.json'))
    stopped = bounded_json(ROOT / ('stop' + EMPTY_PIN_SUFFIX + '.json'))
    roles = bounded_json(ROOT / ('roles' + EMPTY_PIN_SUFFIX + '.json'))
    need(prior.get('schema') == 'cec-wallet-w04-w05-s10-saved-fullwallet-continuation-v1'
         and prior.get('retry_kind') == 'LOCAL_EMPTY_PIN_BEFORE_MATERIAL'
         and prior.get('original_launch_sha256') == sha(ROOT / 'launch.json')
         and prior.get('original_stop_sha256') == sha(ROOT / 'stop.json')
         and prior.get('original_roles_sha256') == sha(ROOT / 'roles.json')
         and prior.get('corrected_roles_sha256') == sha(ROOT / ('roles' + EMPTY_PIN_SUFFIX + '.json'))
         and prior.get('previous_launch_sha256') == sha(ROOT / ('launch' + RESUME_SUFFIX + '.json'))
         and prior.get('previous_stop_sha256') == sha(ROOT / ('stop' + RESUME_SUFFIX + '.json'))
         and prior.get('previous_roles_sha256') == sha(ROOT / ('roles' + RESUME_SUFFIX + '.json'))
         and prior.get('original_deadline_monotonic_ns') == deadline
         and prior.get('scratch') == str(scratch) and prior.get('new_payments') == 0
         and stopped.get('status') == 'STOPPED' and stopped.get('result') == 'FAIL'
         and stopped.get('test_process_returncode') == 101
         and stopped.get('private_runtime_retained') == str(scratch),
         'exact stopped complete-set predecessor chain required')
    need(roles.get('schema') == SCHEMA and roles.get('native_libraries') == selected['native_libraries']
         and all(roles['roles'][name] == selected['roles'][name] for name in ROLES - {'wallet_test'}),
         'complete-set continuation preserves all original signed workers and factor runtime')
    allowed = {HOST_ONLY_FIX, 'scripts/wallet-w04-w05-s10.py',
               'crates/cec-wallet/src/wallet_w04_w05_s10_native.rs',
               'crates/cec-wallet/src/wallet_w04_w05_s10_journey.rs',
               'crates/cec-wallet/src/wallet_w04_w05_s01b_native.rs'}
    need(set(roles['source_files_sha256']) == set(selected['source_files_sha256']),
         'complete-set source inventory changed')
    for relative, digest in roles['source_files_sha256'].items():
        if relative not in allowed:
            need(selected['source_files_sha256'][relative] == digest,
                 'unrelated original worker dependency changed')
    old_checkpoint = ROOT / 'saved-fullwallet-checkpoint.json'
    old = bounded_json(old_checkpoint)
    need(prior.get('checkpoint_sha256') == sha(old_checkpoint)
         and len(old.get('files', {})) == 11
         and all(checkpoint['files'].get(name) == value for name, value in old['files'].items())
         and prior.get('original_source_custody_sha256') == source,
         'original eleven saved inputs or source custody changed')
    parent_error = scratch / ('stderr' + EMPTY_PIN_SUFFIX)
    child_error = scratch / 'run/recovery-peer.stderr'
    for path in (parent_error, child_error):
        regular(path, 4096, private=True)
    parent_pattern = (r"\nthread '" + re.escape(RESUME_SELECTOR)
        + r"' \([0-9]+\) panicked at crates/cec-wallet/src/wallet_w04_w05_s10_native\.rs:578:5:\n"
        + r"S10 source-denied recovery peer failed\n"
        + r"note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace\n")
    peer = 'wallet_w04_w05_s10_native::journey::source_denied_recovered_owner'
    child_pattern = (r"\nthread '" + re.escape(peer)
        + r"' \([0-9]+\) panicked at crates/cec-wallet/src/wallet_w04_w05_s10_journey\.rs:846:66:\n"
        + r"called `Result::unwrap\(\)` on an `Err` value: Permissions\n"
        + r"note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace\n")
    need(re.fullmatch(parent_pattern, parent_error.read_text()) is not None
         and re.fullmatch(child_pattern, child_error.read_text()) is not None,
         'only the diagnosed pre-custody Permissions failure may continue this complete set')
    failed_test_output(scratch / ('stdout' + EMPTY_PIN_SUFFIX), RESUME_SELECTOR)
    failed_test_output(scratch / 'run/recovery-peer.stdout', peer)
    process = bounded_json(scratch / 'run/recovery-peer.process')
    need(set(process) == {'fresh_empty_filesystem', 'opening', 'parent_namespace_pid'}
         and process['fresh_empty_filesystem'] is True and process['opening'] == 0
         and type(process['parent_namespace_pid']) is int and process['parent_namespace_pid'] > 0,
         'exact first source-denied peer identity required')
    need(not any(os.path.lexists(ROOT / (prefix + COMPLETE_SUFFIX + '.json'))
                 for prefix in ('launch', 'roles', 'stop'))
         and not os.path.lexists(ROOT / 'complete-set-checkpoint.json'),
         'single complete-set continuation already consumed')


def pre_fence_inputs(selected, scratch, deadline, checkpoint, source):
    prior = bounded_json(ROOT / ('launch' + COMPLETE_SUFFIX + '.json'))
    stopped = bounded_json(ROOT / ('stop' + COMPLETE_SUFFIX + '.json'))
    roles = bounded_json(ROOT / ('roles' + COMPLETE_SUFFIX + '.json'))
    need(prior.get('schema') == 'cec-wallet-w04-w05-s10-complete-saved-set-continuation-v1'
         and prior.get('original_launch_sha256') == sha(ROOT / 'launch.json')
         and prior.get('original_stop_sha256') == sha(ROOT / 'stop.json')
         and prior.get('original_roles_sha256') == sha(ROOT / 'roles.json')
         and prior.get('corrected_roles_sha256') == sha(ROOT / ('roles' + COMPLETE_SUFFIX + '.json'))
         and prior.get('previous_launch_sha256') == sha(ROOT / ('launch' + EMPTY_PIN_SUFFIX + '.json'))
         and prior.get('previous_stop_sha256') == sha(ROOT / ('stop' + EMPTY_PIN_SUFFIX + '.json'))
         and prior.get('previous_roles_sha256') == sha(ROOT / ('roles' + EMPTY_PIN_SUFFIX + '.json'))
         and prior.get('original_deadline_monotonic_ns') == deadline
         and prior.get('scratch') == str(scratch) and prior.get('new_payments') == 0
         and stopped.get('status') == 'STOPPED' and stopped.get('result') == 'FAIL'
         and stopped.get('test_process_returncode') == 101
         and stopped.get('private_runtime_retained') == str(scratch),
         'exact stopped complete-set financial predecessor required')
    need(roles.get('schema') == SCHEMA and roles.get('native_libraries') == selected['native_libraries']
         and all(roles['roles'][name] == selected['roles'][name] for name in ROLES - {'wallet_test'}),
         'pre-FENCE continuation preserves original signed worker and factor pins')
    allowed = CONFIGURATION_HOST_FIXES | {'scripts/wallet-w04-w05-s10.py',
               'crates/cec-wallet/src/wallet_w04_w05_s10_native.rs',
               'crates/cec-wallet/src/wallet_w04_w05_s10_journey.rs',
               'crates/cec-wallet/src/wallet_w04_w05_s01b_native.rs'}
    need(set(roles['source_files_sha256']) == set(selected['source_files_sha256']),
         'pre-FENCE source inventory changed')
    for relative, digest in roles['source_files_sha256'].items():
        if relative not in allowed:
            need(selected['source_files_sha256'][relative] == digest,
                 'unrelated signed worker dependency changed before pre-FENCE continuation')
    old_checkpoint = ROOT / 'complete-set-checkpoint.json'
    old = bounded_json(old_checkpoint)
    need(prior.get('checkpoint_sha256') == sha(old_checkpoint)
         and len(old.get('files', {})) == 18 and old['files'] == checkpoint['files']
         and prior.get('original_source_custody_sha256') == source,
         'complete saved set, provider inputs or source custody changed')
    peer = 'wallet_w04_w05_s10_native::journey::source_denied_recovered_owner'
    parent_error = scratch / ('stderr' + COMPLETE_SUFFIX)
    child_error = scratch / 'run/recovery-peer-complete-set.stderr'
    for path in (parent_error, child_error):
        regular(path, 4096, private=True)
    parent_pattern = (r"\nthread '" + re.escape(COMPLETE_SELECTOR)
        + r"' \([0-9]+\) panicked at crates/cec-wallet/src/wallet_w04_w05_s10_native\.rs:584:5:\n"
        + r"S10 source-denied recovery peer failed\n"
        + r"note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace\n")
    child_pattern = (r"\nthread '" + re.escape(peer)
        + r"' \([0-9]+\) panicked at crates/cec-wallet/src/wallet_w04_w05_s10_journey\.rs:1091:10:\n"
        + r"called `Result::unwrap\(\)` on an `Err` value: RecoveryGuarded\n"
        + r"note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace\n")
    need(re.fullmatch(parent_pattern, parent_error.read_text()) is not None
         and re.fullmatch(child_pattern, child_error.read_text()) is not None,
         'only the diagnosed configuration self-invalidation boundary may continue')
    failed_test_output(scratch / ('stdout' + COMPLETE_SUFFIX), COMPLETE_SELECTOR)
    failed_test_output(scratch / 'run/recovery-peer-complete-set.stdout', peer)
    process = bounded_json(scratch / 'run/recovery-peer-complete-set.process')
    need(set(process) == {'fresh_empty_filesystem', 'opening', 'parent_namespace_pid'}
         and process['fresh_empty_filesystem'] is True and process['opening'] == 0
         and type(process['parent_namespace_pid']) is int and process['parent_namespace_pid'] > 0,
         'exact failed first C financial process required')
    expected_directories = {'c/vault', 'c/vault/catalog', 'c/vault/vault-v1', 'c/recovered'}
    expected_files = {'c/recovered/custody-v1', 'c/vault/captured-master', 'c/vault/custody-v1',
                      'c/vault/catalog/catalog.enc', 'c/vault/catalog/lineage.enc',
                      'c/vault/catalog/writer.lock', 'c/vault/vault-v1/CURRENT', 'c/vault/vault-v1/LOCK'}
    expected_files |= {f'c/vault/native-catalog-{index:016x}.enc' for index in range(8)}
    directories, files = set(), {}
    for path in (ROOT / 'c').rglob('*'):
        relative = str(path.relative_to(ROOT))
        info = path.lstat()
        if stat.S_ISDIR(info.st_mode):
            private_dir(path)
            directories.add(relative)
        else:
            need(relative in expected_files and path.resolve(strict=True) == path
                 and stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
                 and stat.S_IMODE(info.st_mode) == 0o600 and info.st_size <= 16 * 1024**2,
                 'only the retained private destination custody ciphertexts are allowed')
            if relative in {'c/vault/catalog/writer.lock', 'c/vault/vault-v1/LOCK'}:
                need(info.st_size == 0, 'retained lock-file shape changed')
            else:
                need(info.st_size > 0, 'retained destination custody file became empty')
            if relative.endswith('/custody-v1'):
                need(info.st_size == 51, 'retained custody marker framing changed')
            files[relative] = {'sha256_hex': sha(path), 'length': info.st_size}
    need(directories == expected_directories and set(files) == expected_files,
         'destination advanced beyond exact marker-only pre-FENCE state or lost custody')
    need(files['c/recovered/custody-v1']['sha256_hex'] == files['c/vault/custody-v1']['sha256_hex'],
         'destination marker no longer belongs to the captured master')
    need(not any(os.path.lexists(ROOT / (prefix + PRE_FENCE_SUFFIX + '.json'))
                 for prefix in ('launch', 'roles', 'stop'))
         and not os.path.lexists(ROOT / 'pre-fence-checkpoint.json'),
         'single pre-FENCE owner continuation already consumed')
    return {'schema': 'cec-w10-pre-fence-owner-checkpoint-v1', 'files': {**checkpoint['files'], **files}}


def input_mounts(args, scratch, checkpoint):
    if not (args.resume_saved_fullwallet or args.resume_complete_set or args.resume_pre_fence):
        return ['--ro-bind', str(scratch / 'inputs'), '/inputs']
    # Create each destination before sealing this independent directory. Binding
    # the original inputs directory readonly first prevents adding the checkpoint.
    return ['--perms', '0700', '--tmpfs', '/inputs',
            '--ro-bind', str(scratch / 'inputs/s10-hardware-descriptor'),
            '/inputs/s10-hardware-descriptor',
            '--ro-bind', str(args.roles), '/inputs/s10-roles.json',
            '--ro-bind', str(checkpoint), ('/inputs/s10-pre-fence-checkpoint.json' if args.resume_pre_fence
                                         else '/inputs/s10-complete-set-checkpoint.json' if args.resume_complete_set
                                         else '/inputs/s10-saved-checkpoint.json'),
            '--remount-ro', '/inputs']


def run(args, selected, tty):
    # Resolve dynamic dependencies before creating the one-use root or any custody.
    files = runtime_files(selected)
    if args.resume_saved_fullwallet or args.resume_complete_set or args.resume_pre_fence:
        scratch, deadline, checkpoint, source = saved_fullwallet_inputs(args, selected)
        suffix = PRE_FENCE_SUFFIX if args.resume_pre_fence else COMPLETE_SUFFIX if args.resume_complete_set else EMPTY_PIN_SUFFIX if args.retry_empty_pin else RESUME_SUFFIX
        selector = PRE_FENCE_SELECTOR if args.resume_pre_fence else COMPLETE_SELECTOR if args.resume_complete_set else RESUME_SELECTOR
        checkpoint_path = ROOT / ('pre-fence-checkpoint.json' if args.resume_pre_fence else 'complete-set-checkpoint.json' if args.resume_complete_set else 'saved-fullwallet-checkpoint.json')
        if not args.retry_empty_pin:
            write(checkpoint_path, json.dumps(checkpoint, sort_keys=True).encode())
        write(ROOT / ('roles' + suffix + '.json'), args.roles.read_bytes())
        continuation = dict(
            schema='cec-wallet-w04-w05-s10-saved-fullwallet-continuation-v1',
            original_launch_sha256=sha(ROOT / 'launch.json'),
            original_stop_sha256=sha(ROOT / 'stop.json'),
            original_roles_sha256=sha(ROOT / 'roles.json'), corrected_roles_sha256=sha(args.roles),
            checkpoint_sha256=sha(checkpoint_path),
            original_source_custody_sha256=source,
            original_deadline_monotonic_ns=deadline, scratch=str(scratch), new_payments=0)
        if args.resume_pre_fence:
            original = bounded_json(ROOT / 'roles.json')
            continuation.update(
                schema='cec-wallet-w04-w05-s10-pre-fence-owner-continuation-v1',
                previous_launch_sha256=sha(ROOT / ('launch' + COMPLETE_SUFFIX + '.json')),
                previous_stop_sha256=sha(ROOT / ('stop' + COMPLETE_SUFFIX + '.json')),
                previous_roles_sha256=sha(ROOT / ('roles' + COMPLETE_SUFFIX + '.json')),
                previous_peer_stderr_sha256=sha(scratch / 'run/recovery-peer-complete-set.stderr'),
                previous_peer_stdout_sha256=sha(scratch / 'run/recovery-peer-complete-set.stdout'),
                previous_peer_process_sha256=sha(scratch / 'run/recovery-peer-complete-set.process'),
                local_financial_boundary='recovered-directory-marker-only-no-pending-or-fence-file',
                original_owner_operation_and_custody_preserved=True,
                retained_worker_provenance={
                    'source_snapshot_roles_sha256': sha(ROOT / 'roles.json'),
                    'roles': {name: original['roles'][name] for name in sorted(ROLES - {'wallet_test'})}},
                retained_verifier_host_only_changes=[{
                    'path': path,
                    'compiled_source_sha256': original['source_files_sha256'][path],
                    'current_host_source_sha256': selected['source_files_sha256'][path],
                    'verifier_sha256': original['roles']['verifier']['sha256_hex'],
                    'entrypoint': 'pndr_archive_verifier::run_stdio',
                    'host_api_reachable_from_verifier': False,
                    'verifier_rebuilt_or_repinned': False}
                    for path in sorted(CONFIGURATION_HOST_FIXES | {HOST_ONLY_FIX})])
        elif args.resume_complete_set:
            original = bounded_json(ROOT / 'roles.json')
            continuation.update(
                schema='cec-wallet-w04-w05-s10-complete-saved-set-continuation-v1',
                previous_launch_sha256=sha(ROOT / ('launch' + EMPTY_PIN_SUFFIX + '.json')),
                previous_stop_sha256=sha(ROOT / ('stop' + EMPTY_PIN_SUFFIX + '.json')),
                previous_roles_sha256=sha(ROOT / ('roles' + EMPTY_PIN_SUFFIX + '.json')),
                previous_peer_stderr_sha256=sha(scratch / 'run/recovery-peer.stderr'),
                previous_peer_stdout_sha256=sha(scratch / 'run/recovery-peer.stdout'),
                previous_peer_process_sha256=sha(scratch / 'run/recovery-peer.process'),
                retained_worker_provenance={
                    'source_snapshot_roles_sha256': sha(ROOT / 'roles.json'),
                    'roles': {name: original['roles'][name] for name in sorted(ROLES - {'wallet_test'})}},
                retained_verifier_host_only_change={
                    'path': HOST_ONLY_FIX,
                    'compiled_source_sha256': original['source_files_sha256'][HOST_ONLY_FIX],
                    'current_host_source_sha256': selected['source_files_sha256'][HOST_ONLY_FIX],
                    'verifier_sha256': original['roles']['verifier']['sha256_hex'],
                    'entrypoint': 'pndr_archive_verifier::run_stdio',
                    'host_api_reachable_from_verifier': False,
                    'verifier_rebuilt_or_repinned': False})
        elif args.retry_empty_pin:
            continuation.update(
                retry_kind='LOCAL_EMPTY_PIN_BEFORE_MATERIAL',
                previous_launch_sha256=sha(ROOT / ('launch' + RESUME_SUFFIX + '.json')),
                previous_stop_sha256=sha(ROOT / ('stop' + RESUME_SUFFIX + '.json')),
                previous_roles_sha256=sha(ROOT / ('roles' + RESUME_SUFFIX + '.json')),
                previous_stderr_sha256=sha(scratch / ('stderr' + RESUME_SUFFIX)),
                previous_stdout_sha256=sha(scratch / ('stdout' + RESUME_SUFFIX)))
        write(ROOT / ('launch' + suffix + '.json'), json.dumps(continuation, sort_keys=True).encode())
    else:
        need(ROOT.parent.resolve(strict=True) == ROOT.parent and not os.path.lexists(ROOT),
             'fresh absent S10 root required; no historical continuation or reset')
        private_dir(ROOT, create=True)
        scratch = Path(tempfile.mkdtemp(prefix='cec-w10-', dir='/dev/shm'))
        private_dir(scratch)
        for name in ('inputs', 'run'):
            private_dir(scratch / name, create=True)
        for name in ('a', 'b', 'c', 'recovery', 'public-retained'):
            private_dir(ROOT / name, create=True)
        # Public descriptor copy only; no CEC password or raw opening secret exists.
        write(scratch / 'inputs/s10-hardware-descriptor', args.hardware_descriptor.read_bytes())
        write(scratch / 'inputs/s10-roles.json', args.roles.read_bytes())
        deadline = time.monotonic_ns() + (args.seconds - 90) * 10**9
        write(ROOT / 'roles.json', args.roles.read_bytes())
        write(ROOT / 'launch.json', json.dumps(dict(
            schema='cec-wallet-w04-w05-s10-launch-v1', roles_sha256=sha(args.roles),
            descriptor_sha256=sha(args.hardware_descriptor), device=str(args.device),
            deadline_monotonic_ns=deadline, cleanup_seconds=90, physical_headroom_seconds=600,
            block_interval_ms=12000, epoch_blocks=5, selector=SELECTOR,
            scratch=str(scratch), new_payments=0), sort_keys=True).encode())
        suffix, selector = '', SELECTOR
        checkpoint_path = ROOT / 'saved-fullwallet-checkpoint.json'
    read_fd, write_fd = os.pipe2(os.O_CLOEXEC)
    identity = os.fstat(read_fd)
    pipe_env = {'CEC_S10_LIFECYCLE_DEV': str(identity.st_dev),
                'CEC_S10_LIFECYCLE_INO': str(identity.st_ino),
                'CEC_S10_LIFECYCLE_UID': str(identity.st_uid)}
    environment = {'HOME': '/tmp', 'TMPDIR': '/tmp', 'LANG': 'C', 'LC_ALL': 'C',
                   'CEC_S01B_ROLES': '/inputs/s10-roles.json', 'CEC_W04_W05_S10': '1',
                   'CEC_W04_W05_S10_READY': '1', 'CEC_W04_W05_S10_DEVICE': str(args.device),
                   'CEC_W04_W05_S10_DEADLINE_NS': str(deadline),
                   'RAYON_NUM_THREADS': '4', 'RUST_TEST_THREADS': '1', **pipe_env}
    command = [str(files['/usr/bin/bwrap']), '--unshare-all', '--die-with-parent', '--new-session',
               '--cap-drop', 'ALL', '--clearenv', '--tmpfs', '/', '--proc', '/proc',
               '--dev', '/dev', '--tmpfs', '/tmp']
    parents = {str(parent) for target in [*files, str(ROOT), '/inputs']
               for parent in Path(target).parents if str(parent) not in ('/', '/proc', '/dev', '/tmp')}
    for parent in sorted(parents, key=lambda value: (value.count('/'), value)):
        command += ['--perms', '0700', '--dir', parent]
    for target, source in files.items():
        command += ['--ro-bind', str(source), target]
    if args.resume_pre_fence:
        environment['CEC_W04_W05_S10_RESUME_PRE_FENCE'] = '1'
    elif args.resume_complete_set:
        environment['CEC_W04_W05_S10_RESUME_COMPLETE_SET'] = '1'
    elif args.resume_saved_fullwallet:
        environment['CEC_W04_W05_S10_RESUME_SAVED'] = '1'
    command += ['--bind', str(scratch / 'run'), str(ROOT)]
    command += input_mounts(args, scratch, checkpoint_path)
    command += ['--dev-bind', str(args.device), str(args.device),
                '--dev-bind', str(tty), '/dev/tty', '--dir', '/dev/shm', '--tmpfs', '/dev/shm']
    for name in ('a', 'b', 'c', 'recovery', 'public-retained'):
        command += ['--bind', str(ROOT / name), str(ROOT / name)]
    for name, value in environment.items():
        command += ['--setenv', name, value]
    binary = selected['roles']['wallet_test']['path']
    command += ['--remount-ro', '/', '--chdir', str(ROOT), '--', binary,
                '--exact', selector, '--ignored', '--nocapture', '--test-threads=1']
    relay_environment = {'LANG': 'C', 'LC_ALL': 'C', 'RUST_TEST_THREADS': '1',
                         'CEC_W04_W05_S10_DEADLINE_NS': str(deadline),
                         'CEC_W04_W05_S10_RELAY': '1', **pipe_env}
    result = 'FAIL'
    process = relay = None
    try:
        with (scratch / ('relay.stdout' + suffix)).open('xb') as relay_output, \
                (scratch / ('relay.stderr' + suffix)).open('xb') as relay_error, \
                (scratch / ('stdout' + suffix)).open('xb') as output, (scratch / ('stderr' + suffix)).open('xb') as error:
            relay = subprocess.Popen([binary, '--exact', RELAY, '--ignored', '--nocapture', '--test-threads=1'],
                                     stdin=write_fd, stdout=relay_output, stderr=relay_error,
                                     env=relay_environment, close_fds=True, start_new_session=True)
            os.close(write_fd)
            write_fd = None
            process = subprocess.Popen(command, stdin=read_fd, stdout=output, stderr=error,
                                       env={}, close_fds=True, start_new_session=True)
            os.close(read_fd)
            read_fd = None
            process.wait(timeout=max(0, (deadline - time.monotonic_ns()) / 10**9))
            need(process.returncode == 0 and b'1 passed; 0 failed; 0 ignored' in (scratch / ('stdout' + suffix)).read_bytes(),
                 f'exact S10 native selector failed (status {process.returncode}); private diagnostics: {scratch / ('stderr' + suffix)}')
            result = 'PASS'
    finally:
        # All captures and uncertain custody remain retained; no retry dispatch.
        if process is not None:
            stop(process)
        if relay is not None:
            stop(relay)
        for descriptor in (read_fd, write_fd):
            if descriptor is not None:
                os.close(descriptor)
        write(ROOT / ('stop' + suffix + '.json'), json.dumps(dict(status='STOPPED', result=result,
              test_process_returncode=None if process is None else process.returncode,
              private_runtime_retained=str(scratch)), sort_keys=True).encode())
    print('S10 Linux: PASS; owned host/relay stopped; private evidence retained')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--roles', required=True, type=Path)
    parser.add_argument('--hardware-descriptor', required=True, type=Path)
    parser.add_argument('--device', required=True, type=Path)
    parser.add_argument('--seconds', type=int, default=3600)
    parser.add_argument('--ready', action='store_true')
    parser.add_argument('--resume-saved-fullwallet', action='store_true')
    parser.add_argument('--retry-empty-pin', action='store_true')
    parser.add_argument('--resume-complete-set', action='store_true')
    parser.add_argument('--resume-pre-fence', action='store_true')
    parser.add_argument('--check-only', action='store_true')
    args = parser.parse_args()
    def terminate(_signum, _frame):
        raise KeyboardInterrupt('S10 launcher terminated; preserving guarded evidence')
    signal.signal(signal.SIGTERM, terminate)
    os.umask(0o077)
    need(1800 <= args.seconds <= 3600, 'fresh finite S10 budget including prompt headroom and cleanup required')
    need(not args.resume_pre_fence or not (args.resume_saved_fullwallet or args.retry_empty_pin or args.resume_complete_set),
         'pre-FENCE owner continuation is a separate exact stage')
    need(not args.resume_complete_set or not (args.resume_saved_fullwallet or args.retry_empty_pin),
         'complete-set continuation is a separate exact stage')
    need(not args.retry_empty_pin or args.resume_saved_fullwallet,
         '--retry-empty-pin requires the exact saved-FullWallet continuation')
    need(not (args.resume_saved_fullwallet or args.resume_complete_set or args.resume_pre_fence) or args.seconds == 3600,
         'continuation uses only the original deadline; --seconds cannot amend it')
    selected = selection(args.roles)
    if (args.resume_saved_fullwallet or args.resume_complete_set or args.resume_pre_fence) and args.check_only:
        saved_fullwallet_inputs(args, selected)
    tty = native_inputs(args)
    if args.check_only:
        print('S10 public role/source/lock/USB route selections verified; runtime and factors NOT_RUN')
    else:
        run(args, selected, tty)


if __name__ == '__main__':
    try:
        main()
    except (ValueError, subprocess.TimeoutExpired, KeyboardInterrupt) as error:
        print(f'S10 stopped: {error}', file=sys.stderr)
        print('Any started attempt retains its state and diagnostics; inspect the original result before restarting.', file=sys.stderr)
        raise SystemExit(1)
