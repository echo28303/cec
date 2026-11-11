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
    names = {item.name for item in (ROOT / 'recovery').iterdir()}
    sidecars = names - fixed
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
    checkpoint = {'schema': 'cec-w10-saved-fullwallet-checkpoint-v1', 'files': files}
    source = {}
    for name in ('a/vault/custody-v1', 'a/vault/vault-v1/CURRENT'):
        regular(ROOT / name, 16 * 1024**2, private=True)
        source[name] = sha(ROOT / name)
    need(not any(os.path.lexists(ROOT / (prefix + RESUME_SUFFIX + '.json'))
                 for prefix in ('launch', 'roles', 'stop'))
         and not os.path.lexists(ROOT / 'saved-fullwallet-checkpoint.json'),
         'one exact saved-file continuation only; existing result cannot be replayed')
    return scratch, deadline, checkpoint, source


def input_mounts(args, scratch, checkpoint):
    if not args.resume_saved_fullwallet:
        return ['--ro-bind', str(scratch / 'inputs'), '/inputs']
    # Create each destination before sealing this independent directory. Binding
    # the original inputs directory readonly first prevents adding the checkpoint.
    return ['--perms', '0700', '--tmpfs', '/inputs',
            '--ro-bind', str(scratch / 'inputs/s10-hardware-descriptor'),
            '/inputs/s10-hardware-descriptor',
            '--ro-bind', str(args.roles), '/inputs/s10-roles.json',
            '--ro-bind', str(checkpoint), '/inputs/s10-saved-checkpoint.json',
            '--remount-ro', '/inputs']


def run(args, selected, tty):
    # Resolve dynamic dependencies before creating the one-use root or any custody.
    files = runtime_files(selected)
    if args.resume_saved_fullwallet:
        scratch, deadline, checkpoint, source = saved_fullwallet_inputs(args, selected)
        suffix, selector = RESUME_SUFFIX, RESUME_SELECTOR
        write(ROOT / 'saved-fullwallet-checkpoint.json', json.dumps(checkpoint, sort_keys=True).encode())
        write(ROOT / ('roles' + suffix + '.json'), args.roles.read_bytes())
        write(ROOT / ('launch' + suffix + '.json'), json.dumps(dict(
            schema='cec-wallet-w04-w05-s10-saved-fullwallet-continuation-v1',
            original_launch_sha256=sha(ROOT / 'launch.json'),
            original_stop_sha256=sha(ROOT / 'stop.json'),
            original_roles_sha256=sha(ROOT / 'roles.json'), corrected_roles_sha256=sha(args.roles),
            checkpoint_sha256=sha(ROOT / 'saved-fullwallet-checkpoint.json'),
            original_source_custody_sha256=source,
            original_deadline_monotonic_ns=deadline, scratch=str(scratch), new_payments=0),
            sort_keys=True).encode())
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
    if args.resume_saved_fullwallet:
        environment['CEC_W04_W05_S10_RESUME_SAVED'] = '1'
    command += ['--bind', str(scratch / 'run'), str(ROOT)]
    command += input_mounts(args, scratch, ROOT / 'saved-fullwallet-checkpoint.json')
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
                 'exact S10 native selector failed')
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
    parser.add_argument('--check-only', action='store_true')
    args = parser.parse_args()
    def terminate(_signum, _frame):
        raise KeyboardInterrupt('S10 launcher terminated; preserving guarded evidence')
    signal.signal(signal.SIGTERM, terminate)
    os.umask(0o077)
    need(1800 <= args.seconds <= 3600, 'fresh finite S10 budget including prompt headroom and cleanup required')
    need(not args.resume_saved_fullwallet or args.seconds == 3600,
         'continuation uses only the original deadline; --seconds cannot amend it')
    selected = selection(args.roles)
    if args.resume_saved_fullwallet and args.check_only:
        saved_fullwallet_inputs(args, selected)
    tty = native_inputs(args)
    if args.check_only:
        print('S10 public role/source/lock/USB route selections verified; runtime and factors NOT_RUN')
    else:
        run(args, selected, tty)


if __name__ == '__main__':
    main()
