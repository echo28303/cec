#!/usr/bin/env python3
"""Prepare one unfunded S07-R1 original and consume it after preparation stops.

Plaintext factors, credentials, service state and private logs stay in the
explicit absent tmpfs output. The logical route is exact and purpose-bound.
No historical wallet, service, signing state or network is mounted.
"""
from __future__ import annotations
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import signal
import stat
import subprocess
import time

C = Path(__file__).resolve().parents[1]
ROOT = Path('/media/echo/WD4TB1/privacy_coin/cec_subagents/w06-w10/cec/.local/w7r1')
SCHEMA = 'cec-wallet-w06-w10-s07r1-artifacts-v1'
PREPARE = 'wallet_w06_w10_s07r1_fixture::prepare_genuine_spending_source'
CONSUMER = 'genuine_spending_known_access_and_cold_reopen'
spec = importlib.util.spec_from_file_location('s07r1_isolation', C / 'scripts/wallet-w04-w05-s01b.py')
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
ROLES = base.ROLES
REQUIRED_SOURCES = {
    'scripts/wallet-w06-w10-s07r1.py',
    'crates/cec-core/src/pndr_wallet_s07r1_binding.rs',
    'crates/cec-core/src/pndr_s28_grant.rs',
    'crates/cec-core/src/pndr_dpos_s06_binding.rs',
    'crates/cec-ledger/src/local_authorization.rs',
    'crates/cec-wallet/src/wallet_w04_w05_s01b_native.rs',
    'crates/cec-wallet/src/wallet_w06_w10_s07r1_fixture.rs',
    'crates/cec-wallet/src/pndr_owner_restore.rs',
    'crates/cec-wallet/src/pndr_owner_services.rs',
    'crates/cec-wallet/src/pndr_recovery.rs',
    'crates/cec-wallet/src/protected_worker.rs',
    'experiments/pndr-mailbox/src/laboratory.rs',
    'experiments/pndr-mailbox/src/bin/s17_coordinator/mod.rs',
    'experiments/pndr-mailbox/src/bin/s17_coordinator/current_local.rs',
    'experiments/pndr-mailbox/src/bin/s17_coordinator/multi_routes.rs',
    'experiments/pndr-mailbox/src/bin/s17_coordinator/w03_staged.rs',
    'experiments/pndr-mailbox/src/bin/s17_coordinator/wallet_s01b.rs',
    'experiments/pndr-private/src/bin/s17-archive-owner.rs',
}
need, sha, private_dir = base.need, base.sha, base.private_dir


def write(path, raw):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())


def selection(path):
    need(C == ROOT.parent.parent and path.is_absolute() and path.resolve(strict=True) == path,
         'exact checkout and canonical role selection required')
    need(path.stat().st_size <= 262144, 'bounded role selection required')
    value = json.loads(path.read_bytes())
    need(set(value) == {'schema', 'roles', 'source_files_sha256'}
         and value['schema'] == SCHEMA and set(value['roles']) == ROLES,
         'complete exact S07R1 roles required')
    sources = value['source_files_sha256']
    need(type(sources) is dict and REQUIRED_SOURCES <= set(sources), 'consumed source closure required')
    for relative, digest in sources.items():
        relative = Path(relative)
        target = C / relative
        need(not relative.is_absolute() and '..' not in relative.parts
             and target.resolve(strict=True) == target and sha(target) == digest,
             'selected source provenance changed')
    for row in value['roles'].values():
        need(set(row) == {'path', 'sha256_hex'}, 'exact executable pin required')
        executable = Path(row['path'])
        info = executable.stat()
        need(executable.is_absolute() and executable.resolve(strict=True) == executable
             and stat.S_ISREG(info.st_mode) and info.st_mode & 0o222 == 0
             and executable.name == row['sha256_hex'] and sha(executable) == row['sha256_hex'],
             'immutable selected executable identity changed')
    return value


def tmpfs(path):
    # The kernel filesystem identity is checked in addition to the selected path.
    import ctypes
    class Statfs(ctypes.Structure):
        _fields_ = [('f_type', ctypes.c_long), ('remaining', ctypes.c_byte * 248)]
    value = Statfs()
    need(ctypes.CDLL(None).statfs(os.fsencode(path), ctypes.byref(value)) == 0
         and value.f_type == 0x01021994, 'protected tmpfs required')


def sandbox(files, output, roles, environment, executable, selector, ignored):
    bwrap = str(Path('/usr/bin/bwrap').resolve(strict=True))
    command = [bwrap, '--unshare-all', '--die-with-parent', '--new-session', '--cap-drop', 'ALL',
               '--clearenv', '--tmpfs', '/', '--proc', '/proc', '--dev', '/dev', '--tmpfs', '/tmp']
    parents = {str(parent) for target in [*files, str(ROOT), '/inputs']
               for parent in Path(target).parents if str(parent) not in ('/', '/proc', '/dev', '/tmp')}
    for parent in sorted(parents, key=lambda value: (value.count('/'), value)):
        command += ['--perms', '0700', '--dir', parent]
    for target, source in files.items():
        command += ['--ro-bind', str(source), target]
    command += ['--bind', str(output / 'runtime'), str(ROOT),
                '--ro-bind', str(roles), '/inputs/roles.json', '--dir', '/dev/shm', '--tmpfs', '/dev/shm']
    for key, value in environment.items():
        command += ['--setenv', key, value]
    command += ['--remount-ro', '/', '--chdir', str(ROOT), '--', str(executable), '--exact', selector]
    if ignored:
        command += ['--ignored']
    command += ['--nocapture', '--test-threads=1']
    return command


def execute(command, output, label, deadline):
    with (output / f'{label}.stdout').open('xb') as stdout, (output / f'{label}.stderr').open('xb') as stderr:
        os.chmod(output / f'{label}.stdout', 0o600)
        os.chmod(output / f'{label}.stderr', 0o600)
        process = subprocess.Popen(command, env={}, stdin=subprocess.DEVNULL,
                                   stdout=stdout, stderr=stderr, close_fds=True, start_new_session=True)
        try:
            process.wait(timeout=max(0, deadline - time.monotonic()))
        finally:
            if process.poll() is None:
                os.killpg(process.pid, signal.SIGTERM)
                try:
                    process.wait(timeout=30)
                except subprocess.TimeoutExpired:
                    os.killpg(process.pid, signal.SIGKILL)
                    process.wait(timeout=10)
        need(process.returncode == 0 and b'1 passed; 0 failed; 0 ignored' in (output / f'{label}.stdout').read_bytes(),
             f'S07R1 {label} failed; private diagnostics retained in protected output')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--roles', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--consumer', type=Path)
    parser.add_argument('--seconds', type=int, default=1800)
    parser.add_argument('--check-only', action='store_true')
    args = parser.parse_args()
    selected = selection(args.roles)
    need(300 <= args.seconds <= 3600, 'finite setup/consumer budget including cleanup required')
    need(args.output.is_absolute() and not os.path.lexists(args.output)
         and args.output.parent.resolve(strict=True) == args.output.parent,
         'absent canonical protected output required')
    tmpfs(args.output.parent)
    files = {str(Path('/usr/bin/bwrap')): Path('/usr/bin/bwrap').resolve(strict=True),
             '/bin/bash': Path('/bin/bash').resolve(strict=True),
             '/usr/bin/ldd': Path('/usr/bin/ldd').resolve(strict=True)}
    consumer_files = dict(files)
    archive_pin = selected['roles']['archive']
    for role in ('archive', 'view_crypto', 'view_scopes'):
        role_pin = selected['roles'][role]
        consumer_files[role_pin['path']] = Path(role_pin['path'])
    for row in selected['roles'].values():
        files[row['path']] = Path(row['path'])
    if args.consumer is not None:
        need(args.consumer.is_absolute() and args.consumer.resolve(strict=True) == args.consumer,
             'canonical ordinary-library consumer required')
        consumer_files[str(args.consumer)] = args.consumer
    for inventory in (files, consumer_files):
        for program in list(inventory.values()):
            if program == Path('/usr/bin/ldd').resolve(strict=True):
                continue
            probe = subprocess.run(['/usr/bin/ldd', str(program)],
                                   env={'LANG': 'C', 'LC_ALL': 'C'},
                                   capture_output=True, timeout=30)
            if probe.returncode == 0:
                inventory.update(base.libraries(program))
            else:
                need(b'not a dynamic executable' in probe.stderr
                     or b'statically linked' in probe.stdout,
                     'selected executable dependency inspection failed')
    if args.check_only:
        print('S07R1 exact source/role/isolation selection PASS; preparation NOT_RUN')
        return
    private_dir(args.output, create=True)
    private_dir(args.output / 'runtime', create=True)
    private_dir(args.output / 'runtime/public-retained', create=True)
    write(args.output / 'runtime/source-password', os.urandom(32))
    write(args.output / 'roles.json', args.roles.read_bytes())
    deadline = time.monotonic() + args.seconds - 90
    archive = selected['roles']['archive']
    common = {'HOME': '/tmp', 'TMPDIR': '/tmp', 'LANG': 'C', 'LC_ALL': 'C',
              'RAYON_NUM_THREADS': '4', 'RUST_TEST_THREADS': '1',
              'CEC_S01B_ROLES': '/inputs/roles.json', 'CEC_S07R1_FIXTURE': str(ROOT),
              'CEC_S07R1_ARCHIVE': archive['path'], 'CEC_S07R1_ARCHIVE_SHA256': archive['sha256_hex']}
    for role, variable in (('view_crypto', 'CEC_S07R1_VIEW_CRYPTO'),
                           ('view_scopes', 'CEC_S07R1_VIEW_SCOPES')):
        common[variable] = selected['roles'][role]['path']
        common[variable + '_SHA256'] = selected['roles'][role]['sha256_hex']
    result = 'FAIL'
    try:
        prepare = {**common, 'CEC_S07R1_PREPARE': '1'}
        execute(sandbox(files, args.output, args.roles, prepare,
                        selected['roles']['wallet_test']['path'], PREPARE, True),
                args.output, 'prepare', deadline)
        # Each sandbox is a separate PID/network namespace. Waiting for the
        # preparation process destroys its namespace and all remaining children.
        need((args.output / 'runtime/meta.json').exists(), 'completed original descriptor required')
        if args.consumer is not None:
            execute(sandbox(consumer_files, args.output, args.roles, common, args.consumer, CONSUMER, True),
                    args.output, 'consumer', deadline)
        result = 'PASS'
    finally:
        write(args.output / 'stop.json', json.dumps({
            'schema': 'cec-wallet-s07r1-stop-v1', 'result': result,
            'preparation_process_stopped': True, 'logical_root': str(ROOT),
            'consumer_requested': args.consumer is not None, 'new_payments': 0,
        }, sort_keys=True).encode())
    print(f'S07R1 {result}; preparation stopped; private artifacts remain in protected output')


if __name__ == '__main__':
    main()
