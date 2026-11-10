#!/usr/bin/env python3
"""One selected fresh S02 case, inside the reviewed empty filesystem.

The logical provider ABI namespace is shared with S01B, but every runtime,
permit and encrypted host backing is new. There is deliberately no resume mode.
"""
from __future__ import annotations
import argparse
import importlib.util
import json
import os
from pathlib import Path
import shutil
import signal
import stat
import subprocess
import tempfile
import time

SPEC = importlib.util.spec_from_file_location('s01b_isolation', Path(__file__).with_name('wallet-w04-w05-s01b.py'))
BASE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(BASE)
CASES = {
    'ordinary': ('wallet_w04_w05_s02_native::ordinary_confirm_lock_close_preserves_reservation',
                 b'S02_ORDINARY_CONFIRM_RESERVATION_PASS'),
    'recovered-start': ('wallet_w04_w05_s02_recovery_native::recovered_start_requires_fresh_exact_authorization',
                        b'S02_RECOVERED_START_PASS'),
}


def run(args):
    need = BASE.need
    selector, marker = CASES[args.case]
    need(BASE.C == BASE.EXPECTED_C, 'exact reviewed checkout required')
    need(args.roles.resolve(strict=True) == args.roles, 'canonical selected roles required')
    need(900 <= args.seconds <= 3600, 'bounded prospective fixture deadline required')
    parent = BASE.C / '.local/s02-build'
    BASE.private_dir(parent)
    storage = args.storage
    need(storage.is_absolute() and storage.parent == parent and '..' not in storage.parts
         and not os.path.lexists(storage), 'fresh absent S02 backing directory required')
    raw = args.roles.read_bytes()
    need(len(raw) <= 262144, 'bounded artifact selection required')
    selected = json.loads(raw)
    need(set(selected) == {'schema', 'roles', 'source_files_sha256'}
         and selected['schema'] == 'cec-wallet-w04-w05-s02-artifacts-v1'
         and set(selected['roles']) == BASE.ROLES, 'exact complete S02 role selection required')
    sources = selected['source_files_sha256']
    required = {'crates/cec-core/src/pndr_wallet_s02_binding.rs',
                'crates/cec-wallet/src/wallet_w04_w05_s02_native.rs',
                'crates/cec-wallet/src/wallet_w04_w05_s02_recovery_native.rs',
                'crates/cec-wallet/src/wallet_w04_w05_s01b_native.rs',
                'scripts/wallet-w04-w05-s02.py', 'scripts/wallet-w04-w05-s01b.py',
                'experiments/pndr-mailbox/src/laboratory.rs',
                'experiments/pndr-mailbox/src/bin/s17_coordinator/wallet_s01b.rs'}
    need(type(sources) is dict and required <= set(sources), 'actual fixture/worker provenance required')
    for name, digest in sources.items():
        path = Path(name)
        need(not path.is_absolute() and '..' not in path.parts and BASE.sha(BASE.C / path) == digest,
             'selected source provenance changed')
    files = {}
    for role in selected['roles'].values():
        need(set(role) == {'path', 'sha256_hex'}, 'exact immutable role pin required')
        path = Path(role['path'])
        need(path.is_absolute() and path.name == role['sha256_hex'] and BASE.sha(path) == role['sha256_hex'],
             'immutable artifact-store object required')
        files[str(path)] = path
    for name in ('/usr/bin/bwrap', '/usr/bin/ldd', '/bin/bash'):
        path = Path(name).resolve(strict=True)
        info = path.stat()
        need(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_mode & 0o022 == 0,
             'trusted namespace/dependency tools required')
        files[name] = path
    need(files['/usr/bin/ldd'].read_bytes().startswith(b'#!/bin/bash\n'), 'reviewed ldd interpreter required')
    for path in list(files.values()):
        if path.name != 'ldd':
            files.update(BASE.libraries(path))
    files['/inputs/s01b-roles.json'] = args.roles
    BASE.private_dir(storage, create=True)
    for leaf in ('retained', 'restored', 'public'):
        BASE.private_dir(storage / leaf, create=True)
    runtime = Path(tempfile.mkdtemp(prefix='cec-s02-runtime-', dir='/dev/shm'))
    captures = Path(tempfile.mkdtemp(prefix='cec-s02-captures-', dir='/dev/shm'))
    BASE.private_dir(runtime)
    BASE.private_dir(captures)
    runtime_identity = (runtime.stat().st_dev, runtime.stat().st_ino)
    need(runtime.stat().st_dev == Path('/dev/shm').stat().st_dev, 'private runtime tmpfs required')
    held = []
    try:
        rows = []
        for destination, source in sorted(files.items()):
            fd = BASE.pin(source)
            held.append(fd)
            rows.append((destination, fd))
        command = ['/usr/bin/bwrap', '--unshare-all', '--die-with-parent', '--new-session',
                   '--cap-drop', 'ALL', '--clearenv', '--tmpfs', '/', '--proc', '/proc',
                   '--dev', '/dev', '--tmpfs', '/tmp']
        directories = {str(parent) for destination, _ in rows for parent in Path(destination).parents
                       if str(parent) != '/'}
        directories.update(str(parent) for parent in BASE.ROOT.parents if str(parent) != '/')
        directories.add(str(BASE.ROOT))
        for directory in sorted(directories, key=lambda value: (value.count('/'), value)):
            if directory not in ('/proc', '/dev', '/tmp'):
                command += ['--perms', '0700', '--dir', directory]
        for destination, fd in rows:
            command += ['--ro-bind-fd', str(fd), destination]
        command += ['--bind', str(runtime), str(BASE.ROOT)]
        for source, destination in [('retained', 'retained'), ('restored', 'restored'), ('public', 'public-retained')]:
            command += ['--bind', str(storage / source), str(BASE.ROOT / destination)]
        command += ['--chdir', str(BASE.ROOT), '--setenv', 'HOME', str(BASE.ROOT),
                    '--setenv', 'TMPDIR', '/tmp', '--setenv', 'LANG', 'C', '--setenv', 'LC_ALL', 'C',
                    '--setenv', 'RAYON_NUM_THREADS', '4', '--setenv', 'RUST_TEST_THREADS', '1',
                    '--setenv', 'CEC_S01B_ISOLATED', '1', '--setenv', 'CEC_S01B_ROLES', '/inputs/s01b-roles.json',
                    '--', selected['roles']['wallet_test']['path'], '--exact', selector,
                    '--ignored', '--nocapture', '--test-threads=1']
        # Capture only to owner-only tmpfs. No panic/private payload reaches disk/stdout.
        with (captures / 'stdout').open('xb') as out, (captures / 'stderr').open('xb') as err:
            process = subprocess.Popen(command, env={}, stdin=subprocess.DEVNULL,
                                       stdout=out, stderr=err, pass_fds=tuple(held), start_new_session=True)
            deadline = time.monotonic() + args.seconds
            while process.poll() is None:
                if time.monotonic() >= deadline or any((captures / leaf).stat().st_size > 4 * 1024 * 1024
                                                      for leaf in ('stdout', 'stderr')):
                    os.killpg(process.pid, signal.SIGKILL)
                    process.wait(timeout=30)
                    raise ValueError('fixture bound exceeded; original state retained')
                time.sleep(0.2)
        result = (captures / 'stdout').read_bytes()
        need(process.returncode == 0 and b'running 1 test' in result
             and b'1 passed; 0 failed; 0 ignored' in result
             and result.count(marker) == 1,
             f'S02 fixture failed; private captures retained at {captures}; runtime {runtime}')
        print(marker.decode() + ' epoch_blocks=5 block_interval_ms=12000 proof_dispatched=false')
        shutil.rmtree(captures)
        BASE.private_dir(runtime)
        need((runtime.stat().st_dev, runtime.stat().st_ino) == runtime_identity, 'owned runtime identity changed')
        # Preserve service arrangement and all private original obligations even on success.
        print(f'S02_PRIVATE_RUNTIME_RETAINED path={runtime}')
    finally:
        for fd in held:
            os.close(fd)


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--roles', type=Path, required=True)
    parser.add_argument('--storage', type=Path, required=True)
    parser.add_argument('--seconds', type=int, default=3600)
    parser.add_argument('--case', choices=CASES, default='ordinary')
    args = parser.parse_args()
    try:
        run(args)
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        parser.exit(1, str(error) + '\n')


if __name__ == '__main__':
    main()
