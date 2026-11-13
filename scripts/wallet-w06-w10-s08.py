#!/usr/bin/env python3
"""Run the bounded ordinary-library S08 fixture in an isolated private tmpfs.

The compiled normal-library consumer and three public offline helper binaries
are explicit inputs. No spending fixture, financial runtime, historical wallet,
provider or signer is mounted. Failed evidence is retained in --output.
"""
from __future__ import annotations
import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path
import signal
import stat
import subprocess
import time

C = Path(__file__).resolve().parents[1]
SELECTOR = 'genuine_same_original_personal_sync_and_cold_reopen'
PINS = {
    'crypto': 'fac7d62ade7da8f23c7db5129b3012428d7752a18a989c12c41244ed92bc9867',
    'scopes': 'b0a40c9d67dd3d581bb8d594a2b7ef4e7eeb2104c2a5067ddd42af34ba9cc6a0',
    'nd1': 'be88fe429884c62b034a5137648372b05187e331650493d880d2e348503b61b3',
}


def need(ok, message):
    if not ok:
        raise SystemExit(message)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write(path, raw, mode=0o600):
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    with os.fdopen(descriptor, 'wb') as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())


def libraries(program):
    result = subprocess.run(['/usr/bin/ldd', str(program)], env={'LANG': 'C', 'LC_ALL': 'C'},
                            capture_output=True, timeout=30)
    need(result.returncode == 0 and b'not found' not in result.stdout,
         'public executable dependency inspection failed')
    return {value: Path(value).resolve(strict=True)
            for value in result.stdout.decode().split() if value.startswith('/')}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--consumer', required=True, type=Path)
    for role in PINS:
        parser.add_argument('--' + role, required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--seconds', default=600, type=int)
    parser.add_argument('--check-only', action='store_true')
    args = parser.parse_args()
    need(120 <= args.seconds <= 1200, 'finite S08 fixture budget required')
    programs = {'test': args.consumer, **{role: getattr(args, role) for role in PINS}}
    for role, path in programs.items():
        need(path.is_absolute() and path.resolve(strict=True) == path
             and stat.S_ISREG(path.stat().st_mode) and os.access(path, os.X_OK),
             'canonical regular executable input required')
        if role in PINS:
            need(sha(path) == PINS[role], 'selected offline helper identity mismatch')
    need(args.output.is_absolute() and not os.path.lexists(args.output)
         and args.output.parent.resolve(strict=True) == args.output.parent,
         'absent canonical protected output required')
    class Statfs(ctypes.Structure):
        _fields_ = [('f_type', ctypes.c_long), ('remaining', ctypes.c_byte * 248)]
    filesystem = Statfs()
    need(ctypes.CDLL(None).statfs(os.fsencode(args.output.parent), ctypes.byref(filesystem)) == 0
         and filesystem.f_type == 0x01021994, 'private tmpfs output parent required')
    dependencies = {
        '/usr/bin/bwrap': Path('/usr/bin/bwrap').resolve(strict=True),
        '/usr/bin/ldd': Path('/usr/bin/ldd').resolve(strict=True),
        '/bin/bash': Path('/bin/bash').resolve(strict=True),
    }
    # The helpers use nested bwrap and ldd. Both launchers, /bin/bash and their
    # dependency closure remain public inputs even in the cold receiver.
    for program in [*programs.values(), dependencies['/usr/bin/bwrap'], dependencies['/bin/bash']]:
        dependencies.update(libraries(program))
    source_paths = [C / 'Cargo.lock', C / 'Cargo.toml', C / 'crates/cec-wallet/Cargo.toml',
                    C / 'scripts/wallet-w06-w10-s08.py',
                    C / 'crates/cec-wallet/tests/native_personal_sync.rs',
                    C / 'crates/cec-wallet/tests/support/saved_copy_fixture.rs']
    source_paths += [path for path in (C / 'crates/cec-wallet/src').glob('*.rs')
                     if any(word in path.name for word in ('personal', 'restore_staging', 'protected', 'native_session'))]
    source_paths += list((C / 'crates/cec-wallet/src/wallet_recovery_package').glob('*.rs'))
    selected = {'schema': 'cec-wallet-w06-w10-s08-run-v1', 'selector': SELECTOR,
                'source_head': subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=C).decode().strip(),
                'sources': {str(path.relative_to(C)): sha(path) for path in sorted(set(source_paths))},
                'executables': {role: {'path': str(path), 'sha256': sha(path)} for role, path in programs.items()},
                'financial_actors': 0, 'providers': 0, 'signers': 0,
                'manual_file_transport': True, 'seconds': args.seconds}
    if args.check_only:
        print('S08 executable/helper/isolation preflight PASS; fixture NOT_RUN')
        return
    args.output.mkdir(mode=0o700)
    runtime = args.output / 'runtime'
    runtime.mkdir(mode=0o700)
    frozen = args.output / 'public'
    frozen.mkdir(mode=0o700)
    for role, path in programs.items():
        target = frozen / role
        write(target, path.read_bytes(), 0o500)
        need(sha(target) == selected['executables'][role]['sha256'], 'executable changed during freezing')
    write(args.output / 'selection.json', (json.dumps(selected, sort_keys=True, indent=2) + '\n').encode())
    command = ['/usr/bin/bwrap', '--unshare-all', '--die-with-parent', '--new-session', '--cap-drop', 'ALL',
               '--clearenv', '--tmpfs', '/', '--proc', '/proc', '--dev', '/dev', '--tmpfs', '/tmp',
               '--perms', '0700', '--dir', '/runtime', '--perms', '0700', '--dir', '/state',
               '--dir', '/dev/shm', '--tmpfs', '/dev/shm']
    for target, path in sorted(dependencies.items()):
        command += ['--ro-bind', str(path), target]
    for role in programs:
        command += ['--ro-bind', str(frozen / role), '/runtime/' + role]
    command += ['--bind', str(runtime), '/state']
    for key, value in {'HOME': '/tmp', 'TMPDIR': '/tmp', 'LANG': 'C', 'LC_ALL': 'C',
                       'CEC_S08_ROOT': '/state/fixture', 'CEC_S01_VIEW_CRYPTO': '/runtime/crypto',
                       'CEC_S01_VIEW_SCOPES': '/runtime/scopes', 'CEC_S01_ND1_FIXTURE': '/runtime/nd1'}.items():
        command += ['--setenv', key, value]
    command += ['--remount-ro', '/', '--chdir', '/state', '--', '/runtime/test', SELECTOR,
                '--ignored', '--exact', '--nocapture', '--test-threads=1']
    started = time.monotonic()
    with (args.output / 'fixture.stdout').open('xb') as stdout, (args.output / 'fixture.stderr').open('xb') as stderr:
        os.chmod(stdout.name, 0o600)
        os.chmod(stderr.name, 0o600)
        process = subprocess.Popen(command, env={}, stdin=subprocess.DEVNULL, stdout=stdout,
                                   stderr=stderr, close_fds=True, start_new_session=True)
        try:
            process.wait(timeout=args.seconds)
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGTERM)
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait(timeout=10)
    passed = process.returncode == 0 and b'1 passed; 0 failed; 0 ignored' in (args.output / 'fixture.stdout').read_bytes()
    write(args.output / 'result.json', (json.dumps({'status': 'PASS' if passed else 'FAIL',
          'selector': SELECTOR, 'count': 1, 'cold_children_included': True,
          'exit_code': process.returncode, 'elapsed_seconds': round(time.monotonic()-started, 3),
          'financial_actors': 0, 'providers': 0, 'signers': 0}, sort_keys=True) + '\n').encode())
    need(passed, 'S08 fixture FAIL; private original evidence retained in selected output')
    print('S08 ordinary-library fixture PASS (one parent, included source-denied cold children); zero financial actors')


if __name__ == '__main__':
    main()
