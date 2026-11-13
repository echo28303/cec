#!/usr/bin/env python3
"""Finite staged B04 owner of ONE retained financial-01 fixture.

No builds, automatic duty retries, replacement cases or private-store copies.
The maintained B06 empty-filesystem/loopback launcher primitives are reused.
Every stage has one absolute action cutoff and >=180s for process cleanup.
"""
from __future__ import annotations
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import selectors
import shutil
import signal
import stat
import subprocess
import tempfile
import time

CHECKOUT = Path(__file__).resolve().parents[1]
EXPECTED = Path('/media/echo/WD4TB1/privacy_coin/cec_subagents/nam-dpos-main-integration-source')
ROOT = EXPECTED / '.local/dpos-b04/financial-01'
SCHEMA = 'cec-dpos-b04-artifacts-v1'
SELECTOR = 'protected_setup::dpos_b04_native::selected_financial_stage'
SELF_SPAWN = 'protected_setup::dpos_b04_native::source_denied_service_self_spawn'
CALLER = 'selected_real_clock_financial_phase'
RECOVERED_CALLER = 'recovery::selected_saved_recovery_tail'
STAGES = ('setup', 'entry', 'move', 'exit', 'handover', 'unknown', 'recover', 'payout', 'recipient', 'onward', 'close')
REQUIRED = {'wallet_test', 'normal_caller', 'signed_fixture', 'helper', 'archive',
            'provider', 'coordinator', 'envelope', 'seal', 'contact', 'verifier',
            'current_discovery', 'history', 'engine', 'engine_guard', 'node',
            'view_crypto', 'view_scopes', 'view_reader'}
spec = importlib.util.spec_from_file_location('b04_safe_launcher', CHECKOUT / 'scripts/wallet-w04-w05-s01b.py')
shared = importlib.util.module_from_spec(spec)
spec.loader.exec_module(shared)
need, sha, private_dir, pin, libraries = shared.need, shared.sha, shared.private_dir, shared.pin, shared.libraries


def write_new(path: Path, value):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as output:
        output.write(json.dumps(value, separators=(',', ':')).encode('ascii') + b'\n')
        output.flush()
        os.fsync(output.fileno())
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def checked_json(path: Path, maximum=262144):
    fd = pin(path)
    try:
        info = os.fstat(fd)
        need(info.st_uid == os.getuid() and info.st_mode & 0o077 == 0 and info.st_size <= maximum,
             'bounded owner-only retained input required')
        raw = os.read(fd, maximum + 1)
        need(len(raw) <= maximum, 'retained input bound exceeded')
        return json.loads(raw), hashlib.sha256(raw).hexdigest()
    finally:
        os.close(fd)


def capture(command, held, captures, action_end, cleanup_end):
    process = subprocess.Popen(command, env={}, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, close_fds=True, pass_fds=tuple(held), start_new_session=True)
    mux = selectors.DefaultSelector()
    counts = {'stdout': 0, 'stderr': 0}
    started = time.monotonic_ns()
    try:
        with (captures / 'stdout').open('xb') as out, (captures / 'stderr').open('xb') as err:
            outputs = {'stdout': out, 'stderr': err}
            for name in outputs:
                pipe = getattr(process, name)
                os.set_blocking(pipe.fileno(), False)
                mux.register(pipe, selectors.EVENT_READ, name)
            action_stop_sent = False
            while mux.get_map():
                if time.monotonic_ns() >= action_end and not action_stop_sent:
                    os.killpg(process.pid, signal.SIGTERM)
                    action_stop_sent = True
                if time.monotonic_ns() >= cleanup_end:
                    os.killpg(process.pid, signal.SIGKILL)
                    break
                for key, _ in mux.select(timeout=0.25):
                    chunk = os.read(key.fd, 65536)
                    if not chunk:
                        mux.unregister(key.fileobj)
                        key.fileobj.close()
                        continue
                    counts[key.data] += len(chunk)
                    need(counts[key.data] <= 4 * 1024 * 1024, 'private capture bound exceeded')
                    outputs[key.data].write(chunk)
            code = process.wait(timeout=max(0.001, (cleanup_end-time.monotonic_ns())/1e9))
            for output in outputs.values():
                output.flush()
                os.fsync(output.fileno())
        write_new(captures / 'exit.json', {'exit_code': code, 'elapsed_ns': time.monotonic_ns()-started,
                                         'deadline_overrun': time.monotonic_ns() > cleanup_end})
        return code, (captures / 'stdout').read_bytes()
    finally:
        mux.close()
        if process.poll() is None:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait(timeout=10)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--roles', required=True, type=Path)
    parser.add_argument('--password-file', type=Path)
    parser.add_argument('--stage', choices=STAGES)
    parser.add_argument('--runtime-state', type=Path, help='exact retained runtime; never copy or regenerate it')
    parser.add_argument('--reconcile', type=Path, help='reviewed correction and exact original-state reconciliation after a failed stage')
    parser.add_argument('--seconds', type=int, default=1200)
    parser.add_argument('--check-only', action='store_true', help='pins, libraries, selectors and real self-spawn; no fixture keys/services')
    args = parser.parse_args()
    os.umask(0o077)
    if args.check_only:
        args.seconds = min(args.seconds, 300)
    need(CHECKOUT == EXPECTED, 'exact reviewed checkout required')
    need((args.check_only and args.stage is None) or (not args.check_only and args.stage is not None),
         'select preflight or one explicit durable stage')
    need(180 < args.seconds <= 1200, 'stage <=1200 seconds including >=180 seconds cleanup')
    started = time.monotonic_ns()
    original_started = started
    action_end = started + (args.seconds-180)*1_000_000_000
    cleanup_end = started + args.seconds*1_000_000_000
    selected, roles_digest = checked_json(args.roles)
    need(set(selected) == {'schema', 'roles', 'source_files_sha256'} and selected['schema'] == SCHEMA,
         'exact B04 immutable role selection required')
    need(REQUIRED <= set(selected['roles']), 'complete workers, normal caller and independent recovery helpers required')
    need(isinstance(selected['source_files_sha256'], dict) and selected['source_files_sha256'], 'actual role source provenance required')
    for name, digest in selected['source_files_sha256'].items():
        relative = Path(name)
        need(not relative.is_absolute() and '..' not in relative.parts and sha(CHECKOUT/relative) == digest,
             'selected source provenance changed; freeze an append-only compatible selection')
    files = {'/inputs/b04-roles.json': args.roles}
    for role in selected['roles'].values():
        need(set(role) == {'path', 'sha256_hex'}, 'exact immutable role pin required')
        path = Path(role['path'])
        need(path.name == role['sha256_hex'] and sha(path) == role['sha256_hex'], 'immutable artifact object identity required')
        files[str(path)] = path
        try:
            files.update(libraries(path))
        except subprocess.CalledProcessError as error:
            need(b'not a dynamic executable' in error.stderr or b'not a dynamic executable' in error.stdout,
                 'ELF dependency inventory failed')
    bwrap = Path('/usr/bin/bwrap').resolve(strict=True)
    files['/usr/bin/bwrap'] = bwrap
    files.update(libraries(bwrap))
    # Protected workers pin their own ELF dependency closure at construction.
    # Match the existing B06 launcher rather than relying on host-only discovery.
    ldd, bash = Path('/usr/bin/ldd').resolve(strict=True), Path('/bin/bash').resolve(strict=True)
    need(ldd.read_bytes().startswith(b'#!/bin/bash\n'), 'reviewed ldd interpreter required')
    files['/usr/bin/ldd'], files['/bin/bash'] = ldd, bash
    files.update(libraries(bash))
    temporary = args.check_only
    original_marker = ROOT.parent / 'financial-01-controller.json'
    previous = []
    invocation = 'preflight'
    if temporary:
        need(args.runtime_state is None and args.reconcile is None and args.password_file is None,
             'check-only accepts no fixture state or credentials')
        runtime = Path(tempfile.mkdtemp(prefix='cec-b04-preflight-', dir='/dev/shm'))
    else:
        need(args.password_file is not None, 'retained private password file required')
        password_fd = pin(args.password_file)
        try:
            m = os.fstat(password_fd)
            need(m.st_uid == os.getuid() and stat.S_IMODE(m.st_mode) == 0o600 and m.st_size == 32,
                 'exact private 32-byte retained password file required')
        finally:
            os.close(password_fd)
        files['/inputs/b04-password'] = args.password_file
        if not ROOT.parent.exists():
            ROOT.parent.mkdir(mode=0o700)
        private_dir(ROOT.parent)
        if original_marker.exists():
            original, original_digest = checked_json(original_marker)
            original_started = original['started_monotonic_ns']
            need(type(original_started) is int and 0 < original_started <= started,
                 'original case monotonic origin must remain valid')
            runtime = args.runtime_state
            need(runtime is not None and original['root'] == str(ROOT) and original['runtime'] == str(runtime),
                 'exact original retained runtime required')
            private_dir(runtime)
            identity = runtime.stat()
            need((identity.st_dev, identity.st_ino) == (original['runtime_dev'], original['runtime_ino']),
                 'original runtime identity changed')
            attempts = runtime / 'controller-captures'
            previous = sorted(attempts.iterdir())
            need(previous, 'original controller history must remain available')
            last = previous[-1]
            last_selection, last_digest = checked_json(last/'selection.json')
            last_exit, exit_digest = checked_json(last/'exit.json')
            if last_exit['exit_code'] != 0:
                need(args.reconcile is not None and args.stage == last_selection['stage'],
                     'failed original stage requires exact original-state reconciliation and correction, no blind retry')
                correction, correction_digest = checked_json(args.reconcile)
                need(correction.get('schema') == 'cec-dpos-b04-original-reconciliation-v1'
                     and correction.get('runtime') == str(runtime)
                     and correction.get('previous_selection_sha256') == last_digest
                     and correction.get('previous_exit_sha256') == exit_digest
                     and isinstance(correction.get('correction'), str) and correction['correction'].strip()
                     and correction.get('no_new_original') is True,
                     'exact same-original correction record required')
            else:
                need(args.reconcile is None, 'successful durable boundary needs no failure continuation')
                index = STAGES.index(last_selection['stage'])
                need(index+1 < len(STAGES) and args.stage == STAGES[index+1], 'next original durable stage only')
        else:
            need(args.stage == 'setup' and args.runtime_state is None and args.reconcile is None,
                 'one fresh setup only; no replacement fixture')
            runtime = Path(tempfile.mkdtemp(prefix='cec-b04-financial-', dir='/dev/shm'))
            identity = runtime.stat()
            write_new(original_marker, {'schema': 'cec-dpos-b04-controller-v1', 'root': str(ROOT),
                'runtime': str(runtime), 'runtime_dev': identity.st_dev, 'runtime_ino': identity.st_ino,
                'original_roles_sha256': roles_digest, 'started_monotonic_ns': started})
        invocation = f'{len(previous):04}'
        attempts = runtime/'controller-captures'
        if not attempts.exists():
            attempts.mkdir(mode=0o700)
        captures = attempts/invocation
        captures.mkdir(mode=0o700)
        write_new(captures/'selection.json', {'schema': 'cec-dpos-b04-stage-v1', 'stage': args.stage,
            'invocation': invocation, 'roles_sha256': roles_digest,
            'original_started_monotonic_ns': original_started,
            'started_monotonic_ns': started, 'action_deadline_ns': action_end,
            'cleanup_deadline_ns': cleanup_end, 'same_original': True,
            'reconciliation_sha256': sha(args.reconcile) if args.reconcile else None})
    private_dir(runtime)
    identity = runtime.stat()
    need(identity.st_dev == Path('/dev/shm').stat().st_dev, 'retained private runtime must remain tmpfs')
    held = []
    try:
        rows = []
        for destination, source in sorted(files.items()):
            fd = pin(source); held.append(fd); rows.append((destination, fd))
        command = [str(bwrap), '--unshare-all', '--die-with-parent', '--new-session', '--cap-drop', 'ALL',
                   '--clearenv', '--tmpfs', '/', '--proc', '/proc', '--dev', '/dev', '--tmpfs', '/tmp']
        directories = {str(parent) for destination, _ in rows for parent in Path(destination).parents if str(parent) != '/'}
        directories.update(str(parent) for parent in ROOT.parents if str(parent) != '/')
        directories.add(str(ROOT))
        for directory in sorted(directories, key=lambda value: (value.count('/'), value)):
            if directory not in ('/proc', '/dev', '/tmp'):
                command += ['--perms', '0700', '--dir', directory]
        for destination, fd in rows:
            command += ['--ro-bind-fd', str(fd), destination]
        command += ['--bind', str(runtime), str(ROOT), '--chdir', str(ROOT),
                    '--setenv', 'HOME', str(ROOT), '--setenv', 'TMPDIR', '/tmp',
                    '--setenv', 'LANG', 'C', '--setenv', 'LC_ALL', 'C',
                    '--setenv', 'RUST_TEST_THREADS', '1', '--setenv', 'RAYON_NUM_THREADS', '4',
                    '--setenv', 'CEC_B04_ISOLATED', '1', '--setenv', 'CEC_S01B_ROLES', '/inputs/b04-roles.json',
                    '--setenv', 'CEC_B04_STAGE', args.stage or 'preflight',
                    '--setenv', 'CEC_B04_INVOCATION', invocation,
                    '--setenv', 'CEC_B04_ORIGINAL_STARTED_MONOTONIC_NS', str(original_started),
                    '--setenv', 'CEC_B04_ACTION_DEADLINE_NS', str(action_end),
                    '--setenv', 'CEC_B04_CLEANUP_DEADLINE_NS', str(cleanup_end)]
        if args.check_only:
            for role, selector in [('wallet_test', SELECTOR), ('normal_caller', CALLER),
                                   ('normal_caller', RECOVERED_CALLER)]:
                result = subprocess.run(command+['--', selected['roles'][role]['path'], '--list'],
                    env={}, stdin=subprocess.DEVNULL, capture_output=True, pass_fds=tuple(held),
                    timeout=min(30, max(.001, (action_end-time.monotonic_ns())/1e9)), check=True)
                need(len(result.stdout)+len(result.stderr) <= 4*1024*1024
                     and result.stdout.splitlines().count((selector+': test').encode()) == 1,
                     'exact nonzero B04 selector required in source-denied namespace')
            result = subprocess.run(command+['--', selected['roles']['wallet_test']['path'], '--exact', SELF_SPAWN,
                '--ignored', '--nocapture', '--test-threads=1'], env={}, stdin=subprocess.DEVNULL,
                capture_output=True, pass_fds=tuple(held), timeout=8, check=True)
            need(b'1 passed; 0 failed; 0 ignored' in result.stdout and b'B04_SERVICE_SELF_SPAWN_PASS' in result.stdout,
                 'source-denied self-spawn refused')
            print('PASS B04 preflight: immutable roles, ELF libraries, all three exact selectors, real source-denied self-spawn; zero fixture keys/services')
        else:
            code, output = capture(command+['--', selected['roles']['wallet_test']['path'], '--exact', SELECTOR,
                '--ignored', '--nocapture', '--test-threads=1'], held, captures, action_end, cleanup_end)
            need(code == 0 and b'1 passed; 0 failed; 0 ignored' in output
                 and f'B04_STAGE_PASS stage={args.stage}'.encode() in output,
                 f'B04 stage failed; preserve exact original runtime and private captures at {runtime}')
            print(f'PASS B04 stage={args.stage}; original runtime={runtime}; public native consensus NOT_RUN')
    finally:
        for fd in held:
            os.close(fd)
        if temporary:
            current = runtime.stat()
            need((current.st_dev, current.st_ino) == (identity.st_dev, identity.st_ino), 'owned preflight scratch identity changed')
            shutil.rmtree(runtime)


if __name__ == '__main__':
    main()
