#!/usr/bin/env python3
"""S06 setup, export, isolated composition and password backup readback.

Reuses S01B's reviewed empty-filesystem isolation, pinned workers, bounded
captures and process ownership. Never resumes or modifies a retained attempt.
The native source only sets up and exports; no owner actor, payment, FENCE or
restore. Private service authority remains in owned tmpfs. Composition and
backup openings use separate, empty namespaces with explicit mount allowlists.
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import os
from pathlib import Path
import selectors
import signal
import stat
import subprocess
import tempfile
import time


HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('cec_s01b_fixture', HERE/'wallet-w04-w05-s01b.py')
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)


def capture(command, held, deadline):
    """Only a bounded fixed success marker can leave private diagnostics."""
    with subprocess.Popen(command, env={}, stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          pass_fds=tuple(held), start_new_session=True) as process:
        output = bytearray()
        try:
            with selectors.DefaultSelector() as polling:
                polling.register(process.stdout, selectors.EVENT_READ)
                while True:
                    left = deadline - time.monotonic()
                    base.need(left > 0, 'S06 isolated child deadline expired')
                    if not polling.select(min(left, 1)):
                        continue
                    raw = os.read(process.stdout.fileno(), 65536)
                    if not raw:
                        break
                    output.extend(raw)
                    base.need(len(output) <= 1024*1024, 'S06 private diagnostic limit')
            return process.wait(timeout=max(0.01, deadline-time.monotonic())), output
        except BaseException:
            if process.poll() is None:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait(timeout=30)
            raise


def child(roles, storage, runtime, output, name, backup_open, deadline):
    selected = 'isolated_backup_open' if backup_open else 'isolated_compose'
    selector = f'wallet_w04_w05_s06_native::{selected}'
    retained = storage/'retained'
    logical = base.ROOT/'retained'
    other = 'c' if name == 'b' else 'b'
    denied = [retained/'v', logical/'v', base.ROOT/'native', base.ROOT/'p',
              base.ROOT/'w', retained/other, logical/other,
              base.C/'crates/cec-wallet/src/lib.rs', runtime,
              base.ROOT/'s06-credentials']
    if backup_open:
        denied += [retained/name, logical/name]
    env = {'CEC_S06_ISOLATED':'1', 'CEC_S06_DESTINATION':name,
           'CEC_S06_HOST_PID':str(os.getpid()),
           'CEC_S06_HOST_NET_NS':str(os.stat('/proc/self/ns/net').st_ino),
           'CEC_S06_DENIED':json.dumps([str(p) for p in denied]),
           'HOME':'/scratch', 'TMPDIR':'/tmp', 'LANG':'C', 'LC_ALL':'C',
           'RUST_TEST_THREADS':'1', 'RAYON_NUM_THREADS':'1'}
    launcher = Path('/usr/bin/bwrap').resolve(strict=True)
    ldd = Path('/usr/bin/ldd').resolve(strict=True)
    bash = Path('/bin/bash').resolve(strict=True)
    base.need(ldd.read_bytes().startswith(b'#!/bin/bash\n'), 'reviewed dependency inventory interpreter required')
    for program in (launcher, ldd, bash):
        info = program.stat()
        base.need(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_mode & 0o022 == 0,
                  'trusted root-owned checker runtime required')
    held = []
    files = {}
    try:
        def file(source, destination, private=False):
            base.need(destination not in files, 'unique isolated destination required')
            fd = base.pin(source)
            held.append(fd)
            if private:
                info = os.fstat(fd)
                base.private_dir(source.parent)
                base.need(info.st_uid == os.getuid() and info.st_nlink == 1
                          and stat.S_IMODE(info.st_mode) == 0o600,
                          'single-link private saved file required')
            files[destination] = fd

        libraries = {}
        for role, destination, variable in (
            ('wallet_test', '/check', None),
            ('archive', '/check-helper', 'CEC_S06_ARCHIVE_SHA256'),
            ('view_crypto', '/view-crypto', 'CEC_S06_VIEW_CRYPTO_SHA256'),
            ('view_scopes', '/view-scopes', 'CEC_S06_VIEW_SCOPES_SHA256'),
        ):
            row = roles[role]
            source = Path(row['path'])
            digest = row['sha256_hex']
            base.need(source.name == digest and base.sha(source) == digest,
                      'independent immutable child role mismatch')
            file(source, destination)
            libraries |= base.libraries(source)
            if variable:
                env[variable] = digest
        for source, destination in ((launcher, '/usr/bin/bwrap'), (ldd, '/usr/bin/ldd'), (bash, '/bin/bash')):
            file(source, destination)
        libraries |= base.libraries(launcher) | base.libraries(bash)
        for destination, source in sorted(libraries.items()):
            file(source, destination)
        credentials = runtime/'s06-credentials'
        file(credentials/(name+'-backup'), '/inputs/password', True)
        if backup_open:
            for leaf, destination in (('full.cecrp','package'), ('plan','plan'), ('intended','intended'),
                                      ('approval','approval'), ('receipt','receipt')):
                file(output/leaf, '/inputs/'+destination, True)
        else:
            file(credentials/(name+'-local'), '/inputs/local-password', True)
            file(retained/'carriers'/name, '/inputs/selected', True)
            file(retained/'trust'/name, '/inputs/trust', True)
            if name == 'b':
                file(retained/'carriers/b-repeat', '/inputs/selected-repeat', True)
                file(retained/'trust/b-repeat', '/inputs/trust-repeat', True)
        command = [str(launcher), '--unshare-all', '--die-with-parent', '--new-session',
                   '--cap-drop', 'ALL', '--clearenv', '--tmpfs', '/', '--proc', '/proc',
                   '--dev', '/dev', '--size', str(128*1024*1024), '--tmpfs', '/tmp',
                   '--size', str(128*1024*1024), '--tmpfs', '/scratch', '--chmod', '0700', '/scratch']
        dirs = {str(p) for destination in files for p in Path(destination).parents if str(p) != '/'}
        if not backup_open:
            dirs |= {str(p) for p in (logical/name).parents if str(p) != '/'} | {str(logical/name), '/output'}
        for directory in sorted(dirs, key=lambda p:(p.count('/'),p)):
            command += ['--perms', '0700', '--dir', directory]
        for destination, fd in files.items():
            command += ['--ro-bind-fd', str(fd), destination]
        if not backup_open:
            for source, destination in ((retained/name, str(logical/name)), (output, '/output')):
                base.private_dir(source)
                fd = os.open(source, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
                held.append(fd)
                command += ['--bind-fd', str(fd), destination]
        for key, value in env.items():
            command += ['--setenv', key, value]
        # Keep private procfs writable for nested bwrap's user namespace maps.
        command += ['--chmod', '0700', '/', '--remount-ro', '/', '--chdir', '/scratch', '--',
                    '/check', '--exact', selector, '--ignored', '--nocapture', '--test-threads=1']
        code, log = capture(command, held, deadline)
        marker = (f'S06_BACKUP_OPEN_PASS destination={name} inactive=true local_keys_denied=true derived_uncovered=1 imported=1 later_accounts=Unknown'
                  if backup_open else f'S06_COMPOSE_PASS destination={name} inactive=true duplicate=true source_denied=true backup_saved=true')
        harness = f'test {selector} ... '.encode()
        lines = [line.removeprefix(harness) for line in log.splitlines()]
        if code != 0 or lines.count(marker.encode()) != 1 or b'1 passed; 0 failed; 0 ignored' not in log:
            scratch = Path(tempfile.mkdtemp(prefix='cec-s06-check-', dir='/dev/shm'))
            base.private_dir(scratch)
            (scratch/'child.log').write_bytes(log)
            raise RuntimeError(f'S06 isolated {selected} failed; private diagnostic retained at {scratch}')
        print(marker, flush=True)
    finally:
        for fd in held:
            os.close(fd)


def compose(args):
    backing = base.C/'.local/s06-build'
    base.private_dir(backing)
    base.private_dir(args.storage)
    base.need(args.storage != backing and args.storage.is_relative_to(backing),
              'existing S06-only backing required')
    base.need((args.storage/'retained/s06-fixture-result.json').is_file(),
              'completed exact source stage required')
    base.need(args.roles.resolve(strict=True) == args.roles and args.roles.stat().st_size <= 262144,
              'canonical bounded role selection required')
    role_record = args.storage/'s06-source-selection.json'
    base.need(role_record.stat().st_size <= 4096, 'bounded source role receipt required')
    source = json.loads(role_record.read_bytes())
    base.need(source['roles_sha256'] == base.sha(args.roles), 'composition must use the source stage role selection')
    runtime = Path(source['runtime'])
    base.need(runtime.parent == Path('/dev/shm') and runtime.name.startswith('cec-s01b-runtime-'),
              'exact private source runtime required')
    base.private_dir(runtime)
    info = runtime.stat()
    base.need([info.st_dev, info.st_ino] == source['runtime_identity']
              and info.st_dev == Path('/dev/shm').stat().st_dev,
              'source runtime identity changed')
    selection = json.loads(args.roles.read_bytes())
    roles = selection['roles']
    base.need(selection['schema'] == 'cec-wallet-w04-w05-s01b-artifacts-v1' and set(roles) == base.ROLES,
              'exact fixture role selection required')
    output = args.storage/'composition'
    base.private_dir(output, create=True)
    deadline = time.monotonic() + args.seconds
    for name in ('b', 'c'):
        destination = output/name
        base.private_dir(destination, create=True)
        child(roles, args.storage, runtime, destination, name, False, deadline)
        child(roles, args.storage, runtime, destination, name, True, deadline)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--roles', required=True, type=Path)
    parser.add_argument('--storage', required=True, type=Path,
                        help='private backing below .local/s06-build; absent for fresh setup')
    parser.add_argument('--seconds', type=int)
    parser.add_argument('--compose', action='store_true', help='compose and open backups from the exact completed fresh setup')
    args = parser.parse_args()
    os.umask(0o077)
    if args.seconds is None:
        args.seconds = 900 if args.compose else 3600
    base.need(60 <= args.seconds <= 3600, 'S06 fixture deadline is at most 3600 seconds')
    if args.compose:
        compose(args)
        return
    # The historical flags cannot enter this finite new scenario.
    args.worker_probe = False
    args.runtime_state = None
    args.retain_runtime = True
    for name in ('resume_pre_enrollment', 'resume_enrolled_before_protection',
                 'resume_protection', 'resume_owner_before_first_delivery',
                 'resume_owner_unknown_before_start', 'resume_after_pause_reopen',
                 'resume_import_before_fence', 'resume_fenced_restoration',
                 'resume_completed_restoration'):
        setattr(args, name, False)
    base.run(args, scenario='s06')


if __name__ == '__main__':
    main()
