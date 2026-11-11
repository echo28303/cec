#!/usr/bin/env python3
"""Run the finite fresh S01B native fixture inside an empty filesystem.

Ordinary host storage receives encrypted accounts and an explicit public
bootstrap file set. Services, credentials, recovered plaintext and diagnostics
scratch live in tmpfs.
This controller neither builds artifacts nor admits retained campaign runtimes.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import selectors
import shutil
import tempfile
import time
import signal
import stat
import subprocess
import sys

C = Path(__file__).resolve().parents[1]
EXPECTED_C = Path('/media/echo/WD4TB1/privacy_coin/cec_subagents/wallet-w04-w05/cec')
ROOT = EXPECTED_C / '.local/w04-w05-s01b-native'
SELECTOR = 'wallet_w04_w05_s01b_native::representative_protected_owner_recovery'
REPRESENTATIVE_SELECTOR = SELECTOR
WORKER_PROBE_SELECTOR = ('wallet_store::pndr_recovery::protected_worker_tests::'
                         'real_protected_original_worker_roundtrip_and_refusals')
ROLES = {'wallet_test', 'signed_fixture', 'helper', 'archive', 'provider', 'coordinator',
         'envelope', 'seal', 'contact', 'verifier', 'current_discovery', 'history', 'engine', 'engine_guard', 'view_crypto', 'view_scopes', 'view_reader'}


def need(ok, message):
    if not ok:
        raise ValueError(message)


def sha(path):
    digest = hashlib.sha256()
    with Path(path).open('rb') as source:
        while raw := source.read(1024 * 1024):
            digest.update(raw)
    return digest.hexdigest()


def private_dir(path, create=False):
    if create:
        path.mkdir(mode=0o700)
    info = path.lstat()
    need(path.resolve(strict=True) == path and stat.S_ISDIR(info.st_mode)
         and info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o700,
         'canonical owner-only directory required')


def pin(path):
    need(path.is_absolute() and path.resolve(strict=True) == path, 'canonical file required')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    info = os.fstat(fd)
    need(stat.S_ISREG(info.st_mode), 'individual regular file required')
    return fd


def libraries(path):
    result = subprocess.run(['/usr/bin/ldd', str(path)], check=True, timeout=30,
                            env={'LANG': 'C', 'LC_ALL': 'C'}, capture_output=True)
    need(len(result.stdout) < 65536, 'runtime library inventory bound')
    found = {}
    for line in result.stdout.decode().splitlines():
        if 'linux-vdso' in line:
            continue
        item = re.search(r'(?:=>\s+)?(/[^\s]+)\s+\(', line)
        need(item is not None and 'not found' not in line, 'unresolved runtime library')
        destination = item.group(1)
        source = Path(destination).resolve(strict=True)
        info = source.stat()
        need(str(source).startswith('/usr/lib/') and info.st_uid == 0
             and info.st_mode & 0o022 == 0, 'trusted runtime library required')
        found[destination] = source
    return found


def run(args, *, scenario=None):
    # S06 reuses this exact isolation/process owner for a fresh setup-only
    # fixture. This is an internal finite selector, never an arbitrary command.
    need(scenario in (None, 's06'), 'unsupported fixture scenario')
    s06 = scenario == 's06'
    selected_selector = ('wallet_w04_w05_s06_native::fresh_composition_source'
                         if s06 else SELECTOR)
    if s06:
        need(not args.worker_probe and args.storage is not None
             and args.runtime_state is None and args.retain_runtime,
             'S06 requires fresh explicit backing and retained private runtime')
        need(not any((args.resume_pre_enrollment, args.resume_enrolled_before_protection,
                      args.resume_protection, args.resume_owner_before_first_delivery,
                      args.resume_owner_unknown_before_start, args.resume_after_pause_reopen,
                      args.resume_import_before_fence, args.resume_fenced_restoration,
                      args.resume_completed_restoration)), 'S06 admits no historical continuation')
    need(C == EXPECTED_C and args.roles.resolve(strict=True) == args.roles,
         'exact reviewed checkout and selected roles required')
    need(not args.worker_probe or args.storage is None, 'worker probe mounts no host backing storage')
    need(sum([args.resume_pre_enrollment, args.resume_enrolled_before_protection, args.resume_protection, args.resume_owner_before_first_delivery, args.resume_owner_unknown_before_start, args.resume_after_pause_reopen, args.resume_import_before_fence, args.resume_fenced_restoration, args.resume_completed_restoration]) <= 1,
         'select exactly one explicit continuation boundary')
    continuation = args.resume_pre_enrollment or args.resume_enrolled_before_protection
    representative_resume = args.resume_protection or args.resume_owner_before_first_delivery or args.resume_owner_unknown_before_start or args.resume_after_pause_reopen or args.resume_import_before_fence or args.resume_fenced_restoration or args.resume_completed_restoration
    need(not representative_resume or (args.runtime_state is not None and args.storage is not None),
         'protection resume requires the original retained runtime and storage')
    runtime_state = args.runtime_state
    need(runtime_state is None or (not continuation and not args.worker_probe and args.storage is not None),
         'retained runtime diagnosis requires explicit existing storage and no resume/probe mode')
    existing_storage = continuation or runtime_state is not None
    if runtime_state is not None:
        need((SELECTOR == REPRESENTATIVE_SELECTOR) if representative_resume else (SELECTOR != REPRESENTATIVE_SELECTOR),
             'protection resume requires representative selector; retained diagnosis requires component selector')
        need(runtime_state.parent == Path('/dev/shm')
             and re.fullmatch(r'cec-s01b-runtime-[A-Za-z0-9_-]+', runtime_state.name),
             'exact private tmpfs runtime namespace required')
        private_dir(runtime_state)
        need(runtime_state.stat().st_dev == Path('/dev/shm').stat().st_dev,
             'retained runtime filesystem changed')
    need(not continuation or (not args.worker_probe and args.storage is not None),
         'continuation requires explicit existing storage and no worker probe')
    storage = None if args.worker_probe else ROOT if args.storage is None else args.storage
    if args.storage is not None:
        base = EXPECTED_C / ('.local/s06-build' if s06 else '.local/s01b-build')
        private_dir(base)
        need(storage.is_absolute() and '..' not in storage.parts
             and storage != base and storage.is_relative_to(base)
             and storage.parent.resolve(strict=True) == storage.parent,
             'fresh canonical backing storage below .local/s01b-build required')
        private_dir(storage.parent)
    if storage is not None:
        if existing_storage:
            private_dir(storage)
            need({entry.name for entry in storage.iterdir()} == {'retained', 'restored', 'public'},
                 'exact retained S01B backing layout required')
            for leaf in ('retained', 'restored', 'public'):
                private_dir(storage / leaf)
            if not (args.resume_import_before_fence or args.resume_fenced_restoration or args.resume_completed_restoration):
                need(not any((storage / 'restored').iterdir()), 'no prior restore permitted')
        else:
            need(not os.path.lexists(storage), 'one fresh absent S01B backing directory required')
    sockets = [ROOT / 'o', ROOT / 'o.control', ROOT / 'p/c.sock']
    sockets += [ROOT / 'p' / peer / 'm.sock' for peer in ('sa', 'sb', 'ra', 'rb')]
    need(max(len(os.fsencode(path)) for path in sockets) <= 107, 'bounded Unix socket namespace required')
    raw = args.roles.read_bytes()
    need(len(raw) <= 262144, 'bounded role selection required')
    roles_digest = hashlib.sha256(raw).hexdigest() if s06 else None
    selected = json.loads(raw)
    need(set(selected) == {'schema', 'roles', 'source_files_sha256'}
         and selected['schema'] == 'cec-wallet-w04-w05-s01b-artifacts-v1'
         and set(selected['roles']) == ROLES, 'complete current S01B artifact selection required')
    sources = selected['source_files_sha256']
    required_sources = {'crates/cec-core/src/pndr_s28_grant.rs',
                        'experiments/pndr-mailbox/src/laboratory.rs',
                        'experiments/pndr-private/src/bin/s17-archive-owner.rs',
                        'crates/cec-wallet/src/wallet_w04_w05_s01b_native.rs',
                        'scripts/wallet-w04-w05-s01b.py',
                        'experiments/pndr-mailbox/src/bin/s17_coordinator/mod.rs',
                        'experiments/pndr-mailbox/src/bin/s17_coordinator/current_local.rs',
                        'experiments/pndr-mailbox/src/bin/s17_coordinator/s26.rs',
                        'experiments/pndr-mailbox/src/bin/s17_coordinator/w03_staged.rs',
                        'experiments/pndr-mailbox/src/bin/s17_coordinator/wallet_s01b.rs'}
    if s06:
        required_sources |= {'crates/cec-wallet/src/wallet_w04_w05_s06_native.rs',
                             'scripts/wallet-w04-w05-s06.py'}
    need(type(sources) is dict and required_sources <= set(sources),
         'actual source-including worker provenance required')
    for name, digest in sources.items():
        relative = Path(name)
        need(not relative.is_absolute() and '..' not in relative.parts
             and sha(C / relative) == digest, 'selected source provenance changed')
    files = {}
    executing = {'wallet_test', 'archive'} if args.worker_probe else ROLES
    for name, row in selected['roles'].items():
        if name not in executing:
            continue
        need(set(row) == {'path', 'sha256_hex'}, 'exact immutable role pin required')
        path = Path(row['path'])
        need(sha(path) == row['sha256_hex'] and path.name == row['sha256_hex'],
             'select immutable artifact-store objects before enrollment')
        files[str(path)] = path
    if existing_storage:
        # Compare public original pins before exposing the encrypted allocation.
        # A changed verifier/worker requires a different authorized scenario;
        # this continuation never repairs a permit by repinning it.
        permit_path = storage / 'public/pndr-local-authorization.json'
        need(permit_path.resolve(strict=True) == permit_path and permit_path.stat().st_size <= 262144,
             'bounded original public permit required')
        permit = json.loads(permit_path.read_bytes())
        if runtime_state is not None:
            runtime_permit = runtime_state / 'native/pndr-local-authorization.json'
            need(runtime_permit.resolve(strict=True) == runtime_permit
                 and runtime_permit.stat().st_size <= 262144
                 and runtime_permit.read_bytes() == permit_path.read_bytes(),
                 'retained runtime must match the original ordinary-storage public permit')
        need(permit['schema_version'] == 'cec-wallet-w04-w05-s01b-local-network-authorization-v1',
             'original S01B permit required')
        for name, worker in permit['pndr_binding']['workers'].items():
            role = selected['roles'][name]
            need(worker['path'] == role['path'] and worker['sha256_hex'] == role['sha256_hex'],
                 'original immutable worker pins must remain unchanged')
        for role, field in (('helper', 'observer_sha256_hex'), ('engine', 'engine_sha256_hex'),
                            ('engine_guard', 'guard_sha256_hex')):
            need(permit['native_artifacts'][field] == selected['roles'][role]['sha256_hex'],
                 'original native pins must remain unchanged')
    bwrap = Path('/usr/bin/bwrap')
    info = bwrap.stat()
    need(info.st_uid == 0 and info.st_mode & 0o022 == 0, 'trusted bwrap required')
    files[str(bwrap)] = bwrap
    # The verifier inventories its pinned ELF dependencies inside the empty FS.
    # This host's reviewed ldd is a bash script using only shell builtins and
    # the dynamic loader; neither a shell tree nor a broad /usr mount is needed.
    ldd = Path('/usr/bin/ldd').resolve(strict=True)
    bash = Path('/bin/bash').resolve(strict=True)
    for path in (ldd, bash):
        info = path.stat()
        need(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_mode & 0o022 == 0,
             'trusted dependency-inventory tools required')
    need(ldd.read_bytes().startswith(b'#!/bin/bash\n'), 'reviewed ldd interpreter required')
    files['/usr/bin/ldd'] = ldd
    files['/bin/bash'] = bash
    runtime = {}
    for path in files.values():
        if path != ldd:
            runtime.update(libraries(path))
    files.update(runtime)
    if not args.worker_probe:
        files['/inputs/s01b-roles.json'] = args.roles
    held = []
    private_runtime = None
    created_runtime = runtime_state is None
    try:
        rows = []
        for destination, source in sorted(files.items()):
            fd = pin(source)
            held.append(fd)
            rows.append((destination, fd))
        if storage is not None and not existing_storage:
            private_dir(storage, create=True)
            for leaf in ('retained', 'restored', 'public'):
                private_dir(storage / leaf, create=True)
        # Preserve this attempt's private service authority for stopped failure
        # diagnosis. The host backing is exclusive owner-only tmpfs, never disk.
        private_runtime = runtime_state if runtime_state is not None else Path(
            tempfile.mkdtemp(prefix='cec-s01b-runtime-', dir='/dev/shm'))
        private_dir(private_runtime)
        mounts = Path('/proc/self/mountinfo').read_text().splitlines()
        need(any(line.split()[4] == '/dev/shm' and line.split(' - ', 1)[1].split()[0] == 'tmpfs'
                 for line in mounts), 'private runtime tmpfs required')
        runtime_info = private_runtime.stat()
        need(runtime_info.st_dev == Path('/dev/shm').stat().st_dev, 'runtime filesystem changed')
        runtime_identity = (runtime_info.st_dev, runtime_info.st_ino)
        # Only encrypted account allocations and the explicit public retention
        # output enter ordinary storage; no service/private fixture tree does.
        command = [str(bwrap), '--unshare-all', '--die-with-parent', '--new-session',
                   '--cap-drop', 'ALL', '--clearenv', '--tmpfs', '/',
                   '--proc', '/proc', '--dev', '/dev', '--tmpfs', '/tmp']
        directories = {str(parent) for destination, _ in rows
                       for parent in Path(destination).parents if str(parent) != '/'}
        directories.update(str(parent) for parent in ROOT.parents if str(parent) != '/')
        directories.add(str(ROOT))
        for directory in sorted(directories, key=lambda value: (value.count('/'), value)):
            if directory not in ('/proc', '/dev', '/tmp'):
                command += ['--perms', '0700', '--dir', directory]
        for destination, fd in rows:
            command += ['--ro-bind-fd', str(fd), destination]
        # Nested encrypted/public host mounts below ROOT retain their existing
        # custody rules. Everything else at the fixed logical root stays in RAM.
        command += ['--bind', str(private_runtime), str(ROOT)]
        if storage is not None:
            command += ['--bind', str(storage / 'retained'), str(ROOT / 'retained'),
                        '--bind', str(storage / 'restored'), str(ROOT / 'restored'),
                        '--ro-bind' if existing_storage else '--bind',
                        str(storage / 'public'), str(ROOT / 'public-retained')]
        # This private outer procfs stays writable so nested bwrap can write
        # its own UID/GID maps; child sandboxes retain their source-denial mounts.
        command += ['--chdir', str(ROOT),
                    '--setenv', 'HOME', str(ROOT), '--setenv', 'TMPDIR', '/tmp',
                    '--setenv', 'LANG', 'C', '--setenv', 'LC_ALL', 'C',
                    '--setenv', 'RUST_TEST_THREADS', '1', '--setenv', 'RAYON_NUM_THREADS', '4',
                    '--setenv', 'CEC_S01B_ISOLATED', '1']
        if args.worker_probe:
            command += ['--setenv', 'CEC_S01B_ARCHIVE_WORKER', selected['roles']['archive']['path'],
                        '--setenv', 'CEC_S01B_ARCHIVE_WORKER_SHA256', selected['roles']['archive']['sha256_hex'],
                        '--setenv', 'CEC_S01B_ARCHIVE_WORKER_ROOT', str(ROOT)]
        else:
            command += ['--setenv', 'CEC_S01B_ROLES', '/inputs/s01b-roles.json']
            if args.resume_pre_enrollment:
                command += ['--setenv', 'CEC_S01B_RESUME_PRE_ENROLLMENT', '1']
            if args.resume_enrolled_before_protection:
                command += ['--setenv', 'CEC_S01B_RESUME_ENROLLED_BEFORE_PROTECTION', '1']
            if args.resume_protection:
                command += ['--setenv', 'CEC_S01B_RESUME_PROTECTION', '1']
            if args.resume_owner_before_first_delivery:
                command += ['--setenv', 'CEC_S01B_RESUME_OWNER_BEFORE_FIRST_DELIVERY', '1']
            if args.resume_owner_unknown_before_start:
                command += ['--setenv', 'CEC_S01B_RESUME_OWNER_UNKNOWN_BEFORE_START', '1']
            if args.resume_after_pause_reopen:
                command += ['--setenv', 'CEC_S01B_RESUME_AFTER_PAUSE_REOPEN', '1']
            if args.resume_import_before_fence:
                command += ['--setenv', 'CEC_S01B_RESUME_IMPORT_BEFORE_FENCE', '1']
            if args.resume_fenced_restoration:
                command += ['--setenv', 'CEC_S01B_RESUME_FENCED_RESTORATION', '1']
            if args.resume_completed_restoration:
                command += ['--setenv', 'CEC_S01B_RESUME_COMPLETED_RESTORATION', '1']
        selector_name = WORKER_PROBE_SELECTOR if args.worker_probe else selected_selector
        command += ['--', selected['roles']['wallet_test']['path'], '--exact', selector_name,
                    '--ignored', '--nocapture', '--test-threads=1']
        captures = Path(tempfile.mkdtemp(prefix='cec-s01b-captures-', dir='/dev/shm'))
        private_dir(captures)
        # A new direct child of this canonical tmpfs cannot cross a mount or
        # reuse an old capture. Raw panic/diagnostic bytes never touch host disk.
        mounts = Path('/proc/self/mountinfo').read_text().splitlines()
        need(any(line.split()[4] == '/dev/shm' and line.split(' - ', 1)[1].split()[0] == 'tmpfs'
                 for line in mounts), 'private capture tmpfs required')
        need(captures.stat().st_dev == Path('/dev/shm').stat().st_dev, 'capture filesystem changed')
        process = subprocess.Popen(command, env={}, stdin=subprocess.DEVNULL,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, close_fds=True,
                                   pass_fds=tuple(held), start_new_session=True)
        selector = selectors.DefaultSelector()
        streams = {}
        outputs = {}
        counts = {'stdout': 0, 'stderr': 0}
        limit = 4 * 1024 * 1024
        deadline = time.monotonic() + args.seconds
        failure = None
        try:
            for name in ('stdout', 'stderr'):
                pipe = getattr(process, name)
                os.set_blocking(pipe.fileno(), False)
                selector.register(pipe, selectors.EVENT_READ, name)
                streams[name] = pipe
                outputs[name] = (captures / name).open('xb', buffering=0)
            while selector.get_map():
                if time.monotonic() >= deadline:
                    failure = 'fixture deadline expired'
                    break
                for key, _ in selector.select(timeout=min(1.0, max(0.001, deadline-time.monotonic()))):
                    raw = os.read(key.fd, 65536)
                    if not raw:
                        selector.unregister(key.fileobj)
                        key.fileobj.close()
                        continue
                    name = key.data
                    counts[name] += len(raw)
                    if counts[name] > limit:
                        failure = 'bounded diagnostic capture exceeded'
                        break
                    outputs[name].write(raw)
                if failure is not None:
                    break
            if failure is not None:
                os.killpg(process.pid, signal.SIGKILL)
            code = process.wait(timeout=30)
        except BaseException:
            if process.poll() is None:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait(timeout=30)
            raise
        finally:
            selector.close()
            for pipe in streams.values():
                pipe.close()
            for output in outputs.values():
                output.flush()
                output.close()
        result = (captures / 'stdout').read_bytes()
        completion = b'S06_COMPOSITION_FIXTURE_PASS' if s06 else b'S01B_REPRESENTATIVE_PASS'
        representative = completion in result
        need(failure is None and code == 0 and b'running 1 test' in result
             and b'1 passed; 0 failed; 0 ignored' in result
             and (not representative if args.worker_probe or (runtime_state is not None and not representative_resume) else representative),
             f'native fixture failed ({failure or code}); private tmpfs captures retained at {captures}')
        if representative:
            harness = b'test ' + (selected_selector if s06 else REPRESENTATIVE_SELECTOR).encode('ascii') + b' ... '
            lines = [line[len(harness):] if line.startswith(harness) else line for line in result.splitlines()]
            pattern = (rb'S06_COMPOSITION_FIXTURE_PASS source_accounts=2 destinations=2 destination_accounts=1 epoch_blocks=5 block_interval_ms=12000 actor_started=false payment_count=0 restore_count=0 elapsed_ms=[0-9]{1,10}'
                       if s06 else rb'S01B_REPRESENTATIVE_PASS signed_history_height=2 source_verified_height=[1-9][0-9]{0,19} epoch_blocks=5 block_interval_ms=12000 retained_pause=observed restore_fence=verified elapsed_ms=[0-9]{1,10}')
            markers = [line for line in lines if re.fullmatch(pattern, line)]
            need(len(markers) == 1, 'one bounded public completion marker required')
            print(markers[0].decode('ascii'))
        shutil.rmtree(captures)
        # bwrap has exited, so its private PID namespace and owned children
        # have ended. Remove only this invocation's verified tmpfs allocation.
        private_dir(private_runtime)
        runtime_info = private_runtime.stat()
        need((runtime_info.st_dev, runtime_info.st_ino) == runtime_identity
             and runtime_info.st_dev == Path('/dev/shm').stat().st_dev,
             'owned runtime allocation changed before cleanup')
        if created_runtime and not args.retain_runtime:
            shutil.rmtree(private_runtime)
            private_runtime = None
        else:
            print(f'S01B_PRIVATE_RUNTIME_RETAINED path={private_runtime}')
        if s06:
            role_record = storage/'s06-source-selection.json'
            with role_record.open('x', encoding='ascii') as record:
                json.dump({'roles_sha256':roles_digest, 'runtime':str(private_runtime),
                           'runtime_identity':list(runtime_identity)}, record)
                record.write('\n')
                record.flush()
                os.fsync(record.fileno())
            print('PASS fresh S06 setup-only fixture; owned namespace and children stopped; private custody retained')
        elif args.worker_probe:
            print('PASS nested S01B worker crypto probe; no host account storage mounted')
        elif runtime_state is not None and not representative_resume:
            print('PASS retained S01B runtime component diagnostic; owned namespace and children stopped')
        else:
            mode = 'continued original' if continuation or representative_resume else 'fresh'
            print(f'PASS {mode} S01B protected owner/recovery fixture; owned namespace and children stopped')
    except BaseException:
        if private_runtime is not None:
            print(f'S01B_PRIVATE_RUNTIME_RETAINED path={private_runtime}', file=sys.stderr)
        raise
    finally:
        for fd in held:
            os.close(fd)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--roles', required=True, type=Path)
    parser.add_argument('--storage', type=Path,
                        help='fresh absent backing directory below .local/s01b-build; logical namespace stays fixed')
    parser.add_argument('--worker-probe', action='store_true',
                        help='run only the exact nested worker crypto component with no host account mounts')
    parser.add_argument('--resume-pre-enrollment', action='store_true',
                        help='continue only Initialized/OP Keys with no backend in explicit existing --storage')
    parser.add_argument('--resume-enrolled-before-protection', action='store_true',
                        help='continue only authenticated enrolled/unpublished state in existing --storage')
    parser.add_argument('--resume-protection', action='store_true',
                        help='resume the exact original protection intent using original --runtime-state and --storage')
    parser.add_argument('--resume-owner-before-first-delivery', action='store_true',
                        help='resume saved readiness with the exact retained unattempted request in original runtime/storage')
    parser.add_argument('--resume-owner-unknown-before-start', action='store_true',
                        help='resume the exact retained UNKNOWN request/receipt/lock before original owner startup')
    parser.add_argument('--resume-after-pause-reopen', action='store_true',
                        help='continue after exact retained Pause/UNKNOWN receipts and healthy password reopen, without new delivery')
    parser.add_argument('--resume-import-before-fence', action='store_true',
                        help='continue the original selected guarded restore before FENCE; preserve completed consumers and artifacts')
    parser.add_argument('--resume-fenced-restoration', action='store_true',
                        help='continue the same saved-artifact fenced destination; source financial access is read-only DATA inspection')
    parser.add_argument('--retain-runtime', action='store_true',
                        help='retain the verified private tmpfs runtime after healthy process cleanup')
    parser.add_argument('--resume-completed-restoration', action='store_true',
                        help='reopen the actual completed recovered owner and existing client context without restoring or taking over again')
    parser.add_argument('--runtime-state', type=Path,
                        help='rebind an existing canonical private tmpfs runtime for a bounded diagnostic; always preserve it')
    parser.add_argument('--seconds', type=int)
    args = parser.parse_args()
    if args.seconds is None:
        args.seconds = 60 if args.worker_probe else 3600
    need((1 <= args.seconds <= 60) if args.worker_probe else (60 <= args.seconds <= 7200),
         'worker probe is capped at 60 seconds; representative fixture at 7200 seconds')
    os.umask(0o077)
    run(args)


if __name__ == '__main__':
    main()
