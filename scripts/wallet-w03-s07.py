#!/usr/bin/env python3
"""Finite W03 S07 journey with an explicitly selected retained continuation."""
from __future__ import annotations

import argparse
import importlib.util
import json
import os
from pathlib import Path
import secrets
import signal
import socket
import stat
import struct
import subprocess
import sys
import time

C = Path(__file__).resolve().parents[1]
EXPECTED_C = Path('/media/echo/WD4TB1/privacy_coin/cec_subagents/wallet-w03/cec')
PARENT = C / '.local/w03-s07'
ROOTS = tuple(PARENT / name for name in ('r1', 'r2'))
CUSTODY = Path('/home/echo/.local/state/cec-w03-s07-20261107')
LIVE_SECONDS, CLEANUP_SECONDS = 10800, 600
CONTINUATION_SECONDS = 3600
CONTINUATION_SCHEMA = 'cec-wallet-w03-s07-retained-continuation-v1'
CONTINUATION = None
CONTINUATION_SHA256 = None
SELECTOR = 'nam_payments_native::wallet_w03_s07::native_w03_s07_phase'
PROFILE_SELECTOR = 'nam_payments_native::wallet_w03_s07::compiled_profile'
spec = importlib.util.spec_from_file_location('wallet_w03_s07_shared', C / 'scripts/wallet-w03-s03.py')
shared = importlib.util.module_from_spec(spec)
spec.loader.exec_module(shared)
s06, base = shared.s06, shared.base
need, read, save, exact, sha = base.need, base.read, base.save, base.exact, base.sha
isolation = base.module('wallet_w03_s07_libraries', C / 'scripts/wallet-w03-s06.py')
s06.ROOTS, s06.PARENT, s06.SELECTOR = ROOTS, PARENT, SELECTOR


def preflight(root):
    need(C == EXPECTED_C and root in ROOTS and root.resolve() == root, 'S07_EXACT_SCOPE')
    paths = [root / f'owner-{n}.sock{suffix}' for n in range(2) for suffix in ('', '.control')]
    paths += [root / role / 'c.sock' for role in ('p', 'q')]
    paths += [root / role / peer / 'm.sock' for role in ('p', 'q') for peer in ('sa', 'sb', 'ra', 'rb')]
    maximum = max(len(os.fsencode(path)) for path in paths)
    need(maximum <= 107 and s06.EPOCH_BLOCKS == 5, 'S07_SOCKET_AND_EPOCH')
    return dict(schema='cec-wallet-w03-s07-preflight-v1', maximum_socket_bytes=maximum,
                epoch_blocks=5, controller_sha256=sha(Path(__file__)),
                live_seconds=LIVE_SECONDS, cleanup_seconds=CLEANUP_SECONDS)


def original_deadline(*, create=False, now=None, boot=None, require_live=True):
    now = time.monotonic_ns() if now is None else now
    boot = Path('/proc/sys/kernel/random/boot_id').read_text().strip() if boot is None else boot
    path = PARENT / 'live-deadline.json'
    if not os.path.lexists(path):
        need(create, 'S07_ORIGINAL_DEADLINE_REQUIRED')
        exact(path, base.encoded(dict(schema='cec-wallet-w03-s07-original-deadline-v1', boot_id=boot,
              started_monotonic_ns=now, deadline_monotonic_ns=now + LIVE_SECONDS * 10**9)))
    value = read(path)
    need(set(value) == {'schema', 'boot_id', 'started_monotonic_ns', 'deadline_monotonic_ns'}
         and value['schema'] == 'cec-wallet-w03-s07-original-deadline-v1' and value['boot_id'] == boot
         and type(value['started_monotonic_ns']) is int and type(value['deadline_monotonic_ns']) is int
         and value['deadline_monotonic_ns'] - value['started_monotonic_ns'] == LIVE_SECONDS * 10**9
         and value['started_monotonic_ns'] <= now
         and (not require_live or CONTINUATION is not None or now < value['deadline_monotonic_ns']),
         'S07_ORIGINAL_DEADLINE_EXPIRED_OR_CHANGED')
    if CONTINUATION is not None:
        need(sha(path) == CONTINUATION['original_deadline_sha256'], 'S07_ORIGINAL_DEADLINE_CHANGED')
    return value


def continuation_window(value, original, root, now):
    fields = {'schema', 'root', 'original_deadline_sha256', 'original_runtime_sha256',
              'native_manifest_sha256', 'original_admission_deadline_ns', 'started_monotonic_ns',
              'deadline_monotonic_ns', 'admission_deadline_monotonic_ns', 'retained_fence_sha256',
              'incoming_candidate_sha256'}
    need(set(value) == fields and value['schema'] == CONTINUATION_SCHEMA
         and root == ROOTS[1] and value['root'] == str(root)
         and all(type(value[name]) is int for name in ('original_admission_deadline_ns',
                 'started_monotonic_ns', 'deadline_monotonic_ns', 'admission_deadline_monotonic_ns'))
         and value['original_admission_deadline_ns']
             == original['deadline_monotonic_ns'] - CLEANUP_SECONDS * 10**9
         and value['deadline_monotonic_ns'] - value['started_monotonic_ns']
             == CONTINUATION_SECONDS * 10**9
         and value['deadline_monotonic_ns'] - value['admission_deadline_monotonic_ns']
             == CLEANUP_SECONDS * 10**9
         and original['started_monotonic_ns'] <= value['started_monotonic_ns']
         and value['started_monotonic_ns'] <= now < value['admission_deadline_monotonic_ns'],
         'S07_EXACT_RETAINED_CONTINUATION_WINDOW')
    for name in fields:
        if name.endswith('_sha256'):
            digest = value[name]
            need(isinstance(digest, str) and len(digest) == 64
                 and all(c in '0123456789abcdef' for c in digest), 'S07_CONTINUATION_DIGEST')
    return value['admission_deadline_monotonic_ns']


def select_continuation(args):
    global CONTINUATION, CONTINUATION_SHA256
    need(CONTINUATION is None and args.action in ('continue-old-p-deliveries', 'continue-restored-onward')
         and args.root == ROOTS[1] and args.owner_build and args.coordinator_build
         and args.correction and args.continuation == args.root / 'retained-continuation-01.json',
         'S07_EXACT_CONTINUATION_SELECTION')
    path = _regular(args.continuation)
    info = path.stat()
    need(info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o600,
         'S07_PRIVATE_CONTINUATION_RECORD')
    value = read(path)
    original = original_deadline(require_live=False)
    continuation_window(value, original, args.root, time.monotonic_ns())
    incoming = read(args.root / 'results/incoming-submitted-retained.json')
    need(incoming == read(args.root / 'results/incoming-uncertain-retained.json')
         and value['original_deadline_sha256'] == sha(PARENT / 'live-deadline.json')
         and value['original_runtime_sha256'] == sha(args.root / 'runtime.json')
         and value['native_manifest_sha256'] == sha(args.root / 'native/manifest.json')
         and value['retained_fence_sha256'] == sha(args.root / 'restored/p/same-pair-fence')
         and value['incoming_candidate_sha256'] == incoming['candidate_sha256'],
         'S07_CONTINUATION_RETAINED_CONTEXT')
    CONTINUATION, CONTINUATION_SHA256 = value, sha(path)


def execution_deadline():
    original = original_deadline()
    return (CONTINUATION['deadline_monotonic_ns'] if CONTINUATION is not None
            else original['deadline_monotonic_ns'])


def admission_deadline():
    end = execution_deadline() - CLEANUP_SECONDS * 10**9
    need(time.monotonic_ns() < end, 'S07_CLEANUP_RESERVE_NO_NEW_ADMISSION')
    return end


def forecast(root, stage, minimum_seconds):
    now = time.monotonic_ns()
    remaining = (execution_deadline() - now) / 10**9
    timings = sorted((read(path) for path in (root / 'captures').glob('*/phase-time.json')),
                     key=lambda row: row['started_monotonic_ns'])
    # A conservative declared floor plus actual comparable completed phases.
    observed = max((row['elapsed_seconds'] for row in timings
                    if row['phase'] in ('protect-p', 'protect-q', 'restore-old-p', 'restore-q')), default=0)
    estimate = max(minimum_seconds, observed)
    value = dict(stage=stage, remaining_seconds=remaining, cleanup_seconds=CLEANUP_SECONDS,
                 required_work_seconds=estimate, completed_phases=timings,
                 admitted=remaining > estimate + CLEANUP_SECONDS)
    if CONTINUATION is not None:
        value['continuation_sha256'] = CONTINUATION_SHA256
    # A failed exact continuation retains its earlier forecast. A subsequent
    # forecast must use the remaining selected window, never overwrite or
    # reuse the earlier admission decision or renew either recorded deadline.
    save(root / f'forecast-{stage}-{now}.json', value)
    need(value['admitted'], 'S07_REMAINING_CONTINUATION_BUDGET_INSUFFICIENT'
         if CONTINUATION is not None else 'S07_REMAINING_ORIGINAL_BUDGET_INSUFFICIENT')


def corrected_r2(path):
    need(path is not None and ROOTS[0].is_dir(), 'S07_PREFINANCIAL_R1_DIAGNOSIS_REQUIRED')
    value = read(path)
    need(value.get('failed_root') == str(ROOTS[0]) and value.get('diagnosis') and value.get('correction')
         and value.get('prefinancial_failure') is True and value.get('owned_process_cleanup_verified') is True,
         'S07_DIAGNOSED_PREFINANCIAL_CORRECTION_REQUIRED')
    need(not (ROOTS[0] / 'financial-or-recovery-admission.json').exists(), 'S07_NO_FRESH_ROOT_AFTER_ADMISSION')
    records = [read(path) for path in (ROOTS[0] / 'captures').glob('*/process.json')]
    if (ROOTS[0] / 'native/processes.json').exists():
        records += read(ROOTS[0] / 'native/processes.json')['processes']
    need(not any(base.retained_handle_live(row) for row in records), 'S07_R1_OWNED_PROCESS_ACTIVE')


def _regular(path):
    info = path.lstat()
    need(stat.S_ISREG(info.st_mode) and path.resolve() == path, 'S07_EXACT_REGULAR_INPUT')
    return path


def _sandbox(argv, files, directories, *, environment=None):
    """Empty filesystem, private PID/proc view, explicit files and writable dirs.

    Network remains available for the independently authenticated selected
    services. No host root/source directory or inherited descriptor is exposed.
    """
    command = ['/usr/bin/bwrap', '--unshare-user', '--unshare-pid', '--unshare-ipc', '--unshare-uts',
               '--die-with-parent', '--new-session', '--cap-drop', 'ALL', '--clearenv', '--proc', '/proc',
               '--dev-bind', '/dev/null', '/dev/null', '--dev-bind', '/dev/urandom', '/dev/urandom']
    mounted = {}
    for source, destination in files:
        source, destination = Path(source), Path(destination)
        need(source.is_absolute() and destination.is_absolute(), 'S07_ABSOLUTE_MOUNT')
        need(destination not in mounted or mounted[destination] == source, 'S07_MOUNT_COLLISION')
        mounted[destination] = source
    targets = set(mounted) | {Path(destination) for _, destination in directories}
    parents = {str(parent) for target in targets for parent in target.parents if str(parent) != '/'}
    for parent in sorted(parents, key=lambda value: (value.count('/'), value)):
        command += ['--perms', '0700', '--dir', parent]
    # Parent directory binds first; exact socket/public-file binds can overlay
    # fresh owner-side transport directories without exposing provider stores.
    for source, destination in directories:
        isolation.private_directory(Path(source))
        command += ['--bind', str(source), str(destination)]
    for parent in sorted(parents, key=lambda value: (value.count('/'), value)):
        command += ['--perms', '0700', '--dir', parent]
    for destination, source in sorted(mounted.items(), key=lambda item: len(item[0].parts)):
        need(source.exists() and not source.is_symlink(), 'S07_MOUNT_SOURCE_UNAVAILABLE')
        command += ['--ro-bind', str(source), str(destination)]
    command += ['--chmod', '0700', '/', '--remount-ro', '/proc', '--remount-ro', '/', '--chdir', '/']
    for name, value in {'LANG': 'C', 'LC_ALL': 'C', 'RAYON_NUM_THREADS': '4', 'RUST_TEST_THREADS': '1',
                        **(environment or {})}.items():
        command += ['--setenv', name, str(value)]
    return command + ['--'] + list(map(str, argv))


def _program_files(programs):
    files, libraries = [], {}
    for program in set(map(Path, programs)):
        _regular(program)
        files.append((program, program))
        libraries.update(isolation.runtime_libraries(program))
    files += [(source, Path(destination)) for destination, source in libraries.items()]
    return files


def isolation_preflight(binary, output):
    base.private_dir(output)
    shell = Path('/usr/bin/dash')
    sentinel = output / 'owned-sentinel'
    exact(sentinel, b'S07 disposable denial probe\n')
    # Use shell builtins only: unneeded fd aliases must not resolve original
    # state; the process has stdin/out/err and its own procfs, never host procfs.
    code = ('test -r /probe/owned-sentinel && test ! -e "$1/AGENTS.md" && '
            'test ! -e "$1/.git" && test ! -e /home/echo/.config && '
            'test ! -e "/proc/$2/root$1" && '
            'for fd in /proc/self/fd/*; do '
            'case "$fd" in */0|*/1|*/2|*/3) ;; *) exit 1;; esac; done')
    command = _sandbox([shell, '-c', code, 's07-probe', C, os.getpid()],
                       _program_files([shell, binary]) + [(sentinel, Path('/probe/owned-sentinel'))], [])
    result = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, close_fds=True, timeout=30)
    save(output / 'isolation-preflight.json', dict(exit_code=result.returncode,
         binary_sha256=sha(binary), source_denied=True, private_pid_namespace=True,
         network_preserved=True, stderr=result.stderr.decode(errors='replace')))
    need(result.returncode == 0, 'S07_ACTUAL_ISOLATION_PREFLIGHT_FAILED')
    result = subprocess.run([str(binary), '--exact', PROFILE_SELECTOR, '--nocapture', '--test-threads=1'],
                            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            env={**os.environ, 'RUST_TEST_THREADS': '1'}, timeout=60)
    exact(output / 'compiled-profile.stdout', result.stdout)
    exact(output / 'compiled-profile.stderr', result.stderr)
    need(result.returncode == 0 and b'1 passed' in result.stdout, 'S07_FROZEN_COMPILED_PROFILE_FAILED')


def prepare(args):
    check = preflight(args.root)
    need(not os.path.lexists(args.root), 'S07_FRESH_ABSENT_ROOT')
    if args.root == ROOTS[1]:
        corrected_r2(args.correction)
    selected = read(args.roles)
    need(selected['_build_metadata']['wallet_w03_s07_driver_sha256'] == sha(Path(__file__)),
         'S07_FROZEN_DRIVER')
    need(s06.policy(args.plan)['controller_seconds'] == LIVE_SECONDS, 'S07_10800_PLAN')
    binary = Path(selected['wallet_test']['path'])
    need(sha(binary) == selected['wallet_test']['sha256_hex'], 'S07_SELECTED_WALLET_BYTES')
    proof = read(args.preflight_evidence / 'isolation-preflight.json')
    need(proof['exit_code'] == 0 and proof['binary_sha256'] == sha(binary), 'S07_SELECTED_PREFLIGHT_EVIDENCE')
    lab = base.module('w03_s07_ports', C / 'scripts/cec-lab')
    args.w03_endpoints = [f'127.0.0.1:{port}' for port in lab.choose_ports(21)]
    shared.free_endpoints(args.w03_endpoints)
    base.private_dir(PARENT)
    record = original_deadline(create=args.root == ROOTS[0])
    args.w03_deadline_ns = record['deadline_monotonic_ns'] - CLEANUP_SECONDS * 10**9
    # The very first fresh financial root is generated only after the original
    # deadline is durably recorded, never disguised as artifact preflight.
    custody = CUSTODY / args.root.name
    for directory in (CUSTODY, custody, custody / 'keys', custody / 'old', custody / 'latest'):
        base.private_dir(directory)
    args.fixture_input = custody / 'keys/fixture-input'
    exact(args.fixture_input, os.urandom(160))
    args.wallet_w03 = args.wallet_w03_s07 = True
    s06.prepare(args)
    save(args.root / 'w03-s07-preflight.json', check)
    for directory in ('imports', 'imports/p', 'imports/q', 'restored', 'recovery-checks', 'recovery-device',
                      'recovery-results', 'recovery-requests', 'recovery-services',
                      'recovery-services/p', 'recovery-services/q'):
        base.private_dir(args.root / directory)
    # The exact fresh generated context is checked by the actual frozen wallet
    # before any native service or enrollment starts, within the same budget.
    capture = base.Capture(args.root / 'captures')
    capture.deadline_ns = args.w03_deadline_ns
    try:
        phase(capture, read(args.root / 'runtime.json')['roles'], 'w03-s07-profile', 1)
    finally:
        capture.stop()


def phase(capture, roles, name, height=1, native_ready=None, **extra):
    root = base.ROOT
    end = min(admission_deadline(), getattr(capture, 'deadline_ns', admission_deadline()))
    # Preserve the existing stricter per-operation parent while clipping every
    # action to the same overall admission deadline.
    end = min(end, time.monotonic_ns() + 7200 * 10**9)
    if 'CEC_NAM_PHASE_DEADLINE_NS' in extra:
        original = int(extra['CEC_NAM_PHASE_DEADLINE_NS'])
        need(time.monotonic_ns() < original <= end, 'S07_UNCHANGED_OPERATION_PARENT')
        end = original
    env = {**os.environ, 'CEC_DPOS_S06_ROOT': str(root), 'CEC_DPOS_S06_PHASE': name,
           'CEC_DPOS_S06_HEIGHT': str(height), 'CEC_NAM_PHASE_DEADLINE_NS': str(end),
           'CEC_W03_S07_CUSTODY': str(CUSTODY / root.name), 'RAYON_NUM_THREADS': '4',
           'RUST_TEST_THREADS': '1', **extra}
    argv = [roles['wallet_test']['path'], SELECTOR, '--ignored', '--exact', '--nocapture', '--test-threads=1']
    if native_ready is not None:
        env['CEC_NAM_NATIVE_READY_NONCE'] = secrets.token_hex(32)
    selection = getattr(capture, 's07_coordinator_selection', None)
    if selection is not None:
        env['CEC_W03_S07_COORDINATOR_SELECTION'] = str(selection)
        env['CEC_W03_S07_COORDINATOR_SELECTION_SHA256'] = sha(selection)
    if CONTINUATION is not None:
        path = root / 'retained-continuation-01.json'
        need(sha(path) == CONTINUATION_SHA256, 'S07_CONTINUATION_RECORD_CHANGED')
        env['CEC_W03_S07_CONTINUATION'] = str(path)
        env['CEC_W03_S07_CONTINUATION_SHA256'] = CONTINUATION_SHA256
    if (root / 'device-loss.json').exists():
        # The phase owns its coordinator children in the same private PID
        # namespace. A sibling namespace hides SO_PEERCRED.pid and must refuse.
        for n in ((0, 1) if (root / 'latest-package-introduced.json').exists() else (0,)):
            plan = staged_plan(root, roles, 3, (n,))
            exact(root / 'recovery-device' / plan.name, plan.read_bytes())
    capture.s07_roles = roles
    started = time.monotonic_ns()
    folder = capture.call('s07-' + name, argv, env, timeout=max(.001, (end - started) / 10**9),
        native_ready=native_ready, native_ready_deadline_ns=end if native_ready is not None else None,
        completed_without_ready=name in ('incoming-query', 'onward-query'))
    stdout = (folder / 'stdout').read_bytes()
    need(b'1 passed; 0 failed; 0 ignored' in stdout and b'W03_S07_PHASE_PASS' in stdout,
         'S07_EXACT_NONZERO_PHASE')
    save(folder / 'phase-time.json', dict(phase=name, started_monotonic_ns=started,
         elapsed_seconds=(time.monotonic_ns() - started) / 10**9))


# The S07 caller changes only its imported module's dispatch function. The
# maintained Journey supplies process ownership, signed history and lifecycle.
s06.phase = phase


PUBLIC_ENDPOINT_FILES = ('enrollment', 'own-receive-enrollment', 'archive-worker-pin',
                         'writer-context', 'sender-original', 'own-receive-original',
                         'delivery-route', 'delivery-key-cipher', 'original-change-key-cipher')


def recovery_sandbox(root, roles, argv, environment, *, selected=None):
    latest = (root / 'latest-package-introduced.json').exists()
    if selected is None:
        selected = (0, 1) if latest else (0,)
    need(selected in ((0,), (1,), (0, 1)), 'S07_SANDBOX_SELECTED_ACCOUNTS')
    public_roles = (0, 1) if latest else (0,)
    programs = [Path(row['path']) for row in roles.values() if isinstance(row, dict) and 'path' in row]
    libraries = root / 'runtime-library-files.json'
    mapping = read(libraries)
    files = [(Path(source), Path(destination)) for destination, source in mapping.items()]
    files += [(program, program) for program in set(programs)]
    for name in ('runtime.json', 'funding-origin', 'clock', 'owners.json'):
        files.append((_regular(root / name), root / name))
    if 'CEC_W03_S07_COORDINATOR_SELECTION' in environment:
        selection = Path(environment['CEC_W03_S07_COORDINATOR_SELECTION'])
        need(selection.parent == root and sha(selection)
             == environment['CEC_W03_S07_COORDINATOR_SELECTION_SHA256'], 'S07_COORDINATOR_SELECTION_PIN')
        files.append((_regular(selection), selection))
    if 'CEC_W03_S07_CONTINUATION' in environment:
        continuation = Path(environment['CEC_W03_S07_CONTINUATION'])
        need(root == ROOTS[1] and continuation == root / 'retained-continuation-01.json'
             and sha(continuation) == environment['CEC_W03_S07_CONTINUATION_SHA256'],
             'S07_CONTINUATION_MOUNT_PIN')
        files += [(_regular(continuation), continuation),
                  (_regular(PARENT / 'live-deadline.json'), PARENT / 'live-deadline.json')]
    for name in ('manifest.json', 'engine-genesis.json', 'pndr-local-authorization.json'):
        files.append((_regular(root / 'native' / name), root / 'native' / name))
    for source in sorted((root / 'native/profile').rglob('*')):
        need(not source.is_symlink(), 'S07_PROFILE_SYMLINK')
        if source.is_file():
            files.append((_regular(source), source))
    custody = CUSTODY / root.name
    for capture in (('old', 'latest') if latest else ('old',)):
        for name in ('package', 'intended.json', 'approval.json'):
            source = custody / capture / name
            files.append((_regular(source), source))
    source = custody / 'keys/package-age-identity'
    files.append((_regular(source), source))
    directories = [(root / 'recovery-device', root),
                   (root / 'recovery-results', root / 'results'),
                   (root / 'recovery-requests', root / 'requests'),
                   (root / 'recovery-checks', root / 'recovery-checks'),
                   (root / 'restored', root / 'restored')]
    for n in selected:
        role = ('p', 'q')[n]
        directories.append((root / 'imports' / role, root / 'imports' / role))
    for n in public_roles:
        role = ('p', 'q')[n]
        directories.append((root / 'recovery-services' / role, root / role))
        for name in ('provider-setup-plan-', 'provider-setup-inputs-'):
            source = root / (name + role)
            files.append((_regular(source), source))
        for name in ('receive-bundle', 'change-bundle', 'receive-key.cipher'):
            source = root / 'public-contacts' / role / name
            files.append((_regular(source), source))
        for peer in ('sa', 'sb', 'ra', 'rb'):
            source = root / role / peer / 'm.sock'
            if environment.get('CEC_DPOS_S06_PHASE') == 'w03-s07-profile' and not source.exists():
                # Exact public-context validation precedes service restart.
                # This phase performs no provider, restore or financial work.
                continue
            need(stat.S_ISSOCK(source.lstat().st_mode), 'S07_PROVIDER_SOCKET_REQUIRED')
            files.append((source, source))
    allowed_env = {key: value for key, value in environment.items()
                   if key.startswith(('CEC_W03_S07_', 'CEC_DPOS_S06_', 'CEC_NAM_PHASE_',
                                      'CEC_NAM_NATIVE_READY_'))}
    allowed_env.update(CEC_W03_S07_DENIED='1', CEC_W03_S07_HOST_PID=str(os.getpid()),
                       TMPDIR=str(root / 'recovery-checks'))
    return _sandbox(argv, files, directories, environment=allowed_env)


def save_public_contacts(root):
    for role in ('p', 'q'):
        base.private_dir(root / 'public-contacts')
        base.private_dir(root / 'public-contacts' / role)
        for name in ('receive-bundle', 'change-bundle', 'receive-key.cipher'):
            exact(root / 'public-contacts' / role / name, (root / 'w' / role / name).read_bytes())


def fingerprint(paths):
    result = {}
    for path in paths:
        need(path.exists() and not path.is_symlink(), 'S07_ORIGINAL_PATH_REQUIRED')
        for source in ([path] if path.is_file() else sorted(path.rglob('*'))):
            info = source.lstat()
            need(not stat.S_ISLNK(info.st_mode), 'S07_ORIGINAL_ALIAS_REFUSED')
            if stat.S_ISREG(info.st_mode):
                result[str(source)] = dict(bytes=info.st_size, sha256=sha(source), mode=stat.S_IMODE(info.st_mode))
    return result


def staged_plan(root, roles, mode, owners):
    def blob(path):
        raw = os.fsencode(path)
        return len(raw).to_bytes(4, 'big') + raw
    need(mode in (1, 2, 3) and owners in ((0,), (0, 1), (1,))
         and (mode == 3 or owners != (1,)), 'S07_STAGED_SERVICE_SCOPE')
    raw = b'PNDRW03STAGE\x01' + bytes([mode])
    for path in (root, root / 'clock', Path(roles['archive']['path'])):
        raw += blob(path)
    raw += bytes.fromhex(roles['archive']['sha256_hex']) + bytes([len(owners), *owners])
    path = root / f's07-services-{mode}-{"".join(map(str, owners))}.plan'
    exact(path, raw)
    return path


class Capture(base.Capture):
    def spawn(self, label, argv, env=None, pass_fds=(), native_ready_deadline_ns=None):
        # Wrap after the maintained Capture.call has created its inherited
        # socketpair. The original nonce/sequence protocol and parent remain.
        if env and 'CEC_DPOS_S06_PHASE' in env and (base.ROOT / 'device-loss.json').exists():
            env = dict(env)
            if pass_fds:
                need(len(pass_fds) == 1 and env.get('CEC_NAM_NATIVE_READY_FD') == str(pass_fds[0]),
                     'S07_EXACT_INHERITED_READINESS_CHANNEL')
                env['CEC_NAM_NATIVE_READY_LAUNCHER'] = 'bwrap-private-pid'
            argv = recovery_sandbox(base.ROOT, self.s07_roles, argv, env)
            env = {}
        return super().spawn(label, argv, env, pass_fds, native_ready_deadline_ns)


base.Capture = Capture


class Journey(s06.Journey):
    def __init__(self, owner_build=None, coordinator_build=None):
        super().__init__(owner_build=owner_build, original_deadline_ns=admission_deadline())
        self.recovery_deadline_ns = self.capture.deadline_ns
        if coordinator_build is not None:
            root = base.ROOT
            need(root == ROOTS[1] and owner_build is not None and (root / 'device-loss.json').exists(),
                 'S07_COORDINATOR_CORRECTION_SCOPE')
            artifacts = base.module('w03_s07_coordinator_artifacts', C / 'scripts/cec_artifacts.py')
            store = artifacts.Store(create=False)
            need(store.root == base.MAIN / '.local/artifact-store', 'S07_COORDINATOR_ARTIFACT_STORE')
            _, build = base.validated_build_selection(store, coordinator_build)
            bindings = dict(root=str(root), original_runtime_sha256=sha(root / 'runtime.json'),
                native_manifest_sha256=sha(root / 'native/manifest.json'),
                original_coordinator=self.runtime['coordinator'],
                original_admission_deadline_ns=original_deadline()['deadline_monotonic_ns']
                    - CLEANUP_SECONDS * 10**9)
            need(set(build['roles']) == {'provider'}
                 and build['provenance'].get('scope') == 'W03 S07 exact successor FENCE route correction'
                 and all(build['provenance'].get(k) == v for k, v in bindings.items()),
                 'S07_EXACT_COORDINATOR_SUPPLEMENT')
            digest = build['roles']['provider']['sha256']
            corrected = dict(path=str(store.object(digest)), sha256_hex=digest)
            suffix = '-continuation-01' if CONTINUATION is not None else ''
            selection = root / f's07-coordinator-selection-{coordinator_build}{suffix}.json'
            supplement = {} if CONTINUATION is None else {'continuation': CONTINUATION}
            exact(selection, base.encoded(dict(schema='cec-wallet-w03-s07-coordinator-selection-v1',
                  provider_build_id=coordinator_build, **bindings, coordinator=corrected, **supplement)))
            self.capture.s07_coordinator_selection = selection
            self.roles['s07_coordinator'] = corrected
            self.coordinator = corrected

    def services(self, mode, owners):
        need(mode in (1, 2), 'S07_OWNER_HELPERS_BELONG_TO_PHASE')
        root = base.ROOT
        plan = staged_plan(root, self.roles, mode, owners)
        argv = [self.coordinator['path'], '--local-current', plan]
        env = {**os.environ, 'RAYON_NUM_THREADS': '4'}
        process, folder = self.capture.spawn(f's07-services-{mode}-{"".join(map(str, owners))}', argv, env)
        self.provider = process
        def ready():
            need(process.poll() is None, 'S07_SERVICES_TERMINAL')
            peers = ('sa', 'sb', 'ra', 'rb') if mode == 2 else (None,)
            for n in owners:
                role = ('p', 'q')[n]
                for peer in peers:
                    endpoint = (root / role / peer / 'm.sock') if peer else root / role / 'c.sock'
                    if peer:
                        # Providers::start performs authenticated HEAD checks.
                        # Do not occupy a provider slot with an empty request.
                        try:
                            info = endpoint.lstat()
                        except FileNotFoundError:
                            return False
                        need(stat.S_ISSOCK(info.st_mode) and info.st_uid == os.getuid(),
                             'S07_OWNED_PROVIDER_SOCKET')
                    elif not base.coordinator_transport_ready(process, endpoint):
                        return False
            return True
        self.until(ready, bool, 'S07_SERVICES_READY', seconds=1800)
        return folder

    def stop_services(self):
        if self.provider is not None:
            self.capture.stop_one(self.provider)
            need(self.provider.poll() is not None, 'S07_ORIGINAL_COORDINATOR_STILL_ACTIVE')
            self.provider = None


def loss_boundary(journey):
    root = base.ROOT
    forecast(root, 'loss', 4200)
    for n in (0, 1):
        for suffix in ('', '.control'):
            need(not os.path.lexists(root / f'owner-{n}.sock{suffix}'), 'S07_ORIGINAL_ACTOR_ENDPOINT_ACTIVE')
    journey.stop_services()
    need(all(not os.path.lexists(root / role / 'c.sock') for role in ('p', 'q')),
         'S07_ORIGINAL_COORDINATOR_ENDPOINT_ACTIVE')
    original = [root / 'w/p', root / 'w/q', root / 'fixture-input', root / 'account-catalog']
    original += [root / role / name for role in ('p', 'q') for name in ('send', 'recv', 'own-recv')]
    save(root / 'original-before-loss.json', fingerprint(original))
    # Copies are individually selected signed transport metadata. Service kits
    # and backend secrets come only from the opened protected package.
    for role in ('p', 'q'):
        target = root / 'recovery-services' / role
        for name in PUBLIC_ENDPOINT_FILES:
            source = root / role / name
            if source.exists():
                exact(target / name, _regular(source).read_bytes())
        for peer in ('sa', 'sb', 'ra', 'rb'):
            base.private_dir(target / peer)
            source = root / role / peer / 'config'
            exact(target / peer / 'config', _regular(source).read_bytes())
    marker = dict(schema='cec-wallet-w03-s07-device-loss-v1', original_owner_processes_stopped=True,
                  original_paths=list(map(str, original)), original_deadline=original_deadline())
    exact(root / 'device-loss.json', base.encoded(marker))
    exact(root / 'recovery-device/original-owner-offline.json', base.encoded(marker))
    journey.services(2, (0, 1))


def admitted(root, phase_name):
    path = root / 'financial-or-recovery-admission.json'
    if not path.exists():
        exact(path, base.encoded(dict(first_phase=phase_name, admitted_monotonic_ns=time.monotonic_ns(),
                                    original_deadline=original_deadline())))


def catalog_usage(root, label, owners):
    """Existing op37: fresh authenticated namespace counts, diagnostic only."""
    rows = {}
    for role in owners:
        endpoint = (root / 'recovery-services' / role if (root / 'device-loss.json').exists()
                    else root / role) / 'c.sock'
        end = min(admission_deadline(), time.monotonic_ns() + 120 * 10**9)
        with socket.socket(socket.AF_UNIX) as connection:
            def remaining():
                left = (end - time.monotonic_ns()) / 10**9
                need(left > 0, 'S07_USAGE_ORIGINAL_DEADLINE')
                connection.settimeout(left)
            def receive(length):
                raw = bytearray()
                while len(raw) < length:
                    remaining()
                    chunk = connection.recv(length - len(raw))
                    need(bool(chunk), 'S07_USAGE_SHORT_REPLY')
                    raw.extend(chunk)
                return bytes(raw)
            remaining()
            connection.connect(str(endpoint))
            remaining()
            connection.sendall(b'PNDR-NATIVE-COORD-v1\n' + bytes([37]) + bytes(8))
            connection.shutdown(socket.SHUT_WR)
            magic = b'PNDR-NATIVE-COORD-RESULT-v1\n'
            need(receive(len(magic)) == magic, 'S07_USAGE_REPLY')
            status, length = struct.unpack('>BQ', receive(9))
            tag = b'PNDRCURRENTPREFIX\x01'
            need(status == 0 and length == len(tag) + 32 + 8 + 128, 'S07_USAGE_EXACT_BOUND')
            raw = receive(length)
            need(raw.startswith(tag), 'S07_USAGE_PREFIX')
            offset = len(tag) + 32
            serial = struct.unpack_from('>Q', raw, offset)[0]
            counts = struct.unpack_from('>16Q', raw, offset + 8)
            rows[role] = dict(pair=raw[len(tag):offset].hex(), publication_serial=serial,
                namespaces={name: dict(zip(('events', 'objects', 'protected_sets', 'object_bytes'),
                    counts[i * 4:i * 4 + 4])) for i, name in enumerate(('sa', 'ra', 'sb', 'rb'))})
    save(root / f'catalog-usage-{label}.json', dict(scope='fresh catalog diagnostic; not chain inclusion', accounts=rows))


def run(args):
    root = args.root
    provenance = read(root / 'artifact-bindings.json')['provenance']
    retained_preflight = read(root / 'w03-s07-preflight.json')
    continue_incoming = args.action == 'continue-incoming'
    continue_old_p = args.action in ('continue-old-p', 'continue-old-p-observer', 'continue-old-p-entropy',
                                   'continue-old-p-publication', 'continue-old-p-deliveries')
    resume_phase = {'continue-old-p': 'resume-old-p', 'continue-old-p-observer': 'resume-old-p-observer',
                    'continue-old-p-entropy': 'resume-old-p-entropy',
                    'continue-old-p-publication': 'resume-old-p-publication',
                    'continue-old-p-deliveries': 'resume-old-p-deliveries'}.get(args.action, 'resume-old-p')
    delivery_resume = args.action == 'continue-old-p-deliveries'
    publication_resume = args.action in ('continue-old-p-publication', 'continue-old-p-deliveries')
    continue_restored = args.action == 'continue-restored-onward'
    continuing = continue_incoming or continue_old_p or continue_restored
    continue_setup = args.correction is not None and not continuing
    corrected_sources = set()
    if continuing:
        need(args.correction is not None and args.owner_build, 'S07_ORIGINAL_CONTINUATION_SELECTION')
        correction = read(args.correction)
        original = read(root / 'financial-or-recovery-admission.json')
        approval = read(root / 'requests/incoming-approval.json')
        old_admission = original_deadline()['deadline_monotonic_ns'] - CLEANUP_SECONDS * 10**9
        original_operation_end = min(original['admitted_monotonic_ns'] + 7200 * 10**9, old_admission)
        corrected_sources = {'scripts/wallet-w03-s07.py',
            'crates/cec-wallet/src/nam_payments_native.rs',
            'crates/cec-wallet/src/wallet_w03_s07_native.rs',
            'crates/cec-wallet/src/pndr_owner_runtime.rs',
            'crates/cec-wallet/src/wallet_accounts.rs'}
        if continue_old_p or continue_restored:
            corrected_sources.add('crates/cec-wallet/src/wallet_w03_s07_adapter.rs')
        if args.action in ('continue-old-p-observer', 'continue-old-p-entropy', 'continue-old-p-publication',
                           'continue-old-p-deliveries', 'continue-restored-onward'):
            corrected_sources.add('crates/cec-wallet/src/pndr_owner_restore.rs')
        if publication_resume or continue_restored:
            corrected_sources.add('experiments/pndr-mailbox/src/bin/s17_coordinator/publication.rs')
            corrected_sources.add('experiments/pndr-mailbox/src/bin/s17_coordinator/s19.rs')
            corrected_sources.add('experiments/pndr-mailbox/src/bin/s17_coordinator/w03_staged.rs')
        if delivery_resume or continue_restored:
            corrected_sources.add('experiments/pndr-mailbox/src/bin/s17_coordinator/delivery.rs')
            corrected_sources.add('crates/cec-wallet/src/pndr_owner_services.rs')
        need(root == ROOTS[1] and correction.get('root') == str(root)
             and correction.get('original_runtime_sha256') == sha(root / 'runtime.json')
             and correction.get('native_manifest_sha256') == sha(root / 'native/manifest.json')
             and correction.get('original_deadline') == original_deadline()
             and correction.get('original_operation_deadline_ns') == original_operation_end
             and (continue_old_p or continue_restored or time.monotonic_ns() < original_operation_end)
             and correction.get('owner_build') == args.owner_build
             and correction.get('approval_sha256') == sha(root / 'requests/incoming-approval.json')
             and correction.get('command') == approval['command']
             and correction.get('request_sha256') == approval['request_sha256']
             and correction.get('executing_source_files') == {name: sha(C / name) for name in corrected_sources},
             'S07_EXACT_ORIGINAL_PAYMENT_CORRECTION')
        need(correction.get('continuation_sha256') == CONTINUATION_SHA256,
             'S07_EXACT_CONTINUATION_CORRECTION')
        need(original['first_phase'] == 'incoming'
             and (root / 'device-loss.json').exists() == (continue_old_p or continue_restored)
             and not (root / 'requests/onward-approval.json').exists()
             and not (root / 'recovery-requests/onward-approval.json').exists()
             and read(root / 's07-capture-old.json')['accounts'] == 1
             and read(root / 's07-capture-latest.json')['accounts'] == 2
             and fingerprint([root / 'w/q']) == read(root / 'q-before-incoming.json'),
             'S07_ORIGINAL_INCOMING_AND_OFFLINE_Q_REQUIRED')
        if continue_old_p:
            first = read(root / 'captures/s07-restore-old-p/process.json')
            need(first['boot_id'] == original_deadline()['boot_id'], 'S07_ORIGINAL_RESTORE_BOOT')
            original_restore_end = min(int(first['start_ticks']) * 10**9 // os.sysconf('SC_CLK_TCK')
                                       + 7200 * 10**9, old_admission)
            restore_end = admission_deadline() if CONTINUATION is not None else original_restore_end
            expected_entries = {'original-inputs', 'engine-genesis.json'}
            if resume_phase in ('resume-old-p-observer', 'resume-old-p-entropy'):
                expected_entries.update(('history-cache', 'observer-verifier'))
                need(all(not any((root / 'restored/p' / name).iterdir())
                         for name in ('history-cache', 'observer-verifier')), 'S07_EMPTY_OBSERVER_DATA')
            if publication_resume:
                expected_entries = {'original-inputs', 'engine-genesis.json', 'archive-work',
                    'history-cache', 'observer-verifier', 'restored', 'writer-context', 'same-pair-fence',
                    'public-pages', 'public-pages.original-sources', 'writer-verifier', 'owner'}
                need(args.coordinator_build == correction.get('coordinator_build')
                     and args.coordinator_build is not None
                     and sha(root / 'restored/p/same-pair-fence') == correction.get('retained_fence_sha256')
                     and (root / 'restored/p/restored/keyring/pndr-restore-incomplete').read_bytes()
                        == b'CEC-OWNER-RESTORE-INCOMPLETE\n'
                     and (sorted(path.name for path in (root / 'restored/p/restored/keyring').glob('pndr-prepared-history-*'))
                          == correction.get('retained_history_journals') if delivery_resume else
                          len(list((root / 'restored/p/restored/keyring').glob('pndr-prepared-history-*'))) == 1)
                     and fingerprint([root / 'recovery-services/p/send'])
                        == correction.get('retained_coordinator_fingerprint'),
                     'S07_EXACT_RETAINED_FENCE_AND_HISTORY_PUBLICATION')
            need(not (root / 'latest-package-introduced.json').exists()
                 and {p.name for p in (root / 'restored/p').iterdir()} == expected_entries
                 and read(root / 'results/incoming-submitted-retained.json')
                    == read(root / 'results/incoming-uncertain-retained.json')
                 and correction.get('original_restore_deadline_ns') == original_restore_end
                 and correction.get('resume_phase') == resume_phase
                 and time.monotonic_ns() < restore_end
                 and correction.get('retained_restore_fingerprint') == fingerprint([root / 'restored/p'])
                 and fingerprint(list(map(Path, read(root / 'device-loss.json')['original_paths'])))
                    == read(root / 'original-before-loss.json'), 'S07_EXACT_PRE_HISTORY_P_RESUME')
        if continue_restored:
            need(CONTINUATION is not None and args.coordinator_build is not None
                 and args.coordinator_build == correction.get('coordinator_build')
                 and correction.get('resume_phase') == 'onward-cut'
                 and read(root / 'latest-package-introduced.json') == {'old_p_restored': True}
                 and all(read(root / 'restored' / owner / 'owner-paths.json')['disk_reopened'] is True
                         and not (root / 'restored' / owner / 'restored/keyring/pndr-restore-incomplete').exists()
                         for owner in ('p', 'q'))
                 and read(root / 'captures/s07-adopt-latest-p/phase-time.json')['phase'] == 'adopt-latest-p'
                 and read(root / 'captures/s07-restore-q/phase-time.json')['phase'] == 'restore-q'
                 and not any((root / 'recovery-requests').glob('*onward*'))
                 and not any((root / 'recovery-results').glob('*onward*'))
                 and read(root / 'results/readiness-gate-w03-s07-onward.json')['deadline_ns']
                    == CONTINUATION['admission_deadline_monotonic_ns']
                 and correction.get('onward_parent_sha256')
                    == sha(root / 'captures/s07-onward-cut/native-ready-parent.json')
                 and correction.get('retained_restored_fingerprint')
                    == fingerprint([root / 'restored/p', root / 'restored/q'])
                 and correction.get('retained_coordinator_fingerprint')
                    == fingerprint([root / 'recovery-services/p/send', root / 'recovery-services/q/send'])
                 and read(root / 'results/incoming-submitted-retained.json')
                    == read(root / 'results/incoming-uncertain-retained.json')
                 and fingerprint(list(map(Path, read(root / 'device-loss.json')['original_paths'])))
                    == read(root / 'original-before-loss.json'), 'S07_EXACT_RESTORED_PRE_APPROVAL_CONTINUATION')
        records = [read(path) for path in (root / 'captures').glob('*/process.json')]
        records += read(root / 'native/processes.json')['processes']
        need(not any(base.retained_handle_live(row) for row in records), 'S07_OWNED_PROCESS_STILL_ACTIVE')
        label = 'restored-onward' if continue_restored else 'old-p-resume' if continue_old_p else 'incoming-readiness'
        selection = args.owner_build + (f'-{args.coordinator_build}' if publication_resume or continue_restored else '')
        exact(root / f'{label}-correction-{selection}.json', base.encoded(correction))
        exact(root / 'results/readiness-gate-w03-s07-incoming.json', base.encoded(dict(
            schema='cec-dpos-s06-readiness-gate-v1', label='w03-s07-incoming', deadline_ns=original_operation_end)))
        need(retained_preflight['controller_sha256'] ==
             provenance['current_source_files']['scripts/wallet-w03-s07.py']['sha256'], 'S07_ORIGINAL_PREFLIGHT_PIN')
        retained_preflight = {**retained_preflight, 'controller_sha256': sha(Path(__file__))}
    if continue_setup:
        correction = read(args.correction)
        old_hash = provenance['current_source_files']['scripts/wallet-w03-s07.py']['sha256']
        need(root == ROOTS[1] and correction.get('root') == str(root)
             and correction.get('original_controller_sha256') == old_hash
             and correction.get('corrected_controller_sha256') == sha(Path(__file__))
             and correction.get('original_deadline') == original_deadline()
             and correction.get('prefinancial_setup_only') is True
             and correction.get('diagnosis') and correction.get('correction'),
             'S07_EXACT_PREFINANCIAL_SETUP_CORRECTION')
        need(not any((root / 'requests').iterdir()) and not (root / 'w/q').exists()
             and not (root / 's07-capture-old.json').exists()
             and read(root / 'captures/s07-create-p/phase-time.json')['phase'] == 'create-p',
             'S07_RETAINED_P_SETUP_ONLY')
        records = [read(path) for path in (root / 'captures').glob('*/process.json')]
        records += read(root / 'native/processes.json')['processes']
        need(not any(base.retained_handle_live(row) for row in records), 'S07_OWNED_PROCESS_STILL_ACTIVE')
        need(retained_preflight['controller_sha256'] == old_hash, 'S07_ORIGINAL_PREFLIGHT_PIN')
        retained_preflight = {**retained_preflight, 'controller_sha256': sha(Path(__file__))}
        exact(root / 'prefinancial-setup-correction.json', base.encoded(correction))
    need(retained_preflight == preflight(root), 'S07_FROZEN_PREFLIGHT')
    need(all(name in corrected_sources or (continue_setup and name == 'scripts/wallet-w03-s07.py')
             or sha(C / name) == row['sha256']
             for name, row in provenance['current_source_files'].items()),
         'S07_FROZEN_EXECUTING_SOURCE')
    need(continuing or not (root / 'financial-or-recovery-admission.json').exists(),
         'S07_NO_AUTOMATIC_CAMPAIGN_RETRY')
    need(continuing or not args.owner_build, 'S07_EXPLICIT_OWNER_CORRECTION_ONLY')
    need(publication_resume or continue_restored or args.coordinator_build is None, 'S07_EXPLICIT_COORDINATOR_CORRECTION_ONLY')
    if continue_old_p:
        # Reject an insufficient retained budget before profile/network startup.
        forecast(root, 'startup-' + resume_phase,
                 (1250 if delivery_resume else 2400 if publication_resume else 3600) + 120)
    if continue_restored:
        forecast(root, 'startup-restored-onward', 1020)
    journey = Journey(owner_build=args.owner_build if continuing else None,
                      coordinator_build=args.coordinator_build)
    runtime_libraries = {}
    for row in journey.roles.values():
        if isinstance(row, dict) and 'path' in row:
            runtime_libraries.update({dest: str(source) for dest, source in isolation.runtime_libraries(Path(row['path'])).items()})
    exact(root / 'runtime-library-files.json', base.encoded(runtime_libraries))
    original_end = original_deadline()['deadline_monotonic_ns']
    end = execution_deadline()
    previous = signal.getsignal(signal.SIGALRM)
    ceiling = 'S07_CONTINUATION_ADMISSION_CEILING' if CONTINUATION is not None else 'S07_ORIGINAL_ADMISSION_CEILING'
    signal.signal(signal.SIGALRM, lambda n, f: (_ for _ in ()).throw(RuntimeError(ceiling)))
    signal.setitimer(signal.ITIMER_REAL, max(.001, (admission_deadline() - time.monotonic_ns()) / 10**9))
    success = False
    failure = None
    try:
        if continuing:
            phase(journey.capture, journey.roles, 'w03-s07-profile', 1)
        endpoints = read(root / 'endpoint-selection.json')
        shared.free_endpoints(endpoints['native'] + [endpoints['history']])
        journey.clock(resume=(root / 'clock').exists())
        journey.start_native()
        journey.until(journey.height, lambda h: h >= 2, 'S07_INITIAL_SIGNED_HISTORY', seconds=900)
        journey.history(2)
        journey.start_recovery_history(2)
        if continue_old_p or continue_restored:
            journey.services(2, (0, 1))
        elif continue_incoming:
            journey.services(1, (0, 1))
            before_q = read(root / 'q-before-incoming.json')
            journey.step('incoming-query', native_ready_gate='w03-s07-incoming')
        else:
            if not continue_setup:
                journey.step('create-p', 1)
            journey.services(1, (0,))
            journey.step('protect-p', 1)
            catalog_usage(root, 'p-only', ('p',))
            journey.step('capture-old', 1)
            old = read(root / 's07-capture-old.json')
            need(old['accounts'] == 1 and not (root / 'w/q').exists(), 'S07_GENUINE_P_ONLY_CAPTURE')
            immutable_p = fingerprint([root / 'w/p/original-kit', root / 'w/p/setup-command',
                                       root / 'provider-setup-plan-p', root / 'provider-setup-inputs-p'])
            save(root / 'p-before-q.json', immutable_p)
            forecast(root, 'create-q', 7200)
            journey.step('create-q', 1)
            journey.stop_services()
            journey.services(1, (0, 1))
            journey.step('protect-q', 1)
            need(fingerprint(list(map(Path, immutable_p))) == immutable_p, 'S07_P_ORIGINALS_CHANGED_WITH_Q')
            journey.step('capture-latest', 1)
            journey.step('initial', 1)
            catalog_usage(root, 'both-before-incoming', ('p', 'q'))
            save_public_contacts(root)
            before_q = fingerprint([root / 'w/q'])
            save(root / 'q-before-incoming.json', before_q)
            exact(root / 'q-financial-offline.json', base.encoded(dict(scope='S07 incoming without Q intake')))
            admitted(root, 'incoming')
            journey.step('incoming', native_ready_gate='w03-s07-incoming')
        incoming = read(root / 'results/incoming-submitted-retained.json')
        def included(tx):
            row = journey.api(1, 'get_payment_status', tx_id_hex=tx)
            return row.get('checkpoint_height') if row.get('status') == 'CHECKPOINTED' else None
        h1 = journey.until(lambda: included(incoming['transaction']), lambda h: h is not None,
                           'S07_INCOMING_INCLUDED', seconds=300)
        journey.until(journey.height, lambda h: h > h1 + 1, 'S07_INCOMING_SIGNED_SUCCESSOR', seconds=120)
        if continue_restored:
            pass  # Both actual restores/reopens already passed; retain them.
        elif continue_old_p:
            # Delivery continuation has also completed both retained history
            # publications. Its remaining-work estimate uses the measured
            # 11s setup, 15s snapshot, 79s intake and 169s payment continuation;
            # every estimate still adds the unchanged 600s cleanup reserve.
            forecast(root, resume_phase, 1250 if delivery_resume else 2400 if publication_resume else 3600)
            journey.step(resume_phase, CEC_NAM_PHASE_DEADLINE_NS=str(restore_end))
        else:
            journey.step('observe-p')
            need(fingerprint([root / 'w/q']) == before_q, 'S07_Q_INTAKE_BEFORE_LOSS')
            loss_boundary(journey)
            forecast(root, 'restore-p', 3600)
            journey.step('import-old-p')
            journey.step('restore-old-p')
        need(read(root / 'restored/p/owner-paths.json')['disk_reopened'] is True, 'S07_P_DISK_REOPEN')
        if not continue_restored:
            # Latest custody becomes visible only after the old-only restore passes.
            exact(root / 'latest-package-introduced.json', base.encoded(dict(old_p_restored=True)))
            journey.step('adopt-latest-p')
            forecast(root, 'restore-q', 1100)
            journey.step('import-latest-q')
            journey.step('restore-q')
        need(read(root / 'restored/q/owner-paths.json')['disk_reopened'] is True, 'S07_Q_DISK_REOPEN')
        # Discovery is complete. Only now supply the original retained payment
        # evidence to the independent final accounting join.
        exact(root / 'recovery-results/incoming-submitted-retained.json',
              (root / 'results/incoming-submitted-retained.json').read_bytes())
        forecast(root, 'onward', 900)
        journey.step('onward-cut', native_ready_gate='w03-s07-onward')
        need(read(root / 'recovery-results/onward-actual-response-cut.json')['client_result'] == 'UNKNOWN',
             'S07_ACTUAL_PROTECTED_REPLY_LOSS')
        journey.step('onward-query', native_ready_gate='w03-s07-onward')
        onward = read(root / 'recovery-results/onward-reopened-retained.json')
        h2 = journey.until(lambda: included(onward['transaction']), lambda h: h is not None,
                           'S07_ONWARD_INCLUDED', seconds=300)
        journey.until(journey.height, lambda h: h > h2 + 1, 'S07_ONWARD_SIGNED_SUCCESSOR', seconds=120)
        target = journey.height() - 1
        journey.step('intake-final-p', target)
        journey.step('intake-final-q', target)
        journey.step('accounting', target)
        need(read(root / 'recovery-results/w03-s07-accounting.json')['status'] == 'PASS', 'S07_FINAL_ACCOUNTING')
        need(set(read(root / 'recovery-results/catalog-usage-final.json')['accounts']) == {'p', 'q'},
             'S07_FINAL_ACTUAL_PROVIDER_USAGE')
        loss = read(root / 'device-loss.json')
        need(fingerprint(list(map(Path, loss['original_paths']))) == read(root / 'original-before-loss.json'),
             'S07_ORIGINAL_DEVICE_MUTATED_DURING_DENIAL')
        save(root / 'native-result.json', dict(status='PASS', incoming_height=h1, onward_height=h2,
             verified_cut=target, original_deadline_monotonic_ns=original_end,
             execution_deadline_monotonic_ns=end, continuation_sha256=CONTINUATION_SHA256, monetary_operations=2,
             account_restores=2, second_p_fence=False))
        success = True
    except BaseException as problem:
        failure = type(problem).__name__ + ': ' + str(problem)
        save(root / f'native-incomplete-{time.time_ns()}.json', dict(status='INCOMPLETE', failure=failure,
             original_deadline_monotonic_ns=original_end, execution_deadline_monotonic_ns=end,
             continuation_sha256=CONTINUATION_SHA256,
             financial_or_recovery_admitted=(root / 'financial-or-recovery-admission.json').exists()))
        raise
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)
        # Cleanup remains mandatory even after admission ends. It cannot grant
        # another financial/recovery operation or renew the original deadline.
        try:
            journey.lifecycle('w03-s07-native-stop', 'stop')
        finally:
            children = journey.capture.stop()
            journey.stop_clock.set()
            if journey.clock_thread is not None:
                journey.clock_thread.join(3)
            save(root / f'w03-s07-stop-{time.time_ns()}.json', dict(success=success, failure=failure,
                 owned_stop=children, clock_error=journey.clock_error,
                 original_deadline_monotonic_ns=original_end, execution_deadline_monotonic_ns=end,
                 continuation_sha256=CONTINUATION_SHA256,
                 cleanup_finished_monotonic_ns=time.monotonic_ns(), budget_exceeded=time.monotonic_ns() > end))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('preflight', 'prepare', 'run', 'phase', 'continue-incoming',
                                         'continue-old-p', 'continue-old-p-observer', 'continue-old-p-entropy',
                                         'continue-old-p-publication', 'continue-old-p-deliveries',
                                         'continue-restored-onward'))
    parser.add_argument('--root', type=Path, required=True)
    for name in ('roles', 'plan', 'engine-guard-candidate', 'correction', 'preflight-evidence', 'binary', 'continuation'):
        parser.add_argument('--' + name, type=Path)
    parser.add_argument('--phase')
    parser.add_argument('--owner-build')
    parser.add_argument('--coordinator-build')
    parser.add_argument('--height', type=int, default=1)
    args = parser.parse_args()
    preflight(args.root)
    base.ROOT = args.root
    if args.continuation is not None:
        select_continuation(args)
    if args.action == 'preflight':
        need(args.binary and args.preflight_evidence, 'S07_PREFLIGHT_BINARY_AND_OUTPUT')
        isolation_preflight(args.binary, args.preflight_evidence)
        print('PASS S07 actual denial and compiled profile preflight; live deadline not started')
    elif args.action == 'prepare':
        need(all(getattr(args, name) for name in ('roles', 'plan', 'engine_guard_candidate', 'preflight_evidence')),
             'S07_PREPARE_INPUTS')
        prepare(args)
    elif args.action == 'phase':
        journey = s06.Journey(original_deadline_ns=admission_deadline())
        phase(journey.capture, journey.roles, args.phase, args.height)
    else:
        run(args)


if __name__ == '__main__':
    signal.signal(signal.SIGTERM, lambda n, f: (_ for _ in ()).throw(SystemExit(128 + n)))
    main()
