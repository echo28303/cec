#!/usr/bin/env python3
"""Current isolated NAM owner journey using maintained lab, services and actors.

The Rust phase adapter drives ordinary owner interfaces. This supervisor only
owns local lifecycles, captured signed history and private fixture scheduling.
"""
from __future__ import annotations
import argparse
import base64
import hashlib
import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path
import re
import signal
import socket
import stat
import subprocess
import sys
import threading
import time

C = Path(__file__).resolve().parents[1]
MAIN = Path('/media/echo/WD4TB1/privacy_coin/cec')
MIXED_ROOT = MAIN / '.local/CEC-NAM/S07/run-03'
SUPPLY_ROOT = C / '.local/CEC-NAM/S08/integration-run-01'
FRESH_SUPPLY_ROOT = C / '.local/CEC-NAM/S08/integration-run-02'
SUPPLY_ROOTS = (SUPPLY_ROOT, FRESH_SUPPLY_ROOT)
ROOT = MIXED_ROOT
os.environ.setdefault('CEC_ARTIFACT_STORE', str(MAIN / '.local/artifact-store'))
SELECTOR = 'nam_payments_native::native_two_payment_phase'
_VALIDATED_BUILDS = {}
_SUPPLEMENTAL_ARCHIVE_VERIFIER_SELECTION = None
os.umask(0o077)


def need(value, code):
    if not value:
        raise RuntimeError(code)


def encoded(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()


def read(path):
    return json.loads(Path(path).read_bytes())


def put(path, raw):
    path = Path(path)
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, 'wb') as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())


def save(path, value):
    put(path, encoded(value))


def exact(path, raw):
    path = Path(path)
    if path.exists():
        need(path.is_file() and not path.is_symlink() and path.read_bytes() == raw,
             'RETAINED_BYTES_CHANGED')
    else:
        put(path, raw)


def sha(path):
    digest = hashlib.sha256()
    with Path(path).open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(block)
    return digest.hexdigest()


def module(name, path, immutable=None):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    value = importlib.util.module_from_spec(spec)
    if immutable is None:
        loader.exec_module(value)
    else:
        raw = immutable.read_bytes()
        need(hashlib.sha256(raw).hexdigest() == sha(path) == immutable.name,
             'EXECUTING_CONTROLLER_BYTES_CHANGED')
        # Execute the verified immutable bytes. The maintained source filename
        # supplies only the existing ROOT/checkpoint-helper location context.
        exec(compile(raw, str(path), 'exec'), value.__dict__)
    return value


def private_dir(path):
    path = Path(path)
    if not path.exists():
        path.mkdir(mode=0o700)
    need(path.is_dir() and not path.is_symlink() and path.resolve() == path
         and path.stat().st_uid == os.geteuid() and path.stat().st_mode & 0o777 == 0o700,
         'CANONICAL_PRIVATE_DIRECTORY')


def retained_handle_live(record):
    boot = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
    if record.get('boot_id', boot) != boot:
        return False
    try:
        fields = Path(f"/proc/{record['pid']}/stat").read_text().rsplit(')', 1)[1].split()
    except FileNotFoundError:
        return False
    return fields[0] != 'Z' and fields[19] == str(record['start_ticks'])


def require_pre_provider_enrollment(root):
    """Missing funding custody is permissible only before provider enrollment.

    This observation never creates a funding origin, clock or enrollment. Once
    any provider setup evidence exists, missing funding custody must refuse.
    """
    root = Path(root)
    markers = ['provider-plan', 'provider-setup-plan', 'provider-setup-inputs',
               'setup-result.json', 'p', 'q', 'r', 'service-a', 'service-b',
               'domain-a', 'domain-b', 'session-a', 'session-b', 'session-c']
    need(not any(os.path.lexists(root/name) for name in markers)
         and not any(root.glob('funding*')) and not any(root.glob('provider-*.plan')),
         'MISSING_FUNDING_CUSTODY_AFTER_PROVIDER_ENROLLMENT')
    for path in (root/'captures').glob('*/process.json'):
        record = read(path)
        need(record.get('label') != 'providers',
             'MISSING_FUNDING_CUSTODY_AFTER_OWNED_PROVIDER_ATTEMPT')


def validate_resume_clock(root):
    """Read-only current applicability check before native startup and ticking."""
    root = Path(root)
    origin = read(root/'clock-origin.json')['unix_seconds']
    raw = (root/'clock').read_bytes()
    need(type(origin) is int and origin > 0 and len(raw) == 8, 'RETAINED_CLOCK_REQUIRED')
    previous = int.from_bytes(raw, 'big')
    if os.path.lexists(root/'funding-origin'):
        funding = (root/'funding-origin').read_bytes()
        need(len(funding) == 8, 'RETAINED_FUNDING_ORIGIN_REQUIRED')
        funding_origin = int.from_bytes(funding, 'big')
    else:
        require_pre_provider_enrollment(root)
        funding_origin = 100
    now = 100+int(time.time()-origin)
    need(now >= previous, 'CLOCK_REWIND')
    need(now < funding_origin+read(root/'limits.json')['funded_seconds'], 'FINITE_SERVICE_HORIZON')
    return origin, previous


def coordinator_available(record):
    # Availability only: current startup already authenticates provider HEADs
    # and inventories. Wallet operations retain their own authority guards.
    need('boot_id' in record, 'OWNED_COORDINATOR_BOOT_ID_REQUIRED')
    if not retained_handle_live(record):
        return False
    owned_sockets = set()
    for descriptor in (Path('/proc')/str(record['pid'])/'fd').iterdir():
        try:
            target = os.readlink(descriptor)
        except FileNotFoundError:
            continue
        if target.startswith('socket:[') and target.endswith(']'):
            owned_sockets.add(target[8:-1])
    listening = []
    for line in Path('/proc/net/unix').read_text().splitlines()[1:]:
        fields = line.split(maxsplit=7)
        if (len(fields) == 8 and int(fields[3], 16) & 0x10000
                and fields[4] == '0001' and fields[6] in owned_sockets):
            parent_fd = re.fullmatch(r'/proc/self/fd/([0-9]+)/c\.sock', fields[7])
            if parent_fd is not None:
                listening.append((int(parent_fd[1]), fields[6]))
    for name in ['p', 'q', 'r']:
        parent = ROOT/name
        info = parent.lstat()
        need(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid()
             and info.st_mode & 0o7777 == 0o700 and parent.resolve() == parent,
             'PRIVATE_COORDINATOR_SOCKET_PARENT_REQUIRED')
        endpoint = parent/'c.sock'
        try:
            socket_info = endpoint.lstat()
        except FileNotFoundError:
            return False
        need(stat.S_ISSOCK(socket_info.st_mode) and socket_info.st_uid == os.geteuid()
             and socket_info.st_mode & 0o7777 == 0o600, 'PRIVATE_COORDINATOR_SOCKET_REQUIRED')
        matched = False
        for descriptor, _socket_inode in listening:
            parent_handle = Path('/proc')/str(record['pid'])/'fd'/str(descriptor)
            try:
                target = os.readlink(parent_handle)
                opened = parent_handle.stat()
            except FileNotFoundError:
                continue
            if target != str(parent):
                continue
            need(stat.S_ISDIR(opened.st_mode) and opened.st_uid == os.geteuid()
                 and opened.st_mode & 0o7777 == 0o700
                 and (opened.st_dev, opened.st_ino) == (info.st_dev, info.st_ino),
                 'OWNED_COORDINATOR_PARENT_HANDLE_REQUIRED')
            # The kernel listener inode already belongs to this retained
            # process. Its still-live parent descriptor must remain the exact
            # logical endpoint directory, rather than a serialized alias.
            current = parent_handle.stat()
            need((current.st_dev, current.st_ino) == (info.st_dev, info.st_ino)
                 and os.readlink(parent_handle) == str(parent),
                 'OWNED_COORDINATOR_PARENT_HANDLE_CHANGED')
            matched = True
            break
        if not matched:
            return False
    return retained_handle_live(record)


def stopped_owned_handles(run):
    need(not any(retained_handle_live(row) for row in run.processes()),
         'RETAINED_NATIVE_HANDLE_STILL_LIVE')
    captures = [read(path) for path in (ROOT/'captures').glob('*/process.json')]
    need(not any(retained_handle_live(row) for row in captures), 'RETAINED_CAPTURE_HANDLE_STILL_LIVE')
    groups = {int(row['pid']): int(row['start_ticks']) for row in captures}
    for path in Path('/proc').glob('[0-9]*/stat'):
        try:
            fields = path.read_text().rsplit(')', 1)[1].split()
        except FileNotFoundError:
            continue
        group = int(fields[2])
        need(not (fields[0] != 'Z' and group in groups and int(fields[3]) == group
                  and int(fields[19]) >= groups[group]), 'RETAINED_CHILD_GROUP_STILL_LIVE')


class Capture:
    def __init__(self, parent):
        self.parent = Path(parent)
        private_dir(self.parent)
        self.children = []

    def retained_native_ready_parent(self, label):
        prior = [path for path in self.parent.iterdir()
                 if path.name == label or (path.name.startswith(label+'-')
                    and path.name[len(label)+1:].isdigit())]
        deadlines = set()
        for folder in prior:
            path = folder / 'native-ready-parent.json'
            need(path.is_file(), 'RETAINED_NATIVE_READY_PARENT_UNAVAILABLE')
            info = path.lstat()
            need(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
                 and stat.S_IMODE(info.st_mode) == 0o600 and info.st_size <= 4096,
                 'RETAINED_NATIVE_READY_PARENT_INVALID')
            record = read(path)
            need(record.get('schema') == 'cec-nam-native-ready-parent-v1'
                 and record.get('boot_id') == Path('/proc/sys/kernel/random/boot_id').read_text().strip()
                 and record.get('label') == label and record.get('capture') == folder.name
                 and record.get('captures_directory') == str(self.parent.resolve())
                 and type(record.get('deadline_monotonic_ns')) is int,
                 'RETAINED_NATIVE_READY_PARENT_INVALID')
            deadlines.add(record['deadline_monotonic_ns'])
        need(len(deadlines) <= 1, 'RETAINED_NATIVE_READY_PARENT_CHANGED')
        return next(iter(deadlines)) if deadlines else None

    def spawn(self, label, argv, env=None, pass_fds=(), native_ready_deadline_ns=None):
        folder = self.parent / label
        ordinal = 1
        while folder.exists():
            ordinal += 1
            folder = self.parent / f'{label}-{ordinal:02}'
        private_dir(folder)
        if native_ready_deadline_ns is not None:
            # Retain the actual admitted parent before the child can act. A
            # continuation may reuse this value; this record grants no renewal.
            save(folder / 'native-ready-parent.json', {
                'schema': 'cec-nam-native-ready-parent-v1',
                'boot_id': Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
                'label': label, 'capture': folder.name,
                'captures_directory': str(self.parent.resolve()),
                'deadline_monotonic_ns': native_ready_deadline_ns,
            })
        out = (folder / 'stdout').open('xb')
        err = (folder / 'stderr').open('xb')
        try:
            process = subprocess.Popen(list(map(str, argv)), cwd=C, env=env,
                                       stdin=subprocess.DEVNULL, stdout=out, stderr=err,
                                       start_new_session=True, pass_fds=pass_fds)
        finally:
            out.close()
            err.close()
        ticks = Path(f'/proc/{process.pid}/stat').read_text().rsplit(')', 1)[1].split()[19]
        record = {'pid': process.pid, 'start_ticks': ticks,
                  'boot_id': Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
                  'label': label, 'capture': folder.name,
                  'argv': list(map(str, argv))}
        save(folder / 'process.json', record)
        self.children.append((process, folder, record))
        return process, folder

    def call(self, label, argv, env=None, timeout=300, native_ready=None, native_ready_deadline_ns=None):
        parent = child = None
        parent_seconds = 7200 if ROOT == FRESH_SUPPLY_ROOT else 1800
        if native_ready and native_ready_deadline_ns is None:
            native_ready_deadline_ns = self.retained_native_ready_parent(label)
        if native_ready_deadline_ns is not None:
            remaining_ns = native_ready_deadline_ns-time.monotonic_ns() if type(native_ready_deadline_ns) is int else 0
            need(0 < remaining_ns <= min(timeout, parent_seconds)*1_000_000_000,
                 'EXPLICIT_ORIGINAL_NATIVE_READY_PARENT_REQUIRED')
            deadline_ns = native_ready_deadline_ns
        else:
            deadline_ns = time.monotonic_ns()+min(timeout, parent_seconds)*1_000_000_000 if native_ready else None
        deadline = deadline_ns/1_000_000_000 if deadline_ns is not None else None
        launch_env = dict(os.environ if env is None else env)
        for name in ['CEC_NAM_NATIVE_READY_FD', 'CEC_NAM_NATIVE_READY_DEADLINE_NS']:
            launch_env.pop(name, None)
        if native_ready:
            parent, child = socket.socketpair()
            launch_env['CEC_NAM_NATIVE_READY_FD'] = str(child.fileno())
            launch_env['CEC_NAM_NATIVE_READY_DEADLINE_NS'] = str(deadline_ns)
        try:
            process, folder = self.spawn(label, argv, launch_env,
                                         () if child is None else (child.fileno(),),
                                         native_ready_deadline_ns=deadline_ns)
        except BaseException:
            if parent is not None:
                parent.close()
            raise
        finally:
            if child is not None:
                child.close()
        try:
            if parent is not None:
                while True:
                    need(process.poll() is None, 'NATIVE_READY_OWNER_TERMINATED')
                    remaining = deadline-time.monotonic()
                    need(remaining > 0, 'ORIGINAL_NATIVE_READY_PARENT_EXPIRED')
                    parent.settimeout(min(.25, remaining))
                    try:
                        ready = parent.recv(1)
                    except socket.timeout:
                        continue
                    if ready == b'':
                        # Let the failed owner finish its closed diagnostic and
                        # actor report before cleanup sends a signal. EOF still
                        # refuses the handoff and never starts native services.
                        try:
                            process.wait(timeout=min(2, max(.001, deadline-time.monotonic())))
                        except subprocess.TimeoutExpired:
                            pass
                    need(ready == b'R', 'NATIVE_READY_HANDOFF_REFUSED')
                    break
                native_ready(deadline)
                need(time.monotonic_ns() < deadline_ns, 'ORIGINAL_NATIVE_READY_PARENT_EXPIRED')
                parent.settimeout(deadline-time.monotonic())
                parent.sendall(b'G')
            code = process.wait(timeout=timeout if deadline is None else max(.001, deadline-time.monotonic()))
        except BaseException as error:
            if parent is not None:
                parent.close()  # EOF refuses before TCP if native startup failed.
            self.stop_one(process)
            save(folder/'wait.json', {'timed_out': isinstance(error, subprocess.TimeoutExpired),
                 'actual_exit': process.returncode, 'native_ready_handoff': native_ready is not None})
            if isinstance(error, subprocess.TimeoutExpired):
                raise RuntimeError('OWNED_PHASE_TIMEOUT_QUERY_RETAINED_STATE_BEFORE_CONTINUATION') from None
            raise
        finally:
            if parent is not None:
                parent.close()
        save(folder / 'wait.json', {'timed_out': False, 'actual_exit': code})
        need(code == 0, f'PHASE_FAILED_{label}')
        return folder

    def stop_one(self, process):
        if process.poll() is not None:
            return
        record = next(row for child, _, row in self.children if child is process)
        ticks = Path(f'/proc/{process.pid}/stat').read_text().rsplit(')', 1)[1].split()[19]
        need(ticks == record['start_ticks'], 'OWNED_PROCESS_IDENTITY_CHANGED')
        os.killpg(process.pid, signal.SIGTERM)
        try:
            process.wait(timeout=20)
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait(timeout=10)

    def stop(self):
        rows = []
        for process, _, record in reversed(self.children):
            self.stop_one(process)
            rows.append({'label': record['label'], 'pid': process.pid,
                         'actual_exit': process.returncode if process.returncode >= 0 else None,
                         'actual_signal': -process.returncode if process.returncode < 0 else None})
        return rows


def phase(capture, roles, name, height=1, current_discovery_selection=None, native_ready=None, native_ready_deadline_ns=None, owner_authorized_recovery_attempt=None, owner_recovery_artifact_correction=None, owner_rotation_recovery_attempt=None, owner_rotation_startup_reissue_attempt=None):
    if name == 'supply-recover-2':
        need(ROOT == FRESH_SUPPLY_ROOT and owner_authorized_recovery_attempt is not None
             and owner_authorized_recovery_attempt.get('command') == 'bf4a8b921b1f90dcff271e9dc348d41e'
             and owner_authorized_recovery_attempt.get('request_sha256') == 'c918aee7a935b1b74f080df757ed7ef35b1097d57a350af43b76b7e0cb222df8'
             and native_ready is not None
             and native_ready_deadline_ns == owner_authorized_recovery_attempt.get('deadline_monotonic_ns'),
             'EXPLICIT_OWNER_AUTHORIZED_RECOVERY_CALL_REQUIRED')
    if name in ('supply-recover-7', 'supply-reissue-7'):
        reissue = name == 'supply-reissue-7'
        supplied_attempt = owner_rotation_startup_reissue_attempt if reissue else owner_rotation_recovery_attempt
        stem = 'owner-authorized-rotation7-startup-reissue' if reissue else 'owner-authorized-rotation7-recovery'
        schema_stem = 'cec-nam-exact-rotation7-startup-reissue' if reissue else 'cec-nam-exact-rotation7-recovery'
        need(ROOT == FRESH_SUPPLY_ROOT and height == 30
             and type(supplied_attempt) is dict
             and (owner_rotation_recovery_attempt is None if reissue else owner_rotation_startup_reissue_attempt is None)
             and owner_authorized_recovery_attempt is None
             and owner_recovery_artifact_correction is None
             and native_ready is not None and _SUPPLEMENTAL_ARCHIVE_VERIFIER_SELECTION is not None,
             'EXPLICIT_PHASE_ONLY_ROTATION_RECOVERY_REQUIRED')
        attempt = read(ROOT/f'{stem}-attempt.json')
        proposal = ROOT/f'{stem}-proposal.json'
        decision = ROOT/f'{stem}-decision.json'
        approval = read(decision)
        need(attempt == supplied_attempt
             and attempt.get('schema') == f'{schema_stem}-attempt-v1'
             and attempt.get('command') == 'cfc4740bc9c41ebc24d075b3e9b4b1f7'
             and attempt.get('native_command') == '06aa4c12a272f258c00a02074e113f3fca1e3da2e0bad0eca188c2dc5b47dfc8'
             and attempt.get('request_sha256') == 'bebed9aaff9304236d57415bd7392390d470f4acdd04f5567ea265ede19653c6'
             and attempt.get('proposal_sha256') == sha(proposal)
             and attempt.get('decision_sha256') == sha(decision)
             and approval.get('schema') == f'{schema_stem}-decision-v1'
             and approval.get('proposal_sha256') == sha(proposal)
             and approval.get('authorization') == ('one_exact_startup_permit_reissue_accepting_retained_consumption_and_prior_signing_uncertainty' if reissue else 'one_exact_rotation_resign_accepting_prior_signing_uncertainty')
             and attempt.get('proof_seconds') == 1800 and attempt.get('attempt_seconds') == 7200
             and attempt.get('boot_id') == Path('/proc/sys/kernel/random/boot_id').read_text().strip()
             and type(attempt.get('issued_monotonic_ns')) is int
             and type(attempt.get('deadline_monotonic_ns')) is int
             and attempt['issued_monotonic_ns'] + 7200*1_000_000_000 == attempt['deadline_monotonic_ns']
             and attempt['issued_monotonic_ns'] <= time.monotonic_ns() < attempt['deadline_monotonic_ns']
             and native_ready_deadline_ns == attempt['deadline_monotonic_ns']
             and roles['wallet_test']['sha256_hex'] == attempt.get('owner_executable_sha256')
             and roles['verifier']['sha256_hex'] == attempt.get('original_verifier_sha256')
             and roles['supplemental_verifier']['sha256_hex'] == attempt.get('supplemental_verifier_sha256'),
             'EXACT_FRESH_ROTATION_DECISION_ATTEMPT_AND_ARTIFACTS_REQUIRED')
        if reissue:
            disposition = read(proposal)
            need(sha(proposal) == 'be526859520c0fe05a698a8ef9228e3f7664be3c41565d1105e93a83298b05a3'
                 and sha(decision) == 'ce3f97fa7f9e6e443e1525f732a0db85205e3e57844a86201a6deacdaf8f516e'
                 and sha(ROOT/f'{stem}-owner-receipt.json') == '63c522e1e39ccaec40e853b8b6bf91c8376e0a4b26d1f6bdf66060660cab1097'
                 and disposition.get('schema') == f'{schema_stem}-proposal-v1'
                 and disposition.get('command') == attempt['command']
                 and disposition.get('native_command') == attempt['native_command']
                 and disposition.get('request_sha256') == attempt['request_sha256']
                 and disposition.get('proof_seconds') == 1800
                 and disposition.get('prospective_attempt_seconds') == 7200
                 and disposition.get('original_signing_uncertainty_preserved') is True
                 and disposition.get('new_signing_worker_in_failed_start') is False
                 and disposition.get('limited_by_original_signed_policy_horizons') is True
                 and disposition.get('predecessor_grant_sha256') == sha(ROOT/'owner-authorized-rotation7-recovery-grant.json') == '18094367fec4a220dc48ae605b52ff26ee25338ade6de188fcd14f9c35132278'
                 and disposition.get('retained_decision_sha256') == sha(ROOT/'owner-authorized-rotation7-recovery-decision.json')
                 and disposition.get('retained_attempt_sha256') == sha(ROOT/'owner-authorized-rotation7-recovery-attempt.json')
                 and disposition.get('failed_start_stop_sha256') == sha(MAIN/'.local/CEC-NAM/S08/integration-checks/rotation7-owner-authorized-signing-continuation-02-stop.json') == '785d41fb5256e4f69d40dd8cd6efbad48c9ac8fc77a255d5eb97fe9b3d870a7f',
                 'EXACT_RETAINED_STARTUP_REISSUE_OWNER_DISPOSITION_REQUIRED')
            build_id = attempt.get('owner_build_id')
            need(isinstance(build_id, str) and len(build_id) == 64
                 and all(c in '0123456789abcdef' for c in build_id), 'EXACT_REISSUE_OWNER_BUILD_REQUIRED')
            selected = read(ROOT/f'owner-selection-{build_id}.json')
            supplemental = read(_SUPPLEMENTAL_ARCHIVE_VERIFIER_SELECTION)
            runtime = read(ROOT/'runtime.json')
            need(selected.get('schema') == 'cec-nam-owner-selection-v1'
                 and selected.get('owner_build_id') == build_id
                 and selected.get('wallet_test') == roles['wallet_test']
                 and selected.get('original_runtime_sha256') == sha(ROOT/'runtime.json')
                 and selected.get('native_manifest_sha256') == sha(Path(runtime['native_directory'])/'manifest.json')
                 and runtime['roles']['verifier'] == roles['verifier']
                 and supplemental.get('original_runtime_sha256') == sha(ROOT/'runtime.json')
                 and supplemental.get('native_manifest_sha256') == selected.get('native_manifest_sha256')
                 and supplemental.get('original_verifier_sha256') == attempt['original_verifier_sha256']
                 and supplemental.get('supplemental_verifier') == roles['supplemental_verifier']
                 and attempt['original_verifier_sha256'] != attempt['supplemental_verifier_sha256'],
                 'EXACT_REISSUE_SELECTED_OWNER_AND_ORIGINAL_AND_SUPPLEMENTAL_VERIFIER_REQUIRED')
    else:
        need(owner_rotation_recovery_attempt is None and owner_rotation_startup_reissue_attempt is None,
             'ROTATION_RECOVERY_PHASE_ONLY')
    env = {**os.environ, 'RAYON_NUM_THREADS': '4', 'RUST_TEST_THREADS': '1',
           'CEC_NAM_PAYMENTS_PHASE': name, 'CEC_NAM_PAYMENTS_HEIGHT': str(height),
           'CEC_NAM_PAYMENTS_ROOT': str(ROOT)}
    env.pop('CEC_NAM_CURRENT_DISCOVERY_SELECTION', None)
    env.pop('CEC_NAM_ARCHIVE_VERIFIER_SELECTION', None)
    env.pop('CEC_NAM_SUPPLEMENTAL_ARCHIVE_VERIFIER_SELECTION', None)
    env.pop('CEC_NAM_OWNER_RECOVERY_ARTIFACT_CORRECTION', None)
    env.pop('CEC_NAM_ROTATION_RECOVERY_ATTEMPT', None)
    env.pop('CEC_NAM_ROTATION_STARTUP_REISSUE_ATTEMPT', None)
    if name == 'supply-recover-7':
        env['CEC_NAM_ROTATION_RECOVERY_ATTEMPT'] = str(ROOT/'owner-authorized-rotation7-recovery-attempt.json')
    if name == 'supply-reissue-7':
        env['CEC_NAM_ROTATION_STARTUP_REISSUE_ATTEMPT'] = str(ROOT/'owner-authorized-rotation7-startup-reissue-attempt.json')
    if owner_recovery_artifact_correction is not None:
        need(name == 'supply-recover-2' and owner_authorized_recovery_attempt is not None,
             'EXPLICIT_RECOVERY_ARTIFACT_CORRECTION_PHASE_REQUIRED')
        env['CEC_NAM_OWNER_RECOVERY_ARTIFACT_CORRECTION'] = str(owner_recovery_artifact_correction)
    if _SUPPLEMENTAL_ARCHIVE_VERIFIER_SELECTION is not None:
        env['CEC_NAM_SUPPLEMENTAL_ARCHIVE_VERIFIER_SELECTION'] = str(_SUPPLEMENTAL_ARCHIVE_VERIFIER_SELECTION)
    if current_discovery_selection is not None:
        env['CEC_NAM_CURRENT_DISCOVERY_SELECTION'] = str(current_discovery_selection)
    if name == 'contacts':
        env['CEC_NAM_PAYMENTS_CONTACT_TRACE'] = '1'
    folder = capture.call(name, [roles['wallet_test']['path'], SELECTOR, '--ignored',
                                '--exact', '--nocapture', '--test-threads=1'], env,
                          7200 if ROOT == FRESH_SUPPLY_ROOT else 2400, native_ready=native_ready,
                          native_ready_deadline_ns=native_ready_deadline_ns)
    stdout = (folder / 'stdout').read_bytes()
    need(b'1 passed; 0 failed; 0 ignored' in stdout and b'NAM_S07_PHASE_PASS' in stdout,
         'NONZERO_CURRENT_PHASE_REQUIRED')
    return folder


def select_owner(runtime, build_id=None):
    """Select one corrected owner executable; all retained service pins stay exact."""
    roles = dict(runtime['roles'])
    if build_id is None:
        return roles
    need(len(build_id) == 64 and all(c in '0123456789abcdef' for c in build_id),
         'EXACT_OWNER_BUILD_ID_REQUIRED')
    artifact = module('nam_payments_owner_artifacts', C/'scripts/cec_artifacts.py')
    store = artifact.Store()
    need(store.root == MAIN/'.local/artifact-store', 'CANONICAL_OWNER_ARTIFACT_STORE_REQUIRED')
    selected, build = store.select(build_id)
    need(selected == build_id and set(build['roles']) == {'wallet_test'},
         'EXACT_SINGLE_OWNER_ROLE_REQUIRED')
    original_runtime = sha(ROOT/'runtime.json')
    native_manifest = sha(Path(runtime['native_directory'])/'manifest.json')
    need(build['provenance'].get('original_runtime_sha256') == original_runtime
         and build['provenance'].get('native_manifest_sha256') == native_manifest,
         'OWNER_CORRECTION_ORIGINAL_CONTEXT_REQUIRED')
    row = build['roles']['wallet_test']
    # Store.select validated the real object in this controller startup. Child
    # launch uses that exact immutable object, not an allow flag read from JSON.
    owner = {'path': str(store.object(row['sha256'])), 'sha256_hex': row['sha256']}
    exact(ROOT/f'owner-selection-{build_id}.json', encoded({
        'schema': 'cec-nam-owner-selection-v1', 'owner_build_id': build_id,
        'original_runtime_sha256': original_runtime, 'native_manifest_sha256': native_manifest,
        'wallet_test': owner}))
    roles['wallet_test'] = owner
    return roles


def validated_build_selection(store, build_id):
    """Reuse this process's actual immutable Store.select result, never a saved flag."""
    canonical = store.root.resolve(strict=True)
    need(canonical == store.root, 'CANONICAL_VALIDATED_BUILD_STORE_REQUIRED')
    key = (str(canonical), build_id)
    if key not in _VALIDATED_BUILDS:
        _VALIDATED_BUILDS[key] = store.select(build_id)
    return _VALIDATED_BUILDS[key]


def select_archive_verifier(runtime, roles, build_id=None):
    """Add the explicitly named current auditor alongside the original retained verifier."""
    global _SUPPLEMENTAL_ARCHIVE_VERIFIER_SELECTION
    _SUPPLEMENTAL_ARCHIVE_VERIFIER_SELECTION = None
    if build_id is None:
        return roles
    need(ROOT == FRESH_SUPPLY_ROOT and isinstance(build_id, str) and len(build_id) == 64
         and all(c in '0123456789abcdef' for c in build_id), 'EXACT_ARCHIVE_VERIFIER_BUILD_REQUIRED')
    artifact = module('nam_payments_verifier_artifacts', C/'scripts/cec_artifacts.py')
    store = artifact.Store()
    need(store.root == MAIN/'.local/artifact-store', 'CANONICAL_ARCHIVE_VERIFIER_STORE_REQUIRED')
    selected, build = validated_build_selection(store, build_id)
    need(selected == build_id and set(build['roles']) == {'verifier'}, 'EXACT_SINGLE_ARCHIVE_VERIFIER_ROLE_REQUIRED')
    bindings = {'original_runtime_sha256': sha(ROOT/'runtime.json'),
                'native_manifest_sha256': sha(Path(runtime['native_directory'])/'manifest.json'),
                'original_verifier_sha256': runtime['roles']['verifier']['sha256_hex']}
    need(isinstance(build['provenance'], dict)
         and all(build['provenance'].get(name) == digest for name, digest in bindings.items()),
         'ARCHIVE_VERIFIER_ORIGINAL_CONTEXT_REQUIRED')
    need(build['provenance'].get('features') == ['pndr-local-network-candidate'],
         'ARCHIVE_VERIFIER_CURRENT_WORKFLOW_AUDIT_FEATURE_REQUIRED')
    row = build['roles']['verifier']
    verifier = {'path': str(store.object(row['sha256'])), 'sha256_hex': row['sha256']}
    path = ROOT/f'supplemental-archive-verifier-selection-{build_id}.json'
    exact(path, encoded({'schema': 'cec-nam-supplemental-archive-verifier-selection-v1',
                        'archive_verifier_build_id': build_id, **bindings, 'supplemental_verifier': verifier}))
    _SUPPLEMENTAL_ARCHIVE_VERIFIER_SELECTION = path
    return {**roles, 'supplemental_verifier': verifier}


def select_provider_daemon(runtime, build_id=None):
    """Select only the local daemon server, preserving every enrolled client pin."""
    if build_id is None:
        return runtime['coordinator']
    need(len(build_id) == 64 and all(c in '0123456789abcdef' for c in build_id),
         'EXACT_PROVIDER_DAEMON_BUILD_ID_REQUIRED')
    artifact = module('nam_payments_daemon_artifacts', C/'scripts/cec_artifacts.py')
    store = artifact.Store()
    need(store.root == MAIN/'.local/artifact-store', 'CANONICAL_PROVIDER_DAEMON_STORE_REQUIRED')
    selected, build = validated_build_selection(store, build_id)
    need(selected == build_id and set(build['roles']) == {'provider'},
         'EXACT_SINGLE_PROVIDER_DAEMON_ROLE_REQUIRED')
    bindings = {'original_runtime_sha256': sha(ROOT/'runtime.json'),
                'native_manifest_sha256': sha(Path(runtime['native_directory'])/'manifest.json'),
                'provider_plan_sha256': sha(ROOT/'provider-plan')}
    need(isinstance(build['provenance'], dict)
         and all(build['provenance'].get(name) == digest for name, digest in bindings.items()),
         'PROVIDER_DAEMON_ORIGINAL_CONTEXT_REQUIRED')
    row = build['roles']['provider']
    # Reuse this startup's actual Store.select result. start_providers retains
    # its independent current executable-byte check immediately before launch.
    daemon = {'path': str(store.object(row['sha256'])), 'sha256_hex': row['sha256']}
    exact(ROOT/f'provider-daemon-selection-{build_id}.json', encoded({
        'schema': 'cec-nam-provider-daemon-selection-v1', 'provider_daemon_build_id': build_id,
        'role': 'local_provider_daemon_server', **bindings, 'daemon': daemon,
        'retained_provider_client': runtime['roles']['provider']}))
    return daemon


def select_pre_enrollment_workers(runtime, roles, build_id=None):
    """Select the exact repaired initial archive/provider pair, once before enrollment."""
    path = ROOT/'pre-enrollment-worker-selection.json'
    previous = None
    if os.path.lexists(path):
        info = path.lstat()
        need(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
             and info.st_mode & 0o777 == 0o600 and info.st_nlink == 1
             and 0 < info.st_size <= 65536, 'BOUNDED_PRIVATE_INITIAL_WORKER_SELECTION')
        previous = read(path)
    if previous is not None:
        need(isinstance(previous, dict) and previous.get('schema') == 'cec-nam-pre-enrollment-workers-v1',
             'PRE_ENROLLMENT_SELECTION_SCHEMA')
        if build_id is None:
            build_id = previous.get('worker_build_id')
        need(build_id == previous.get('worker_build_id'), 'RETAINED_INITIAL_WORKER_SELECTION_CHANGED')
    if build_id is None:
        return roles
    need(ROOT == SUPPLY_ROOT and isinstance(build_id, str) and len(build_id) == 64
         and all(c in '0123456789abcdef' for c in build_id), 'EXACT_INITIAL_WORKER_BUILD_REQUIRED')
    artifact = module('nam_payments_initial_worker_artifacts', C/'scripts/cec_artifacts.py')
    store = artifact.Store()
    need(store.root == MAIN/'.local/artifact-store', 'CANONICAL_INITIAL_WORKER_STORE_REQUIRED')
    selected, build = store.select(build_id)
    need(selected == build_id and set(build['roles']) == {'archive', 'provider'},
         'EXACT_PRE_ENROLLMENT_ARCHIVE_PROVIDER_PAIR_REQUIRED')
    bindings = {'original_runtime_sha256': sha(ROOT/'runtime.json'),
                'native_manifest_sha256': sha(Path(runtime['native_directory'])/'manifest.json'),
                'original_archive_sha256': runtime['roles']['archive']['sha256_hex'],
                'original_provider_sha256': runtime['roles']['provider']['sha256_hex']}
    need(isinstance(build['provenance'], dict)
         and all(build['provenance'].get(name) == digest for name, digest in bindings.items()),
         'INITIAL_WORKERS_ORIGINAL_CONTEXT_REQUIRED')
    workers = {name: {'path': str(store.object(row['sha256'])), 'sha256_hex': row['sha256']}
               for name, row in build['roles'].items()}
    record = {'schema': 'cec-nam-pre-enrollment-workers-v1', 'worker_build_id': build_id,
              **bindings, 'original_archive': runtime['roles']['archive'],
              'original_provider': runtime['roles']['provider'], 'roles': workers}
    if previous is None:
        # The owner helper separately authenticates encrypted wallet contents and
        # the retained setup command before accepting the archive-pin transition.
        absent = ['provider-plan', 'provider-setup-plan', 'setup-result.json',
                  'supply-provisioned.json', 'contacts-result.json', 'p', 'q', 'r']
        absent += [f'w/{name}/{item}' for name in ['p', 'q', 'r'] for item in
                   ['recovery-backend', 'identity-ready', 'receive-key.cipher', 'change-key.cipher',
                    'owner-authorities', 'receive-bundle', 'change-bundle', 'setup-archive-selection',
                    'original-kit', 'saved-kit-exported', 'saved-kit-checked']]
        need(all(not os.path.lexists(ROOT/item) for item in absent),
             'INITIAL_WORKER_SELECTION_REQUIRES_NO_ENROLLMENT_OR_PROTECTION')
    exact(path, encoded(record))
    selected_roles = dict(roles)
    selected_roles.update(workers)
    return selected_roles


def select_current_discovery(runtime, roles, build_id=None):
    """Select only the maintained read-only current-discovery worker seam."""
    path = ROOT/'current-discovery-selection.json'
    previous = None
    if os.path.lexists(path):
        info = path.lstat()
        need(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
             and info.st_mode & 0o777 == 0o600 and info.st_nlink == 1
             and 0 < info.st_size <= 65536, 'BOUNDED_PRIVATE_CURRENT_DISCOVERY_SELECTION')
        previous = read(path)
        need(isinstance(previous, dict) and previous.get('schema') == 'cec-nam-current-discovery-selection-v1',
             'CURRENT_DISCOVERY_SELECTION_SCHEMA')
        if build_id is None:
            build_id = previous.get('discovery_build_id')
        if build_id != previous.get('discovery_build_id'):
            # An explicit code repair gets its own immutable record. The
            # original fixed selection remains retained and stays the default.
            path = ROOT/f'current-discovery-selection-{build_id}.json'
    if build_id is None:
        return
    need(ROOT == SUPPLY_ROOT and isinstance(build_id, str) and len(build_id) == 64
         and all(c in '0123456789abcdef' for c in build_id), 'EXACT_CURRENT_DISCOVERY_BUILD_REQUIRED')
    bindings = {'original_runtime_sha256': sha(ROOT/'runtime.json'),
                'native_manifest_sha256': sha(Path(runtime['native_directory'])/'manifest.json'),
                'pre_enrollment_selection_sha256': sha(ROOT/'pre-enrollment-worker-selection.json'),
                'provider_plan_sha256': sha(ROOT/'provider-plan'),
                'original_provider_sha256': roles['provider']['sha256_hex']}
    artifact = module('nam_payments_current_discovery_artifacts', C/'scripts/cec_artifacts.py')
    store = artifact.Store()
    need(store.root == MAIN/'.local/artifact-store', 'CANONICAL_CURRENT_DISCOVERY_STORE_REQUIRED')
    selected, build = validated_build_selection(store, build_id)
    need(selected == build_id and set(build['roles']) == {'provider'}, 'EXACT_CURRENT_DISCOVERY_ROLE_REQUIRED')
    need(isinstance(build['provenance'], dict)
         and all(build['provenance'].get(name) == digest for name, digest in bindings.items()),
         'CURRENT_DISCOVERY_ORIGINAL_CONTEXT_REQUIRED')
    row = build['roles']['provider']
    worker = {'path': str(store.object(row['sha256'])), 'sha256_hex': row['sha256']}
    exact(path, encoded({'schema': 'cec-nam-current-discovery-selection-v1',
                        'discovery_build_id': build_id, **bindings, 'current_discovery': worker}))
    return path if path.name != 'current-discovery-selection.json' else None


def select_controller(runtime, build_id):
    if build_id is None:
        return None, None, None
    need(ROOT in SUPPLY_ROOTS and len(build_id) == 64
         and all(c in '0123456789abcdef' for c in build_id), 'EXACT_CONTROLLER_BUILD_REQUIRED')
    artifact = module('nam_payments_controller_artifacts', C/'scripts/cec_artifacts.py')
    store = artifact.Store()
    need(store.root == MAIN/'.local/artifact-store', 'CANONICAL_CONTROLLER_STORE_REQUIRED')
    selected, build = validated_build_selection(store, build_id)
    need(selected == build_id and set(build['roles']) == {'controller'}, 'EXACT_CONTROLLER_ROLE_REQUIRED')
    native = Path(runtime['native_directory'])
    manifest = read(native/'manifest.json')
    expected = {'native_manifest_sha256': sha(native/'manifest.json'), 'run_id': manifest['run_id'],
                'original_generator_sha256': manifest['binaries']['generator']['sha256'],
                'original_driver_sha256': manifest['binaries']['driver']['sha256'],
                'original_runtime_sha256': sha(ROOT/'runtime.json')}
    need(isinstance(build['provenance'], dict)
         and all(build['provenance'].get(key) == value for key, value in expected.items()),
         'CONTROLLER_ORIGINAL_CONTEXT_REQUIRED')
    row = build['roles']['controller']
    need(sha(C/'scripts/cec-lab') == row['sha256'], 'REVIEWED_CURRENT_CONTROLLER_REQUIRED')
    return build_id, build, store.object(row['sha256'])


def select_owner_authorized_mint_c_recovery_attempt(args):
    if not args.owner_authorized_mint_c_recovery:
        return None
    need(args.action == 'resume' and ROOT == FRESH_SUPPLY_ROOT,
         'OWNER_AUTHORIZED_MINT_C_RECOVERY_EXACT_RESUME_REQUIRED')
    need(all(isinstance(value, str) and len(value) == 64
             and all(c in '0123456789abcdef' for c in value)
             for value in [args.owner_build, args.provider_daemon_build, args.archive_verifier_build]),
         'OWNER_AUTHORIZED_RECOVERY_EXPLICIT_OWNER_PROVIDER_AND_VERIFIER_BUILDS_REQUIRED')
    prerequisites = ['create-result.json', 'setup-result.json', 'supply-provisioned.json',
                     'contacts-result.json', 'initial-2-snapshot.json']
    prerequisites += [f'supply-captured-{stage}.json' for stage in (0, 1)]
    prerequisites += [f'supply-{stage}-verified-final-query.json' for stage in (0, 1)]
    for name in prerequisites:
        path = ROOT/name
        need(os.path.lexists(path), 'OWNER_AUTHORIZED_RECOVERY_RETAINED_PREREQUISITES_REQUIRED')
        info = path.lstat()
        need(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
             and info.st_mode & 0o777 == 0o600 and info.st_nlink == 1
             and 0 < info.st_size <= 1024*1024 and isinstance(read(path), dict),
             'OWNER_AUTHORIZED_RECOVERY_COMPLETE_PRIVATE_PREREQUISITES_REQUIRED')
    command = 'bf4a8b921b1f90dcff271e9dc348d41e'
    request_sha256 = 'c918aee7a935b1b74f080df757ed7ef35b1097d57a350af43b76b7e0cb222df8'
    operation = read(ROOT/'supply-operation-2.json')
    need(operation.get('command') == command and operation.get('request_sha256') == request_sha256,
         'OWNER_AUTHORIZED_RECOVERY_EXACT_ORIGINAL_REQUEST_REQUIRED')
    decision = 'd555db256c0478d3e1ae0e0244378f2c2e087be05b5370ae139827ac0e5e2170'
    evidence = 'a296b124edd1259425a95fb6d2e8dd41ec0eae19dc89196b7f71a712bba93cc4'
    need(sha(ROOT/'owner-authorized-recovery-decision.json') == decision
         and sha(ROOT/'owner-authorized-recovery-evidence.json') == evidence,
         'OWNER_AUTHORIZED_RECOVERY_DECISION_AND_EVIDENCE_REQUIRED')
    runtime = read(ROOT/'runtime.json')
    native = Path(runtime['native_directory'])
    need(native == ROOT/'native' and native.resolve(strict=True) == native,
         'OWNER_AUTHORIZED_RECOVERY_ORIGINAL_NATIVE_REQUIRED')
    correction = None
    if args.owner_recovery_artifact_correction is not None:
        correction_path = args.owner_recovery_artifact_correction
        need(correction_path == ROOT/'owner-authorized-recovery-artifact-correction-2.json',
             'EXACT_OWNER_RECOVERY_ARTIFACT_CORRECTION_PATH_REQUIRED')
        info = correction_path.lstat()
        need(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
             and info.st_mode & 0o777 == 0o600 and info.st_nlink == 1 and 0 < info.st_size <= 65536,
             'BOUNDED_PRIVATE_OWNER_RECOVERY_ARTIFACT_CORRECTION_REQUIRED')
        correction = read(correction_path)
        need(isinstance(correction, dict), 'OWNER_RECOVERY_ARTIFACT_CORRECTION_OBJECT_REQUIRED')
    context = {'schema': 'cec-nam-owner-authorized-mint-c-recovery-attempt-v1',
               'boot_id': Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
               'command': command, 'request_sha256': request_sha256,
               'attempt_seconds': 7200, 'proof_seconds': 1800,
               'decision_sha256': decision, 'evidence_sha256': evidence,
               'runtime_sha256': sha(ROOT/'runtime.json'),
               'manifest_sha256': sha(native/'manifest.json'),
               'owner_build_id': ('db3025f55de9aba3add329235639199ace051979ea2266b22381edb3f7a28033'
                                  if args.owner_recovery_artifact_correction is not None else args.owner_build),
               'provider_build_id': args.provider_daemon_build,
               'archive_verifier_build_id': (correction.get('archive_verifier_build_id')
                                             if correction is not None else args.archive_verifier_build)}
    path = ROOT/'owner-authorized-recovery-attempt.json'
    if args.owner_recovery_artifact_correction is not None:
        need(path.is_file(), 'ARTIFACT_CORRECTION_REQUIRES_ORIGINAL_ATTEMPT')
    if not os.path.lexists(path):
        issued = time.monotonic_ns()
        record = {**context, 'issued_monotonic_ns': issued,
                  'deadline_monotonic_ns': issued+7200*1_000_000_000}
        try:
            put(path, encoded(record))
            directory = os.open(ROOT, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        except FileExistsError:
            pass  # Observe the sole concurrently-created record; never renew it.
    info = path.lstat()
    need(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
         and info.st_mode & 0o777 == 0o600 and info.st_nlink == 1 and 0 < info.st_size <= 65536,
         'BOUNDED_PRIVATE_OWNER_AUTHORIZED_ATTEMPT_REQUIRED')
    record = read(path)
    need(isinstance(record, dict)
         and set(record) == set(context) | {'issued_monotonic_ns', 'deadline_monotonic_ns'}
         and all(record.get(name) == value for name, value in context.items())
         and type(record['issued_monotonic_ns']) is int and type(record['deadline_monotonic_ns']) is int
         and record['deadline_monotonic_ns'] == record['issued_monotonic_ns']+7200*1_000_000_000
         and 0 <= record['issued_monotonic_ns'] <= time.monotonic_ns() < record['deadline_monotonic_ns'],
         'OWNER_AUTHORIZED_ATTEMPT_CONTEXT_OR_ORIGINAL_DEADLINE_REFUSED')
    if args.owner_recovery_artifact_correction is not None:
        expected = {'schema': 'cec-nam-owner-authorized-mint-c-recovery-artifact-correction-v1',
                    'original_attempt_sha256': sha(path),
                    'predecessor_artifact_correction_sha256': sha(ROOT/'owner-authorized-recovery-artifact-correction.json'),
                    'original_owner_build_id': record['owner_build_id'],
                    'corrected_owner_build_id': args.owner_build,
                    'corrected_archive_verifier_build_id': args.archive_verifier_build,
                    'primary_verifier_sha256': runtime['roles']['verifier']['sha256_hex'],
                    'supplemental_verifier_sha256': correction.get('supplemental_verifier_sha256')}
        expected.update({name: record[name] for name in ['provider_build_id', 'archive_verifier_build_id',
                        'decision_sha256', 'evidence_sha256', 'runtime_sha256', 'manifest_sha256',
                        'boot_id', 'issued_monotonic_ns', 'deadline_monotonic_ns', 'proof_seconds', 'attempt_seconds']})
        need(expected['predecessor_artifact_correction_sha256'] == 'be11e30ba26b7b0e26229e76855ce233308a8bd40563a5165f206a56de69e93b'
             and expected['original_attempt_sha256'] == '07c78cf1dc4671399d7bccdbcb3d14f0fcfad61f2799f84be9fcbfa866ba3c53'
             and args.owner_build != record['owner_build_id']
             and args.provider_daemon_build == '55367635ca3cc782cbcc402a448b45a70a956bae22d12fceb478e89e534cc38c'
             and record['archive_verifier_build_id'] == '92fb2fb1c8fccf189ae621d37f5502ec1a89b9136c21a7e2f82e845e91b142de'
             and args.archive_verifier_build != record['archive_verifier_build_id']
             and isinstance(expected['supplemental_verifier_sha256'], str)
             and re.fullmatch('[0-9a-f]{64}', expected['supplemental_verifier_sha256']) is not None
             and correction == expected,
             'OWNER_RECOVERY_EXACT_ARTIFACT_CORRECTION_CONTEXT_REQUIRED')
    return record


def prepare(args):
    need(not ROOT.exists(), 'FRESH_ABSENT_SELECTED_RUN_REQUIRED')
    roles_input = read(args.roles)
    build_metadata = roles_input.pop('_build_metadata', None)
    need(isinstance(build_metadata, dict) and build_metadata, 'CURRENT_BUILD_METADATA_REQUIRED')
    paths = {name: Path(value['path'] if isinstance(value, dict) else value).resolve(strict=True)
             for name, value in roles_input.items()}
    runtime_names = {'engine', 'helper', 'node', 'wallet', 'generator', 'engine_guard',
                     'driver', 'artifact_helper'}
    worker_names = {'wallet_test', 'provider', 'archive', 'envelope', 'seal', 'contact', 'verifier'}
    need(set(paths) == runtime_names | worker_names, 'EXACT_CURRENT_ROLE_SET')
    need(paths['driver'] == C / 'scripts/cec-lab'
         and paths['artifact_helper'] == C / 'scripts/cec_artifacts.py',
         'MAINTAINED_INITIALIZER_REQUIRED')
    artifact = module('nam_payments_artifacts', C / 'scripts/cec_artifacts.py')
    store = artifact.Store()
    need(store.root == MAIN/'.local/artifact-store', 'CANONICAL_PREPARE_ARTIFACT_STORE_REQUIRED')
    git = lambda command: subprocess.check_output(['git', *command], cwd=C, timeout=30)
    # These are this slice's new executable source files. Keep unrelated
    # untracked owner work outside both content reads and this source snapshot.
    owned_new_sources = {
        'crates/cec-wallet/src/nam_payments_checks.rs',
        'crates/cec-wallet/src/nam_payments_native.rs',
        'experiments/pndr-mailbox/src/bin/s17_coordinator/multi_routes.rs',
        'scripts/nam-payments.py',
    }
    untracked = {os.fsdecode(name) for name in
                 git(['ls-files', '--others', '--exclude-standard', '-z']).split(b'\0') if name}
    new_source_files = {}
    for name in sorted(owned_new_sources & untracked):
        path = C/name
        need(path.is_file() and not path.is_symlink() and path.resolve() == path,
             'EXACT_CURRENT_NEW_SOURCE_REQUIRED')
        new_source_files[name] = {'sha256': sha(path), 'bytes': path.stat().st_size}
    provenance = {'scope': 'NAM current isolated synthetic '+('supply' if ROOT in SUPPLY_ROOTS else 'mixed payment')+' development journey',
                  'source_head': git(['rev-parse', 'HEAD']).decode().strip(),
                  'tracked_diff_sha256': hashlib.sha256(git(['diff', '--binary', 'HEAD'])).hexdigest(),
                  'new_source_files': new_source_files,
                  'cargo_locks': {str(path.relative_to(C)): sha(path) for path in
                                  [C/'Cargo.lock', C/'experiments/pndr-private/Cargo.lock',
                                   C/'experiments/pndr-mailbox/Cargo.lock']},
                  'build_metadata': build_metadata}
    runtime_build = store.publish_build({name: paths[name] for name in runtime_names}, provenance)
    worker_build = store.publish_build({name: paths[name] for name in worker_names}, provenance)
    _, runtime = store.select(runtime_build)
    _, workers = store.select(worker_build)
    # The two selections above verified their real immutable objects in this
    # startup. Reuse those in-memory results when constructing launch paths.
    roles = {name: {'path': str(store.object(row['sha256'])),
                    'sha256_hex': row['sha256']} for name, row in workers['roles'].items()}
    helper = runtime['roles']['helper']
    roles['helper'] = {'path': str(store.object(helper['sha256'])),
                       'sha256_hex': helper['sha256']}
    fixture_source = C if ROOT in SUPPLY_ROOTS else MAIN
    if ROOT in SUPPLY_ROOTS:
        private_dir(C/'.local')
    for path in [fixture_source/'.local/CEC-NAM', ROOT.parent, ROOT]:
        private_dir(path)
    for name in ['captures', 'history', 'surfaces']:
        private_dir(ROOT/name)
    native_directory = ROOT/'native'
    runtime_input = {'schema': 'cec-nam-payments-runtime-v1', 'journey': 'supply' if ROOT in SUPPLY_ROOTS else 'mixed', 'roles': roles,
                              'native_directory': str(native_directory),
                              'coordinator': roles['provider'],
                              'token_hex': '01'*32, 'token_b_hex': '02'*32, 'token_c_hex': '03'*32, 'token_d_hex': '04'*32, 'runtime_build': runtime_build,
                              'worker_build': worker_build}
    if ROOT == FRESH_SUPPLY_ROOT:
        runtime_input['proof_timeout_seconds'] = 1800
        runtime_input['native_ready_parent_seconds'] = 7200
    save(ROOT/'runtime.json', runtime_input)
    save(ROOT/'artifact-bindings.json', {'runtime': runtime, 'workers': workers,
                                       'provenance': provenance})
    capture = Capture(ROOT/'captures')
    try:
        phase(capture, roles, 'identity')
        plan = read(C/'crates/cec-lab/examples/local-plan.json')
        plan.update(wallets=['alice', 'bob', 'carol'], validator_count=4,
                    nam_owners=read(ROOT/'owners.json'), pndr_local_authorization=True)
        if ROOT in SUPPLY_ROOTS:
            plan['nam_admission_key_hex'] = read(ROOT/'supply-authorities.json')['admission']
        plan['consensus_limits'].update(max_transaction_bytes=67000, max_frame_bytes=131072,
                                       max_checkpoint_bytes=1048576, max_checkpoint_transactions=64)
        plan['local'].update(initializer_proof_threads=4)
        # Finite selected local timing, prospectively bound before validator identities.
        plan['local']['checkpoint_interval_ms'] = 60000
        save(ROOT/'plan.json', plan)
        capture.call('initialize', [sys.executable, '-B', C/'scripts/cec-lab', 'init',
                                   '--artifact-build', runtime_build, '--input', ROOT/'plan.json',
                                   '--run', native_directory], {**os.environ, 'CEC_LAB_REPOSITORY': str(C)}, 300)
    finally:
        save(ROOT/'prepare-cleanup.json', capture.stop())
    print('NAM_S07_PREPARED', flush=True)


class Journey:
    def __init__(self, owner_build=None, provider_daemon_build=None, pre_enrollment_build=None, current_discovery_build=None, controller_build=None, recovery_attempt=None, archive_verifier_build=None, owner_recovery_artifact_correction=None):
        self.recovery_attempt = recovery_attempt
        self.owner_recovery_artifact_correction = owner_recovery_artifact_correction
        self.recovery_deadline_ns = None if recovery_attempt is None else recovery_attempt['deadline_monotonic_ns']
        self.runtime = read(ROOT/'runtime.json')
        initial_roles = select_pre_enrollment_workers(self.runtime, select_owner(self.runtime, owner_build), pre_enrollment_build)
        self.roles = select_archive_verifier(self.runtime, initial_roles, archive_verifier_build)
        if owner_recovery_artifact_correction is not None:
            correction = read(owner_recovery_artifact_correction)
            need(archive_verifier_build == correction['corrected_archive_verifier_build_id']
                 and self.roles['supplemental_verifier']['sha256_hex'] == correction['supplemental_verifier_sha256']
                 and self.roles['verifier'] == self.runtime['roles']['verifier'],
                 'RECOVERY_BOTH_ACTUAL_VERIFIER_PINS_REQUIRED')
        self.current_discovery_selection = select_current_discovery(self.runtime, self.roles, current_discovery_build)
        effective_runtime = self.runtime
        if (ROOT/'pre-enrollment-worker-selection.json').exists():
            effective_runtime = {**self.runtime, 'coordinator': initial_roles['provider']}
        self.coordinator = select_provider_daemon(effective_runtime, provider_daemon_build)
        need(set(self.coordinator) == {'path', 'sha256_hex'}, 'COORDINATOR_PIN_REQUIRED')
        controller_id, controller_metadata, controller_path = select_controller(self.runtime, controller_build)
        previous_repository = os.environ.get('CEC_LAB_REPOSITORY')
        os.environ['CEC_LAB_REPOSITORY'] = str(C)
        try:
            self.lab = module('nam_payments_lab', C/'scripts/cec-lab', immutable=controller_path)
        finally:
            if previous_repository is None:
                os.environ.pop('CEC_LAB_REPOSITORY', None)
            else:
                os.environ['CEC_LAB_REPOSITORY'] = previous_repository
        self.native_directory = Path(self.runtime['native_directory'])
        need(self.native_directory.is_absolute() and self.native_directory.is_dir()
             and not self.native_directory.is_symlink()
             and self.native_directory.resolve() == self.native_directory
             and self.native_directory.parent == ROOT, 'NATIVE_DIRECTORY_CANONICAL_SCOPE')
        self.run = self.lab.Run(self.native_directory, controller_build_id=controller_id, controller_build=controller_metadata)
        # Confine this owned controller before provider/clock/actor descendants;
        # later native starts verify that inherited envelope without narrowing.
        self.run.enforce_workload_envelope()
        self.capture = Capture(ROOT/'captures')
        self.provider = None
        self.stop_clock = threading.Event()
        self.clock_thread = None
        self.clock_error = None

    def api(self, index, operation, **data):
        return self.run.public_request(self.run.manifest['validators'][index]['api_address'],
                                       {'operation': operation, **data}, timeout=5)

    def until(self, action, predicate, code, seconds=120):
        end = time.monotonic()+seconds
        if self.recovery_deadline_ns is not None:
            end = min(end, self.recovery_deadline_ns/1_000_000_000)
        while time.monotonic() < end:
            need(self.clock_error is None, self.clock_error or 'CLOCK_FAILURE')
            if self.provider is not None:
                need(self.provider.poll() is None, 'OWNED_PROVIDER_TERMINAL')
            try:
                value = action()
                if predicate(value):
                    return value
            except (OSError, self.lab.LabError):
                pass
            time.sleep(.25)
        raise RuntimeError(code)

    def clock(self, resume=False):
        if resume:
            origin, previous = validate_resume_clock(ROOT)
        else:
            need(not os.path.lexists(ROOT/'clock'), 'FRESH_CLOCK_REQUIRED')
            origin = int(time.time())
            save(ROOT/'clock-origin.json', {'unix_seconds': origin})
            put(ROOT/'clock', (100).to_bytes(8, 'big'))
            previous = 100
        def advance():
            nonlocal previous
            now = 100+int(time.time()-origin)
            need(now >= previous, 'CLOCK_REWIND')
            funding_origin = int.from_bytes((ROOT/'funding-origin').read_bytes(), 'big') if (ROOT/'funding-origin').exists() else 100
            need(now < funding_origin+read(ROOT/'limits.json')['funded_seconds'], 'FINITE_SERVICE_HORIZON')
            temporary = ROOT/'clock-next'
            with temporary.open('wb') as stream:
                stream.write(now.to_bytes(8, 'big'))
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, ROOT/'clock')
            previous = now
        # Resume advances using the original wall origin before any provider is
        # opened. Paused controller time never extends the original service term.
        advance()
        def tick():
            try:
                while not self.stop_clock.wait(.25):
                    advance()
            except Exception as error:
                self.clock_error = type(error).__name__
        self.clock_thread = threading.Thread(target=tick, daemon=True)
        self.clock_thread.start()

    def history(self, through):
        need(0 < through <= read(ROOT/'limits.json')['max_native_height'], 'SELECTED_FINITE_NATIVE_HISTORY')
        for height in range(1, through+1):
            retained = [(ROOT/'history'/f'block-{height}.json', self.lab.checkpoints.MAX_BLOCK),
                        (ROOT/'history'/f'commit-{height}.json', self.lab.checkpoints.MAX_COMMIT)]
            present = [os.path.lexists(path) for path, _ in retained]
            need(all(present) or not any(present), 'PARTIAL_RETAINED_SIGNED_HISTORY')
            if all(present):
                for path, bound in retained:
                    info = path.lstat()
                    need(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
                         and info.st_mode & 0o777 == 0o600 and 0 < info.st_size <= bound,
                         'BOUNDED_PRIVATE_RETAINED_HISTORY_REQUIRED')
                # Native replay authenticates these exact retained bytes. Later
                # RPC metadata or signature aggregation is not a freshness gate.
                continue
            checkpoint = self.api(0, 'get_checkpoint', height=height)
            need(type(checkpoint) is self.lab.checkpoints.Checkpoint
                 and checkpoint.height == height, 'CURRENT_CHECKPOINT_SEQUENCE')
            for raw, stem, bound in [(checkpoint.block, 'block', self.lab.checkpoints.MAX_BLOCK),
                                     (checkpoint.commit, 'commit', self.lab.checkpoints.MAX_COMMIT)]:
                need(0 < len(raw) <= bound, 'SIGNED_HISTORY_CAPTURE_BOUND')
                exact(ROOT/'history'/f'{stem}-{height}.json', raw)

    def start_providers(self):
        def blob(path):
            raw = str(path).encode()
            return len(raw).to_bytes(4, 'big')+raw
        raw = b'PNDRCURRENTD\x01\x01'
        for path in [ROOT, ROOT/'clock', Path(self.roles['archive']['path'])]:
            raw += blob(path)
        raw += bytes.fromhex(self.roles['archive']['sha256_hex'])
        for name in ['p', 'q', 'r']:
            owner = ROOT/'w'/name
            for path in [owner/'original', owner/'recovery-backend', owner/'receive-key.cipher',
                         owner/'change-key.cipher']:
                raw += blob(path)
        exact(ROOT/'provider-plan', raw)
        coordinator = Path(self.coordinator['path'])
        need(coordinator.is_file() and not coordinator.is_symlink()
             and coordinator.resolve() == coordinator
             and sha(coordinator) == self.coordinator['sha256_hex'], 'COORDINATOR_PIN')
        self.provider, folder = self.capture.spawn('providers', [coordinator,
                                                           '--local-current', ROOT/'provider-plan'],
                                                {**os.environ, 'RAYON_NUM_THREADS': '4'})
        record = read(folder/'process.json')
        def ready():
            return coordinator_available(record)
        # Reopening retained signed history can include a pending publication.
        # This is only the supervisor's availability window; protocol deadlines
        # and the authenticated startup checks retain their own bounds. Retained
        # sealed-staging inventory alone took over eleven minutes before key
        # validation. Allow thirty minutes for cold availability; an exited
        # provider or failed clock still aborts immediately in until().
        self.until(ready, bool, 'PROVIDER_ENDPOINT_STARTUP', seconds=1800)

    def phase_unless_complete(self, name, marker, height=1):
        if not (ROOT/marker).exists():
            phase(self.capture, self.roles, name, height, self.current_discovery_selection,
                  native_ready_deadline_ns=self.recovery_deadline_ns)

    def leg(self, payment, previous_height):
        submitted_path = ROOT/f'submitted-{payment}.json'
        if not submitted_path.exists():
            owner = ['alice', 'carol'][payment]
            continuation = (ROOT/f'operation-{payment}.json').exists()
            phase(self.capture, self.roles, owner+('-continue' if continuation else '-send'), previous_height, self.current_discovery_selection)
        self.inspect_retained(payment, previous_height)
        submitted = read(submitted_path)
        tx = submitted['transaction']
        observations_path = ROOT/f'leg-{payment}-node-observations.json'
        if observations_path.exists():
            rows = read(observations_path)
        else:
            rows = self.until(lambda: [self.api(index, 'get_payment_status', tx_id_hex=tx)
                                      for index in range(4)],
                              lambda value: all(row.get('status') == 'CHECKPOINTED' for row in value),
                              'NATIVE_FOUR_MEMBER_INCLUSION')
            exact(observations_path, encoded(rows))
        heights = {row['checkpoint_height'] for row in rows}
        need(len(heights) == 1 and all(row.get('status') == 'CHECKPOINTED' for row in rows),
             'COMMON_NATIVE_INCLUSION_HEIGHT')
        through = next(iter(heights))+1
        self.until(lambda: min(self.api(index, 'get_health')['height'] for index in range(4)),
                   lambda height: height >= through, 'AUTHENTICATED_FOLLOW_ON_HEADER')
        self.history(through)
        for kind in ['payment', 'reservation_certificate', 'publish_vote', 'receipt']:
            path = ROOT/'surfaces'/f'{kind}-{payment}.json'
            binary = ROOT/'surfaces'/f'{kind}-{payment}.bin'
            if path.exists():
                response = read(path)
            else:
                response = self.api(0, 'get_artifact', tx_id_hex=tx, kind=kind)
                exact(path, encoded(response))
            exact(binary, base64.b64decode(response['artifact_b64'], validate=True))
        return through

    def inspect_retained(self, payment, previous_height):
        if not all((ROOT/f'send-{payment}-{suffix}.json').exists()
                   for suffix in ['retained', 'reopen-retained']):
            phase(self.capture, self.roles, ['alice-inspect', 'carol-inspect'][payment], previous_height, self.current_discovery_selection)

    def receipt(self, name, height):
        self.phase_unless_complete(name, name+'-snapshot.json', height)

    def complete_first(self, height):
        self.phase_unless_complete('checks-after-first', 'checks-after-first.json', height)
        self.receipt('alice-finish', height)
        # No Carol owner process is started by M or Bob's receipt. Her already
        # protected receiving namespace/providers remain enrolled and online.
        self.receipt('bob-receive', height)
        exact(ROOT/'offline-recipient-observation.json', encoded({
            'payment': 0, 'carol_owner_started_for_m_or_bob_receipt': False,
            'carol_pre_enrolled_before_payment': (ROOT/'setup-result.json').exists(),
            'bob_receipt_sha256': sha(ROOT/'bob-receive-snapshot.json'),
            'alice_completion_sha256': sha(ROOT/'alice-finish-snapshot.json')}))
        self.receipt('carol-receive', height)
        self.phase_unless_complete('checks-after-receive', 'checks-after-receive.json', height)

    def settled_height(self, payment):
        path = ROOT/f'leg-{payment}-node-observations.json'
        if not path.exists():
            return None
        rows = read(path)
        need(len(rows) == 4 and all(row.get('status') == 'CHECKPOINTED' for row in rows),
             'AUTHENTICATED_RECEIPT_ROUTE_NODE_HINT_SCOPE')
        heights = {row['checkpoint_height'] for row in rows}
        need(len(heights) == 1, 'COMMON_RETAINED_INCLUSION')
        through = next(iter(heights))+1
        need(all((ROOT/'history'/f'{kind}-{height}.json').is_file()
                 for height in range(1, through+1) for kind in ['block', 'commit']),
             'COMPLETE_ORIGINAL_SIGNED_HISTORY_FOR_SETTLED_RECEIPTS')
        return through

    def supply_settlement(self, stage):
        submitted = read(ROOT/f'supply-submitted-{stage}.json')
        tx = submitted['transaction']
        path = ROOT/f'supply-stage-{stage}-node-observations.json'
        if path.exists():
            rows = read(path)
        else:
            rows = self.until(lambda: [self.api(index, 'get_payment_status', tx_id_hex=tx) for index in range(4)],
                              lambda rows: all(row.get('status') == 'CHECKPOINTED' for row in rows),
                              'SUPPLY_FOUR_MEMBER_INCLUSION', seconds=240)
            exact(path, encoded(rows))
        heights = {row['checkpoint_height'] for row in rows}
        need(len(heights) == 1 and all(row.get('status') == 'CHECKPOINTED' for row in rows),
             'SUPPLY_COMMON_INCLUSION_HEIGHT')
        through = next(iter(heights))+1
        need(through <= read(ROOT/'limits.json')['max_native_height'], 'SUPPLY_FINITE_HISTORY_BUDGET')
        self.until(lambda: min(self.api(index, 'get_health')['height'] for index in range(4)),
                   lambda height: height >= through, 'SUPPLY_FOLLOW_ON_HEADER', seconds=240)
        self.history(through)
        for kind in ['payment', 'reservation_certificate', 'publish_vote', 'receipt']:
            path = ROOT/'surfaces'/f'supply-{kind}-{stage}.json'
            response = read(path) if path.exists() else self.api(0, 'get_artifact', tx_id_hex=tx, kind=kind)
            exact(path, encoded(response))
            exact(ROOT/'surfaces'/f'supply-{kind}-{stage}.bin', base64.b64decode(response['artifact_b64'], validate=True))
        exact(ROOT/f'supply-captured-{stage}.json', encoded({'height': through, 'transaction': tx}))
        return through

    def execute_supply(self, resume=False):
        need(self.runtime.get('journey') == 'supply' and ROOT in SUPPLY_ROOTS, 'EXACT_SUPPLY_JOURNEY')
        if self.recovery_attempt is not None:
            need(resume and ROOT == FRESH_SUPPLY_ROOT
                 and self.recovery_attempt['command'] == 'bf4a8b921b1f90dcff271e9dc348d41e'
                 and self.recovery_attempt['request_sha256'] == 'c918aee7a935b1b74f080df757ed7ef35b1097d57a350af43b76b7e0cb222df8'
                 and time.monotonic_ns() < self.recovery_deadline_ns,
                 'OWNER_AUTHORIZED_RECOVERY_EXACT_LIVE_ATTEMPT_REQUIRED')
        if resume:
            stopped_owned_handles(self.run)
        else:
            need(not any(ROOT.glob('execution-outcome*.json')), 'EXPLICIT_RETAINED_CONTINUATION_REQUIRED')
        ordinal = 0
        while (ROOT/('execution-outcome.json' if ordinal == 0 else f'execution-outcome-{ordinal}.json')).exists():
            ordinal += 1
        outcome_path = ROOT/('execution-outcome.json' if ordinal == 0 else f'execution-outcome-{ordinal}.json')
        env = {**os.environ, 'CEC_LAB_REPOSITORY': str(C), 'RAYON_NUM_THREADS': '4'}
        native_running, complete, error, cleanup = False, False, None, []
        def lifecycle(label, operation):
            # Reuse this actual validated Run and its process-local immutable
            # profile result. Its public lifecycle methods retain fresh locks,
            # warm profile/context checks and original signing/process guards.
            folder = ROOT/'captures'/label
            ordinal = 1
            while folder.exists():
                ordinal += 1
                folder = ROOT/'captures'/f'{label}-{ordinal:02}'
            private_dir(folder)
            started = time.monotonic()
            try:
                result = getattr(self.run, operation)()
            except BaseException as problem:
                save(folder/'lifecycle.json', {'operation': operation, 'success': False,
                     'duration_seconds': time.monotonic()-started,
                     'error_class': type(problem).__name__,
                     'error_code': str(problem) if isinstance(problem, self.lab.LabError) else None,
                     'same_validated_run': True})
                raise
            save(folder/'lifecycle.json', {'operation': operation, 'success': True,
                 'duration_seconds': time.monotonic()-started, 'result': result,
                 'same_validated_run': True})
            return result
        def start(label):
            nonlocal native_running
            native_running = True
            lifecycle(label, 'start')
        def stop(label):
            nonlocal native_running
            result = lifecycle(label, 'stop')
            need(result.get('status') == 'STOPPED', 'OWNED_NATIVE_STOP_REQUIRED')
            native_running = False
        try:
            if (ROOT/'clock').exists():
                validate_resume_clock(ROOT)
            if not (ROOT/'history/block-1.json').exists():
                start('supply-native-bootstrap')
                self.until(lambda: min(self.api(index, 'get_health')['height'] for index in range(4)),
                           lambda h: h >= 2, 'SUPPLY_INITIAL_HISTORY', seconds=240)
                self.history(2)
                stop('supply-native-pause-before-setup')
            self.clock(resume=(ROOT/'clock').exists())
            self.phase_unless_complete('create', 'create-result.json')
            self.start_providers()
            self.phase_unless_complete('protect', 'setup-result.json')
            self.phase_unless_complete('supply-provision', 'supply-provisioned.json')
            self.phase_unless_complete('contacts', 'contacts-result.json')
            self.phase_unless_complete('initial', 'initial-2-snapshot.json')
            previous = 1
            for stage in range(10):
                captured = ROOT/f'supply-captured-{stage}.json'
                if captured.exists():
                    through = read(captured)['height']
                else:
                    recovering = self.recovery_attempt is not None and stage == 2
                    if stage == 0 and (ROOT/f'supply-operation-{stage}.json').exists():
                        # This retained first operation completed protection in
                        # the original attempt. Verify that fact without dispatch.
                        self.phase_unless_complete(f'supply-prepare-{stage}', f'supply-{stage}-prepared-retained.json', previous)
                    if not recovering and (ROOT/f'supply-{stage}-prepared-retained.json').exists():
                        # Authenticated readback only; this never resumes signing,
                        # protection or ESCAPE while native production is stopped.
                        start(f'supply-native-start-{stage}')
                        phase(self.capture, self.roles, f'supply-submit-{stage}', previous, self.current_discovery_selection)
                    else:
                        # The existing release hook signals only after protection
                        # and the initial guard. Keep that actor/candidate alive
                        # while the same validated native lifecycle is resumed.
                        def ready(deadline):
                            need(self.clock_error is None, self.clock_error or 'CLOCK_FAILURE')
                            need(time.monotonic() < deadline, 'ORIGINAL_NATIVE_READY_PARENT_EXPIRED')
                            start(f'supply-native-start-{stage}')
                        phase(self.capture, self.roles, 'supply-recover-2' if recovering else f'supply-submit-{stage}', previous,
                              self.current_discovery_selection, native_ready=ready,
                              native_ready_deadline_ns=self.recovery_deadline_ns if recovering else None,
                              owner_authorized_recovery_attempt=self.recovery_attempt if recovering else None,
                              owner_recovery_artifact_correction=self.owner_recovery_artifact_correction if recovering else None)
                        if recovering:
                            # Only this explicitly selected recovery invocation
                            # consumes the original attempt parent. Normal later
                            # stages retain their ordinary unchanged scheduling.
                            self.recovery_deadline_ns = None
                    through = self.supply_settlement(stage)
                    stop(f'supply-native-pause-{stage}')
                for owner in ['issuer', 'holder']:
                    self.phase_unless_complete(f'supply-{owner}-observe', f'supply-{owner}-{through}-snapshot.json', through)
                # Inspect after authenticated finality without replacement proof,
                # key selection, signature, supply mutation or new funding.
                self.phase_unless_complete(f'supply-inspect-{stage}', f'supply-{stage}-verified-final-query.json', through)
                if stage in (6, 7, 8):
                    label = {6: 'capped-21', 7: 'old-key', 8: 'capped-extra-1'}[stage]
                    self.phase_unless_complete(f'supply-refusals-{stage}', f'supply-refusal-{label}.json', through)
                if stage == 3:
                    self.phase_unless_complete('supply-two-factor-refusals', 'supply-two-factor-refusals.json', through)
                previous = through
            self.phase_unless_complete('supply-carol-observe', 'supply-carol-final-snapshot.json', previous)
            self.phase_unless_complete('supply-accounting', 'result.json', previous)
            folder = self.capture.call('supply-native-replay', [self.run.binary('generator'), '__replay_identity',
                                      self.native_directory, ROOT/'history', str(previous)], env, 180)
            replay = json.loads((folder/'stdout').read_bytes())
            result = read(ROOT/'result.json')
            need(type(replay) is dict and replay.get('schema') == 'cec-authenticated-prefix-v1'
                 and type(replay.get('summary')) is dict,
                 'SUPPLY_SIGNED_FULL_REPLAY_IDENTITY_ENVELOPE')
            summary = replay['summary']
            need(summary['status'] == 'VERIFIED_SIGNED_FULL_REPLAY'
                 and summary['height'] == previous and summary['operation_count'] == 10
                 and summary['state_hash_hex'] == result['state_hash']
                 and summary['root_hex'] == result['tree_root']
                 and summary['tree_size'] == result['tree_size'] and summary['spent_count'] == 5
                 and summary['collected_fees_atomic'] == '7'
                 and summary['registry_records_sha256_hex'] == result['supplies']['records_sha256'],
                 'SUPPLY_SIGNED_FULL_REPLAY_EXACT_FINAL_RECONCILIATION')
            exact(ROOT/'supply-final-replay.json', encoded(replay))
            need(self.clock_error is None, self.clock_error or 'CLOCK_FAILURE')
            complete = True
        except Exception as problem:
            error = str(problem)
            raise
        finally:
            if native_running:
                try:
                    stop('supply-native-final-stop')
                except Exception as problem:
                    cleanup.append(str(problem))
            try:
                stopped = self.capture.stop()
            except Exception as problem:
                stopped = None
                cleanup.append(str(problem))
            self.stop_clock.set()
            if self.clock_thread is not None:
                self.clock_thread.join(3)
            clock_stopped = self.clock_thread is None or not self.clock_thread.is_alive()
            save(outcome_path, {'success': complete and not cleanup and not native_running
                                           and self.clock_error is None and clock_stopped,
                 'work_success': complete, 'primary_error': error, 'native_stopped': not native_running,
                 'owned_stop': stopped, 'cleanup_errors': cleanup,
                 'clock_thread_stopped': clock_stopped,
                 'clock_failure': self.clock_error})

    def execute(self, resume=False):
        if resume:
            stopped_owned_handles(self.run)
        else:
            need(not any(ROOT.glob('execution-outcome*.json')), 'EXPLICIT_RETAINED_CONTINUATION_REQUIRED')
        ordinal = 0
        while (ROOT/('execution-outcome.json' if ordinal == 0 else f'execution-outcome-{ordinal}.json')).exists():
            ordinal += 1
        outcome_path = ROOT/('execution-outcome.json' if ordinal == 0 else f'execution-outcome-{ordinal}.json')
        work, error, cleanup, native_stop, native_start = False, None, [], None, False
        driver = self.run.binary('driver')
        env = {**os.environ, 'CEC_LAB_REPOSITORY': str(C), 'RAYON_NUM_THREADS': '4'}
        second = self.settled_height(1) if resume else None
        first_capture = None
        if resume and second is None and all((ROOT/'surfaces'/f'{kind}-0.{suffix}').is_file()
                for kind in ['payment', 'reservation_certificate', 'publish_vote', 'receipt']
                for suffix in ['json', 'bin']):
            # Surface capture follows complete signed-history capture in leg().
            # Recheck the full retained prefix; these files never grant finality
            # or spend authority to the later ordinary owner/history checks.
            first_capture = self.settled_height(0)
        try:
            if (ROOT/'clock').exists():
                # Refuse lost funding/rewound/expired state before starting
                # validators. This does not write or renew the retained clock.
                validate_resume_clock(ROOT)
            # A fully captured settled journey needs only original history and
            # providers. No native restart, proof or replacement transfer.
            if second is None and first_capture is None:
                native_start = True
                self.capture.call('native-start', [sys.executable, '-B', driver, 'start', '--run', self.native_directory], env, 900)
                self.until(lambda: min(self.api(index, 'get_health')['height'] for index in range(4)),
                           lambda height: height >= 2, 'NATIVE_INITIAL_HISTORY')
                self.history(2)
            self.clock(resume=(ROOT/'clock').exists())
            self.phase_unless_complete('create', 'create-result.json')
            self.start_providers()
            self.phase_unless_complete('protect', 'setup-result.json')
            self.phase_unless_complete('contacts', 'contacts-result.json')
            self.phase_unless_complete('initial', 'initial-2-snapshot.json')
            if second is None:
                if first_capture is None:
                    first = self.leg(0, 1)
                    # M's original complete signed prefix now owns receipt and
                    # change reconciliation. Preserve finite native heights while
                    # the independently enrolled providers/clock remain running.
                    self.capture.call('native-stop-after-first-capture', [sys.executable, '-B', driver, 'stop', '--run', self.native_directory], env, 90)
                else:
                    first = first_capture
                    self.inspect_retained(0, 1)
                native_stop = 'STOPPED'
                self.complete_first(first)
                # Resume the exact original signing stores and network only
                # when O is ready. A failed/partial start is still owned by
                # finally; no initialization or new permit is selected here.
                native_stop = None
                native_start = True
                self.capture.call('native-restart-for-onward', [sys.executable, '-B', driver, 'start', '--run', self.native_directory], env, 900)
                self.until(lambda: min(self.api(index, 'get_health')['height'] for index in range(4)),
                           lambda height: height >= first, 'SAME_NATIVE_ONWARD_RESTART_READY')
                second = self.leg(1, first)
                # Captured final history is sufficient for every remaining task.
                self.capture.call('native-stop-after-capture', [sys.executable, '-B', driver, 'stop', '--run', self.native_directory], env, 90)
                native_stop = 'STOPPED'
            else:
                need((ROOT/'checks-after-receive.json').exists(), 'ONWARD_FUNDING_PRIOR_ACTUAL_RECEIPT_REQUIRED')
                first = self.settled_height(0)
                need(first is not None, 'ORIGINAL_FIRST_CAPTURE_REQUIRED')
                self.inspect_retained(0, 1)
                self.inspect_retained(1, first)
            self.receipt('carol-finish', second)
            self.receipt('bob-onward-receive', second)
            self.receipt('alice-update', second)
            self.phase_unless_complete('accounting', 'result.json', second)
            self.capture.call('native-replay', [self.run.binary('generator'), '__replay_identity',
                                               self.native_directory, ROOT/'history', str(second)], env, 180)
            need(self.clock_error is None, self.clock_error or 'CLOCK_FAILURE')
            work = True
        except Exception as problem:
            error = str(problem)
            raise
        finally:
            try:
                if native_start and native_stop is None:
                    self.capture.call('native-stop', [sys.executable, '-B', driver, 'stop', '--run', self.native_directory], env, 90)
                native_stop = 'STOPPED'
            except Exception as problem:
                cleanup.append(str(problem))
            try:
                stopped = self.capture.stop()
            except Exception as problem:
                stopped = None
                cleanup.append(str(problem))
            self.stop_clock.set()
            if self.clock_thread is not None:
                self.clock_thread.join(3)
            clock_stopped = self.clock_thread is None or not self.clock_thread.is_alive()
            save(outcome_path, {'success': work and not cleanup and native_stop == 'STOPPED'
                                           and self.clock_error is None and clock_stopped,
                 'work_success': work, 'primary_error': error, 'native_stop': native_stop,
                 'native_start_attempted': native_start, 'owned_stop': stopped, 'cleanup_errors': cleanup,
                 'clock_thread_stopped': clock_stopped,
                 'clock_failure': self.clock_error})


def main():
    global ROOT
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['prepare', 'run', 'resume', 'phase'])
    parser.add_argument('--roles', type=Path)
    parser.add_argument('--root', type=Path, default=ROOT)
    parser.add_argument('--phase', help='explicit retained phase; send refuses a retained operation')
    parser.add_argument('--height', type=int, default=1)
    parser.add_argument('--owner-authorized-mint-c-recovery', action='store_true',
                        help='one explicitly owner-authorized recovery of the exact retained Mint-C command')
    parser.add_argument('--owner-recovery-artifact-correction', type=Path,
                        help='explicit exact retained artifact correction; preserves the original attempt deadline')
    parser.add_argument('--archive-verifier-build', help='exact one-role required additional archive auditor, fresh02 resume/phase only')
    parser.add_argument('--owner-build', help='exact one-role owner repair for this retained run, resume/phase only')
    parser.add_argument('--pre-enrollment-build', help='exact archive/provider pair before initial enrollment; existing selection is immutable')
    parser.add_argument('--controller-build', help='exact reviewed current controller artifact; original native driver stays pinned')
    parser.add_argument('--current-discovery-build', help='exact immutable worker for the maintained read-only current-discovery seam')
    parser.add_argument('--provider-daemon-build', help='exact one-role daemon server repair, resume only; enrolled client pins stay unchanged')
    args = parser.parse_args()
    need(args.root in (MIXED_ROOT, *SUPPLY_ROOTS) and args.root.is_absolute()
         and not args.root.is_symlink(), 'EXPLICIT_CANONICAL_NAM_FIXTURE_ROOT_REQUIRED')
    ROOT = args.root
    need(args.owner_build is None or args.action in ('resume', 'phase'),
         'OWNER_REPAIR_REQUIRES_EXPLICIT_RETAINED_CONTINUATION')
    need(args.pre_enrollment_build is None or args.action in ('resume', 'phase'),
         'INITIAL_WORKER_REPAIR_REQUIRES_EXPLICIT_RETAINED_CONTINUATION')
    need(args.pre_enrollment_build is None or args.provider_daemon_build is None,
         'INITIAL_WORKER_SELECTION_CANNOT_COMBINE_SERVER_ONLY_REPAIR')
    need(args.controller_build is None or args.action in ('run', 'resume'),
         'CONTROLLER_SELECTION_REQUIRES_RETAINED_EXECUTION')
    need(args.current_discovery_build is None or args.action in ('resume', 'phase'),
         'CURRENT_DISCOVERY_SELECTION_REQUIRES_RETAINED_CONTINUATION')
    need(args.provider_daemon_build is None or args.action == 'resume',
         'PROVIDER_DAEMON_REPAIR_REQUIRES_EXPLICIT_RESUME')
    need(args.archive_verifier_build is None or (ROOT == FRESH_SUPPLY_ROOT and args.action in ('resume', 'phase')),
         'ARCHIVE_VERIFIER_SELECTION_REQUIRES_EXACT_FRESH_RETAINED_CONTINUATION')
    need(args.owner_recovery_artifact_correction is None or (args.owner_authorized_mint_c_recovery
         and args.action == 'resume' and ROOT == FRESH_SUPPLY_ROOT
         and args.owner_recovery_artifact_correction == ROOT/'owner-authorized-recovery-artifact-correction-2.json'),
         'EXPLICIT_EXACT_RECOVERY_ARTIFACT_CORRECTION_REQUIRED')
    # This explicit owner choice is required on every invocation; an existing
    # attempt record alone never selects recovery or grants another execution.
    recovery_attempt = select_owner_authorized_mint_c_recovery_attempt(args)
    need(args.action != 'phase' or args.phase != 'supply-recover-2',
         'OWNER_AUTHORIZED_RECOVERY_REQUIRES_EXPLICIT_RESUME_ONLY')
    if args.action == 'prepare':
        need(args.roles is not None, 'CURRENT_ROLES_REQUIRED')
        prepare(args)
    elif args.action in ('run', 'resume'):
        journey = Journey(owner_build=args.owner_build, provider_daemon_build=args.provider_daemon_build, pre_enrollment_build=args.pre_enrollment_build, current_discovery_build=args.current_discovery_build, controller_build=args.controller_build, recovery_attempt=recovery_attempt, archive_verifier_build=args.archive_verifier_build, owner_recovery_artifact_correction=args.owner_recovery_artifact_correction)
        if ROOT in SUPPLY_ROOTS:
            journey.execute_supply(resume=args.action == 'resume')
        else:
            journey.execute(resume=args.action == 'resume')
    else:
        need(args.phase is not None, 'EXPLICIT_PHASE_REQUIRED')
        capture = Capture(ROOT/'captures')
        try:
            runtime = read(ROOT/'runtime.json')
            roles = select_pre_enrollment_workers(runtime, select_owner(runtime, args.owner_build), args.pre_enrollment_build)
            roles = select_archive_verifier(runtime, roles, args.archive_verifier_build)
            discovery_selection = select_current_discovery(runtime, roles, args.current_discovery_build)
            phase(capture, roles, args.phase, args.height, discovery_selection)
        finally:
            capture.stop()


if __name__ == '__main__':
    main()
