#!/usr/bin/env python3
"""Current isolated NAM owner journey using maintained lab, services and actors.

The Rust phase adapter drives ordinary owner interfaces. This supervisor only
owns local lifecycles, captured signed history and private fixture scheduling.
"""
from __future__ import annotations
import argparse
import base64
import fcntl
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
import urllib.request
import urllib.error

C = Path(__file__).resolve().parents[1]
MAIN = Path('/media/echo/WD4TB1/privacy_coin/cec')
MIXED_ROOT = MAIN / '.local/CEC-NAM/S07/run-03'
SUPPLY_ROOT = C / '.local/CEC-NAM/S08/integration-run-01'
FRESH_SUPPLY_ROOT = C / '.local/CEC-NAM/S08/integration-run-02'
SUPPLY_ROOTS = (SUPPLY_ROOT, FRESH_SUPPLY_ROOT)
RECOVERY_ROOT = MAIN / '.local/CEC-NAM/S09/run-01'
FEE_ROOT = MAIN / '.local/CEC-NAM/S10/run-01'
FEE_PREFLIGHT_ROOT = MAIN / '.local/CEC-NAM/S10/preflight-03'
S12_ROOT = MAIN / '.local/CEC-NAM/S12/run-01'
S12_PREFLIGHT_ROOT = MAIN / '.local/CEC-NAM/S12/preflight-04'
S12_ROOTS = (S12_ROOT, S12_PREFLIGHT_ROOT)
SWAPS_S04_ROOT = Path('/media/echo/WD4TB1/privacy_coin/cec_subagents/swaps-s01-source/.local/CEC-SWAPS/S04/r1')
SWAPS_S04_PREFLIGHT_ROOT = SWAPS_S04_ROOT.parent / 'p1'
SWAPS_S04_ROOTS = tuple(SWAPS_S04_ROOT.parent / name for name in ('r1','p1','r2','r3','r4','r5','r6','r7','r8','r9','r10','r11','r12','r13','r14','r15','r16'))
SWAPS_S05_ROOTS = (C/'.local/CEC-SWAPS/S05/r1',)
SWAPS_S06_ROOTS = (C/'.local/CEC-SWAPS/S06/r3',)
SWAPS_S07_ROOTS = (C/'.local/CEC-SWAPS/S07/r1',)
SWAPS_S08_ROOTS = (C/'.local/CEC-SWAPS/S08/r2',)
W21_S09_ROOT = Path('/media/echo/WD4TB1/privacy_coin/cec/.local/w21-swap/s09-v1')
GUI_S09_ROOT = Path('/media/echo/WD4TB1/privacy_coin/cec/.local/gui-s09/r1')
SWAPS_S09_ROOTS = (C/'.local/CEC-SWAPS/S09-P2/r1', W21_S09_ROOT, GUI_S09_ROOT)
SWAPS_S18_ROOTS = (C/'.local/CEC-SWAPS/S18-P2/r2', C/'.local/CEC-SWAPS/S18-P2/r3')
FEE_ROOTS = (FEE_ROOT, FEE_PREFLIGHT_ROOT, *S12_ROOTS)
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
    if root in SWAPS_S18_ROOTS:
        # S18 allocates empty future tmpfs mountpoints before native startup.
        # Their existence alone is not provider enrollment. Populated paths or
        # any actual provider/funding marker still forbid missing custody.
        for name in ('p', 'q', 'r', 'validator3', 'public-contacts', 'service-inputs'):
            path = root / name
            if path.exists():
                need(path.is_dir() and not path.is_symlink() and path.resolve() == path
                     and path.stat().st_uid == os.geteuid() and path.stat().st_mode & 0o777 == 0o700
                     and not any(path.iterdir()), 'S18_PRE_PROVIDER_MOUNTPOINT_NOT_EMPTY')
        markers = [name for name in markers if name not in ('p', 'q', 'r')]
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
        funding_origin = origin if root in FEE_ROOTS else 100
    now = int(time.time()) if root in FEE_ROOTS else 100+int(time.time()-origin)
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


def coordinator_transport_ready(process, endpoint, timeout=5):
    """Probe only framed transport; the ordinary actor authenticates service state.

    S18 explicitly denies op25 before dispatch. Its empty DENIED response is a
    cheap liveness check with no provider reads or financial operation.
    """
    need(process.poll() is None, 'OWNED_COORDINATOR_TERMINAL')
    endpoint = Path(endpoint)
    if not endpoint.is_socket():
        return False
    expected = b'PNDR-NATIVE-COORD-RESULT-v1\n'+b'\x06'+(0).to_bytes(8, 'big')
    with socket.socket(socket.AF_UNIX) as probe:
        probe.settimeout(timeout)
        probe.connect(str(endpoint))
        probe.sendall(b'PNDR-NATIVE-COORD-v1\n'+b'\x19'+(0).to_bytes(8, 'big'))
        probe.shutdown(socket.SHUT_WR)
        response = bytearray()
        while len(response) < len(expected):
            part = probe.recv(len(expected)-len(response))
            need(part, 'COORDINATOR_READINESS_RESPONSE_TRUNCATED')
            response.extend(part)
        need(response == expected and probe.recv(1) == b'', 'COORDINATOR_READINESS_RESPONSE_INVALID')
    need(process.poll() is None, 'OWNED_COORDINATOR_TERMINAL')
    return True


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


def recovery_owner_sandbox(argv):
    """Keep the old Bob device absent from every post-K owner process."""
    args = ['/usr/bin/bwrap', '--ro-bind', '/', '/', '--dev', '/dev', '--proc', '/proc',
            '--unshare-user', '--die-with-parent', '--tmpfs', '/tmp',
            '--bind', str(ROOT), str(ROOT), '--perms', '0700', '--tmpfs', str(ROOT/'w/q')]
    if (ROOT/'recovery-provider-loss.json').exists():
        for name in ('q/sa', 'q/ra'):
            args += ['--perms', '0700', '--tmpfs', str(ROOT/name)]
    return args+list(map(str, argv))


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

    def spawn(self, label, argv, env=None, pass_fds=(), native_ready_deadline_ns=None,
              stdin=subprocess.DEVNULL):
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
                                       stdin=stdin, stdout=out, stderr=err,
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

    def call(self, label, argv, env=None, timeout=300, native_ready=None, native_ready_deadline_ns=None, completed_without_ready=False, inherited_fds=(), s18_userns_fd=None):
        parent = child = None
        launch_env = dict(os.environ if env is None else env)
        s06 = 'CEC_DPOS_S06_ROOT' in launch_env
        if s06:
            need(launch_env['CEC_DPOS_S06_ROOT'] == str(ROOT), 'NATIVE_READY_ROOT_MISMATCH')
        s04 = 'CEC_SWAPS_S04_ROOT' in launch_env
        if s04:
            need(launch_env['CEC_SWAPS_S04_ROOT'] == str(ROOT) and ROOT in SWAPS_S04_ROOTS,
                 'NATIVE_READY_ROOT_MISMATCH')
        s05 = 'CEC_SWAPS_S05_ROOT' in launch_env
        if s05:
            need(launch_env['CEC_SWAPS_S05_ROOT'] == str(ROOT) and ROOT in SWAPS_S05_ROOTS,
                 'NATIVE_READY_ROOT_MISMATCH')
        swaps_s06 = 'CEC_SWAPS_S06_ROOT' in launch_env
        if swaps_s06:
            need(launch_env['CEC_SWAPS_S06_ROOT'] == str(ROOT) and ROOT in SWAPS_S06_ROOTS,
                 'NATIVE_READY_ROOT_MISMATCH')
        swaps_s07 = 'CEC_SWAPS_S07_ROOT' in launch_env
        if swaps_s07:
            need(launch_env['CEC_SWAPS_S07_ROOT'] == str(ROOT) and ROOT in SWAPS_S07_ROOTS,
                 'NATIVE_READY_ROOT_MISMATCH')
        swaps_s08 = 'CEC_SWAPS_S08_ROOT' in launch_env
        if swaps_s08:
            need(launch_env['CEC_SWAPS_S08_ROOT'] == str(ROOT) and ROOT in SWAPS_S08_ROOTS,
                 'NATIVE_READY_ROOT_MISMATCH')
        swaps_s09 = 'CEC_SWAPS_S09_ROOT' in launch_env
        if swaps_s09:
            need(launch_env['CEC_SWAPS_S09_ROOT'] == str(ROOT) and ROOT in SWAPS_S09_ROOTS,
                 'NATIVE_READY_ROOT_MISMATCH')
        swaps_s18 = 'CEC_SWAPS_S18_ROOT' in launch_env
        if swaps_s18:
            need(launch_env['CEC_SWAPS_S18_ROOT'] == str(ROOT) and ROOT in SWAPS_S18_ROOTS,
                 'NATIVE_READY_ROOT_MISMATCH')
        need(sum((s06, s04, s05, swaps_s06, swaps_s07, swaps_s08, swaps_s09, swaps_s18)) <= 1, 'NATIVE_READY_ROOT_MISMATCH')
        core_names = ('CEC_SWAPS_S18_CORE_CMDLINE_FD', 'CEC_SWAPS_S18_CORE_STAT_FD', 'CEC_SWAPS_S18_CORE_EXE_FD')
        namespace_fds = ()
        if s18_userns_fd is not None:
            need(swaps_s18 and type(s18_userns_fd) is int and s18_userns_fd > 2
                 and s18_userns_fd not in inherited_fds
                 and fcntl.ioctl(s18_userns_fd, 0xb703) == 0x10000000,
                 'S18_EXACT_EXECUTION_USER_NAMESPACE')
            raw_argv = list(map(str, argv))
            direct = raw_argv[:6] == [sys.executable, '-B', str(C / 'scripts/swaps_s18_namespace.py'),
                '--exec-in-userns', str(s18_userns_fd), '--']
            nested = (raw_argv[0] == '/usr/bin/bwrap' and '--userns' in raw_argv
                and raw_argv[raw_argv.index('--userns') + 1] == str(s18_userns_fd))
            need(direct or nested, 'S18_NAMESPACE_SELECTED_LAUNCHER')
            namespace_fds = (s18_userns_fd,)
        need(type(inherited_fds) is tuple, 'S18_EXACT_INHERITED_DESCRIPTOR_TUPLE')
        if inherited_fds or any(name in launch_env for name in core_names):
            need(swaps_s18 and str(argv[0]) == '/usr/bin/bwrap' and '--unshare-pid' in argv
                 and '--unshare-user' not in argv and len(inherited_fds) == 3
                 and all(type(fd) is int and fd > 2 for fd in inherited_fds)
                 and len(set(inherited_fds)) == 3
                 and [launch_env.get(name) for name in core_names] == list(map(str, inherited_fds)),
                 'S18_EXACT_CORE_KERNEL_DESCRIPTORS')
            pids = set()
            for descriptor, kind in zip(inherited_fds, ('cmdline', 'stat', 'exe')):
                target = os.readlink(f'/proc/self/fd/{descriptor}')
                match = re.fullmatch(r'/proc/([1-9][0-9]*)/' + kind, target)
                need(match is not None, 'S18_CORE_PROC_FILE_ONLY')
                pids.add(match[1])
                info = os.fstat(descriptor)
                flags = fcntl.fcntl(descriptor, fcntl.F_GETFL)
                if kind == 'exe':
                    need(stat.S_ISLNK(info.st_mode) and flags & os.O_PATH and flags & os.O_NOFOLLOW,
                         'S18_CORE_EXE_LINK_DESCRIPTOR')
                else:
                    need(stat.S_ISREG(info.st_mode) and not flags & os.O_PATH
                         and flags & os.O_ACCMODE == os.O_RDONLY, 'S18_CORE_READONLY_DESCRIPTOR')
            need(len(pids) == 1, 'S18_CORE_ONE_ACTUAL_PROCESS')
        repeated_ready = s06 or s04 or s05 or swaps_s06 or swaps_s07 or swaps_s08 or swaps_s09 or swaps_s18
        parent_seconds = 28800 if swaps_s18 else 21600 if swaps_s09 else (7200 if s06 or ROOT in (FRESH_SUPPLY_ROOT, RECOVERY_ROOT, *FEE_ROOTS, *SWAPS_S04_ROOTS, *SWAPS_S05_ROOTS, *SWAPS_S06_ROOTS, *SWAPS_S07_ROOTS, *SWAPS_S08_ROOTS) else 1800)
        if native_ready and native_ready_deadline_ns is None and ROOT != RECOVERY_ROOT:
            native_ready_deadline_ns = self.retained_native_ready_parent(label)
        if ROOT in (RECOVERY_ROOT, *FEE_ROOTS, *SWAPS_S04_ROOTS, *SWAPS_S05_ROOTS, *SWAPS_S06_ROOTS, *SWAPS_S07_ROOTS, *SWAPS_S08_ROOTS, *SWAPS_S09_ROOTS, *SWAPS_S18_ROOTS) and hasattr(self, 'deadline_ns'):
            remaining = (self.deadline_ns-time.monotonic_ns())/1_000_000_000
            need(remaining > 0, 'ORIGINAL_RECOVERY_CONTROLLER_PARENT_EXPIRED')
            timeout = min(timeout, remaining)
        if native_ready_deadline_ns is not None:
            remaining_ns = native_ready_deadline_ns-time.monotonic_ns() if type(native_ready_deadline_ns) is int else 0
            need(0 < remaining_ns <= min(timeout, parent_seconds)*1_000_000_000,
                 'EXPLICIT_ORIGINAL_NATIVE_READY_PARENT_REQUIRED')
            deadline_ns = native_ready_deadline_ns
        else:
            deadline_ns = time.monotonic_ns()+min(timeout, parent_seconds)*1_000_000_000 if native_ready else None
        deadline = deadline_ns/1_000_000_000 if deadline_ns is not None else None
        nonce = None
        if native_ready and repeated_ready:
            value = launch_env.get('CEC_NAM_NATIVE_READY_NONCE', '')
            need(re.fullmatch('[0-9a-f]{64}', value) is not None, 'NATIVE_READY_NONCE')
            nonce = bytes.fromhex(value)
        else:
            launch_env.pop('CEC_NAM_NATIVE_READY_NONCE', None)
        for name in ['CEC_NAM_NATIVE_READY_FD', 'CEC_NAM_NATIVE_READY_DEADLINE_NS',
                     'CEC_NAM_NATIVE_READY_CONTROLLER_PID', 'CEC_NAM_NATIVE_READY_LAUNCHER']:
            launch_env.pop(name, None)
        s09_bwrap = False
        if native_ready:
            parent, child = socket.socketpair()
            launch_env['CEC_NAM_NATIVE_READY_FD'] = str(child.fileno())
            launch_env['CEC_NAM_NATIVE_READY_DEADLINE_NS'] = str(deadline_ns)
            launch_env['CEC_NAM_NATIVE_READY_CONTROLLER_PID'] = str(os.getpid())
            selected_bwrap = (s06 or ROOT == RECOVERY_ROOT or ROOT in (*S12_ROOTS, *SWAPS_S04_ROOTS, *SWAPS_S05_ROOTS, *SWAPS_S06_ROOTS, *SWAPS_S07_ROOTS, *SWAPS_S08_ROOTS, *SWAPS_S09_ROOTS, *SWAPS_S18_ROOTS)) and str(argv[0]) == '/usr/bin/bwrap'
            s18_private_pid = swaps_s18 and selected_bwrap and '--unshare-pid' in argv
            s09_bwrap = selected_bwrap and not s18_private_pid
            if selected_bwrap:
                launch_env['CEC_NAM_NATIVE_READY_LAUNCHER'] = 'bwrap-private-pid' if s18_private_pid else 'bwrap'
        try:
            process, folder = self.spawn(label, argv, launch_env,
                                         inherited_fds + namespace_fds + (() if child is None else (child.fileno(),)),
                                         native_ready_deadline_ns=deadline_ns)
        except BaseException:
            if parent is not None:
                parent.close()
            raise
        finally:
            if child is not None:
                child.close()
        ready_terminal = False
        try:
            if parent is not None:
                if s09_bwrap:
                    need(0 < process.pid < 2**32, 'OWNED_BWRAP_LAUNCHER_PID_REQUIRED')
                    parent.settimeout(max(.001, deadline-time.monotonic()))
                    try:
                        parent.sendall(b'S09BWRP1'+process.pid.to_bytes(4, 'big'))
                    except (BrokenPipeError, ConnectionResetError):
                        raise RuntimeError('NATIVE_READY_HANDOFF_REFUSED') from None
                if repeated_ready:
                    # A single owned invocation may ask again after NOT_READY.
                    # Keep listening after each reply without renewing its
                    # parent or treating a closed channel as another request.
                    sequence = 0
                    pending = bytearray()
                    while True:
                        remaining = deadline-time.monotonic()
                        need(remaining > 0, 'ORIGINAL_NATIVE_READY_PARENT_EXPIRED')
                        parent.settimeout(min(.25, remaining))
                        try:
                            part = parent.recv(34-len(pending))
                        except socket.timeout:
                            if process.poll() is not None:
                                need(not pending, 'NATIVE_READY_HANDOFF_REFUSED')
                                if sequence == 0:
                                    need(completed_without_ready and process.returncode == 0,
                                         'NATIVE_READY_OWNER_TERMINATED')
                                    ready_terminal = True
                                break
                            continue
                        except ConnectionResetError:
                            raise RuntimeError('NATIVE_READY_HANDOFF_REFUSED') from None
                        if not part:
                            need(not pending, 'NATIVE_READY_HANDOFF_REFUSED')
                            if sequence == 0:
                                need(completed_without_ready, 'NATIVE_READY_HANDOFF_REFUSED')
                                ready_terminal = True
                            break
                        pending.extend(part)
                        if len(pending) < 34:
                            continue
                        need(sequence < (6 if swaps_s09 or swaps_s18 else 3) and pending == b'R'+nonce+bytes([sequence+1]),
                             'NATIVE_READY_HANDOFF_REFUSED')
                        need(process.poll() is None, 'NATIVE_READY_OWNER_TERMINATED')
                        need(time.monotonic_ns() < deadline_ns, 'ORIGINAL_NATIVE_READY_PARENT_EXPIRED')
                        native_ready(deadline)
                        need(time.monotonic_ns() < deadline_ns, 'ORIGINAL_NATIVE_READY_PARENT_EXPIRED')
                        parent.settimeout(deadline-time.monotonic())
                        parent.sendall(b'G'+nonce+bytes([sequence+1]))
                        sequence += 1
                        pending.clear()
                    need(time.monotonic_ns() < deadline_ns, 'ORIGINAL_NATIVE_READY_PARENT_EXPIRED')
                else:
                    while True:
                        if process.poll() is not None:
                            need(completed_without_ready and process.returncode == 0, 'NATIVE_READY_OWNER_TERMINATED')
                            ready_terminal = True
                            break
                        remaining = deadline-time.monotonic()
                        need(remaining > 0, 'ORIGINAL_NATIVE_READY_PARENT_EXPIRED')
                        parent.settimeout(min(.25, remaining))
                        try:
                            ready = parent.recv(1)
                        except socket.timeout:
                            continue
                        except ConnectionResetError:
                            ready = b''
                        if ready == b'':
                            # An allowed retained continuation can close its unused
                            # handoff before finishing read-only capture work. Keep
                            # its original parent while waiting for the actual exit.
                            try:
                                remaining = max(.001, deadline-time.monotonic())
                                process.wait(timeout=remaining if completed_without_ready else min(2, remaining))
                            except subprocess.TimeoutExpired:
                                if completed_without_ready:
                                    raise RuntimeError('ORIGINAL_NATIVE_READY_PARENT_EXPIRED') from None
                                pass
                        if ready == b'' and completed_without_ready and process.poll() == 0:
                            ready_terminal = True
                            break
                        need(ready == b'R', 'NATIVE_READY_HANDOFF_REFUSED')
                        break
                    if not ready_terminal:
                        native_ready(deadline)
                        need(time.monotonic_ns() < deadline_ns, 'ORIGINAL_NATIVE_READY_PARENT_EXPIRED')
                        parent.settimeout(deadline-time.monotonic())
                        parent.sendall(b'G')
                    else:
                        need(time.monotonic_ns() < deadline_ns, 'ORIGINAL_NATIVE_READY_PARENT_EXPIRED')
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
        save(folder / 'wait.json', {'timed_out': False, 'actual_exit': code,
             'completed_without_native_ready': ready_terminal})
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
        rows, errors = [], []
        for process, _, record in reversed(self.children):
            try:
                self.stop_one(process)
                rows.append({'label': record['label'], 'pid': process.pid,
                             'actual_exit': process.returncode if process.returncode >= 0 else None,
                             'actual_signal': -process.returncode if process.returncode < 0 else None})
            except BaseException as problem:
                errors.append(str(problem))
                rows.append({'label': record['label'], 'pid': process.pid, 'stop_error': str(problem)})
        need(not errors, 'OWNED_CAPTURE_CLEANUP_FAILED: '+','.join(errors))
        return rows


def phase(capture, roles, name, height=1, current_discovery_selection=None, native_ready=None, native_ready_deadline_ns=None, owner_authorized_recovery_attempt=None, owner_recovery_artifact_correction=None, owner_rotation_recovery_attempt=None, owner_rotation_startup_reissue_attempt=None, argv_wrapper=None):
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
    env.pop('CEC_NAM_PHASE_DEADLINE_NS', None)
    if ROOT in (RECOVERY_ROOT, *FEE_ROOTS):
        phase_deadline = time.monotonic_ns()+7200*1_000_000_000
        if hasattr(capture, 'deadline_ns'):
            phase_deadline = min(phase_deadline, capture.deadline_ns)
        if native_ready_deadline_ns is not None:
            phase_deadline = min(phase_deadline, native_ready_deadline_ns)
        need(phase_deadline > time.monotonic_ns(), 'INHERITED_NAM_PHASE_PARENT_EXPIRED')
        env['CEC_NAM_PHASE_DEADLINE_NS'] = str(phase_deadline)
        native_ready_deadline_ns = phase_deadline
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
    argv = [roles['wallet_test']['path'], SELECTOR, '--ignored',
            '--exact', '--nocapture', '--test-threads=1']
    if (ROOT == RECOVERY_ROOT or ROOT in S12_ROOTS) and (ROOT/'recovery-kit-check.json').exists() and argv_wrapper is None:
        argv_wrapper = recovery_owner_sandbox
    if argv_wrapper is not None:
        argv = argv_wrapper(argv)
    folder = capture.call(name, argv, env,
                          7200 if ROOT in (FRESH_SUPPLY_ROOT, RECOVERY_ROOT, *FEE_ROOTS) else 2400, native_ready=native_ready,
                          native_ready_deadline_ns=native_ready_deadline_ns,
                          completed_without_ready=(ROOT == RECOVERY_ROOT and name in (
                              'recovery-continue-i', 'recovery-continue-m', 'recovery-continue-o',
                              'recovery-capture-cut-o')) or (ROOT in FEE_ROOTS and name in (
                              'fee-continue-t','fee-continue-u','fee-continue-c','fee-continue-l',
                              'fee-continue-r','fee-continue-g','fee-continue-i','fee-continue-o')))
    stdout = (folder / 'stdout').read_bytes()
    need(b'1 passed; 0 failed; 0 ignored' in stdout and b'NAM_S07_PHASE_PASS' in stdout,
         'NONZERO_CURRENT_PHASE_REQUIRED')
    if ROOT == RECOVERY_ROOT:
        runtime = read(ROOT/'runtime.json')
        manifest = Path(runtime['native_directory'])/'manifest.json'
        save(folder/'phase-result.json', {
            'schema': 'cec-nam-s09-phase-terminal-v1', 'status': 'PASS_ADAPTER',
            'phase': name, 'height': height, 'root': str(ROOT),
            'runtime_sha256': sha(ROOT/'runtime.json'),
            'native_manifest_sha256': sha(manifest) if manifest.exists() else None,
            'wallet_test': roles['wallet_test'], 'wait_sha256': sha(folder/'wait.json'),
            'deadline_monotonic_ns': phase_deadline,
            'scope': 'phase adapter exit; native finality and accounting have separate authenticated checks'})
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


def select_s09_pre_protection_clients(runtime, roles, build_id=None):
    """Replace only unprotected client code; enrolled state and archive pins stay exact."""
    path = ROOT/'pre-enrollment-worker-selection.json'
    previous = None
    if os.path.lexists(path):
        info = path.lstat()
        need(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
             and stat.S_IMODE(info.st_mode) == 0o600 and info.st_nlink == 1
             and 0 < info.st_size <= 65536, 'BOUNDED_PRIVATE_INITIAL_WORKER_SELECTION')
        previous = read(path)
        need(type(previous) is dict and previous.get('schema') == 'cec-nam-s09-pre-protection-client-v1',
             'S09_PRE_PROTECTION_SELECTION_SCHEMA')
        if build_id is None:
            build_id = previous.get('worker_build_id')
        need(build_id == previous.get('worker_build_id'), 'RETAINED_INITIAL_WORKER_SELECTION_CHANGED')
    if build_id is None:
        return roles
    need(type(build_id) is str and len(build_id) == 64
         and all(c in '0123456789abcdef' for c in build_id), 'EXACT_INITIAL_WORKER_BUILD_REQUIRED')
    need(roles['archive'] == runtime['roles']['archive']
         and roles['verifier'] == runtime['roles']['verifier'], 'S09_ORIGINAL_ARCHIVE_VERIFIER_PINS_REQUIRED')
    bindings = {'original_runtime_sha256': sha(ROOT/'runtime.json'),
                'native_manifest_sha256': sha(Path(runtime['native_directory'])/'manifest.json'),
                'provider_plan_sha256': sha(ROOT/'provider-plan'),
                'original_archive_sha256': runtime['roles']['archive']['sha256_hex'],
                'original_provider_sha256': runtime['roles']['provider']['sha256_hex'],
                'original_current_discovery_sha256': runtime['roles']['current_discovery']['sha256_hex']}
    if previous is None:
        absent = ['recovery-protection-ready.json', 'setup-result.json', 'recovery-kit-check.json',
                  'recovery-save-kit-authorized.json', 'saved-recovery/bob-original-kit']
        absent += [f'w/{owner}/{marker}' for owner in ('p', 'q', 'r') for marker in (
            'protection-context', 'protection-context-before-first-kit-history', 'original-kit',
            'saved-kit-exported', 'saved-kit-checked', 'saved-kit-replacement-binding')]
        need(not any(os.path.lexists(ROOT/name) for name in absent)
             and not any(ROOT.glob('recovery-operation-*.json')),
             'S09_CLIENT_SELECTION_REQUIRES_BEFORE_FIRST_PROTECTION_OR_KIT')
    artifact = module('nam_s09_pre_protection_client_artifacts', C/'scripts/cec_artifacts.py')
    store = artifact.Store()
    need(store.root == MAIN/'.local/artifact-store', 'CANONICAL_INITIAL_WORKER_STORE_REQUIRED')
    selected, build = validated_build_selection(store, build_id)
    need(selected == build_id and set(build['roles']) == {'provider'},
         'S09_EXACT_SINGLE_PROVIDER_CLIENT_ROLE_REQUIRED')
    need(type(build['provenance']) is dict
         and all(build['provenance'].get(name) == digest for name, digest in bindings.items()),
         'INITIAL_WORKERS_ORIGINAL_CONTEXT_REQUIRED')
    row = build['roles']['provider']
    client = {'path': str(store.object(row['sha256'])), 'sha256_hex': row['sha256']}
    workers = {'provider': client, 'current_discovery': client}
    record = {'schema': 'cec-nam-s09-pre-protection-client-v1', 'worker_build_id': build_id,
              **bindings, 'original_archive': runtime['roles']['archive'],
              'original_provider': runtime['roles']['provider'],
              'original_current_discovery': runtime['roles']['current_discovery'], 'roles': workers}
    exact(path, encoded(record))
    return {**roles, **workers}


def select_pre_enrollment_workers(runtime, roles, build_id=None):
    """Select scoped initial workers without borrowing another fixture's authority."""
    if ROOT == RECOVERY_ROOT:
        return select_s09_pre_protection_clients(runtime, roles, build_id)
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
        if ROOT not in (RECOVERY_ROOT, *FEE_ROOTS, *SWAPS_S18_ROOTS):
            return None, None, None
        # Authenticate the original frozen driver before executing its module.
        # This actual Store.select result is cached only in this startup, while
        # Run separately checks current native/profile/signing context.
        artifact = module('nam_payments_original_controller_artifacts', C/'scripts/cec_artifacts.py')
        store = artifact.Store()
        need(store.root == MAIN/'.local/artifact-store', 'CANONICAL_CONTROLLER_STORE_REQUIRED')
        selected, original = validated_build_selection(store, runtime['runtime_build'])
        need(selected == runtime['runtime_build'], 'ORIGINAL_RUNTIME_BUILD_REQUIRED')
        manifest = read(Path(runtime['native_directory'])/'manifest.json')
        row = original['roles']['driver']
        need(row['sha256'] == manifest['binaries']['driver']['sha256']
             and sha(C/'scripts/cec-lab') == row['sha256']
             and sha(C/'scripts/cec_artifacts.py') == original['roles']['artifact_helper']['sha256'],
             'ORIGINAL_EXECUTING_CONTROLLER_SOURCE_REQUIRED')
        return None, None, store.object(row['sha256'])
    s18_r3 = ROOT == C/'.local/CEC-SWAPS/S18-P2/r3'
    need((ROOT in (*SUPPLY_ROOTS, *FEE_ROOTS) or s18_r3) and len(build_id) == 64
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
    if s18_r3:
        expected['standing_authority_sha256'] = '6e7df53d7747be8727140c2744d63e66145d8c4bfc2fd63c10ae45ad12089b82'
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


def fee_worker_abis():
    return dict(provider='pndr-s17-provider-request-file-v1',archive='pndr-s17-archive-request-file-v1',
        envelope='pndr-nd1-open-stdio-v1',seal='pndr-nd1-seal-stdio-v1',
        contact='pndr-contact-history-stdio-v1',verifier='pndr-native-archive-private-root-stdio-v1',
        current_discovery='pndr-current-discovery-request-file-v1')


def validate_s12_preflight(paths, policy):
    """Require the actual cold component run before enrolling the primary."""
    record = read(S12_PREFLIGHT_ROOT/'frozen-preflight-attestation.json')
    need(record.get('schema') == 'cec-nam-s12-frozen-preflight-v1'
         and record.get('status') == 'PASS'
         and record.get('roles_sha256') == {name: sha(path) for name, path in paths.items()}
         and record.get('fee_policy') == policy,
         'S12_MATCHING_COLD_PREFLIGHT_REQUIRED')
    for name, digest in record['checked_files'].items():
        need(sha(S12_PREFLIGHT_ROOT/name) == digest, 'S12_PREFLIGHT_EVIDENCE_CHANGED')
    need(read(S12_PREFLIGHT_ROOT/record['cleanup_path']).get('status') == 'PASS',
         'S12_PREFLIGHT_CLEANUP_REQUIRED')
    for path in (S12_PREFLIGHT_ROOT/'captures').glob('*/process.json'):
        need(not retained_handle_live(read(path)), 'S12_PREFLIGHT_CHILD_STILL_LIVE')
    for row in read(S12_PREFLIGHT_ROOT/'native/processes.json')['processes']:
        need(not retained_handle_live(row), 'S12_PREFLIGHT_NATIVE_STILL_LIVE')


def reconcile_s12_pool_conversions(summary, initial_pools):
    """Independent integer readback of the existing accountant, without execution."""
    funding = summary['staking']['funding_records']
    need([row['height'] for row in funding] == list(range(1, summary['height']+1))
         and summary['native_supply']['precision'] == 0
         and summary['native_supply']['eligible_rewards'] == summary['height'] < 200_000_000,
         'S12_EXACT_ELIGIBLE_SUBSIDY_HEIGHTS')
    fees = {}
    for row in summary['monetary_records']:
        fees[row['height']] = fees.get(row['height'], 0)+int(row['fee'])
    rates = {pool['pool_id_hex']: pool['commission_rate'] for pool in summary['staking']['pools']}
    state = {key: dict(backing=int(value)*4096, supply=int(value)*4096, reserve=0, carry=0, minted=0)
             for key, value in initial_pools.items()}
    for block in funding:
        need(int(block['reward_atoms']) == 4_000_000
             and int(block['fee_atoms']) == fees.get(block['height'], 0), 'S12_PER_BLOCK_SUBSIDY_AND_FEE_SOURCE')
        for row in block['allocations']:
            key = row['pool_id_hex']; previous = state[key]
            need(int(row['quote_backing_quanta']) == previous['backing']
                 and int(row['quote_supply_units']) == previous['supply']
                 and int(row['reserve_before_quanta']) == previous['reserve'], 'S12_POOL_ORIGINAL_CONVERSION_QUOTE')
            gross = int(row['allocation_atoms'])*4096
            commission, carry = divmod(gross*rates[key]+previous['carry'], 1_000_000)
            backing = previous['backing']+gross-commission
            available = previous['reserve']+commission
            minted = available*previous['supply']//backing if gross else 0
            cost = (minted*backing+previous['supply']-1)//previous['supply'] if minted else 0
            need(int(row['commission_quanta']) == commission and int(row['rate_carry']) == carry
                 and int(row['minted_units']) == minted and int(row['cost_quanta']) == cost,
                 'S12_POOL_Q4096_COMMISSION_CONVERSION_CEIL_COST')
            state[key] = dict(backing=backing+cost, supply=previous['supply']+minted,
                              reserve=available-cost, carry=carry, minted=previous['minted']+minted)
    for pool in summary['staking']['pools']:
        actual = state[pool['pool_id_hex']]
        need(all(int(pool[field]) == actual[key] for field, key in (
            ('backing_quanta', 'backing'), ('supply_units', 'supply'),
            ('commission_reserve_quanta', 'reserve'), ('commission_rate_carry', 'carry'),
            ('commission_units', 'minted'))), 'S12_EXACT_FINAL_POOL_CONVERSION_STATE')


def reconcile_fee_cut(summary, snapshots, stages, initial_pools, preflight=False, s12=False):
    """Read-only oracle over authenticated replay and ordinary owner observations."""
    expected_fees=12 if s12 else 41 if preflight else 15
    expected_outputs=13 if s12 else 6 if preflight else 14
    expected_spends=7 if s12 else 4 if preflight else 8
    records=summary['monetary_records']; by_tx={row['transaction']:row for row in records}
    need(len(records)==len(stages)==(4 if s12 else 2 if preflight else 6)
         and summary['operation_count']==len(stages) and summary['spent_count']==expected_spends
         and sum(row['fee'] for row in records)==expected_fees,'FEE_EXACT_FINALIZED_OPERATIONS')
    need(sum(len(row['outputs']) for row in records)==expected_outputs
         and len(set(nf for row in records for nf in row['nullifiers']))==expected_spends,
         'FEE_EXACT_OUTPUT_AND_SPEND_COUNTS')
    for stage,snapshot in stages.items():
        observation=snapshot['observation']; tx=observation['transaction']; row=by_tx[tx]
        need(row['nullifiers']==[item['nullifier'] for item in observation['inputs']]
             and row['outputs']==[output['commitment'] for output in snapshot['outputs']],
             'FEE_NATIVE_EXACT_ORIGINAL_EFFECTS_'+stage)
    t,c=(by_tx[stages[key]['observation']['transaction']] for key in ('t','c'))
    need(t['height']==c['height'] and t['index']<c['index'],'FEE_NATIVE_ATOMIC_TARGET_FIRST')
    notes=[]
    for name,snapshot in snapshots.items():
        need(snapshot['height']==summary['height'] and snapshot['state_hash']==summary['state_hash_hex']
             and snapshot['tree_root']==summary['root_hex'] and snapshot['tree_size']==summary['tree_size'],
             'FEE_ORDINARY_OWNER_AUTHENTICATED_CUT')
        need(all(not note['locked'] for note in snapshot['notes']),'FEE_NO_REMAINING_OWNED_LOCKS')
        notes += snapshot['notes']
    included=set(by_tx)
    associated=[note for note in notes if note['origin'] in included]
    need(len(associated)==expected_outputs and len({note['commitment'] for note in associated})==expected_outputs,
         'FEE_ALL_OUTPUTS_ORDINARY_IMPORTED_ONCE')
    for note in associated:
        need(summary['commitments_hex'][note['position']]==note['commitment']
             and by_tx[note['origin']]['outputs'][note['index']]==note['commitment'],'FEE_EXACT_ORDERED_OUTPUT_POSITION')
    if s12:
        oracle={'alice':[937,560,930],'bob':[60,140,50],'carol':[91,0,0]}
        for name,amounts in oracle.items():
            need([int(snapshots[name]['balances'].get(asset,'0')) for asset in ('00'*32,'01'*32,'02'*32)]==amounts,
                 'S12_FINAL_OWNER_AMOUNTS_'+name)
        tokens={token['asset']:token for token in snapshots['alice']['supplies']['tokens']}
        a,b=(tokens[asset*32] for asset in ('01','02'))
        need(a['policy']=='lifetime_cap' and a['lifetime_cap']=='2000' and a['lifetime_issued']=='1400'
             and a['outstanding']=='1400' and a['burned']=='0' and a['authority_nonce']=='0', 'S12_A_UNCHANGED_SUPPLY')
        need(b['policy']=='issuer_managed' and b['lifetime_issued']=='1880' and b['outstanding']=='1880'
             and b['burned']=='0' and b['authority_nonce']=='1','S12_B_AUTHORIZED_ONCE_ONLY_MINT')
        need(sum(bool(note['spent']) for note in associated)==4
             and sum(not note['spent'] for note in associated)==9,'S12_CREATED_OUTPUT_DISPOSITIONS')
    elif not preflight:
        oracle={'alice':[906,500,800,0],'bob':[128,200,100,80],'carol':[51,0,0,0]}
        for name,amounts in oracle.items():
            actual=[int(snapshots[name]['balances'].get(asset,'0')) for asset in ('00'*32,'01'*32,'02'*32,'03'*32)]
            need(actual==amounts,'FEE_FINAL_OWNER_AMOUNTS_'+name)
        token=next(token for token in snapshots['alice']['supplies']['tokens'] if token['asset']=='03'*32)
        need(token['policy']=='lifetime_cap' and token['lifetime_cap']=='100' and token['lifetime_issued']=='80'
             and token['burned']=='0' and token['outstanding']=='80' and token['authority_nonce']=='1','FEE_AUTHORIZED_X_SUPPLY')
    staking=summary['staking']; funding=staking['funding_records']
    subsidy=sum(row['reward_atoms'] for row in funding); fees=sum(row['fee_atoms'] for row in funding)
    need(fees==expected_fees and int(staking['funded_fee_atoms'])==fees
         and int(staking['funded_subsidy_atoms'])==subsidy
         and int(summary['collected_fees_atomic'])==int(summary['outstanding_fee_holdings_atomic'])==0,
         'FEE_ACTUAL_CONSUMER_SOURCE_ONCE')
    need(summary['native_supply']['genesis_issued']=='200000000000000'
         and int(summary['native_supply']['future_issued'])==subsidy
         and int(summary['issued_atomic'])==200000000000000+subsidy
         and summary['native_supply']['burned']=='0','FEE_NO_CEC_ISSUANCE_FROM_FEES')
    for row in funding:
        powers={pool['pool_id_hex']:pool['power'] for pool in row['effective']}; total=sum(powers.values())
        amount=row['reward_atoms']+row['fee_atoms'];quotas={key:divmod(amount*power,total) for key,power in powers.items()}
        wanted={key:value[0] for key,value in quotas.items()}
        for key in sorted(quotas,key=lambda key:(-quotas[key][1],bytes.fromhex(key)))[:amount-sum(wanted.values())]:wanted[key]+=1
        need({pool['pool_id_hex']:pool['allocation_atoms'] for pool in row['allocations']}==wanted,'FEE_ACTUAL_COMBINED_S_F_ROUNDING')
    pooled=0
    for pool in staking['pools']:
        gross=int(pool['cumulative_gross_atoms'])*4096
        commission,carry=divmod(gross*pool['commission_rate'],1000000)
        need(int(pool['cumulative_commission_quanta'])==commission and pool['commission_rate_carry']==carry,
             'FEE_POOL_COMMISSION_CARRY')
        assets=sum(int(pool[key]) for key in ('backing_quanta','commission_reserve_quanta','held_reserve_quanta','paid_native_quanta'))
        need(assets==initial_pools[pool['pool_id_hex']]*4096+gross,'FEE_ALL_POOL_CONSERVATION');pooled+=assets
        need(int(pool['operator_units'])+int(pool['delegator_units'])==int(pool['supply_units']),'FEE_POOL_UNIT_CONSERVATION')
    need(sum(int(pool['cumulative_gross_atoms']) for pool in staking['pools'])==subsidy+fees
         and pooled%4096==0 and 151000000000000-fees+45000000000000+pooled//4096==int(summary['issued_atomic']),
         'FEE_FULL_NATIVE_PARTITION_CONSERVATION')
    if s12:
        reconcile_s12_pool_conversions(summary, initial_pools)
    return dict(status='PASS',height=summary['height'],fees_atoms=fees,subsidy_atoms=str(subsidy),
        finalized_operations=len(stages),real_outputs=expected_outputs,distinct_spends=expected_spends,
        full_native_conservation=True,actual_pool_sources_and_combined_rounding=True)


def prepare(args):
    # Earlier fixture constructors are displaced; retained state is never reset.
    need(ROOT in S12_ROOTS, 'CURRENT_FRESH_S12_ROOT_REQUIRED')
    need(not ROOT.exists(), 'FRESH_ABSENT_SELECTED_RUN_REQUIRED')
    roles_input = read(args.roles)
    build_metadata = roles_input.pop('_build_metadata', None)
    need(isinstance(build_metadata, dict) and build_metadata, 'CURRENT_BUILD_METADATA_REQUIRED')
    paths = {name: Path(value['path'] if isinstance(value, dict) else value).resolve(strict=True)
             for name, value in roles_input.items()}
    runtime_names = {'engine', 'helper', 'node', 'wallet', 'generator', 'engine_guard',
                     'driver', 'artifact_helper'}
    worker_names = {'wallet_test', 'provider', 'archive', 'envelope', 'seal', 'contact', 'verifier',
                    'history', 'current_discovery'}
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
        'crates/cec-wallet/src/nam_recovery_native.rs',
        'crates/cec-wallet/src/nam_fees_native.rs',
        'crates/cec-core/src/pndr_nam_s10_binding.rs',
        'crates/cec-core/src/pndr_nam_s12_binding.rs',
        'crates/cec-core/src/pndr_nam_binding.rs',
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
    provenance = {'scope': 'S12 current isolated native acceptance, healthy original pair',
                  'source_head': git(['rev-parse', 'HEAD']).decode().strip(),
                  'tracked_diff_sha256': hashlib.sha256(git(['diff', '--binary', 'HEAD'])).hexdigest(),
                  'new_source_files': new_source_files,
                  'cargo_locks': {str(path.relative_to(C)): sha(path) for path in
                                  [C/'Cargo.lock', C/'experiments/pndr-private/Cargo.lock',
                                   C/'experiments/pndr-mailbox/Cargo.lock']},
                  'build_metadata': build_metadata}
    runtime_build = store.publish_build({name: paths[name] for name in runtime_names}, provenance)
    worker_build = store.publish_build({name: paths[name] for name in worker_names}, provenance)
    _, runtime = validated_build_selection(store, runtime_build)
    _, workers = validated_build_selection(store, worker_build)
    need(args.fee_policy is not None, 'MEASURED_FEE_POLICY_REQUIRED')
    fee_policy = read(args.fee_policy)
    need(fee_policy.get('schema') == 'cec-nam-s12-policy-v1'
         and isinstance(fee_policy.get('resource_policy'), dict)
         and isinstance(fee_policy.get('optional_selection'), dict),
         'MEASURED_FEE_POLICY_SCHEMA')
    if ROOT == S12_ROOT:
        validate_s12_preflight(paths, fee_policy)
    # The two selections above verified their real immutable objects in this
    # startup. Reuse those in-memory results when constructing launch paths.
    roles = {name: {'path': str(store.object(row['sha256'])),
                    'sha256_hex': row['sha256']} for name, row in workers['roles'].items()}
    helper = runtime['roles']['helper']
    roles['helper'] = {'path': str(store.object(helper['sha256'])),
                       'sha256_hex': helper['sha256']}
    for path in [MAIN/'.local/CEC-NAM', ROOT.parent, ROOT]:
        private_dir(path)
    for name in ['captures', 'history', 'surfaces']:
        private_dir(ROOT/name)
    native_directory = ROOT/'native'
    runtime_input = {'schema': 'cec-nam-payments-runtime-v1', 'journey': 'acceptance', 'roles': roles,
                              'native_directory': str(native_directory),
                              'coordinator': roles['provider'],
                              'token_hex': '01'*32, 'token_b_hex': '02'*32, 'token_c_hex': '03'*32, 'token_d_hex': '04'*32, 'runtime_build': runtime_build,
                              'worker_build': worker_build}
    with socket.socket() as address_probe:
        address_probe.bind(('127.0.0.1', 0))
        runtime_input['history_address'] = '127.0.0.1:'+str(address_probe.getsockname()[1])
    runtime_input.update(proof_timeout_seconds=1800, native_ready_parent_seconds=7200,
                         fee_contribution_offer=9, current_discovery=roles['current_discovery'], fee_policy=fee_policy)
    save(ROOT/'runtime.json', runtime_input)
    save(ROOT/'artifact-bindings.json', {'runtime': runtime, 'workers': workers,
                                       'provenance': provenance})
    save(ROOT/'forecast.json', {
        'schema':'cec-nam-s12-finite-forecast-v1','before_identity':True,
        'scope':'cold component setup/restore only, no financial operations' if ROOT==S12_PREFLIGHT_ROOT else 'current NAM native acceptance',
        'provider_arrangement':'healthy original pair',
        'original_candidates':0 if ROOT==S12_PREFLIGHT_ROOT else 4,
        'finalized_operations':0 if ROOT==S12_PREFLIGHT_ROOT else 4,
        'real_outputs':0 if ROOT==S12_PREFLIGHT_ROOT else 13,
        'consumed_inputs':0 if ROOT==S12_PREFLIGHT_ROOT else 7,
        'retired_candidates':0,
        'phase_seconds':7200,'native_start_seconds':900,'controller_seconds':86400,
        'funded_seconds':604800,'max_native_height':128,'history_source_bytes':67108864,
        'proof_seconds':1800,'pause_during_private_work':True,
        'trust_seconds':86400,'evidence_seconds':103680,'unbonding_seconds':120960,
        'initializer_rayon_threads':8,'runtime_owner_rayon_threads':4,'node_proof_threads':4,
        'node_verification_workers':1,'collector_workers':1,'engine_workers':1,'declared_aggregate_workers':32,
        'rationale':'Current bounded proof/private stage parents plus conservative setup/import/archive room inside original seven-day service terms.'})
    capture = Capture(ROOT/'captures')
    try:
        phase(capture, roles, 'identity')
        plan = read(C/'crates/cec-lab/examples/local-plan.json')
        plan.update(wallets=['alice', 'bob', 'carol'], validator_count=4,
                    nam_owners=read(ROOT/'owners.json'), pndr_local_authorization=True)
        authorities = read(ROOT/'supply-authorities.json')
        plan['nam_admission_key_hex'] = authorities['admission']
        plan['nam_s12'] = dict(initial_height=1,protocol_minimum=1000000,trust_seconds=86400,evidence_seconds=103680,unbonding_seconds=120960,local_profile_hex=fee_policy['local_profile_id_hex'])
        plan['resource_policy'] = fee_policy['resource_policy']
        plan['local']['optional_selection'] = fee_policy['optional_selection']
        plan['nam_s12_binding'] = dict(capacity_id_hex=fee_policy['private_capacity_id_hex'],
            owners=[dict(owner=owner,owner_key_hex=plan['nam_owners'][owner],owner_root=str(ROOT/'w'/role),endpoint_root=str(ROOT/role)) for owner,role in [('alice','p'),('bob','q'),('carol','r')]],
            workers={role:{**roles[role],'abi':abi} for role,abi in fee_worker_abis().items()})
        plan['nam_s12_binding']['restored_owner_root'] = str(ROOT/'restored/bob')
        plan['consensus_limits'].update(max_transaction_bytes=67000, max_frame_bytes=131072,
                                       max_checkpoint_bytes=1048576, max_checkpoint_transactions=64)
        plan['local'].update(initializer_proof_threads=8,node_proof_threads=4,proof_workers=4,
                verification_workers=1,collector_workers=1,engine_workers=1,aggregate_worker_budget=32,request_timeout_ms=30000)
        # Finite selected local timing, prospectively bound before validator identities.
        plan['local']['checkpoint_interval_ms'] = 60000
        save(ROOT/'plan.json', plan)
        capture.call('initialize', [sys.executable, '-B', C/'scripts/cec-lab', 'init',
                                   '--artifact-build', runtime_build, '--input', ROOT/'plan.json',
                                   '--run', native_directory, '--engine-guard-candidate', C/'.local/engine-guard-builds/nam-s12-current-01/evidence/candidate-lock.json'], {**os.environ, 'CEC_LAB_REPOSITORY': str(C)}, 1800)
    finally:
        save(ROOT/'prepare-cleanup.json', capture.stop())
    print('NAM_S12_PREPARED', flush=True)


class Journey:
    def __init__(self, owner_build=None, provider_daemon_build=None, pre_enrollment_build=None, current_discovery_build=None, controller_build=None, recovery_attempt=None, archive_verifier_build=None, owner_recovery_artifact_correction=None, s04_application_selection=None, s04_application_selection_sha256=None, swaps_s09_application_selection=None, swaps_s09_application_selection_sha256=None):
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
        self.controller_sha256 = None if controller_path is None else sha(controller_path)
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
        selected_application = {}
        need(s04_application_selection is None or swaps_s09_application_selection is None,
             'CROSSED_APPLICATION_SELECTION')
        if s04_application_selection is not None or s04_application_selection_sha256 is not None:
            need(s04_application_selection is not None and s04_application_selection_sha256 is not None,
                 'S04_APPLICATION_SELECTION_PAIR_REQUIRED')
            selected_application = dict(s04_application_selection=s04_application_selection,
                                        s04_application_selection_sha256=s04_application_selection_sha256)
        if swaps_s09_application_selection is not None or swaps_s09_application_selection_sha256 is not None:
            need(swaps_s09_application_selection is not None and swaps_s09_application_selection_sha256 is not None,
                 'SWAPS_S09_APPLICATION_SELECTION_PAIR_REQUIRED')
            selected_application = dict(swaps_s09_application_selection=swaps_s09_application_selection,
                swaps_s09_application_selection_sha256=swaps_s09_application_selection_sha256)
        self.run = self.lab.Run(self.native_directory, controller_build_id=controller_id,
                               controller_build=controller_metadata, **selected_application)
        # Confine this owned controller before provider/clock/actor descendants;
        # later native starts verify that inherited envelope without narrowing.
        self.run.enforce_workload_envelope()
        self.capture = Capture(ROOT/'captures')
        self.provider = None
        self.history_server = None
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
            for service in ('alice_coordinator', 'bob_coordinator', 'history_server'):
                process = getattr(self, service, None)
                if process is not None:
                    need(process.poll() is None, 'OWNED_'+service.upper()+'_TERMINAL')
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
            initial_clock = origin if ROOT in FEE_ROOTS else 100
            put(ROOT/'clock', initial_clock.to_bytes(8, 'big'))
            previous = initial_clock
        def advance():
            nonlocal previous
            now = int(time.time()) if ROOT in FEE_ROOTS else 100+int(time.time()-origin)
            need(now >= previous, 'CLOCK_REWIND')
            funding_origin = int.from_bytes((ROOT/'funding-origin').read_bytes(), 'big') if (ROOT/'funding-origin').exists() else (origin if ROOT in FEE_ROOTS else 100)
            need(now < funding_origin+read(ROOT/'limits.json')['funded_seconds'], 'FINITE_SERVICE_HORIZON')
            if ROOT == RECOVERY_ROOT or ROOT in SWAPS_S18_ROOTS:
                with (ROOT/'clock').open('r+b', buffering=0) as stream:
                    need(os.pwrite(stream.fileno(), now.to_bytes(8, 'big'), 0) == 8, 'COMPLETE_PROVIDER_CLOCK')
                    os.fsync(stream.fileno())
                previous = now
                return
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

    def fee_capture_validator_vector(self,height,block_raw):
        if ROOT not in (*FEE_ROOTS, *SWAPS_S18_ROOTS):return
        block=json.loads(block_raw,object_pairs_hook=self.lab.pairs)
        header=block.get('result',block)['block']['header']
        if header['next_validators_hash']==header['validators_hash']:return
        path=ROOT/'history'/f'validators-{height+1}.json'
        if path.exists():return
        node=self.run.manifest['validators'][0]
        request=urllib.request.Request(f"http://{node['engine_rpc']}/validators?height={height+1}&per_page=100")
        left=(self.capture.deadline_ns-time.monotonic_ns())/1_000_000_000
        need(left>0,'FEE_VALIDATOR_CAPTURE_PARENT')
        with self.lab.OPENER.open(request,timeout=min(left,30)) as response:raw=response.read(1048577)
        need(0<len(raw)<=1048576,'FEE_FULL_VALIDATOR_VECTOR_BOUND')
        value=json.loads(raw,object_pairs_hook=self.lab.pairs).get('result')
        need(isinstance(value,dict) and int(value['block_height'])==height+1
             and int(value['count'])==int(value['total'])==len(value['validators'])==4,'FEE_COMPLETE_ACTUAL_VALIDATOR_VECTOR')
        exact(path,raw)

    def history(self, through):
        limit = read(ROOT/'limits.json')['max_native_height']
        if ROOT == RECOVERY_ROOT:
            limit = min(limit, read(ROOT/'forecast.json')['max_native_height'])
        need(0 < through <= limit, 'SELECTED_FINITE_NATIVE_HISTORY')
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
                if ROOT == RECOVERY_ROOT or ROOT in S12_ROOTS:
                    need((ROOT/'history'/f'replay-{height}.json').is_file(),
                         'ORIGINAL_CHECKPOINT_REPLAY_METADATA_REQUIRED')
                self.fee_capture_validator_vector(height,retained[0][0].read_bytes())
                continue
            checkpoint = self.api(0, 'get_checkpoint', height=height)
            need(type(checkpoint) is self.lab.checkpoints.Checkpoint
                 and checkpoint.height == height, 'CURRENT_CHECKPOINT_SEQUENCE')
            for raw, stem, bound in [(checkpoint.block, 'block', self.lab.checkpoints.MAX_BLOCK),
                                     (checkpoint.commit, 'commit', self.lab.checkpoints.MAX_COMMIT)]:
                need(0 < len(raw) <= bound, 'SIGNED_HISTORY_CAPTURE_BOUND')
                exact(ROOT/'history'/f'{stem}-{height}.json', raw)
            self.fee_capture_validator_vector(height,checkpoint.block)
            if ROOT == RECOVERY_ROOT or ROOT in S12_ROOTS:
                replay = checkpoint.replay
                exact(ROOT/'history'/f'replay-{height}.json', encoded({
                    'state_hash_hex': replay.state_hash.hex(), 'root_hex': replay.root.hex(),
                    'tree_size': replay.tree_size, 'engine_block_hash_hex': replay.engine_block_hash.hex()}))

    def s12_original_owner_offline(self, require_inputs=True):
        need(ROOT in S12_ROOTS, 'S12_ORIGINAL_OWNER_ROUTING_SCOPE')
        inputs = ROOT/'restored/bob/original-inputs'
        checked = read(ROOT/'recovery-kit-check.json')
        denied = read(ROOT/'s12-device-denial.json')
        kit_hash = sha(ROOT/'saved-recovery/bob-original-kit')
        card_hash = sha(ROOT/'saved-recovery/bob-original-card.json')
        need(checked.get('status') == denied.get('status') == 'PASS'
             and checked.get('original_wallet_use_ends_here') is True
             and checked['kit']['sha256_hex'] == denied.get('kit_sha256') == kit_hash
             and checked['card']['sha256_hex'] == denied.get('card_sha256') == card_hash,
             'S12_ORIGINAL_KIT_AND_DEVICE_DENIAL_REQUIRED')
        if require_inputs or inputs.exists():
            need(inputs.is_dir() and not inputs.is_symlink() and inputs.resolve() == inputs,
                 'S12_CANONICAL_IMPORTED_ORIGINAL_INPUTS')
            for name in ('original', 'software-backend', 'service-recovery', 'enrollment',
                         'receive-key-cipher', 'change-key-cipher'):
                path = inputs/name
                need(path.is_file() and not path.is_symlink(), 'S12_COMPLETE_IMPORTED_ORIGINAL_FACTORS')
        # Routing DATA only. First R materializes the kit before rebind; the
        # coordinator then authenticates both signed configs and the setup digest.
        exact(ROOT/'original-owner-offline.json', encoded(dict(
            schema='cec-nam-s12-imported-provider-routing-v1',
            source='restored/bob/original-inputs', kit_sha256=kit_hash, card_sha256=card_hash,
            device_denial_sha256=sha(ROOT/'s12-device-denial.json'))))

    def start_providers(self):
        if ROOT in S12_ROOTS and (ROOT/'restored/bob/original-inputs').exists():
            self.s12_original_owner_offline()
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
        def start(label):
            nonlocal native_running
            native_running = True
            self.lifecycle(label, 'start')
        def stop(label):
            nonlocal native_running
            result = self.lifecycle(label, 'stop')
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

    def recovery_enroll_replacement(self):
        marker = ROOT/'recovery-replacement-enrolled.json'
        if marker.exists():
            need((ROOT/'q/original-replacement-bootstrap').is_file(),
                 'RETAINED_ORIGINAL_REPLACEMENT_REQUIRED')
            return
        self.capture.stop_one(self.provider)
        self.provider = None
        def blob(path):
            raw = str(path).encode()
            return len(raw).to_bytes(4, 'big')+raw
        plan = ROOT/'recovery-replacement-enroll-plan'
        exact(plan, b'PNDRS30PLAN\x01\x01'+blob(ROOT)+blob(ROOT/'clock'))
        folder = self.capture.call('recovery-replacement-enroll',
            [self.coordinator['path'], '--s30-provider', plan], timeout=7200)
        need((ROOT/'q/original-replacement-bootstrap').is_file(),
             'ACTUAL_PRELOSS_ORIGINAL_REPLACEMENT_REQUIRED')
        exact(marker, encoded({'schema': 'cec-nam-s09-original-replacement-v1',
              'bootstrap_sha256': sha(ROOT/'q/original-replacement-bootstrap'),
              'before_kit': not (ROOT/'saved-recovery/bob-original-kit').exists(),
              'capture': str(folder)}))
        self.start_providers()

    def recovery_restore_sandbox(self, argv, bootstrap=False):
        """Expose original inputs and service sockets; all private caches stay out."""
        args = ['/usr/bin/bwrap', '--ro-bind', '/', '/', '--dev', '/dev', '--proc', '/proc',
                '--unshare-user', '--die-with-parent', '--tmpfs', '/tmp',
                '--perms', '0700', '--tmpfs', str(MAIN/'.local')]
        directories = set()
        def directory(path):
            path = Path(path)
            if path == MAIN/'.local' or path in directories:
                return
            directory(path.parent)
            args.extend(['--perms', '0700', '--dir', str(path)])
            directories.add(path)
        def mount(path, writable=False):
            path = Path(path)
            need(path.is_absolute() and path.exists() and not path.is_symlink()
                 and path.resolve() == path, 'CANONICAL_ORIGINAL_RESTORE_INPUT_REQUIRED')
            directory(path.parent)
            args.extend(['--bind' if writable else '--ro-bind', str(path), str(path)])
            if path.is_dir():
                directories.add(path)
        for role in self.roles.values():
            path = Path(role['path'])
            need(path.is_relative_to(MAIN/'.local/artifact-store/objects/sha256'),
                 'RESTORE_IMMUTABLE_ROLE_OBJECT_REQUIRED')
            mount(path)
        for name in ('runtime.json', 'clock',
                     'saved-recovery/bob-original-kit', 'saved-recovery/bob-original-card.json',
                     'native/manifest.json', 'native/engine-genesis.json',
                     'native/pndr-local-authorization.json', 'native/profile'):
            mount(ROOT/name)
        if (ROOT/'pre-enrollment-worker-selection.json').exists():
            mount(ROOT/'pre-enrollment-worker-selection.json')
            mount(ROOT/'pre-protection-client-acceptance.json')
            mount(ROOT/'provider-plan')
        mount(ROOT/'restored', writable=True)
        if ROOT in S12_ROOTS:
            for name in ('c.sock', 'enrollment', 'own-receive-enrollment',
                         'original-recovery-kit', 'sa/config', 'sb/config'):
                mount(ROOT/'q'/name, writable=name == 'c.sock')
            for service in ('sa', 'sb', 'ra', 'rb'):
                mount(ROOT/'q'/service/'m.sock', writable=True)
            for service in ('ra', 'rb'):
                # Original signed namespace/funding/READ authority only.
                mount(ROOT/'q'/service/'config')
        elif bootstrap:
            mount(ROOT/'recovery', writable=True)
        else:
            # These are original-kit home and signed client-authority projections,
            # not provider keys/databases. The maintained verifier still checks
            # their original pair, namespace, funding and capacity bindings.
            for name in ('c.sock', 'enrollment', 'original-recovery-kit', 'sa/config', 'sb/config'):
                mount(ROOT/'recovery/q'/name, writable=name == 'c.sock')
            # Original-bootstrap selected own-receive survivor/replacement routes.
            # Create empty private parents and bind only their Unix sockets.
            for service in ('rb', 'rc'):
                mount(ROOT/'q'/service/'m.sock', writable=True)
        return args+list(map(str, argv))

    def recovery_provider_arrangement(self, absent):
        """Keep Bob's device offline; only external service copies remain."""
        need(absent in (0, 2), 'EXACT_NAM_PROVIDER_AVAILABILITY_SELECTION')
        if getattr(self, 'recovery_arrangement_absent', None) == absent:
            return
        if self.provider is not None:
            self.capture.stop_one(self.provider)
            self.provider = None
        def blob(path):
            raw = str(path).encode()
            return len(raw).to_bytes(4, 'big')+raw
        bootstrap = ROOT/'q/original-replacement-bootstrap'
        need(bootstrap.is_file() and sha(bootstrap) == read(ROOT/'recovery-replacement-enrolled.json')['bootstrap_sha256'],
             'PRELOSS_REPLACEMENT_BOOTSTRAP_REQUIRED')
        plan = ROOT/f'recovery-provider-arrangement-{absent}-plan'
        exact(plan, b'PNDRS30PLAN\x01\x03'+blob(ROOT)+blob(ROOT/'clock')+blob(bootstrap)+bytes([absent]))
        self.provider, folder = self.capture.spawn(f'recovery-providers-{absent}',
            [self.coordinator['path'], '--s30-provider', plan],
            {**os.environ, 'RAYON_NUM_THREADS': '4'})
        def listening(path):
            if not path.is_socket():
                return False
            with socket.socket(socket.AF_UNIX) as probe:
                probe.settimeout(.25)
                probe.connect(str(path))
            return True
        required = ['q/sb', 'q/rb', 'q/sc', 'q/rc', 'p/sa', 'p/ra']
        if absent == 2:
            required += ['q/sa', 'q/ra']
        self.until(lambda: all(listening(ROOT/name/'m.sock') for name in required),
                   bool, 'RECOVERY_ORIGINAL_SERVICE_COPY_ARRANGEMENT_READY', seconds=1800)
        if not hasattr(self, 'alice_coordinator'):
            worker = self.roles['archive']
            alice_plan = ROOT/'recovery-alice-healthy-plan'
            exact(alice_plan, b'PNDRCURRENTD\x01\x03'+blob(ROOT)+blob(ROOT/'clock')
                  +blob(Path(worker['path']))+bytes.fromhex(worker['sha256_hex'])
                  +blob(ROOT/'w/p/original')+blob(ROOT/'w/p/recovery-backend'))
            self.alice_coordinator, _ = self.capture.spawn('recovery-alice-coordinator',
                [self.coordinator['path'], '--local-current', alice_plan],
                {**os.environ, 'RAYON_NUM_THREADS': '4'})
        self.until(lambda: coordinator_transport_ready(self.alice_coordinator, ROOT/'p/c.sock'), bool,
                   'RECOVERY_HEALTHY_ALICE_COORDINATOR_READY', seconds=1800)
        self.recovery_arrangement_absent = absent
        return folder

    def recovery_loss_boundary(self):
        """Stop the failed original scope copy, then prove actual process denials."""
        private_dir(ROOT/'restored')
        private_dir(ROOT/'recovery')
        marker = ROOT/'recovery-provider-loss.json'
        folder = self.recovery_provider_arrangement(0)
        if folder is None:
            return
        def blob(path):
            raw = str(path).encode()
            return len(raw).to_bytes(4, 'big')+raw
        if not (ROOT/'recovery/inputs-ready.json').exists():
            phase(self.capture, self.roles, 'recovery-inputs',
                  argv_wrapper=lambda argv: self.recovery_restore_sandbox(argv, bootstrap=True))
        original = ROOT/'recovery/original-inputs'
        need((ROOT/'recovery/inputs-ready.json').is_file()
             and sha(original/'replacement-bootstrap')
                 == read(ROOT/'recovery-replacement-enrolled.json')['bootstrap_sha256'],
             'ORIGINAL_KIT_INPUTS_AUTHENTICATED')
        worker = self.roles['archive']
        bob_plan = ROOT/'recovery-bob-coordinator-plan'
        exact(bob_plan, b'PNDRS30PLAN\x01\x0b'+blob(ROOT)+blob(ROOT/'clock')
              +blob(ROOT/'recovery/q')+blob(original/'replacement-bootstrap')
              +blob(original/'original')+blob(original/'software-backend')
              +blob(Path(worker['path']))+bytes.fromhex(worker['sha256_hex'])+b'\x01')
        self.bob_coordinator, _ = self.capture.spawn('recovery-bob-coordinator',
            [self.coordinator['path'], '--s30-recover', bob_plan],
            {**os.environ, 'RAYON_NUM_THREADS': '4'})
        def coordinators_ready():
            need(self.alice_coordinator.poll() is None and self.bob_coordinator.poll() is None,
                 'RECOVERY_OWNED_COORDINATOR_TERMINAL')
            return (coordinator_transport_ready(self.alice_coordinator, ROOT/'p/c.sock')
                    and coordinator_transport_ready(self.bob_coordinator, ROOT/'recovery/q/c.sock'))
        self.until(coordinators_ready, bool, 'RECOVERY_ORIGINAL_ROOTED_COORDINATORS_READY', seconds=1800)
        # No old wallet process is relaunched. The mount boundary additionally
        # denies controller/provider process-root aliases despite host permissions.
        probes = [ROOT/'w/q', ROOT/'history', ROOT/'history-service',
                  ROOT/'q/sa', ROOT/'q/ra', ROOT/'result.json', ROOT/'initial-2-snapshot.json',
                  ROOT/'recovery-kit-check.json']
        for name in ('w/q', 'q/sa', 'q/ra'):
            need((ROOT/name).is_dir(), 'ACTUAL_UNAVAILABLE_DEVICE_OR_PROVIDER_DATA_REQUIRED')
        need((ROOT/'recovery-kit-check.json').is_file()
             and (ROOT/'initial-2-snapshot.json').is_file(), 'ACTUAL_RETAINED_ORACLE_DENIAL_REQUIRED')
        aliases = [Path('/proc')/str(pid)/'root'/str(path).lstrip('/')
                   for pid in (os.getpid(), self.provider.pid) for path in probes]
        script = (
            'import os,socket,struct,sys\n'
            'p,u,g=struct.unpack("3i",socket.socket(fileno=0).getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))\n'
            'assert p>0 and u==os.getuid()\n'
            'for name in sys.argv[1:]:\n'
            ' try: fd=os.open(name,os.O_RDONLY)\n'
            ' except (PermissionError,FileNotFoundError): continue\n'
            ' os.close(fd); raise AssertionError(name)\n')
        left, right = socket.socketpair()
        try:
            subprocess.run(self.recovery_restore_sandbox(['/usr/bin/python3', '-c', script,
                *probes, *aliases]), stdin=right, check=True, capture_output=True, timeout=30)
        finally:
            left.close()
            right.close()
        boundary = ROOT/f'recovery-loss-boundary-{folder.name}.json'
        save(boundary, {'schema': 'cec-nam-s09-loss-boundary-check-v1',
             'denied_paths': list(map(str, probes)), 'denied_proc_aliases': list(map(str, aliases)),
             'actual_peer_pid_positive': True, 'actual_peer_uid_matches': True,
             'provider_capture': str(folder)})
        exact(marker, encoded({'schema': 'cec-nam-s09-provider-loss-v1',
              'unavailable_original_scopes': ['q/sa', 'q/ra'],
              'surviving_scopes': ['q/sb', 'q/rb'], 'replacement_scopes': ['q/sc', 'q/rc'],
              'alice_original_receive_healthy': True,
              'restore_boundary': 'bubblewrap original-input allowlist with real Unix peer PID'}))

    def recovery_restore(self):
        completed = ROOT/'restored/bob/restore-complete'
        if completed.exists():
            return
        # All original-owner financial work is finished before selecting the
        # imported route. The first R request creates and authenticates its inputs.
        if ROOT in S12_ROOTS:
            self.s12_original_owner_offline(require_inputs=False)
        partial = ROOT/'restored/bob'
        if not partial.exists():
            phase(self.capture, self.roles, 'recovery-restore-to-fence',
                  current_discovery_selection=self.current_discovery_selection,
                  argv_wrapper=self.recovery_restore_sandbox)
        if not (ROOT/'restored/bob/writer-context').is_file():
            phase(self.capture, self.roles, 'recovery-resume-to-fence',
                  current_discovery_selection=self.current_discovery_selection,
                  argv_wrapper=self.recovery_restore_sandbox)
        need((ROOT/'restored/bob/writer-context').is_file(), 'ACTUAL_RETAINED_FENCE_REQUIRED')
        if not (ROOT/'restored/recovery-guard-refusal.json').exists():
            phase(self.capture, self.roles, 'recovery-guard-refusal',
                  current_discovery_selection=self.current_discovery_selection,
                  argv_wrapper=self.recovery_restore_sandbox)
        phase(self.capture, self.roles, 'recovery-resume', current_discovery_selection=self.current_discovery_selection,
              argv_wrapper=self.recovery_restore_sandbox)
        need(completed.is_file() and (ROOT/'restored/bob/owner-paths.json').is_file(),
             'ORDINARY_RESTORED_DISK_REOPEN_REQUIRED')

    def start_recovery_history(self, through):
        """Serve original public bytes independently of the lost private device."""
        # A retained completed stage may need an older prefix. Keep the already
        # authenticated live source monotone; it can serve that prefix too.
        if (self.history_server is not None and self.history_server.poll() is None
                and getattr(self, 'history_through', 0) >= through):
            return
        private_dir(ROOT/'history-service')
        corpus = ROOT/'history-service'/f'prefix-{through}'
        private_dir(corpus)
        entries = []
        formats = set()
        for height in range(1, through+1):
            row = {'height': height, 'replay': read(ROOT/'history'/f'replay-{height}.json')}
            for kind in ('block', 'commit'):
                source = ROOT/'history'/f'{kind}-{height}.json'
                raw = source.read_bytes()
                value = json.loads(raw)
                formats.add('cometbft_rpc_v1' if 'result' in value else 'cometbft_result_v1')
                target = corpus/source.name
                exact(target, raw)
                target.chmod(0o400)
                row[kind+'_sha256'] = hashlib.sha256(raw).hexdigest()
                row[kind+'_bytes'] = len(raw)
            entries.append(row)
        need(len(formats) == 1, 'ORIGINAL_HISTORY_SINGLE_NATIVE_FILE_FORMAT')
        manifest = corpus/'manifest.json'
        exact(manifest, encoded({'schema': 'cec-retained-checkpoint-history-v3',
              'checkpoint_format': next(iter(formats)), 'archived_height': through,
              'checkpoints': entries}))
        manifest.chmod(0o400)
        if self.history_server is not None:
            self.capture.stop_one(self.history_server)
        worker = self.roles['history']
        need(sha(Path(worker['path'])) == worker['sha256_hex'], 'ORIGINAL_HISTORY_WORKER_PIN')
        self.history_server, _ = self.capture.spawn('recovery-history', [worker['path'],
            '--manifest', manifest, '--manifest-sha256', sha(manifest),
            '--address', self.runtime['history_address'], '--lifetime-seconds', '21600'])
        def ready():
            need(self.history_server.poll() is None, 'ORIGINAL_HISTORY_SERVICE_TERMINAL')
            return self.run.public_request(self.runtime['history_address'],
                {'operation': 'get_checkpoint', 'height': through}, timeout=5)
        self.until(ready, lambda checkpoint: type(checkpoint) is self.lab.checkpoints.Checkpoint
                   and checkpoint.height == through
                   and checkpoint.block == (corpus/f'block-{through}.json').read_bytes()
                   and checkpoint.commit == (corpus/f'commit-{through}.json').read_bytes(),
                   'ORIGINAL_HISTORY_ENDPOINT_READY', seconds=60)
        self.history_through = through

    def lifecycle(self, label, operation, deadline_ns=None):
        """Use this startup's validated Run while retaining each current-state result."""
        folder = ROOT/'captures'/label
        ordinal = 1
        while folder.exists():
            ordinal += 1
            folder = ROOT/'captures'/f'{label}-{ordinal:02}'
        private_dir(folder)
        started = time.monotonic()
        previous_handler = previous_timer = None
        if deadline_ns is not None:
            remaining = (deadline_ns-time.monotonic_ns())/1_000_000_000
            need(remaining > 0, 'INHERITED_NATIVE_STARTUP_PARENT_EXPIRED')
            previous_handler = signal.getsignal(signal.SIGALRM)
            previous_timer = signal.getitimer(signal.ITIMER_REAL)
            if previous_timer[0] > 0:
                remaining = min(remaining, previous_timer[0])
            def expired(_signal, _frame):
                raise RuntimeError('INHERITED_NATIVE_STARTUP_PARENT_EXPIRED')
            signal.signal(signal.SIGALRM, expired)
            signal.setitimer(signal.ITIMER_REAL, remaining)
        try:
            result = getattr(self.run, operation)()
        except BaseException as problem:
            save(folder/'lifecycle.json', {'operation': operation, 'success': False,
                 'duration_seconds': time.monotonic()-started,
                 'error_class': type(problem).__name__,
                 'error_code': str(problem) if isinstance(problem, self.lab.LabError) else None,
                 'same_validated_run': True})
            raise
        finally:
            if previous_handler is not None:
                signal.setitimer(signal.ITIMER_REAL, 0)
                signal.signal(signal.SIGALRM, previous_handler)
                if previous_timer[0] > 0:
                    signal.setitimer(signal.ITIMER_REAL, max(.000001, previous_timer[0]-(time.monotonic()-started)),
                                     previous_timer[1])
        save(folder/'lifecycle.json', {'operation': operation, 'success': True,
             'duration_seconds': time.monotonic()-started, 'result': result,
             'same_validated_run': True})
        return result

    def recovery_recorded_surfaces(self, stage, rows):
        """Retain original typed bytes; status availability is not a finality proof."""
        tx = read(ROOT/f'recovery-submitted-{stage}.json')['transaction']
        heights = {row.get('checkpoint_height') for row in rows}
        need(len(rows) == 4 and all(row.get('status') == 'CHECKPOINTED'
             and row.get('tx_id_hex') == tx for row in rows)
             and len(heights) == 1 and all(type(height) is int and height > 0 for height in heights),
             'EXACT_RETAINED_RECOVERY_RECEIPT_CONTEXT')
        receipts = [row.get('receipt_b64') for row in rows]
        need(all(type(value) is str and value for value in receipts)
             and len(set(receipts)) == 1, 'EXACT_COMMON_RETAINED_RECOVERY_RECEIPT_REQUIRED')
        receipt = base64.b64decode(receipts[0], validate=True)
        need(receipt and base64.b64encode(receipt).decode() == receipts[0],
             'CANONICAL_RETAINED_RECOVERY_RECEIPT_REQUIRED')
        # The complete canonical receipt already came from the original four
        # observations. Do not request a later rendering or synthesize a quorum.
        exact(ROOT/'surfaces'/f'recovery-receipt-{stage}.json', encoded({
              'artifact_b64': receipts[0], 'kind': 'receipt', 'tx_id_hex': tx}))
        for kind in ('payment', 'reservation_certificate', 'receipt'):
            path = ROOT/'surfaces'/f'recovery-{kind}-{stage}.json'
            need(path.is_file(), 'SETTLED_CAPTURE_REQUIRES_RECEIPT_ONLY_ARTIFACT_CONTINUATION')
            response = read(path)
            need(response.get('tx_id_hex') == tx and response.get('kind') == kind,
                 'EXACT_RETAINED_RECOVERY_ARTIFACT_CONTEXT')
            raw = base64.b64decode(response['artifact_b64'], validate=True)
            need(raw and base64.b64encode(raw).decode() == response['artifact_b64'],
                 'CANONICAL_RETAINED_RECOVERY_ARTIFACT_REQUIRED')
            exact(ROOT/'surfaces'/f'recovery-{kind}-{stage}.bin', raw)

    def recovery_capture_marker(self, stage, through):
        tx = read(ROOT/f'recovery-submitted-{stage}.json')['transaction']
        exact(ROOT/f'recovery-captured-{stage}.json', encoded({
              'height': through, 'transaction': tx,
              'publish_vote_export': 'NOT_CAPTURED_CURRENT_API_AUTHORITY'}))

    def recovery_settlement(self, stage):
        """Capture only the original submitted transaction; never authorize a retry."""
        submitted = read(ROOT/f'recovery-submitted-{stage}.json')
        tx = submitted['transaction']
        path = ROOT/f'recovery-{stage}-node-observations.json'
        if path.exists():
            rows = read(path)
        else:
            rows = self.until(lambda: [self.api(index, 'get_payment_status', tx_id_hex=tx)
                                      for index in range(4)],
                              lambda rows: all(row.get('status') == 'CHECKPOINTED' for row in rows),
                              'RECOVERY_FOUR_MEMBER_INCLUSION', seconds=240)
            exact(path, encoded(rows))
        heights = {row['checkpoint_height'] for row in rows}
        need(len(rows) == 4 and len(heights) == 1
             and all(row.get('status') == 'CHECKPOINTED' for row in rows),
             'RECOVERY_COMMON_INCLUSION_HEIGHT')
        through = next(iter(heights))+1
        self.until(lambda: min(self.api(index, 'get_health')['height'] for index in range(4)),
                   lambda height: height >= through, 'RECOVERY_FOLLOW_ON_HEADER', seconds=240)
        self.history(through)
        for kind in ('payment', 'reservation_certificate'):
            path = ROOT/'surfaces'/f'recovery-{kind}-{stage}.json'
            response = read(path) if path.exists() else self.api(0, 'get_artifact', tx_id_hex=tx, kind=kind)
            exact(path, encoded(response))
            exact(ROOT/'surfaces'/f'recovery-{kind}-{stage}.bin',
                  base64.b64decode(response['artifact_b64'], validate=True))
        self.recovery_recorded_surfaces(stage, rows)
        self.start_recovery_history(through)
        self.recovery_capture_marker(stage, through)
        return through

    def recovery_retained_height(self, stage):
        """A complete captured route can resume receipt work without another start."""
        captured = ROOT/f'recovery-captured-{stage}.json'
        if captured.exists():
            retained = read(captured)
            through = retained['height']
            rows = read(ROOT/f'recovery-{stage}-node-observations.json')
            need(retained['transaction'] == read(ROOT/f'recovery-submitted-{stage}.json')['transaction']
                 and all(row.get('checkpoint_height') == through-1 for row in rows),
                 'EXACT_RETAINED_RECOVERY_CAPTURE_CONTEXT')
            self.recovery_recorded_surfaces(stage, rows)
        else:
            hints = ROOT/f'recovery-{stage}-node-observations.json'
            submitted = ROOT/f'recovery-submitted-{stage}.json'
            if not hints.exists() or not submitted.exists():
                return None
            rows = read(hints)
            heights = {row.get('checkpoint_height') for row in rows}
            need(len(rows) == 4 and len(heights) == 1 and None not in heights
                 and all(row.get('status') == 'CHECKPOINTED' for row in rows),
                 'EXACT_RETAINED_RECOVERY_INCLUSION_HINT')
            through = next(iter(heights))+1
            need(all((ROOT/'history'/f'{kind}-{height}.json').is_file()
                     for height in range(1, through+1) for kind in ('block', 'commit', 'replay')),
                 'SETTLED_CAPTURE_REQUIRES_RECEIPT_ONLY_HISTORY_CONTINUATION')
            # Original receipt materialization performs no RPC, owner command,
            # native restart, proof or publication. Later ordinary inspection and
            # full signed replay authenticate the retained native prefix.
            self.recovery_recorded_surfaces(stage, rows)
            self.recovery_capture_marker(stage, through)
        need(type(through) is int and 0 < through <= read(ROOT/'forecast.json')['max_native_height']
             and all((ROOT/'history'/f'{kind}-{height}.json').is_file()
                     for height in range(1, through+1) for kind in ('block', 'commit', 'replay')),
             'COMPLETE_ORIGINAL_RECOVERY_SIGNED_PREFIX_REQUIRED')
        return through

    def fee_record(self, label, value):
        count = 0
        while (ROOT/f'fee-{label}-{count}.json').exists():count += 1
        save(ROOT/f'fee-{label}-{count}.json', value)
        return value

    def fee_control(self, node, kind, *, allow_status_busy=False, **fields):
        token = (self.native_directory/f"validators/{node['operator_id']}/metrics-token").read_text().strip()
        request = urllib.request.Request('http://'+node['api_address']+'/v0',
            data=encoded(dict(operation='nam_s10_control',action=dict(kind=kind,**fields))),
            headers={'Content-Type':'application/json','Authorization':'Bearer '+token},method='POST')
        left = (self.capture.deadline_ns-time.monotonic_ns())/1_000_000_000
        need(left > 0, 'FEE_CONTROL_PARENT_EXPIRED')
        try:
            with self.lab.OPENER.open(request,timeout=min(120,left)) as response:raw=response.read(self.lab.MAX_RESPONSE+1)
        except urllib.error.HTTPError as error:raw=error.read(self.lab.MAX_RESPONSE+1)
        need(len(raw)<=self.lab.MAX_RESPONSE,'FEE_CONTROL_BOUND')
        value=json.loads(raw)
        if kind != 'status':
            self.fee_record('control-'+node['operator_id']+'-'+kind,value)
        else:
            cache=getattr(self,'_fee_status_cache',{})
            if cache.get(node['operator_id']) != value:
                self.fee_record('control-'+node['operator_id']+'-'+kind,value)
                cache[node['operator_id']]=value
                self._fee_status_cache=cache
        # Only the bounded readiness poll can treat an exact read-only BUSY
        # response as a missing observation. Mutating controls still refuse.
        if allow_status_busy and kind == 'status' and value == dict(ok=False, code='BUSY', data=None):
            return None
        need(value.get('ok') is True and isinstance(value.get('data'),dict),'FEE_CURRENT_CONTROL_REFUSED')
        return value['data']

    def fee_window(self):
        # The gate is closed while exact original groups enter the mempool.
        # Observe a new native commit before arming the next height, so every
        # opportunity uses the prospectively selected full commit-wait window.
        before=min(self.api(i,'get_health')['height'] for i in range(4))
        self.until(lambda:[self.api(i,'get_health')['height'] for i in range(4)],
            lambda heights:len(set(heights))==1 and heights[0]>before,
            'FEE_REAL_EMPTY_COMMIT_WINDOW',seconds=180)
        heights=[self.api(i,'get_health')['height'] for i in range(4)]
        need(len(set(heights))==1,'FEE_WINDOW_COMMON_NATIVE_HEAD')
        height=heights[0]+1
        started=time.monotonic_ns()
        replies=[]
        for node in self.run.manifest['validators']:
            token=(self.native_directory/f"validators/{node['operator_id']}/metrics-token").read_text().strip()
            replies.append(self.run._local_public_request(node['api_address'],dict(operation='nam_s10_fee_window',height=height),token=token,timeout=15))
        need(time.monotonic_ns()-started<30_000_000_000,'FEE_BOUNDED_WINDOW_OPEN')
        self.fee_record('optional-window',dict(height=height,replies=replies,scope='one exact local optional opportunity; automatic close preserves all retained candidates'))

    def fee_upload(self,node,record,raw):
        digest=hashlib.sha256(raw).hexdigest()
        for offset in range(0,len(raw),65536):
            row=self.fee_control(node,'upload',record=record,sha256_hex=digest,total_bytes=len(raw),offset=offset,
                chunk_b64=base64.b64encode(raw[offset:offset+65536]).decode())
            need(row['received_bytes']==min(offset+65536,len(raw)),'FEE_BOUNDED_H01_UPLOAD')
        return digest

    def fee_assemble(self,request):
        serial=0
        while (ROOT/f'fee-assemble-{serial}-input.json').exists():serial+=1
        source=ROOT/f'fee-assemble-{serial}-input.json'; target=ROOT/f'fee-assemble-{serial}-output.json'
        save(source,request)
        # This direct signed-history assembler consumes no Bitcoin process
        # capability. Keep the parent's selected Core handles for their users.
        launch_env={**os.environ,'RAYON_NUM_THREADS':'4'}
        for name in ('CEC_SWAPS_S18_CORE_CMDLINE_FD','CEC_SWAPS_S18_CORE_STAT_FD','CEC_SWAPS_S18_CORE_EXE_FD'):
            launch_env.pop(name,None)
        self.capture.call('fee-assemble',[self.run.binary('generator'),'__p5_assemble',self.native_directory,ROOT/'history',
            self.fee_height,source,target],launch_env,1800)
        return read(target)

    def fee_ready(self):
        nodes=self.run.manifest['validators']; states=[self.fee_control(node,'status') for node in nodes]
        if all(row['financial_ready'] for row in states):return
        self.fee_handover(nodes)
        need(all(self.fee_control(node,'status')['financial_ready'] for node in nodes),'FEE_CURRENT_H01_READY')

    def fee_handover(self, nodes):
        reports=[self.fee_control(node,'seal')['report_b64'] for node in nodes]
        manifest=self.fee_assemble(dict(operation='manifest',reports_hex=[base64.b64decode(row,validate=True).hex() for row in reports]))
        acks=[]
        for node in nodes:
            digest=self.fee_upload(node,'manifest',bytes.fromhex(manifest['manifest_hex']))
            acks.append(self.fee_control(node,'install',sha256_hex=digest)['ack_b64'])
        complete=self.fee_assemble(dict(operation='completion',manifest_hex=manifest['manifest_hex'],acks_hex=[base64.b64decode(row,validate=True).hex() for row in acks]))
        for node in nodes:
            digest=self.fee_upload(node,'completion',bytes.fromhex(complete['completion_hex']))
            self.fee_control(node,'release',sha256_hex=digest)

    def fee_tx(self,stage):
        paths=list(ROOT.glob(f'fee-{stage}-*-snapshot.json'))
        values={read(path)['observation'].get('transaction') for path in paths}
        values.discard(None);need(len(values)==1,'FEE_ONE_ORIGINAL_ID_'+stage)
        return next(iter(values))

    def fee_known_settlement(self,stages,await_inclusion=False):
        known={}
        for stage in stages:
            paths=list(ROOT.glob(f'fee-{stage}-*-snapshot.json'))
            if not paths and (ROOT/f'fee-operation-{stage}.json').exists():
                self.fee_phase('fee-capture-'+stage)
                paths=list(ROOT.glob(f'fee-{stage}-*-snapshot.json'))
            transactions={read(path)['observation'].get('transaction') for path in paths};transactions.discard(None)
            if not transactions:return None
            need(len(transactions)==1,'FEE_ONE_ORIGINAL_ID_'+stage)
            tx=next(iter(transactions))
            rows=[self.api(index,'get_payment_status',tx_id_hex=tx) for index in range(4)]
            included=[row.get('status')=='CHECKPOINTED' for row in rows]
            # Settlement may sample across commit; dispatch retains the strict default.
            if await_inclusion and any(included) and not all(included):return None
            need(all(included) or not any(included),'FEE_CURRENT_NODES_MUST_RECONCILE_BEFORE_DISPATCH')
            if all(included):
                heights={row['checkpoint_height'] for row in rows}
                need(len(heights)==1,'FEE_CURRENT_COMMON_INCLUSION')
                known[stage]=(tx,next(iter(heights)))
        need(not known or len(known)==len(stages),'FEE_NO_PARTIAL_ATOMIC_GROUP')
        return known or None

    def fee_settlement(self,stages,ready=None):
        cut=ROOT/('fee-cut-'+'-'.join(stages)+'.json')
        known=self.fee_known_settlement(stages,await_inclusion=True)
        if cut.exists():
            retained=read(cut)
            need(known is not None and retained['transactions']=={stage:row[0] for stage,row in known.items()}
                 and retained['checkpoints']=={stage:row[1] for stage,row in known.items()},'FEE_EXACT_RETAINED_FINALITY_CUT')
            through=retained['through']
            need(all((ROOT/'history'/f'{kind}-{height}.json').is_file() for height in range(1,through+2) for kind in ('block','commit')),
                 'FEE_RETAINED_SIGNED_PREFIX_COMPLETE')
            self.fee_height=max(self.fee_height,through);return through
        if known is None:
            if ready is not None:ready()
            def current():
                self.fee_ready()
                return self.fee_known_settlement(stages,await_inclusion=True)
            known=self.until(current,lambda row:row is not None,'FEE_NATIVE_FINALITY',seconds=240)
        heights={row[1] for row in known.values()}
        if len(stages)>1:need(len(heights)==1,'FEE_ATOMIC_SAME_CHECKPOINT')
        through=max(heights)+1
        complete=all((ROOT/'history'/f'{kind}-{height}.json').is_file() for height in range(1,through+2) for kind in ('block','commit'))
        if not complete:
            if ready is not None:ready()
            self.until(lambda:min(self.api(index,'get_health')['height'] for index in range(4)),lambda height:height>=through+1,'FEE_SIGNED_FOLLOW_ON',seconds=240)
            self.history(through+1)
        self.fee_height=max(self.fee_height,through)
        save(cut,dict(transactions={stage:row[0] for stage,row in known.items()},checkpoints={stage:row[1] for stage,row in known.items()},through=through))
        return through

    def fee_phase(self,name,height=None,ready=None):
        return phase(self.capture,self.roles,name,self.fee_height if height is None else height,
            self.current_discovery_selection,native_ready=ready)

    def fee_retained_complete_cut(self):
        """Select read-only control flow; owner replay and final replay verify authority."""
        groups=(('i',),('t','c'),('o',)) if ROOT==S12_ROOT else (('t','c'),) if ROOT==FEE_PREFLIGHT_ROOT else (('t','c'),('u',),('r',),('g',),('i',))
        paths=[ROOT/('fee-cut-'+'-'.join(group)+'.json') for group in groups]
        if not all(path.exists() for path in paths):return None
        need(read(ROOT/'runtime.json')==self.runtime
             and sha(self.native_directory/'manifest.json')==self.run.manifest_hash,
             'FEE_RETAINED_ORIGINAL_CONTEXT')
        def bounded(path,limit):
            info=path.lstat()
            need(stat.S_ISREG(info.st_mode) and info.st_uid==os.geteuid()
                 and stat.S_IMODE(info.st_mode)==0o600 and info.st_nlink==1
                 and 0<info.st_size<=limit,'FEE_RETAINED_COMPLETE_CUT_FILE')
            return read(path)
        transactions={};height=0
        for group,path in zip(groups,paths):
            cut=bounded(path,65536)
            need(set(cut)=={'transactions','checkpoints','through'}
                 and set(cut['transactions'])==set(cut['checkpoints'])==set(group)
                 and all(type(value) is int and value>0 for value in cut['checkpoints'].values())
                 and type(cut['through']) is int and cut['through']==max(cut['checkpoints'].values())+1
                 and (len(group)==1 or len(set(cut['checkpoints'].values()))==1),
                 'FEE_RETAINED_COMPLETE_CUT_SHAPE')
            transactions.update(cut['transactions']);height=max(height,cut['through'])
        stages=tuple(stage for group in groups for stage in group)
        if ROOT==FEE_ROOT:
            transactions['l']=bounded(ROOT/'fee-l-reserved.json',262144)['evidence']['transaction_id_hex']
        keys=('command','original_approval','native_command','candidate_b64','proof_sha256','frames_sha256','outputs')
        for stage,tx in transactions.items():
            need(isinstance(tx,str) and re.fullmatch('[0-9a-f]{64}',tx) is not None,'FEE_RETAINED_COMPLETE_CUT_ID')
            original=bounded(ROOT/f'fee-operation-{stage}.json',262144);baseline=None
            captures=list(ROOT.glob(f'fee-{stage}-*-snapshot.json'))
            need(len(captures)<=2048,'FEE_RETAINED_COMPLETE_CAPTURE_BOUND')
            for path in captures:
                snapshot=bounded(path,1048576)
                if snapshot.get('candidate_b64') is None:continue
                candidate=base64.b64decode(snapshot['candidate_b64'],validate=True)
                need(0<len(candidate)<=67000 and snapshot.get('stage')==stage
                     and snapshot.get('command')==original['command'] and snapshot.get('original_approval')==original
                     and snapshot['observation'].get('transaction')==tx
                     and snapshot['observation'].get('candidate_sha256')==hashlib.sha256(candidate).hexdigest()
                     and snapshot['observation'].get('proof_dispatch_marker') is True
                     and isinstance(snapshot.get('proof_sha256'),str)
                     and re.fullmatch('[0-9a-f]{64}',snapshot['proof_sha256']) is not None
                     and isinstance(snapshot.get('frames_sha256'),list) and isinstance(snapshot.get('outputs'),list),
                     'FEE_RETAINED_COMPLETE_ORIGINAL_CAPTURE')
                current={key:snapshot[key] for key in keys}
                need(baseline is None or current==baseline,'FEE_RETAINED_COMPLETE_CAPTURE_CHANGED')
                baseline=current
            need(baseline is not None,'FEE_RETAINED_COMPLETE_CAPTURE_REQUIRED')
        need(len(set(transactions.values()))==len(transactions),'FEE_RETAINED_COMPLETE_DISTINCT_IDS')
        need(bounded(ROOT/'pending-c-archive-pending-result.json',65536).get('status')=='PASS',
             'FEE_ORIGINAL_PENDING_ARCHIVE_MUST_EXIST')
        if ROOT==FEE_ROOT:
            for phase_name in ('pending','terminal'):
                need(bounded(ROOT/f'pending-l-archive-{phase_name}-result.json',65536).get('status')=='PASS',
                     'FEE_ORIGINAL_L_ARCHIVE_CUT_REQUIRED')
            for pattern in ('fee-late-l-[0-9]*.json','fee-late-l-after-r-[0-9]*.json'):
                refusals=list(ROOT.glob(pattern))
                need(refusals and all(bounded(path,65536).get('code')=='ALREADY_CHECKPOINTED' for path in refusals),
                     'FEE_ORIGINAL_L_REFUSAL_REQUIRED')
        need(height<read(ROOT/'limits.json')['max_native_height'],'FEE_RETAINED_COMPLETE_HEIGHT')
        engine=read(self.native_directory/'engine-genesis.json');source_bytes=0
        for at in range(1,height+2):
            block_path=ROOT/'history'/f'block-{at}.json';commit_path=ROOT/'history'/f'commit-{at}.json'
            block=bounded(block_path,self.lab.checkpoints.MAX_BLOCK);commit=bounded(commit_path,self.lab.checkpoints.MAX_COMMIT)
            header=block.get('result',block)['block']['header']
            signed=commit.get('result',commit)['signed_header']['header']
            need(int(header['height'])==int(signed['height'])==at
                 and header['chain_id']==signed['chain_id']==engine['chain_id'],'FEE_RETAINED_COMPLETE_PREFIX_CONTEXT')
            source_bytes+=block_path.stat().st_size+commit_path.stat().st_size
            if header['next_validators_hash']!=header['validators_hash']:
                vector=ROOT/'history'/f'validators-{at+1}.json';bounded(vector,1048576);source_bytes+=vector.stat().st_size
        need(source_bytes<=read(ROOT/'forecast.json')['history_source_bytes'],'FEE_RETAINED_COMPLETE_PREFIX_BOUND')
        return height,stages

    def fee_group(self,stage):
        if stage in ('t','u'):
            self.fee_phase('fee-target-group-'+stage)
            return read(ROOT/f'fee-{stage}-group.json')['group_b64']
        return read(ROOT/f'fee-{stage}-reserved.json')['evidence']['group_b64']

    def fee_public_refusal(self,body):
        request=urllib.request.Request('http://'+self.run.manifest['validators'][0]['api_address']+'/v0',
            data=encoded(body),headers={'Content-Type':'application/json'},method='POST')
        try:
            with self.lab.OPENER.open(request,timeout=30) as response:raw=response.read(self.lab.MAX_RESPONSE+1)
        except urllib.error.HTTPError as error:raw=error.read(self.lab.MAX_RESPONSE+1)
        need(len(raw)<=self.lab.MAX_RESPONSE,'FEE_REFUSAL_RESPONSE_BOUND')
        value=json.loads(raw);need(value.get('ok') is False and value.get('code') == 'ALREADY_CHECKPOINTED','FEE_AUTHENTICATED_TERMINAL_REFUSAL_REQUIRED')
        return value

    def s12_completed_receipts(self, height):
        """Reuse completed same-cut views; accounting and signed replay still run."""
        path = ROOT/'recovery-reopen-final.json'
        if not path.is_file(): return False
        reopened = read(path)
        if not (reopened.get('status') == 'PASS' and reopened.get('height') == height
                and reopened.get('disk_reopened') is True
                and reopened.get('all_live_notes_eligible') is True
                and reopened.get('onward_authenticated_terminal') == self.fee_tx('o')):
            return False
        views = []
        for owner in ('alice', 'bob', 'carol'):
            paths = list(ROOT.glob(f'fee-{owner}-{height}-v*-snapshot.json'))
            if not paths: return False
            view = read(max(paths, key=lambda p: int(p.name.split('-v')[-1].split('-')[0])))
            notes = view.get('notes')
            if (view.get('height') != height or not isinstance(notes, list) or not notes
                    or any(note.get('locked') is not False for note in notes)):
                return False
            views.append(view)
        return all(all(view[key] == views[0][key]
                       for key in ('state_hash', 'tree_root', 'tree_size', 'supplies'))
                   for view in views)

    def fee_finish(self,height):
        # S12 already observes this cut before accounting, or reuses its completed
        # receipt evidence. The independent replay below authenticates those views.
        if ROOT != S12_ROOT:
            for owner in ('alice','bob','carol'):self.fee_phase('fee-observe-'+owner,height)
        snapshots={}
        for owner in ('alice','bob','carol'):
            paths=list(ROOT.glob(f'fee-{owner}-{height}-v*-snapshot.json'))
            need(paths,'FEE_OWNER_FINAL_SNAPSHOT')
            selected=max(paths,key=lambda path:int(path.name.split('-v')[-1].split('-')[0]))
            snapshots[owner]=read(selected)
        retained=read(ROOT/'result.json') if (ROOT/'result.json').exists() else None
        if retained is not None:
            need(retained.get('status')=='PASS' and retained.get('F')==height,'FEE_RETAINED_FINAL_REPLAY_CUT')
            folder=ROOT/retained['replay_capture']
            need(read(folder/'wait.json').get('actual_exit')==0 and sha(folder/'stdout')==retained['replay_stdout_sha256'],
                 'FEE_RETAINED_EXACT_REPLAY_BYTES')
            summary=json.loads((folder/'stdout').read_bytes())
            need(summary==retained['native_summary'],'FEE_RETAINED_REPLAY_SUMMARY_IDENTITY')
        else:
            folder=self.capture.call('fee-final-replay',[self.run.binary('generator'),'__replay',self.native_directory,ROOT/'history',height],
                {**os.environ,'RAYON_NUM_THREADS':'4'},1800)
            summary=json.loads((folder/'stdout').read_bytes())
        need(summary.get('status')=='VERIFIED_SIGNED_FULL_REPLAY'
             and summary['signed_state_checkpoint']['signed_follow_on_height']==height+1,'FEE_EXACT_SIGNED_FULL_REPLAY')
        stage_names=('i','t','c','o') if ROOT==S12_ROOT else ('t','c') if ROOT==FEE_PREFLIGHT_ROOT else ('t','c','u','r','g','i')
        stages={stage:read(ROOT/f'fee-{stage}-terminal-snapshot.json') for stage in stage_names}
        initial={pool['pool_id_hex']:pool['initial_power'] for pool in read(self.native_directory/'generated-public.json')['native_genesis_pools']}
        accounting=reconcile_fee_cut(summary,snapshots,stages,initial,ROOT==FEE_PREFLIGHT_ROOT,s12=ROOT==S12_ROOT)
        if ROOT==FEE_ROOT:
            l=read(ROOT/'fee-l-terminal-snapshot.json');r=stages['r']
            need(l['observation']['inputs'][0]['nullifier']==r['observation']['inputs'][0]['nullifier']
                 and l['observation']['transaction'] not in {row['transaction'] for row in summary['applied_transactions']}
                 and all(output['commitment'] not in summary['commitments_hex'] for output in l['outputs']),
                 'FEE_RETIRED_UNCHARGED_ORIGINAL_FUNDING_REUSED')
            traces=[]
            for path in (self.native_directory/'logs').glob('*-node-*.log'):
                for line in path.read_text(errors='replace').splitlines():
                    marker='CEC_NAM_S10_SELECTION '
                    if marker in line:
                        try:traces.append(json.loads(line.split(marker,1)[1]))
                        except ValueError:raise RuntimeError('FEE_NATIVE_TRACE_MALFORMED')
            wanted={self.fee_tx('t'),self.fee_tx('u')}
            witnesses=[row for row in traces if wanted<={entry['target'] for entry in row['eligible']}
                and self.fee_tx('t') in row['selected_targets'] and self.fee_tx('u') not in row['selected_targets']]
            need(witnesses,'FEE_ACTUAL_NATIVE_OBSERVED_SET_AND_SELECTION_REQUIRED')
            accounting['selection_witnesses']=witnesses
        bindings=read(ROOT/'artifact-bindings.json')
        role_hashes={role:row['sha256'] for role,row in bindings['runtime']['roles'].items()}
        role_hashes.update({role:row['sha256_hex'] for role,row in self.roles.items() if role!='helper'})
        role_hashes['driver'] = self.controller_sha256
        if retained is not None:return
        save(ROOT/'result.json',dict(status='PASS',scope='current NAM native acceptance, healthy original pair' if ROOT==S12_ROOT else 'disposable frozen-role preflight' if ROOT==FEE_PREFLIGHT_ROOT else 'primary shared native fee journey',
            accounting=accounting,F=height,replay_capture=str(folder.relative_to(ROOT)),replay_stdout_sha256=sha(folder/'stdout'),
            roles_sha256=role_hashes,controller_sha256=sha(C/'scripts/nam-payments.py'),native_summary=summary,
            original_candidates=4 if ROOT==S12_ROOT else 2 if ROOT==FEE_PREFLIGHT_ROOT else 7,finalized_operations=len(stage_names)))

    def s12_device_denial(self):
        """Exercise the restore mount boundary with actual Unix peer credentials."""
        private_dir(ROOT/'restored')
        probes = [ROOT/name for name in ('w/q', 'history', 'history-service',
                  'supply-authorities.json', 'fee-operation-i.json', 'fee-operation-t.json',
                  'fee-alice-1-v0-snapshot.json', 'result.json')]
        aliases = [Path('/proc')/str(pid)/'root'/str(path).lstrip('/')
                   for pid in (os.getpid(), self.provider.pid) for path in probes]
        script = (
            'import os,socket,struct,sys\n'
            'p,u,g=struct.unpack("3i",socket.socket(fileno=0).getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))\n'
            'assert p>0 and u==os.getuid() and g==os.getgid()\n'
            'for name in sys.argv[1:]:\n'
            ' try: fd=os.open(name,os.O_RDONLY)\n'
            ' except (PermissionError,FileNotFoundError): continue\n'
            ' os.close(fd); raise AssertionError(name)\n')
        left, right = socket.socketpair()
        try:
            subprocess.run(self.recovery_restore_sandbox(['/usr/bin/python3', '-c', script,
                *map(str, probes+aliases)]), stdin=right, check=True, capture_output=True, timeout=30)
        finally:
            left.close()
            right.close()
        # O uses the ordinary owner harness after recovery. Exercise its own
        # mount boundary too, while retaining the stricter oracle denial for R.
        device = [ROOT/'w/q'/name for name in ('wallet', 'keyring', 'setup-secrets',
                  'original', 'recovery-backend', 'receive-key.cipher', 'change-key.cipher')]
        need(all(path.exists() for path in device), 'S12_RETAINED_ORIGINAL_DEVICE_REQUIRED')
        device_aliases = [Path('/proc')/str(pid)/'root'/str(path).lstrip('/')
                          for pid in (os.getpid(), self.provider.pid) for path in device]
        left, right = socket.socketpair()
        try:
            subprocess.run(recovery_owner_sandbox(['/usr/bin/python3', '-c', script,
                *map(str, device+device_aliases)]), stdin=right, check=True, capture_output=True, timeout=30)
        finally:
            left.close()
            right.close()
        exact(ROOT/'s12-device-denial.json', encoded(dict(schema='cec-nam-s12-device-denial-v1', status='PASS',
            isolation='bubblewrap user and mount namespace; local tree hidden; explicit original inputs only',
            original_wallet_retained=True, healthy_original_pair=True,
            kit_sha256=sha(ROOT/'saved-recovery/bob-original-kit'),
            card_sha256=sha(ROOT/'saved-recovery/bob-original-card.json'),
            denied_paths=[str(path.relative_to(ROOT)) for path in probes],
            process_root_aliases_denied=True, ordinary_owner_device_boundary_checked=True,
            unix_peer_credentials_checked=True)))

    def execute_s12(self, resume=False):
        """Schedule S12 through the shared native and ordinary owner paths."""
        need(ROOT in S12_ROOTS and self.runtime.get('journey') == 'acceptance', 'EXACT_S12_JOURNEY')
        need(not (ROOT/'result.json').exists(), 'COMPLETED_RESULT_RETAINED_NO_NATIVE_RESTART')
        if resume: stopped_owned_handles(self.run)
        else: need(not any(ROOT.glob('execution-outcome*.json')), 'EXPLICIT_RETAINED_CONTINUATION_REQUIRED')
        ordinal = 0
        while (ROOT/f'execution-outcome-{ordinal}.json').exists(): ordinal += 1
        parent = dict(schema='cec-nam-s12-controller-parent-v1', action='resume' if resume else 'run',
            runtime_sha256=sha(ROOT/'runtime.json'), boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
            deadline_monotonic_ns=time.monotonic_ns()+read(ROOT/'forecast.json')['controller_seconds']*1_000_000_000)
        save(ROOT/f'controller-parent-{ordinal}.json', parent)
        self.capture.deadline_ns = self.recovery_deadline_ns = parent['deadline_monotonic_ns']
        self.fee_height = max([2]+[read(path)['through'] for path in ROOT.glob('fee-cut-*.json')])
        receipt_only = self.fee_retained_complete_cut() if resume and ROOT == S12_ROOT else None
        if resume and ROOT == S12_PREFLIGHT_ROOT:
            need(read(ROOT/'forecast.json')['original_candidates'] == 0
                 and not any(ROOT.glob('fee-operation-*.json'))
                 and all((ROOT/'history'/f'{kind}-{height}.json').is_file()
                         for height in (1, 2) for kind in ('block', 'commit', 'replay')),
                 'S12_RETAINED_PRIVATE_PREFLIGHT_REQUIRES_COMPLETE_ORIGINAL_HISTORY')
        native_live = success = False
        error, cleanup = None, []

        def start(deadline=None):
            nonlocal native_live
            if native_live: return
            native_live = True  # failed partial startup still requires owned cleanup
            bound = min(self.capture.deadline_ns, time.monotonic_ns()+900_000_000_000)
            if deadline is not None: bound = min(bound, int(deadline*1_000_000_000))
            self.lifecycle('s12-native-resume', 'start', deadline_ns=bound)
            self.fee_ready()

        def pause():
            nonlocal native_live
            if native_live:
                need(self.lifecycle('s12-native-pause', 'pause_native')['status'] == 'NATIVE_PAUSED', 'S12_NATIVE_PAUSE')
                native_live = False

        def step(name, marker, height=1, **options):
            if not (ROOT/marker).exists():
                phase(self.capture, self.roles, name, height, self.current_discovery_selection, **options)
                need((ROOT/marker).is_file(), 'S12_PHASE_MARKER_REQUIRED_'+name)

        def observe(owners=('alice', 'carol')):
            for owner in owners: self.fee_phase('fee-observe-'+owner)

        def operation(stage):
            # Reconcile first; unknown results retain original financial bytes.
            if self.fee_known_settlement((stage,)) is not None: return
            certificate = ROOT/f'fee-{stage}-reserved.json'
            if stage in ('t', 'c') and certificate.exists():
                retained = read(certificate)
                need(retained.get('result') == 'fee_evidence'
                     and retained.get('command_id') == read(ROOT/f'fee-operation-{stage}.json')['command']
                     and retained['evidence']['transaction_id_hex'] == self.fee_tx(stage), 'S12_EXACT_RETAINED_CERTIFICATE')
                return
            if not (ROOT/f'fee-{stage}-terminal.json').exists():
                self.fee_phase('fee-continue-'+stage if (ROOT/f'fee-operation-{stage}.json').exists()
                               else 'fee-submit-'+stage, ready=start)

        try:
            if receipt_only is None and not (ROOT/'history/block-2.json').exists():
                start()
                self.until(lambda: min(self.api(i, 'get_health')['height'] for i in range(4)),
                           lambda h: h >= 2, 'S12_INITIAL_SIGNED_HISTORY', seconds=240)
                self.history(2); pause()
            elif receipt_only is None and resume and ROOT == S12_ROOT:
                # Reopen the original stopped nodes for authenticated status;
                # a fully captured cut remains on the receipt-only branch.
                start(); pause()
            self.clock(resume=(ROOT/'clock').exists())
            self.start_recovery_history(self.fee_height)
            if receipt_only is None:
                if not (ROOT/'fee-history-forecast.json').exists():
                    sample = sum(path.stat().st_size for path in (ROOT/'history').glob('*.json'))
                    forecast = read(ROOT/'forecast.json')
                    financial = 2*forecast['original_candidates']*read(ROOT/'plan.json')['consensus_limits']['max_transaction_bytes']
                    upper = sample*forecast['max_native_height']+financial
                    need(upper <= forecast['history_source_bytes'], 'S12_HISTORY_CAPACITY_BEFORE_ENROLLMENT')
                    save(ROOT/'fee-history-forecast.json', dict(before_enrollment=not (ROOT/'setup-result.json').exists(),
                        actual_two_checkpoint_bytes=sample, source_bytes_upper=upper,
                        source_bytes_limit=forecast['history_source_bytes'], financial_raw_bytes_upper=financial))
                step('fee-capacity', 'fee-private-capacity.json')
                step('fee-create', 'create-result.json')
            self.start_providers()
            if receipt_only is None:
                if not (ROOT/'setup-result.json').exists():
                    step('fee-protect', 'recovery-protection-ready.json')
                    step('recovery-authority-preflight', 'recovery-authority-preflight.json')
                    step('recovery-save-kit', 'setup-result.json')
                step('fee-contacts', 'contacts-result.json')
                step('fee-provision', 'supply-provisioned.json')
                if not (ROOT/'recovery-kit-check.json').exists():
                    # Two captured blocks authenticate the application cut at1.
                    for owner in ('alice', 'bob', 'carol'):
                        if not list(ROOT.glob(f'fee-{owner}-1-v*-snapshot.json')):
                            self.fee_phase('fee-observe-'+owner, 1)
                    step('recovery-preflight', 'recovery-preflight.json')
                    step('recovery-save-stale-header', 'saved-recovery/bob-original-writer-header.saved.json')
                    step('recovery-save-kit', 'w/q/saved-kit-checked')
                    step('recovery-kit-check', 'recovery-kit-check.json')
                self.s12_device_denial()
                if ROOT == S12_ROOT:
                    if not (ROOT/'fee-cut-i.json').exists(): operation('i')
                    self.fee_settlement(('i',), ready=start); pause()
                    self.start_recovery_history(self.fee_height+1)
                    observe(); self.fee_phase('fee-query-i')
                    if self.fee_known_settlement(('t', 'c')) is None:
                        operation('t'); pause(); operation('c'); pause()
                        if not (ROOT/'fee-c-reserved.json').exists():
                            self.fee_phase('fee-continue-c', ready=start); pause()
                        step('fee-archive-pending-c', 'pending-c-archive-pending-result.json', self.fee_height)
                        start()
                        self.api(0, 'submit_fee_group', group_b64=self.fee_group('c'))
                        self.fee_window()
                    self.fee_settlement(('t', 'c'), ready=start); pause()
                    self.start_recovery_history(self.fee_height+1)
                    observe()
                    for stage in ('t', 'c'): self.fee_phase('fee-query-'+stage)
                    step('fee-archive-terminal-c', 'pending-c-archive-terminal-result.json', self.fee_height)
                self.recovery_restore()
                restored = read(ROOT/'restored/bob/owner-paths.json')
                restored_height = restored.get('verified_height')
                need(restored.get('status') == 'ORIGINAL_KIT_RESTORED'
                     and restored.get('disk_reopened') is True
                     and type(restored_height) is int
                     and 1 <= restored_height <= read(ROOT/'forecast.json')['max_native_height']
                     and (ROOT/'restored/bob/restore-complete').read_bytes() == b'CEC-S26-RESTORED-REOPENED\n'
                     and all((ROOT/'history'/f'{kind}-{restored_height}.json').is_file()
                             for kind in ('block', 'commit', 'replay')),
                     'S12_FINAL_AUTHENTICATED_REOPEN_REQUIRED')
                # Restore selects its actual source tip, which can be ahead of
                # the original settlement cut. Ordinary Bob views must not rewind.
                self.fee_height = max(self.fee_height, restored_height)
                step('recovery-stale-writer-check', 'restored/recovery-stale-writer-refusal.json', self.fee_height)
                if ROOT == S12_ROOT:
                    self.fee_phase('fee-observe-bob')
                    step('recovery-import-checks', 'recovery-import-checks.json', self.fee_height)
                    if not (ROOT/'fee-cut-o.json').exists(): operation('o')
                    self.fee_settlement(('o',), ready=start); pause()
                    self.start_recovery_history(self.fee_height+1)
            else: self.s12_device_denial()
            if ROOT == S12_ROOT:
                if receipt_only is None or not self.s12_completed_receipts(self.fee_height):
                    observe(('alice', 'bob', 'carol'))
                    for stage in ('i', 't', 'c', 'o'): self.fee_phase('fee-query-'+stage)
                    self.fee_phase('recovery-reopen')
                self.fee_phase('fee-accounting')
                self.fee_finish(self.fee_height)
            else:
                self.fee_phase('recovery-reopen')
                save(ROOT/'component-result.json', dict(status='PASS', finalized_operations=0,
                    verified_height=self.fee_height, signed_capture_through=2,
                    scope='frozen cold setup, nonempty NAM archive, original kit, healthy-pair FENCE and reopen'))
            success = True
        except BaseException as problem:
            error = type(problem).__name__+':'+str(problem)
            raise
        finally:
            try:
                if receipt_only is None: self.lifecycle('s12-final-stop', 'stop')
                native_live = False
                signers = {node['operator_id']: self.run.native_preflight(node) for node in self.run.manifest['validators']}
                save(ROOT/f'terminal-signers-{ordinal}.json', dict(accounting_cut=self.fee_height, signers=signers))
            except BaseException as problem: cleanup.append(str(problem))
            self.stop_clock.set()
            if self.clock_thread is not None:
                self.clock_thread.join(timeout=5)
                if self.clock_thread.is_alive(): cleanup.append('OWNED_CLOCK_THREAD_STILL_LIVE')
            stopped = self.capture.stop()
            try: stopped_owned_handles(self.run)
            except BaseException as problem: cleanup.append(str(problem))
            cleanup_path = ROOT/f'cleanup-{ordinal}.json'
            save(cleanup_path, dict(status='PASS' if not cleanup and not native_live and self.clock_error is None else 'FAIL',
                owned_stop=stopped, errors=cleanup, clock_error=self.clock_error))
            save(ROOT/f'execution-outcome-{ordinal}.json', dict(success=success and not cleanup,
                primary_error=error, native_stopped=not native_live, cleanup=str(cleanup_path.relative_to(ROOT))))
        if ROOT == S12_PREFLIGHT_ROOT:
            bindings = read(ROOT/'artifact-bindings.json')
            hashes = {role: row['sha256'] for role, row in bindings['runtime']['roles'].items()}
            hashes.update({role: row['sha256_hex'] for role, row in self.roles.items() if role != 'helper'})
            checked = ('runtime.json', 'native/manifest.json', 'recovery-preflight.json',
                       'recovery-kit-check.json', 's12-device-denial.json', 'component-result.json',
                       'restored/recovery-stale-writer-refusal.json', str(cleanup_path.relative_to(ROOT)))
            save(ROOT/'frozen-preflight-attestation.json', dict(schema='cec-nam-s12-frozen-preflight-v1',
                status='PASS', roles_sha256=hashes, fee_policy=self.runtime['fee_policy'],
                controller_sha256=sha(C/'scripts/nam-payments.py'),
                checked_files={name: sha(ROOT/name) for name in checked}, cleanup_path=str(cleanup_path.relative_to(ROOT))))

    def execute_fees(self,resume=False):
        need(ROOT in FEE_ROOTS and self.runtime.get('journey')=='fees','EXACT_FEE_JOURNEY')
        need(not (ROOT/'result.json').exists(),'FEE_COMPLETED_RESULT_RETAINED_NO_NATIVE_RESTART')
        if resume:stopped_owned_handles(self.run)
        else:need(not any(ROOT.glob('execution-outcome*.json')),'EXPLICIT_RETAINED_CONTINUATION_REQUIRED')
        receipt_only=self.fee_retained_complete_cut() if resume else None
        ordinal=0
        while (ROOT/f'execution-outcome-{ordinal}.json').exists():ordinal+=1
        parent={'schema':'cec-nam-s10-controller-parent-v1','action':'resume' if resume else 'run',
            'runtime_sha256':sha(ROOT/'runtime.json'),'boot_id':Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
            'deadline_monotonic_ns':time.monotonic_ns()+read(ROOT/'forecast.json')['controller_seconds']*1_000_000_000}
        save(ROOT/f'controller-parent-{ordinal}.json',parent)
        self.capture.deadline_ns=parent['deadline_monotonic_ns'];self.recovery_deadline_ns=self.capture.deadline_ns
        self.fee_height=max([2]+[read(path)['through'] for path in ROOT.glob('fee-cut-*.json')])
        if receipt_only is not None:self.fee_height=receipt_only[0]
        native_live=False;success=False;error=None;cleanup=[]
        def start(deadline=None):
            nonlocal native_live
            if native_live:return
            bound=min(self.capture.deadline_ns,time.monotonic_ns()+900_000_000_000)
            if deadline is not None:bound=min(bound,int(deadline*1_000_000_000))
            self.lifecycle('fee-native-resume','start',deadline_ns=bound);native_live=True
            self.fee_ready()
        def pause():
            nonlocal native_live
            if native_live:
                need(self.lifecycle('fee-native-pause','pause_native')['status']=='NATIVE_PAUSED','FEE_NATIVE_PAUSE')
                native_live=False
        def operation(stage):
            # A durable candidate always gets a current native reconciliation
            # before another dispatch. Terminal local markers grant no retries.
            if self.fee_known_settlement((stage,)) is not None:return
            certificate=ROOT/f'fee-{stage}-reserved.json'
            if stage in ('t','u','c','l') and certificate.exists():
                retained=read(certificate);evidence=retained.get('evidence',{})
                public_bytes=evidence.get('reserve_b64' if stage in ('t','u') else 'group_b64')
                need(retained.get('result')=='fee_evidence'
                     and retained.get('command_id')==read(ROOT/f'fee-operation-{stage}.json')['command']
                     and evidence.get('transaction_id_hex')==self.fee_tx(stage)
                     and isinstance(public_bytes,str) and public_bytes,'FEE_EXACT_RETAINED_CERTIFICATE')
                return
            if not (ROOT/f'fee-{stage}-terminal.json').exists():
                self.fee_phase('fee-continue-'+stage if (ROOT/f'fee-operation-{stage}.json').exists() else 'fee-submit-'+stage,ready=start)
        def observe():
            for owner in ('alice','bob','carol'):self.fee_phase('fee-observe-'+owner)
        def archive(stage,terminal):
            marker=ROOT/f"pending-{stage}-archive-{'terminal' if terminal else 'pending'}-result.json"
            if not marker.exists():self.fee_phase('fee-archive-'+('terminal-' if terminal else 'pending-')+stage)
        try:
            if receipt_only is not None:
                self.clock(resume=True)
                self.start_providers()
                observe()
                for stage in receipt_only[1]:self.fee_phase('fee-query-'+stage)
                if ROOT==FEE_ROOT:self.fee_phase('fee-query-l')
                archive('c',True)
            else:
                if not (ROOT/'history/block-2.json').exists():
                    start();self.until(lambda:min(self.api(i,'get_health')['height'] for i in range(4)),lambda h:h>=2,'FEE_INITIAL_SIGNED_HISTORY',seconds=240)
                    self.history(2);pause()
                elif resume:
                    # Cold nodes expose their API only after original-engine sync.
                    # Keep the original signing stores, then pause for private work.
                    start();pause()
                self.clock(resume=(ROOT/'clock').exists())
                if not (ROOT/'fee-history-forecast.json').exists():
                    sample=sum(path.stat().st_size for path in (ROOT/'history').glob('*.json'))
                    forecast=read(ROOT/'forecast.json')
                    financial=2*forecast['original_candidates']*read(ROOT/'plan.json')['consensus_limits']['max_transaction_bytes']
                    upper=sample*forecast['max_native_height']+financial
                    need(upper<=forecast['history_source_bytes'],'FEE_PUBLIC_SOURCE_CAPACITY_BEFORE_ENROLLMENT')
                    save(ROOT/'fee-history-forecast.json',dict(before_enrollment=not (ROOT/'setup-result.json').exists(),
                        actual_two_checkpoint_bytes=sample,source_bytes_upper=upper,source_bytes_limit=forecast['history_source_bytes'],
                        financial_raw_bytes_upper=financial,max_native_height=forecast['max_native_height'],
                        future_checkpoint_files_upper=2*forecast['max_native_height'],future_validator_files_upper=forecast['max_native_height']))
                if not (ROOT/'fee-private-capacity.json').exists():self.fee_phase('fee-capacity',1)
                if not (ROOT/'create-result.json').exists():self.fee_phase('fee-create',1)
                self.start_providers()
                if not (ROOT/'setup-result.json').exists():self.fee_phase('fee-protect',1)
                if not (ROOT/'contacts-result.json').exists():self.fee_phase('fee-contacts',1)
                if not (ROOT/'supply-provisioned.json').exists():self.fee_phase('fee-provision',1)
                if not (ROOT/'fee-operation-t.json').exists():
                    for owner in ('alice','bob','carol'):self.fee_phase('fee-observe-'+owner,1)
                tc_done=self.fee_known_settlement(('t','c')) is not None
                if not tc_done:
                    operation('t');pause()
                    if ROOT==FEE_ROOT:operation('u');pause()
                    if not (ROOT/'fee-c-cut.json').exists():operation('c');pause()
                    if not (ROOT/'fee-c-reserved.json').exists():self.fee_phase('fee-continue-c',ready=start);pause()
                    archive('c',False)
                    tc=self.fee_group('c')
                    start()
                    if ROOT==FEE_ROOT:
                        ug=self.fee_group('u')
                        opened=time.monotonic_ns()
                        queued=[self.api(0,'submit_fee_group',group_b64=raw) for raw in (ug,tc)]
                        need(time.monotonic_ns()-opened<30_000_000_000,'FEE_FINITE_ORDINARY_QUEUE_WINDOW')
                        self.fee_record('selection-queue-window',dict(opened_monotonic_ns=opened,closed_monotonic_ns=time.monotonic_ns(),responses=queued,
                            targets=[self.fee_tx('u'),self.fee_tx('t')],scope='ordinary exact native submissions while optional gate closed; proposal trace proves eligible set'))
                    else:self.api(0,'submit_fee_group',group_b64=tc)
                    self.fee_window()
                self.fee_settlement(('t','c'),ready=start);pause()
                need((ROOT/'pending-c-archive-pending-result.json').exists(),'FEE_ORIGINAL_PENDING_ARCHIVE_MUST_EXIST')
                observe()
                for stage in ('t','c'):self.fee_phase('fee-query-'+stage)
                archive('c',True)
                if ROOT==FEE_ROOT:
                    u_done=self.fee_known_settlement(('u',)) is not None
                    if not u_done:
                        operation('l');pause();archive('l',False)
                        ug=self.fee_group('u');start()
                        self.api(0,'submit_fee_group',group_b64=ug);self.fee_window()
                    else:need((ROOT/'fee-operation-l.json').exists() and (ROOT/'pending-l-archive-pending-result.json').exists(),'FEE_ORIGINAL_L_RACE_REQUIRED')
                    self.fee_settlement(('u',),ready=start);pause();observe()
                    archive('l',True);self.fee_phase('fee-query-l')
                    if not list(ROOT.glob('fee-late-l-*.json')):
                        start();self.fee_record('late-l',self.fee_public_refusal(dict(operation='submit_fee_group',group_b64=self.fee_group('l'))));pause()
                    self.fee_phase('fee-query-u')
                    for stage in ('r','g','i'):
                        operation(stage)
                        self.fee_settlement((stage,),ready=start)
                        if stage=='r' and not list(ROOT.glob('fee-late-l-after-r-*.json')):
                            start();self.fee_record('late-l-after-r',self.fee_public_refusal(dict(operation='submit_fee_group',group_b64=self.fee_group('l'))))
                        pause();observe();self.fee_phase('fee-query-'+stage)
            self.fee_finish(self.fee_height);success=True
        except BaseException as problem:
            error=type(problem).__name__+':'+str(problem);raise
        finally:
            try:
                if receipt_only is None:self.lifecycle('fee-final-stop','stop')
                native_live=False
                signers={node['operator_id']:self.run.native_preflight(node) for node in self.run.manifest['validators']}
                save(ROOT/f'terminal-signers-{ordinal}.json',dict(accounting_cut=self.fee_height,signers=signers,
                    scope='actual original stopped signing stores; highwater is separate from selected accounting cut'))
            except BaseException as problem:cleanup.append(str(problem))
            self.stop_clock.set()
            if self.clock_thread is not None:self.clock_thread.join(timeout=5)
            if self.clock_thread is not None and self.clock_thread.is_alive():cleanup.append('OWNED_CLOCK_THREAD_STILL_LIVE')
            stopped=self.capture.stop()
            try:stopped_owned_handles(self.run)
            except BaseException as problem:cleanup.append(str(problem))
            cleanup_path=ROOT/f'cleanup-{ordinal}.json'
            save(cleanup_path,dict(status='PASS' if not cleanup and not native_live and self.clock_error is None else 'FAIL',
                owned_stop=stopped,errors=cleanup,clock_error=self.clock_error))
            save(ROOT/f'execution-outcome-{ordinal}.json',dict(success=success and not cleanup,primary_error=error,native_stopped=not native_live,cleanup=str(cleanup_path.relative_to(ROOT))))
        if ROOT==FEE_PREFLIGHT_ROOT:
            record=read(ROOT/'result.json');checks=MAIN/'.local/CEC-NAM/S10/checks';private_dir(checks)
            save(checks/'preflight.json',dict(schema='cec-nam-s10-frozen-preflight-v1',status='PASS',runtime_sha256=sha(ROOT/'runtime.json'),
                manifest_sha256=sha(self.native_directory/'manifest.json'),cleanup_path=str(cleanup_path.relative_to(ROOT)),cleanup_sha256=sha(cleanup_path),
                roles_sha256=record['roles_sha256'],controller_sha256=record['controller_sha256'],replay_capture=record['replay_capture'],replay_stdout_sha256=record['replay_stdout_sha256'],
                proof_profile_id_hex=self.run.manifest['profile_id_hex'],policy_id_hex=self.runtime['fee_policy']['policy_id_hex'],
                native_operations=2,original_proofs=2,scope='actual disposable frozen owner/provider cold start, protected conditional fee-only settlement and archive/reopen'))

    def execute_recovery(self, resume=False, preflight_only=False):
        need(ROOT == RECOVERY_ROOT and self.runtime.get('journey') == 'recovery',
             'EXACT_RECOVERY_JOURNEY')
        diagnostic_deadline = None
        if preflight_only:
            need(resume, 'RECOVERY_PREFLIGHT_REQUIRES_EXPLICIT_RESUME')
            required = ('recovery-kit-check.json', 'recovery-provider-loss.json',
                        'recovery-captured-i.json', 'recovery-captured-m.json',
                        'restored/bob/restore-complete', 'restored/bob/owner-paths.json',
                        'recovery/inputs-ready.json', 'recovery-operation-o.json')
            need(all((ROOT/name).is_file() for name in required)
                 and not (ROOT/'recovery-captured-o.json').exists(),
                 'RECOVERY_PREFLIGHT_REQUIRES_COMPLETED_PRE_O_SETUP')
            source = ROOT/'captures/recovery-cut-o/native-ready-parent.json'
            info = source.lstat()
            need(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
                 and stat.S_IMODE(info.st_mode) == 0o600 and info.st_size <= 4096,
                 'ORIGINAL_O_PARENT_REQUIRED')
            original = read(source)
            diagnostic_deadline = original.get('deadline_monotonic_ns')
            need(original.get('schema') == 'cec-nam-native-ready-parent-v1'
                 and original.get('boot_id') == Path('/proc/sys/kernel/random/boot_id').read_text().strip()
                 and original.get('label') == original.get('capture') == 'recovery-cut-o'
                 and original.get('captures_directory') == str((ROOT/'captures').resolve())
                 and type(diagnostic_deadline) is int and time.monotonic_ns() < diagnostic_deadline,
                 'ORIGINAL_O_PARENT_EXPIRED_OR_CHANGED')
        if resume:
            stopped_owned_handles(self.run)
        else:
            need(not any(ROOT.glob('execution-outcome*.json')), 'EXPLICIT_RETAINED_CONTINUATION_REQUIRED')
        ordinal = 0
        while (ROOT/f'execution-outcome-{ordinal}.json').exists():
            ordinal += 1
        outcome_path = ROOT/f'execution-outcome-{ordinal}.json'
        native_running, complete, error, cleanup = False, False, None, []
        diagnostic_success = False
        attempt = 0
        while (ROOT/f'recovery-controller-parent-{attempt}.json').exists():
            attempt += 1
        parent_path = ROOT/f'recovery-controller-parent-{attempt}.json'
        parent = {'schema': 'cec-nam-s09-controller-parent-v1',
                  'boot_id': Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
                  'explicit_action': 'resume' if resume else 'run',
                  'original_runtime_sha256': sha(ROOT/'runtime.json'),
                  'native_manifest_sha256': sha(self.native_directory/'manifest.json'),
                  'deadline_monotonic_ns': diagnostic_deadline if preflight_only else
                      time.monotonic_ns()+read(ROOT/'forecast.json')['controller_seconds']*1_000_000_000}
        save(parent_path, parent)
        self.recovery_deadline_ns = parent['deadline_monotonic_ns']
        self.capture.deadline_ns = self.recovery_deadline_ns
        env = {**os.environ, 'CEC_LAB_REPOSITORY': str(C), 'RAYON_NUM_THREADS': '4'}
        def start(label, deadline=None):
            nonlocal native_running
            need(not preflight_only, 'RECOVERY_PREFLIGHT_FORBIDS_NATIVE_START')
            native_running = True  # failed partial startup is still owned
            bound = min(self.recovery_deadline_ns, time.monotonic_ns()+read(ROOT/'forecast.json')['native_start_seconds']*1_000_000_000)
            if deadline is not None:
                bound = min(bound, int(deadline*1_000_000_000))
            self.lifecycle(label, 'start', deadline_ns=bound)
        def stop(label):
            nonlocal native_running
            need(self.lifecycle(label, 'stop').get('status') == 'STOPPED', 'OWNED_NATIVE_STOP_REQUIRED')
            native_running = False
        def step(name, marker, height=1, **options):
            if not (ROOT/marker).exists():
                need(not preflight_only, 'RECOVERY_PREFLIGHT_REQUIRES_COMPLETED_STEP_'+name)
                phase(self.capture, self.roles, name, height, self.current_discovery_selection, **options)
                need((ROOT/marker).is_file(), 'RECOVERY_PHASE_TERMINAL_MARKER_REQUIRED_'+name)
        try:
            if (ROOT/'clock').exists():
                validate_resume_clock(ROOT)
            if not (ROOT/'history/block-1.json').exists():
                start('recovery-native-bootstrap')
                self.until(lambda: min(self.api(index, 'get_health')['height'] for index in range(4)),
                           lambda height: height >= 2, 'RECOVERY_INITIAL_HISTORY', seconds=240)
                self.history(2)
                stop('recovery-native-pause-before-enrollment')
            step('recovery-preflight', 'recovery-preflight.json')
            self.start_recovery_history(max(
                [2]+[read(p)['height'] for p in ROOT.glob('recovery-captured-*.json')]))
            self.clock(resume=(ROOT/'clock').exists())
            if not (ROOT/'history-forecast.json').exists():
                sample = sum(path.stat().st_size for path in (ROOT/'history').glob('*.json'))
                forecast = read(ROOT/'forecast.json')
                financial_raw_ceiling = 2*forecast['monetary_operations']*read(ROOT/'plan.json')['consensus_limits']['max_transaction_bytes']
                source_upper = sample*forecast['max_native_height']+financial_raw_ceiling
                need(source_upper <= forecast['history_source_bytes'],
                     'PROSPECTIVE_COMPLETE_PUBLIC_HISTORY_CAPACITY')
                save(ROOT/'history-forecast.json', {'schema': 'cec-nam-s09-history-forecast-v1',
                     'before_enrollment': not (ROOT/'setup-result.json').exists(),
                     'two_checkpoint_sample_bytes': sample,
                     'conservative_history_bytes': source_upper,
                     'financial_raw_ceiling': financial_raw_ceiling,
                     'max_native_height': forecast['max_native_height'],
                     'public_source_limit': forecast['history_source_bytes']})
            step('create', 'create-result.json')
            if not (ROOT/'recovery-kit-check.json').exists():
                step('recovery-authority-preflight', 'recovery-authority-preflight.json')
                self.start_providers()
                step('protect', 'recovery-protection-ready.json')
                self.recovery_enroll_replacement()
                step('recovery-save-kit', 'w/q/saved-kit-checked')
                step('contacts', 'contacts-result.json')
                step('recovery-provision', 'recovery-provisioned.json')
                step('recovery-save-stale-header', 'saved-recovery/bob-original-writer-header.saved.json')
                step('recovery-kit-check', 'recovery-kit-check.json')
            if (ROOT/'recovery-provider-loss.json').exists():
                self.recovery_loss_boundary()
            else:
                self.recovery_provider_arrangement(2)
            previous = 1
            for stage in ('i', 'm'):
                through = self.recovery_retained_height(stage)
                if through is not None:
                    self.start_recovery_history(through)
                else:
                    def ready(deadline):
                        need(time.monotonic() < deadline, 'ORIGINAL_NATIVE_READY_PARENT_EXPIRED')
                        start(f'recovery-native-start-{stage}', deadline)
                    # The Rust adapter distinguishes a retained command from a
                    # fresh authorization and refuses a second financial intent.
                    phase(self.capture, self.roles,
                          f'recovery-continue-{stage}' if (ROOT/f'recovery-operation-{stage}.json').exists()
                          else f'recovery-submit-{stage}', previous,
                          self.current_discovery_selection, native_ready=ready)
                    if not native_running:
                        start(f'recovery-native-capture-{stage}')
                    through = self.recovery_settlement(stage)
                    stop(f'recovery-native-pause-{stage}')
                step(f'recovery-inspect-{stage}', f'recovery-{stage}-inspect-retained.json', through)
                step('recovery-alice-observe', f'recovery-alice-{through}-snapshot.json', through)
                previous = through
            self.recovery_loss_boundary()
            self.recovery_restore()
            step('recovery-stale-writer-check', 'restored/recovery-stale-writer-refusal.json')
            step('recovery-bob-observe', f'recovery-bob-{previous}-snapshot.json', previous)
            if preflight_only:
                phase(self.capture, self.roles, 'recovery-preflight-o', previous,
                      self.current_discovery_selection, native_ready_deadline_ns=diagnostic_deadline)
                diagnostic_success = True
                return
            final = self.recovery_retained_height('o')
            if final is not None:
                self.start_recovery_history(final)
            else:
                def ready(deadline):
                    need(time.monotonic() < deadline, 'ORIGINAL_NATIVE_READY_PARENT_EXPIRED')
                    if not native_running:
                        start('recovery-native-start-o', deadline)
                step('recovery-cut-o', 'recovery-o-cut.json', previous, native_ready=ready)
                step('recovery-capture-cut-o', 'recovery-o-uncertain-retained.json', previous, native_ready=ready)
                # Reopen/query/continue is one retained operation, including its
                # original proof, frames and reservation set.
                phase(self.capture, self.roles, 'recovery-continue-o', previous,
                      self.current_discovery_selection, native_ready=ready)
                if not native_running:
                    start('recovery-native-capture-o')
                final = self.recovery_settlement('o')
                stop('recovery-native-pause-o')
            step('recovery-alice-observe', f'recovery-alice-{final}-snapshot.json', final)
            step('recovery-bob-observe', f'recovery-bob-{final}-snapshot.json', final)
            # The settled pending-archive audit reopens the published owner view;
            # ordinary observation must first authenticate and install height F.
            step('recovery-inspect-o', 'recovery-o-inspect-retained.json', final)
            step('recovery-accounting', 'result.json', final)
            if not (ROOT/'recovery-final-replay.json').exists():
                folder = self.capture.call('recovery-native-replay',
                    [self.run.binary('generator'), '__replay_identity', self.native_directory,
                     ROOT/'history', str(final)], env, 300)
                replay = json.loads((folder/'stdout').read_bytes())
                result = read(ROOT/'result.json')
                summary = replay.get('summary', {})
                need(replay.get('schema') == 'cec-authenticated-prefix-v1'
                     and summary.get('status') == 'VERIFIED_SIGNED_FULL_REPLAY'
                     and summary.get('height') == final and summary.get('operation_count') == 3
                     and summary.get('spent_count') == 5 and summary.get('collected_fees_atomic') == '14'
                     and summary.get('state_hash_hex') == result['state_hash']
                     and summary.get('root_hex') == result['tree_root']
                     and summary.get('tree_size') == result['tree_size']
                     and summary.get('registry_records_sha256_hex') == result['supplies']['records_sha256'],
                     'RECOVERY_SIGNED_FULL_REPLAY_EXACT_ACCOUNTING')
                exact(ROOT/'recovery-final-replay.json', encoded(replay))
            need(self.clock_error is None, self.clock_error or 'CLOCK_FAILURE')
            complete = True
        except BaseException as problem:
            error = str(problem)
            raise
        finally:
            if native_running:
                try:
                    stop('recovery-native-final-stop')
                except BaseException as problem:
                    cleanup.append(str(problem))
            try:
                stopped = self.capture.stop()
            except BaseException as problem:
                stopped = None
                cleanup.append(str(problem))
            self.stop_clock.set()
            if self.clock_thread is not None:
                self.clock_thread.join(3)
            clock_stopped = self.clock_thread is None or not self.clock_thread.is_alive()
            try:
                stopped_owned_handles(self.run)
            except BaseException as problem:
                cleanup.append(str(problem))
            save(outcome_path, {'success': complete and not cleanup and not native_running
                                           and self.clock_error is None and clock_stopped,
                 'mode': 'recovery-preflight-only' if preflight_only else 'financial',
                 'diagnostic_success': diagnostic_success,
                 'work_success': complete, 'primary_error': error, 'native_stopped': not native_running,
                 'owned_stop': stopped, 'cleanup_errors': cleanup,
                 'observer_parent': str(parent_path),
                 'clock_thread_stopped': clock_stopped, 'clock_failure': self.clock_error})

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
    parser.add_argument('action', choices=['prepare', 'preflight', 'run', 'resume', 'phase'])
    parser.add_argument('--roles', type=Path)
    parser.add_argument('--fee-policy', type=Path, help='S12 profile with reused measured weights and a finite optional budget')
    parser.add_argument('--root', type=Path, default=ROOT)
    parser.add_argument('--phase', help='explicit retained phase; send refuses a retained operation')
    parser.add_argument('--height', type=int, default=1)
    parser.add_argument('--recovery-preflight-only', action='store_true',
                        help='resume only: inspect exact pending O preflight under its original parent; no native start or financial command')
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
    need(args.root in (MIXED_ROOT, *SUPPLY_ROOTS, RECOVERY_ROOT, *FEE_ROOTS) and args.root.is_absolute()
         and not args.root.is_symlink(), 'EXPLICIT_CANONICAL_NAM_FIXTURE_ROOT_REQUIRED')
    ROOT = args.root
    need(not args.recovery_preflight_only or (ROOT == RECOVERY_ROOT and args.action == 'resume'),
         'RECOVERY_PREFLIGHT_REQUIRES_EXACT_RESUME')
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
    if args.action in ('prepare','preflight'):
        need(args.roles is not None, 'CURRENT_ROLES_REQUIRED')
        need(args.action != 'preflight' or ROOT == S12_PREFLIGHT_ROOT, 'DISPOSABLE_PREFLIGHT_EXACT_ROOT')
        prepare(args)
        if args.action == 'preflight':
            if ROOT == S12_PREFLIGHT_ROOT: Journey().execute_s12(resume=False)
            else: Journey().execute_fees(resume=False)
    elif args.action in ('run', 'resume'):
        journey = Journey(owner_build=args.owner_build, provider_daemon_build=args.provider_daemon_build, pre_enrollment_build=args.pre_enrollment_build, current_discovery_build=args.current_discovery_build, controller_build=args.controller_build, recovery_attempt=recovery_attempt, archive_verifier_build=args.archive_verifier_build, owner_recovery_artifact_correction=args.owner_recovery_artifact_correction)
        if ROOT in S12_ROOTS:
            journey.execute_s12(resume=args.action == 'resume')
        elif ROOT in FEE_ROOTS:
            journey.execute_fees(resume=args.action == 'resume')
        elif ROOT == RECOVERY_ROOT:
            journey.execute_recovery(resume=args.action == 'resume', preflight_only=args.recovery_preflight_only)
        elif ROOT in SUPPLY_ROOTS:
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
