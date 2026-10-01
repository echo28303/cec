#!/usr/bin/env python3
"""Private, finite concurrent-observer calibration in an owned user service.

This separate supervisor preserves the historical experiment tools. CPU masks
cover complete inherited descendant/thread groups, not nominal thread counts.
No publication/export occurs here. Only a stopped result can be projected later.
"""
from __future__ import annotations
import argparse
import contextlib
import copy
import ctypes
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import resource
import select
import signal
import stat
import subprocess
import sys
import threading
import types
import time
import uuid

ROOT = Path(os.environ.get('CEC_LAB_REPOSITORY', str(Path(__file__).resolve().parents[1]))).resolve()
SOURCE_DIRECTORY = Path(__file__).resolve().parent
ARTIFACT_HELPER_SHA256 = 'b01c0eb41dd1c6c3d7a493efb6d9e006f8d9783930231dd62027b230c1a4596e'
_PROJECT_PARENTS = [parent for parent in (ROOT.parent, ROOT.parents[1])
                    if (parent / 'CEC-v0-Specification-Pack').is_dir()
                    and (parent / 'cec-support').is_dir()
                    and (parent / 'IMPLEMENTATION_PROMPT.md').is_file()]
if len(_PROJECT_PARENTS) != 1:
    raise ValueError('CEC_PROJECT_PARENT')
SUPPORT = _PROJECT_PARENTS[0] / 'cec-support'
LIFECYCLE_SHA = 'f5fdff4c0acba775b8b5bd7af0fb022416b262d72a33b2778bb55910d0074345'
SCENARIO_SHA = 'bff97a0e7235a5653427943af59d3997d6ec3da088446a7d42d8e605309c9f06'
LAB_SHA = '16e641c2d65a60dd2878b2840ed78592296fb8c3150c4631ad2d923650998c9b'
GUARD_CANDIDATE_SHA = '0e30afedccc3c8f1fd22ecb2d902d11aa2b51d2486a829d6de42c870b68c71e1'
GUARD_BINARY_SHA = 'ccd6952ddffccb2799f82ff2fea4c289349db2d4a0a1217725351fe97bce6e4a'
SUBPROCESS_SHA = 'baa9f9138d8d20df6284f67e7d2e790f847f65e2c5370de322d54cccd737f2d9'
PYTHON_EXECUTABLE_SHA = 'e50d468e8b0adfb05733f5b87b3cff34829c4a8c1aea50c865aa8bdfe4bb150f'
GNU_TIME_SHA = '3b11dec50514a8473e9f6efa7a34d584d0657538c09988f61b72d38ad4991a10'
TASK_IO_HEADER_SHA = '74b323a2c49899d7c1a50355909cb1178671a53854272f72ed9641ec77464f01'
OWNERSHIP_SOURCE = 'crates/cec-lab/tests/native_history_faults.py'
OWNERSHIP_SHA = 'fe154c72a155595d13bd7331ff58c5b95b442192cf74eb9f6ea37e95feeecd1c'
RAM_ONLY_SHA = '8452e27db1ef69e564f2b1b369f3ea189b7bd08957600ecea5ebb390da4e21cb'
STORAGE_SAMPLER_SHA = '9c12cc1383e869f03c11f91738d891df1a5c6d4a8ad5c61128c65f89f3dfc7d7'
NETWORK_ACCOUNTING_SOURCE = 'scripts/cec-bench-network.py'
NETWORK_ACCOUNTING_SHA = '0890d0ffd184ebe2806de8fdd6c253d5f41efc71e8ac276b175d8429d877cdec'
NETWORK_ROUTING_SOURCE = 'scripts/cec-net-routing.py'
NETWORK_ROUTING_SHA = '4c430aed5a380acdcdc482ae1a8064b437bafe5eff816813bf9fc40a549418d1'
NAMESPACE_EXEC_SHA = 'bbea6dd38118bcbcccc48619ac1517449524bde9881fb44a498a82ffa0070620'
DRIVER_REUSE_PARENT_SHA = 'e301bdd1ff24bf1d38c69f22c0d9404c06ac95983372e2ffab67431c73fb1d89'
REUSE_OPERATIONAL_SOURCES = frozenset({
    'scripts/cec-lab', 'scripts/cec-bench-storage.py', 'scripts/cec-bench-concurrent.py',
    'scripts/cec-concurrent-export.py', 'crates/cec-lab/tests/concurrent_supervisor.py',
    'crates/cec-lab/tests/concurrent_export.py',
})
DRIVER_PROFILE_SOURCES = frozenset({'Cargo.lock', 'Cargo.toml', 'crates/cec-wallet/Cargo.toml',
    'artifacts/crypto-lock.json', 'artifacts/crypto-profile.json', 'artifacts/verification-key.bin'})
REUSE_SOURCE_FILE_BYTES = 16 * 1024**2
REUSE_SOURCE_TOTAL_BYTES = 64 * 1024**2
NETWORK_CPUS = frozenset(range(8))
DRIVER_CPUS = frozenset(range(8, 12))
ALL_CPUS = NETWORK_CPUS | DRIVER_CPUS
MEMORY = 32 * 1024**3
TASKS = 256
SERVICE_SECONDS = 1250
CLEANUP_SECONDS = 45
DRIVER_SECONDS = 1000
MIN_FREE = 100 * 1024**3
MAX_PUBLIC_JSON = 16 * 1024**2
MAX_RESOURCE_JSON = 64 * 1024**2


def resource_bytes(value):
    """Compact v7 telemetry keeps all 204 full rings inside existing bounds."""
    options = {'separators': (',', ':')} if value.get('schema') == 'cec-concurrent-resource-observations-v7' else {'indent': 2}
    return (json.dumps(value, sort_keys=True, allow_nan=False, **options) + '\n').encode('ascii')


def atomic_resource(lab, path, value, bound_code):
    raw = resource_bytes(value)
    require(len(raw) <= MAX_RESOURCE_JSON, bound_code)
    temporary = path.with_name(path.name + '.tmp-' + uuid.uuid4().hex)
    lab.write_new(temporary, raw)
    os.replace(temporary, path)
    directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)
IO_NAMES = ('rchar', 'wchar', 'syscr', 'syscw', 'read_bytes', 'write_bytes', 'cancelled_write_bytes')
USAGE_NAMES = ('user_cpu_usec', 'system_cpu_usec', 'input_512b_units', 'output_512b_units')
MAX_ACCOUNTED_CHILDREN = 4096
LIFECYCLE_SCOPE = 'Supervisor execution and exactly waited descendant branches, including setup/warmup/replay/teardown; excludes initialization and final telemetry/export writes.'
LIFECYCLE_SEMANTICS = 'Kernel task-accounted bytes and approximate 512-byte rusage units; not physical device or SSD writes. Parent proc counters already include waited children; cancellation remains separate.'


class Failure(Exception):
    """Only fixed public case codes may reach result/error output."""


def require(condition, code):
    if not condition:
        raise Failure(code)


def sha(path):
    with Path(path).open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def load_network_accounting():
    path = SOURCE_DIRECTORY / Path(NETWORK_ACCOUNTING_SOURCE).name
    # Hash and execute the same held bytes. Never authenticate one pathname
    # read and let importlib reopen a potentially replaced source file.
    raw = reviewed_source(path, NETWORK_ACCOUNTING_SHA)
    spec = importlib.util.spec_from_file_location('cec_bench_concurrent_network', path)
    value = importlib.util.module_from_spec(spec)
    exec(compile(raw, str(path), 'exec'), value.__dict__)
    require(value.ROUTING_SHA256 == NETWORK_ROUTING_SHA, 'REVIEWED_NETWORK_ROUTING_CHANGED')
    return value


def reviewed_source(path, expected):
    """Bounded stable source read, rejecting symlinks in every component."""
    path = Path(path)
    require(path.is_absolute() and '..' not in path.parts, 'REVIEWED_SOURCE_PATH')
    directory, fd = os.open('/', os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC), None
    def identity(info):
        return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_nlink,
                info.st_size, info.st_mtime_ns, info.st_ctime_ns)
    try:
        for part in path.parent.parts[1:]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                            dir_fd=directory)
            os.close(directory)
            directory = child
        parent = os.fstat(directory)
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                     dir_fd=directory)
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_uid == os.getuid()
                and before.st_nlink == 1 and 0 < before.st_size <= MAX_PUBLIC_JSON,
                'REVIEWED_SOURCE_FILE')
        chunks, remaining = [], before.st_size
        while remaining:
            chunk = os.read(fd, min(remaining, 65536))
            require(chunk, 'REVIEWED_SOURCE_CHANGED')
            chunks.append(chunk)
            remaining -= len(chunk)
        raw = b''.join(chunks)
        named_parent = path.parent.stat(follow_symlinks=False)
        require(not os.read(fd, 1) and identity(before) == identity(os.fstat(fd))
                == identity(os.stat(path.name, dir_fd=directory, follow_symlinks=False))
                and (parent.st_dev, parent.st_ino) == (named_parent.st_dev, named_parent.st_ino)
                and hashlib.sha256(raw).hexdigest() == expected, 'REVIEWED_SOURCE_CHANGED')
        return raw
    finally:
        if fd is not None:
            os.close(fd)
        os.close(directory)


def pairs(items):
    value = {}
    for key, item in items:
        require(key not in value, 'DUPLICATE_JSON_FIELD')
        value[key] = item
    return value


def regular(path, private=False):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and not stat.S_ISLNK(info.st_mode)
            and info.st_uid == os.getuid(), 'REGULAR_OWNED_FILE_REQUIRED')
    if private:
        require(info.st_mode & 0o077 == 0, 'OWNER_ONLY_FILE_REQUIRED')
    return info


def read_json(path, maximum=MAX_PUBLIC_JSON, private=False):
    require(regular(path, private).st_size <= maximum, 'JSON_INPUT_LIMIT')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, 'rb') as stream:
        raw = stream.read(maximum + 1)
    require(len(raw) <= maximum, 'JSON_INPUT_LIMIT')
    return json.loads(raw, object_pairs_hook=pairs,
                      parse_constant=lambda _: (_ for _ in ()).throw(Failure('JSON_NUMBER')))


def text(path, maximum=65536):
    with Path(path).open('r', encoding='utf-8') as stream:
        value = stream.read(maximum + 1)
    require(len(value) <= maximum, 'KERNEL_READ_LIMIT')
    return value.strip()


def process_io(pid):
    values = dict(line.split(':', 1) for line in text(Path('/proc') / str(pid) / 'io').splitlines())
    require(set(values) == set(IO_NAMES), 'TASK_IO_FIELDS')
    result = {}
    for key, value in values.items():
        require(re.fullmatch('[0-9]+', value.strip()) is not None, 'TASK_IO_ENCODING')
        result[key] = int(value)
        require(result[key] <= 2**64 - 1, 'TASK_IO_BOUND')
    return result


def terminal_process_io(pid):
    # Some kernels deny /proc/<zombie>/io even to its same-UID parent. The
    # separately required exact wait4 usage and final parent aggregate remain
    # authoritative; an unavailable per-branch proc detail is never zero.
    try:
        return process_io(pid), None
    except PermissionError:
        return None, 'TERMINAL_PROC_IO_PERMISSION_DENIED'


def usage(value):
    result = {'user_cpu_usec': round(value.ru_utime * 1000000),
              'system_cpu_usec': round(value.ru_stime * 1000000),
              'input_512b_units': value.ru_inblock, 'output_512b_units': value.ru_oublock}
    require(all(type(item) is int and 0 <= item <= 2**64 - 1 for item in result.values()), 'TASK_USAGE_BOUND')
    return result


def accounting_snapshot():
    # No child launch/wait occurs between the parent usage reads. The final
    # snapshot is taken only after the sole reaper has finished its census.
    start = time.monotonic_ns()
    result = {'self': usage(resource.getrusage(resource.RUSAGE_SELF)),
              'children': usage(resource.getrusage(resource.RUSAGE_CHILDREN)),
              'self_and_waited_children_io': process_io(os.getpid())}
    return {'started_ns': start, 'finished_ns': time.monotonic_ns(), **result}


def accounting_capabilities():
    kernel = os.uname().release
    config = Path('/boot') / ('config-' + kernel)
    header = Path('/lib/modules') / kernel / 'build/include/linux/task_io_accounting_ops.h'
    require('CONFIG_TASK_IO_ACCOUNTING=y' in text(config, 1024 * 1024).splitlines()
            and sha(header) == TASK_IO_HEADER_SHA, 'ACCOUNTING_KERNEL_UNITS_UNVERIFIED')
    require(sha(Path(subprocess.__file__)) == SUBPROCESS_SHA, 'ACCOUNTING_PYTHON_REAPER_VERSION')
    require(sha(Path(sys.executable)) == PYTHON_EXECUTABLE_SHA and sha(Path('/usr/bin/time')) == GNU_TIME_SHA,
            'ACCOUNTING_EXECUTABLE_VERSION')
    return {'kernel_release': kernel, 'kernel_config_sha256': sha(config), 'task_io_header_sha256': sha(header),
            'python_subprocess_sha256': SUBPROCESS_SHA, 'python_executable_sha256': PYTHON_EXECUTABLE_SHA,
            'gnu_time_sha256': GNU_TIME_SHA, 'task_io_accounting_enabled': True}


def direct_children():
    values = set()
    tasks = list((Path('/proc') / str(os.getpid()) / 'task').iterdir())
    require(len(tasks) <= TASKS, 'ACCOUNTING_THREAD_BOUND')
    for task in tasks:
        try:
            value = text(task / 'children')
        except FileNotFoundError:
            continue
        require(not value or re.fullmatch(r'[0-9]+(?:\s+[0-9]+)*', value), 'ACCOUNTING_CHILD_ENCODING')
        values.update(int(item) for item in value.split())
    require(len(values) <= TASKS, 'ACCOUNTING_CHILD_BOUND')
    return values


def child_identity(pid):
    base = Path('/proc') / str(pid)
    fields = text(base / 'stat').rsplit(')', 1)[1].split()
    require(base.stat().st_uid == os.getuid() and int(fields[1]) == os.getpid(), 'ACCOUNTING_DIRECT_CHILD_IDENTITY')
    return {'pid': pid, 'start_ticks': int(fields[19]), 'cgroup': text(base / 'cgroup')}


def subreaper(value=None):
    libc = ctypes.CDLL(None, use_errno=True)
    # Fixed Linux prctl operations, only on this disposable supervisor process.
    result = ctypes.c_int()
    require(libc.prctl(37, ctypes.byref(result), 0, 0, 0) == 0, 'ACCOUNTING_SUBREAPER_READ')
    before = result.value
    require(before in (0, 1), 'ACCOUNTING_SUBREAPER_STATE')
    if value is not None:
        require(type(value) is int and value in (0, 1), 'ACCOUNTING_SUBREAPER_VALUE')
        require(libc.prctl(36, value, 0, 0, 0) == 0
                and libc.prctl(37, ctypes.byref(result), 0, 0, 0) == 0
                and result.value == value, 'ACCOUNTING_SUBREAPER_SET')
    return before


class LifecycleAccounting:
    """Sole exact-PID child reaper and explicit orphan detector.

    The only Popen specialization is its two existing reaping hooks. No global
    wait(-1), new signal authority, detached worker or native protocol change.
    This process-scoped replacement includes subprocess.run/communicate children.
    It is installed before any benchmark child and restores the pinned class.
    """
    def __init__(self):
        self.rows, self.handles, self.issues, self.adopted = [], {}, set(), {}
        self.phase, self.finished = 'preflight', None
        self.base_class, self.before, self.owner = None, None, os.getpid()
        self.cgroup = text(Path('/proc/self/cgroup'))
        self.w07 = None

    def issue(self, code):
        require(re.fullmatch('[A-Z][A-Z0-9_]{0,95}', code) is not None, 'ACCOUNTING_FIXED_CODE')
        self.issues.add(code)

    def register(self, child, launch_started_ns):
        require(len(self.rows) < MAX_ACCOUNTED_CHILDREN, 'ACCOUNTING_RECORD_BOUND')
        row = {'index': len(self.rows), 'pid': child.pid, 'start_ticks': None,
               'role': 'supervisor_child', 'validator_index': None, 'phase': self.phase,
               'launch_started_ns': launch_started_ns, 'launch_observed_ns': time.monotonic_ns(),
               'terminal_observed_ns': None, 'wait_finished_ns': None,
               'terminal': 'LIVE', 'exit_code': None, 'rusage': None, 'io_at_exit': None,
               'io_at_exit_unavailable_reason': 'NOT_OBSERVED'}
        # Retain the actual handle before the first /proc read can fail.
        child.cec_accounting_index = row['index']
        self.rows.append(row); self.handles[row['index']] = child
        try:
            observed = child_identity(child.pid)
            row['start_ticks'] = observed['start_ticks']
            require(observed['cgroup'] == self.cgroup, 'ACCOUNTING_CHILD_CGROUP')
        except (OSError, ValueError, IndexError, Failure):
            self.issue('ACCOUNTING_START_IDENTITY_INCOMPLETE')

    def tag(self, child, role, validator_index=None):
        require(role in ('node', 'engine', 'driver') and ((role == 'driver' and validator_index is None) or
                (role != 'driver' and type(validator_index) is int and 0 <= validator_index < 4)), 'ACCOUNTING_ROLE')
        row = self.rows[child.cec_accounting_index]
        require(self.handles[row['index']] is child and row['role'] == 'supervisor_child', 'ACCOUNTING_ROLE_REASSIGN')
        row['role'], row['validator_index'] = role, validator_index

    def require_primary_roles(self, *, w07=None):
        if w07 is not None:
            require(type(w07) is W07ExpectedGenerations and w07.accounting is self,
                    'W07_ACCOUNTING_CAPABILITY')
            try:
                w07.require_primary_roles()
            except BaseException:
                self.issue('ACCOUNTING_W07_GENERATION_CENSUS_INCOMPLETE')
                raise
            return
        actual = [(row['role'], row['validator_index']) for row in self.rows if row['role'] != 'supervisor_child']
        expected = [(kind, index) for kind in ('node', 'engine') for index in range(4)] + [('driver', None)]
        if sorted(actual, key=str) != sorted(expected, key=str):
            self.issue('ACCOUNTING_PRIMARY_ROLE_CENSUS_INCOMPLETE')

    def reap(self, child, flags):
        require(os.getpid() == self.owner and flags in (0, os.WNOHANG), 'ACCOUNTING_REAPER_CONTEXT')
        row = self.rows[child.cec_accounting_index]
        require(row['terminal'] != 'MISSING_WAIT', 'ACCOUNTING_CHILD_REAP_MISSING')
        require(self.handles[row['index']] is child and row['terminal'] == 'LIVE', 'ACCOUNTING_ALREADY_REAPED')
        try:
            ready = os.waitid(os.P_PID, child.pid, os.WEXITED | os.WNOWAIT | flags)
            if ready is None:
                return 0, 0
            row['terminal_observed_ns'] = time.monotonic_ns()
            try:
                observed = child_identity(child.pid)
                require(observed['start_ticks'] == row['start_ticks'] and observed['cgroup'] == self.cgroup,
                        'ACCOUNTING_EXIT_IDENTITY')
                row['io_at_exit'], row['io_at_exit_unavailable_reason'] = terminal_process_io(child.pid)
            except (OSError, ValueError, IndexError, Failure):
                self.issue('ACCOUNTING_EXIT_OBSERVATION_INCOMPLETE')
            pid, status, counters = os.wait4(child.pid, os.WNOHANG)
            require(pid == child.pid, 'ACCOUNTING_TERMINAL_WAIT_RACE')
            row['wait_finished_ns'] = time.monotonic_ns()
            row.update(terminal='WAIT4_REAPED', exit_code=os.waitstatus_to_exitcode(status), rusage=usage(counters))
            return pid, status
        except ChildProcessError:
            row['terminal'] = 'MISSING_WAIT'
            self.issue('ACCOUNTING_CHILD_REAP_MISSING')
            # Never let Popen's ECHILD fallback invent a zero exit code.
            raise Failure('ACCOUNTING_CHILD_REAP_MISSING') from None

    def inspect_adopted(self):
        known = {row['pid'] for row in self.rows if row['terminal'] == 'LIVE'}
        for pid in sorted(direct_children() - known):
            if pid not in self.adopted:
                require(len(self.adopted) < TASKS, 'ACCOUNTING_ORPHAN_BOUND')
                row = {'pid': pid, 'start_ticks': None, 'terminal': 'LIVE', 'exit_code': None,
                       'first_observed_ns': time.monotonic_ns(), 'terminal_observed_ns': None, 'wait_finished_ns': None,
                       'rusage': None, 'io_at_exit': None, 'io_at_exit_unavailable_reason': 'NOT_OBSERVED'}
                self.adopted[pid] = row
                self.issue('ACCOUNTING_UNKNOWN_ADOPTED_CHILD')
                try:
                    observed = child_identity(pid)
                    row['start_ticks'] = observed['start_ticks']
                    require(observed['cgroup'] == self.cgroup, 'ACCOUNTING_ORPHAN_CGROUP')
                except (OSError, ValueError, IndexError, Failure):
                    self.issue('ACCOUNTING_ORPHAN_IDENTITY_INCOMPLETE')
            row = self.adopted[pid]
            if row['terminal'] != 'LIVE':
                self.issue('ACCOUNTING_UNOBSERVED_PID_REUSE')
                continue
            try:
                ready = os.waitid(os.P_PID, pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
                if ready is None:
                    continue  # No signaling authority is granted by adoption.
                row['terminal_observed_ns'] = time.monotonic_ns()
                try:
                    observed = child_identity(pid)
                    require(observed['start_ticks'] == row['start_ticks'] and observed['cgroup'] == self.cgroup,
                            'ACCOUNTING_ORPHAN_IDENTITY')
                    row['io_at_exit'], row['io_at_exit_unavailable_reason'] = terminal_process_io(pid)
                except (OSError, ValueError, IndexError, Failure):
                    self.issue('ACCOUNTING_ORPHAN_EXIT_OBSERVATION_INCOMPLETE')
                # wait4 itself requires a current direct child. Observation
                # failure cannot grant signal authority or justify leaving a
                # known terminal adopted child unreaped.
                waited, status, counters = os.wait4(pid, os.WNOHANG)
                require(waited == pid, 'ACCOUNTING_ORPHAN_WAIT_RACE')
                row['wait_finished_ns'] = time.monotonic_ns()
                row.update(terminal='WAIT4_REAPED', exit_code=os.waitstatus_to_exitcode(status), rusage=usage(counters))
            except (OSError, ValueError, IndexError, Failure):
                self.issue('ACCOUNTING_ORPHAN_REAP_INCOMPLETE')

    def __enter__(self):
        self.capabilities = accounting_capabilities()
        require(signal.getsignal(signal.SIGCHLD) == signal.SIG_DFL and not direct_children(),
                'ACCOUNTING_FRESH_WAIT_CONTEXT')
        require(subreaper() == 0, 'ACCOUNTING_PREEXISTING_SUBREAPER')
        subreaper(1)
        try:
            self.before = accounting_snapshot()
        except BaseException:
            subreaper(0)
            raise
        self.base_class = subprocess.Popen
        owner = self
        class AccountedPopen(self.base_class):
            def __init__(self, *args, **kwargs):
                require(owner.finished is None and len(owner.rows) < MAX_ACCOUNTED_CHILDREN, 'ACCOUNTING_RECORD_BOUND')
                launch_started_ns = time.monotonic_ns()
                try:
                    super().__init__(*args, **kwargs)
                except BaseException:
                    owner.issue('ACCOUNTING_SPAWN_FAILURE_UNOBSERVED')
                    raise
                owner.register(self, launch_started_ns)

            def _try_wait(self, wait_flags):
                return owner.reap(self, wait_flags)

            def __del__(self):
                if hasattr(self, 'cec_accounting_index') and owner.rows[self.cec_accounting_index]['terminal'] == 'MISSING_WAIT':
                    # A proven ECHILD cannot be repaired by another wait or a
                    # fabricated success. Its retained row stays incomplete.
                    return
                super().__del__()

            def _internal_poll(self, _deadstate=None):
                if not hasattr(self, 'cec_accounting_index'):
                    # A failed exec can be reaped by the pinned Popen
                    # constructor before registration. That branch has
                    # already invalidated coverage; do not invent its usage.
                    if self.returncode is None and getattr(self, '_child_created', False):
                        owner.issue('ACCOUNTING_SPAWN_FAILURE_UNOBSERVED')
                    return self.returncode
                if self.returncode is None and self._waitpid_lock.acquire(False):
                    try:
                        if self.returncode is None:
                            pid, status = self._try_wait(os.WNOHANG)
                            if pid == self.pid:
                                self._handle_exitstatus(status)
                    finally:
                        self._waitpid_lock.release()
                return self.returncode
        subprocess.Popen = AccountedPopen
        return self

    def finish(self):
        if self.finished is not None:
            return self.finished
        require(os.getpid() == self.owner and subreaper() == 1, 'ACCOUNTING_OWNER_CHANGED')
        for child in self.handles.values():
            try:
                if child.poll() is None:
                    self.issue('ACCOUNTING_OWNED_CHILD_STILL_LIVE')
            except (OSError, Failure):
                self.issue('ACCOUNTING_CHILD_REAP_MISSING')
        remaining = None
        try:
            self.inspect_adopted()
            remaining = sorted(direct_children())
        except (OSError, ValueError, IndexError, Failure):
            self.issue('ACCOUNTING_FINAL_CENSUS_UNAVAILABLE')
        if remaining:
            self.issue('ACCOUNTING_CHILD_CENSUS_INCOMPLETE')
        after = None
        try:
            after = accounting_snapshot()
        except (OSError, ValueError, IndexError, Failure):
            self.issue('ACCOUNTING_FINAL_COUNTERS_UNAVAILABLE')
        deltas = {}
        for scope in ('self', 'children', 'self_and_waited_children_io'):
            if after is None:
                deltas[scope] = None
            elif any(after[scope][key] < self.before[scope][key] for key in self.before[scope]):
                self.issue('ACCOUNTING_COUNTER_REGRESSION')
                deltas[scope] = None
            else:
                deltas[scope] = {key: after[scope][key] - self.before[scope][key] for key in self.before[scope]}
        sum_children = {key: sum(row['rusage'][key] for row in [*self.rows, *self.adopted.values()]
                                 if row['rusage'] is not None) for key in USAGE_NAMES}
        reaped = sum(row['rusage'] is not None for row in [*self.rows, *self.adopted.values()])
        if deltas['children'] is None or any(deltas['children'][key] != sum_children[key]
                for key in ('input_512b_units', 'output_512b_units')) or any(
                not 0 <= deltas['children'][key] - sum_children[key] <= reaped
                for key in ('user_cpu_usec', 'system_cpu_usec')):
            # Kernel CPU nanoseconds are independently truncated to microseconds
            # for each wait result and the aggregate. I/O units reconcile exactly.
            self.issue('ACCOUNTING_WAIT_TOTAL_MISMATCH')
        if any(row['terminal'] != 'WAIT4_REAPED' or row['start_ticks'] is None
               or row['io_at_exit_unavailable_reason'] == 'NOT_OBSERVED'
               for row in self.rows):
            self.issue('ACCOUNTING_TERMINAL_CENSUS_INCOMPLETE')
        if self.w07 is not None:
            try:
                self.require_primary_roles(w07=self.w07)
            except Failure:
                pass  # The retained failure code keeps accounting incomplete.
        complete = not self.issues
        total = None if not complete else {key: deltas['self'][key] + deltas['children'][key] for key in USAGE_NAMES}
        coverage = {'known_child_wait4_census_complete': not self.adopted and remaining == [] and all(
                row['terminal'] == 'WAIT4_REAPED' and row['start_ticks'] is not None and row['rusage'] is not None
                for row in self.rows) and 'ACCOUNTING_SPAWN_FAILURE_UNOBSERVED' not in self.issues,
            'final_parent_counters_observed': after is not None,
            'terminal_branch_proc_io_complete': all(row['io_at_exit'] is not None for row in [*self.rows, *self.adopted.values()])}
        self.finished = {'schema': 'cec-lifecycle-task-io-v1', 'complete': complete, 'reason_codes': sorted(self.issues),
            'clock': 'supervisor-monotonic-nanoseconds', 'before': self.before, 'after': after,
            'accounted_deltas': deltas, 'whole_execution_rusage': total,
            'whole_execution_io': deltas['self_and_waited_children_io'] if complete else None,
            'direct_children': self.rows, 'adopted_children': list(self.adopted.values()),
            'remaining_direct_children': remaining, 'wait4_sum': sum_children,
            'subreaper_enabled': True, 'input_output_unit_bytes': 512, 'capabilities': self.capabilities,
            'coverage': coverage,
            'cpu_sum_rounding_allowance_usec': reaped,
            'scope': LIFECYCLE_SCOPE, 'semantics': LIFECYCLE_SEMANTICS}
        return self.finished

    def __exit__(self, kind, value, traceback):
        try:
            self.finish()
        finally:
            subprocess.Popen = self.base_class
            subreaper(0)



class W07ExpectedGenerations:
    """In-process authority for one frozen W07 lifecycle, never a JSON switch.

    The source-frozen coordinator constructs this before fault injection, after
    authenticating the selected v3 W07 slot and run. It supplies digests of the
    adapter's already-persisted indexed events, including the bound mode. This
    class checks their bytes and finite transitions; it does not authenticate
    the caller, signed heads, artifact references, or the driver's barrier.

    Original native records and accounting handles remain retained. Census
    callers receive terminal records with null live samples and actual wait4
    evidence, never fabricated offline CPU/RSS/I/O. Restart binding is explicit
    and limited to v003 node then engine, after measured evidence closure.
    """
    EVENTS = ('STOP_INTENT', 'PROCESS_STOPPED', 'PROCESS_STOPPED',
              'MEASUREMENT_READY', 'MEASURED_EVIDENCE_CLOSED', 'RESTART_INTENT',
              'PROCESS_RESTARTED', 'PROCESS_RESTARTED', 'RESTART_READY')

    def __init__(self, accounting, *, run_id, mode, workload, plan_version,
                 original, event_directory):
        require(type(accounting) is LifecycleAccounting and accounting.finished is None,
                'W07_ACCOUNTING_CAPABILITY')
        require(workload == 'W07' and plan_version == 'cec-concurrent-load-plan-v3', 'W07_PLAN_REQUIRED')
        require(type(run_id) is str and bool(run_id) and mode in ('cec', 'bft-control'), 'W07_RUN_IDENTITY')
        require(accounting.w07 is None, 'W07_ACCOUNTING_ALREADY_BOUND')
        require(type(original) is list and len(original) == 8, 'W07_ORIGINAL_EIGHT')
        self.accounting, self.run_id, self.mode = accounting, run_id, mode
        self.event_directory = Path(event_directory).resolve(strict=True)
        self.original, self.restarts, self.events, self.stopped = [], [], [], {}
        self.failed = False
        self.start_ns = self.cutoff_ns = None
        for record, child in original:
            self.original.append(self._bind(record, child, 0))
        require({(b['kind'], b['validator_index']) for b in self.original} ==
                {(k, i) for k in ('node', 'engine') for i in range(4)}, 'W07_ORIGINAL_ROLES')
        require(len({b['index'] for b in self.original}) == 8 and
                len({(b['pid'], b['start_ticks']) for b in self.original}) == 8, 'W07_DUPLICATE_GENERATION')
        require(all(self._row(b)['terminal'] == 'LIVE' and b['child'].returncode is None
                    for b in self.original), 'W07_ORIGINAL_LIVE_REQUIRED')
        accounting.w07 = self

    def _bind(self, record, child, generation):
        require(type(record) is dict and record.get('kind') in ('node', 'engine')
                and record.get('operator') in ('v000', 'v001', 'v002', 'v003'), 'W07_RECORD_ROLE')
        index = getattr(child, 'cec_accounting_index', None)
        require(type(index) is int and index in self.accounting.handles and
                self.accounting.handles[index] is child, 'W07_RETAINED_HANDLE')
        row = self.accounting.rows[index]
        validator = int(record['operator'][1:])
        require(type(record.get('pid')) is int and record['pid'] == child.pid == row['pid']
                and type(row['start_ticks']) is int and row['start_ticks'] > 0
                and str(row['start_ticks']) == str(record.get('start_ticks'))
                and (row['role'], row['validator_index']) == (record['kind'], validator),
                'W07_GENERATION_IDENTITY')
        immutable = {k: v for k, v in record.items()
                     if k not in ('terminal', 'exit_code', 'native_signing_state_after_stop')}
        return {'record': record, 'child': child, 'index': index, 'pid': child.pid,
                'start_ticks': row['start_ticks'], 'kind': record['kind'],
                'validator_index': validator, 'generation': generation,
                'immutable': copy.deepcopy(immutable)}

    def _row(self, binding):
        row = self.accounting.rows[binding['index']]
        require(self.accounting.handles[binding['index']] is binding['child'] and
                (row['pid'], row['start_ticks'], row['role'], row['validator_index']) ==
                (binding['pid'], binding['start_ticks'], binding['kind'], binding['validator_index']),
                'W07_GENERATION_IDENTITY')
        record = binding['record']
        require({k: v for k, v in record.items()
                 if k not in ('terminal', 'exit_code', 'native_signing_state_after_stop')} == binding['immutable'],
                'W07_ORIGINAL_RECORD_CHANGED')
        return row

    def _terminal(self, binding):
        row = self._row(binding)
        require(row['terminal'] == 'WAIT4_REAPED' and row['exit_code'] == 0
                and binding['child'].returncode == 0 and type(row['rusage']) is dict
                and set(row['rusage']) == set(USAGE_NAMES)
                and all(type(row[k]) is int for k in ('terminal_observed_ns', 'wait_finished_ns'))
                and row['launch_started_ns'] <= row['launch_observed_ns'] <=
                    row['terminal_observed_ns'] <= row['wait_finished_ns']
                and row['io_at_exit_unavailable_reason'] != 'NOT_OBSERVED'
                and binding['record'].get('terminal') == 'EXIT_OBSERVED'
                and binding['record'].get('exit_code') == 0, 'W07_WAIT4_TERMINAL_REQUIRED')
        saved = self.stopped.get(binding['kind'])
        require(saved is None or saved == row, 'W07_STOPPED_ACCOUNTING_CHANGED')
        return row

    def accept_event(self, event, expected_sha256):
        require(not self.failed, 'W07_ACCOUNTING_POISONED')
        try:
            self._accept_event(event, expected_sha256)
        except BaseException:
            self.failed = True
            self.accounting.issue('ACCOUNTING_W07_GENERATION_CENSUS_INCOMPLETE')
            raise

    def _accept_event(self, event, expected_sha256):
        sequence = len(self.events)
        require(type(event) is dict and sequence < len(self.EVENTS)
                and type(event.get('sequence')) is int and event['sequence'] == sequence
                and event.get('event') == self.EVENTS[sequence]
                and event.get('run_id') == self.run_id and event.get('mode') == self.mode,
                'W07_FAULT_EVENT_IDENTITY')
        path = self.event_directory / f'w07-fault-event-{sequence:02d}.json'
        require(regular(path, private=True).st_size <= 65536, 'W07_FAULT_EVENT_BOUND')
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, 'rb') as stream:
            observed = os.fstat(stream.fileno())
            require(stat.S_ISREG(observed.st_mode) and observed.st_uid == os.getuid()
                    and observed.st_mode & 0o077 == 0, 'W07_FAULT_EVENT_FILE')
            raw = stream.read(65537)
        require(len(raw) <= 65536 and hashlib.sha256(raw).hexdigest() == identity(expected_sha256)
                and json.loads(raw, object_pairs_hook=pairs) == event, 'W07_FAULT_EVENT_AUTHENTICATION')
        require(type(event.get('at_ns')) is int and 0 <= event['at_ns'] <= time.monotonic_ns()
                and (not self.events or event['at_ns'] >= self.events[-1]['event']['at_ns']),
                'W07_FAULT_EVENT_CLOCK')
        if sequence == 0:
            require(event.get('victim_operator') == 'v003' and
                    event.get('affected_processes') == ['engine', 'node'], 'W07_VICTIM_SCOPE')
        elif sequence in (1, 2):
            kind = 'engine' if sequence == 1 else 'node'
            require(event.get('label') == 'v003-' + kind and type(event.get('exit_code')) is int
                    and event['exit_code'] == 0, 'W07_STOP_ORDER')
            binding = next(b for b in self.original if b['kind'] == kind and b['validator_index'] == 3)
            row = self._terminal(binding)
            require(self.events[0]['event']['at_ns'] <= row['terminal_observed_ns'] <=
                    row['wait_finished_ns'] <= event['at_ns'], 'W07_STOP_EVENT_JOIN')
            self.stopped[kind] = copy.deepcopy(row)
        elif sequence == 3:
            require(type(event.get('start_ns')) is int and type(event.get('cutoff_ns')) is int
                    and self.events[-1]['event']['at_ns'] <= event['start_ns'] <= event['at_ns']
                    and event['cutoff_ns'] == event['start_ns'] + 150_000_000_000,
                    'W07_MEASUREMENT_WINDOW')
            self.start_ns, self.cutoff_ns = event['start_ns'], event['cutoff_ns']
        elif sequence == 4:
            require(event.get('cutoff_ns') == self.cutoff_ns and event['at_ns'] >= self.cutoff_ns,
                    'W07_MEASUREMENT_CLOSURE')
            for key in ('census', 'terminal_resources'):
                reference = event.get(key)
                require(type(reference) is dict and set(reference) == {'path', 'sha256'}
                        and type(reference['path']) is str and reference['path'], 'W07_CLOSURE_REFERENCE')
                identity(reference['sha256'])
            require(event['census']['path'] != event['terminal_resources']['path'], 'W07_CLOSURE_REFERENCE')
        elif sequence >= 5:
            require(event.get('excluded_from_measurement') is True, 'W07_RESTART_MEASURED')
            if sequence in (6, 7):
                number = sequence - 6
                kind = ('node', 'engine')[number]
                require(len(self.restarts) == number + 1 and event.get('label') == 'v003-' + kind,
                        'W07_RESTART_EVENT_JOIN')
                row = self._row(self.restarts[number])
                require(row['launch_observed_ns'] <= event['at_ns'], 'W07_RESTART_EVENT_CLOCK')
            elif sequence == 8:
                require(len(self.restarts) == 2, 'W07_RESTART_CENSUS')
        self.events.append({'event': copy.deepcopy(event), 'sha256': expected_sha256})

    def bind_restart(self, record, child):
        require(not self.failed, 'W07_ACCOUNTING_POISONED')
        try:
            number = len(self.restarts)
            require(number < 2 and len(self.events) == 6 + number, 'W07_RESTART_AFTER_CLOSURE')
            binding = self._bind(record, child, 1)
            require(binding['validator_index'] == 3 and binding['kind'] == ('node', 'engine')[number],
                    'W07_RESTART_ROLE_ORDER')
            require(binding['index'] not in {b['index'] for b in self.original + self.restarts}
                    and (binding['pid'], binding['start_ticks']) not in
                        {(b['pid'], b['start_ticks']) for b in self.original + self.restarts},
                    'W07_DUPLICATE_GENERATION')
            row = self._row(binding)
            require(row['terminal'] == 'LIVE' and child.returncode is None
                    and self.events[5]['event']['at_ns'] <= row['launch_started_ns'],
                    'W07_RESTART_LAUNCH_JOIN')
            self.restarts.append(binding)
        except BaseException:
            self.failed = True
            self.accounting.issue('ACCOUNTING_W07_GENERATION_CENSUS_INCOMPLETE')
            raise

    def measurement_census(self, records, check_process):
        try:
            return self._measurement_census(records, check_process)
        except BaseException:
            self.failed = True
            self.accounting.issue('ACCOUNTING_W07_GENERATION_CENSUS_INCOMPLETE')
            raise

    def _measurement_census(self, records, check_process):
        require(not self.failed and len(self.events) in (4, 5) and not self.restarts,
                'W07_MEASUREMENT_STATE')
        require(type(records) is list and len(records) == 8 and
                all(a is b['record'] for a, b in zip(records, self.original)), 'W07_RETAINED_RECORD_CENSUS')
        self._native_role_census()
        live, terminal = [], []
        for binding in self.original:
            row = self._row(binding)
            if binding['validator_index'] == 3:
                row = self._terminal(binding)
                require(not check_process(binding['record']), 'W07_TERMINAL_STILL_LIVE')
                terminal.append({'operator_id': 'v003', 'kind': binding['kind'], 'generation': 0,
                    'pid': binding['pid'], 'start_ticks': binding['start_ticks'], 'sample': None,
                    'unavailable_reason': 'INTENTIONALLY_TERMINAL_WAIT4_REAPED',
                    'lifecycle': copy.deepcopy(row)})
            else:
                require(row['terminal'] == 'LIVE' and binding['child'].returncode is None
                        and check_process(binding['record']), 'W07_UNEXPECTED_SURVIVOR_EXIT')
                live.append(binding['record'])
        return {'live_records': live, 'terminal_records': terminal}

    def _native_role_census(self):
        expected = {b['index'] for b in self.original + self.restarts}
        actual = {row['index'] for row in self.accounting.rows if row['role'] in ('node', 'engine')}
        require(actual == expected, 'W07_UNEXPECTED_GENERATION')
        for binding in self.original + self.restarts:
            self._row(binding)
        for binding in self.original:
            if binding['kind'] in self.stopped and binding['validator_index'] == 3:
                self._terminal(binding)

    def require_primary_roles(self):
        require(not self.failed and len(self.events) == 9 and len(self.restarts) == 2,
                'W07_GENERATION_CENSUS_INCOMPLETE')
        self._native_role_census()
        require(sum(row['role'] == 'driver' and row['validator_index'] is None
                    for row in self.accounting.rows) == 1, 'W07_DRIVER_CENSUS')

    def closeout_identities(self, rows, retained):
        self.require_primary_roles()
        expected = {(b['pid'], b['start_ticks'], b['kind']) for b in self.original + self.restarts}
        for records in (rows, retained):
            require(type(records) is list and len(records) == 10 and
                    {(r['pid'], int(r['start_ticks']), r['kind']) for r in records} == expected,
                    'W07_CLOSEOUT_GENERATION_CENSUS')
        for binding in self.original + self.restarts:
            row = self._row(binding)
            require(row['terminal'] == 'WAIT4_REAPED' and row['rusage'] is not None
                    and binding['child'].returncode == row['exit_code'], 'W07_CLOSEOUT_WAIT4_REQUIRED')


W07_TERMINAL = 'INTENTIONALLY_TERMINAL_WAIT4_REAPED'
W07_RESOURCE_SCHEMA = 'cec-w07-resource-observations-v1'
W07_STORAGE_SCHEMA = 'cec-w07-storage-observations-v1'
W07_NATIVE_STORAGE_SCHEMA = 'cec-w07-native-storage-observations-v1'


def w07_uint(value, code='W07_INTEGER', minimum=0):
    require(type(value) is int and minimum <= value < 2**64, code)
    return value


def validate_w07_clock(bridge):
    require(type(bridge) is dict and set(bridge) == {'clock_name', 'boot_id', 'time_namespace_inode',
            'rust_relative_marker_ns', 'monotonic_before_ns', 'monotonic_after_ns', 'bracket_width_ns'}
            and bridge['clock_name'] == 'CLOCK_MONOTONIC'
            and type(bridge['boot_id']) is str and bridge['boot_id']
            and type(bridge['time_namespace_inode']) is int and bridge['time_namespace_inode'] > 0,
            'W07_CLOCK_IDENTITY')
    for key in ('rust_relative_marker_ns', 'monotonic_before_ns', 'monotonic_after_ns', 'bracket_width_ns'):
        w07_uint(bridge[key], 'W07_CLOCK_RANGE')
    require(bridge['rust_relative_marker_ns'] <= bridge['monotonic_before_ns'] <= bridge['monotonic_after_ns']
            and bridge['bracket_width_ns'] == bridge['monotonic_after_ns'] - bridge['monotonic_before_ns']
            and bridge['bracket_width_ns'] < 1_000_000, 'W07_CLOCK_BRACKET')
    return bridge


def validate_w07_ready(directory, plan, run_id, manifest_hash, mode, provenance):
    """Validate held metadata through the same strict setup/reference consumer.

    This does not replace the coordinator's live descendant/peer authentication
    or native signed-head verifier. Call it before arming the retained outage.
    """
    schedule = validate_concurrent_plan(plan)
    require('w07_barrier' in plan, 'W07_PLAN_REQUIRED')
    inputs = validate_v3_inputs(directory, plan, schedule, run_id, manifest_hash, mode, provenance)
    path = directory / 'driver/warmup-terminal.json'
    ready = read_json(path, 65536, True)
    fields = {'schema', 'state', 'run_id', 'run_manifest_sha256', 'concurrent_plan_sha256', 'kind', 'mode',
        'driver', 'clock_bridge', 'setup_trace_sha256', 'setup_trace_bytes', 'warmup_outcome',
        'prepared_count', 'measured_admissions', 'initial_signed_history', 'source_sha256',
        'held_at_relative_ns', 'hold_deadline_relative_ns', 'offered_interval_ns', 'drain_ns', 'cutoff_offset_ns'}
    require(type(ready) is dict and set(ready) == fields
            and ready['schema'] == 'cec-w07-driver-ready-v1' and ready['state'] == 'HELD'
            and ready['run_id'] == run_id and ready['run_manifest_sha256'] == manifest_hash
            and ready['mode'] == mode and mode in ('cec', 'bft-control') and ready['kind'] == plan['kind']
            and ready['concurrent_plan_sha256'] == sha(directory / 'private/concurrent-plan.json')
            and read_json(directory / 'private/concurrent-plan.json', private=True) == plan
            and ready['setup_trace_sha256'] == inputs['setup_sha256']
            and ready['setup_trace_bytes'] == regular(directory / 'driver/setup/trace.json', True).st_size
            and ready['warmup_outcome'] == 'PASS'
            and type(ready['measured_admissions']) is int and ready['measured_admissions'] == 0
            and type(ready['prepared_count']) is int and ready['prepared_count'] ==
                (schedule['measured_actions'] if plan['kind'] == 'consensus_only' else 0), 'W07_READY_IDENTITY')
    require(type(ready['source_sha256']) is dict and set(ready['source_sha256']) ==
            {'entry', 'module', 'records', 'workers', 'barrier'}
            and all(ready['source_sha256'][key] == identity(provenance.get('concurrent_' + key + '_sha256'))
                    for key in ready['source_sha256']), 'W07_READY_SOURCES')
    driver = ready['driver']
    require(type(driver) is dict and set(driver) == {'pid', 'uid', 'start_ticks', 'executable_sha256',
            'pid_namespace_inode', 'time_namespace_inode'}
            and driver['executable_sha256'] == identity(provenance.get('executing_binary_sha256')),
            'W07_READY_DRIVER')
    for key in ('pid', 'uid', 'start_ticks', 'pid_namespace_inode', 'time_namespace_inode'):
        w07_uint(driver[key], 'W07_READY_DRIVER', 0 if key == 'uid' else 1)
    bridge = validate_w07_clock(ready['clock_bridge'])
    require(driver['time_namespace_inode'] == bridge['time_namespace_inode'], 'W07_READY_DRIVER')
    for key in ('held_at_relative_ns', 'hold_deadline_relative_ns', 'offered_interval_ns', 'drain_ns', 'cutoff_offset_ns'):
        w07_uint(ready[key], 'W07_READY_CLOCK')
    require(bridge['rust_relative_marker_ns'] <= ready['held_at_relative_ns'] < ready['hold_deadline_relative_ns']
            and ready['hold_deadline_relative_ns'] - ready['held_at_relative_ns'] <=
                plan['w07_barrier']['hold_timeout_seconds'] * 10**9
            and (ready['offered_interval_ns'], ready['drain_ns'], ready['cutoff_offset_ns']) ==
                (30_000_000_000, 120_000_000_000, 150_000_000_000), 'W07_READY_CLOCK')
    initial = ready['initial_signed_history']
    require(type(initial) is dict and set(initial) == {'height', 'verified_ns', 'state_hash_hex', 'native_tip_hex'},
            'W07_READY_HISTORY')
    w07_uint(initial['height'], 'W07_READY_HISTORY', 1)
    w07_uint(initial['verified_ns'], 'W07_READY_HISTORY')
    identity(initial['state_hash_hex']); identity(initial['native_tip_hex'])
    require(initial['verified_ns'] <= bridge['rust_relative_marker_ns']
            and inputs['setup']['actions'][0]['finished_ns'] <= initial['verified_ns'], 'W07_READY_HISTORY')
    prepared = [row for row in inputs['setup']['setup_commands'] if row.get('kind') == 'genuine_pregeneration']
    require(len(prepared) == ready['prepared_count'] and all(row.get('action') == index
            for index, row in enumerate(prepared, 1)), 'W07_READY_PREPARATION')
    return ready, sha(path)


def validate_w07_release(release, bridge, ready_sha256):
    fields = {'schema', 'ready_sha256', 'start_monotonic_ns', 'arrival_end_monotonic_ns', 'cutoff_monotonic_ns',
        'received_monotonic_ns', 'received_relative_ns', 'release_lag_ns', 'mapped_start_earliest_ns',
        'mapped_start_latest_ns', 'mapped_arrival_end_earliest_ns', 'mapped_cutoff_earliest_ns', 'clock_bracket_width_ns'}
    require(type(release) is dict and set(release) == fields
            and release['schema'] == 'cec-w07-driver-release-v1'
            and release['ready_sha256'] == identity(ready_sha256), 'W07_RELEASE_BINDING')
    validate_w07_clock(bridge)
    for key in fields - {'schema', 'ready_sha256'}:
        w07_uint(release[key], 'W07_RELEASE_CLOCK')
    start, received = release['start_monotonic_ns'], release['received_monotonic_ns']
    require(start >= bridge['monotonic_after_ns'] and start <= received + 5_000_000_000
            and received >= bridge['monotonic_after_ns'] and start + 150_000_000_000 < 2**64,
            'W07_RELEASE_CLOCK')
    mapping = lambda at, bound: bridge['rust_relative_marker_ns'] + at - bridge[bound]
    expected = {'arrival_end_monotonic_ns': start + 30_000_000_000,
        'cutoff_monotonic_ns': start + 150_000_000_000, 'release_lag_ns': max(0, received - start),
        'mapped_start_earliest_ns': mapping(start, 'monotonic_after_ns'),
        'mapped_start_latest_ns': mapping(start, 'monotonic_before_ns'),
        'mapped_arrival_end_earliest_ns': mapping(start + 30_000_000_000, 'monotonic_after_ns'),
        'mapped_cutoff_earliest_ns': mapping(start + 150_000_000_000, 'monotonic_after_ns'),
        'clock_bracket_width_ns': bridge['bracket_width_ns']}
    require(all(release[key] == value and 0 <= value < 2**64 for key, value in expected.items())
            and mapping(received, 'monotonic_after_ns') <= release['received_relative_ns'], 'W07_RELEASE_MAPPING')
    return copy.deepcopy(release)


def validate_w06_release(directory, plan, trace, summary):
    """Validate the W06 absolute release without granting W07 lifecycle authority."""
    release = read_json(directory / 'driver/w06-release.json', 65536, True)
    fields = {'schema', 'ready_sha256', 'start_monotonic_ns', 'arrival_end_monotonic_ns',
        'cutoff_monotonic_ns', 'received_monotonic_ns', 'received_relative_ns', 'release_lag_ns',
        'mapped_start_earliest_ns', 'mapped_start_latest_ns', 'mapped_arrival_end_earliest_ns',
        'mapped_cutoff_earliest_ns', 'clock_bracket_width_ns'}
    require(type(release) is dict and set(release) == fields
            and release['schema'] == 'cec-w06-driver-release-v1'
            and trace.get('w06_release') == summary.get('w06_release') == release,
            'W06_RELEASE_BINDING')
    bridge = validate_w07_clock(trace['clock_bridge'])
    for key in fields - {'schema', 'ready_sha256'}:
        w07_uint(release[key], 'W06_RELEASE_CLOCK')
    identity(release['ready_sha256'])
    offered = plan['offered_interval_ms'] * 1_000_000
    drain = plan['drain_seconds'] * 1_000_000_000
    start, received = release['start_monotonic_ns'], release['received_monotonic_ns']
    end, cutoff = start + offered, start + offered + drain
    mapping = lambda at, bound: bridge['rust_relative_marker_ns'] + at - bridge[bound]
    expected = {'arrival_end_monotonic_ns': end, 'cutoff_monotonic_ns': cutoff,
        'release_lag_ns': max(0, received - start),
        'mapped_start_earliest_ns': mapping(start, 'monotonic_after_ns'),
        'mapped_start_latest_ns': mapping(start, 'monotonic_before_ns'),
        'mapped_arrival_end_earliest_ns': mapping(end, 'monotonic_after_ns'),
        'mapped_cutoff_earliest_ns': mapping(cutoff, 'monotonic_after_ns'),
        'clock_bracket_width_ns': bridge['bracket_width_ns']}
    require(start >= bridge['monotonic_after_ns'] and start <= received + 5_000_000_000
            and received >= bridge['monotonic_after_ns'] and cutoff < 2**64
            and all(release[key] == value and 0 <= value < 2**64 for key, value in expected.items())
            and mapping(received, 'monotonic_after_ns') <= release['received_relative_ns']
            and (trace['arrival_start_ns'], trace['arrival_window_end_ns'], trace['global_drain_deadline_ns']) ==
                (release['mapped_start_latest_ns'], release['mapped_arrival_end_earliest_ns'],
                 release['mapped_cutoff_earliest_ns']), 'W06_RELEASE_MAPPING')
    return {'release_sha256': sha(directory / 'driver/w06-release.json'), 'release': copy.deepcopy(release)}


class W07VerifiedEvidence:
    """Only validate_w07_generations constructs an accepted offline context."""
    def __init__(self, value, lifecycle, event_directory, seal):
        require(seal is _W07_EVIDENCE_SEAL, 'W07_OFFLINE_CONTEXT')
        self.value, self.lifecycle = copy.deepcopy(value), copy.deepcopy(lifecycle)
        self.event_directory = Path(event_directory)
        self.run_id, self.mode = value['run_id'], value['mode']
        self.start_ns, self.cutoff_ns = value['measurement_start_ns'], value['measurement_cutoff_ns']
        self.events = copy.deepcopy(value['events'])


_W07_EVIDENCE_SEAL = object()


def w07_generation_projection(cap):
    require(type(cap) is W07ExpectedGenerations, 'W07_ACCOUNTING_CAPABILITY')
    cap.require_primary_roles()
    for binding in cap.original + cap.restarts:
        row = cap._row(binding)
        require(row['terminal'] == 'WAIT4_REAPED' and row['rusage'] is not None, 'W07_CLOSEOUT_WAIT4_REQUIRED')
    return {'schema': 'cec-w07-generations-v1', 'run_id': cap.run_id, 'mode': cap.mode,
        'measurement_start_ns': cap.start_ns, 'measurement_cutoff_ns': cap.cutoff_ns,
        'events': copy.deepcopy(cap.events), 'generations': [
            {'generation': b['generation'], 'kind': b['kind'], 'validator_index': b['validator_index'],
             'lifecycle_index': b['index'], 'pid': b['pid'], 'start_ticks': b['start_ticks']}
            for b in cap.original + cap.restarts]}


def validate_w07_generations(value, *, run_id, mode, lifecycle, retained, event_directory):
    require(type(value) is dict and set(value) == {'schema', 'run_id', 'mode', 'measurement_start_ns',
            'measurement_cutoff_ns', 'events', 'generations'} and value['schema'] == 'cec-w07-generations-v1'
            and value['run_id'] == run_id and value['mode'] == mode and mode in ('cec', 'bft-control'),
            'W07_OFFLINE_IDENTITY')
    accounting_closeout_identities(lifecycle, 'PASS')
    require(lifecycle['reason_codes'] == [] and lifecycle['adopted_children'] == []
            and lifecycle['remaining_direct_children'] == [], 'W07_OFFLINE_WAIT_CENSUS')
    rows = lifecycle['direct_children']
    require(type(value['generations']) is list and len(value['generations']) == 10
            and type(retained) is list and len(retained) == 10, 'W07_OFFLINE_GENERATIONS')
    indices, identities, roles = set(), set(), []
    for position, entry in enumerate(value['generations']):
        require(type(entry) is dict and set(entry) == {'generation', 'kind', 'validator_index',
                'lifecycle_index', 'pid', 'start_ticks'}, 'W07_OFFLINE_GENERATION')
        for key in ('generation', 'validator_index', 'lifecycle_index', 'pid', 'start_ticks'):
            w07_uint(entry[key], 'W07_OFFLINE_GENERATION', 1 if key in ('pid', 'start_ticks') else 0)
        index = entry['lifecycle_index']
        require(index < len(rows) and index not in indices, 'W07_OFFLINE_GENERATION')
        row = rows[index]
        require(row['index'] == index and (row['pid'], row['start_ticks'], row['role'], row['validator_index']) ==
                (entry['pid'], entry['start_ticks'], entry['kind'], entry['validator_index'])
                and row['terminal'] == 'WAIT4_REAPED' and type(row['exit_code']) is int
                and type(row['rusage']) is dict and set(row['rusage']) == set(USAGE_NAMES)
                and all(type(v) is int and v >= 0 for v in row['rusage'].values())
                and row['io_at_exit_unavailable_reason'] != 'NOT_OBSERVED', 'W07_OFFLINE_WAIT_JOIN')
        for key in ('launch_started_ns', 'launch_observed_ns', 'terminal_observed_ns', 'wait_finished_ns'):
            w07_uint(row[key], 'W07_OFFLINE_WAIT_JOIN')
        require(row['launch_started_ns'] <= row['launch_observed_ns'] <= row['terminal_observed_ns'] <= row['wait_finished_ns'],
                'W07_OFFLINE_WAIT_JOIN')
        require(entry['generation'] == (0 if position < 8 else 1), 'W07_OFFLINE_GENERATION')
        if position >= 8:
            require((entry['kind'], entry['validator_index']) == (('node', 'engine')[position - 8], 3),
                    'W07_OFFLINE_GENERATION')
        roles.append((entry['kind'], entry['validator_index']))
        indices.add(index); identities.add((entry['pid'], entry['start_ticks'], entry['kind']))
    require(set(roles[:8]) == {(k, i) for k in ('node', 'engine') for i in range(4)}
            and len(identities) == 10 and indices == {r['index'] for r in rows if r['role'] in ('node', 'engine')}
            and len([r for r in rows if r['role'] == 'driver' and r['validator_index'] is None]) == 1,
            'W07_OFFLINE_GENERATIONS')
    require({(r['pid'], int(r['start_ticks']), r['kind']) for r in retained} == identities
            and all(r['terminal'] in ('OWNED_CHILD_REAPED', 'OWNED_CHILD_REAPED_AFTER_FAILURE')
                and type(r['exit_code']) is int for r in retained), 'W07_OFFLINE_RETAINED_JOIN')
    for entry in value['generations']:
        matches = [r for r in retained if r['pid'] == entry['pid'] and int(r['start_ticks']) == entry['start_ticks']]
        require(len(matches) == 1 and matches[0]['exit_code'] == rows[entry['lifecycle_index']]['exit_code'],
                'W07_OFFLINE_RETAINED_JOIN')
    events = value['events']
    require(type(events) is list and len(events) == 9, 'W07_OFFLINE_EVENTS')
    previous = 0
    for sequence, wrapped in enumerate(events):
        require(type(wrapped) is dict and set(wrapped) == {'event', 'sha256'}, 'W07_OFFLINE_EVENT')
        event = wrapped['event']
        require(type(event) is dict and event.get('sequence') == sequence and type(event.get('sequence')) is int
                and event.get('event') == W07ExpectedGenerations.EVENTS[sequence]
                and event.get('run_id') == run_id and event.get('mode') == mode, 'W07_OFFLINE_EVENT')
        at = w07_uint(event.get('at_ns'), 'W07_OFFLINE_EVENT')
        require(at >= previous, 'W07_OFFLINE_EVENT_CLOCK'); previous = at
        path = Path(event_directory) / f'w07-fault-event-{sequence:02d}.json'
        require(read_json(path, 65536, True) == event and sha(path) == identity(wrapped['sha256']),
                'W07_OFFLINE_EVENT_HASH')
    first = events[0]['event']
    require(first.get('victim_operator') == 'v003' and first.get('affected_processes') == ['engine', 'node'],
            'W07_OFFLINE_VICTIM')
    for sequence, kind in ((1, 'engine'), (2, 'node')):
        event = events[sequence]['event']
        entry = next(e for e in value['generations'][:8] if (e['kind'], e['validator_index']) == (kind, 3))
        row = rows[entry['lifecycle_index']]
        require(event.get('label') == 'v003-' + kind and type(event.get('exit_code')) is int
                and event['exit_code'] == row['exit_code'] == 0
                and first['at_ns'] <= row['terminal_observed_ns'] <= row['wait_finished_ns'] <= event['at_ns'],
                'W07_OFFLINE_STOP_JOIN')
    start, cutoff = value['measurement_start_ns'], value['measurement_cutoff_ns']
    w07_uint(start, 'W07_OFFLINE_WINDOW'); w07_uint(cutoff, 'W07_OFFLINE_WINDOW')
    ready, closed = events[3]['event'], events[4]['event']
    require(ready.get('start_ns') == start and ready.get('cutoff_ns') == cutoff == start + 150_000_000_000
            and events[2]['event']['at_ns'] <= start <= ready['at_ns']
            and closed.get('cutoff_ns') == cutoff <= closed['at_ns'], 'W07_OFFLINE_WINDOW')
    for key in ('census', 'terminal_resources'):
        reference = closed.get(key)
        require(type(reference) is dict and set(reference) == {'path', 'sha256'}, 'W07_CLOSURE_REFERENCE')
        path = canonical(Path(event_directory) / reference['path'], Path(event_directory), True)
        require(sha(path) == identity(reference['sha256']), 'W07_CLOSURE_REFERENCE')
    require(closed['census']['path'] != closed['terminal_resources']['path'], 'W07_CLOSURE_REFERENCE')
    for entry in value['generations'][:8]:
        row = rows[entry['lifecycle_index']]
        require(row['launch_observed_ns'] <= first['at_ns']
                and (entry['validator_index'] == 3 or row['terminal_observed_ns'] >= closed['at_ns']),
                'W07_OFFLINE_SURVIVOR_LIFETIME')
    for sequence in (5, 6, 7, 8):
        require(events[sequence]['event'].get('excluded_from_measurement') is True, 'W07_RESTART_MEASURED')
    for position, kind in ((8, 'node'), (9, 'engine')):
        event = events[position - 2]['event']
        row = rows[value['generations'][position]['lifecycle_index']]
        require(event.get('label') == 'v003-' + kind and events[5]['event']['at_ns'] <= row['launch_started_ns']
                <= row['launch_observed_ns'] <= event['at_ns'], 'W07_OFFLINE_RESTART_JOIN')
    return W07VerifiedEvidence(value, lifecycle, event_directory, _W07_EVIDENCE_SEAL)


def w07_context(value, run_id=None, mode=None):
    require(type(value) in (W07ExpectedGenerations, W07VerifiedEvidence), 'W07_CONTEXT_REQUIRED')
    require((run_id is None or value.run_id == run_id) and (mode is None or value.mode == mode), 'W07_CONTEXT_IDENTITY')
    if type(value) is W07ExpectedGenerations:
        require(not value.failed and 4 <= len(value.events) <= 9, 'W07_MEASUREMENT_STATE')
        value._native_role_census()
    return value


def w07_terminal(value, kind):
    w07_context(value)
    if type(value) is W07ExpectedGenerations:
        binding = next(b for b in value.original if (b['kind'], b['validator_index']) == (kind, 3))
        row = value._terminal(binding)
    else:
        entry = next(e for e in value.value['generations'][:8] if (e['kind'], e['validator_index']) == (kind, 3))
        row = value.lifecycle['direct_children'][entry['lifecycle_index']]
    return {'operator_id': 'v003', 'kind': kind, 'generation': 0, 'pid': row['pid'], 'start_ticks': row['start_ticks'],
            'sample': None, 'unavailable_reason': W07_TERMINAL, 'lifecycle': copy.deepcopy(row)}


def validate_w07_terminal(row, value, kind, at_ns):
    require(kind in ('node', 'engine'), 'W07_TERMINAL_KIND')
    w07_uint(at_ns, 'W07_TERMINAL_CLOCK')
    require(type(row) is dict and row == w07_terminal(value, kind)
            and row['lifecycle']['wait_finished_ns'] <= value.start_ns <= at_ns, 'W07_TERMINAL_JOIN')
    return copy.deepcopy(row)


def validate_w07_dispatch(directory, plan, ready, release, trace, w07):
    """Join the coordinator's retained-child ancestry and actual release record."""
    value = read_json(directory / 'w07-dispatch.json', 65536, True)
    fields = {'schema', 'run_id', 'mode', 'ready_sha256', 'plan_sha256', 'driver',
              'retained_parent', 'supervisor', 'ancestry', 'command', 'sent_monotonic_ns', 'finished_monotonic_ns'}
    require(type(value) is dict and set(value) == fields and value['schema'] == 'cec-w07-dispatch-v1'
            and value['run_id'] == w07.run_id and value['mode'] == w07.mode
            and value['ready_sha256'] == release['ready_sha256']
            and value['plan_sha256'] == ready['concurrent_plan_sha256']
            and value['driver'] == ready['driver'], 'W07_DISPATCH_IDENTITY')
    barrier = plan['w07_barrier']
    require(value['supervisor'] == {'pid': barrier['supervisor_pid'],
            'start_ticks': barrier['supervisor_start_ticks'],
            'executable_sha256': barrier['supervisor_executable_sha256']}
            and value['command'] == {'schema': 'cec-w07-driver-barrier-v1', 'command': 'release',
                'ready_sha256': release['ready_sha256'], 'start_monotonic_ns': w07.start_ns},
            'W07_DISPATCH_COMMAND')
    parent = value['retained_parent']
    require(type(parent) is dict and set(parent) == {'pid', 'start_ticks', 'lifecycle_index'}, 'W07_DISPATCH_PARENT')
    for key in ('pid', 'start_ticks'):
        w07_uint(parent[key], 'W07_DISPATCH_PARENT', 1)
        w07_uint(value['supervisor'][key], 'W07_DISPATCH_COMMAND', 1)
    rows = w07.accounting.rows if type(w07) is W07ExpectedGenerations else w07.lifecycle['direct_children']
    index = w07_uint(parent['lifecycle_index'], 'W07_DISPATCH_PARENT')
    require(index < len(rows), 'W07_DISPATCH_PARENT')
    row = rows[index]
    require(row['role'] == 'driver' and row['validator_index'] is None and row['index'] == index
            and row['pid'] == parent['pid'] and row['start_ticks'] == parent['start_ticks'], 'W07_DISPATCH_PARENT')
    ancestry = value['ancestry']
    require(type(ancestry) is list and 1 <= len(ancestry) <= 64, 'W07_DISPATCH_ANCESTRY')
    for item in ancestry:
        require(type(item) is dict and set(item) == {'pid', 'start_ticks', 'parent_pid'}, 'W07_DISPATCH_ANCESTRY')
        for key in item:
            w07_uint(item[key], 'W07_DISPATCH_ANCESTRY', 1)
    require(len({item['pid'] for item in ancestry}) == len(ancestry)
            and (ancestry[0]['pid'], ancestry[0]['start_ticks']) == (ready['driver']['pid'], ready['driver']['start_ticks'])
            and (ancestry[-1]['pid'], ancestry[-1]['start_ticks']) == (parent['pid'], parent['start_ticks'])
            and all(a['parent_pid'] == b['pid'] for a, b in zip(ancestry, ancestry[1:])), 'W07_DISPATCH_ANCESTRY')
    sent = w07_uint(value['sent_monotonic_ns'], 'W07_DISPATCH_CLOCK')
    finished = w07_uint(value['finished_monotonic_ns'], 'W07_DISPATCH_CLOCK')
    bridge = ready['clock_bridge']
    require(w07.events[3]['event']['at_ns'] <= sent <= finished
            and sent <= release['received_monotonic_ns']
            and row['launch_observed_ns'] <= sent
            and bridge['rust_relative_marker_ns'] + finished - bridge['monotonic_after_ns'] <= trace['finished_ns'],
            'W07_DISPATCH_CLOCK')
    return sha(directory / 'w07-dispatch.json')


def validate_w07_closure(directory, validation, w07):
    """Recompute the saved pre-restart validation without a circular digest."""
    require(type(w07) is W07VerifiedEvidence, 'W07_OFFLINE_CONTEXT')
    closed = w07.events[4]['event']
    path = canonical(Path(w07.event_directory) / closed['census']['path'], Path(w07.event_directory), True)
    value = read_json(path, MAX_RESOURCE_JSON, True)
    require(sha(path) == closed['census']['sha256']
            and type(value) is dict and set(value) == {'schema', 'run_id', 'mode', 'measurement_cutoff_ns',
            'trace_sha256', 'summary_sha256', 'resources_sha256', 'validation'}
            and value['schema'] == 'cec-w07-measured-census-v1' and value['run_id'] == w07.run_id
            and value['mode'] == w07.mode and value['measurement_cutoff_ns'] == w07.cutoff_ns
            and value['trace_sha256'] == validation['trace_sha256']
            and value['summary_sha256'] == validation['summary_sha256']
            and value['resources_sha256'] == validation['v3']['resources_sha256'] == closed['terminal_resources']['sha256']
            and value['validation'] == validation, 'W07_CLOSURE_VALIDATION')
    trace = read_json(directory / 'driver/trace.json', private=True)
    bridge = trace['clock_bridge']
    require(bridge['monotonic_before_ns'] + trace['finished_ns'] - bridge['rust_relative_marker_ns']
            <= closed['at_ns'], 'W07_CLOSURE_CLOCK')
    return value


def validate_w07_trace_join(directory, plan, trace, summary, provenance, w07):
    w07_context(w07, trace['run_id'], trace['mode'])
    ready, ready_hash = validate_w07_ready(directory, plan, trace['run_id'], trace['run_manifest_sha256'],
                                          trace['mode'], provenance)
    require(trace['clock_bridge'] == ready['clock_bridge'], 'W07_READY_TRACE_CLOCK')
    require(trace['bounds'].get('initial_shared_history') == ready['initial_signed_history'], 'W07_READY_TRACE_HISTORY')
    release = validate_w07_release(read_json(directory / 'driver/w07-release.json', 65536, True),
                                   ready['clock_bridge'], ready_hash)
    require(trace.get('w07_release') == summary.get('w07_release') == release
            and release['start_monotonic_ns'] == w07.start_ns
            and release['cutoff_monotonic_ns'] == w07.cutoff_ns
            and release['received_relative_ns'] < ready['hold_deadline_relative_ns'], 'W07_RELEASE_EVENT_JOIN')
    warmup = w07.events[0]['event'].get('warmup')
    require(type(warmup) is dict and set(warmup) == {'path', 'sha256'} and warmup['sha256'] == ready_hash
            and sha(canonical(Path(w07.event_directory) / warmup['path'], Path(w07.event_directory), True)) == ready_hash,
            'W07_WARMUP_EVENT_JOIN')
    require((trace['arrival_start_ns'], trace['arrival_window_end_ns'], trace['global_drain_deadline_ns']) ==
            (release['mapped_start_latest_ns'], release['mapped_arrival_end_earliest_ns'], release['mapped_cutoff_earliest_ns'])
            and trace['finished_ns'] >= release['received_relative_ns'], 'W07_TRACE_WINDOW')
    dispatch_hash = validate_w07_dispatch(directory, plan, ready, release, trace, w07)
    return {'ready_sha256': ready_hash, 'release_sha256': sha(directory / 'driver/w07-release.json'),
            'dispatch_sha256': dispatch_hash, 'release': release, 'scope': 'fixed absolute arm interval; conservative clock bracket; restart excluded'}




def w07_sample(sampler, phase, deadline_ns, cap, *, native=False, prior_failed=False):
    """Sample real survivor endpoints; retain the exact stopped fourth member.

    Existing sampler collection/projection methods remain authoritative for
    every observed endpoint. The alternate terminal entry is explicitly typed
    under the W07 schema, so ordinary consumers cannot mistake it for a sample.
    """
    require(type(cap) is W07ExpectedGenerations and len(sampler.value['members']) == 4
            and len(sampler.handles) == 4, 'W07_SAMPLER_CAPABILITY')
    if phase == 'before_driver':
        require(not cap.events and not cap.failed, 'W07_BASELINE_BEFORE_FAULT')
        return (sampler.sample(phase, deadline_ns=deadline_ns, prior_failed=prior_failed) if native
                else sampler.sample(phase, deadline_ns=deadline_ns))
    cap.measurement_census([b['record'] for b in cap.original], sampler.run.check_process)
    kind = 'engine' if native else 'node'
    held, record = sampler.handles[3]
    binding = next(b for b in cap.original if (b['kind'], b['validator_index']) == (kind, 3))
    require(held is binding['child'] and record is binding['record'], 'W07_SAMPLER_TERMINAL_HANDLE')
    members = sampler.value['members']
    require(members[3]['validator_id'] == 'v003', 'W07_SAMPLER_ROSTER')
    sampler.value['members'] = members[:3]
    try:
        result = (sampler.sample(phase, deadline_ns=deadline_ns, prior_failed=prior_failed) if native
                  else sampler.sample(phase, deadline_ns=deadline_ns))
    finally:
        sampler.value['members'] = members
    sample = sampler.value['samples'][-1]
    require(len(sample['endpoints']) == 3, 'W07_SAMPLER_ENDPOINTS')
    terminal = w07_terminal(cap, kind)
    validate_w07_terminal(terminal, cap, kind, sampler.origin + int(sample['started_ns']))
    sample['endpoints'].append({'endpoint': None, 'unavailable_reason': W07_TERMINAL,
                               'terminal_generation': terminal})
    if not native:
        row, failed = result
        require(len(row['nodes']) == 3, 'W07_SAMPLER_ENDPOINTS')
        row['nodes'].append({'operator_id': 'v003', 'health': None, 'metrics': None,
            'health_unavailable_reason': W07_TERMINAL, 'metrics_unavailable_reason': W07_TERMINAL,
            'terminal_generation': copy.deepcopy(terminal)})
        result = row, failed
    cap.measurement_census([b['record'] for b in cap.original], sampler.run.check_process)
    return result


def w07_census_identity(census):
    require(type(census) is dict and set(census) == {'live_records', 'terminal_records'},
            'W07_MEASUREMENT_CENSUS')
    live = tuple(sorted((row['pid'], int(row['start_ticks']), row['kind'], row['operator'])
                        for row in census['live_records']))
    terminal = tuple(sorted((row['pid'], int(row['start_ticks']), row['kind'], row['generation'])
                            for row in census['terminal_records']))
    return live, terminal


def w07_post_driver_drain(w07, w07_hook, records, check_process, *, start_ns, work_deadline_ns,
                          observe, cancelled, now_ns=None, sleep=None):
    """Keep the authenticated W07 measurement lifecycle sampled through its fixed cutoff.

    The driver's final storage/native boundary remains tied to its real exit and
    FINAL_GRACE. This loop samples survivor ownership and service resources until
    the already-armed cutoff, then lets the caller collect network counters.
    """
    now_ns = time.monotonic_ns if now_ns is None else now_ns
    sleep = time.sleep if sleep is None else sleep
    require(type(getattr(w07, 'start_ns', None)) is int and type(w07.cutoff_ns) is int
            and type(start_ns) is int and 0 <= start_ns <= w07.start_ns
            and w07.cutoff_ns == w07.start_ns + 150_000_000_000
            and type(work_deadline_ns) is int and w07.cutoff_ns < work_deadline_ns,
            'W07_DRAIN_DEADLINE')
    require(callable(getattr(w07_hook, 'continuity', None)) and callable(observe)
            and callable(cancelled), 'W07_DRAIN_CAPABILITY')
    while True:
        require(cancelled() is None, 'EXTERNAL_TERMINATION')
        began = now_ns()
        require(start_ns <= began <= work_deadline_ns, 'WHOLE_DRIVER_TIMEOUT')
        w07_hook.continuity()
        census = w07.measurement_census(records, check_process)
        row = observe(census, began)
        require(type(row) is dict and type(row.get('sample_finished_elapsed_ns')) is int,
                'W07_DRAIN_SAMPLE')
        observed = now_ns()
        require(began <= observed
                and began - start_ns <= row['sample_finished_elapsed_ns'] <= observed - start_ns,
                'W07_DRAIN_SAMPLE_CLOCK')
        require(observed <= work_deadline_ns, 'WHOLE_DRIVER_TIMEOUT')
        w07_hook.continuity()
        confirmed = w07.measurement_census(records, check_process)
        require(w07_census_identity(confirmed) == w07_census_identity(census),
                'W07_MEASUREMENT_CENSUS_CHANGED')
        finished = now_ns()
        require(cancelled() is None, 'EXTERNAL_TERMINATION')
        require(finished <= work_deadline_ns, 'WHOLE_DRIVER_TIMEOUT')
        if start_ns + row['sample_finished_elapsed_ns'] >= w07.cutoff_ns:
            return finished
        require(finished < work_deadline_ns, 'WHOLE_DRIVER_TIMEOUT')
        remaining_ns = min(w07.cutoff_ns, work_deadline_ns) - finished
        if remaining_ns > 0:
            sleep(min(1.0, remaining_ns / 1_000_000_000))


def validate_w07_drain_boundary(process_finishes, origin_ns, cutoff_ns):
    require(type(process_finishes) is list and process_finishes
            and all(type(at) is int and 0 <= at < 2**64 for at in process_finishes)
            and type(origin_ns) is int and 0 <= origin_ns < 2**64
            and type(cutoff_ns) is int and 0 <= cutoff_ns < 2**64
            and process_finishes == sorted(process_finishes)
            and origin_ns + process_finishes[-1] >= cutoff_ns,
            'W07_FIXED_DRAIN_CUTOFF')


def validate_w07_resource(resource, bridge, w07):
    w07_context(w07, resource['run_id'])
    require(resource['schema'] == W07_RESOURCE_SCHEMA, 'W07_RESOURCE_SCHEMA')
    require(type(resource.get('network_accounting')) is dict
            and resource['network_accounting'].get('status') == 'COMPLETE', 'W07_MEASURED_NETWORK_INCOMPLETE')
    origin = resource['monotonic_origin_ns']
    originals = ([(b['pid'], b['start_ticks'], b['kind'], b['validator_index']) for b in w07.original]
        if type(w07) is W07ExpectedGenerations else
        [(b['pid'], b['start_ticks'], b['kind'], b['validator_index']) for b in w07.value['generations'][:8]])
    survivors = {(p, t, k, f'v{i:03}') for p, t, k, i in originals if i != 3}
    require(type(resource['process_observations']) is list and resource['process_observations'], 'W07_RESOURCE_SAMPLES')
    process_finishes = []
    for sample in resource['process_observations']:
        require(type(sample) is dict and type(sample.get('nodes')) is list
                and type(sample.get('terminal_generations')) is list and len(sample['terminal_generations']) == 2,
                'W07_RESOURCE_SAMPLE')
        begin = w07_uint(sample.get('elapsed_ns'), 'W07_RESOURCE_CLOCK')
        finish = w07_uint(sample.get('sample_finished_elapsed_ns'), 'W07_RESOURCE_CLOCK')
        require(begin <= finish and origin + finish < 2**64 and origin + begin >= w07.start_ns,
                'W07_RESOURCE_CLOCK')
        process_finishes.append(finish)
        primaries = [r for r in sample['nodes'] if r.get('recorded_primary') is True]
        require(len(primaries) == 6 and {(r['pid'], r['start_ticks'], r['kind'], r['operator_id']) for r in primaries}
                == survivors and all(r.get('operator_id') != 'v003' for r in sample['nodes']), 'W07_RESOURCE_LIVE_CENSUS')
        for kind in ('node', 'engine'):
            rows = [r for r in sample['terminal_generations'] if r.get('kind') == kind]
            require(len(rows) == 1, 'W07_RESOURCE_TERMINAL_CENSUS')
            validate_w07_terminal(rows[0], w07, kind, origin + begin)
    validate_w07_drain_boundary(process_finishes, origin, w07.cutoff_ns)
    for key, schema, kind in (('storage_observations', W07_STORAGE_SCHEMA, 'node'),
                               ('native_storage_observations', W07_NATIVE_STORAGE_SCHEMA, 'engine')):
        value = resource[key]
        require(type(value) is dict and value.get('schema') == schema and value.get('failure_codes') == []
                and type(value.get('members')) is list and len(value['members']) == 4
                and [m['validator_id'] for m in value['members']] == ['v000', 'v001', 'v002', 'v003']
                and type(value.get('samples')) is list and len(value['samples']) >= 2, 'W07_STORAGE_SCHEMA')
        require(int(value['clock']['origin_monotonic_ns']) == origin
                and value['clock']['process']['boot_id'] == bridge['boot_id'], 'W07_STORAGE_CLOCK')
        for index, member in enumerate(value['members']):
            expected = next((p, t) for p, t, k, i in originals if (k, i) == (kind, index))
            require((int(member['expected_process']['pid']), int(member['expected_process']['start_ticks'])) == expected,
                    'W07_STORAGE_GENERATION')
        for position, sample in enumerate(value['samples']):
            require(type(sample) is dict and set(sample) == {'phase', 'started_ns', 'finished_ns', 'endpoints'}
                    and type(sample['endpoints']) is list and len(sample['endpoints']) == 4, 'W07_STORAGE_ENDPOINTS')
            start, finish = int(sample['started_ns']), int(sample['finished_ns'])
            require(0 <= start <= finish < 2**64 and origin + finish < 2**64, 'W07_STORAGE_CLOCK')
            if position == 0:
                require(sample['phase'] == 'before_driver' and origin + finish <= w07.start_ns
                        and all(type(e) is dict and 'terminal_generation' not in e for e in sample['endpoints']),
                        'W07_STORAGE_BASELINE')
            else:
                require(sample['phase'] in ('periodic', 'after_driver') and origin + start >= w07.start_ns,
                        'W07_STORAGE_CLOCK')
                terminal = sample['endpoints'][3]
                require(type(terminal) is dict and set(terminal) == {'endpoint', 'unavailable_reason', 'terminal_generation'}
                        and terminal['endpoint'] is None and terminal['unavailable_reason'] == W07_TERMINAL
                        and all('terminal_generation' not in e for e in sample['endpoints'][:3]), 'W07_STORAGE_TERMINAL')
                validate_w07_terminal(terminal['terminal_generation'], w07, kind, origin + start)
        require(value['samples'][-1]['phase'] == 'after_driver', 'W07_STORAGE_BOUNDARIES')
    require(len(resource['storage_observations']['samples']) == len(resource['node_metric_observations']),
            'W07_METRIC_STORAGE_JOIN')
    for index, row in enumerate(resource['node_metric_observations']):
        require(type(row.get('nodes')) is list and len(row['nodes']) == 4
                and [r['operator_id'] for r in row['nodes']] == ['v000', 'v001', 'v002', 'v003'], 'W07_METRIC_ROSTER')
        sample = resource['storage_observations']['samples'][index]
        require(row['elapsed_ns'] == int(sample['started_ns']) and row['sample_finished_elapsed_ns'] == int(sample['finished_ns']),
                'W07_METRIC_STORAGE_JOIN')
        terminal = row['nodes'][3]
        if index == 0:
            require('terminal_generation' not in terminal, 'W07_STORAGE_BASELINE')
        else:
            require(set(terminal) == {'operator_id', 'health', 'metrics', 'health_unavailable_reason',
                    'metrics_unavailable_reason', 'terminal_generation'} and terminal['health'] is None
                    and terminal['metrics'] is None and terminal['health_unavailable_reason'] == W07_TERMINAL
                    and terminal['metrics_unavailable_reason'] == W07_TERMINAL, 'W07_METRIC_TERMINAL')
            validate_w07_terminal(terminal['terminal_generation'], w07, 'node', origin + row['elapsed_ns'])
    return resource


def canonical(path, root, private=False):
    path, root = Path(path), Path(root).resolve(strict=True)
    require(path.is_absolute() and path == path.resolve(strict=True)
            and path.is_relative_to(root) and path != root, 'CANONICAL_LOCAL_PATH_REQUIRED')
    relative = path.relative_to(root)
    current = root
    for part in relative.parts:
        current /= part
        require(not current.is_symlink(), 'SYMLINK_PATH_REJECTED')
    if private:
        regular(path, True)
    return path


def identity(value):
    require(isinstance(value, str) and re.fullmatch('[0-9a-f]{64}', value), 'SHA256_REQUIRED')
    return value


def load_lifecycle():
    for name, expected in [('scripts/cec-bench-closed-loop.py', LIFECYCLE_SHA),
                           ('scripts/cec-scenarios.py', SCENARIO_SHA)]:
        require(sha(ROOT / name) == expected and not (ROOT / name).is_symlink(), 'REVIEWED_HELPER_CHANGED')
    spec = importlib.util.spec_from_file_location('cec_concurrent_lifecycle', ROOT / 'scripts/cec-bench-closed-loop.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def load_reviewed_run(common, path):
    path = canonical(path, ROOT / '.local')
    helper = canonical(path / 'bin/cec-lab-driver.py', path, True)
    require(sha(helper) == LAB_SHA, 'REVIEWED_LAB_DRIVER_CHANGED')
    # The run manifest's own digest is not a reviewed-code trust root. Check
    # this fixed source before the existing loader can execute the helper.
    lab = common.load_lab(path)
    require(lab.GUARD_CANDIDATE_SHA256 == GUARD_CANDIDATE_SHA
            and lab.GUARD_BINARY_SHA256 == GUARD_BINARY_SHA, 'REVIEWED_SYNC_GUARD_REQUIRED')
    return lab, lab.Run(path)


def load_ownership():
    path = ROOT / OWNERSHIP_SOURCE
    require(not path.is_symlink() and sha(path) == OWNERSHIP_SHA, 'REVIEWED_OWNERSHIP_HELPER_CHANGED')
    spec = importlib.util.spec_from_file_location('cec_concurrent_owned_children', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def load_ram_only():
    path = SOURCE_DIRECTORY / 'cec-ram-only.py'
    raw = reviewed_source(path, RAM_ONLY_SHA)
    spec = importlib.util.spec_from_file_location('cec_concurrent_ram_only', path)
    module = importlib.util.module_from_spec(spec)
    exec(compile(raw, str(path), 'exec'), module.__dict__)
    return module


def load_storage_sampler():
    path = SOURCE_DIRECTORY / 'cec-bench-storage.py'
    raw = reviewed_source(path, STORAGE_SAMPLER_SHA)
    spec = importlib.util.spec_from_file_location('cec_concurrent_storage_sampler', path)
    module = importlib.util.module_from_spec(spec)
    exec(compile(raw, str(path), 'exec'), module.__dict__)
    return module


def process_identity(record):
    # The values stay private. Terminal/guard observations may change; these
    # immutable launch fields may not, and never grant ownership by themselves.
    return tuple(record[key] if key != 'argv' else tuple(record[key]) for key in
        ['operator', 'kind', 'pid', 'start_ticks', 'boot_id', 'executable', 'argv'])


def owned_run(lab, path, ownership):
    """A single operation.lock lease and retained Popen handles for this run.

    The pinned lab still performs startup/preflight/replay. Its nested lock
    calls reuse only the currently held exclusive lease on this same thread.
    No existing process may be adopted; cleanup prechecks the complete owned
    set and service membership before the first signal.
    """
    class ServiceChildren(ownership.OwnedProcesses):
        def spawn(self, operator, kind, **options):
            before = len(self.children)
            try:
                return super().spawn(operator, kind, **options)
            finally:
                accounting = getattr(self.run, 'accounting', None)
                if accounting is not None:
                    for process, record in self.children[before:]:
                        index = next(index for index, item in enumerate(self.run.manifest['validators'])
                                     if item['operator_id'] == record['operator'])
                        accounting.tag(process, kind, index)

        def _emergency(self, process, record):
            # This handle is retained immediately after Popen, before the first
            # /proc identity or process-record write can fail. An unreaped
            # direct child cannot have its PID reused.
            if process.poll() is None:
                self.run.require_service_child(process)
            super()._emergency(process, record)

    class Run(lab.Run):
        def __init__(self, directory):
            super().__init__(directory)
            self.lab, self.owned = lab, None
            self._lease_thread, self._lease_depth = None, 0
            self._service_cgroup, self._identities = None, []
            self._publication_failed = False

        @contextlib.contextmanager
        def lock(self, exclusive=True):
            thread = threading.get_ident()
            require(exclusive, 'OWNERSHIP_EXCLUSIVE_LEASE_REQUIRED')
            if self._lease_thread is not None:
                require(self._lease_thread == thread, 'OWNERSHIP_CROSS_THREAD_LEASE')
                self._lease_depth += 1
                try:
                    yield
                finally:
                    self._lease_depth -= 1
            else:
                with super().lock(exclusive=True):
                    self._lease_thread, self._lease_depth = thread, 1
                    try:
                        yield
                    finally:
                        self._lease_thread, self._lease_depth = None, 0

        def require_lease(self):
            require(self._lease_thread == threading.get_ident() and self._lease_depth > 0,
                    'OWNERSHIP_LEASE_REQUIRED')

        def begin_ownership(self, cgroup):
            self.require_lease()
            require(self.owned is None and not self.processes(), 'NEVER_STARTED_RUN_REQUIRED')
            require(isinstance(cgroup, str) and cgroup.startswith('/') and '..' not in Path(cgroup).parts,
                    'OWNED_SERVICE_CGROUP_REQUIRED')
            require(self.manifest['resources']['engine_workers'] == 1
                    and self.manifest['resources']['node_proof_threads'] == 1, 'OWNED_CHILD_WORKER_BUDGET')
            self._service_cgroup = cgroup
            self.owned = ServiceChildren(self)

        def require_service_child(self, process):
            self.require_lease()
            require(text(Path('/proc') / str(process.pid) / 'cgroup') == '0::' + self._service_cgroup,
                    'OWNED_CHILD_SERVICE_MISMATCH')

        def assert_owned_records(self):
            self.require_lease()
            require(self.owned is not None, 'OWNERSHIP_NOT_INITIALIZED')
            actual = [process_identity(record) for record in self.processes()]
            retained = [process_identity(record) for _, record in self.owned.children]
            require(retained == self._identities and len(set(retained)) == len(retained), 'OWNED_IDENTITIES_CHANGED')
            # A first persistent write may fail. Only that recorded error allows
            # a missing suffix of our retained children; never any foreign row.
            require(actual == retained or self._publication_failed
                    and actual == retained[:len(actual)], 'FOREIGN_OR_CHANGED_PROCESS_RECORDS')
            for process, record in self.owned.children:
                require(process.pid == record['pid'], 'OWNED_HANDLE_IDENTITY_CHANGED')
                if process.poll() is None:
                    require(self.check_process(record), 'OWNED_LIVE_IDENTITY_MISMATCH')
                    self.require_service_child(process)

        def spawn(self, operator, kind, processes):
            self.assert_owned_records()
            self.require_reference_signing()
            try:
                _, record = self.owned.spawn(operator, kind)
                return record
            except BaseException:
                self._publication_failed = True
                raise
            finally:
                # Keep the pinned startup rollback list complete even if the
                # first /proc read or save failed after creating a direct child.
                processes[:] = self.owned.records
                self._identities = [process_identity(record) for _, record in self.owned.children]

        def terminate(self, record):
            self.assert_owned_records()
            matches = [process for process, retained in self.owned.children if record is retained]
            require(len(matches) == 1, 'UNOWNED_TERMINATION_REFUSED')
            process = matches[0]
            if process.poll() is not None:
                record['terminal'] = record.get('terminal') or 'OWNED_CHILD_REAPED'
                return
            descriptor = os.pidfd_open(process.pid)
            try:
                require(self.check_process(record), 'OWNED_LIVE_IDENTITY_MISMATCH')
                self.require_service_child(process)
                signal.pidfd_send_signal(descriptor, signal.SIGTERM)
                try:
                    process.wait(timeout=10)
                    record['termination_signal'] = 'SIGTERM'
                except subprocess.TimeoutExpired:
                    require(self.check_process(record), 'OWNED_LIVE_IDENTITY_MISMATCH')
                    self.require_service_child(process)
                    signal.pidfd_send_signal(descriptor, signal.SIGKILL)
                    record['termination_signal'] = 'SIGKILL_AFTER_10_SECONDS'
                    process.wait(timeout=5)
                record['terminal'] = 'OWNED_CHILD_REAPED'
                record['exit_code'] = process.returncode
            finally:
                os.close(descriptor)

        def stop(self):
            with self.lock():
                try:
                    self.assert_owned_records()
                    # Do not use the generic stop/current processes.json loop
                    # or the helper's emergency fallback after a guard fails.
                    for kind in ['engine', 'node']:
                        for item in reversed(self.owned.children):
                            if item[1]['kind'] == kind:
                                self.owned.stop(item)
                    require(all(process.poll() is not None for process, _ in self.owned.children),
                            'OWNED_CLEANUP_INCOMPLETE')
                    return {'status': 'STOPPED', 'run_id': self.manifest['run_id'],
                            'process_records': len(self.owned.children), 'history_preserved': True,
                            'scope': 'exact retained direct children under continuous operation.lock'}
                except (Failure, ownership.FaultFailure) as error:
                    # Pinned finalize_run already preserves LabError cleanup
                    # failures without attempting a broader fallback stop.
                    raise lab.LabError(str(error)) from None

        def owned_observations(self):
            return [{'pid': process.pid, 'start_ticks': record['start_ticks'],
                     'kind': record['kind'], 'terminal': record.get('terminal'),
                     'exit_code': process.returncode}
                    for process, record in self.owned.children] if self.owned is not None else []

    return Run(path)


def cpu_list(value):
    require(isinstance(value, str) and value and len(value) <= 1024, 'CPU_LIST_ENCODING')
    result = set()
    for part in value.split(','):
        match = re.fullmatch(r'(\d+)(?:-(\d+))?', part)
        require(match is not None, 'CPU_LIST_ENCODING')
        first, last = int(match[1]), int(match[2] or match[1])
        require(0 <= first <= last < 4096, 'CPU_LIST_BOUND')
        values = set(range(first, last + 1))
        require(not result & values, 'CPU_LIST_DUPLICATE')
        result |= values
    return frozenset(result)


def topology(sys_cpu=Path('/sys/devices/system/cpu'), allowed=None):
    allowed = frozenset(os.sched_getaffinity(0) if allowed is None else allowed)
    require(allowed == ALL_CPUS, 'OUTER_CPU_MASK_REQUIRED')
    online = cpu_list(text(sys_cpu / 'online'))
    require(ALL_CPUS <= online, 'CPU_OFFLINE')
    rows = []
    cores = set()
    for cpu in sorted(ALL_CPUS):
        base = sys_cpu / f'cpu{cpu}/topology'
        core = (int(text(base / 'physical_package_id')), int(text(base / 'core_id')))
        siblings = cpu_list(text(base / 'thread_siblings_list'))
        require(core not in cores and siblings & ALL_CPUS == {cpu}, 'PHYSICAL_CORE_PARTITION_CHANGED')
        require(core == (0, cpu) and siblings == {cpu, cpu + 16}, 'PREDECLARED_TOPOLOGY_CHANGED')
        cores.add(core)
        rows.append({'cpu': cpu, 'socket': core[0], 'core': core[1], 'siblings': sorted(siblings)})
    return {'allowed': sorted(allowed), 'online': sorted(online), 'selected': rows,
            'exclusive_reservation': False, 'scope': 'inherited affinity; unrelated host work may contend'}


def duration_us(raw):
    raw = ''.join(raw.split())
    parts = re.findall(r'(\d+)(min|ms|us|s|h)', raw)
    require(parts and ''.join(number + unit for number, unit in parts) == raw, 'SERVICE_DURATION_ENCODING')
    scales = {'us': 1, 'ms': 1000, 's': 1000000, 'min': 60000000, 'h': 3600000000}
    return sum(int(number) * scales[unit] for number, unit in parts)


def systemd_properties(unit, fields):
    result = subprocess.run(['/usr/bin/systemctl', '--user', 'show', unit,
                             '--property=' + ','.join(fields)], capture_output=True, timeout=5, check=False)
    require(result.returncode in [0, 1] and len(result.stdout) + len(result.stderr) <= 65536, 'USER_SERVICE_READBACK')
    values = pairs(line.split('=', 1) for line in result.stdout.decode().splitlines() if '=' in line)
    require(set(values) == set(fields), 'USER_SERVICE_FIELDS')
    return values


def service_properties(unit):
    fields = ['Id', 'ActiveState', 'SubState', 'MainPID', 'ControlGroup', 'InvocationID',
              'MemoryMax', 'MemorySwapMax', 'TasksMax', 'RuntimeMaxUSec', 'TimeoutStopUSec', 'KillMode',
              'CPUAccounting', 'MemoryAccounting', 'IOAccounting', 'CPUQuotaPerSecUSec', 'SendSIGKILL']
    return systemd_properties(unit, fields)


def unified_cgroup(path):
    value = text(path)
    require(value.count('\n') == 0 and value.startswith('0::/'), 'UNIFIED_CGROUP_REQUIRED')
    relative = value[3:]
    require('..' not in Path(relative).parts and relative.startswith('/'), 'CGROUP_PATH')
    return relative


def host_ram_headroom(meminfo=Path('/proc/meminfo')):
    value = text(meminfo, 16384)
    available = re.findall(r'^MemAvailable:\s+([0-9]+) kB$', value, re.MULTILINE)
    require(len(available) == 1, 'HOST_AVAILABLE_RAM_UNAVAILABLE')
    available = int(available[0]) * 1024
    require(MEMORY + 16 * 1024**3 <= available <= 2**64 - 1, 'HOST_AVAILABLE_RAM_HEADROOM')
    return {'available_bytes': available, 'workload_limit_bytes': MEMORY,
            'required_headroom_bytes': 16 * 1024**3}


def resource_contract(unit, *, properties=None, proc=Path('/proc'), cgroups=Path('/sys/fs/cgroup'),
                      pid=None, invocation=None, io_mode='required', expected_service_seconds=SERVICE_SECONDS):
    require(type(expected_service_seconds) is int and expected_service_seconds in (600, 900, SERVICE_SECONDS),
            'SERVICE_DURATION_PROFILE')
    require(io_mode in ['required', 'unavailable'], 'CGROUP_IO_MODE_REQUIRED')
    pid = os.getpid() if pid is None else pid
    invocation = os.environ.get('INVOCATION_ID') if invocation is None else invocation
    require(re.fullmatch(r'cec-bench-concurrent-[a-z0-9-]+\.service', unit), 'DEDICATED_SERVICE_REQUIRED')
    relative = unified_cgroup(proc / str(pid) / 'cgroup')
    require(Path(relative).name == unit, 'WRONG_SERVICE_CGROUP')
    properties = service_properties(unit) if properties is None else properties
    require(properties['Id'] == unit and properties['ActiveState'] == 'active'
            and properties['SubState'] == 'running' and properties['MainPID'] == str(pid)
            and properties['ControlGroup'] == relative, 'USER_SERVICE_IDENTITY')
    require(isinstance(invocation, str) and re.fullmatch('[0-9a-f]{32}', invocation)
            and properties['InvocationID'] == invocation, 'SERVICE_INVOCATION_IDENTITY')
    require(properties['MemoryMax'] == str(MEMORY) and properties.get('MemorySwapMax') == '0'
            and properties['TasksMax'] == str(TASKS)
            and duration_us(properties['RuntimeMaxUSec']) == expected_service_seconds * 1000000
            and duration_us(properties['TimeoutStopUSec']) == CLEANUP_SECONDS * 1000000
            and duration_us(properties['CPUQuotaPerSecUSec']) == 12 * 1000000
            and properties['KillMode'] == 'control-group'
            and properties['SendSIGKILL'] == 'yes'
            and all(properties[key] == 'yes' for key in ['CPUAccounting', 'MemoryAccounting', 'IOAccounting']),
            'SERVICE_RESOURCE_SETTINGS')
    base = (cgroups / relative.lstrip('/')).resolve(strict=True)
    require(base.is_relative_to(cgroups.resolve(strict=True)), 'CGROUP_PATH')
    try:
        swap = load_ram_only().zero_swap_snapshot(relative, cgroups=cgroups)
    except (OSError, ValueError):
        raise Failure('RAM_ONLY_KERNEL_CONTRACT') from None
    controls = set(text(base.parent / 'cgroup.subtree_control').split())
    available = set(text(base.parent / 'cgroup.controllers').split())
    require({'memory', 'pids', 'cpu'} <= controls & available, 'CGROUP_CONTROLLERS_NOT_DELEGATED')
    io_delegated = 'io' in controls & available
    try:
        (base / 'io.stat').stat()
        io_exists = True
    except FileNotFoundError:
        io_exists = False  # Permission/read errors remain failures, not absence.
    if io_mode == 'required':
        require(io_delegated, 'CGROUP_CONTROLLERS_NOT_DELEGATED')
        require(io_exists, 'CGROUP_IO_STAT_REQUIRED')
    else:
        require(not io_delegated and not io_exists, 'CGROUP_IO_UNAVAILABLE_DECLARATION_MISMATCH')
    io_contract = {'mode': io_mode, 'status': 'OBSERVED' if io_mode == 'required' else 'UNAVAILABLE',
        'reason': None if io_mode == 'required' else 'IO_CONTROLLER_NOT_DELEGATED_AND_IO_STAT_ABSENT',
        'parent_available': 'io' in available, 'parent_enabled': 'io' in controls, 'io_stat_exists': io_exists}
    require(text(base / 'memory.max') == str(MEMORY) and text(base / 'pids.max') == str(TASKS), 'CGROUP_LIMITS_NOT_EFFECTIVE')
    quota = text(base / 'cpu.max').split()
    require(len(quota) == 2 and all(part.isdecimal() for part in quota)
            and int(quota[1]) > 0 and int(quota[0]) == 12 * int(quota[1]), 'CPU_QUOTA_NOT_EFFECTIVE')
    ancestry = []
    current = base
    while True:
        require(len(ancestry) < 32, 'CGROUP_ANCESTRY_BOUND')
        entry = {'path': str(current.relative_to(cgroups)), 'limits': {}}
        for name, minimum in [('memory.max', MEMORY), ('pids.max', TASKS)]:
            path = current / name
            if path.exists():
                value = text(path)
                require(value == 'max' or value.isdecimal() and int(value) >= minimum, 'ANCESTOR_LIMIT_TIGHTER_THAN_PLAN')
                entry['limits'][name] = value
        cpu_path = current / 'cpu.max'
        if cpu_path.exists():
            cpu = text(cpu_path).split()
            require(len(cpu) == 2 and cpu[1].isdecimal() and int(cpu[1]) > 0
                    and (cpu[0] == 'max' or cpu[0].isdecimal() and int(cpu[0]) >= 12 * int(cpu[1])),
                    'ANCESTOR_CPU_QUOTA_TIGHTER_THAN_PLAN')
            entry['limits']['cpu.max'] = ' '.join(cpu)
        ancestry.append(entry)
        if current == cgroups.resolve(strict=True):
            break
        current = current.parent
    sample = {name: text(base / name) for name in ['cpu.stat', 'memory.current', 'memory.peak', 'memory.events', 'pids.current']}
    sample['io.stat'] = text(base / 'io.stat') if io_mode == 'required' else None
    require(int(sample['memory.current']) <= MEMORY and int(sample['pids.current']) <= TASKS, 'EFFECTIVE_RESOURCE_STOP')
    return {'unit': unit, 'invocation_id': invocation, 'relative_path': relative,
            'cpu_enforcement': 'kernel cpu.max at12 CPU equivalents plus inherited per-group affinity; no cpuset delegation assumed',
            'controllers_available': sorted(available), 'controllers_enabled_by_parent': sorted(controls),
            'ancestry_limits': ancestry, 'properties': properties, 'sample': sample, 'cgroup_io': io_contract,
            'swap': swap}


def thread_affinities(pid, start_ticks, expected, cgroup, *, proc=Path('/proc')):
    base = proc / str(pid)
    before = text(base / 'stat').rsplit(')', 1)[1].split()
    require(int(before[19]) == int(start_ticks), 'AFFINITY_PID_REUSED')
    require(unified_cgroup(base / 'cgroup') == cgroup, 'DESCENDANT_CGROUP_ESCAPE')
    tids = list((base / 'task').iterdir())
    require(0 < len(tids) <= TASKS, 'THREAD_BOUND')
    values = []
    for tid in tids:
        require(tid.name.isdecimal(), 'THREAD_ID_ENCODING')
        try:
            status = text(tid / 'status')
        except FileNotFoundError:
            continue
        matches = re.findall(r'^Cpus_allowed_list:\s*(.*)$', status, re.MULTILINE)
        require(len(matches) == 1, 'THREAD_AFFINITY_FIELD')
        actual = cpu_list(matches[0])
        require(actual and actual <= expected, 'DESCENDANT_AFFINITY_ESCAPE')
        values.append({'tid': int(tid.name), 'allowed': sorted(actual)})
    after = text(base / 'stat').rsplit(')', 1)[1].split()
    require(before[19] == after[19] and values, 'AFFINITY_IDENTITY_CHANGED')
    return {'pid': pid, 'start_ticks': int(start_ticks), 'threads': values}


@contextlib.contextmanager
def launch_affinity(mask, restore=DRIVER_CPUS):
    os.sched_setaffinity(0, mask)
    require(frozenset(os.sched_getaffinity(0)) == mask, 'AFFINITY_SET_FAILED')
    try:
        yield
    finally:
        os.sched_setaffinity(0, restore)
        require(frozenset(os.sched_getaffinity(0)) == restore, 'AFFINITY_RESTORE_FAILED')


def concurrent_schedule(schema, count, interval_ms, drain_seconds, offered_interval_ms=None):
    require(type(schema) is str and all(type(value) is int for value in (count, interval_ms, drain_seconds)),
            'CONCURRENT_SCHEDULE_ENCODING')
    if schema == 'cec-concurrent-load-plan-v1':
        require(offered_interval_ms is None and (count, interval_ms, drain_seconds) == (12, 5000, 120),
                'CONCURRENT_CALIBRATION_PLAN')
    elif schema == 'cec-concurrent-load-plan-v2':
        require(offered_interval_ms is None and 1 <= count <= 15
                and 1 <= interval_ms <= 5000 and 1 <= drain_seconds <= 120, 'CONCURRENT_EXPERIMENT_PLAN')
    elif schema == 'cec-concurrent-load-plan-v4':
        require((count, interval_ms, drain_seconds) == (6, 10000, 120)
                and type(offered_interval_ms) is int and offered_interval_ms == 60000, 'W08_SCHEDULE')
    else:
        require(schema == 'cec-concurrent-load-plan-v3' and 1 <= count <= 61
                and 1 <= interval_ms <= 5000 and 1 <= drain_seconds <= 120
                and type(offered_interval_ms) is int and 1 <= offered_interval_ms < 2**64
                and count * interval_ms < 2**64 and offered_interval_ms == count * interval_ms,
                'CONCURRENT_SUSTAINED_PLAN')
    result = {'schema': schema, 'measured_actions': count,
              'arrival_interval_ms': interval_ms, 'drain_seconds': drain_seconds}
    if schema in ('cec-concurrent-load-plan-v3', 'cec-concurrent-load-plan-v4'):
        result['offered_interval_ms'] = offered_interval_ms
    return result


def validate_w07_plan(value):
    require(type(value) is dict and set(value) == {'schema', 'socket_path', 'supervisor_pid',
            'supervisor_start_ticks', 'supervisor_executable_sha256', 'hold_timeout_seconds'}
            and value['schema'] == 'cec-w07-driver-barrier-v1', 'W07_BARRIER_PLAN')
    path = value['socket_path']
    require(type(path) is str and path.startswith('/') and '\x00' not in path
            and Path(path).as_posix() == path and '..' not in Path(path).parts
            and len(path.encode('utf-8')) < 108 and len(path) > 1
            and type(value['supervisor_pid']) is int and 1 <= value['supervisor_pid'] <= 2**31 - 1
            and type(value['supervisor_start_ticks']) is int and 0 < value['supervisor_start_ticks'] < 2**64
            and type(value['hold_timeout_seconds']) is int and 1 <= value['hold_timeout_seconds'] <= 300,
            'W07_BARRIER_PLAN')
    identity(value['supervisor_executable_sha256'])
    return value


def validate_w06_barrier_plan(value):
    fields = {'schema', 'socket_path', 'supervisor_pid', 'supervisor_start_ticks',
              'supervisor_executable_sha256', 'hold_timeout_seconds'}
    require(type(value) is dict and set(value) == fields
            and value['schema'] == 'cec-w06-driver-barrier-v1', 'W06_BARRIER_PLAN')
    path = value['socket_path']
    require(type(path) is str and path.startswith('/') and '\x00' not in path
            and Path(path).as_posix() == path and '..' not in Path(path).parts
            and len(path.encode()) < 108 and len(path) > 1
            and type(value['supervisor_pid']) is int and 1 < value['supervisor_pid'] <= 2**31 - 1
            and type(value['supervisor_start_ticks']) is int and 0 < value['supervisor_start_ticks'] < 2**64
            and value['hold_timeout_seconds'] in (180, 300), 'W06_BARRIER_PLAN')
    identity(value['supervisor_executable_sha256'])
    return value


def validate_concurrent_plan(plan):
    fields = {'schema', 'reference_plan_file', 'kind', 'measured_actions', 'arrival_interval_ms',
        'drain_seconds', 'artifact_poll_interval_ms', 'history_poll_interval_ms', 'observer_roles', 'retry_rounds'}
    if type(plan) is dict and plan.get('schema') == 'cec-concurrent-load-plan-v4':
        fields.add('offered_interval_ms')
    if type(plan) is dict and plan.get('schema') == 'cec-concurrent-load-plan-v3':
        fields.add('offered_interval_ms')
        if 'w07_barrier' in plan:
            fields.add('w07_barrier')
            barrier = plan['w07_barrier']
            if type(barrier) is dict and barrier.get('schema') == 'cec-w06-driver-barrier-v1':
                validate_w06_barrier_plan(barrier)
                shape = (plan.get('measured_actions'), plan.get('arrival_interval_ms'),
                         plan.get('offered_interval_ms'), plan.get('drain_seconds'),
                         barrier['hold_timeout_seconds'])
                require(shape in {(2, 5000, 10000, 120, 180),
                                  (60, 2000, 120000, 120, 300)}, 'W06_BARRIER_SCHEDULE')
            else:
                validate_w07_plan(barrier)
                require(plan.get('offered_interval_ms') == 30000 and plan.get('drain_seconds') == 120
                        and plan.get('measured_actions') == 6 and plan.get('arrival_interval_ms') == 5000,
                        'W07_BARRIER_SCHEDULE')
    require(type(plan) is dict and set(plan) == fields, 'CONCURRENT_PLAN_FIELDS')
    require(type(plan['reference_plan_file']) is str and len(plan['reference_plan_file']) >= 2
            and plan['reference_plan_file'].startswith('/')
            and type(plan['kind']) is str and plan['kind'] in ('real_wallet', 'consensus_only')
            and all(type(plan[key]) is int and plan[key] == value for key, value in
                [('artifact_poll_interval_ms', 1000), ('history_poll_interval_ms', 1000),
                 ('observer_roles', 2), ('retry_rounds', 2)]), 'CONCURRENT_PLAN_SETTINGS')
    return concurrent_schedule(plan['schema'], plan['measured_actions'], plan['arrival_interval_ms'],
                               plan['drain_seconds'], plan.get('offered_interval_ms'))


W08_POLICY = {'schema': 'cec-w08-root-release-policy-v1', 'slot_capacity': 3,
    'hold_ms': 30000, 'action_cutoff_seconds': 120, 'release_order': 'action_index',
    'admit_before_acquisition': True, 'expired_index_advances_order': True,
    'retry_preserves_bytes_and_target': True, 'native_status': 'NOT_READY'}
W08_ECONOMICS = {'sender_allocation': 100, 'transfer_amount': 40, 'fee': 1,
    'genesis_notes': 7, 'genesis_supply': 700, 'wallets': 14, 'native_actions_per_payment': 2}


def validate_workload(workload):
    require(type(workload) is dict and type(workload.get('actions')) is list, 'CONCURRENT_WORKLOAD_SHAPE')
    selected_w07 = workload.get('schema') == 'cec-w07-workload-v1'
    selected_w08 = workload.get('schema') == 'cec-w08-workload-v1'
    if selected_w08:
        require(set(workload) == {'schema', 'actions', 'schedule', 'economics', 'release_policy'}
                and len(workload['actions']) == 7
                and workload['schedule'] == {'arrival_interval_ms': 10000, 'offered_interval_ms': 60000, 'drain_seconds': 120}
                and all(type(v) is int for v in workload['schedule'].values())
                and type(workload['economics']) is dict and workload['economics'] == W08_ECONOMICS
                and all(type(v) is int for v in workload['economics'].values())
                and type(workload['release_policy']) is dict
                and workload['release_policy'] == W08_POLICY
                and all(type(workload['release_policy'][k]) is type(v) for k, v in W08_POLICY.items()),
                'W08_WORKLOAD_SHAPE')
        schedule = concurrent_schedule('cec-concurrent-load-plan-v4', 6, 10000, 120, 60000)
    elif selected_w07:
        require(set(workload) == {'schema', 'actions', 'schedule'} and len(workload['actions']) == 7
                and workload['schedule'] == {'arrival_interval_ms': 5000, 'offered_interval_ms': 30000,
                                             'drain_seconds': 120}
                and all(type(v) is int for v in workload['schedule'].values()), 'W07_WORKLOAD_SHAPE')
        schedule = concurrent_schedule('cec-concurrent-load-plan-v3', 6, 5000, 120, 30000)
    elif workload.get('schema') == 'cec-closed-loop-workload-v0':
        require(set(workload) == {'schema', 'actions'} and len(workload['actions']) == 13, 'CONCURRENT_WORKLOAD_SHAPE')
        schedule = concurrent_schedule('cec-concurrent-load-plan-v1', 12, 5000, 120)
    elif workload.get('schema') == 'cec-concurrent-workload-v1':
        require(set(workload) == {'schema', 'actions', 'schedule'}
                and type(workload['schedule']) is dict
                and set(workload['schedule']) == {'arrival_interval_ms', 'drain_seconds'}, 'CONCURRENT_WORKLOAD_SHAPE')
        schedule = concurrent_schedule('cec-concurrent-load-plan-v2', len(workload['actions']) - 1,
                                       workload['schedule']['arrival_interval_ms'], workload['schedule']['drain_seconds'])
    elif workload.get('schema') == 'cec-w05-readiness-workload-v1':
        require(set(workload) == {'schema', 'actions', 'schedule', 'layout'}
                and workload['layout'] == 'unique_senders_shared_measured_recipient-v1'
                and len(workload['actions']) == 3
                and workload['schedule'] == {'arrival_interval_ms': 500,
                    'offered_interval_ms': 1000, 'drain_seconds': 120}
                and all(type(value) is int for value in workload['schedule'].values()),
                'W05_READINESS_WORKLOAD')
        schedule = concurrent_schedule('cec-concurrent-load-plan-v3', 2, 500, 120, 1000)
    else:
        require(set(workload) == {'schema', 'actions', 'schedule', 'layout'}
                and workload['schema'] == 'cec-sustained-admission-workload-v1'
                and workload['layout'] == 'unique_senders_shared_measured_recipient-v1'
                and type(workload['schedule']) is dict
                and set(workload['schedule']) == {'arrival_interval_ms', 'offered_interval_ms', 'drain_seconds'}
                and len(workload['actions']) == 61, 'CONCURRENT_WORKLOAD_SHAPE')
        schedule = concurrent_schedule('cec-concurrent-load-plan-v3', 60,
            workload['schedule']['arrival_interval_ms'], workload['schedule']['drain_seconds'],
            workload['schedule']['offered_interval_ms'])
        require(schedule == {'schema': 'cec-concurrent-load-plan-v3', 'measured_actions': 60,
            'arrival_interval_ms': 500, 'offered_interval_ms': 30000, 'drain_seconds': 120},
            'CONCURRENT_SUSTAINED_WORKLOAD')
    names = set()
    for index, action in enumerate(workload['actions']):
        require(isinstance(action, dict) and set(action) == ({'sample', 'sender', 'recipient', 'amount', 'depends_on'}
                    | ({'release_delay_ms'} if selected_w08 else set()))
                and action['sample'] == ('warmup' if index == 0 else 'measured')
                and action['depends_on'] is None and type(action['amount']) is int
                and 0 < action['amount'] <= 2**63 - 1, 'INDEPENDENT_WORKLOAD_REQUIRED')
        if selected_w08:
            require(type(action['release_delay_ms']) is int
                    and action['release_delay_ms'] == (0 if index == 0 else 30000), 'W08_ACTION_HOLD')
        if selected_w07 or selected_w08:
            require(action['amount'] == 40 and action['sender'] == f's{index:02}'
                    and action['recipient'] == f'r{index:02}', 'W07_WORKLOAD_LAYOUT')
            require(not names.intersection({action['sender'], action['recipient']}), 'DISTINCT_PRIVATE_WALLETS_REQUIRED')
            names.update((action['sender'], action['recipient']))
        elif schedule['schema'] == 'cec-concurrent-load-plan-v3':
            require(action['amount'] == 40
                    and action['sender'] == f's{index:02}'
                    and action['recipient'] == ('r00' if index == 0 else 'r-measured'),
                    'CONCURRENT_SUSTAINED_WORKLOAD')
            require(action['sender'] not in names, 'DISTINCT_PRIVATE_WALLETS_REQUIRED')
            names.add(action['sender'])
        else:
            for role in ['sender', 'recipient']:
                name = action[role]
                require(isinstance(name, str) and re.fullmatch('[A-Za-z0-9][A-Za-z0-9._-]{0,63}', name)
                        and name not in names, 'DISTINCT_PRIVATE_WALLETS_REQUIRED')
                names.add(name)
    if selected_w07:
        require(len(names) == 14, 'W07_WORKLOAD_LAYOUT')
    elif schedule['schema'] == 'cec-concurrent-load-plan-v3':
        require(len(names) == schedule['measured_actions'] + 1
                and not names.intersection({'r00', 'r-measured'}),
                'DISTINCT_PRIVATE_WALLETS_REQUIRED')
    return schedule


def pinned_evidence(mapping):
    require(isinstance(mapping, dict) and 1 <= len(mapping) <= 32, 'BUILD_EVIDENCE_REQUIRED')
    for path, expected in mapping.items():
        source = canonical(Path(path), SUPPORT / 'evidence')
        require(sha(source) == identity(expected), 'BUILD_EVIDENCE_CHANGED')
        evidence = read_json(source)
        require(evidence.get('state') == 'TERMINAL' and type(evidence.get('exit_code')) is int and evidence['exit_code'] == 0
                and evidence.get('timed_out') is False, 'BUILD_COMMAND_NOT_PASS')
        log = source.with_suffix('.log')
        regular(log)
        require(log == log.resolve(strict=True), 'BUILD_LOG_PATH')
        require(sha(log) == identity(evidence.get('log_sha256')), 'BUILD_LOG_CHANGED')


def validate_driver_build(driver):
    require(type(driver) is dict and set(driver) == {'schema', 'recorded_utc', 'state', 'git_head', 'source_review_sha256', 'source_sha256',
            'binaries', 'profile', 'compiler', 'cargo', 'feature_scope', 'build_resources', 'runtime_resource_review',
            'results', 'evidence', 'owned_processes', 'private_scratch_remaining', 'supersedes_for_native_use',
            'fix_scope', 'original_source_copy_verified', 'required_evidence_sha256'}
            and driver.get('schema') == 'cec-concurrent-load-build-review-v2'
            and driver.get('state') == 'COMPONENT_PASS_NATIVE_NOT_RUN'
            and type(driver['results']['pure_tests']['passed']) is int
            and type(driver['results']['pure_tests']['failed']) is int
            and driver['results']['pure_tests']['passed'] >= 24
            and driver['results']['pure_tests']['failed'] == 0
            and driver['results']['clippy'] == driver['results']['release_link'] == 'PASS', 'CORRECTED_DRIVER_BUILD_REQUIRED')
    pinned_evidence(driver['required_evidence_sha256'])


W08_NODE_CONTRACT_PATHS = frozenset({
    'crates/cec-node/src/w08_gate.rs',
    'crates/cec-node/src/w08_gate/files.rs',
    'crates/cec-node/src/w08_gate/tests.rs',
    'crates/cec-wallet/examples/concurrent_driver/release.rs',
    'crates/cec-wallet/examples/concurrent_driver/w08.rs',
    'crates/cec-lab/tests/w08_release_contract.py',
    'crates/cec-lab/tests/w08_namespace_contract.py',
})
W08_NODE_ENTRY = 'w08_gate::native_entry'


def w08_node_contract_sha256(source_map):
    """Match the producer's exact digest of the reviewed contract source map."""
    require(type(source_map) is dict and W08_NODE_CONTRACT_PATHS.issubset(source_map)
            and all(type(source_map[path]) is str
                    and re.fullmatch(r'[0-9a-f]{64}', source_map[path]) is not None
                    for path in W08_NODE_CONTRACT_PATHS), 'W08_CONTRACT_SOURCE_MAP')
    contract = {path: source_map[path] for path in sorted(W08_NODE_CONTRACT_PATHS)}
    encoded = (json.dumps(contract, sort_keys=True, indent=2) + '\n').encode()
    return hashlib.sha256(encoded).hexdigest()


def validate_w08_node_build(value, driver, network):
    """Require explicit reviewed test-image evidence in addition to ordinary freezes.

    An authenticated caller supplies this separately reviewed descriptor. A
    production node ELF, source-only approval or pending build cannot substitute
    for the actual Cargo lib-test image used by every role in both modes.
    """
    fields = {'schema', 'state', 'source_commit', 'source_sha256', 'profile', 'binary',
        'test_entry', 'runtime_context_schema', 'gate_context_schema', 'contract_sha256',
        'cargo_artifact', 'original_image', 'cargo_record', 'build_evidence_sha256'}
    require(type(value) is dict and set(value) == fields
            and value['schema'] == 'cec-w08-node-test-build-v1'
            and value['state'] == 'REVIEWED_LOCAL_BUILD'
            and value['test_entry'] == W08_NODE_ENTRY
            and value['runtime_context_schema'] == 'cec-w08-test-runtime-context-v1'
            and value['gate_context_schema'] == 'cec-w08-node-gate-context-v1', 'W08_QUALIFIED_NODE_REQUIRED')
    require(value['source_commit'] == driver['git_head']
            and value['source_sha256'] == driver['source_sha256'] == network['source_sha256']
            and value['profile'] == driver['profile'] == network['profile'], 'W08_NODE_FULL_SOURCE_JOIN')
    source_map_shape(value['source_sha256'])
    require(value['contract_sha256'] == w08_node_contract_sha256(value['source_sha256']),
            'W08_NODE_CONTRACT_SOURCE_JOIN')
    for name in ('crates/cec-node/src/w08_gate.rs', 'crates/cec-node/src/lib.rs',
                 'scripts/ironwood-native-namespace-smoke.py',
                 'crates/cec-wallet/examples/concurrent_driver/release.rs'):
        require(name in value['source_sha256'], 'W08_NODE_SOURCE_REQUIRED')
    image, original, row, record_ref = [value[k] for k in
        ('binary', 'original_image', 'cargo_artifact', 'cargo_record')]
    for item in (image, original):
        require(type(item) is dict and set(item) == {'path', 'sha256', 'bytes'}
                and type(item['path']) is str and Path(item['path']).is_absolute()
                and '..' not in Path(item['path']).parts
                and type(item['bytes']) is int and 4 <= item['bytes'] <= 1024**3, 'W08_NODE_IMAGE_FIELDS')
        identity(item['sha256'])
    require(image['sha256'] == original['sha256']
            and image['bytes'] == original['bytes']
            and {k: image[k] for k in ('path', 'sha256')} == network['binaries']['node'], 'W08_MATCHED_NODE_IMAGE')
    require(type(row) is dict and row.get('reason') == 'compiler-artifact'
            and row.get('target', {}).get('name') == 'cec_node'
            and row['target'].get('kind') == ['lib']
            and row['target'].get('src_path') == str(ROOT / 'crates/cec-node/src/lib.rs')
            and row.get('manifest_path') == str(ROOT / 'crates/cec-node/Cargo.toml')
            and row.get('profile', {}).get('test') is True
            and row['profile'].get('opt_level') == '3' and row.get('features') == []
            and type(row.get('fresh')) is bool and row.get('executable') == original['path'],
            'W08_ACTUAL_NODE_TEST_TARGET')
    require(type(record_ref) is dict and set(record_ref) == {'path', 'sha256'}
            and value['build_evidence_sha256'].get(record_ref['path']) == record_ref['sha256'],
            'W08_CARGO_RECORD_REFERENCE')
    pinned_evidence(value['build_evidence_sha256'])
    record_path = canonical(Path(record_ref['path']), SUPPORT / 'evidence')
    record = read_json(record_path)
    require(record['cwd'] == str(ROOT), 'W08_CARGO_CWD')
    log_text = reviewed_source(record_path.with_suffix('.log'), record['log_sha256']).decode()
    rows = [json.loads(line, object_pairs_hook=pairs) for line in log_text.splitlines() if line.startswith('{')]
    require(sum(item == row for item in rows) == 1
            and [item for item in rows if item.get('reason') == 'build-finished']
                == [{'reason': 'build-finished', 'success': True}], 'W08_ACTUAL_CARGO_RECORD')
    guards = [item for item in rows if item.get('schema') == 'cec-zero-swap-command-v1']
    require(len(guards) == 2 and [item.get('stage') for item in guards] == ['before', 'after']
            and guards[1].get('exit_code') == 0 and all(item.get('swap', {}).get(k) == 0
                for item in guards for k in ('max_bytes', 'current_bytes', 'peak_bytes'))
            and type(guards[0].get('unit')) is str and guards[0]['unit'].startswith('cec-')
            and guards[0]['unit'].endswith('.service'),
            'W08_NODE_BUILD_ZERO_SWAP')
    closed = systemd_properties(guards[0]['unit'], ['MainPID', 'ActiveState', 'ControlGroup'])
    require(closed == {'MainPID': '0', 'ActiveState': 'inactive', 'ControlGroup': ''},
            'W08_NODE_BUILD_UNIT_NOT_CLOSED')
    return value


def source_map_shape(mapping):
    require(type(mapping) is dict and 1 <= len(mapping) <= 4096, 'SOURCE_MAP_BOUND')
    for name, expected in mapping.items():
        require(type(name) is str and name and Path(name).as_posix() == name
                and not Path(name).is_absolute() and '..' not in Path(name).parts
                and name != '.local' and not name.startswith('.local/'), 'SOURCE_MAP_PATH')
        identity(expected)


def immutable_build_file(path, maximum, mode, expected_sha256=None):
    """Hash one retained build file with a bounded, stable no-follow read."""
    before = regular(path, True)
    require(stat.S_IMODE(before.st_mode) == mode
            and 0 <= before.st_size <= maximum, 'REUSE_IMMUTABLE_FILE_REQUIRED')
    if before.st_nlink != 1:
        require(mode == 0o500 and expected_sha256 is not None, 'REUSE_IMMUTABLE_FILE_REQUIRED')
        helper = SOURCE_DIRECTORY / 'cec_artifacts.py'
        spec = importlib.util.spec_from_file_location('cec_artifacts', helper)
        artifacts = importlib.util.module_from_spec(spec)
        raw = reviewed_source(helper, ARTIFACT_HELPER_SHA256)
        exec(compile(raw, str(helper), 'exec'), artifacts.__dict__)
        obj = artifacts.Store(create=False).verify(expected_sha256, before.st_size)
        require(os.path.samestat(before, obj.stat()), 'REUSE_SHARED_OBJECT_BINDING')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        opened = os.fstat(stream.fileno())
        require(opened == before, 'REUSE_BUILD_FILE_CHANGED')
        digest = hashlib.sha256()
        remaining = before.st_size
        while remaining:
            data = stream.read(min(1024 * 1024, remaining))
            require(data, 'REUSE_BUILD_FILE_CHANGED')
            digest.update(data)
            remaining -= len(data)
        require(not stream.read(1), 'REUSE_BUILD_FILE_CHANGED')
        # Reading may update atime; content, inode, mode and link identity must not change.
        def version(info):
            return (info.st_dev, info.st_ino, info.st_size, info.st_mode, info.st_uid,
                    info.st_nlink, info.st_mtime_ns, info.st_ctime_ns)
        require(version(os.fstat(stream.fileno())) == version(before)
                == version(path.lstat()), 'REUSE_BUILD_FILE_CHANGED')
    return digest.hexdigest(), before.st_size


def resolve_driver_freeze(path, expected_sha256):
    """Return original compilation and separate current operational identities.

    Reuse is one reviewed hop from a retained build. It neither creates a new
    compilation claim nor permits Rust/profile changes behind an old binary.
    """
    path = canonical(path, SUPPORT / 'evidence')
    require(sha(path) == identity(expected_sha256), 'BUILD_FREEZE_CHANGED')
    value = read_json(path)
    if not isinstance(value, dict) or value.get('schema') != 'cec-concurrent-driver-reuse-v1':
        validate_driver_build(value)
        return value, value['source_sha256'], {}
    require(set(value) == {'schema', 'state', 'compiled_build', 'compiled_source_archive',
                          'operational_source_sha256', 'required_evidence_sha256'}
            and value['state'] == 'REVIEWED_OPERATIONAL_REUSE_NATIVE_NOT_RUN'
            and type(value['compiled_build']) is dict
            and set(value['compiled_build']) == {'path', 'sha256'}
            and type(value['compiled_source_archive']) is dict
            and set(value['compiled_source_archive']) == {'path'}, 'DRIVER_REUSE_SCHEMA')
    parent = canonical(Path(value['compiled_build']['path']), SUPPORT / 'evidence')
    require(parent != path and sha(parent) == identity(value['compiled_build']['sha256'])
            == DRIVER_REUSE_PARENT_SHA, 'DRIVER_REUSE_PARENT_CHANGED')
    driver = read_json(parent)
    validate_driver_build(driver)  # A descriptor cannot be its own compiled parent.
    source_map_shape(driver['source_sha256'])
    replacements = value['operational_source_sha256']
    require(type(replacements) is dict and set(replacements) == REUSE_OPERATIONAL_SOURCES
            and REUSE_OPERATIONAL_SOURCES <= driver['source_sha256'].keys(), 'DRIVER_REUSE_REPLACEMENTS')
    source_map_shape(replacements)
    require(driver['original_source_copy_verified'] is True
            and type(driver['binaries']) is dict and set(driver['binaries']) == {'driver', 'test_harness'},
            'DRIVER_REUSE_COMPILED_BUILD')
    binary_paths = {}
    for role, item in driver['binaries'].items():
        require(type(item) is dict and set(item) == {'path', 'sha256', 'bytes'}
                and type(item['bytes']) is int and item['bytes'] > 0, 'DRIVER_REUSE_BINARY_FIELDS')
        binary = canonical(Path(item['path']), ROOT / '.local', True)
        digest, length = immutable_build_file(binary, 1024**3, 0o500, item['sha256'])
        require(digest == identity(item['sha256']) and length == item['bytes'], 'DRIVER_REUSE_BINARY_CHANGED')
        binary_paths[role] = binary
    archive = canonical(Path(value['compiled_source_archive']['path']), ROOT / '.local')
    require(archive == binary_paths['driver'].parent / 'source'
            and binary_paths['test_harness'] == archive.parent / 'test_harness', 'DRIVER_REUSE_ARCHIVE_PATH')
    directories = set()
    total = 0
    for name, expected in driver['source_sha256'].items():
        source = canonical(archive / name, archive, True)
        directory = source.parent
        while directory != ROOT / '.local':
            directories.add(directory)
            directory = directory.parent
        remaining = REUSE_SOURCE_TOTAL_BYTES - total
        require(regular(source, True).st_size <= remaining, 'DRIVER_REUSE_ARCHIVE_BOUND')
        digest, length = immutable_build_file(source, min(REUSE_SOURCE_FILE_BYTES, remaining), 0o400)
        total += length
        require(digest == identity(expected), 'DRIVER_REUSE_ARCHIVE_CHANGED')
    for directory in directories:
        info = directory.lstat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid()
                and info.st_mode & 0o077 == 0, 'DRIVER_REUSE_PRIVATE_DIRECTORY')
    require(type(driver['profile']) is dict and set(driver['profile']) == DRIVER_PROFILE_SOURCES,
            'DRIVER_REUSE_PROFILE_FIELDS')
    for name, expected in driver['profile'].items():
        require(driver['source_sha256'].get(name) == identity(expected)
                == sha(canonical(ROOT / name, ROOT)), 'DRIVER_REUSE_PROFILE_CHANGED')
    current_sources = {**driver['source_sha256'], **replacements}
    for name, expected in current_sources.items():
        require(sha(canonical(ROOT / name, ROOT)) == identity(expected), 'FROZEN_SOURCE_CHANGED')
    pinned_evidence(value['required_evidence_sha256'])
    return driver, current_sources, replacements


def load_freezes(args, run, plan_version='cec-concurrent-load-plan-v1', *, concurrent_plan=None):
    network_path = canonical(args.network_freeze, SUPPORT / 'evidence')
    require(sha(network_path) == identity(args.network_freeze_sha256), 'BUILD_FREEZE_CHANGED')
    driver, driver_sources, replacements = resolve_driver_freeze(args.driver_freeze, args.driver_freeze_sha256)
    executable = canonical(args.driver, ROOT / '.local', True)
    require(driver['binaries']['driver']['path'] == str(executable)
            and sha(executable) == identity(args.driver_sha256) == driver['binaries']['driver']['sha256'], 'DRIVER_BUILD_IDENTITY')
    network = read_json(network_path)
    require(set(network) == {'schema', 'state', 'binaries', 'profile', 'source_sha256', 'build_evidence_sha256',
                            'guard_candidate_sha256'}
            and network['schema'] == 'cec-concurrent-network-freeze-v2'
            and network['state'] == 'REVIEWED_LOCAL_BUILD'
            and network['guard_candidate_sha256'] == GUARD_CANDIDATE_SHA
            and set(network['binaries']) == {'node', 'wallet', 'generator', 'engine', 'helper', 'engine_guard', 'driver'},
            'NETWORK_FREEZE_SCHEMA')
    require(run.manifest['guarded_engine']['candidate_lock_sha256'] == GUARD_CANDIDATE_SHA
            and run.manifest['binaries']['engine_guard']['sha256'] == GUARD_BINARY_SHA,
            'NETWORK_SYNC_GUARD_CONTEXT')
    pinned_evidence(network['build_evidence_sha256'])
    for name, item in network['binaries'].items():
        require(set(item) == {'path', 'sha256'}, 'NETWORK_BINARY_FIELDS')
        path = canonical(Path(item['path']), ROOT / '.local', True)
        require(sha(path) == identity(item['sha256']) == run.manifest['binaries'][name]['sha256']
                and sha(Path(run.binary(name))) == item['sha256'], 'NETWORK_BINARY_BUILD_MISMATCH')
    for mapping in [driver_sources, network['source_sha256']]:
        source_map_shape(mapping)
        for name, expected in mapping.items():
            require(sha(canonical(ROOT / name, ROOT)) == identity(expected), 'FROZEN_SOURCE_CHANGED')
    require(all(network['source_sha256'].get(name) == expected for name, expected in replacements.items()),
            'DRIVER_REUSE_NETWORK_SOURCE_MISMATCH')
    require(network['source_sha256'].get('scripts/cec-bench-concurrent.py') == sha(Path(__file__)), 'SUPERVISOR_NOT_IN_NETWORK_FREEZE')
    require(network['source_sha256'].get(NETWORK_ACCOUNTING_SOURCE) == NETWORK_ACCOUNTING_SHA
            and network['source_sha256'].get(NETWORK_ROUTING_SOURCE) == NETWORK_ROUTING_SHA,
            'NETWORK_ACCOUNTING_NOT_IN_NETWORK_FREEZE')
    require(network['source_sha256'].get(OWNERSHIP_SOURCE) == OWNERSHIP_SHA, 'OWNERSHIP_NOT_IN_NETWORK_FREEZE')
    wanted_profile = {'Cargo.lock', 'artifacts/crypto-lock.json', 'artifacts/crypto-profile.json', 'artifacts/verification-key.bin'}
    require(set(network['profile']) == wanted_profile, 'NETWORK_PROFILE_FIELDS')
    for name in wanted_profile:
        actual = sha(run.path / 'profile' / Path(name).name)
        require(actual == identity(network['profile'][name]) == driver['profile'][name], 'FROZEN_PROFILE_MISMATCH')
    require(sha(run.path / 'bin/cec-lab-driver.py') == LAB_SHA, 'REVIEWED_LAB_DRIVER_CHANGED')
    return executable, {'driver_freeze_sha256': args.driver_freeze_sha256,
                        'network_freeze_sha256': args.network_freeze_sha256,
                        'driver_sha256': args.driver_sha256, 'profile': network['profile'],
                        'source_sha256': network['source_sha256'],
                        'binary_sha256': {name: item['sha256'] for name, item in network['binaries'].items()},
                        'expected_trace_provenance': expected_provenance(driver, network, plan_version, concurrent_plan=concurrent_plan)}


def expected_provenance(driver, network, plan_version='cec-concurrent-load-plan-v1', *, concurrent_plan=None):
    require(plan_version in ('cec-concurrent-load-plan-v1', 'cec-concurrent-load-plan-v2',
                             'cec-concurrent-load-plan-v3', 'cec-concurrent-load-plan-v4'), 'CONCURRENT_PLAN_VERSION')
    def frozen(name):
        values = [mapping[name] for mapping in [driver['source_sha256'], network['source_sha256'],
                  driver['profile'], network['profile']] if name in mapping]
        require(values and all(identity(value) == values[0] for value in values), 'TRACE_SOURCE_FREEZE_MISMATCH')
        return values[0]
    embedded = {'examples/end_to_end.rs': 'crates/cec-wallet/examples/end_to_end.rs',
        'Cargo.lock': 'Cargo.lock', 'Cargo.toml': 'Cargo.toml', 'cec-wallet/Cargo.toml': 'crates/cec-wallet/Cargo.toml',
        'crypto-profile.json': 'artifacts/crypto-profile.json', 'crypto-lock.json': 'artifacts/crypto-lock.json'}
    for name in ['cec-wallet/src/lib.rs', 'cec-wallet/src/cli.rs', 'cec-wallet/src/timings.rs',
                 'cec-wallet/src/secret_store.rs', 'cec-crypto/src/lib.rs', 'cec-crypto/src/timings.rs',
                 'cec-ledger/src/lib.rs', 'cec-core/src/certificate.rs', 'cec-abci/src/genesis.rs',
                 'cec-abci/src/observer.rs', 'cec-api/src/http.rs']:
        embedded[name] = 'crates/' + name
    value = {'executing_binary_sha256': driver['binaries']['driver']['sha256'],
        'embedded_source_sha256': {key: frozen(path) for key, path in embedded.items()},
        'compiler_and_features': 'recorded_by_external_locked_build_manifest'}
    for field, path in [('module', 'concurrent_driver/mod.rs'), ('records', 'concurrent_driver/records.rs'),
                        ('workers', 'concurrent_driver/workers.rs'), ('entry', 'concurrent_load.rs'),
                        ('plan_schema', 'concurrent_driver/' + ({'cec-concurrent-load-plan-v1': 'plan.schema.json',
                            'cec-concurrent-load-plan-v2': 'plan-v2.schema.json',
                            'cec-concurrent-load-plan-v3': 'plan-v3.schema.json',
                            'cec-concurrent-load-plan-v4': 'plan-v4.schema.json'}[plan_version]))]:
        value['concurrent_' + field + '_sha256'] = frozen('crates/cec-wallet/examples/' + path)
    if plan_version == 'cec-concurrent-load-plan-v4':
        # Match the explicit Rust v4 projection; this is source identity only,
        # never permission to run an unqualified W08 node or driver image.
        for field, leaf in [('w08_driver_sha256', 'w08.rs'), ('w08_policy_sha256', 'release.rs')]:
            name = 'crates/cec-wallet/examples/concurrent_driver/' + leaf
            require(name in driver['source_sha256'] and name in network['source_sha256'],
                    'W08_FULL_SOURCE_PROVENANCE')
            value[field] = frozen(name)
    if concurrent_plan is not None:
        validate_concurrent_plan(concurrent_plan)
        require(concurrent_plan['schema'] == plan_version, 'W07_PROVENANCE_PLAN_VERSION')
        if 'w07_barrier' in concurrent_plan:
            value['concurrent_barrier_sha256'] = frozen('crates/cec-wallet/examples/concurrent_driver/barrier.rs')
    return value


def validate_w08_preparation_qualification(run, kind, value):
    """Reauthenticate named build evidence and the current pristine run.

    This explicit input is not an unlock flag or a cached review result. The
    shared preparer repeats descriptor, source/profile/image and receipt checks
    before creating private output or asking a wallet for an address.
    """
    fields = {'schema', 'run_directory', 'run_id', 'manifest_sha256', 'mode', 'kind',
              'node_build', 'driver_build', 'network_build', 'references'}
    require(type(value) is dict and set(value) == fields
            and value['schema'] == 'cec-w08-preparation-qualification-v1', 'W08_QUALIFICATION_REQUIRED')
    require(kind in ('real_wallet', 'consensus_only') and value['kind'] == kind
            and value['mode'] in ('cec', 'bft-control')
            and type(value['run_directory']) is str
            and Path(value['run_directory']).is_absolute() and '..' not in Path(value['run_directory']).parts
            and type(value['run_id']) is str and re.fullmatch('[0-9a-f]{32}', value['run_id']),
            'W08_QUALIFICATION_RUN_FIELDS')
    identity(value['manifest_sha256'])
    require(run is not None and value['run_directory'] == str(run.path)
            == run.manifest['canonical_path'] and value['run_id'] == run.manifest['run_id']
            and value['manifest_sha256'] == run.manifest_hash and value['mode'] == run.manifest['mode'],
            'W08_QUALIFICATION_RUN_BINDING')
    refs = value['references']
    require(type(refs) is dict and set(refs) == {'node_build', 'driver_build', 'network_build'},
            'W08_QUALIFICATION_REFERENCES')
    paths = {}
    for name, ref in refs.items():
        require(type(ref) is dict and set(ref) == {'path', 'sha256'} and type(ref['path']) is str,
                'W08_QUALIFICATION_REFERENCE_FIELDS')
        path = canonical(Path(ref['path']), SUPPORT / 'evidence')
        require(sha(path) == identity(ref['sha256']) and read_json(path) == value[name],
                'W08_QUALIFICATION_DESCRIPTOR_CHANGED')
        paths[name] = path
    require(len(set(paths.values())) == 3, 'W08_QUALIFICATION_REFERENCE_ALIAS')
    node, driver, network = (value[name] for name in ('node_build', 'driver_build', 'network_build'))
    validate_driver_build(driver)
    validate_w08_node_build(node, driver, network)
    require(sha(run.path / 'manifest.json') == run.manifest_hash
            and read_json(run.path / 'manifest.json', private=True) == run.manifest
            and read_json(run.path / 'processes.json', private=True) == {
                'run_id': run.manifest['run_id'], 'manifest_sha256': run.manifest_hash, 'processes': []},
            'W08_PRISTINE_RUN_BINDING')
    require(node['binary']['sha256'] == run.manifest['binaries']['node']['sha256'],
            'W08_INITIALIZED_NODE_IMAGE')
    args = argparse.Namespace(driver_freeze=paths['driver_build'],
        driver_freeze_sha256=refs['driver_build']['sha256'], network_freeze=paths['network_build'],
        network_freeze_sha256=refs['network_build']['sha256'], driver=Path(driver['binaries']['driver']['path']),
        driver_sha256=driver['binaries']['driver']['sha256'])
    # Existing validator authenticates every network image against the frozen
    # image and this run's actual copy, the full current source and run profile.
    load_freezes(args, run, 'cec-concurrent-load-plan-v4')
    for name, path in paths.items():
        require(sha(path) == refs[name]['sha256'], 'W08_QUALIFICATION_DESCRIPTOR_CHANGED')


def prepare(common, lab, run, directory, workload, kind, *, w07_barrier=None, w08_qualification=None):
    schedule = validate_workload(workload)
    if schedule['schema'] == 'cec-concurrent-load-plan-v4':
        validate_w08_preparation_qualification(run, kind, w08_qualification)
        require(canonical(Path(directory), run.path / 'evidence') == directory, 'W08_PREPARATION_OUTPUT_RUN')
    else:
        require(w08_qualification is None, 'W08_UNEXPECTED_QUALIFICATION')
    if w07_barrier is not None:
        validate_w07_plan(w07_barrier)
        require(workload['schema'] == 'cec-w07-workload-v1', 'W07_SELECTED_WORKLOAD_REQUIRED')
    else:
        require(workload['schema'] != 'cec-w07-workload-v1', 'W07_BARRIER_REQUIRED')
    private = directory / 'private'
    lab.new_directory(private)
    actions, recipient_addresses = [], {}
    for index, action in enumerate(workload['actions']):
        sender = run.path / 'wallet-configs' / (action['sender'] + '.json')
        recipient = run.path / 'wallet-configs' / (action['recipient'] + '.json')
        require(all(str(p.relative_to(run.path)) in run.manifest['immutable_files_sha256'] for p in [sender, recipient]), 'UNPINNED_WALLET_CONFIG')
        if schedule['schema'] != 'cec-concurrent-load-plan-v3' or recipient not in recipient_addresses:
            stdout, stderr = private / f'address-{index}.stdout', private / f'address-{index}.stderr'
            code = common.command_record(lab, [run.binary('wallet'), 'address', '--config', str(recipient)], stdout, stderr, 120)
            require(code == 0, 'REQUEST_ADDRESS_FAILED')
            recipient_addresses[recipient] = read_json(stdout, 65536, True)['address']
        address = recipient_addresses[recipient]
        request = private / f'request-{index}.json'
        lab.write_new(request, lab.encoded({'address': address, 'amount': action['amount']}))
        actions.append({'sample': action['sample'], 'sender_config': str(sender), 'recipient_config': str(recipient),
                        'request_file': str(request), 'deadline_seconds': 120, 'depends_on': None})
    reference = {'schema': ('cec-wallet-end-to-end-plan-v3'
                            if schedule['schema'] == 'cec-concurrent-load-plan-v3' else 'cec-wallet-end-to-end-plan-v1'),
                 'run_directory': str(run.path),
                 'run_id': run.manifest['run_id'], 'run_manifest_sha256': run.manifest_hash,
                 'output_directory': str(directory / 'driver'), 'poll_interval_ms': 1000,
                 'max_polls_per_action': 120, 'artifact_timeout_ms': 2000, 'max_exact_retries': 2, 'actions': actions}
    if schedule['schema'] == 'cec-concurrent-load-plan-v3':
        reference['drain_seconds'] = schedule['drain_seconds']
    reference_path = private / 'reference-plan.json'
    lab.write_new(reference_path, lab.encoded(reference))
    plan = {**schedule, 'reference_plan_file': str(reference_path), 'kind': kind,
            'artifact_poll_interval_ms': 1000, 'history_poll_interval_ms': 1000, 'observer_roles': 2, 'retry_rounds': 2}
    if w07_barrier is not None:
        plan['w07_barrier'] = copy.deepcopy(w07_barrier)
    validate_concurrent_plan(plan)
    path = private / 'concurrent-plan.json'
    lab.write_new(path, lab.encoded(plan))
    return path, {'wrapper_sha256': sha(path), 'reference_sha256': sha(reference_path)}


def journal_census(records, actions, finished_ns, version='v2'):
    # A bounded non-cryptographic projection checks that summary populations
    # and timestamps exist in the fsynced role records. Native money/history
    # verification remains the frozen Rust driver's responsibility.
    require(version in ('v1', 'v2', 'v3', 'v4'), 'CONCURRENT_PLAN_VERSION')
    expected = {index: {'offered_ns': None, 'enqueue_bracket': None, 'dequeued_ns': None,
        'command_in_flight': False, 'commands': [], 'http': {}, 'direct_http_intents': {},
        'tx_id_hex': None, 'prepared': None, 'marks': {}, 'outcome': 'NOT_STARTED',
        'failure_code': None, 'finished_ns': None, 'outcome_observations': []} for index in range(1, len(actions) + 1)}
    observations = {index: {'observation_queue_intent_ns': None, 'observation_enqueue_bracket': None,
        'observation_dequeued_ns': None} for index in expected}
    owner_events = {'opened': {}, 'applied': {}, 'closed': {}}
    roles = {name: {'scheduler'} for name in ['offered', 'enqueued']}
    roles.update({name: {'issuer'} for name in ['dequeued', 'command_started', 'command_finished', 'prepared',
        'http_intent', 'http_not_dispatched', 'http_finished', 'observation_queue_intent', 'observation_enqueued']})
    roles.update({name: {'recipient'} for name in ['observation_dequeued', 'observer_turn', 'observer_next_due',
        'artifact', 'mark', 'checkpoint']})
    if version == 'v3':
        roles.update({name: {'recipient'} for name in
            ['recipient_owner_opened', 'recipient_snapshot_applied', 'recipient_owner_closed']})
    roles.update({'history': {'history'}, 'phase': {'history', 'recipient'}, 'outcome': {'issuer', 'recipient'},
        'complete': {'scheduler', 'issuer', 'history', 'recipient'}, 'failed': {'scheduler', 'issuer', 'history', 'recipient'}})
    w08_observations = []
    if version == 'v4':
        roles['w08'] = {'scheduler', 'issuer', 'recipient'}
    for record in records:
        event, now = record['event'], record['recorded_ns']
        kind = event['event']
        require(kind in roles and record['role'] in roles[kind], 'ROLE_EVENT_OWNERSHIP')
        # This validator accepts complete collections only. Rust makes any raw
        # Failed event collection-fatal, including a role-wide index=None.
        # Never let an edited trace erase that record or promote it to PASS.
        require(kind != 'failed', 'RAW_FAILURE_IN_PASS_COLLECTION')
        if kind == 'w08':
            require(set(event) == {'event', 'observation'}, 'W08_JOURNAL_FIELDS')
            observation = event['observation']
            validate_w08_observation(observation)
            owner = ('scheduler' if observation['kind'] in {'intent', 'persisted'}
                     and observation['operation'] == 'offer' else
                     'recipient' if observation['kind'] == 'recipient_closeout' else 'issuer')
            require(record['role'] == owner, 'W08_JOURNAL_OWNER')
            w08_observations.append(observation)
            continue
        index = event.get('index')
        if index is None:
            require(kind in ['history', 'phase', 'complete', 'failed',
                    *(['recipient_owner_opened', 'recipient_snapshot_applied', 'recipient_owner_closed']
                      if version == 'v3' else [])], 'ACTION_RECORD_INDEX')
            if kind == 'recipient_owner_opened':
                require(set(event) == {'event', 'owner', 'representative_index'}
                        and type(event['owner']) is int and 0 <= event['owner'] < len(actions)
                        and type(event['representative_index']) is int
                        and event['representative_index'] in expected and event['owner'] not in owner_events['opened'],
                        'RECIPIENT_OWNER_CENSUS')
                owner_events['opened'][event['owner']] = event['representative_index']
                owner_events['applied'][event['owner']] = []
            elif kind == 'recipient_snapshot_applied':
                require(set(event) == {'event', 'owner', 'height', 'verified_ns'}
                        and type(event['owner']) is int and event['owner'] in owner_events['opened']
                        and event['owner'] not in owner_events['closed']
                        and type(event['height']) is int and event['height'] > 0
                        and type(event['verified_ns']) is int and 0 <= event['verified_ns'] <= now,
                        'RECIPIENT_OWNER_CENSUS')
                applied = owner_events['applied'][event['owner']]
                require(not applied or event['height'] > applied[-1][0], 'RECIPIENT_OWNER_SNAPSHOT_ORDER')
                applied.append((event['height'], event['verified_ns']))
            elif kind == 'recipient_owner_closed':
                require(set(event) == {'event', 'owner', 'activated_indices', 'receipts_retained'}
                        and type(event['owner']) is int and event['owner'] in owner_events['opened']
                        and event['owner'] not in owner_events['closed'], 'RECIPIENT_OWNER_CENSUS')
                owner_events['closed'][event['owner']] = {
                    'activated_indices': event['activated_indices'], 'receipts_retained': event['receipts_retained']}
            continue
        require(type(index) is int and index in expected, 'ACTION_RECORD_INDEX')
        action = expected[index]
        def mark(name, at):
            require(type(at) is int and 0 <= at <= now, 'JOURNAL_MARK_CLOCK')
            action['marks'][name] = min(at, action['marks'].get(name, at))
        def http(value):
            key = str(value['attempt'])
            require(type(value['attempt']) is int and key in ['0', '1', '2'] and key not in action['http'], 'JOURNAL_HTTP_DUPLICATE')
            action['http'][key] = value
            if value['admitted']:
                mark('admission_reported', value['finished_ns'])
        if kind in ['offered', 'dequeued']:
            field = 'offered_ns' if kind == 'offered' else 'dequeued_ns'
            require(action[field] is None, 'DUPLICATE_CENSUS_EVENT')
            action[field] = now
            if kind == 'offered':
                require(event['scheduled_ns'] == actions[index - 1]['scheduled_ns'], 'JOURNAL_SCHEDULE_MISMATCH')
            else:
                action['outcome'] = 'RUNNING'
        elif kind == 'enqueued':
            require(action['enqueue_bracket'] is None and type(event['accepted']) is bool, 'DUPLICATE_CENSUS_EVENT')
            action['enqueue_bracket'] = [event['started_ns'], event['finished_ns'], event['accepted']]
            if not event['accepted']:
                action['outcome'], action['finished_ns'] = 'CLIENT_QUEUE_FULL', now
        elif kind == 'command_started':
            require(not action['command_in_flight'] and not action['commands'], 'JOURNAL_COMMAND_REENTRY')
            action['command_in_flight'] = True
        elif kind == 'command_finished':
            require(action['command_in_flight'], 'JOURNAL_COMMAND_WITHOUT_START')
            action['command_in_flight'] = False
            action['commands'].append(event['timings'])
            at = event['timings'].get('offsets_ns', {}).get('wallet_journal_sync_complete')
            if at is not None:
                mark('pending_journal_complete', at)
            if event['http'] is not None:
                http(event['http'])
        elif kind == 'prepared':
            require(action['prepared'] is None, 'DUPLICATE_CENSUS_EVENT')
            action['prepared'] = {'bytes': event['bytes'], 'sha256': event['sha256'], 'readback_complete_ns': now}
        elif kind == 'observation_queue_intent':
            event_fields = {'event', 'index'} | ({'tx_id_hex'} if version == 'v3' else set())
            require(set(event) == event_fields and observations[index]['observation_queue_intent_ns'] is None
                    and (version != 'v3' or identity(event['tx_id_hex']) == action['tx_id_hex']),
                    'OBSERVATION_QUEUE_CENSUS')
            observations[index]['observation_queue_intent_ns'] = now
        elif kind == 'observation_enqueued':
            event_fields = {'event', 'index', 'started_ns', 'finished_ns', 'accepted'}
            if version == 'v3':
                event_fields.add('tx_id_hex')
            require(observations[index]['observation_queue_intent_ns'] is not None
                    and observations[index]['observation_enqueue_bracket'] is None
                    and set(event) == event_fields
                    and (version != 'v3' or identity(event['tx_id_hex']) == action['tx_id_hex'])
                    and type(event['accepted']) is bool
                    and all(type(event[name]) is int for name in ('started_ns', 'finished_ns'))
                    and observations[index]['observation_queue_intent_ns'] <= event['started_ns'] <= event['finished_ns'] <= now,
                    'OBSERVATION_QUEUE_CENSUS')
            observations[index]['observation_enqueue_bracket'] = [event['started_ns'], event['finished_ns'], event['accepted']]
        elif kind == 'observation_dequeued':
            event_fields = {'event', 'index'} | ({'tx_id_hex'} if version == 'v3' else set())
            require(set(event) == event_fields and observations[index]['observation_dequeued_ns'] is None
                    and observations[index]['observation_enqueue_bracket'] is not None
                    and observations[index]['observation_enqueue_bracket'][2] is True
                    and (version != 'v3' or identity(event['tx_id_hex']) == action['tx_id_hex']),
                    'OBSERVATION_QUEUE_CENSUS')
            observations[index]['observation_dequeued_ns'] = now
        elif kind == 'http_intent':
            key = str(event['attempt'])
            require(key not in action['direct_http_intents'], 'DUPLICATE_CENSUS_EVENT')
            action['direct_http_intents'][key] = now
        elif kind in ['http_not_dispatched', 'http_finished']:
            key = str(event['attempt'] if kind == 'http_not_dispatched' else event['observation']['attempt'])
            require(key in action['direct_http_intents'], 'JOURNAL_MISSING_HTTP_INTENT')
            del action['direct_http_intents'][key]
            if kind == 'http_finished':
                http(event['observation'])
        elif kind == 'mark':
            mark(event['kind'], event['at_ns'])
        elif kind == 'outcome':
            require(event['outcome'] in ['PASS', 'LOCAL_REJECTED', 'NOT_DISPATCHED_BEFORE_DEADLINE',
                'PREPARED_NOT_SUBMITTED', 'TIMED_OUT', 'POLL_LIMIT']
                and (event['code'] is None or isinstance(event['code'], str)
                     and re.fullmatch('[A-Z][A-Z0-9_]{0,95}', event['code'])), 'JOURNAL_OUTCOME_LABEL')
            action['outcome_observations'].append({'role': record['role'], 'outcome': event['outcome'],
                'code': event['code'], 'recorded_ns': now})
            # Match the reducer's sticky substantive outcome code. These are
            # applied in actual delivery order, not concatenated role-file order.
            if action['failure_code'] in [None, 'ROLE_CANCELLED']:
                action['outcome'], action['failure_code'] = event['outcome'], event['code']
                action['finished_ns'] = now
        if kind in ['prepared', 'command_finished'] and event['tx'] is not None:
            tx = identity(event['tx'])
            require(action['tx_id_hex'] in [None, tx], 'JOURNAL_TX_CHANGED')
            action['tx_id_hex'] = tx
    for action in actions:
        projection = expected[action['index']]
        if projection['outcome'] in ['RUNNING', 'NOT_STARTED']:
            projection['outcome'], projection['finished_ns'] = 'TIMED_OUT', finished_ns
        require(all(action[key] == value for key, value in projection.items()), 'TRACE_JOURNAL_CENSUS_MISMATCH')
        if version in ('v3', 'v4'):
            require(all(action.get(key) == value for key, value in observations[action['index']].items()),
                    'TRACE_JOURNAL_CENSUS_MISMATCH')
    return {'observations': observations, 'owners': owner_events, **({'w08': w08_observations} if version == 'v4' else {})}


def index_array(value, count, code='CONCURRENT_ACTION_CENSUS'):
    require(type(value) is list and all(type(index) is int and 1 <= index <= count for index in value)
            and value == sorted(set(value)), code)
    return set(value)


def validate_v3_inputs(directory, plan, schedule, run_id, manifest_hash, mode, provenance):
    count = schedule['measured_actions']
    selected_w07 = plan.get('w07_barrier', {}).get('schema') == 'cec-w07-driver-barrier-v1'
    if selected_w07:
        validate_concurrent_plan(plan)
    reference_path = canonical(Path(plan['reference_plan_file']), directory / 'private', True)
    require(reference_path == directory / 'private/reference-plan.json', 'CONCURRENT_REFERENCE_PATH')
    reference = read_json(reference_path, 65536, True)
    require(set(reference) == {'schema', 'run_directory', 'run_id', 'run_manifest_sha256', 'output_directory',
            'poll_interval_ms', 'max_polls_per_action', 'artifact_timeout_ms', 'max_exact_retries',
            'drain_seconds', 'actions'}
            and reference['schema'] == 'cec-wallet-end-to-end-plan-v3'
            and reference['run_id'] == run_id and reference['run_manifest_sha256'] == manifest_hash
            and reference['output_directory'] == str(directory / 'driver')
            and (reference['poll_interval_ms'], reference['max_polls_per_action'],
                 reference['artifact_timeout_ms'], reference['max_exact_retries'], reference['drain_seconds'])
                == (1000, 120, 2000, 2, schedule['drain_seconds'])
            and type(reference['actions']) is list and len(reference['actions']) == count + 1,
            'CONCURRENT_REFERENCE_SCHEMA')
    run_directory = canonical(Path(reference['run_directory']), ROOT / '.local')
    senders, recipients = set(), set()
    for index, action in enumerate(reference['actions']):
        require(type(action) is dict and set(action) == {'sample', 'sender_config', 'recipient_config',
                'request_file', 'deadline_seconds', 'depends_on'}
                and action['sample'] == ('warmup' if index == 0 else 'measured')
                and action['deadline_seconds'] == 120 and action['depends_on'] is None,
                'CONCURRENT_REFERENCE_ACTION')
        sender = canonical(Path(action['sender_config']), run_directory / 'wallet-configs', True)
        recipient = canonical(Path(action['recipient_config']), run_directory / 'wallet-configs', True)
        request = canonical(Path(action['request_file']), directory / 'private', True)
        request_value = read_json(request, 65536, True)
        require(sender.name == f's{index:02}.json'
                and recipient.name == (f'r{index:02}.json' if selected_w07 else
                                       'r00.json' if index == 0 else 'r-measured.json')
                and request == directory / f'private/request-{index}.json'
                and set(request_value) == {'address', 'amount'}
                and type(request_value['address']) is str and request_value['address']
                and request_value['amount'] == 40,
                'CONCURRENT_REFERENCE_LAYOUT')
        require(sender not in senders, 'CONCURRENT_REFERENCE_LAYOUT')
        senders.add(sender); recipients.add(recipient)
    require(len(senders) == count + 1 and len(recipients) == (count + 1 if selected_w07 else 2)
            and not senders.intersection(recipients)
            and len(senders | recipients) == (2 * (count + 1) if selected_w07 else count + 3),
            'CONCURRENT_REFERENCE_LAYOUT')
    setup = read_json(directory / 'driver/setup/trace.json', private=True)
    empty_checks = ([{'phase': 'before_warmup', 'representative_index': i} for i in range(count + 1)]
                    + [{'phase': 'after_warmup', 'representative_index': i} for i in range(1, count + 1)]
                    if selected_w07 else [{'phase': 'before_warmup', 'representative_index': 0},
                        {'phase': 'before_warmup', 'representative_index': 1},
                        {'phase': 'after_warmup', 'representative_index': 1}])
    setup_provenance_fields = {'executing_binary_sha256', 'embedded_source_sha256', 'compiler_and_features'}
    require(setup_provenance_fields.issubset(provenance), 'CONCURRENT_SETUP_V2')
    require(set(setup) == {'schema', 'state', 'clock', 'run_id', 'run_manifest_sha256', 'mode', 'provenance',
            'bounds', 'setup_commands', 'recipient_empty_checks', 'actions', 'summary'}
            and setup['schema'] == 'cec-concurrent-load-setup-v2' and setup['state'] == 'PASS'
            and setup['clock'] == 'single-process-Instant-origin-nanoseconds'
            and setup['run_id'] == run_id and setup['run_manifest_sha256'] == manifest_hash
            and setup['mode'] == mode
            and setup['provenance'] == {key: provenance[key] for key in setup_provenance_fields}
            and setup['bounds'] == {'warmup': 1, 'measured': count, 'setup_is_measured': False}
            and setup['recipient_empty_checks'] == empty_checks
            and type(setup['setup_commands']) is list and type(setup['actions']) is list
            and len(setup['actions']) == count + 1 and setup['summary'] is None,
            'CONCURRENT_SETUP_V2')
    action_fields = {'sample', 'depends_on', 'started_ns', 'deadline_ns', 'finished_ns', 'outcome',
        'failure_code', 'tx_id_hex', 'attempted', 'exact_retries', 'poll_count', 'in_flight_command',
        'offsets_ns', 'commands', 'polls', 'artifact_sha256', 'artifact_bytes', 'checkpoint'}
    offset_fields = {'pending_journal_complete', 'admission_reported', 'rc_strictly_verified',
        'pc_strictly_verified', 'native_recipient_verified', 'final_verified',
        'checkpoint_inclusion_verified', 'target_notes_spendable', 'dependent_input_consumption_verified'}
    byte_fields = {'payment', 'reserve_certificate', 'publish_certificate', 'receipt'}
    for index, action in enumerate(setup['actions']):
        require(type(action) is dict and set(action) == action_fields
                and action['sample'] == ('warmup' if index == 0 else 'measured')
                and action['depends_on'] is None and type(action['offsets_ns']) is dict
                and set(action['offsets_ns']) == offset_fields and type(action['artifact_bytes']) is dict
                and set(action['artifact_bytes']) == byte_fields, 'CONCURRENT_SETUP_V2')
        if index:
            require(action == {'sample': 'measured', 'depends_on': None, 'started_ns': None,
                'deadline_ns': None, 'finished_ns': None, 'outcome': 'NOT_STARTED', 'failure_code': None,
                'tx_id_hex': None, 'attempted': False, 'exact_retries': 0, 'poll_count': 0,
                'in_flight_command': None, 'offsets_ns': dict.fromkeys(offset_fields), 'commands': [],
                'polls': [], 'artifact_sha256': {}, 'artifact_bytes': dict.fromkeys(byte_fields),
                'checkpoint': None}, 'CONCURRENT_SETUP_V2')
            continue
        observed = [action[name] for name in ('started_ns', 'finished_ns', 'deadline_ns')]
        require(all(type(value) is int for value in observed) and 0 <= observed[0] <= observed[1] <= observed[2]
                and action['outcome'] == 'PASS' and action['failure_code'] is None
                and type(action['tx_id_hex']) is str and re.fullmatch('[0-9a-f]{64}', action['tx_id_hex'])
                and action['attempted'] is True and type(action['exact_retries']) is int
                and 0 <= action['exact_retries'] <= 2 and type(action['poll_count']) is int
                and 0 <= action['poll_count'] <= 120 and action['in_flight_command'] is None
                and type(action['commands']) is list and action['commands']
                and type(action['polls']) is list and type(action['artifact_sha256']) is dict
                and all(type(name) is str and re.fullmatch('[a-z_]{1,64}', name)
                        and type(value) is str and re.fullmatch('[0-9a-f]{64}', value)
                        for name, value in action['artifact_sha256'].items())
                and all(value is None or type(value) is int and 0 < value <= 2**63 - 1
                        for value in action['artifact_bytes'].values())
                and type(action['checkpoint']) is dict
                and action['offsets_ns']['dependent_input_consumption_verified'] is None,
                'CONCURRENT_SETUP_V2')
        required_offsets = {'pending_journal_complete', 'admission_reported', 'final_verified',
            'checkpoint_inclusion_verified', 'target_notes_spendable'}
        if mode == 'cec':
            required_offsets |= {'rc_strictly_verified', 'pc_strictly_verified', 'native_recipient_verified'}
        require(all(type(action['offsets_ns'][name]) is int
                    and observed[0] <= action['offsets_ns'][name] <= observed[2]
                    for name in required_offsets)
                and all(value is None or type(value) is int and 0 <= value <= observed[2]
                        for value in action['offsets_ns'].values()), 'CONCURRENT_SETUP_V2')
    return {'reference': reference, 'reference_sha256': sha(reference_path),
            'setup': setup, 'setup_sha256': sha(directory / 'driver/setup/trace.json')}


def validate_v3_resource(directory, bridge, run_id, *, w07=None, w08=False):
    resource = read_json(directory / 'resources.json', MAX_RESOURCE_JSON, True)
    fields = {'schema', 'cgroup_io_mode', 'run_id', 'scope', 'process_observations',
            'node_metric_observations', 'storage_observations', 'native_storage_observations',
            'network_accounting', 'clock_ticks_per_second', 'storage_before', 'limitations',
            'boot_id', 'time_namespace_inode', 'monotonic_origin_ns'}
    if w07 is not None and type(w07) is W07VerifiedEvidence:
        fields.add('lifecycle_task_io')
        require(resource.get('lifecycle_task_io') == w07.lifecycle, 'W07_RESOURCE_LIFECYCLE_JOIN')
    if w08:
        require(w07 is None, 'W08_RESOURCE_SCOPE')
        if 'lifecycle_task_io' in resource:
            fields.add('lifecycle_task_io')
            require(type(resource['lifecycle_task_io']) is dict and resource['lifecycle_task_io'].get('complete') is True,
                    'W08_RESOURCE_LIFECYCLE_INCOMPLETE')
    elif w07 is None and 'lifecycle_task_io' in resource:
        # Ordinary v3 shutdown appends the same actual terminal wait ledger.
        # Sampled evidence remains bound independently; export authenticates
        # this complete ledger against the supervisor's retained accounting.
        fields.add('lifecycle_task_io')
        require(type(resource['lifecycle_task_io']) is dict and resource['lifecycle_task_io'].get('complete') is True,
                'RESOURCE_V3_LIFECYCLE_INCOMPLETE')
    require(set(resource) == fields
            and resource['schema'] == ('cec-concurrent-resource-observations-v8' if w07 is None else W07_RESOURCE_SCHEMA)
            and resource['run_id'] == run_id and type(resource['boot_id']) is str and resource['boot_id']
            and type(resource['time_namespace_inode']) is int and resource['time_namespace_inode'] > 0
            and type(resource['monotonic_origin_ns']) is int and 0 <= resource['monotonic_origin_ns'] < 2**64
            and resource['boot_id'] == bridge['boot_id']
            and resource['time_namespace_inode'] == bridge['time_namespace_inode']
            and resource['monotonic_origin_ns'] <= bridge['monotonic_before_ns'], 'RESOURCE_V8_IDENTITY')
    base = {'elapsed_ns', 'nodes', 'sample_finished_elapsed_ns'}
    periodic, boundary_count = [], 0
    for row in resource['node_metric_observations']:
        require(type(row) is dict and set(row) in (base, base | {'sequence', 'scheduled_elapsed_ns'})
                and all(type(row[name]) is int and 0 <= row[name] < 2**64
                        for name in ('elapsed_ns', 'sample_finished_elapsed_ns'))
                and row['elapsed_ns'] <= row['sample_finished_elapsed_ns'], 'RESOURCE_V8_SAMPLE')
        if set(row) == base:
            boundary_count += 1
        else:
            require(type(row['sequence']) is int and row['sequence'] == len(periodic) + 1
                    and type(row['scheduled_elapsed_ns']) is int
                    and 0 <= row['scheduled_elapsed_ns'] <= row['elapsed_ns'], 'RESOURCE_V8_PERIODIC_SEQUENCE')
            if periodic:
                require(row['scheduled_elapsed_ns'] == periodic[-1]['sample_finished_elapsed_ns'] + 5_000_000_000,
                        'RESOURCE_V8_PERIODIC_CADENCE')
            periodic.append(row)
    require(boundary_count == 2 and periodic, 'RESOURCE_V8_SAMPLE_POPULATION')
    if w07 is not None:
        validate_w07_resource(resource, bridge, w07)
    resource_hash = sha(directory / 'resources.json')
    if w08 or w07 is None:
        # The coordinator appends its actual terminal wait4 accounting later.
        # Bind unchanged sampled observations across that owned finalization;
        # the exporter separately authenticates the complete final file/ledger.
        resource_hash = hashlib.sha256(resource_bytes({k: v for k, v in resource.items()
                                                       if k != 'lifecycle_task_io'})).hexdigest()
    if type(w07) is W07VerifiedEvidence:
        closed = w07.events[4]['event']
        measured_path = canonical(Path(w07.event_directory) / closed['terminal_resources']['path'],
                                  Path(w07.event_directory), True)
        measured = read_json(measured_path, MAX_RESOURCE_JSON, True)
        require({k: v for k, v in resource.items() if k != 'lifecycle_task_io'} == measured
                and measured['network_accounting']['status'] == 'COMPLETE', 'W07_MEASURED_RESOURCE_JOIN')
        origin = resource['monotonic_origin_ns']
        finishes = [r['sample_finished_elapsed_ns'] for r in resource['process_observations']]
        finishes += [r['sample_finished_elapsed_ns'] for r in resource['node_metric_observations']]
        finishes += [int(r['finished_ns']) for r in resource['native_storage_observations']['samples']]
        require(all(origin + at <= closed['at_ns'] for at in finishes), 'W07_CLOSURE_CLOCK')
        resource_hash = sha(measured_path)
        require(resource_hash == closed['terminal_resources']['sha256'], 'W07_MEASURED_RESOURCE_JOIN')
    return {'resource': resource, 'resources_sha256': resource_hash, 'periodic_samples': len(periodic)}


def validate_v3_census(census, actions, summary_census, journals, mode, reference, *, w07=None):
    fields = {'assigned_indices', 'scheduler_rejected', 'issuer_terminal_without_task',
        'task_received_indices', 'task_received_late_nonactivated', 'activated_indices',
        'task_received_activated_terminal'}
    require(type(census) is dict and set(census) == fields and summary_census == census,
            'CONCURRENT_ACTION_CENSUS')
    count = len(actions)
    sets = {name: index_array(census[name], count) for name in fields}
    assigned = set(range(1, count + 1))
    leaves = [sets['scheduler_rejected'], sets['issuer_terminal_without_task'],
              sets['task_received_late_nonactivated'], sets['task_received_activated_terminal']]
    require(sets['assigned_indices'] == assigned
            and set().union(*leaves) == assigned
            and sum(map(len, leaves)) == count
            and sets['task_received_indices']
                == sets['task_received_late_nonactivated'] | sets['task_received_activated_terminal']
            and sets['activated_indices'] == sets['task_received_activated_terminal'],
            'CONCURRENT_ACTION_CENSUS')
    derived = {name: set() for name in fields - {'assigned_indices', 'task_received_indices', 'activated_indices'}}
    received, activated = set(), set()
    for action in actions:
        index = action['index']
        observation = journals['observations'][index]
        enqueued = observation['observation_enqueue_bracket']
        dequeued = observation['observation_dequeued_ns']
        if action['enqueue_bracket'][2] is False:
            require(action['dequeued_ns'] is None and action['prepared'] is None
                    and observation['observation_queue_intent_ns'] is None and enqueued is None
                    and dequeued is None and action['outcome'] == 'CLIENT_QUEUE_FULL',
                    'CONCURRENT_ACTION_CENSUS')
            derived['scheduler_rejected'].add(index)
        elif dequeued is None:
            prepared_matches = (action['outcome'] == 'PREPARED_NOT_SUBMITTED' and action['prepared'] is not None
                or action['outcome'] in {'LOCAL_REJECTED', 'NOT_DISPATCHED_BEFORE_DEADLINE'}
                    and action['prepared'] is None)
            require(action['dequeued_ns'] is not None and enqueued is None
                    and observation['observation_queue_intent_ns'] is None and prepared_matches,
                    'CONCURRENT_ACTION_CENSUS')
            derived['issuer_terminal_without_task'].add(index)
        else:
            require(action['prepared'] is not None
                    and observation['observation_queue_intent_ns'] is not None
                    and enqueued is not None and enqueued[2] is True,
                    'CONCURRENT_ACTION_CENSUS')
            received.add(index)
            if dequeued >= action['deadline_ns']:
                require(action['outcome'] == 'TIMED_OUT' and action['observer_turns'] == [],
                        'CONCURRENT_ACTION_CENSUS')
                derived['task_received_late_nonactivated'].add(index)
            else:
                activated.add(index)
                require(action['outcome'] in {'PASS', 'TIMED_OUT', 'POLL_LIMIT'}
                        and action['finished_ns'] is not None, 'CONCURRENT_ACTION_CENSUS')
                derived['task_received_activated_terminal'].add(index)
    require(received == sets['task_received_indices'] and activated == sets['activated_indices']
            and all(derived[name] == sets[name] for name in derived), 'CONCURRENT_ACTION_CENSUS')
    owners = journals['owners']
    if w07 is None:
        expected_owners = {0: 1}
    else:
        w07_context(w07)
        require(count == 6 and len({a['recipient_config'] for a in reference['actions']}) == 7,
                'W07_RECIPIENT_LAYOUT')
        expected_owners = {ordinal: index for ordinal, (_, index) in enumerate(sorted(
            (reference['actions'][i]['recipient_config'], i) for i in range(1, count + 1)))}
    require(owners['opened'] == expected_owners and set(owners['applied']) == set(expected_owners)
            and all(owners['applied'][owner] for owner in expected_owners)
            and set(owners['closed']) == set(expected_owners), 'RECIPIENT_OWNER_CENSUS')
    owner_activated, receipts = set(), set()
    for owner, representative in expected_owners.items():
        closed = owners['closed'][owner]
        active = index_array(closed['activated_indices'], count, 'RECIPIENT_OWNER_CENSUS')
        retained = index_array(closed['receipts_retained'], count, 'RECIPIENT_OWNER_CENSUS')
        require(not owner_activated.intersection(active) and not receipts.intersection(retained)
                and (w07 is None or active <= {representative} and retained <= active), 'RECIPIENT_OWNER_CENSUS')
        owner_activated.update(active); receipts.update(retained)
    expected_receipts = {action['index'] for action in actions
        if action['index'] in activated and type(action['marks'].get('native_recipient_verified')) is int}
    require(owner_activated == activated and receipts.issubset(activated)
            and (receipts == expected_receipts if mode == 'cec' else not receipts), 'RECIPIENT_OWNER_CENSUS')
    receipt_artifacts = {'receipt', 'receipt_reserve_certificate', 'receipt_publish_certificate'}
    receipt_phases = {'strict_receipt_certificates_and_exact_bytes',
                      'native_receipt_verify_and_encrypted_sync'}
    for action in actions:
        artifacts = action.get('artifacts')
        phases = action.get('phases')
        require(type(artifacts) is dict and type(phases) is list, 'RECIPIENT_OWNER_CENSUS')
        verified_receipt_phases = {phase.get('kind') for phase in phases
            if type(phase) is dict and phase.get('code') == 'VERIFIED' and phase.get('kind') in receipt_phases}
        if mode == 'cec' and action['index'] in receipts:
            require(receipt_artifacts.issubset(artifacts) and verified_receipt_phases == receipt_phases,
                    'RECIPIENT_OWNER_CENSUS')
        if mode != 'cec':
            require(receipt_artifacts.isdisjoint(artifacts)
                    and not any(type(phase) is dict and phase.get('kind') in receipt_phases for phase in phases),
                    'RECIPIENT_OWNER_CENSUS')
    measured_recipient = reference['actions'][1]['recipient_config']
    if w07 is None:
        require(all(reference['actions'][index]['recipient_config'] == measured_recipient for index in activated),
                'RECIPIENT_OWNER_CENSUS')
    return {name: len(values) for name, values in sets.items()}


def w08_uint(value, maximum=2**64 - 1, *, nullable=False):
    require(nullable and value is None or type(value) is int and 0 <= value <= maximum, 'W08_INTEGER')
    return value


def w08_bridge(value):
    fields = {'clock_name', 'boot_id', 'time_namespace_inode', 'rust_relative_marker_ns',
              'monotonic_before_ns', 'monotonic_after_ns', 'bracket_width_ns'}
    require(type(value) is dict and set(value) == fields and value['clock_name'] == 'CLOCK_MONOTONIC'
            and type(value['boot_id']) is str and re.fullmatch('[0-9a-f-]{36}', value['boot_id']),
            'W08_CLOCK_BRIDGE')
    for name in fields - {'clock_name', 'boot_id'}:
        w08_uint(value[name])
    require(value['time_namespace_inode'] > 0
            and value['monotonic_before_ns'] >= value['rust_relative_marker_ns']
            and value['monotonic_after_ns'] >= value['monotonic_before_ns']
            and value['bracket_width_ns'] == value['monotonic_after_ns'] - value['monotonic_before_ns'],
            'W08_CLOCK_BRIDGE')
    return value


def w08_node_record(value, kind):
    fields = {
        'slot': {'scheduled_mono_ns', 'deadline_mono_ns', 'admitted_mono_ns'},
        'enrolled': {'tx_id_hex', 'payment_sha256', 'enrollment_sha256', 'enrolled_mono_ns',
                     'scheduled_mono_ns', 'deadline_mono_ns'},
        'ready-action': {'tx_id_hex', 'payment_sha256', 'rc_sha256', 'publication_body_sha256',
                         'ready_mono_ns', 'target_mono_ns', 'deadline_mono_ns'},
        'event': {'sequence', 'tx_id_hex', 'kind', 'monotonic_ns', 'invocation_mono_ns', 'phase_attempt',
                  'peer_index', 'local', 'code', 'action_phase', 'reference_sha256', 'slot_occupancy',
                  'ready_waiting', 'held'},
    }
    require(kind in fields and type(value) is dict
            and set(value) == fields[kind] | {'schema', 'context_sha256', 'action'}
            and value['schema'] == 'cec-w08-node-' + kind + '-v1', 'W08_NODE_RECORD_FIELDS')
    identity(value['context_sha256']); w08_uint(value['action'], 6, nullable=kind == 'event')
    for name in fields[kind]:
        item = value[name]
        if name.endswith(('_sha256', '_hex')):
            require(kind == 'event' and item is None or identity(item) == item, 'W08_NODE_DIGEST')
        elif name.endswith('_ns'):
            w08_uint(item, nullable=kind == 'event' and name == 'invocation_mono_ns')
    if kind == 'slot':
        require(value['scheduled_mono_ns'] <= value['admitted_mono_ns'] < value['deadline_mono_ns']
                and value['deadline_mono_ns'] == value['scheduled_mono_ns'] + 120_000_000_000, 'W08_SLOT_CLOCK')
    elif kind == 'enrolled':
        require(value['scheduled_mono_ns'] <= value['enrolled_mono_ns'] < value['deadline_mono_ns'],
                'W08_ENROLLMENT_CLOCK')
    elif kind == 'ready-action':
        require(value['target_mono_ns'] == value['ready_mono_ns']
                + (0 if value['action'] == 0 else 30_000_000_000), 'W08_HOLD_CLOCK')
    else:
        w08_uint(value['sequence'], 1023)
        for name, maximum in [('phase_attempt', 2), ('peer_index', 3), ('slot_occupancy', 3), ('ready_waiting', 3), ('held', 3)]:
            w08_uint(value[name], maximum, nullable=True)
        require(value['local'] is None or type(value['local']) is bool, 'W08_NODE_LOCAL')
        require(value['code'] is None or type(value['code']) is str
                and re.fullmatch('[A-Z0-9_]{1,128}', value['code']), 'W08_NODE_CODE')
        require(value['kind'] in {'ADMITTED', 'ENROLLED', 'READY', 'RELEASE_REQUEST', 'PUBLISH_INTENT',
            'PUBLISH_CALL', 'PUBLISH_RESULT', 'PHASE_RESULT', 'COLLECTOR_START', 'COLLECTOR_RESULT',
            'EXPIRED', 'CANCELLED', 'SETTLED', 'FAULT'} and value['action_phase'] in
            {None, 'scheduled', 'queued', 'acquiring', 'ready_waiting', 'held', 'dispatching', 'released', 'expired', 'cancelled'},
            'W08_NODE_EVENT_KIND')
        require(value['invocation_mono_ns'] is None or value['kind'] in {'PUBLISH_CALL', 'PUBLISH_RESULT'}
                and value['invocation_mono_ns'] <= value['monotonic_ns'], 'W08_INVOCATION_CLOCK')
    return value


def validate_w08_observation(value):
    fields = {
        'intent': {'action', 'operation', 'sha256'},
        'persisted': {'action', 'operation', 'sha256', 'monotonic_ns'},
        'node': {'sha256', 'event'}, 'granted': {'slot'},
        'ready_observed': {'ready', 'sha256'}, 'enrolled_observed': {'enrolled', 'sha256'},
        'work': {'action', 'started', 'monotonic_ns'},
        'policy': {'monotonic_ns', 'occupancy', 'held', 'ready_waiting', 'actions'},
        'closeout': {'actual_local_work_inflight', 'node_process_closeout_required', 'unresolved_node_calls'},
        'recipient_closeout': {'received', 'late_nonactivated', 'activated', 'terminal'},
    }
    require(type(value) is dict and value.get('kind') in fields
            and set(value) == fields[value['kind']] | {'kind'}, 'W08_OBSERVATION_FIELDS')
    kind = value['kind']
    if 'sha256' in value:
        identity(value['sha256'])
    if 'monotonic_ns' in value:
        w08_uint(value['monotonic_ns'])
    if kind in {'intent', 'persisted'}:
        w08_uint(value['action'], 6, nullable=True)
        require(value['operation'] in {'offer', 'enrollment', 'release', 'cancel', 'cancel_all', 'settled'}
                and (value['action'] is None) == (value['operation'] == 'cancel_all'), 'W08_REQUEST_KIND')
    elif kind == 'node':
        w08_node_record(value['event'], 'event')
    elif kind in {'granted', 'ready_observed', 'enrolled_observed'}:
        name, record_kind = {'granted': ('slot', 'slot'), 'ready_observed': ('ready', 'ready-action'),
                             'enrolled_observed': ('enrolled', 'enrolled')}[kind]
        w08_node_record(value[name], record_kind)
    elif kind == 'work':
        require(w08_uint(value['action'], 6) > 0 and type(value['started']) is bool, 'W08_WORK_FIELDS')
    elif kind == 'policy':
        for name in ('occupancy', 'held', 'ready_waiting'):
            w08_uint(value[name], 3)
        require(value['held'] + value['ready_waiting'] <= value['occupancy']
                and type(value['actions']) is list and len(value['actions']) == 6, 'W08_POLICY_CENSUS')
        clocks = {'scheduled_mono_ns', 'deadline_mono_ns', 'offered_mono_ns', 'slot_mono_ns',
                  'ready_mono_ns', 'hold_mono_ns', 'target_mono_ns', 'expired_mono_ns',
                  'cancelled_mono_ns', 'released_mono_ns'}
        for index, row in enumerate(value['actions'], 1):
            require(type(row) is dict and set(row) == clocks | {'action', 'phase', 'cancel_reason', 'attempts'}
                    and type(row['action']) is int and row['action'] == index
                    and row['phase'] in {'Scheduled', 'Queued', 'Acquiring', 'ReadyWaiting', 'Held',
                        'Dispatching', 'Released', 'Expired', 'Cancelled'}
                    and type(row['attempts']) is list and len(row['attempts']) <= 3, 'W08_POLICY_ACTIONS')
            for name in clocks:
                w08_uint(row[name], nullable=name not in {'scheduled_mono_ns', 'deadline_mono_ns'})
            require(row['deadline_mono_ns'] == row['scheduled_mono_ns'] + 120_000_000_000,
                    'W08_POLICY_DEADLINE')
            require(row['cancel_reason'] is None or type(row['cancel_reason']) is str
                    and re.fullmatch('[A-Z][A-Z0-9_]{0,127}', row['cancel_reason']), 'W08_POLICY_CODE')
            for attempt in row['attempts']:
                require(type(attempt) is dict and set(attempt) == {'intent_mono_ns', 'finished_mono_ns',
                    'dispatched_mono_ns', 'error'}, 'W08_POLICY_ATTEMPT')
                for name in ('intent_mono_ns', 'finished_mono_ns', 'dispatched_mono_ns'):
                    w08_uint(attempt[name], nullable=name != 'intent_mono_ns')
                require(attempt['error'] is None or type(attempt['error']) is str
                        and re.fullmatch('[A-Z][A-Z0-9_]{0,127}', attempt['error']), 'W08_POLICY_CODE')
    elif kind == 'closeout':
        require(value['actual_local_work_inflight'] is False
                and type(value['node_process_closeout_required']) is bool
                and w08_uint(value['unresolved_node_calls'], 1024) == 0, 'W08_WORK_CLOSEOUT')
    elif kind == 'recipient_closeout':
        sets = {name: index_array(value[name], 6) for name in fields[kind]}
        require(sets['received'] == sets['late_nonactivated'] | sets['activated']
                and not sets['late_nonactivated'] & sets['activated']
                and sets['activated'] == sets['terminal'], 'W08_RECIPIENT_CLOSEOUT')
    return value


def validate_w08_census(census, actions, summary_census, journals):
    names = {'assigned_indices', 'scheduler_rejected', 'issuer_terminal_without_task', 'task_received_indices',
             'task_received_late_nonactivated', 'activated_indices', 'task_received_activated_terminal'}
    require(type(census) is dict and set(census) == names | {'schema', 'recipient_layout'}
            and census['schema'] == 'cec-w08-independent-recipient-census-v1'
            and census['recipient_layout'] == 'independent action recipients; wallet dropped before recipient closeout'
            and census == summary_census and len(actions) == 6, 'W08_CENSUS_FIELDS')
    sets = {name: index_array(census[name], 6) for name in names}
    derived = {name: set() for name in names}
    derived['assigned_indices'] = set(range(1, 7))
    for action in actions:
        index = action['index']; observation = journals['observations'][index]
        require(action['offered_ns'] is not None and action['dequeued_ns'] is not None
                and action['enqueue_bracket'][2] is True and action['finished_ns'] is not None, 'W08_TERMINAL_OFFER')
        queued = observation['observation_enqueue_bracket']; dequeued = observation['observation_dequeued_ns']
        if queued is None:
            require(observation['observation_queue_intent_ns'] is None and dequeued is None
                    and ((action['outcome'] == 'PREPARED_NOT_SUBMITTED' and action['prepared'] is not None)
                         or (action['outcome'] == 'NOT_DISPATCHED_BEFORE_DEADLINE' and action['prepared'] is None)),
                    'W08_ISSUER_TERMINAL')
            derived['issuer_terminal_without_task'].add(index)
        else:
            require(queued[2] is True and dequeued is not None and action['prepared'] is not None
                    and observation['observation_queue_intent_ns'] is not None
                    and action['outcome'] in {'PASS', 'TIMED_OUT', 'POLL_LIMIT'}, 'W08_RECIPIENT_TERMINAL')
            derived['task_received_indices'].add(index)
            if dequeued >= action['deadline_ns']:
                require(action['outcome'] == 'TIMED_OUT' and action['observer_turns'] == [], 'W08_LATE_RECIPIENT')
                derived['task_received_late_nonactivated'].add(index)
            else:
                derived['activated_indices'].add(index); derived['task_received_activated_terminal'].add(index)
    require(sets == derived, 'W08_CENSUS_JOIN')
    closeouts = [row for row in journals['w08'] if row['kind'] == 'recipient_closeout']
    require(len(closeouts) == 1 and all(set(closeouts[0][key]) == sets[name] for key, name in
        [('received', 'task_received_indices'), ('late_nonactivated', 'task_received_late_nonactivated'),
         ('activated', 'activated_indices'), ('terminal', 'task_received_activated_terminal')]), 'W08_RECIPIENT_JOURNAL_JOIN')
    return {name: len(values) for name, values in sets.items()}


def validate_w08_join(directory, plan, trace, summary, journals):
    context = trace['w08_context']
    require(type(context) is dict and set(context) == {'schema', 'node_context_sha256', 'node_ready',
        'node_started', 'clock_bridge', 'arrival_start_mono_ns', 'authority', 'slot_capacity', 'hold_ns',
        'max_attempts', 'slot_occupancy_is_actual_work_stopped', 'dispatch_boundary'}
        and context['schema'] == 'cec-w08-driver-context-v1'
        and context['slot_capacity'] == 3 and context['hold_ns'] == 30_000_000_000
        and context['max_attempts'] == 3 and context['slot_occupancy_is_actual_work_stopped'] is False
        and context['dispatch_boundary'] == 'ordinary request invocation, not first wire byte'
        and summary.get('w08_context') == context and summary.get('w08_observations') == trace['w08_observations']
        and trace['w08_observations'] == journals['w08'], 'W08_CONTEXT_JOIN')
    for name in ('slot_capacity', 'hold_ns', 'max_attempts'):
        w08_uint(context[name])
    bridge = w08_bridge(context['clock_bridge']); later = w08_bridge(trace['clock_bridge'])
    require(bridge['boot_id'] == later['boot_id'] and bridge['time_namespace_inode'] == later['time_namespace_inode']
            and bridge['monotonic_after_ns'] <= later['monotonic_before_ns']
            and bridge['rust_relative_marker_ns'] <= later['rust_relative_marker_ns']
            and max(b['monotonic_before_ns'] - b['rust_relative_marker_ns'] for b in (bridge, later))
                <= min(b['monotonic_after_ns'] - b['rust_relative_marker_ns'] for b in (bridge, later)),
            'W08_COMMON_CLOCK_ORIGIN')
    epoch = w08_uint(context['arrival_start_mono_ns'])
    upper = epoch - bridge['monotonic_before_ns'] + bridge['rust_relative_marker_ns']
    lower = epoch - bridge['monotonic_after_ns'] + bridge['rust_relative_marker_ns']
    require(0 <= lower <= upper and trace['arrival_start_ns'] == upper
            and trace['arrival_window_end_ns'] == lower + 60_000_000_000
            and trace['global_drain_deadline_ns'] == lower + 180_000_000_000, 'W08_CONSERVATIVE_WINDOW')
    reference_path = canonical(Path(plan['reference_plan_file']), directory / 'private', True)
    require(reference_path == directory / 'private/reference-plan.json', 'W08_REFERENCE_PATH')
    reference = read_json(reference_path, 65536, True)
    require(set(reference) == {'schema', 'run_directory', 'run_id', 'run_manifest_sha256', 'output_directory',
        'poll_interval_ms', 'max_polls_per_action', 'artifact_timeout_ms', 'max_exact_retries', 'actions'}
        and reference['schema'] == 'cec-wallet-end-to-end-plan-v1'
        and reference['run_id'] == trace['run_id'] and reference['run_manifest_sha256'] == trace['run_manifest_sha256']
        and reference['output_directory'] == str(directory / 'driver')
        and (reference['poll_interval_ms'], reference['max_polls_per_action'], reference['artifact_timeout_ms'],
             reference['max_exact_retries']) == (1000, 120, 2000, 2)
        and type(reference['actions']) is list and len(reference['actions']) == 7, 'W08_REFERENCE_FIELDS')
    run_path = canonical(Path(reference['run_directory']), ROOT / '.local')
    for index, action in enumerate(reference['actions']):
        require(set(action) == {'sample', 'sender_config', 'recipient_config', 'request_file', 'deadline_seconds', 'depends_on'}
                and action['sample'] == ('warmup' if index == 0 else 'measured')
                and type(action['deadline_seconds']) is int and action['deadline_seconds'] == 120
                and action['depends_on'] is None, 'W08_REFERENCE_ACTION')
        for role, field in [('s', 'sender_config'), ('r', 'recipient_config')]:
            require(canonical(Path(action[field]), run_path / 'wallet-configs', True)
                    == run_path / f'wallet-configs/{role}{index:02}.json', 'W08_INDEPENDENT_WALLETS')
        request = canonical(Path(action['request_file']), directory / 'private', True)
        require(request == directory / f'private/request-{index}.json', 'W08_REQUEST_PATH')
        value = read_json(request, 65536, True)
        require(set(value) == {'address', 'amount'} and type(value['address']) is str and value['address']
                and type(value['amount']) is int and value['amount'] == 40, 'W08_REQUEST_SHAPE')
    cec = trace['mode'] == 'cec'; gate = run_path / 'w08-node-gate/v000'
    require(context['authority'] == ('CEC_NODE_PURE_POLICY' if cec else 'BFT_DRIVER_PURE_POLICY'), 'W08_AUTHORITY')
    def read_gate(name, expected=None, digest=None):
        path = canonical(gate / name, gate, True); value = read_json(path, 1024**2, True)
        require(expected is None or value == expected, 'W08_GATE_RECORD_CHANGED')
        require(digest is None or sha(path) == digest, 'W08_GATE_RECORD_DIGEST')
        return value
    if cec:
        gate_context = read_gate('context.json', digest=identity(context['node_context_sha256']))
        require(gate_context['run_directory'] == str(run_path) and gate_context['run_id'] == trace['run_id']
                and gate_context['manifest_sha256'] == trace['run_manifest_sha256']
                and gate_context['kind'] == trace['kind'] and gate_context['mode'] == 'cec'
                and gate_context['operator_id'] == 'v000' and gate_context['signer_index'] == 0, 'W08_GATE_RUN_JOIN')
        ready = read_gate('node-ready.json', context['node_ready'])
        require(set(ready) == {'schema', 'context_sha256', 'pid', 'process_start_ticks', 'clock_name', 'monotonic_ns', 'pure_policy_sha256'}
                and ready['schema'] == 'cec-w08-node-ready-v1' and ready['context_sha256'] == context['node_context_sha256']
                and ready['clock_name'] == 'CLOCK_MONOTONIC'
                and ready['pure_policy_sha256'] == trace['provenance']['w08_policy_sha256']
                and w08_uint(ready['pid'], 2**32 - 1) > 0 and w08_uint(ready['process_start_ticks']) > 0
                and w08_uint(ready['monotonic_ns']) <= epoch, 'W08_NODE_READY_JOIN')
        started = read_gate('started.json', context['node_started'])
        require(set(started) == {'schema', 'context_sha256', 'setup_sha256', 'warmup_complete_sha256',
            'started_mono_ns', 'arrival_start_mono_ns', 'arrival_end_mono_ns', 'drain_deadline_mono_ns'}
            and started['schema'] == 'cec-w08-node-started-v1' and started['context_sha256'] == context['node_context_sha256']
            and started['setup_sha256'] == sha(directory / 'driver/setup/trace.json')
            and started['warmup_complete_sha256'] == sha(gate / 'completed-00.json')
            and w08_uint(started['started_mono_ns']) + 100_000_000 == epoch
            and started['arrival_start_mono_ns'] == epoch and started['arrival_end_mono_ns'] == epoch + 60_000_000_000
            and started['drain_deadline_mono_ns'] == epoch + 180_000_000_000, 'W08_NODE_STARTED_JOIN')
    else:
        require(context['node_context_sha256'] is None and context['node_ready'] is None
                and context['node_started'] is None and not gate.exists(), 'W08_CONTROL_NO_GATE')
    active, requests, node_count, closeouts = set(), {}, 0, 0
    calls, collectors = {}, set()
    for observation in journals['w08']:
        kind = observation['kind']
        if kind == 'work':
            index = observation['action']
            if observation['started']:
                require(not closeouts and index not in active and len(active) < 3, 'W08_ACTUAL_WORK_CENSUS'); active.add(index)
            else:
                require(index in active, 'W08_ACTUAL_WORK_CENSUS'); active.remove(index)
        elif kind in {'intent', 'persisted'}:
            require(cec, 'W08_CONTROL_NODE_REQUEST')
            key = (observation['operation'], observation['action'])
            if kind == 'intent':
                require(key not in requests, 'W08_DUPLICATE_REQUEST'); requests[key] = observation['sha256']
            else:
                require(requests.pop(key, None) == observation['sha256'], 'W08_REQUEST_WITHOUT_INTENT')
                prefix = {'offer': 'offer', 'enrollment': 'action', 'release': 'release', 'cancel': 'cancel',
                          'cancel_all': 'cancel-all', 'settled': 'settled'}[key[0]]
                name = prefix + ('' if key[1] is None else f'-{key[1]:02}') + '.json'
                value = read_gate(name, digest=observation['sha256'])
                require(value['context_sha256'] == context['node_context_sha256']
                        and (key[1] is None or value.get('action') == key[1]), 'W08_REQUEST_CONTEXT')
        elif kind in {'node', 'granted', 'ready_observed', 'enrolled_observed'}:
            require(cec, 'W08_CONTROL_NODE_OBSERVATION')
            key = {'node': 'event', 'granted': 'slot', 'ready_observed': 'ready', 'enrolled_observed': 'enrolled'}[kind]
            value = observation[key]
            require(value['context_sha256'] == context['node_context_sha256'], 'W08_OBSERVATION_CONTEXT')
            if kind != 'node' and value['action'] > 0:
                action = trace['actions'][value['action'] - 1]
                scheduled = epoch + (value['action'] - 1) * 10_000_000_000
                require(value['deadline_mono_ns'] == scheduled + 120_000_000_000, 'W08_ORIGINAL_NODE_CUTOFF')
                if kind == 'granted':
                    require(value['scheduled_mono_ns'] == scheduled, 'W08_SLOT_ORIGINAL_OFFER')
                else:
                    require(value['tx_id_hex'] == action['tx_id_hex'] and type(action['prepared']) is dict
                            and value['payment_sha256'] == action['prepared']['sha256'], 'W08_PREPARED_PAYMENT_JOIN')
            if kind == 'ready_observed':
                for prefix, field in [('payment', 'payment_sha256'), ('rc', 'rc_sha256'), ('publish', 'publication_body_sha256')]:
                    artifact = canonical(gate / f'{prefix}-{value["action"]:02}.bin', gate, True)
                    require(0 < regular(artifact, True).st_size <= 16 * 1024**2
                            and sha(artifact) == value[field], 'W08_EXACT_READY_ARTIFACT_BYTES')
            if kind == 'node':
                require(value['sequence'] == node_count, 'W08_NODE_EVENT_SEQUENCE')
                require(value['kind'] != 'FAULT', 'W08_NODE_FAULT_IN_COMPLETE_COLLECTION')
                name = f'event-{node_count:04}.json'; node_count += 1
                action_key = (value['action'], value['tx_id_hex'])
                call_key = (*action_key, value['phase_attempt'], value['peer_index'], value['local'])
                if value['kind'] in {'COLLECTOR_START', 'COLLECTOR_RESULT', 'PUBLISH_INTENT', 'PUBLISH_CALL', 'PUBLISH_RESULT'}:
                    require(value['action'] is not None and value['tx_id_hex'] is not None, 'W08_NODE_WORK_IDENTITY')
                    if value['kind'].startswith('COLLECTOR_'):
                        require(all(value[name] is None for name in ('phase_attempt', 'peer_index', 'local', 'invocation_mono_ns')),
                                'W08_COLLECTOR_IDENTITY')
                    else:
                        require(all(value[name] is not None for name in ('phase_attempt', 'peer_index', 'local')),
                                'W08_PUBLICATION_IDENTITY')
                if value['kind'] == 'COLLECTOR_START':
                    require(action_key not in collectors, 'W08_COLLECTOR_REENTRY'); collectors.add(action_key)
                elif value['kind'] == 'COLLECTOR_RESULT':
                    require(action_key in collectors, 'W08_COLLECTOR_RESULT_WITHOUT_START'); collectors.remove(action_key)
                elif value['kind'] == 'PUBLISH_INTENT':
                    require(call_key not in calls, 'W08_PUBLICATION_REENTRY'); calls[call_key] = None
                elif value['kind'] == 'PUBLISH_CALL':
                    require(call_key in calls and calls[call_key] is None and value['invocation_mono_ns'] is not None,
                            'W08_PUBLICATION_WITHOUT_INTENT'); calls[call_key] = value['invocation_mono_ns']
                elif value['kind'] == 'PUBLISH_RESULT':
                    require(call_key in calls and calls[call_key] == value['invocation_mono_ns'], 'W08_PUBLICATION_RESULT')
                    del calls[call_key]
            else:
                name = f'{key}-{value["action"]:02}.json'
            read_gate(name, value, observation.get('sha256'))
        elif kind == 'policy':
            require(not cec, 'W08_CEC_DRIVER_POLICY')
        elif kind == 'closeout':
            require(not closeouts and not active and not requests and not calls and not collectors
                    and observation['node_process_closeout_required'] is cec, 'W08_COLLECTION_CLOSEOUT')
            closeouts += 1
    require(closeouts == 1 and not active and not requests and not calls and not collectors, 'W08_COLLECTION_INCOMPLETE')
    counts = validate_w08_census(trace['producer_recipient_census'], trace['actions'],
                               summary.get('producer_recipient_census'), journals)
    resources = validate_v3_resource(directory, later, trace['run_id'], w08=True)
    return {'reference_sha256': sha(reference_path), 'setup_sha256': sha(directory / 'driver/setup/trace.json'),
        'resource_observations_sha256': resources['resources_sha256'], 'periodic_samples': resources['periodic_samples'],
        'producer_recipient_counts': counts, 'node_events_observed': node_count,
        'node_context_sha256': context['node_context_sha256'], 'process_closeout': 'EXTERNAL_CENSUS_REQUIRED'}


def w08_gate_closeout(run_path, context_sha256):
    """Recorded node return is not process closure; callers retain wait4 authority."""
    gate = run_path / 'w08-node-gate/v000'
    if context_sha256 is None:
        require(not (run_path / 'w08-node-gate').exists(), 'W08_CONTROL_NO_GATE')
        return {'schema': 'cec-w08-node-closeout-observation-v1', 'gate_context_sha256': None,
                'node_return': None, 'events': [], 'process_closure_authority': 'OWNED_PID_WAIT4_CENSUS'}
    identity(context_sha256)
    require(sha(canonical(gate / 'context.json', gate, True)) == context_sha256, 'W08_CLOSEOUT_CONTEXT')
    events = []
    for path in sorted(gate.glob('event-*.json')):
        require(path.name == f'event-{len(events):04}.json' and len(events) < 1024, 'W08_FINAL_EVENT_SEQUENCE')
        event = w08_node_record(read_json(canonical(path, gate, True), 65536, True), 'event')
        require(event['sequence'] == len(events) and event['context_sha256'] == context_sha256, 'W08_FINAL_EVENT_CONTEXT')
        events.append({'path': str(path.relative_to(run_path)), 'sha256': sha(path)})
    node_return = None
    path = gate / 'closed.json'
    if os.path.lexists(path):
        value = read_json(canonical(path, gate, True), 65536, True)
        require(type(value) is dict and set(value) == {'schema', 'context_sha256', 'closed_mono_ns',
            'runtime_code', 'cleanup_scope', 'primary_error'}
            and value['schema'] == 'cec-w08-node-closed-v1' and value['context_sha256'] == context_sha256
            and value['cleanup_scope'] == 'RUNTIME_RETURNED_EXTERNAL_CENSUS_REQUIRED', 'W08_NODE_RETURN_FIELDS')
        w08_uint(value['closed_mono_ns'])
        for name in ('runtime_code', 'primary_error'):
            require(value[name] is None or type(value[name]) is str
                    and len(value[name].encode()) <= 4096, 'W08_NODE_RETURN_CODE')
        node_return = {'path': str(path.relative_to(run_path)), 'sha256': sha(path), 'observation': value}
    return {'schema': 'cec-w08-node-closeout-observation-v1', 'gate_context_sha256': context_sha256,
            'node_return': node_return, 'events': events, 'process_closure_authority': 'OWNED_PID_WAIT4_CENSUS'}


def validate_trace(directory, run_id, manifest_hash, mode, kind, plan_hash, provenance, *, w07=None):
    plan_path = directory / 'private/concurrent-plan.json'
    plan = read_json(plan_path, private=True)
    require(sha(plan_path) == plan_hash and plan.get('kind') == kind, 'CONCURRENT_PLAN_BINDING')
    schedule = validate_concurrent_plan(plan)
    barrier_schema = plan.get('w07_barrier', {}).get('schema') if type(plan.get('w07_barrier')) is dict else None
    enabled_w07 = barrier_schema == 'cec-w07-driver-barrier-v1'
    enabled_w06 = barrier_schema == 'cec-w06-driver-barrier-v1'
    require('w07_barrier' not in plan or enabled_w07 or enabled_w06, 'DRIVER_BARRIER_SCHEMA')
    require(enabled_w07 == (w07 is not None), 'W07_TRACE_CONTEXT_REQUIRED')
    if enabled_w07:
        w07_context(w07, run_id, mode)
    version = {'cec-concurrent-load-plan-v1': 'v1', 'cec-concurrent-load-plan-v2': 'v2',
               'cec-concurrent-load-plan-v3': 'v3', 'cec-concurrent-load-plan-v4': 'v4'}[schedule['schema']]
    count, spacing, drain = schedule['measured_actions'], schedule['arrival_interval_ms'] * 1000000, schedule['drain_seconds'] * 1000000000
    trace = read_json(directory / 'driver/trace.json', private=True)
    summary = read_json(directory / 'driver/summary.json', private=True)
    trace_fields = {'schema', 'state', 'clock', 'run_id', 'run_manifest_sha256', 'mode', 'kind',
            'plan_sha256', 'provenance', 'bounds', 'arrival_start_ns', 'arrival_window_end_ns',
            'global_drain_deadline_ns', 'finished_ns', 'role_sequences', 'role_recorded_ns', 'completed_roles',
            'actions', 'history', 'role_phases', 'failures', 'journal_event_count', 'journal_deliveries'}
    if version in ('v3', 'v4'):
        trace_fields |= {'clock_bridge', 'producer_recipient_census'}
    if version == 'v4':
        trace_fields |= {'w08_context', 'w08_observations'}
    if enabled_w07:
        trace_fields.add('w07_release')
    if enabled_w06:
        trace_fields.add('w06_release')
    require(enabled_w07 or 'w07_release' not in summary, 'W07_UNEXPECTED_RELEASE')
    require(enabled_w06 or 'w06_release' not in summary, 'W06_UNEXPECTED_RELEASE')
    require(set(trace) == trace_fields, 'TRACE_SCHEMA_FIELDS')
    require(trace['schema'] == 'cec-concurrent-load-trace-' + version and summary['schema'] == 'cec-concurrent-load-summary-' + version
            and trace['run_id'] == run_id and trace['run_manifest_sha256'] == manifest_hash
            and trace['mode'] == mode and trace['kind'] == summary['kind'] == kind
            and trace['plan_sha256'] == plan_hash, 'CONCURRENT_TRACE_IDENTITY')
    require(trace['provenance'] == provenance, 'TRACE_COMPILED_IDENTITY')
    w07_join = validate_w07_trace_join(directory, plan, trace, summary, provenance, w07) if enabled_w07 else None
    w06_join = validate_w06_release(directory, plan, trace, summary) if enabled_w06 else None
    expected_bounds = {'calibration_only': version == 'v1', 'measured_actions': count,
        'spacing_ns': spacing, 'per_action_limit_ns': 120000000000, 'drain_limit_ns': drain,
        'arrival_queue': count, 'observation_queue': count + 1}
    require(type(trace['bounds']) is dict and all(type(trace['bounds'].get(key)) is type(value)
            and trace['bounds'][key] == value for key, value in expected_bounds.items()), 'TRACE_PLAN_BOUNDS')
    if version in ('v3', 'v4'):
        required_bounds = {'calibration_only', 'measured_actions', 'spacing_ns', 'per_action_limit_ns',
            'drain_limit_ns', 'issuer_census_grace_ns', 'issuer_census_deadline_ns', 'observer_roles',
            'issuer_roles', 'arrival_roles', 'reducer_roles', 'rayon_threads', 'history_helpers_from_history_role',
            'native_helper_go_threads', 'whole_descendant_cpu_enforcement', 'max_polls_per_action',
            'max_history_polls', 'artifact_poll_interval_ms', 'history_poll_interval_ms',
            'max_retained_snapshots', 'event_queue', 'arrival_queue', 'observation_queue',
            'role_journal_max_bytes', 'event_max_bytes', 'trace_max_bytes', 'history_max_height',
            'history_max_bytes', 'status_is_finality', 'capacity_or_steady_state_claim',
            'artifact_timeout_ms', 'initial_shared_history'}
        require(set(trace['bounds']) == required_bounds, 'TRACE_PLAN_BOUNDS')
        if version == 'v4':
            # TraceState::new persists both fields for W08 as well as v3.
            # W08's validated reference plan fixes the artifact timeout at 2000ms.
            initial = trace['bounds']['initial_shared_history']
            require(type(trace['bounds']['artifact_timeout_ms']) is int
                    and trace['bounds']['artifact_timeout_ms'] == 2000
                    and type(initial) is dict and set(initial) == {
                        'height', 'verified_ns', 'state_hash_hex', 'native_tip_hex'}
                    and type(initial['height']) is int and 0 <= initial['height'] <= 4096
                    and type(initial['verified_ns']) is int
                    and type(trace['arrival_start_ns']) is int
                    and 0 <= initial['verified_ns'] <= trace['arrival_start_ns'] < 2**64
                    and all(type(initial[key]) is str and re.fullmatch('[0-9a-f]{64}', initial[key])
                            for key in ('state_hash_hex', 'native_tip_hex')), 'TRACE_PLAN_BOUNDS')
        bridge = trace['clock_bridge']
        require(type(bridge) is dict and set(bridge) == {'clock_name', 'boot_id', 'time_namespace_inode',
                'rust_relative_marker_ns', 'monotonic_before_ns', 'monotonic_after_ns', 'bracket_width_ns'}
                and bridge['clock_name'] == 'CLOCK_MONOTONIC' and type(bridge['boot_id']) is str and bridge['boot_id']
                and type(bridge['time_namespace_inode']) is int and bridge['time_namespace_inode'] > 0
                and all(type(bridge[name]) is int and 0 <= bridge[name] < 2**64 for name in
                    ('rust_relative_marker_ns', 'monotonic_before_ns', 'monotonic_after_ns', 'bracket_width_ns'))
                and bridge['monotonic_before_ns'] >= bridge['rust_relative_marker_ns']
                and bridge['monotonic_after_ns'] >= bridge['monotonic_before_ns']
                and bridge['bracket_width_ns'] == bridge['monotonic_after_ns'] - bridge['monotonic_before_ns'],
                'TRACE_CLOCK_BRIDGE')
    require(trace['clock'] == 'single-process-Instant-origin-nanoseconds'
            and type(trace['finished_ns']) is int and trace['finished_ns'] >= 0
            and set(trace['role_sequences']) == {'scheduler', 'issuer', 'history', 'recipient'}, 'TRACE_CLOCK_OR_ROLES')
    sequences, clocks, recorded = {}, {}, {}
    for role in ['scheduler', 'issuer', 'history', 'recipient']:
        path = directory / f'driver/{role}.jsonl'
        require(regular(path, True).st_size <= 4 * 1024**2, 'ROLE_JOURNAL_LIMIT')
        previous = 0
        records = 0
        complete = False
        with path.open('rb') as stream:
            for raw in stream:
                require(len(raw) <= 65536 and raw.endswith(b'\n'), 'PARTIAL_ROLE_RECORD')
                value = json.loads(raw, object_pairs_hook=pairs,
                    parse_constant=lambda _: (_ for _ in ()).throw(Failure('JSON_NUMBER')))
                records += 1
                require(set(value) == {'role', 'sequence', 'recorded_ns', 'event'}
                        and not complete and value['role'] == role and type(value['sequence']) is int and value['sequence'] == records
                        and type(value['recorded_ns']) is int and value['recorded_ns'] >= previous, 'ROLE_JOURNAL_ORDER')
                previous = value['recorded_ns']
                clocks[(role, records)] = previous
                recorded[(role, records)] = value
                complete = value['event']['event'] == 'complete'
        require(complete and type(trace['role_sequences'][role]) is int and trace['role_sequences'][role] == records
                and trace['role_recorded_ns'][role] == previous, 'ROLE_JOURNAL_INCOMPLETE')
        sequences[role] = records
    require(trace['state'] == summary['state'] == 'PASS' and not trace['failures']
            and sorted(trace['completed_roles']) == sorted(sequences)
            and trace['journal_event_count'] == sum(sequences.values())
            and type(trace['journal_event_count']) is int and len(trace['actions']) == count
            and type(summary['planned']) is int and summary['planned'] == count and summary['warmup'] == 1
            and summary['submission_event_census_complete'] is True, 'INCOMPLETE_DRIVER_CENSUS')
    delivered, ordered, received, role_sequence = set(), [], 0, dict.fromkeys(sequences, 0)
    for value in trace['journal_deliveries']:
        key = (value['role'], value['sequence'])
        require(set(value) == {'role', 'sequence', 'recorded_ns', 'persisted_ns', 'reducer_received_ns'}
                and all(type(value[field]) is int for field in ['sequence', 'recorded_ns', 'persisted_ns', 'reducer_received_ns'])
                and key in clocks and key not in delivered and value['recorded_ns'] == clocks[key]
                and value['recorded_ns'] <= value['persisted_ns'] <= value['reducer_received_ns'] <= trace['finished_ns']
                and value['reducer_received_ns'] >= received and value['sequence'] == role_sequence[value['role']] + 1,
                'JOURNAL_DELIVERY_MISMATCH')
        delivered.add(key)
        ordered.append(recorded[key])
        received = value['reducer_received_ns']
        role_sequence[value['role']] = value['sequence']
    require(delivered == set(clocks), 'JOURNAL_DELIVERY_INCOMPLETE')
    start = trace['arrival_start_ns']
    require(all(type(trace[key]) is int and 0 <= trace[key] < 2**64 for key in
                ('arrival_start_ns', 'arrival_window_end_ns', 'global_drain_deadline_ns', 'finished_ns'))
            and (enabled_w07 or enabled_w06 or version == 'v4' or (trace['arrival_window_end_ns'] == start + count * spacing
                 and trace['global_drain_deadline_ns'] == start + count * spacing + drain))
            and trace['finished_ns'] >= start,
            'ARRIVAL_WINDOW_MISMATCH')
    if version in ('v2', 'v3', 'v4'):
        require(type(trace['bounds'].get('issuer_census_grace_ns')) is int
                and trace['bounds']['issuer_census_grace_ns'] == 120000000000
                and type(trace['bounds'].get('issuer_census_deadline_ns')) is int
                and trace['bounds']['issuer_census_deadline_ns'] == trace['global_drain_deadline_ns'] + 120000000000
                and trace['bounds']['issuer_census_deadline_ns'] < 2**64, 'TRACE_CENSUS_BOUND')
    actions = trace['actions']
    for index, action in enumerate(actions, 1):
        require(type(action['index']) is int and action['index'] == index
                and action['scheduled_ns'] == start + (index - 1) * spacing
                and action['deadline_ns'] == min(action['scheduled_ns'] + 120000000000
                    - (w08_bridge(trace['w08_context']['clock_bridge'])['bracket_width_ns'] if version == 'v4' else 0),
                    trace['global_drain_deadline_ns'])
                and action['command_in_flight'] is False and not action['direct_http_intents'], 'ACTION_CENSUS_OR_DEADLINE')
        for attempt, http in action['http'].items():
            finished = http['finished_ns']
            finished_valid = (type(finished) is int
                and http['started_ns'] <= finished <= trace['finished_ns'])
            if version in ('v3', 'v4'):
                finished_valid = finished_valid or finished is None and http['admitted'] is False
            require(attempt in ['0', '1', '2'] and http['attempt'] == int(attempt)
                    and type(http['started_ns']) is int and 0 <= http['started_ns'] <= trace['finished_ns']
                    and finished_valid and (http['admitted'] is False or type(finished) is int),
                    'HTTP_CENSUS_CLOCK')
        if action['outcome'] == 'PASS':
            require(action['http'] and all(type(action['marks'].get(mark)) is int
                        and action['scheduled_ns'] <= action['marks'][mark] <= min(action['deadline_ns'], trace['finished_ns'])
                        for mark in ['final_verified', 'checkpoint_inclusion_verified', 'target_notes_spendable']), 'FALSE_TARGET_PASS')
    journals = journal_census(ordered, actions, trace['finished_ns'], version)
    v3 = None
    if version == 'v3':
        inputs = validate_v3_inputs(directory, plan, schedule, run_id, manifest_hash, mode, provenance)
        census_counts = validate_v3_census(trace['producer_recipient_census'], actions,
            summary.get('producer_recipient_census'), journals, mode, inputs['reference'], w07=w07)
        resources = validate_v3_resource(directory, trace['clock_bridge'], run_id, w07=w07)
        v3 = {**{key: inputs[key] for key in ('reference_sha256', 'setup_sha256')},
              'resources_sha256': resources['resources_sha256'],
              'periodic_samples': resources['periodic_samples'], 'producer_recipient_counts': census_counts}
        if enabled_w07:
            v3['w07'] = w07_join
        if enabled_w06:
            v3['w06'] = w06_join
    timely = lambda action, mark: type(action['marks'].get(mark)) is int and action['marks'][mark] <= action['deadline_ns']
    expected_counts = {
        'offers_recorded': sum(action['offered_ns'] is not None for action in actions),
        'enqueues_recorded': sum(action['enqueue_bracket'] is not None and action['enqueue_bracket'][2] is True for action in actions),
        'issuer_dequeues_recorded': sum(action['dequeued_ns'] is not None for action in actions),
        'known_logical_submissions': sum(bool(action['http']) for action in actions),
        'known_http_attempts': sum(len(action['http']) for action in actions),
        'known_retry_attempts': sum(sum(int(attempt) > 0 for attempt in action['http']) for action in actions),
        'known_unresolved_submitted': sum(bool(action['http']) and not timely(action, 'checkpoint_inclusion_verified') for action in actions)}
    for key, mark in [('reserved', 'rc_strictly_verified'), ('pc_observed', 'pc_strictly_verified'),
                      ('final', 'final_verified'), ('checkpointed', 'checkpoint_inclusion_verified'), ('spendable', 'target_notes_spendable')]:
        expected_counts[key] = sum(timely(action, mark) for action in actions)
    for key, outcome in [('invalid_evidence', 'INVALID_EVIDENCE'), ('locally_rejected', 'LOCAL_REJECTED'),
                         ('timed_out', 'TIMED_OUT'), ('stalled_poll_limit', 'POLL_LIMIT')]:
        expected_counts[key] = sum(action['outcome'] == outcome for action in actions)
    require(expected_counts['offers_recorded'] == count
            and all(type(summary[key]) is int and summary[key] == value for key, value in expected_counts.items()),
            'SUMMARY_CENSUS_MISMATCH')
    require(all(action['enqueue_bracket'] is not None
                and (action['enqueue_bracket'][2] is False or action['dequeued_ns'] is not None) for action in actions),
            'INCOMPLETE_DRIVER_CENSUS')
    all_complete = all(action['outcome'] == 'PASS' for action in trace['actions'])
    result = {'state': 'PASS', 'all_measured_complete': all_complete,
            'trace_sha256': sha(directory / 'driver/trace.json'), 'summary_sha256': sha(directory / 'driver/summary.json'),
            'journal_sha256': {role: sha(directory / f'driver/{role}.jsonl') for role in sequences},
            'journal_records': sequences, 'counts': {key: summary[key] for key in ['offers_recorded', 'enqueues_recorded',
              'issuer_dequeues_recorded', 'known_logical_submissions', 'known_http_attempts', 'known_retry_attempts',
              'reserved', 'pc_observed', 'final', 'checkpointed', 'spendable', 'invalid_evidence',
              'locally_rejected', 'timed_out', 'stalled_poll_limit', 'known_unresolved_submitted']}}
    if v3 is not None:
        result['v3'] = v3
    if version == 'v4':
        result['w08'] = validate_w08_join(directory, plan, trace, summary, journals)
    if type(w07) is W07VerifiedEvidence:
        validate_w07_closure(directory, result, w07)
    return result


def driver_deadline(origin_ns, requested_ns=None):
    """An optional absolute work bound can shorten, never extend, the default."""
    require(type(origin_ns) is int and 0 <= origin_ns <= 2**64 - 1 - DRIVER_SECONDS * 1000000000,
            'DRIVER_WORK_DEADLINE_INVALID')
    maximum = origin_ns + DRIVER_SECONDS * 1000000000
    require(requested_ns is None or type(requested_ns) is int and origin_ns < requested_ns <= maximum,
            'DRIVER_WORK_DEADLINE_INVALID')
    return maximum if requested_ns is None else requested_ns


def absolute_driver_marker(origin_ns, value):
    # Storage's canonical wire representation is a decimal u64 string. Reject
    # booleans, signs, leading zeros and floats instead of coercing them.
    if type(value) is str and re.fullmatch(r'0|[1-9][0-9]{0,19}', value):
        value = int(value)
    require(type(value) is int and 0 <= value <= 2**64 - 1
            and 0 <= origin_ns <= 2**64 - 1 - value, 'DRIVER_MARKER_INVALID')
    return origin_ns + value


def remember_failure(primary, error):
    """Retain secondary exceptions privately without replacing the first one."""
    if primary is None:
        return error
    if error is not primary:
        retained = getattr(primary, 'cec_secondary_errors', ())
        primary.cec_secondary_errors = (*retained, error)[:8]
    return primary


@contextlib.contextmanager
def retained_driver_child(common, argv, stdout, stderr, *, launch_context, deadline_ns):
    context = common.owned_child(argv, stdout, stderr) if launch_context is None else (
        launch_context.owned_child(common, argv, stdout, stderr, deadline_ns=deadline_ns))
    primary = None
    try:
        with context as child:
            try:
                yield child
            except BaseException as error:
                primary = error
                raise
    except BaseException as error:
        retained = remember_failure(primary, error)
        if retained is not error:
            raise retained from error
        raise


class RetainedNamespaceLaunch:
    """Trusted local facility for a retained client's actual network namespace.

    The caller freezes this supervisor and the qualified exec adapter. The
    target is derived from a held, live direct-child Popen and namespace FDs,
    never authorized by caller-supplied inode numbers. This object does not
    create namespaces, adopt processes, stop the holder, or provide a CLI.
    All launched children retain the existing private-session cleanup contract.
    """
    def __init__(self, holder, *, service_cgroup, python_image, time_image, executable_hashes):
        self.fds, self.children, self.closed = [], [], False
        path = SOURCE_DIRECTORY / 'cec-net-exec.py'
        self.source = reviewed_source(path, NAMESPACE_EXEC_SHA)
        require(len(self.source) <= 65536, 'NAMESPACE_LAUNCH_SOURCE_BOUND')
        spec = importlib.util.spec_from_file_location('cec_concurrent_namespace_exec', path)
        self.adapter = importlib.util.module_from_spec(spec)
        exec(compile(self.source, str(path), 'exec'), self.adapter.__dict__)
        self.source_path, self.holder, self.cgroup = path, holder, service_cgroup
        self.parent = self.adapter.process_identity(os.getpid())
        self.boot_id = text(Path('/proc/sys/kernel/random/boot_id'))
        self.affinity = frozenset(os.sched_getaffinity(0))
        self.parent_namespaces = self.namespaces(os.getpid())
        self.python_image, self.time_image = Path(python_image), Path(time_image)
        require(type(executable_hashes) is dict and 2 <= len(executable_hashes) <= 32
                and all(type(name) is str and Path(name).is_absolute()
                        and type(value) is str and re.fullmatch('[0-9a-f]{64}', value)
                        for name, value in executable_hashes.items()), 'NAMESPACE_LAUNCH_IMAGE_CENSUS')
        self.images = dict(executable_hashes)
        require(self.images.get(str(self.python_image)) == PYTHON_EXECUTABLE_SHA
                and self.images.get(str(self.time_image)) == GNU_TIME_SHA,
                'NAMESPACE_LAUNCH_TOOL_PIN')
        require(isinstance(holder, subprocess.Popen) and holder.returncode is None,
                'NAMESPACE_LAUNCH_RETAINED_HOLDER_REQUIRED')
        try:
            self.holder_identity = self.adapter.process_identity(holder.pid)
            require(self.holder_identity['parent_pid'] == os.getpid()
                    and self.holder_identity['state'] not in ('Z', 'X'), 'NAMESPACE_LAUNCH_HOLDER_OWNER')
            self.pidfd = os.pidfd_open(holder.pid)
            self.fds.append(self.pidfd)
            self.net_fd = os.open(f'/proc/{holder.pid}/ns/net', os.O_RDONLY | os.O_CLOEXEC)
            self.fds.append(self.net_fd)
            self.user_fd = os.open(f'/proc/{holder.pid}/ns/user', os.O_RDONLY | os.O_CLOEXEC)
            self.fds.append(self.user_fd)
            self.target = self.namespaces(holder.pid)
            self.adapter.namespace_identity(self.net_fd, 'net', self.target['net'])
            self.adapter.namespace_identity(self.user_fd, 'user', self.target['user'])
            require(self.target['net'] != self.parent_namespaces['net']
                    and self.target['user'] == self.parent_namespaces['user']
                    and self.target['time'] == self.parent_namespaces['time'],
                    'NAMESPACE_LAUNCH_HOLDER_CONTEXT')
            self.check_holder()
        except BaseException as primary:
            try:
                self.close()
            except BaseException as error:
                remember_failure(primary, error)
            raise

    @staticmethod
    def namespaces(pid):
        return {name: os.stat(f'/proc/{pid}/ns/{name}').st_ino for name in ('net', 'user', 'time')}

    def check_holder(self):
        require(not self.closed and len(os.listdir('/proc/self/task')) == 1,
                'NAMESPACE_LAUNCH_OWNER_CONTEXT')
        parent = self.adapter.process_identity(os.getpid())
        actual = self.adapter.process_identity(self.holder.pid)
        ready = select.poll()
        ready.register(self.pidfd, select.POLLIN)
        require(not ready.poll(0) and self.holder.returncode is None
                and parent['pid'] == self.parent['pid'] and parent['start_ticks'] == self.parent['start_ticks']
                and actual['pid'] == self.holder_identity['pid']
                and actual['start_ticks'] == self.holder_identity['start_ticks']
                and actual['parent_pid'] == parent['pid'] and actual['state'] not in ('Z', 'X'),
                'NAMESPACE_LAUNCH_HOLDER_CHANGED')
        require(self.adapter.cgroup() == self.cgroup
                and unified_cgroup(Path(f'/proc/{self.holder.pid}/cgroup')) == self.cgroup
                and self.namespaces(os.getpid()) == self.parent_namespaces
                and self.namespaces(self.holder.pid) == self.target
                and frozenset(os.sched_getaffinity(0)) == self.affinity
                and text(Path('/proc/sys/kernel/random/boot_id')) == self.boot_id,
                'NAMESPACE_LAUNCH_CONTEXT_CHANGED')
        self.adapter.namespace_identity(self.net_fd, 'net', self.target['net'])
        self.adapter.namespace_identity(self.user_fd, 'user', self.target['user'])

    @contextlib.contextmanager
    def owned_child(self, common, argv, stdout, stderr, *, deadline_ns):
        require(all(signal.getsignal(number) is common.request_termination
                    for number in (signal.SIGTERM, signal.SIGINT)),
                'NAMESPACE_LAUNCH_SIGNAL_POLICY')
        if common.TERMINATION_REQUESTED is not None:
            raise common.Termination('EXTERNAL_TERMINATION')
        self.check_holder()
        now = time.monotonic_ns()
        require(type(deadline_ns) is int and now < deadline_ns <= now + DRIVER_SECONDS * 1000000000
                and len(self.children) < MAX_ACCOUNTED_CHILDREN,
                'NAMESPACE_LAUNCH_DEADLINE')
        require(type(argv) is list and 1 <= len(argv) <= 128
                and all(type(value) is str and '\x00' not in value for value in argv)
                and sum(len(value.encode()) + 1 for value in argv) <= 65536
                and argv[0] in self.images, 'NAMESPACE_LAUNCH_COMMAND')
        prepared = self.adapter.NamespaceLaunch(self.net_fd, self.user_fd, argv, self.images[argv[0]], self.cgroup)
        python_fd, child, primary_error = None, None, None
        cleanup = {'forced_termination': False, 'members_signaled': [], 'live_members_after': None, 'errors': []}
        row = None
        try:
            handshake_deadline = min(deadline_ns, time.monotonic_ns() + 10 * 1000000000)
            python_fd, _ = self.adapter.verified_executable(self.python_image, PYTHON_EXECUTABLE_SHA,
                                                           handshake_deadline / 1000000000)
            # Execute the exact held, hashed adapter bytes, not a reopened path.
            # The bootstrap only sets provenance and CLOEXEC for the interpreter
            # descriptor; every entry/capability/exec check stays in the adapter.
            bootstrap = ('import os\nos.set_inheritable(' + str(python_fd) + ', False)\n'
                + '__file__ = ' + repr(str(self.source_path)) + '\n'
                + 'exec(compile(' + repr(self.source) + ', __file__, "exec"))\n')
            require(len(bootstrap.encode()) <= 120 * 1024, 'NAMESPACE_LAUNCH_SOURCE_BOUND')
            helper = [str(self.python_image), '-I', '-B', '-c', bootstrap, *prepared.argv[3:]]
            env = {'PATH': os.defpath, 'LANG': 'C.UTF-8', 'PYTHONDONTWRITEBYTECODE': '1',
                   'RAYON_NUM_THREADS': '2', 'GOMAXPROCS': '1', 'CEC_LAB_REPOSITORY': str(ROOT)}
            @common.cleanup_guard
            def create_retained_child():
                # The required handlers record SIGTERM/SIGINT without throwing
                # during Popen return/assignment. Retain first, then honor the
                # recorded signal before any handshake or workload publication.
                nonlocal child, row
                child = subprocess.Popen(helper, executable=f'/proc/self/fd/{python_fd}', cwd=ROOT, env=env,
                    stdout=stdout, stderr=stderr, pass_fds=(python_fd, *prepared.pass_fds), start_new_session=True)
                row = {'child': child, 'argv': list(argv), 'handshake': None, 'cleanup': cleanup}
                self.children.append(row)
                child.cec_cleanup = cleanup
            create_retained_child()
            if common.TERMINATION_REQUESTED is not None:
                raise common.Termination('EXTERNAL_TERMINATION')
            receipt = prepared.wait_exec(child, timeout=max(0, (handshake_deadline - time.monotonic_ns()) / 1000000000))
            self.check_holder()
            require(time.monotonic_ns() < deadline_ns
                    and self.namespaces(child.pid) == self.target
                    and unified_cgroup(Path(f'/proc/{child.pid}/cgroup')) == self.cgroup,
                    'NAMESPACE_LAUNCH_CHILD_CONTEXT')
            status = dict(line.split(':', 1) for line in text(Path(f'/proc/{child.pid}/status')).splitlines() if ':' in line)
            require(all(status.get(key, '').strip() == '0000000000000000'
                        for key in ('CapInh', 'CapPrm', 'CapEff', 'CapAmb'))
                    and status.get('NoNewPrivs', '').strip() == '1'
                    and frozenset(os.sched_getaffinity(child.pid)) == self.affinity,
                    'NAMESPACE_LAUNCH_CHILD_CREDENTIALS')
            row['handshake'] = receipt
            child.cec_launch = {'schema': 'cec-retained-namespace-launch-v1',
                'adapter_sha256': NAMESPACE_EXEC_SHA, 'python_sha256': PYTHON_EXECUTABLE_SHA,
                'holder_pid': self.holder.pid,
                'holder_start_ticks': self.holder_identity['start_ticks'], 'boot_id': self.boot_id,
                'namespace': dict(self.target), 'cgroup': self.cgroup, 'receipt': receipt,
                'capabilities': {key: 0 for key in ('CapInh', 'CapPrm', 'CapEff', 'CapAmb')}, 'no_new_privileges': True}
            yield child
        except BaseException as error:
            primary_error = error
            raise
        finally:
            @common.cleanup_guard
            def finalize():
                nonlocal python_fd, primary_error
                if child is not None:
                    row['cleanup_attempted'] = True
                    try:
                        common.cleanup_child(child, cleanup)
                    except BaseException as error:
                        row['cleanup_error_type'] = type(error).__name__
                        primary_error = remember_failure(primary_error, error)
                # Independent actions: a prepared-close failure must not skip
                # the held interpreter, or replace a body/handshake failure.
                descriptor, python_fd = python_fd, None
                for code, action in (
                    ('NAMESPACE_PREPARED_CLOSE_FAILED', prepared.close),
                    ('NAMESPACE_PYTHON_CLOSE_FAILED', lambda: os.close(descriptor) if descriptor is not None else None),
                ):
                    try:
                        action()
                    except BaseException as error:
                        if row is not None:
                            row.setdefault('descriptor_close_errors', []).append(code)
                        self.close_error = remember_failure(getattr(self, 'close_error', None), Failure(code))
                        primary_error = remember_failure(primary_error, error)
            finalize()
            # Signals arriving in the guarded finalizer remain pending and
            # cannot silently turn a successful body into successful closeout.
            if common.TERMINATION_REQUESTED is not None and primary_error is None:
                primary_error = common.Termination('EXTERNAL_TERMINATION')
            if primary_error is not None:
                raise primary_error

    def close(self):
        # A caller probing close during an active context must leave it usable.
        # Once finalization was attempted, release descriptors even when the
        # retained child/census is incomplete; never invent terminal success.
        require(all(row.get('cleanup_attempted', False) for row in self.children), 'NAMESPACE_LAUNCH_CHILDREN_NOT_CLOSED')
        primary = getattr(self, 'close_error', None)
        if not all(row['child'].returncode is not None and row['cleanup']['live_members_after'] == []
                   and row['cleanup']['errors'] == [] for row in self.children):
            primary = remember_failure(primary, Failure('NAMESPACE_LAUNCH_CHILDREN_NOT_CLOSED'))
        descriptors, self.fds = tuple(dict.fromkeys(self.fds)), []
        self.closed = True
        for name in ('pidfd', 'net_fd', 'user_fd'):
            if getattr(self, name, None) in descriptors:
                setattr(self, name, None)
        for descriptor in descriptors:
            try:
                os.close(descriptor)
            except BaseException as error:
                primary = remember_failure(primary, error)
        self.close_error = primary
        if primary is not None:
            raise primary


W09_PLAN = 'cec-a5-w09-driver-plan-v1'
W09_SOURCE = 'crates/cec-lab/tests/a5_conflict_native.py'


class W09DriverExecution:
    """Closed capability for the one reviewed W09 Python driver source.

    Construction is local coordinator code after source-sidecar validation.
    JSON cannot supply arbitrary argv or a different Python source path.
    """
    def __init__(self, *, python_image, driver_source, source_sha256, run_id, manifest_sha256,
                 purpose='READINESS_EXCLUDED_FROM_PERFORMANCE_POPULATION'):
        require(purpose in ('READINESS_EXCLUDED_FROM_PERFORMANCE_POPULATION', 'A5_MEASURED_POPULATION'),
                'W09_CLOSED_PURPOSE')
        self.purpose = purpose
        require(set(python_image) == {'path', 'sha256', 'bytes'}, 'W09_PYTHON_IMAGE')
        self.python = canonical(Path(python_image['path']), ROOT / '.local', True)
        self.source = canonical(Path(driver_source), ROOT / '.local', True)
        require(sha(self.python) == identity(python_image['sha256'])
                and self.python.stat().st_size == python_image['bytes']
                and sha(self.source) == identity(source_sha256[W09_SOURCE]), 'W09_FIXED_IMAGES')
        self.run_id, self.manifest_sha256 = run_id, identity(manifest_sha256)
        self.source_sha256 = dict(source_sha256)

    def validate(self, plan, run):
        require(type(plan) is dict and plan.get('schema') == W09_PLAN
                and plan.get('purpose') == self.purpose
                and (plan.get('run_id'), plan.get('manifest_sha256')) == (self.run_id, self.manifest_sha256)
                == (run.manifest['run_id'], run.manifest_hash)
                and plan.get('source_sha256') == self.source_sha256 and plan.get('repository') == str(ROOT)
                and plan.get('roles', {}).get('driver_source', {}).get('path') == str(self.source)
                and plan.get('group_arrival_interval_ms') == 30000
                and plan.get('drain_seconds') == plan.get('action_cutoff_seconds') == 120,
                'W09_EXACT_PLAN_CONTEXT')
        require(sha(self.source) == self.source_sha256[W09_SOURCE], 'W09_FIXED_SOURCE_CHANGED')

    def argv(self, plan):
        return [str(self.python), '-I', '-B', str(self.source), '--plan', str(plan)]


def supervise(common, lab, run, directory, executable, plan, unit, cgroup, io_mode='required', network_context=None,
              *, network_hook=None, launch_context=None, driver_work_deadline_ns=None,
              storage_requester=None, child_observer=None, plan_version='cec-concurrent-load-plan-v1', w07_hook=None, w09_driver=None,
              expected_service_seconds=SERVICE_SECONDS):
    require(type(expected_service_seconds) is int and expected_service_seconds in (600, 900, SERVICE_SECONDS),
            'SERVICE_DURATION_PROFILE')
    # Optional trusted, source-frozen coordinator object; never constructed from
    # request JSON. before_driver publishes READY, retain_driver receives the
    # actual Popen, after_driver publishes COMPLETE, and cancel is idempotent.
    # The consumer still independently validates every raw request/response.
    if network_hook is not None:
        require(network_context is not None and all(callable(getattr(network_hook, name, None))
            for name in ('before_driver', 'retain_driver', 'after_driver', 'cancel')),
            'CONTROLLER_INPUT_INVALID')
    require(storage_requester is None or callable(storage_requester), 'TRUSTED_STORAGE_REQUESTER_REQUIRED')
    require(child_observer is None or callable(child_observer), 'TRUSTED_CHILD_OBSERVER_REQUIRED')
    require(plan_version in ('cec-concurrent-load-plan-v1', 'cec-concurrent-load-plan-v2',
                             'cec-concurrent-load-plan-v3', 'cec-concurrent-load-plan-v4', W09_PLAN), 'CONCURRENT_PLAN_VERSION')
    selected_w09 = plan_version == W09_PLAN
    require((type(w09_driver) is W09DriverExecution) if selected_w09 else w09_driver is None,
            'W09_CLOSED_DRIVER_CAPABILITY')
    resource_v8 = selected_w09 or plan_version in ('cec-concurrent-load-plan-v3', 'cec-concurrent-load-plan-v4')
    private_plan = read_json(plan, private=True) if resource_v8 else {}
    if selected_w09:
        w09_driver.validate(private_plan, run)
        require(Path(executable) == w09_driver.python, 'W09_FIXED_EXECUTABLE')
    elif resource_v8:
        validate_concurrent_plan(private_plan)
    w07 = None
    if 'w07_barrier' in private_plan:
        barrier_schema = private_plan['w07_barrier'].get('schema')
        if barrier_schema == 'cec-w06-driver-barrier-v1':
            require(resource_v8 and w07_hook is None and network_hook is not None
                    and callable(getattr(network_hook, 'resource_children', None)),
                    'W06_SUPERVISOR_CAPABILITY_REQUIRED')
        else:
            require(resource_v8 and w07_hook is not None
                    and type(getattr(w07_hook, 'accounting', None)) is W07ExpectedGenerations
                    and w07_hook.accounting.accounting is getattr(run, 'accounting', None)
                    and all(callable(getattr(w07_hook, name, None)) for name in ('after_driver_start', 'continuity')),
                    'W07_SUPERVISOR_CAPABILITY_REQUIRED')
            w07 = w07_hook.accounting
            require((w07.run_id, w07.mode) == (run.manifest['run_id'], run.manifest['mode'])
                    and not w07.events and not w07.failed, 'W07_SUPERVISOR_CONTEXT')
    else:
        require(w07_hook is None, 'W07_UNEXPECTED_HOOK')
    records = [item for item in run.processes() if run.check_process(item)]
    require(len(records) == 8, 'EXPECTED_OWNED_PROCESSES')
    if w07 is not None:
        require({process_identity(r) for r in records} == {process_identity(b['record']) for b in w07.original},
                'W07_SUPERVISOR_GENERATIONS')
        records = [b['record'] for b in w07.original]
    start = time.monotonic_ns()
    supervisor_boot_id = text(Path('/proc/sys/kernel/random/boot_id'))
    supervisor_time_namespace_inode = os.stat('/proc/self/ns/time').st_ino
    work_deadline = driver_deadline(start, driver_work_deadline_ns)
    require(launch_context is None or type(launch_context) is RetainedNamespaceLaunch,
            'TRUSTED_LAUNCH_CONTEXT_REQUIRED')
    snapshots, metrics = [], []
    before_storage = common.storage_snapshot(run)
    private = directory / 'private'
    stdout, stderr = private / 'driver.stdout', private / 'driver.stderr'
    argv = ['/usr/bin/time' if launch_context is None else str(launch_context.time_image),
            '-v', '-o', str(private / 'driver-time.txt')] + (w09_driver.argv(plan) if selected_w09 else
            [str(executable), '--plan', str(plan)])
    child, process, sampler, native_sampler, primary_error = None, None, None, None, None
    network_module, network_state = None, None
    if network_context is not None:
        network_module = load_network_accounting()
        binding = network_module.expected_binding(run, network_context['freezes'],
                                                  network_context['generated_public_sha256'])
        roster = network_module.expected_processes(records, network_context['freezes']['binary_sha256'])
        clock = {'boot_id': supervisor_boot_id, 'clock_name': 'CLOCK_MONOTONIC',
                 'time_namespace': supervisor_time_namespace_inode}
        if network_hook is None:
            network_state = network_module.begin(private, binding, roster, clock,
                expected_route_plan=network_context.get('route_plan'),
                expected_namespaces=network_context.get('namespaces'))
    last_metric_finished, periodic_sequence = None, 0
    sampler_module = load_storage_sampler()
    def take_sample(phase, scheduled_elapsed_ns=None):
        nonlocal last_metric_finished, periodic_sequence
        deadline = work_deadline if phase != 'after_driver' else (
            start + int(sampler.value['driver_finished_ns']) + sampler_module.FINAL_GRACE_NS)
        deadline = min(deadline, time.monotonic_ns() + sampler_module.SWEEP_NS)
        if w07 is not None and phase != 'before_driver':
            w07_hook.continuity()
        row, failed = (sampler.sample(phase, deadline_ns=deadline) if w07 is None
                       else w07_sample(sampler, phase, deadline, w07))
        if resource_v8 and phase == 'periodic':
            require(type(scheduled_elapsed_ns) is int and scheduled_elapsed_ns >= 0
                    and type(row.get('elapsed_ns')) is int and type(row.get('sample_finished_elapsed_ns')) is int
                    and scheduled_elapsed_ns <= row['elapsed_ns'] <= row['sample_finished_elapsed_ns'],
                    'RESOURCE_PERIODIC_SAMPLE_CLOCK')
            periodic_sequence += 1
            row = {**row, 'sequence': periodic_sequence, 'scheduled_elapsed_ns': scheduled_elapsed_ns}
        metrics.append(row)
        last_metric_finished = row['sample_finished_elapsed_ns']
        if phase != 'periodic':
            native_failed = (native_sampler.sample(phase, deadline_ns=deadline, prior_failed=failed) if w07 is None
                             else w07_sample(native_sampler, phase, deadline, w07, native=True, prior_failed=failed))
            last_metric_finished = int(native_sampler.value['samples'][-1]['finished_ns'])
            failed = failed or native_failed
        return failed
    def capture_w07_drain_snapshot(census, began_ns):
        node_samples, affinity = [], []
        require(frozenset(os.sched_getaffinity(0)) == DRIVER_CPUS, 'SUPERVISOR_AFFINITY_ESCAPE')
        own = common.proc_snapshot(os.getpid())
        require(own is not None, 'SUPERVISOR_IDENTITY_MISSING')
        affinity.append(thread_affinities(os.getpid(), own['start_ticks'], DRIVER_CPUS, cgroup))
        seen_network = set()
        for item in census['live_records']:
            require(run.check_process(item), 'OWNED_NODE_EXITED')
            for pid in common.descendants(item['pid']):
                require(pid not in seen_network, 'OVERLAPPING_NETWORK_DESCENDANTS')
                seen_network.add(pid)
                sample = common.proc_snapshot(pid)
                if pid == item['pid']:
                    require(sample is not None and sample['start_ticks'] == int(item['start_ticks']),
                            'OWNED_NODE_IDENTITY')
                if sample is None:
                    continue
                try:
                    affinity.append(thread_affinities(pid, sample['start_ticks'], NETWORK_CPUS, cgroup))
                except FileNotFoundError:
                    require(pid != item['pid'], 'OWNED_NODE_EXITED')
                    continue
                node_samples.append({'operator_id': item['operator'], 'kind': item['kind'],
                                     'recorded_primary': pid == item['pid'], **sample})
        contract = resource_contract(unit, io_mode=io_mode, expected_service_seconds=expected_service_seconds)
        require(contract['relative_path'] == cgroup, 'SERVICE_CGROUP_CHANGED')
        row = {'elapsed_ns': began_ns - start, 'nodes': node_samples, 'driver_processes': [],
               'supervisor_process': own, 'affinity_observations': affinity,
               'service_sample': contract['sample'], 'cgroup_io': contract['cgroup_io'],
               'swap': contract['swap'], 'sample_finished_elapsed_ns': time.monotonic_ns() - start,
               'terminal_generations': census['terminal_records']}
        snapshots.append(row)
        require(len(snapshots) <= DRIVER_SECONDS + 8, 'RESOURCE_SAMPLE_BOUND')
        statvfs = os.statvfs(run.path)
        require(statvfs.f_bavail * statvfs.f_frsize >= MIN_FREE, 'DISK_RESOURCE_STOP')
        require(sum(item['rss_bytes'] or 0 for item in node_samples + [own]) <= MEMORY,
                'MEMORY_RESOURCE_STOP')
        require(time.monotonic_ns() <= work_deadline, 'WHOLE_DRIVER_TIMEOUT')
        require(stdout.stat().st_size + stderr.stat().st_size <= MAX_PUBLIC_JSON, 'DRIVER_LOG_BOUND')
        return row
    try:
        storage_options, native_options = {}, {}
        if storage_requester is not None:
            storage_options['requester'] = storage_requester
        if child_observer is not None:
            storage_options['child_observer'] = native_options['child_observer'] = child_observer
        sampler = sampler_module.Sampler(lab, run, start, operational_errors=(Failure, lab.LabError), **storage_options)
        native_sampler = sampler_module.NativeSampler(lab, run, start, operational_errors=(Failure, lab.LabError), **native_options)
        require(native_sampler.clock == sampler.clock, 'NATIVE_STORAGE_CLOCK_CONTEXT')
        if w07 is not None:
            sampler.value['schema'] = W07_STORAGE_SCHEMA
            native_sampler.value['schema'] = W07_NATIVE_STORAGE_SCHEMA
        require(not take_sample('before_driver'), 'STORAGE_COLLECTION_INVALID')
        if network_hook is not None:
            ready = network_hook.before_driver()
            require(type(ready) is dict and ready.get('status') == 'READY', 'CONTROLLER_INPUT_INVALID')
            network_state = network_module.begin(private, binding, roster, clock,
                expected_route_plan=network_context.get('route_plan'),
                expected_namespaces=network_context.get('namespaces'))
            require(network_state['request'] is not None and network_state['result'] is None,
                    'CONTROLLER_INPUT_INVALID')
        if driver_work_deadline_ns is not None or network_hook is not None:
            require(time.monotonic_ns() <= work_deadline, 'WHOLE_DRIVER_TIMEOUT')
        sampler.value['driver_started_ns'] = sampler.offset()
        native_sampler.value['driver_started_ns'] = sampler.value['driver_started_ns']
        with stdout.open('xb') as out, stderr.open('xb') as err, retained_driver_child(
            common, argv, out, err, launch_context=launch_context, deadline_ns=work_deadline) as child:
            if getattr(run, 'accounting', None) is not None:
                run.accounting.tag(child, 'driver')
            initial = common.proc_snapshot(child.pid)
            require(initial is not None, 'DRIVER_IDENTITY_MISSING')
            process = {'pid': child.pid, 'start_ticks': initial['start_ticks'], 'session': child.pid,
                       'boot_id': text(Path('/proc/sys/kernel/random/boot_id')), 'state': 'RUNNING',
                       'executable_sha256': sha(executable), 'timeout_seconds': DRIVER_SECONDS}
            if driver_work_deadline_ns is not None:
                process['work_deadline_monotonic_ns'] = str(work_deadline)
            if launch_context is not None:
                process['launch'] = child.cec_launch
            lab.write_new(directory / 'process.json', lab.encoded(process))
            if network_hook is not None:
                # Pass the held object while alive. The coordinator must retain
                # it, verify its recorded identity, and recheck it at closeout.
                network_hook.retain_driver(child, dict(process), absolute_driver_marker(start, sampler.value['driver_started_ns']))
            if w07 is not None:
                w07_hook.after_driver_start(child, dict(process))
                require(len(w07.events) == 4, 'W07_RELEASE_BEFORE_SAMPLING')
                w07.measurement_census(records, run.check_process)
            next_metrics = last_metric_finished + sampler_module.PERIOD_NS
            while True:
                elapsed = time.monotonic_ns() - start
                require(start + elapsed <= work_deadline, 'WHOLE_DRIVER_TIMEOUT')
                node_samples, child_samples, affinity = [], [], []
                require(frozenset(os.sched_getaffinity(0)) == DRIVER_CPUS, 'SUPERVISOR_AFFINITY_ESCAPE')
                own = common.proc_snapshot(os.getpid())
                require(own is not None, 'SUPERVISOR_IDENTITY_MISSING')
                affinity.append(thread_affinities(os.getpid(), own['start_ticks'], DRIVER_CPUS, cgroup))
                seen_network = set()
                live_records, terminals = records, []
                if w07 is not None:
                    w07_hook.continuity()
                    census = w07.measurement_census(records, run.check_process)
                    live_records, terminals = census['live_records'], census['terminal_records']
                for item in live_records:
                    require(run.check_process(item), 'OWNED_NODE_EXITED')
                    for pid in common.descendants(item['pid']):
                        require(pid not in seen_network, 'OVERLAPPING_NETWORK_DESCENDANTS')
                        seen_network.add(pid)
                        sample = common.proc_snapshot(pid)
                        if pid == item['pid']:
                            require(sample is not None and sample['start_ticks'] == int(item['start_ticks']), 'OWNED_NODE_IDENTITY')
                        if sample is None:
                            continue
                        try:
                            affinity.append(thread_affinities(pid, sample['start_ticks'], NETWORK_CPUS, cgroup))
                        except FileNotFoundError:
                            require(pid != item['pid'], 'OWNED_NODE_EXITED')
                            continue
                        node_samples.append({'operator_id': item['operator'], 'kind': item['kind'],
                                             'recorded_primary': pid == item['pid'], **sample})
                driver_roots = [child]
                if network_hook is not None and callable(getattr(network_hook, 'resource_children', None)):
                    helpers = network_hook.resource_children()
                    require(type(helpers) is list and len(helpers) <= 4
                            and all(getattr(item, 'returncode', None) is None
                                    and type(getattr(item, 'pid', None)) is int for item in helpers),
                            'CONTROLLER_RESOURCE_CHILDREN')
                    driver_roots.extend(helpers)
                seen_driver = set()
                for root in driver_roots:
                    for pid in [root.pid, *common.descendants(root.pid)]:
                        if pid in seen_driver:
                            continue
                        seen_driver.add(pid)
                        sample = common.proc_snapshot(pid)
                        if sample is None:
                            continue
                        try:
                            affinity.append(thread_affinities(pid, sample['start_ticks'], DRIVER_CPUS, cgroup))
                        except FileNotFoundError:
                            continue  # A short-lived child can exit during sampling; it is never counted as validated.
                        child_samples.append(sample)
                contract = resource_contract(unit, io_mode=io_mode, expected_service_seconds=expected_service_seconds)
                require(contract['relative_path'] == cgroup, 'SERVICE_CGROUP_CHANGED')
                snapshots.append({'elapsed_ns': elapsed, 'nodes': node_samples, 'driver_processes': child_samples,
                                  'supervisor_process': own,
                                  'affinity_observations': affinity, 'service_sample': contract['sample'],
                                  'cgroup_io': contract['cgroup_io'],
                                  'swap': contract['swap'],
                                  'sample_finished_elapsed_ns': time.monotonic_ns() - start})
                if w07 is not None:
                    snapshots[-1]['terminal_generations'] = terminals
                require(len(snapshots) <= DRIVER_SECONDS + 8, 'RESOURCE_SAMPLE_BOUND')
                require(os.statvfs(run.path).f_bavail * os.statvfs(run.path).f_frsize >= MIN_FREE, 'DISK_RESOURCE_STOP')
                require(sum(item['rss_bytes'] or 0 for item in node_samples + child_samples + [own]) <= MEMORY, 'MEMORY_RESOURCE_STOP')
                require(time.monotonic_ns() <= work_deadline, 'WHOLE_DRIVER_TIMEOUT')
                require(stdout.stat().st_size + stderr.stat().st_size <= MAX_PUBLIC_JSON, 'DRIVER_LOG_BOUND')
                if common.child_exited(child):
                    require(not common.session_members(child.pid), 'DRIVER_LEFT_LIVE_HELPERS')
                    break
                if time.monotonic_ns() - start >= next_metrics:
                    require(not take_sample('periodic', next_metrics), 'STORAGE_COLLECTION_INVALID')
                    next_metrics = last_metric_finished + sampler_module.PERIOD_NS
                require(time.monotonic_ns() <= work_deadline, 'WHOLE_DRIVER_TIMEOUT')
                require(stdout.stat().st_size + stderr.stat().st_size <= MAX_PUBLIC_JSON, 'DRIVER_LOG_BOUND')
                if common.child_exited(child):
                    require(not common.session_members(child.pid), 'DRIVER_LEFT_LIVE_HELPERS')
                    break
                time.sleep(1 if driver_work_deadline_ns is None else
                           min(1, max(0, (work_deadline - time.monotonic_ns()) / 1000000000)))
    except BaseException as error:
        primary_error = remember_failure(primary_error, error)
    finally:
        # Finish each independent evidence step. A later cleanup/storage/file
        # error is retained on the first exception, never substituted for it.
        try:
            if sampler is not None and child is not None:
                sampler.value['driver_finished_ns'] = sampler.offset()
                if native_sampler is not None:
                    native_sampler.value['driver_finished_ns'] = sampler.value['driver_finished_ns']
            if child is not None:
                process = process or {'pid': child.pid, 'state': 'UNRECORDED_START_FAILURE'}
                process.update(state='TERMINAL' if child.returncode is not None else 'CLEANUP_FAILED',
                               exit_code=child.returncode, cleanup=child.cec_cleanup)
                lab.atomic_json(directory / 'process.json', process)
        except BaseException as error:
            primary_error = remember_failure(primary_error, error)
        try:
            cleanup = None if child is None else getattr(child, 'cec_cleanup', None)
            cleanup_complete = (type(cleanup) is dict and cleanup.get('live_members_after') == []
                and cleanup.get('errors') == [])
            if sampler is not None and child is not None and child.returncode is not None and cleanup_complete and common.TERMINATION_REQUESTED is None:
                final_start = absolute_driver_marker(start, sampler.value['driver_finished_ns'])
                require(not take_sample('after_driver'), 'STORAGE_COLLECTION_INVALID')
                require(time.monotonic_ns() - final_start <= sampler_module.FINAL_GRACE_NS,
                        'STORAGE_FINAL_COLLECTION_TIMEOUT')
        except BaseException as error:
            if sampler is not None:
                codes = sampler.value.setdefault('failure_codes', [])
                if 'STORAGE_FINAL_COLLECTION_INVALID' not in codes:
                    codes.append('STORAGE_FINAL_COLLECTION_INVALID')
            if native_sampler is not None:
                codes = native_sampler.value.setdefault('failure_codes', [])
                if 'NATIVE_STORAGE_FINAL_COLLECTION_INVALID' not in codes:
                    codes.append('NATIVE_STORAGE_FINAL_COLLECTION_INVALID')
            primary_error = remember_failure(primary_error, error)
        cleanup = None if child is None else getattr(child, 'cec_cleanup', None)
        cleanup_complete = (type(cleanup) is dict and cleanup.get('live_members_after') == []
            and cleanup.get('errors') == [] and cleanup.get('forced_termination') is False)
        if (w07 is not None and primary_error is None and child is not None and child.returncode == 0
                and cleanup_complete and common.TERMINATION_REQUESTED is None):
            try:
                w07_post_driver_drain(w07, w07_hook, records, run.check_process, start_ns=start,
                    work_deadline_ns=work_deadline,
                    observe=capture_w07_drain_snapshot,
                    cancelled=lambda: common.TERMINATION_REQUESTED)
            except BaseException as error:
                primary_error = remember_failure(primary_error, error)
        if common.TERMINATION_REQUESTED is not None and primary_error is None:
            primary_error = Failure('EXTERNAL_TERMINATION')
        network_accounting = None
        try:
            if network_module is not None:
                started = None if sampler is None else sampler.value.get('driver_started_ns')
                finished = None if sampler is None else sampler.value.get('driver_finished_ns')
                try:
                    started, finished = absolute_driver_marker(start, started), absolute_driver_marker(start, finished)
                except Failure:
                    started, finished = None, None
                hook_failure_code = None
                if network_hook is not None:
                    cleanup = None if child is None else getattr(child, 'cec_cleanup', None)
                    terminal = (child is not None and child.returncode is not None
                        and type(cleanup) is dict and cleanup.get('live_members_after') == []
                        and cleanup.get('errors') == [] and cleanup.get('forced_termination') is False
                        and type(started) is int and type(finished) is int
                        and 0 <= started <= finished <= time.monotonic_ns())
                    try:
                        if primary_error is None and common.TERMINATION_REQUESTED is None and terminal:
                            # The existing context has checked all helper-group
                            # members while the leader's PID was still pinned,
                            # then reaped it. The hook checks that same handle.
                            completed = network_hook.after_driver(child, started, finished)
                            require(type(completed) is dict and completed.get('status') == 'COMPLETE',
                                    'CONTROLLER_INPUT_INVALID')
                        else:
                            hook_failure_code = 'CONTROLLER_COLLECTION_CANCELLED'
                            if primary_error is None:
                                primary_error = Failure('CONTROLLER_DRIVER_NOT_TERMINAL')
                                hook_failure_code = 'CONTROLLER_DRIVER_NOT_TERMINAL'
                    except BaseException as error:
                        primary_error = remember_failure(primary_error, error)
                        hook_failure_code = 'CONTROLLER_COLLECTION_FAILED'
                    if hook_failure_code is not None:
                        try:
                            network_hook.cancel()
                        except BaseException as error:
                            primary_error = remember_failure(primary_error, error)
                    if network_state is None:
                        # Validate a retained INCOMPLETE request through the
                        # original parser, including all authoritative joins.
                        network_state = network_module.begin(private, binding, roster, clock,
                            expected_route_plan=network_context.get('route_plan'),
                            expected_namespaces=network_context.get('namespaces'))
                network_accounting = network_module.finish(network_state, private, started, finished)
                if hook_failure_code is not None:
                    network_accounting = network_module.incomplete(network_accounting['binding'],
                        *network_accounting['failure_codes'], hook_failure_code,
                        request_sha256=network_accounting['request_sha256'],
                        route_plan_sha256=network_accounting['route_plan_sha256'])
        except BaseException as error:
            primary_error = remember_failure(primary_error, error)
            # A consumer finalization exception is a failed run, with no
            # manufactured counter scope. Original request/response remain.
            network_accounting = None
        try:
            resource = {'schema': (W07_RESOURCE_SCHEMA if w07 is not None else
                                   'cec-concurrent-resource-observations-v8' if resource_v8
                                   else 'cec-concurrent-resource-observations-v7'), 'cgroup_io_mode': io_mode,
                'run_id': run.manifest['run_id'], 'scope': 'whole driver including setup/warmup; supervisor origin separate from Rust clocks',
                'process_observations': snapshots, 'node_metric_observations': metrics,
                'storage_observations': None if sampler is None else sampler.value,
                'native_storage_observations': None if native_sampler is None else native_sampler.value,
                'network_accounting': network_accounting,
                'clock_ticks_per_second': os.sysconf('SC_CLK_TCK'), 'storage_before': before_storage,
                'limitations': ['CPU masks constrain inherited descendants; sampled threads can miss short-lived children.',
                    'Process IO is OS per-process accounting at observed endpoints; short-lived/unobserved children and startup/exit intervals are not complete device or whole-network write attribution.',
                    'Cgroup IO is separately declared; unavailable io.stat is null, never zero or a replacement device measurement.',
                    'CPUs are not exclusively reserved against unrelated host processes.', 'RSS sampling is not exact simultaneous peak.',
                    'Cgroup IO is whole-service device-layer accounting, not per-note logical writes.',
                    'Owned-veth counters are separate from logical CEC frames; physical WAN and unique payload bytes remain null.',
                    sampler_module.SCOPE, sampler_module.NATIVE_SCOPE,
                    'CEC test cgroup forbids swapping; swap denial events are distinct from swap usage.']}
            if w07 is not None:
                resource['scope'] = ('W07 process samples begin after authenticated release; endpoint boundaries span '
                    'warmup and measurement; whole-service and terminal wait accounting retain their separate scopes')
                resource['limitations'].append('W07 held warmup has no periodic process samples; intentionally terminal '
                    'v003 endpoint values remain unavailable; post-measurement restart is absent from measured samples.')
            if resource_v8:
                resource.update(boot_id=supervisor_boot_id,
                                time_namespace_inode=supervisor_time_namespace_inode,
                                monotonic_origin_ns=start)
            atomic_resource(lab, directory / 'resources.json', resource, 'RESOURCE_OUTPUT_BOUND')
        except BaseException as error:
            primary_error = remember_failure(primary_error, error)
    if primary_error is not None:
        raise primary_error
    require(common.TERMINATION_REQUESTED is None, 'EXTERNAL_TERMINATION')
    return child.returncode


def same_identity_alive(pid, start_ticks, *, proc=Path('/proc')):
    try:
        fields = text(proc / str(pid) / 'stat').rsplit(')', 1)[1].split()
    except FileNotFoundError:
        return False
    return fields[0] != 'Z' and int(fields[19]) == int(start_ticks)


def stopped_unit(properties, before, *, cgroups=Path('/sys/fs/cgroup')):
    relative = Path(before['relative_path'])
    require(relative.is_absolute() and '..' not in relative.parts and relative.name == before['unit'], 'CLOSEOUT_CGROUP_PATH')
    require(properties['Id'] == before['unit'] and properties['MainPID'] == '0'
            and properties['ActiveState'] in ['inactive', 'failed'], 'CALIBRATION_SERVICE_NOT_STOPPED')
    if properties['LoadState'] != 'not-found':
        require(properties['InvocationID'] == before['invocation_id'], 'STOPPED_SERVICE_REPLACED')
    base = cgroups / before['relative_path'].lstrip('/')
    if base.exists():
        require(not text(base / 'cgroup.procs'), 'CALIBRATION_CGROUP_NOT_EMPTY')
        events = dict(line.split() for line in text(base / 'cgroup.events').splitlines())
        require(events.get('populated') == '0', 'CALIBRATION_CGROUP_NOT_EMPTY')
    return {'properties': properties, 'recorded_cgroup_exists': base.exists(), 'populated': False}


def network_closeout_identities(rows, result, *, w07=None):
    require(type(rows) is list and len(rows) <= 10000, 'CLOSEOUT_PROCESS_BOUND')
    retained = result.get('owned_network_children', [])
    if w07 is None:
        require(type(retained) is list and len(retained) <= 8, 'CLOSEOUT_OWNED_HANDLE_BOUND')
    else:
        require(type(w07) in (W07ExpectedGenerations, W07VerifiedEvidence) and result.get('run_id') == w07.run_id
                and result.get('mode') == w07.mode, 'W07_CLOSEOUT_CAPABILITY')
        if type(w07) is W07ExpectedGenerations:
            w07.closeout_identities(rows, retained)
        else:
            expected = {(r['pid'], r['start_ticks'], r['kind']) for r in w07.value['generations']}
            require(len(rows) == len(retained) == 10 and result.get('lifecycle_task_io') == w07.lifecycle
                    and {(r['pid'], int(r['start_ticks']), r['kind']) for r in rows} == expected
                    and {(r['pid'], int(r['start_ticks']), r['kind']) for r in retained} == expected,
                    'W07_CLOSEOUT_GENERATION_CENSUS')
    identities = {(item['pid'], int(item['start_ticks'])) for item in rows if item['start_ticks'] is not None}
    # The retained direct-child observations remain authoritative when a
    # persistent process-record write failed, including known start identities.
    identities.update((item['pid'], int(item['start_ticks'])) for item in retained if item['start_ticks'] is not None)
    missing = [item for item in rows if item['start_ticks'] is None]
    # A failed first persistent write can omit a retained direct child from
    # processes.json entirely. Its safe result observation still needs an
    # explicit disposition, under the same already-checked empty cgroup.
    missing.extend(item for item in retained if item['start_ticks'] is None
                   and not any(row['pid'] == item['pid'] for row in rows))
    reaped, seen = [], set()
    for item in missing:
        matches = [held for held in retained if held['pid'] == item['pid'] and held['kind'] == item['kind']]
        require(result['status'] == 'FAIL' and len(matches) == 1
                and type(item['pid']) is int and item['pid'] > 0 and item['pid'] not in seen
                and item['kind'] in ['node', 'engine']
                and item['terminal'] in ['OWNED_CHILD_REAPED', 'OWNED_CHILD_REAPED_AFTER_FAILURE']
                and type(item['exit_code']) is int
                and all(matches[0].get(key) == item[key] for key in ['start_ticks', 'terminal', 'exit_code'])
                and type(matches[0].get('exit_code')) is int, 'MISSING_START_IDENTITY_OWNERSHIP_UNCONFIRMED')
        seen.add(item['pid'])
        reaped.append({'pid': item['pid'], 'kind': item['kind'], 'exit_code': item['exit_code'],
            'disposition': 'REAPED_DIRECT_CHILD_AND_EMPTY_OWNED_CGROUP_NO_PID_IDENTITY_CLAIM'})
    return identities, reaped


def accounting_closeout_identities(value, status):
    require(type(value) is dict and value.get('schema') == 'cec-lifecycle-task-io-v1'
            and type(value.get('complete')) is bool and (status != 'PASS' or value['complete']),
            'CLOSEOUT_LIFECYCLE_ACCOUNTING_REQUIRED')
    identities, missing = set(), []
    for key, limit in [('direct_children', MAX_ACCOUNTED_CHILDREN), ('adopted_children', TASKS)]:
        require(type(value.get(key)) is list and len(value[key]) <= limit, 'CLOSEOUT_ACCOUNTING_CENSUS_BOUND')
        for row in value[key]:
            require(type(row['pid']) is int and row['pid'] > 0, 'CLOSEOUT_ACCOUNTING_PID')
            if row['start_ticks'] is None:
                require(status == 'FAIL' and not value['complete'] and row['terminal'] == 'WAIT4_REAPED'
                        and type(row['exit_code']) is int, 'CLOSEOUT_ACCOUNTING_IDENTITY_UNCONFIRMED')
                missing.append({'pid': row['pid'], 'exit_code': row['exit_code'],
                    'disposition': 'EXACT_CHILD_WAIT4_REAPED_NO_START_IDENTITY_CLAIM'})
            else:
                require(type(row['start_ticks']) is int and row['start_ticks'] >= 0, 'CLOSEOUT_ACCOUNTING_START')
                identities.add((row['pid'], row['start_ticks']))
    return identities, missing


def recovery_backup_result_join(native, private_backup):
    stage = native['stages']['fresh_encrypted_secret_backup_rescan']
    fields = {'schema','outcome','tx_id_hex','fresh_wallet_directory','full_history_from_trusted_genesis',
        'verified_height','checkpointed_payment_independently_owned','owned_values_match',
        'seed_recovery_guard_preserved','backup_mode','backup_plaintext_exported','scope'}
    require(type(stage) is dict and set(stage) == fields and type(private_backup) is dict
            and all(private_backup.get(k) == v for k,v in stage.items()),
            'RECOVERY_CLOSEOUT_BACKUP_NATIVE_STAGE_JOIN')


def recovery_terminal_identities(result, process_rows):
    """Check actual retained recovery waits; resource sampling has a distinct scope."""
    require(result.get('schema') == 'cec-concurrent-supervisor-v1' and result.get('status') == 'PASS'
            and result.get('mode') == 'cec' and result.get('kind') == 'real_wallet'
            and result.get('driver_exit_code') == 0 and result.get('performance_population') is False
            and result.get('scenario_actions') == 1 and result.get('warmup_actions') == 0
            and result.get('measured_actions') == 0 and result.get('cleanup_failure_codes') == []
            and not any(k in result for k in ('failure_code', 'termination_signal', 'cleanup_error')),
            'RECOVERY_CLOSEOUT_TYPED_SUPERVISOR')
    require(result.get('stopped') == {'status':'STOPPED', 'process_records':8,
            'history_preserved':True, 'already_stopped':False}, 'RECOVERY_CLOSEOUT_STRICT_STOP')
    lifecycle = result.get('lifecycle_task_io', {})
    identities, missing = accounting_closeout_identities(lifecycle, 'PASS')
    require(not missing and lifecycle.get('reason_codes') == []
            and lifecycle.get('remaining_direct_children') == []
            and lifecycle.get('subreaper_enabled') is True, 'RECOVERY_CLOSEOUT_ACCOUNTING_COMPLETE')
    direct = lifecycle['direct_children']
    expected = [(kind, i) for kind in ('node', 'engine') for i in range(4)] + [('driver', None)]
    require(sorted([(r.get('role'), r.get('validator_index')) for r in direct
            if r.get('role') != 'supervisor_child'], key=str) == sorted(expected, key=str)
            and all(r.get('terminal') == 'WAIT4_REAPED' and type(r.get('exit_code')) is int
                    for r in direct + lifecycle['adopted_children']), 'RECOVERY_CLOSEOUT_N4_ROLE_CENSUS')
    require(type(process_rows) is list and len(process_rows) == 8
            and {(r.get('operator'), r.get('kind')) for r in process_rows} ==
                {(f'v{i:03}', k) for i in range(4) for k in ('node','engine')}
            and all(r.get('terminal') == 'EXIT_OBSERVED' and r.get('exit_code') == 0
                    for r in process_rows), 'RECOVERY_CLOSEOUT_NATIVE_RECORD_CENSUS')
    retained = result.get('owned_network_children')
    require(type(retained) is list and len(retained) == 8
            and all(r.get('terminal') == 'OWNED_CHILD_REAPED' and r.get('exit_code') == 0 for r in retained)
            and {(r['pid'], int(r['start_ticks']), r['kind']) for r in retained} ==
                {(r['pid'], int(r['start_ticks']), r['kind']) for r in process_rows},
            'RECOVERY_CLOSEOUT_RETAINED_NATIVE_JOIN')
    rows = result.get('namespace_cleanup')
    require(type(rows) is list and 1 <= len(rows) <= 1024
            and all(r.get('reaped') is True and r.get('identity_absent') is True
                    and not r.get('cleanup_error') for r in rows)
            and result.get('namespace_fds_closed') is True
            and result.get('namespace_lease_released') is True, 'RECOVERY_CLOSEOUT_NAMESPACE_CLEANUP')
    census = result.get('namespace_census', {})
    terminal = census.get('identities')
    require(type(terminal) is list and 1 <= len(terminal) <= 1024
            and census.get('identities_absent') == len(terminal)
            and census.get('only_outer_and_wrapper_ancestors_live') is True
            and census.get('external_unit_and_cgroup_absence') == 'REQUIRED_AFTER_WRAPPER_EXIT'
            and all(r.get('identity_absent') is True for r in terminal), 'RECOVERY_CLOSEOUT_NAMESPACE_CENSUS')
    terminal_ids = {(r['pid'], int(r['start_ticks'])) for r in terminal}
    require(len(terminal_ids) == len(terminal)
            and {(r['pid'], int(r['start_ticks'])) for r in rows} <= terminal_ids,
            'RECOVERY_CLOSEOUT_TERMINAL_RECORD_JOIN')
    forwarders = result.get('forwarders')
    require(type(forwarders) is dict and set(forwarders) == {'client','v000','v001','v002','v003'}
            and all(row.get('status') == 'STOPPED' for row in forwarders.values()),
            'RECOVERY_CLOSEOUT_FORWARDERS_TERMINAL')
    identities.update(terminal_ids)
    native_ids, native_missing = network_closeout_identities(process_rows, result)
    require(not native_missing and native_ids <= identities, 'RECOVERY_CLOSEOUT_NATIVE_ACCOUNTING_JOIN')
    return identities


def verify_recovery_stopped(common, args):
    """Dedicated stopped recovery oracle; never emits benchmark samples or starts daemons."""
    require(re.fullmatch(r'a4-recovery-0[1-4]', args.name), 'RECOVERY_CLOSEOUT_FIXED_NAME')
    lab, run = load_reviewed_run(common, args.run_dir)
    directory = run.path / 'evidence' / ('concurrent-' + args.name)
    with run.lock(False):
        result_path = directory / 'result.json'
        result = read_json(result_path, private=True)
        result_hash = sha(result_path)
        require(result.get('run_id') == run.manifest['run_id']
                and result.get('manifest_sha256') == run.manifest_hash
                and run.manifest.get('dirty_tree') == [], 'RECOVERY_CLOSEOUT_RUN_SOURCE')
        for field in ('driver_sha256', 'driver_freeze_sha256', 'network_freeze_sha256'):
            require(result['freezes'][field] == identity(getattr(args, field)), 'RECOVERY_CLOSEOUT_FREEZE_IDENTITY')
        network_path = canonical(args.network_freeze, SUPPORT / 'evidence')
        driver_path = canonical(args.driver_freeze, SUPPORT / 'evidence')
        require(sha(network_path) == args.network_freeze_sha256
                and sha(driver_path) == args.driver_freeze_sha256, 'RECOVERY_CLOSEOUT_FREEZE_CHANGED')
        source_map = read_json(network_path)['source_sha256']
        builder_source = 'scripts/cec-a4-recovery-inputs.py'
        require(source_map == result['freezes']['source_sha256']
                and sha(ROOT / builder_source) == source_map.get(builder_source), 'RECOVERY_CLOSEOUT_BUILDER_SOURCE')
        spec = importlib.util.spec_from_file_location('cec_recovery_stopped_inputs', ROOT / builder_source)
        builder = importlib.util.module_from_spec(spec); spec.loader.exec_module(builder)
        declaration_path = directory / 'private/recovery-declaration.json'
        declaration = read_json(declaration_path, private=True)
        require(sha(declaration_path) == result['plans']['wrapper_sha256'] == result['plans']['reference_sha256'],
                'RECOVERY_CLOSEOUT_DECLARATION_HASH')
        bench_api = types.SimpleNamespace(ROOT=ROOT, SUPPORT=SUPPORT, sha=sha, canonical=canonical,
            read_json=read_json, resolve_driver_freeze=resolve_driver_freeze, pinned_evidence=pinned_evidence)
        authority_path = Path(declaration['authority']['path'])
        require(sha(authority_path) == declaration['authority']['sha256'], 'RECOVERY_CLOSEOUT_AUTHORITY_HASH')
        authority = builder.qualified(authority_path, bench_api)
        require(authority['source_commit'] == run.manifest['code_commit']
                and authority['source_sha256'] == source_map
                and authority['driver_freeze'] == {'path':str(driver_path),'sha256':args.driver_freeze_sha256}
                and authority['network_freeze'] == {'path':str(network_path),'sha256':args.network_freeze_sha256}
                and all(sha(ROOT / p) == h for p,h in source_map.items()), 'RECOVERY_CLOSEOUT_FULL_SOURCE_JOIN')
        controller = builder.load(builder.CONTROLLER, 'cec_recovery_stopped_controller')
        controller.shape(declaration)
        controller.validate_authority(authority, {'input':{'build_freeze':authority['build_freeze']}},
            result['freezes'], bench_api, run)
        require(declaration['run_id'] == run.manifest['run_id']
                and declaration['manifest_sha256'] == run.manifest_hash
                and declaration['wallet_binary_sha256'] == run.manifest['binaries']['wallet']['sha256'],
                'RECOVERY_CLOSEOUT_DECLARATION_CONTEXT')
        for name in ('sender_config', 'recipient_config', 'payment_request'):
            path = canonical(Path(declaration[name]['path']), run.path, True)
            require(sha(path) == declaration[name]['sha256'], 'RECOVERY_CLOSEOUT_PRIVATE_INPUT_CHANGED')
            if name != 'payment_request':
                require(run.manifest['immutable_files_sha256'].get(str(path.relative_to(run.path))) == sha(path),
                        'RECOVERY_CLOSEOUT_INITIALIZER_CONFIG')
        native_path = directory / 'a4-recovery/result.json'
        native = read_json(native_path, private=True)
        native_hash = sha(native_path)
        require(native == result.get('a4_recovery'), 'RECOVERY_CLOSEOUT_NATIVE_RESULT_JOIN')
        # The exact production projection checks observed publication/disconnect/receipt order,
        # actual PENDING_UNKNOWN, child exits, trusted full replay and guarded fresh backup scan.
        builder.projection(native, result['verified_replay'])
        identities = recovery_terminal_identities(result, run.processes())
        before = result['resource_contract_before']
        require(before['unit'] == 'cec-bench-concurrent-' + args.name + '.service'
                and result['cgroup_io_mode'] == args.cgroup_io_mode, 'RECOVERY_CLOSEOUT_UNIT_CONTEXT')
        props = systemd_properties(before['unit'], ['Id','LoadState','ActiveState','MainPID','InvocationID'])
        unit = stopped_unit(props, before)
        require(not any(same_identity_alive(pid,tick) for pid,tick in identities), 'OWNED_PROCESS_REMAINS')
        process_rows = run.processes()
        for row in process_rows:
            if row['kind'] == 'engine':
                operator = next(v for v in run.manifest['validators'] if v['operator_id'] == row['operator'])
                require(run.native_preflight(operator) == row.get('native_signing_state_after_stop'),
                        'RECOVERY_CLOSEOUT_DURABLE_SIGNING_HISTORY_CHANGED')
        storage = common.storage_snapshot(run)
        require(storage == result.get('storage_after_stop') and len(storage) == 8
                and all(row.get('status') == 'OBSERVED' and row.get('files',0)>0 for row in storage),
                'RECOVERY_CLOSEOUT_DURABLE_STORAGE_CHANGED')
        require(not (directory/'process.json').exists() and not (directory/'resources.json').exists(),
                'RECOVERY_CLOSEOUT_NO_BENCHMARK_ARTIFACTS')
        backup = directory / 'a4-recovery/backup-rescan'
        private_backup = read_json(backup/'result.json', private=True)
        recovery_backup_result_join(native, private_backup)
        encrypted = canonical(backup/'secret-backup.age', run.path, True)
        require(regular(encrypted, True).st_mode & 0o777 == 0o600
                and sha(encrypted) == private_backup.get('backup_sha256')
                and private_backup.get('outcome') == 'PASS'
                and private_backup.get('verified_height') == result['verified_replay']['height'],
                'RECOVERY_CLOSEOUT_ENCRYPTED_BACKUP_CHANGED')
        for name in ('restored-wallet','restored-keyring'):
            path = canonical(backup/name, run.path)
            require(path.is_dir() and path.stat().st_uid == os.getuid() and path.stat().st_mode & 0o077 == 0,
                    'RECOVERY_CLOSEOUT_FRESH_RESTORED_PRIVATE_SURFACE')
        # Recheck genuine signed history offline with the same frozen generator.
        # This launches no validator, creates no signing identity, and never reads/restores private vote history.
        replay_log = directory/'recovery-closeout-replay.log'
        require(not replay_log.exists(), 'RECOVERY_CLOSEOUT_REPLAY_ALREADY_PRESENT')
        history = canonical(backup/'signed-history', run.path)
        argv = [run.binary('generator'),'__replay',str(run.path),str(history),str(result['verified_replay']['height'])]
        require(sha(Path(argv[0])) == run.manifest['binaries']['generator']['sha256'], 'RECOVERY_CLOSEOUT_REPLAY_IMAGE')
        runner_path = ROOT/'scripts/cec-dev.py'
        require(sha(runner_path) == source_map.get('scripts/cec-dev.py'), 'RECOVERY_CLOSEOUT_BOUNDED_RUNNER_SOURCE')
        spec = importlib.util.spec_from_file_location('cec_recovery_closeout_runner', runner_path)
        runner = importlib.util.module_from_spec(spec); spec.loader.exec_module(runner)
        replay_command = runner.bounded_command(argv, ROOT, directory, 'recovery-closeout-replay', 90,
            {'PATH':os.defpath,'LANG':'C.UTF-8','RAYON_NUM_THREADS':'1','GOMAXPROCS':'1'})
        require(replay_command['exit_code'] == 0 and replay_command['result'] == 'PASS'
                and replay_command['timed_out_or_interrupted'] is False
                and replay_command['output_limit_exceeded'] is False and read_json(replay_log, private=True) == result['verified_replay']['verified'],
                'RECOVERY_CLOSEOUT_STRICT_SIGNED_REPLAY')
        require(sha(result_path) == result_hash and sha(native_path) == native_hash
                and all(sha(ROOT / p) == h for p,h in source_map.items())
                and not any(same_identity_alive(pid,tick) for pid,tick in identities), 'RECOVERY_CLOSEOUT_INPUT_OR_IDENTITY_CHANGED')
        closeout = {'schema':'cec-concurrent-closeout-v1','status':'PASS','run_id':run.manifest['run_id'],
            'supervisor_result_status':'PASS','result_sha256':result_hash,'cgroup_io_mode':args.cgroup_io_mode,
            'identities_checked':len(identities),'reaped_without_start_identity':[],
            'accounting_reaped_without_start_identity':[],'unit':unit,'lifecycle_accounting_complete':True,
            'resource_accounting_disposition':'RECOVERY_LIFECYCLE_ONLY_NO_RESOURCE_MEASUREMENT',
            'recovery_native_result_sha256':sha(native_path),'recovery_authority_sha256':declaration['authority']['sha256'],
            'recovery_replay_log_sha256':sha(replay_log),'recovery_replay_command':replay_command,
            'scope':'Actual stopped recovery lifecycle, durable history and offline signed replay; no benchmark resources or native gate acceptance.'}
        lab.write_new(directory/'closeout.json',lab.encoded(closeout))
    print(json.dumps({'status':'STOPPED_VERIFIED','run_id':run.manifest['run_id'],'identities_checked':len(identities),
                      'resource_measurements':'NOT_RUN_FOR_THIS_CASE'}))
    return 0


def verify_privacy_stopped(common, args):
    """Dedicated stopped privacy oracle; never emits benchmark samples or starts daemons."""
    require(args.name == 'a4-privacy-memo-01', 'PRIVACY_CLOSEOUT_FIXED_NAME')
    lab, run = load_reviewed_run(common, args.run_dir)
    directory = run.path / 'evidence' / ('concurrent-' + args.name)
    with run.lock(False):
        result_path = directory / 'result.json'
        result = read_json(result_path, private=True)
        result_hash = sha(result_path)
        require(result.get('run_id') == run.manifest['run_id']
                and result.get('manifest_sha256') == run.manifest_hash
                and run.manifest.get('dirty_tree') == [], 'PRIVACY_CLOSEOUT_RUN_SOURCE')
        for field in ('driver_sha256', 'driver_freeze_sha256', 'network_freeze_sha256'):
            require(result['freezes'][field] == identity(getattr(args, field)), 'PRIVACY_CLOSEOUT_FREEZE_IDENTITY')
        network_path = canonical(args.network_freeze, SUPPORT / 'evidence')
        driver_path = canonical(args.driver_freeze, SUPPORT / 'evidence')
        require(sha(network_path) == args.network_freeze_sha256
                and sha(driver_path) == args.driver_freeze_sha256, 'PRIVACY_CLOSEOUT_FREEZE_CHANGED')
        source_map = read_json(network_path)['source_sha256']
        builder_source = 'scripts/cec-a4-privacy-inputs.py'
        require(source_map == result['freezes']['source_sha256']
                and sha(ROOT / builder_source) == source_map.get(builder_source), 'PRIVACY_CLOSEOUT_BUILDER_SOURCE')
        spec = importlib.util.spec_from_file_location('cec_privacy_stopped_inputs', ROOT / builder_source)
        builder = importlib.util.module_from_spec(spec); spec.loader.exec_module(builder)
        declaration_path = directory / 'private/privacy-declaration.json'
        declaration = read_json(declaration_path, private=True)
        require(sha(declaration_path) == result['plans']['wrapper_sha256'] == result['plans']['reference_sha256'],
                'PRIVACY_CLOSEOUT_DECLARATION_HASH')
        bench_api = types.SimpleNamespace(ROOT=ROOT, SUPPORT=SUPPORT, sha=sha, canonical=canonical,
            read_json=read_json, resolve_driver_freeze=resolve_driver_freeze, pinned_evidence=pinned_evidence)
        authority_path = Path(declaration['authority']['path'])
        require(sha(authority_path) == declaration['authority']['sha256'], 'PRIVACY_CLOSEOUT_AUTHORITY_HASH')
        authority = builder.qualified(authority_path, bench_api)
        require(authority['source_commit'] == run.manifest['code_commit']
                and authority['source_sha256'] == source_map
                and authority['driver_freeze'] == {'path':str(driver_path),'sha256':args.driver_freeze_sha256}
                and authority['network_freeze'] == {'path':str(network_path),'sha256':args.network_freeze_sha256}
                and all(sha(ROOT / p) == h for p,h in source_map.items()), 'PRIVACY_CLOSEOUT_FULL_SOURCE_JOIN')
        controller = builder.load(builder.CONTROLLER, 'cec_privacy_stopped_controller')
        controller.shape(declaration)
        controller.validate_authority(authority, {'input':{'build_freeze':authority['build_freeze']}},
            result['freezes'], bench_api, run)
        require(declaration['run_id'] == run.manifest['run_id']
                and declaration['manifest_sha256'] == run.manifest_hash
                and declaration['wallet_binary_sha256'] == run.manifest['binaries']['wallet']['sha256'],
                'PRIVACY_CLOSEOUT_DECLARATION_CONTEXT')
        for name in ('sender_config', 'recipient_config', 'payment_request'):
            path = canonical(Path(declaration[name]['path']), run.path, True)
            require(sha(path) == declaration[name]['sha256'], 'PRIVACY_CLOSEOUT_PRIVATE_INPUT_CHANGED')
            if name != 'payment_request':
                require(run.manifest['immutable_files_sha256'].get(str(path.relative_to(run.path))) == sha(path),
                        'PRIVACY_CLOSEOUT_INITIALIZER_CONFIG')
        native_path = directory / 'privacy-native.json'
        native = read_json(native_path, private=True)
        native_hash = sha(native_path)
        require(native == result.get('a4_privacy'), 'PRIVACY_CLOSEOUT_NATIVE_RESULT_JOIN')
        # The dedicated privacy projection checks genuine prepared memo material,
        # actual recipient inclusion, complete live surfaces and trusted signed replay.
        builder.projection(native, result['verified_replay'])
        identities = recovery_terminal_identities(result, run.processes())
        before = result['resource_contract_before']
        require(before['unit'] == 'cec-bench-concurrent-' + args.name + '.service'
                and result['cgroup_io_mode'] == args.cgroup_io_mode, 'PRIVACY_CLOSEOUT_UNIT_CONTEXT')
        props = systemd_properties(before['unit'], ['Id','LoadState','ActiveState','MainPID','InvocationID'])
        unit = stopped_unit(props, before)
        require(not any(same_identity_alive(pid,tick) for pid,tick in identities), 'OWNED_PROCESS_REMAINS')
        process_rows = run.processes()
        for row in process_rows:
            if row['kind'] == 'engine':
                operator = next(v for v in run.manifest['validators'] if v['operator_id'] == row['operator'])
                require(run.native_preflight(operator) == row.get('native_signing_state_after_stop'),
                        'PRIVACY_CLOSEOUT_DURABLE_SIGNING_HISTORY_CHANGED')
        storage = common.storage_snapshot(run)
        require(storage == result.get('storage_after_stop') and len(storage) == 8
                and all(row.get('status') == 'OBSERVED' and row.get('files',0)>0 for row in storage),
                'PRIVACY_CLOSEOUT_DURABLE_STORAGE_CHANGED')
        require(not (directory/'process.json').exists() and not (directory/'resources.json').exists(),
                'PRIVACY_CLOSEOUT_NO_BENCHMARK_ARTIFACTS')
        # Recheck genuine signed history offline with the same frozen generator.
        # This launches no validator, creates no signing identity, and never reads/restores private vote history.
        replay_log = directory/'privacy-closeout-replay.log'
        require(not replay_log.exists(), 'PRIVACY_CLOSEOUT_REPLAY_ALREADY_PRESENT')
        history = canonical(run.path / result['verified_replay']['evidence'] / 'v002', run.path)
        argv = [run.binary('generator'),'__replay',str(run.path),str(history),str(result['verified_replay']['height'])]
        require(sha(Path(argv[0])) == run.manifest['binaries']['generator']['sha256'], 'PRIVACY_CLOSEOUT_REPLAY_IMAGE')
        runner_path = ROOT/'scripts/cec-dev.py'
        require(sha(runner_path) == source_map.get('scripts/cec-dev.py'), 'PRIVACY_CLOSEOUT_BOUNDED_RUNNER_SOURCE')
        spec = importlib.util.spec_from_file_location('cec_privacy_closeout_runner', runner_path)
        runner = importlib.util.module_from_spec(spec); spec.loader.exec_module(runner)
        replay_command = runner.bounded_command(argv, ROOT, directory, 'privacy-closeout-replay', 90,
            {'PATH':os.defpath,'LANG':'C.UTF-8','RAYON_NUM_THREADS':'1','GOMAXPROCS':'1'})
        require(replay_command['exit_code'] == 0 and replay_command['result'] == 'PASS'
                and replay_command['timed_out_or_interrupted'] is False
                and replay_command['output_limit_exceeded'] is False and read_json(replay_log, private=True) == result['verified_replay']['verified'],
                'PRIVACY_CLOSEOUT_STRICT_SIGNED_REPLAY')
        require(sha(result_path) == result_hash and sha(native_path) == native_hash
                and all(sha(ROOT / p) == h for p,h in source_map.items())
                and not any(same_identity_alive(pid,tick) for pid,tick in identities), 'PRIVACY_CLOSEOUT_INPUT_OR_IDENTITY_CHANGED')
        closeout = {'schema':'cec-concurrent-closeout-v1','status':'PASS','run_id':run.manifest['run_id'],
            'supervisor_result_status':'PASS','result_sha256':result_hash,'cgroup_io_mode':args.cgroup_io_mode,
            'identities_checked':len(identities),'reaped_without_start_identity':[],
            'accounting_reaped_without_start_identity':[],'unit':unit,'lifecycle_accounting_complete':True,
            'resource_accounting_disposition':'PRIVACY_LIFECYCLE_ONLY_NO_RESOURCE_MEASUREMENT',
            'privacy_native_result_sha256':sha(native_path),'privacy_authority_sha256':declaration['authority']['sha256'],
            'privacy_replay_log_sha256':sha(replay_log),'privacy_replay_command':replay_command,
            'scope':'Actual stopped privacy lifecycle, durable history and offline signed replay; no benchmark resources or native gate acceptance.'}
        lab.write_new(directory/'closeout.json',lab.encoded(closeout))
    print(json.dumps({'status':'STOPPED_VERIFIED','run_id':run.manifest['run_id'],'identities_checked':len(identities),
                      'resource_measurements':'NOT_RUN_FOR_THIS_CASE'}))
    return 0


def verify_stopped(common, args, *, execution='concurrent'):
    if execution == 'privacy-memo':
        return verify_privacy_stopped(common, args)
    if execution == 'recovery':
        return verify_recovery_stopped(common, args)
    require(execution in ('concurrent', 'sequential'), 'CLOSEOUT_EXECUTION_KIND')
    lab, run = load_reviewed_run(common, args.run_dir)
    directory = run.path / 'evidence' / (execution + '-' + args.name)
    result = read_json(directory / 'result.json', private=True)
    schema = 'cec-concurrent-supervisor-v1' if execution == 'concurrent' else 'cec-sequential-namespace-supervisor-v1'
    require(result['schema'] == schema and result['run_id'] == run.manifest['run_id']
            and result['manifest_sha256'] == run.manifest_hash, 'CLOSEOUT_RUN_IDENTITY')
    require(result['cgroup_io_mode'] == args.cgroup_io_mode, 'CLOSEOUT_IO_DECLARATION_CHANGED')
    for field in ['driver_sha256', 'driver_freeze_sha256', 'network_freeze_sha256']:
        require(result['freezes'][field] == identity(getattr(args, field)), 'CLOSEOUT_FREEZE_IDENTITY')
    for field in ['driver_freeze', 'network_freeze']:
        require(sha(canonical(getattr(args, field), SUPPORT / 'evidence')) == getattr(args, field + '_sha256'),
                'CLOSEOUT_FREEZE_CHANGED')
    before = result['resource_contract_before']
    require(before['unit'] == 'cec-bench-concurrent-' + args.name + '.service', 'CLOSEOUT_UNIT_IDENTITY')
    properties = systemd_properties(before['unit'], ['Id', 'LoadState', 'ActiveState', 'MainPID', 'InvocationID'])
    unit = stopped_unit(properties, before)
    w07 = None
    plan_path = directory / 'private/concurrent-plan.json'
    if execution == 'concurrent' and plan_path.is_file():
        plan = read_json(plan_path, private=True)
        if (type(plan) is dict and type(plan.get('w07_barrier')) is dict
                and plan['w07_barrier'].get('schema') == 'cec-w07-driver-barrier-v1'):
            validate_concurrent_plan(plan)
            generation_path = directory / 'w07-generations.json'
            require(sha(generation_path) == identity(result.get('w07_generations_sha256')), 'W07_CLOSEOUT_PROJECTION')
            w07 = validate_w07_generations(read_json(generation_path, MAX_RESOURCE_JSON, True),
                run_id=result['run_id'], mode=result['mode'], lifecycle=result['lifecycle_task_io'],
                retained=result['owned_network_children'], event_directory=directory)
    identities, reaped_without_identity = network_closeout_identities(run.processes(), result, w07=w07)
    accounted, accounted_missing = accounting_closeout_identities(result.get('lifecycle_task_io'), result['status'])
    identities.update(accounted)
    process_path = directory / 'process.json'
    resource_path = directory / 'resources.json'
    resource_disposition = 'RESOURCE_NOT_CREATED'
    if result['status'] == 'PASS':
        require(process_path.is_file() and resource_path.is_file(), 'SUCCESS_EVIDENCE_MISSING')
    if process_path.exists():
        process = read_json(process_path, private=True)
        require(process['state'] == 'TERMINAL' and process['cleanup']['live_members_after'] == []
                and not process['cleanup']['errors'], 'DRIVER_CLEANUP_NOT_CONFIRMED')
        if process.get('start_ticks') is not None:
            identities.add((process['pid'], int(process['start_ticks'])))
    if resource_path.exists():
        resources = read_json(resource_path, MAX_RESOURCE_JSON, True)
        require(resources['schema'] in ('cec-concurrent-resource-observations-v5', 'cec-concurrent-resource-observations-v6',
                'cec-concurrent-resource-observations-v7', 'cec-concurrent-resource-observations-v8', W07_RESOURCE_SCHEMA)
                and resources['cgroup_io_mode'] == args.cgroup_io_mode
                and resources['run_id'] == run.manifest['run_id'], 'RESOURCE_RUN_IDENTITY')
        if resources.get('lifecycle_task_io') == result['lifecycle_task_io']:
            resource_disposition = 'MATCHING_LIFECYCLE_ACCOUNTING'
        else:
            require(result['status'] == 'FAIL'
                    and result.get('resource_accounting_failure_code') == 'RESOURCE_SNAPSHOT_BOUND'
                    and 'lifecycle_task_io' not in resources
                    and sha(resource_path) == identity(result.get('unaugmented_resource_sha256')),
                    'RESOURCE_ACCOUNTING_CLOSEOUT_MISMATCH')
            resource_disposition = 'PRESERVED_UNAUGMENTED_AFTER_BOUND_FAILURE'
        for sample in resources['process_observations']:
            identities.update((item['pid'], int(item['start_ticks'])) for item in sample['nodes'] + sample['driver_processes'])
    require(len(identities) <= 256000 and not any(same_identity_alive(pid, tick) for pid, tick in identities), 'OWNED_PROCESS_REMAINS')
    closeout = {'schema': 'cec-' + execution + '-closeout-v1', 'status': 'PASS', 'run_id': run.manifest['run_id'],
                'supervisor_result_status': result['status'], 'result_sha256': sha(directory / 'result.json'),
                'cgroup_io_mode': args.cgroup_io_mode,
                'identities_checked': len(identities), 'reaped_without_start_identity': reaped_without_identity, 'unit': unit,
                'accounting_reaped_without_start_identity': accounted_missing,
                'lifecycle_accounting_complete': result['lifecycle_task_io']['complete'],
                'resource_accounting_disposition': resource_disposition,
                'scope': 'Read-only stopped-identity/cgroup check; does not promote failed experiment to PASS.'}
    lab.write_new(directory / 'closeout.json', lab.encoded(closeout))
    print(json.dumps({'status': 'STOPPED_VERIFIED', 'run_id': run.manifest['run_id'], 'identities_checked': len(identities)}))
    return 0


def main():
    common = load_lifecycle()
    signal.signal(signal.SIGTERM, common.request_termination)
    signal.signal(signal.SIGINT, common.request_termination)
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ['run-dir', 'workload', 'driver', 'driver-freeze', 'network-freeze']:
        parser.add_argument('--' + name, required=True, type=Path)
    for name in ['driver-sha256', 'driver-freeze-sha256', 'network-freeze-sha256', 'name']:
        parser.add_argument('--' + name, required=True)
    parser.add_argument('--kind', required=True, choices=['real_wallet', 'consensus_only'])
    parser.add_argument('--cgroup-io-mode', required=True, choices=['required', 'unavailable'],
        help='Predeclare required device cgroup accounting or verified absence; unavailable preserves null device counters. Separate task I/O requires a complete wait census.')
    parser.add_argument('--verify-stopped', action='store_true', help='After the owned service exits, verify exact result/identities and empty cgroup. Recovery also rechecks signed history with an owned bounded offline replay helper; no daemon or signing identity starts.')
    parser.add_argument('--execution', choices=['concurrent', 'sequential', 'recovery', 'privacy-memo'], default='concurrent',
        help='Sequential selects its distinct stopped-result schema; native sequential launch requires the namespace coordinator.')
    args = parser.parse_args()
    os.umask(0o077)
    require(re.fullmatch('[a-z0-9][a-z0-9-]{0,47}', args.name), 'CALIBRATION_NAME')
    require(args.execution not in ('recovery','privacy-memo') or args.verify_stopped, 'RECOVERY_CLOSEOUT_ONLY')
    if args.verify_stopped:
        return verify_stopped(common, args, execution=args.execution)
    require(args.execution == 'concurrent', 'SEQUENTIAL_NAMESPACE_COORDINATOR_REQUIRED')
    with LifecycleAccounting() as accounting:
        return execute(common, args, accounting)


def persist_final_accounting(lab, directory, result, observed):
    result['lifecycle_task_io'] = observed
    if not observed['complete']:
        result['status'] = 'FAIL'
        result.setdefault('failure_code', 'LIFECYCLE_TASK_IO_INCOMPLETE')
    resource_path = directory / 'resources.json'
    original_resource_hash = None
    try:
        if resource_path.exists():
            resource_value = read_json(resource_path, MAX_RESOURCE_JSON, True)
            original_resource_hash = sha(resource_path)
            require(resource_value['schema'] in ('cec-concurrent-resource-observations-v5',
                    'cec-concurrent-resource-observations-v6', 'cec-concurrent-resource-observations-v7',
                    'cec-concurrent-resource-observations-v8', W07_RESOURCE_SCHEMA), 'RESOURCE_ACCOUNTING_VERSION')
            resource_value['lifecycle_task_io'] = observed
            atomic_resource(lab, resource_path, resource_value, 'RESOURCE_SNAPSHOT_BOUND')
    except (Failure, OSError, ValueError, KeyError, TypeError) as error:
        code = str(error) if isinstance(error, Failure) else 'RESOURCE_ACCOUNTING_PERSISTENCE_FAILED'
        result['status'] = 'FAIL'
        result.setdefault('failure_code', code)
        result['resource_accounting_failure_code'] = code
        if code == 'RESOURCE_SNAPSHOT_BOUND' and original_resource_hash is not None:
            result['unaugmented_resource_sha256'] = original_resource_hash
    lab.atomic_json(directory / 'result.json', result)


def matched_native_resources(common, actual, workload_schema, code):
    """Bind the explicit W08 selection to its three native collector slots."""
    expected = {**common.EXPECTED_RESOURCES, 'max_pending': 4}
    if workload_schema == 'cec-w08-workload-v1':
        expected['collector_workers'] = W08_POLICY['slot_capacity']
    require(actual == expected
            and ('collector_workers' not in expected
                 or type(actual.get('collector_workers')) is int), code)
    return expected


def execute(common, args, accounting):
    unit = 'cec-bench-concurrent-' + args.name + '.service'
    machine = topology()
    host_ram = host_ram_headroom()
    contract = resource_contract(unit, io_mode=args.cgroup_io_mode)
    os.sched_setaffinity(0, DRIVER_CPUS)
    require(frozenset(os.sched_getaffinity(0)) == DRIVER_CPUS, 'DRIVER_CPU_MASK_REQUIRED')
    run_path = canonical(args.run_dir, ROOT / '.local')
    workload = read_json(canonical(args.workload, ROOT / '.local', True), 65536, True)
    schedule = validate_workload(workload)
    lab, _ = load_reviewed_run(common, run_path)
    ownership = load_ownership()
    run = owned_run(lab, run_path, ownership)
    run.accounting = accounting
    # One actual exclusive operation.lock spans the fresh-run check through
    # cleanup. Pinned start/verify and finalize->stop reuse this same lease.
    with run.lock():
        executable, freezes = load_freezes(args, run, schedule['schema'])
        resources = matched_native_resources(common, run.manifest['resources'],
            workload.get('schema'), 'PREDECLARED_GUARDED_N4_REQUIRED')
        require(len(run.manifest['validators']) == 4 and run.manifest['mode'] in ['cec', 'bft-control']
                and run.manifest['resources'] == resources and run.manifest.get('guarded_engine') is not None,
                'PREDECLARED_GUARDED_N4_REQUIRED')
        run.begin_ownership(contract['relative_path'])
        require(os.statvfs(run.path).f_bavail * os.statvfs(run.path).f_frsize >= MIN_FREE, 'DISK_RESOURCE_STOP')
        directory = run.path / 'evidence' / ('concurrent-' + args.name)
        lab.new_directory(directory)
        result = {'schema': 'cec-concurrent-supervisor-v1', 'status': 'RUNNING', 'run_id': run.manifest['run_id'],
                  'mode': run.manifest['mode'], 'kind': args.kind, 'manifest_sha256': run.manifest_hash,
                  'cgroup_io_mode': args.cgroup_io_mode,
                  'workload_sha256': sha(args.workload), 'supervisor_sha256': sha(Path(__file__)),
                  'freezes': freezes, 'validated_resource_settings': resources, 'cpu_topology': machine,
                  'host_ram_before': host_ram,
                  'resource_contract_before': contract, 'scope': ('Excluded finite concurrent calibration; no capacity or A5 claim.'
                      if schedule['schema'] == 'cec-concurrent-load-plan-v1' else
                      'Bounded independent arrival experiment; collection PASS is not a capacity, comparison or A5 verdict.')}
        lab.write_new(directory / 'result.json', lab.encoded(result))
        try:
            accounting.phase = 'prepare'
            plan, hashes = prepare(common, lab, run, directory, workload, args.kind)
            result['plans'] = hashes
            lab.atomic_json(directory / 'result.json', result)
            accounting.phase = 'startup'
            with launch_affinity(NETWORK_CPUS):
                run.start()
            status = run.status()
            require(status['ready'] and all(node['health']['reserve_count'] == 0 and node['health']['backlog'] == 0
                                           for node in status['nodes']), 'FRESH_READY_NETWORK_REQUIRED')
            accounting.phase = 'driver'
            generated = run.path / 'generated-public.json'
            require(run.manifest['immutable_files_sha256'].get('generated-public.json') == sha(generated),
                    'GENERATED_PUBLIC_CONTEXT_CHANGED')
            network_context = {'freezes': freezes, 'generated_public_sha256': sha(generated)}
            result['driver_exit_code'] = supervise(common, lab, run, directory, executable, plan, unit,
                contract['relative_path'], args.cgroup_io_mode, network_context, plan_version=schedule['schema'])
            require(common.TERMINATION_REQUESTED is None, 'EXTERNAL_TERMINATION')
            accounting.phase = 'replay'
            result['verified_replay'] = run.verify()
            result['driver'] = validate_trace(directory, run.manifest['run_id'], run.manifest_hash,
                                               run.manifest['mode'], args.kind, hashes['wrapper_sha256'],
                                               freezes['expected_trace_provenance'])
            result['status'] = 'PASS' if result['driver_exit_code'] == 0 else 'FAIL'
        except (Failure, common.Failure, common.Termination, lab.LabError, ownership.FaultFailure,
                OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
            result['status'] = 'FAIL'
            result['failure_code'] = str(error) if isinstance(error, (Failure, common.Failure, common.Termination,
                ownership.FaultFailure)) else type(error).__name__
        finally:
            try:
                accounting.phase = 'teardown'
                common.finalize_run(lab, run, directory, result)
            finally:
                result['owned_network_children'] = run.owned_observations()
                if result['status'] == 'PASS':
                    accounting.require_primary_roles()
                observed = accounting.finish()
                persist_final_accounting(lab, directory, result, observed)
    print(json.dumps({'status': result['status'], 'run_id': result['run_id'],
                      'all_measured_complete': result.get('driver', {}).get('all_measured_complete')}))
    return 0 if result['status'] == 'PASS' else 1


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except Exception:
        print('CONCURRENT_SUPERVISOR_FAILED_PRIVATE_DETAILS_SUPPRESSED', file=sys.stderr)
        raise SystemExit(1)
