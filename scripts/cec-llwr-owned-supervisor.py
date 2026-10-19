#!/usr/bin/env python3
"""Bounded LLWR process ownership and selected offline component supervision.

Importing this helper grants no native campaign authority. The execute command
retains the exact prospective charge, source closure, fixture and artifact pins
required by the selected offline backend component.
"""
from __future__ import annotations

import argparse
import base64
import ctypes
import errno
import hashlib
import json
import math
import os
from pathlib import Path
import re
import selectors
import select
import signal
import socket
import stat
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
RAW = ROOT / '.local/llwr-v1.0-20261005'
STORE = ROOT / '.local/artifact-store'
TEST = 'runtime_backend::runtime_backend_fairness_tests::genuine_production_backend_discovery_queue_and_reopen_fairness'
HEX = re.compile(r'[0-9a-f]{64}')
LOG_LIMIT = 16 * 1024 * 1024
# Complete healthy-workload privacy and evidence receipts exceed 4 MiB. Keep
# both maintained JSON reads and default pin observations on the same finite
# limit, including callers that do not pass an explicit override.
MAX_JSON = 16 * 1024 * 1024


class Refused(Exception):
    pass


class DeadlineExpired(BaseException):
    """Nonretryable deadline. Ordinary census failures may not consume it."""
    pass


def check_deadline(deadline, code):
    if time.monotonic() >= deadline:
        raise DeadlineExpired(code)


def need(ok, code):
    if not ok:
        raise Refused(code)


def closed(value, keys, code):
    need(type(value) is dict and set(value) == set(keys), code)


def canonical(value):
    need(type(value) is str and value.startswith('/'), 'PATH_SHAPE')
    p = Path(value)
    need(str(p) == value and p.resolve() == p, 'PATH_CANONICAL')
    return p


def signature(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid,
            info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def observe(path, expected=None, bound=MAX_JSON, mode=None, executable=False):
    p = canonical(str(path))
    fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as f:
        a = os.fstat(f.fileno())
        need(stat.S_ISREG(a.st_mode) and a.st_uid == os.getuid()
             and a.st_size <= bound, 'PIN_METADATA')
        need(mode is None or stat.S_IMODE(a.st_mode) == mode, 'PIN_MODE')
        need(not executable or stat.S_IMODE(a.st_mode) == 0o500, 'IMAGE_MODE')
        h = hashlib.sha256()
        count = 0
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            count += len(chunk)
            need(count <= a.st_size, 'PIN_GROWTH')
            h.update(chunk)
        need(count == a.st_size and signature(a) == signature(os.fstat(f.fileno()))
             == signature(p.stat()), 'PIN_CHANGED')
    digest = h.hexdigest()
    need(expected is None or digest == expected, 'PIN_SHA')
    return digest, count


def read_json(path, mode=None):
    p = canonical(str(path))
    fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as f:
        a = os.fstat(f.fileno())
        need(stat.S_ISREG(a.st_mode) and a.st_uid == os.getuid()
             and a.st_size <= MAX_JSON, 'JSON_METADATA')
        need(mode is None or stat.S_IMODE(a.st_mode) == mode, 'JSON_MODE')
        raw = f.read(a.st_size + 1)
        need(len(raw) == a.st_size and signature(a) == signature(os.fstat(f.fileno()))
             == signature(p.stat()), 'JSON_CHANGED')
    digest = hashlib.sha256(raw).hexdigest()
    def pairs(rows):
        d = {}
        for k, v in rows:
            need(k not in d, 'JSON_DUPLICATE')
            d[k] = v
        return d
    try:
        d = json.loads(raw, object_pairs_hook=pairs,
                       parse_constant=lambda _: (_ for _ in ()).throw(Refused('JSON_NUMBER')))
    except (ValueError, UnicodeError, RecursionError):
        raise Refused('JSON_CODEC') from None
    return d, digest


def pin(value):
    closed(value, ('path', 'sha256'), 'PIN_SCHEMA')
    canonical(value['path'])
    need(type(value['sha256']) is str and HEX.fullmatch(value['sha256']), 'PIN_HASH')
    return value


def private_dir(path):
    p = canonical(str(path))
    s = p.stat()
    need(stat.S_ISDIR(s.st_mode) and s.st_uid == os.getuid()
         and stat.S_IMODE(s.st_mode) == 0o700, 'DIRECTORY_METADATA')
    return p


def disjoint(a, b):
    return a != b and a not in b.parents and b not in a.parents


def publish(path, value):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as f:
        f.write((json.dumps(value, sort_keys=True, separators=(',', ':')) + '\n').encode())
        f.flush()
        os.fsync(f.fileno())
    fd = os.open(Path(path).parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def proc(pid):
    try:
        raw = Path(f'/proc/{pid}/stat').read_text()
        fields = raw[raw.rfind(')') + 2:].split()
        need(len(fields) >= 20, 'PROC_SHAPE')
        if Path(f'/proc/{pid}').stat().st_uid != os.getuid():
            # Linux getattr can return default root ownership if the task
            # disappears after lookup. One identity reread may prove absence;
            # a live, reused or unreadable identity never becomes owned here.
            # No retry, new handle or signal is authorized by this reread.
            Path(f'/proc/{pid}/stat').read_text()
            raise Refused('PROC_OWNER')
        return {'pid': pid, 'start': int(fields[19]), 'state': fields[0],
                'ppid': int(fields[1]), 'group': int(fields[2]), 'session': int(fields[3]), 'uid': os.getuid()}
    except (FileNotFoundError, ProcessLookupError):
        return None


def direct_children(pid):
    try:
        tasks = list(Path(f'/proc/{pid}/task').iterdir())
        need(len(tasks) <= 4096, 'THREAD_BOUND')
        found = set()
        for task in tasks:
            try:
                raw = (task / 'children').read_bytes()
                need(len(raw) <= 65536, 'CHILD_LIST_BOUND')
                found.update(int(x) for x in raw.split())
            except (FileNotFoundError, ProcessLookupError):
                pass
        return found
    except (FileNotFoundError, ProcessLookupError):
        return set()


class Owner:
    """Subreaper with bounded concurrently live pidfds, never PID-only signals.

    Aggregate counters describe observed handles/reaps, not a complete census of
    very short lived children. Exited pidfds are retired before new acquisition.
    """
    MAX_LIVE = 1024
    REAP_SAMPLE = 64

    def __init__(self):
        need(hasattr(os, 'pidfd_open') and hasattr(signal, 'pidfd_send_signal'), 'PIDFD_REQUIRED')
        need(not direct_children(os.getpid()), 'OWNER_NOT_FRESH')
        libc = ctypes.CDLL(None, use_errno=True)
        need(libc.prctl(36, 1, 0, 0, 0) == 0, 'SUBREAPER_FAILED')
        self.known = {}
        self.observed = 0
        self.retired = 0
        self.reaped_count = 0
        self.reaped = []
        # One emergency descriptor permits immediate-child authentication even
        # if Popen's pipes consume the last normal descriptor. It is not a way
        # around the concurrency cap or proof that later discovery will succeed.
        self.reserve_fd = os.open('/dev/null', os.O_RDONLY | os.O_CLOEXEC)

    @staticmethod
    def exited(fd):
        poller = select.poll()
        poller.register(fd, select.POLLIN | select.POLLHUP)
        events = poller.poll(0)
        need(not any(mask & (select.POLLERR | select.POLLNVAL) for _, mask in events),
             'PIDFD_STATUS_FAILED')
        return any(mask & (select.POLLIN | select.POLLHUP) for _, mask in events)

    def retire(self):
        for key, row in list(self.known.items()):
            # Kernel pidfd readiness authenticates exit even after PID reuse.
            # Missing /proc metadata alone never authorizes retirement.
            if self.exited(row['fd']):
                os.close(row['fd'])
                del self.known[key]
                self.retired += 1

    def acquire(self, pid, expected_parent=None, parent_key=None):
        need(type(pid) is int and pid > 0, 'PID_IDENTITY_SHAPE')
        if expected_parent is None:
            expected_parent = os.getpid()
        need(type(expected_parent) is int and expected_parent > 0, 'PID_IDENTITY_SHAPE')
        # Omitted ancestry means our direct child, never an arbitrary same-UID
        # process. Recursive acquisition requires a previously authenticated
        # parent handle, whose live identity is rechecked after opening below.
        if expected_parent != os.getpid():
            if (type(parent_key) is not tuple or len(parent_key) != 2
                    or parent_key[0] != expected_parent or parent_key not in self.known):
                return None
        row = proc(pid)
        if (row is None or row['state'] == 'Z'
                or (expected_parent is not None and row['ppid'] != expected_parent)):
            return None
        key = (pid, row['start'])
        if key in self.known:
            return key
        self.retire()
        need(len(self.known) < self.MAX_LIVE, 'LIVE_DESCENDANT_BOUND')
        try:
            try:
                fd = os.pidfd_open(pid)
            except OSError as e:
                if e.errno != errno.EMFILE or self.reserve_fd is None:
                    raise
                os.close(self.reserve_fd)
                self.reserve_fd = None
                fd = os.pidfd_open(pid)
        except ProcessLookupError:
            return None
        except OSError:
            raise Refused('PIDFD_ACQUISITION_FAILED') from None
        try:
            again = proc(pid)
            if (again is None or again['start'] != row['start']
                    or again['uid'] != row['uid'] or self.exited(fd)
                    or (expected_parent is not None and again['ppid'] != expected_parent)):
                return None
            if parent_key is not None:
                parent = self.known.get(parent_key)
                now_parent = proc(expected_parent)
                if (parent is None or now_parent is None
                        or (expected_parent, now_parent['start']) != parent_key
                        or self.exited(parent['fd'])):
                    return None
            row['fd'] = fd
            self.known[key] = row
            self.observed += 1
            fd = None
            return key
        finally:
            if fd is not None:
                os.close(fd)

    def sweep(self):
        self.retire()
        todo = [(os.getpid(), None)]
        visited = set()
        while todo:
            p, key = todo.pop()
            if p in visited:
                continue
            if key is not None:
                owned = self.known.get(key)
                if owned is None or self.exited(owned['fd']):
                    continue
                now = proc(p)
                if now is None or (p, now['start']) != key:
                    continue
            visited.add(p)
            need(len(visited) <= self.MAX_LIVE + 1, 'LIVE_DESCENDANT_BOUND')
            parent_key = key
            for child in direct_children(p):
                child_key = self.acquire(child, expected_parent=p, parent_key=parent_key)
                if child_key is not None:
                    todo.append((child, child_key))
        return len(visited) - 1

    def send_known(self, sig):
        # No fresh discovery, metadata read, retirement or FD allocation here.
        # A failing sweep cannot prevent signals to authenticated existing fds.
        failed = False
        for row in list(self.known.values()):
            try:
                signal.pidfd_send_signal(row['fd'], sig)
            except ProcessLookupError:
                pass
            except OSError:
                failed = True
        if failed:
            raise Refused('PIDFD_SIGNAL_FAILED')

    def reap_adopted(self, excluded_pid=None):
        # Numeric waitpid only waits our child, and cannot signal any PID. Never
        # steal Popen's direct wait status; reap adopted children during the run.
        for pid in direct_children(os.getpid()):
            if pid == excluded_pid:
                continue
            row = proc(pid)
            if row is None:
                continue
            try:
                waited, status = os.waitpid(pid, os.WNOHANG)
            except ChildProcessError:
                continue
            if waited:
                self.reaped_count += 1
                if len(self.reaped) < self.REAP_SAMPLE:
                    self.reaped.append({'pid': waited, 'wait_status': status})

    def close(self):
        failed = False
        for row in list(self.known.values()):
            try:
                os.close(row['fd'])
            except OSError:
                failed = True
        self.known.clear()
        if self.reserve_fd is not None:
            try:
                os.close(self.reserve_fd)
            except OSError:
                failed = True
            self.reserve_fd = None
        if failed:
            raise Refused('PIDFD_CLOSE_FAILED')


def error_class(exc, fallback):
    # Never expose errno text, paths, private output or unrestricted exceptions.
    if isinstance(exc, (Refused, DeadlineExpired)) and re.fullmatch(r'[A-Z0-9_]{1,80}', str(exc)):
        return str(exc)
    if fallback == 'SUPERVISOR_INTERRUPTED':
        # This prospective diagnostic never changes signal/ownership behavior.
        # Exact builtin types exclude attacker-controlled class names/properties.
        classes = {OSError: 'ERROR', BlockingIOError: 'BLOCKING_IO',
                   ChildProcessError: 'CHILD_PROCESS', ConnectionError: 'CONNECTION',
                   BrokenPipeError: 'BROKEN_PIPE', ConnectionAbortedError: 'CONNECTION_ABORTED',
                   ConnectionRefusedError: 'CONNECTION_REFUSED', ConnectionResetError: 'CONNECTION_RESET',
                   FileExistsError: 'FILE_EXISTS', FileNotFoundError: 'FILE_NOT_FOUND',
                   InterruptedError: 'INTERRUPTED', IsADirectoryError: 'IS_A_DIRECTORY',
                   NotADirectoryError: 'NOT_A_DIRECTORY', PermissionError: 'PERMISSION',
                   ProcessLookupError: 'PROCESS_LOOKUP', TimeoutError: 'TIMEOUT'}
        label = classes.get(type(exc))
        if label is not None:
            number = exc.errno
            bounded = str(number) if type(number) is int and 0 <= number <= 4095 else 'UNKNOWN'
            return 'SUPERVISOR_OS_' + label + '_ERRNO_' + bounded
    return fallback


def cleanup(owner, child, end, errors=None):
    """One caller-fixed absolute cleanup deadline; discovery cannot reset it."""
    started = time.monotonic()
    term_end = min(end, started + min(2, max(0, end - started) / 4))
    errors = [] if errors is None else errors
    def attempt(fn, fallback):
        check_deadline(end, 'CLEANUP_TIMEOUT')
        try:
            value = fn()
            check_deadline(end, 'CLEANUP_TIMEOUT')
            return True, value
        except Exception as exc:
            code = error_class(exc, fallback)
            if code not in errors:
                errors.append(code)
            return False, None
    while time.monotonic() < end:
        sig = signal.SIGTERM if time.monotonic() < term_end else signal.SIGKILL
        attempt(lambda: owner.send_known(sig), 'CLEANUP_SIGNAL_FAILED')
        census_ok, _ = attempt(owner.sweep, 'CLEANUP_CENSUS_FAILED')
        # Include newly acquired handles, even when sweep partially failed.
        attempt(lambda: owner.send_known(sig), 'CLEANUP_SIGNAL_FAILED')
        child_ok, exit_code = attempt(lambda: None if child is None else child.poll(),
                                      'DIRECT_CHILD_WAIT_FAILED')
        excluded = None if child is None else child.pid
        reap_ok, _ = attempt(lambda: owner.reap_adopted(excluded), 'ADOPTED_REAP_FAILED')
        retire_ok, _ = attempt(owner.retire, 'PIDFD_RETIRE_FAILED')
        direct_ok, direct = attempt(lambda: direct_children(os.getpid()), 'CLEANUP_CENSUS_FAILED')
        # Both fresh recursive census and direct-child exhaustion must succeed.
        # Past census failures remain recorded and make overall supervision FAIL.
        if (census_ok and child_ok and reap_ok and retire_ok and direct_ok
                and (child is None or exit_code is not None)
                and not owner.known and not direct):
            return {'remaining_owned': 0, 'census_complete': True,
                    'observed_live_identities': owner.observed, 'retired_handles': owner.retired,
                    'adopted_reaped_count': owner.reaped_count,
                    'adopted_reaped_sample': owner.reaped,
                    'adopted_reaped_sample_truncated': owner.reaped_count > len(owner.reaped),
                    'errors': errors, 'cleanup_deadline_monotonic': end}
        time.sleep(min(0.02, max(0, end - time.monotonic())))
    return {'remaining_owned': None, 'census_complete': False,
            'known_handles_remaining': len(owner.known),
            'observed_live_identities': owner.observed, 'retired_handles': owner.retired,
            'adopted_reaped_count': owner.reaped_count,
            'adopted_reaped_sample': owner.reaped,
            'adopted_reaped_sample_truncated': owner.reaped_count > len(owner.reaped),
            'errors': errors + ['CLEANUP_TIMEOUT'], 'cleanup_deadline_monotonic': end}


def fixture_logs(root, limit):
    # Only these log metadata paths are inspected. Never read wallet/keyring data.
    for context in ('discovery', 'queue'):
        for name in ('wrapper.stdout', 'wrapper.stderr'):
            p = root / context / name
            if p.exists() or p.is_symlink():
                need(p.resolve() == p, 'WRAPPER_LOG_SYMLINK')
                s = p.stat()
                need(stat.S_ISREG(s.st_mode) and s.st_uid == os.getuid()
                     and stat.S_IMODE(s.st_mode) == 0o600 and s.st_size <= limit,
                     'WRAPPER_LOG_BOUND')


def parse_pass(raw, name=TEST):
    try:
        text = raw.decode('utf-8')
    except UnicodeError:
        raise Refused('LIBTEST_CODEC') from None
    lines = text.splitlines()
    need(lines.count('running 1 test') == 1, 'LIBTEST_TEST_COUNT')
    named = [x for x in lines if x.startswith('test ') and ' ... ' in x]
    need(named == [f'test {name} ... ok'], 'LIBTEST_NAMED_PASS')
    summaries = [x for x in lines if x.startswith('test result:')]
    need(len(summaries) == 1 and re.fullmatch(
        r'test result: ok\. 1 passed; 0 failed; 0 ignored; 0 measured; [0-9]+ filtered out; finished in [0-9.]+s',
        summaries[0]), 'LIBTEST_SUMMARY')
    return {'executed': 1, 'passed': 1, 'failed': 0, 'ignored': 0, 'exact_test': name}


def supervise(argv, env, cwd, out, seconds, cleanup_seconds, limit=LOG_LIMIT,
              fixture_root=None, after_spawn=None, publication_seconds=10,
              whole_deadline=None, final_deadline=None):
    """Supervise a caller-authorized command with authenticated pidfd cleanup.

    Standalone seconds excludes cleanup. An embedding controller can reserve
    cleanup/publication within its overall budget using absolute final_deadline.
    All stages retain fixed absolute bounds; no expired budget is rearmed.
    """
    started = time.monotonic()
    def finite(value):
        return type(value) in (int, float) and math.isfinite(value)
    need(all(finite(v) for v in (seconds, cleanup_seconds, publication_seconds))
         and seconds > 0 and cleanup_seconds > publication_seconds > 0,
         'DEADLINE_CONTRACT')
    need(whole_deadline is None or finite(whole_deadline), 'DEADLINE_CONTRACT')
    end = started + seconds if whole_deadline is None else whole_deadline
    need(end > started, 'DEADLINE_CONTRACT')
    absolute_final_cap = end + cleanup_seconds
    if final_deadline is not None:
        need(finite(final_deadline) and final_deadline > end + publication_seconds,
             'DEADLINE_CONTRACT')
        absolute_final_cap = min(absolute_final_cap, final_deadline)
    need(signal.getitimer(signal.ITIMER_REAL) == (0.0, 0.0), 'TIMER_NOT_FRESH')
    owner = None
    child = None
    selector = None
    streams = {}
    captured = {'stdout': bytearray(), 'stderr': bytearray()}
    failure = None
    cleanup_failure = None
    finalization_failure = None
    finalization_errors = []
    exit_code = None
    cleaned = None
    cleanup_errors = []
    resources_closed = False
    resource_close_failed = False
    cleanup_end = None
    publication_end = None
    stage = 'WHOLE_TIMEOUT'
    saved_handlers = {sig: signal.getsignal(sig) for sig in
                      (signal.SIGALRM, signal.SIGTERM, signal.SIGINT)}
    def record_finalization(exc, fallback):
        nonlocal finalization_failure
        code = error_class(exc, fallback)
        if finalization_failure is None:
            finalization_failure = code
        if code not in finalization_errors and len(finalization_errors) < 16:
            finalization_errors.append(code)
    def timed_out(_sig, _frame):
        raise DeadlineExpired(stage)
    def interrupted(_sig, _frame):
        raise Refused('OWNER_SIGNAL')
    def arm(deadline):
        check_deadline(deadline, stage)
        signal.setitimer(signal.ITIMER_REAL, max(0.001, deadline - time.monotonic()))
    signal.signal(signal.SIGALRM, timed_out)
    signal.signal(signal.SIGTERM, interrupted)
    signal.signal(signal.SIGINT, interrupted)
    try:
        arm(end)
        owner = Owner()
        selector = selectors.DefaultSelector()
        for name in captured:
            fd = os.open(out / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            streams[name] = os.fdopen(fd, 'wb', buffering=0)
        child = subprocess.Popen(argv, env=env, cwd=cwd, stdin=subprocess.DEVNULL,
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                 start_new_session=True, close_fds=True)
        owner.acquire(child.pid, expected_parent=os.getpid())
        owner.sweep()
        for name, pipe in [('stdout', child.stdout), ('stderr', child.stderr)]:
            os.set_blocking(pipe.fileno(), False)
            selector.register(pipe, selectors.EVENT_READ, name)
        if after_spawn:
            after_spawn(child)
        while True:
            check_deadline(end, 'WHOLE_TIMEOUT')
            owner.sweep()
            owner.reap_adopted(child.pid)
            if fixture_root:
                fixture_logs(fixture_root, limit)
            for key, _ in selector.select(min(0.05, max(0, end - time.monotonic()))):
                while True:
                    check_deadline(end, 'WHOLE_TIMEOUT')
                    try:
                        chunk = os.read(key.fileobj.fileno(), 65536)
                    except BlockingIOError:
                        break
                    if not chunk:
                        selector.unregister(key.fileobj)
                        break
                    need(len(captured[key.data]) + len(chunk) <= limit, 'OUTPUT_BOUND')
                    captured[key.data].extend(chunk)
                    streams[key.data].write(chunk)
            if child.poll() is not None:
                # EOF-holding escaped descendants cannot defer owned cleanup.
                if not selector.get_map() or not selector.select(0):
                    exit_code = child.wait()
                    break
    except BaseException as exc:
        failure = error_class(exc, 'SUPERVISOR_INTERRUPTED')
    finally:
        cleanup_begun = time.monotonic()
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        stage = 'CLEANUP_TIMEOUT'
        publication_end = min(cleanup_begun + cleanup_seconds, absolute_final_cap)
        cleanup_end = publication_end - publication_seconds
        try:
            arm(cleanup_end)
            if owner is None:
                # No launch occurs before Owner initialization succeeds.
                cleaned = {'remaining_owned': None, 'census_complete': False,
                           'errors': ['OWNER_INITIALIZATION_FAILED']}
            else:
                cleaned = cleanup(owner, child, cleanup_end, errors=cleanup_errors)
            if cleaned['errors']:
                cleanup_failure = cleaned['errors'][0]
        except BaseException as exc:
            cleanup_code = error_class(exc, 'CLEANUP_FAILED')
            # Keep earlier cleanup diagnostics when the absolute deadline ends
            # retries; the incomplete census still has unknown ownership.
            if cleanup_code not in cleanup_errors:
                cleanup_errors.append(cleanup_code)
            cleanup_failure = cleanup_errors[0]
            cleaned = {'remaining_owned': None, 'census_complete': False,
                       'errors': cleanup_errors,
                       'known_handles_remaining': None if owner is None else len(owner.known),
                       'adopted_reaped_count': None if owner is None else owner.reaped_count,
                       'cleanup_deadline_monotonic': cleanup_end}
        stage = 'PUBLICATION_TIMEOUT'
        try:
            arm(publication_end)
            if child is not None and child.poll() is not None:
                exit_code = child.returncode
            # Close metadata-only resources first; logs are unbuffered. Every
            # operation checks the same absolute end. A deadline aborts this
            # sequence immediately, never becoming a retryable close error.
            resources = ([] if selector is None else [selector]) + (
                [] if child is None else [child.stdout, child.stderr])
            if owner is not None:
                resources.append(owner)
            for resource in resources:
                check_deadline(publication_end, stage)
                try:
                    resource.close()
                except Exception as exc:
                    resource_close_failed = True
                    record_finalization(exc, 'RESOURCE_CLOSE_FAILED')
                check_deadline(publication_end, stage)
            for stream in streams.values():
                check_deadline(publication_end, stage)
                try:
                    stream.flush()
                    check_deadline(publication_end, stage)
                    os.fsync(stream.fileno())
                    check_deadline(publication_end, stage)
                except Exception as exc:
                    record_finalization(exc, 'FINALIZATION_FAILED')
                check_deadline(publication_end, stage)
                try:
                    stream.close()
                except Exception as exc:
                    resource_close_failed = True
                    record_finalization(exc, 'RESOURCE_CLOSE_FAILED')
                check_deadline(publication_end, stage)
            resources_closed = not resource_close_failed
        except BaseException as exc:
            record_finalization(exc, 'FINALIZATION_FAILED')
            # Do not start another close/fsync/publication after deadline expiry.
            # Any unclosed resources remain explicitly unknown; standalone
            # launcher failure exits, allowing the OS to close remaining FDs.
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
            for sig, handler in saved_handlers.items():
                signal.signal(sig, handler)
    overall = failure or cleanup_failure or finalization_failure
    return {'failure': overall, 'primary_failure': failure,
            'cleanup_failure': cleanup_failure, 'finalization_failure': finalization_failure,
            'finalization_errors': finalization_errors,
            'exit_code': exit_code, 'elapsed_seconds': time.monotonic() - started,
            'cleanup': cleaned, 'resources_closed': resources_closed,
            'whole_deadline_monotonic': end,
            'cleanup_deadline_monotonic': cleanup_end,
            'publication_deadline_monotonic': publication_end,
            'stdout': bytes(captured['stdout']), 'stderr': bytes(captured['stderr'])}


class _WorkerOwner(Owner):
    """Authenticated worker subtree only; never enumerate the caller's children.

    The caller is already a subreaper. Remember authenticated identities after
    pidfd retirement so adopted zombies can be reaped without stealing service
    child wait statuses. Unknown identities never authorize signals or waits.
    """
    def __init__(self, worker):
        self.known = {}
        self.identities = set()
        self.observed = self.retired = self.reaped_count = 0
        self.reaped = []
        self.reserve_fd = os.open('/dev/null', os.O_RDONLY | os.O_CLOEXEC)
        try:
            self.root = self.acquire(worker, expected_parent=os.getpid())
            need(self.root is not None, 'WORKER_IDENTITY')
        except BaseException:
            try:
                self.close()
            except BaseException:
                pass
            raise

    def acquire(self, *args, **kwargs):
        key = super().acquire(*args, **kwargs)
        if key is not None:
            self.identities.add(key)
        return key

    def sweep(self):
        # Includes previously authenticated descendants reparented after a
        # worker crash. Parent-owned services are never acquisition roots.
        todo = list(self.known)
        visited = set()
        while todo:
            key = todo.pop()
            if key in visited:
                continue
            visited.add(key)
            row = self.known.get(key)
            if row is None or self.exited(row['fd']):
                continue
            now = proc(key[0])
            if now is None or (key[0], now['start']) != key:
                continue
            for child in direct_children(key[0]):
                child_key = self.acquire(child, expected_parent=key[0], parent_key=key)
                if child_key is not None:
                    todo.append(child_key)
        self.retire()
        return len(visited)

    def reap_scoped(self, worker):
        for pid, start in list(self.identities):
            if pid == worker:
                continue
            now = proc(pid)
            if now is None or now['start'] != start:
                self.identities.discard((pid, start))
                continue
            if now['ppid'] != os.getpid():
                continue
            try:
                waited, status = os.waitpid(pid, os.WNOHANG)
            except ChildProcessError:
                continue
            if waited:
                self.identities.discard((pid, start))
                self.reaped_count += 1
                if len(self.reaped) < self.REAP_SAMPLE:
                    self.reaped.append({'pid': waited, 'wait_status': status})


def isolated_supervise(argv, env, cwd, out, seconds, cleanup_seconds, limit=LOG_LIMIT,
                       fixture_root=None, after_spawn=None, publication_seconds=10,
                       whole_deadline=None, final_deadline=None):
    """Run the real fresh-context supervisor without borrowing caller timers.

    Caller supplies an absolute final bound. Linux subreaper adoption is enabled
    without changing its children; the watcher signals/reaps only this subtree.
    One quarter second of that bound is reserved for worker transport/reaping.
    The authenticated private pipe carries only this invocation's actual result;
    there is no reusable PASS file or authentication capability.
    """
    started = time.monotonic()
    finite = lambda v: type(v) in (int, float) and math.isfinite(v)
    need(all(finite(v) for v in (seconds, cleanup_seconds, publication_seconds))
         and seconds > 0 and cleanup_seconds > publication_seconds > 0,
         'DEADLINE_CONTRACT')
    end = started + seconds if whole_deadline is None else whole_deadline
    need(finite(end) and finite(final_deadline)
         and end > started and final_deadline > end + publication_seconds + .25,
         'DEADLINE_CONTRACT')
    libc = ctypes.CDLL(None, use_errno=True)
    subreaper = ctypes.c_int()
    need(libc.prctl(37, ctypes.byref(subreaper), 0, 0, 0) == 0,
         'WORKER_PARENT_SUBREAPER')
    if not subreaper.value:
        need(libc.prctl(36, 1, 0, 0, 0) == 0, 'WORKER_PARENT_SUBREAPER')
    worker_final = final_deadline - .25
    baseline = set()
    for pid in direct_children(os.getpid()):
        row = proc(pid)
        if row is not None:
            baseline.add((pid, row['start']))
    reader, writer = os.pipe2(os.O_CLOEXEC)
    parent_control, worker_control = socket.socketpair()
    worker = None
    owner = None
    status = None
    raw = bytearray()
    result = None
    failure = None
    original = None
    cleanup_errors = []
    unattributed = None
    parent = os.getpid()
    try:
        worker = os.fork()
        if worker == 0:
            os.close(reader)
            parent_control.close()
            # Fork does not inherit ITIMER_REAL. Reset inherited controller
            # handlers before installing worker-owned cancellation/deadlines.
            for sig in (signal.SIGALRM, signal.SIGTERM, signal.SIGINT):
                signal.signal(sig, signal.SIG_DFL)
            def died(_sig, _frame):
                raise Refused('WORKER_PARENT_GONE')
            signal.signal(signal.SIGTERM, died)
            try:
                need(libc.prctl(1, signal.SIGTERM, 0, 0, 0) == 0,
                     'WORKER_PARENT_DEATH_SETUP')
                need(os.getppid() == parent, 'WORKER_PARENT_GONE')
                # Parent authenticates root before it can spawn anything, then
                # authenticates the direct child before caller callbacks run.
                need(worker_control.recv(1) == b'G', 'WORKER_REGISTRATION')
                def registered(child):
                    worker_control.sendall(str(child.pid).encode('ascii'))
                    need(worker_control.recv(1) == b'A', 'WORKER_REGISTRATION')
                    if after_spawn is not None:
                        after_spawn(child)
                value = supervise(argv, env, cwd, out, seconds, cleanup_seconds, limit,
                                  fixture_root, registered, publication_seconds,
                                  end, worker_final)
                value['stdout'] = base64.b64encode(value['stdout']).decode('ascii')
                value['stderr'] = base64.b64encode(value['stderr']).decode('ascii')
                payload = json.dumps(value, separators=(',', ':'), allow_nan=False).encode()
                need(len(payload) <= 3 * limit + MAX_JSON, 'WORKER_RESULT_BOUND')
                while payload:
                    written = os.write(writer, payload[:65536])
                    payload = payload[written:]
                os.close(writer)
                os._exit(0)
            except BaseException:
                # supervise has already attempted bounded subtree cleanup. A
                # transport/setup failure is independently detected by parent.
                os._exit(71)
        os.close(writer)
        writer = None
        worker_control.close()
        owner = _WorkerOwner(worker)
        parent_control.sendall(b'G')
        parent_control.setblocking(False)
        os.set_blocking(reader, False)
        poller = select.poll()
        poller.register(reader, select.POLLIN | select.POLLHUP)
        poller.register(parent_control, select.POLLIN)
        eof = False
        while True:
            check_deadline(worker_final, 'WORKER_TIMEOUT')
            owner.sweep()
            owner.reap_scoped(worker)
            for ready, events in poller.poll(20):
                need(not events & (select.POLLERR | select.POLLNVAL), 'WORKER_TRANSPORT')
                if ready == parent_control.fileno():
                    message = parent_control.recv(128)
                    poller.unregister(parent_control)
                    if message:
                        need(message.isdigit(), 'WORKER_REGISTRATION')
                        key = owner.acquire(int(message), expected_parent=worker, parent_key=owner.root)
                        if key is None:
                            # A tiny verifier may have already become a zombie;
                            # it is still the worker's unreaped direct child.
                            row = proc(int(message))
                            need(row is not None and row['state'] == 'Z'
                                 and row['ppid'] == worker, 'WORKER_REGISTRATION')
                            owner.identities.add((row['pid'], row['start']))
                        parent_control.sendall(b'A')
                    continue
                while True:
                    try:
                        chunk = os.read(reader, 65536)
                    except BlockingIOError:
                        break
                    if not chunk:
                        eof = True
                        break
                    raw.extend(chunk)
                    need(len(raw) <= 3 * limit + MAX_JSON, 'WORKER_RESULT_BOUND')
            if status is None:
                waited, got = os.waitpid(worker, os.WNOHANG)
                if waited:
                    status = got
            if status is not None:
                # An escaped descendant can inherit the transport descriptor;
                # its EOF must never hide the already-observed worker failure.
                need(os.waitstatus_to_exitcode(status) == 0, 'WORKER_EXIT')
            if status is not None and eof:
                try:
                    result = json.loads(raw)
                    need(type(result) is dict, 'WORKER_RESULT')
                    for name in ('stdout', 'stderr'):
                        result[name] = base64.b64decode(result[name], validate=True)
                        need(len(result[name]) <= limit, 'WORKER_RESULT_BOUND')
                    need(result['whole_deadline_monotonic'] == end
                         and result['publication_deadline_monotonic'] <= worker_final,
                         'WORKER_RESULT_BINDING')
                except (ValueError, KeyError, TypeError):
                    raise Refused('WORKER_RESULT') from None
                break
    except BaseException as exc:
        failure = error_class(exc, 'WORKER_INTERRUPTED')
        if not isinstance(exc, (Refused, DeadlineExpired)):
            original = exc
    finally:
        # Preserve caller timer/handlers even on alarm/termination. Cleanup has
        # only the remaining original bound; it never allocates a fresh budget.
        term_end = min(final_deadline, time.monotonic() + .15)
        if owner is not None:
            while time.monotonic() < final_deadline:
                try:
                    owner.sweep()
                    if failure is not None:
                        owner.send_known(signal.SIGTERM if time.monotonic() < term_end else signal.SIGKILL)
                    owner.reap_scoped(worker)
                    if status is None:
                        waited, got = os.waitpid(worker, os.WNOHANG)
                        if waited:
                            status = got
                    owner.retire()
                    if status is not None and not owner.known:
                        break
                except BaseException as exc:
                    code = error_class(exc, 'WORKER_CLEANUP_FAILED')
                    if code not in cleanup_errors:
                        cleanup_errors.append(code)
                    # Known pidfds still authorize emergency scoped signals.
                    try:
                        owner.send_known(signal.SIGKILL)
                    except BaseException:
                        pass
                time.sleep(min(.01, max(0, final_deadline - time.monotonic())))
            if status is None or owner.known:
                cleanup_errors.append('WORKER_CLEANUP_TIMEOUT')
            try:
                current = set()
                for pid in direct_children(os.getpid()):
                    row = proc(pid)
                    if row is not None:
                        current.add((pid, row['start']))
                unattributed = len(current-baseline-owner.identities)
                if unattributed:
                    # Orphans missed before an abrupt worker exit have lost
                    # ancestry proof. They could also be service descendants.
                    # Never signal/reap them or claim a complete zero census.
                    cleanup_errors.append('WORKER_CENSUS_INCOMPLETE')
            except BaseException as exc:
                cleanup_errors.append(error_class(exc, 'WORKER_CENSUS_INCOMPLETE'))
            try:
                owner.close()
            except BaseException as exc:
                cleanup_errors.append(error_class(exc, 'WORKER_CLOSE_FAILED'))
        elif worker is not None:
            # No GO message was sent before root authentication succeeded, so
            # no subordinate command exists. Closing the registration channel
            # cancels setup without an unauthenticated numeric signal.
            try:
                parent_control.shutdown(socket.SHUT_WR)
            except OSError:
                cleanup_errors.append('WORKER_SETUP_CHANNEL_CLOSE_FAILED')
                parent_control.close()
            while status is None and time.monotonic() < final_deadline:
                waited, got = os.waitpid(worker, os.WNOHANG)
                if waited:
                    status = got
                else:
                    time.sleep(min(.01, max(0, final_deadline-time.monotonic())))
            if status is None:
                cleanup_errors.append('WORKER_SETUP_CLEANUP_TIMEOUT')
        os.close(reader)
        parent_control.close()
        worker_control.close()
        if writer is not None:
            os.close(writer)
    if original is not None:
        raise original
    if result is None:
        result = {'failure': failure or 'WORKER_RESULT', 'primary_failure': failure or 'WORKER_RESULT',
                  'cleanup_failure': None, 'finalization_failure': None,
                  'finalization_errors': [], 'exit_code': None, 'resources_closed': False,
                  'cleanup': {'remaining_owned': None, 'census_complete': False, 'errors': []},
                  'stdout': b'', 'stderr': b'', 'whole_deadline_monotonic': end,
                  'elapsed_seconds': time.monotonic()-started,
                  'cleanup_deadline_monotonic': None,
                  'publication_deadline_monotonic': None}
    result['worker'] = {'wait_status': status, 'cleanup_errors': cleanup_errors,
                        'remaining_authenticated': 0 if owner is not None and not cleanup_errors else None,
                        'unattributed_direct_children': unattributed,
                        'census_complete': owner is not None and not cleanup_errors,
                        'final_deadline_monotonic': final_deadline}
    if failure or cleanup_errors:
        result['failure'] = result.get('failure') or failure or cleanup_errors[0]
        result['primary_failure'] = result.get('primary_failure') or failure
        result['cleanup_failure'] = result.get('cleanup_failure') or (cleanup_errors[0] if cleanup_errors else None)
    return result


def claims(build):
    need(build.get('schema') == 'cec-artifact-build-v1', 'BUILD_SCHEMA')
    p = build['provenance']
    need(p.get('source_before_after_checked') is True and
         p['source_manifest'] == p['source_files_sha256'], 'BUILD_SOURCE_CLOSURE')
    need(type(p['source_manifest']) is dict, 'BUILD_SOURCE_CLOSURE')
    return p['source_manifest']


def validate_charge(p, plan_sha, c):
    closed(c, ('schema', 'component_id', 'status', 'scope', 'supervisor_plan_sha256',
               'fixture_plan_sha256', 'rust_build', 'go_build', 'observer_build',
               'fresh_offline_genesis_contexts', 'new_wallet_keyring_pairs',
               'maintained_lab_initializers', 'running_validator_networks',
               'native_budget_applicable'), 'CHARGE_SCHEMA')
    need(c['schema'] == 'cec-llwr-offline-component-charge-v1'
         and c['status'] == 'PROSPECTIVELY_AUTHORIZED' and c['scope'] == 'T12_BACKEND_FAIRNESS'
         and c['component_id'] == p['component_id'] and c['supervisor_plan_sha256'] == plan_sha
         and c['fixture_plan_sha256'] == p['fixture_plan']['sha256'], 'CHARGE_BINDING')
    for key, value in [('fresh_offline_genesis_contexts', 2), ('new_wallet_keyring_pairs', 2),
                       ('maintained_lab_initializers', 0), ('running_validator_networks', 0)]:
        need(type(c[key]) is int and c[key] == value, 'CHARGE_SCOPE')
    need(c['native_budget_applicable'] is False, 'CHARGE_SCOPE')
    for key in ('rust_build', 'go_build', 'observer_build'):
        need(type(p[key]) is str and HEX.fullmatch(p[key]) and c[key] == p[key],
             'BUILD_CHARGE_BINDING')


def prepare(plan_path, charge_path):
    p, plan_sha = read_json(plan_path, 0o600)
    closed(p, ('schema', 'component_id', 'supervisor_sha256', 'fixture_plan', 'launch_recipe',
               'rust_build', 'go_build', 'observer_build', 'output_directory', 'whole_seconds',
               'cleanup_seconds', 'max_log_bytes', 'additional_root_pins'), 'SUPERVISOR_PLAN_SCHEMA')
    need(p['schema'] == 'cec-llwr-t12-owned-supervisor-plan-v1', 'SUPERVISOR_SCHEMA')
    need(type(p['component_id']) is str and re.fullmatch(r'[A-Za-z0-9._-]{1,80}', p['component_id']), 'COMPONENT_ID')
    need(type(p['whole_seconds']) is int and p['whole_seconds'] == 1800
         and type(p['cleanup_seconds']) is int and p['cleanup_seconds'] == 150
         and type(p['max_log_bytes']) is int and p['max_log_bytes'] == LOG_LIMIT, 'DEADLINE_CONTRACT')
    self_sha, _ = observe(Path(__file__).absolute(), p['supervisor_sha256'], mode=0o400)
    c, charge_sha = read_json(charge_path, 0o600)
    validate_charge(p, plan_sha, c)
    pins = {}
    def add(path, sha, bound=4 * 1024 * 1024, image=False):
        path = str(canonical(str(path)))
        need(type(sha) is str and HEX.fullmatch(sha), 'PIN_HASH')
        if path in pins:
            need(pins[path]['sha256'] == sha, 'PIN_CONFLICT')
            pins[path]['bound'] = max(bound, pins[path]['bound'])
            pins[path]['image'] |= image
        else:
            pins[path] = {'sha256': sha, 'bound': bound, 'image': image}
    add(plan_path, plan_sha); add(charge_path, charge_sha); add(Path(__file__).absolute(), self_sha)
    for field in ('fixture_plan', 'launch_recipe'):
        v = pin(p[field]); add(v['path'], v['sha256'])
    fp, fsha = read_json(p['fixture_plan']['path'], 0o600)
    need(fsha == p['fixture_plan']['sha256'], 'FIXTURE_PLAN_SHA')
    closed(fp, ('schema', 'fixture_root', 'template_config', 'observer', 'profile', 'lock', 'vk',
                'cargo', 'wrapper_binary', 'test_binary', 'wrapper_source', 'candidate_source',
                'source_manifest'), 'FIXTURE_PLAN_SCHEMA')
    need(fp['schema'] == 'cec-llwr-backend-fairness-plan-v1', 'FIXTURE_SCHEMA')
    need(type(fp['source_manifest']) is dict and len(fp['source_manifest']) == 204, 'SOURCE204_REQUIRED')
    recipe, rsha = read_json(p['launch_recipe']['path'])
    need(rsha == p['launch_recipe']['sha256'] and recipe.get('schema') == 'cec-llwr-backend-fairness-launch-recipe-v1'
         and recipe.get('plan_sha256') == fsha, 'RECIPE_BINDING')
    argv = [fp['test_binary']['path'], '--exact', TEST, '--ignored', '--test-threads=1']
    need(recipe.get('argv') == ['/usr/bin/env', 'CEC_LLWR_BACKEND_FAIRNESS_PLAN=' + p['fixture_plan']['path'],
                               'RAYON_NUM_THREADS=2'] + argv and recipe.get('cwd') == str(ROOT), 'RECIPE_ARGV')
    builds = {}
    for field in ('rust_build', 'go_build', 'observer_build'):
        b = p[field]
        need(type(b) is str and HEX.fullmatch(b) and c[field] == b, 'BUILD_CHARGE_BINDING')
        bpath = STORE / 'builds' / (b + '.json')
        build, bsha = read_json(bpath)
        need(bsha == b, 'BUILD_CONTENT_ID')
        add(bpath, b)
        builds[field] = build
    rust = claims(builds['rust_build']); go = claims(builds['go_build'])
    need(len(rust) == 197 and len(go) == 7, 'SOURCE_CLOSURE_COUNT')
    # Root publishes current runtime metadata even when the exact immutable
    # helper bytes are reused. No historical/current whole-source relaxation.
    need(claims(builds['observer_build']) == rust, 'OBSERVER_SOURCE_CLOSURE')
    merged = {str(ROOT / k): v for k, v in rust.items()}
    for k, v in go.items():
        name = str(ROOT / k)
        need(name not in merged or merged[name] == v, 'SOURCE_CONFLICT')
        merged[name] = v
    gp = builds['go_build']['provenance']
    need(gp.get('complete_actual_file_package') is True, 'GO_FILE_PACKAGE')
    external = gp['external_source_module_toolchain_pins']
    need(type(external) is dict and len(external) == 4, 'GO_EXTERNAL_CLOSURE')
    extras = {}
    for k, v in external.items():
        if k.endswith('/go/bin/go'):
            extras[k] = v
        else:
            need(k not in merged or merged[k] == v, 'EXTERNAL_CONFLICT')
            merged[k] = v
    need(len(extras) == 1 and merged == fp['source_manifest'], 'SOURCE204_EXACT_CLOSURE')
    for k, v in merged.items(): add(k, v)
    for k, v in extras.items(): add(k, v, 64 * 1024 * 1024)
    roles = [('rust_build', 'llwr_backend_fairness_tests', 'test_binary', 1024**3),
             ('go_build', 'llwr_backend_fairness_go_wrapper', 'wrapper_binary', 128 * 1024**2),
             ('observer_build', 'helper', 'observer', 128 * 1024**2)]
    for build, role, field, bound in roles:
        v = pin(fp[field]); entry = builds[build]['roles'][role]
        need(v['sha256'] == entry['sha256'] and v['path'] == str(STORE / 'objects/sha256' / v['sha256'])
             and type(entry['bytes']) is int and 0 < entry['bytes'] <= bound, 'IMAGE_BUILD_ROLE')
        add(v['path'], v['sha256'], entry['bytes'], True)
    for field in ('template_config', 'profile', 'lock', 'vk', 'cargo', 'wrapper_source', 'candidate_source'):
        v = pin(fp[field]); add(v['path'], v['sha256'])
    need(fp['wrapper_source']['path'] in go_path_claims(go)
         and fp['candidate_source']['path'] in merged
         and merged[fp['candidate_source']['path']] == fp['candidate_source']['sha256'], 'TEST_SOURCE_BINDING')
    need(type(p['additional_root_pins']) is list and len(p['additional_root_pins']) <= 32, 'ROOT_PIN_BOUND')
    for v in p['additional_root_pins']:
        v = pin(v)
        extra = Path(v['path'])
        need(extra.suffix == '.json' and (RAW in extra.parents or STORE / 'builds' in extra.parents)
             and not {'wallet', 'wallets', 'keyring', 'keyrings'}.intersection(extra.parts), 'ROOT_METADATA_ONLY')
        add(v['path'], v['sha256'])
    fixture = private_dir(fp['fixture_root'])
    need(not any((fixture / n).exists() or (fixture / n).is_symlink()
                 for n in ('discovery', 'queue')), 'FIXTURE_ALREADY_USED')
    out = canonical(p['output_directory'])
    need(RAW in out.parents and not out.exists() and not out.is_symlink(), 'OUTPUT_NEW_PRIVATE')
    private_dir(out.parent)
    need(disjoint(out, fixture) and all(disjoint(out, Path(k)) for k in pins), 'OUTPUT_ROLE_COLLISION')
    return p, c, pins, argv, fixture, out, plan_sha, charge_sha


def go_path_claims(rows):
    return {str(ROOT / k): v for k, v in rows.items()}


def verify_pins(pins):
    for path, v in pins.items():
        _, count = observe(path, v['sha256'], v['bound'], executable=v['image'])
        need(not v['image'] or count == v['bound'], 'IMAGE_LENGTH')


def execute(plan_path, charge_path):
    need(signal.getitimer(signal.ITIMER_REAL) == (0.0, 0.0), 'TIMER_NOT_FRESH')
    begun = time.monotonic()
    whole_end = begun + 1800
    final_end = whole_end + 150
    saved_handlers = {sig: signal.getsignal(sig) for sig in
                      (signal.SIGALRM, signal.SIGTERM, signal.SIGINT)}
    stage = 'WHOLE_TIMEOUT'
    def deadline(_sig, _frame): raise DeadlineExpired(stage)
    def interrupted(_sig, _frame): raise Refused('OWNER_SIGNAL')
    signal.signal(signal.SIGALRM, deadline)
    signal.signal(signal.SIGTERM, interrupted)
    signal.signal(signal.SIGINT, interrupted)
    signal.setitimer(signal.ITIMER_REAL, 1800)
    out = None
    output_owned = False
    result = None
    try:
        p, charge, pins, argv, fixture, out, plan_sha, charge_sha = prepare(plan_path, charge_path)
        verify_pins(pins)
        out.mkdir(mode=0o700)
        output_owned = True
        publish(out / 'once.json', {'schema': 'cec-llwr-t12-component-once-v1',
                'component_id': p['component_id'], 'supervisor_plan_sha256': plan_sha,
                'root_charge_sha256': charge_sha, 'fixture_plan_sha256': p['fixture_plan']['sha256'],
                'component_allocation': charge, 'native_budget_ledger_written': False})
        publish(out / 'launch.json', {'argv': argv, 'cwd': str(ROOT),
                'env': {'CEC_LLWR_BACKEND_FAIRNESS_PLAN': p['fixture_plan']['path'],
                        'RAYON_NUM_THREADS': '2', 'GOMAXPROCS': '2'},
                'pinned_files': pins, 'whole_seconds': 1800, 'cleanup_seconds': 150})
        # A timed run handles its own bounded deadline; SIGALRM is reserved for
        # pre/post streaming pins. Cleanup gets one fresh150-second absolute budget.
        remaining = 1800 - (time.monotonic() - begun)
        signal.setitimer(signal.ITIMER_REAL, 0)
        env = {'PATH': '/usr/bin:/bin', 'RAYON_NUM_THREADS': '2', 'GOMAXPROCS': '2',
               'CEC_LLWR_BACKEND_FAIRNESS_PLAN': p['fixture_plan']['path']}
        result = supervise(argv, env, ROOT, out, remaining, 150, fixture_root=fixture,
                           whole_deadline=whole_end)
        final_end = result['publication_deadline_monotonic']
        validation_end = min(whole_end, final_end)
        stage = 'WHOLE_TIMEOUT' if validation_end == whole_end else 'PUBLICATION_TIMEOUT'
        check_deadline(validation_end, stage)
        signal.setitimer(signal.ITIMER_REAL, max(0.001, validation_end - time.monotonic()))
        need(result['failure'] is None, result['failure'] or 'RUN_FAILED')
        need(result['exit_code'] == 0, 'LIBTEST_EXIT')
        parsed = parse_pass(result['stdout'])
        verify_pins(pins)
        fixture_logs(fixture, LOG_LIMIT)
        need(all((fixture / n).is_dir() for n in ('discovery', 'queue')), 'FIXTURE_CONTEXTS_MISSING')
        need(result['cleanup']['remaining_owned'] == 0, 'OWNED_REMAINS')
        record = {'schema': 'cec-llwr-t12-owned-supervisor-result-v1', 'status': 'PASS',
                  'component_id': p['component_id'], 'supervisor_plan_sha256': plan_sha,
                  'root_charge_sha256': charge_sha, 'exact_libtest': parsed,
                  'exit_code': result['exit_code'], 'elapsed_seconds': time.monotonic() - begun,
                  'cleanup': result['cleanup'], 'pre_post_pins': 'MATCH', 'source204': 'MATCH',
                  'current_libtest_build': p['rust_build'], 'current_go_wrapper_build': p['go_build'],
                  'current_observer_runtime_bundle': p['observer_build'],
                  'observer_runtime_and_libtest_source197': 'MATCH',
                  'actual_completed_offline_genesis_contexts': 2, 'actual_completed_wallet_keyring_pairs': 2,
                  'native_budget_ledger_written': False, 'validator_network_claim': 'NOT_RUN',
                  'case_assertions': {'discovery': 'ACTUAL_FROZEN_RUST_ASSERTIONS_PASSED',
                                      'queue_and_rebase': 'ACTUAL_FROZEN_RUST_ASSERTIONS_PASSED'},
                  'scope': 'T12_SELECTED_ACTUAL_BACKEND_COMPONENT_SUBCASES_ONLY',
                  'ipc_and_live_network_monetary_outcome': 'NOT_COVERED'}
        stage = 'PUBLICATION_TIMEOUT'
        check_deadline(final_end, stage)
        signal.setitimer(signal.ITIMER_REAL, max(0.001, final_end - time.monotonic()))
        publish(out / 'result.json', record)
        print(json.dumps({'status': 'PASS', 'component_id': p['component_id'],
                          'scope': 'T12_SELECTED_ACTUAL_BACKEND_COMPONENT_SUBCASES_ONLY'}))
        return 0
    except BaseException as e:
        code = error_class(e, 'SUPERVISOR_FAILED')
        # The absolute whole-run + cleanup bound also owns failed-receipt IO.
        # Never grant a fresh budget here, including after cleanup exceptions.
        stage = 'PUBLICATION_TIMEOUT'
        if result is None:
            # Early preflight failure gets one fixed failure-publication envelope,
            # never the much later original whole deadline plus150.
            final_end = min(final_end, time.monotonic() + 150)
        check_deadline(final_end, stage)
        signal.setitimer(signal.ITIMER_REAL, max(0.001, final_end - time.monotonic()))
        if output_owned:
            publish(out / 'failure.json', {'schema': 'cec-llwr-t12-owned-supervisor-result-v1',
                    'status': 'FAIL', 'error': code, 'elapsed_seconds': time.monotonic() - begun,
                    'exit_code': None if result is None else result['exit_code'],
                    'cleanup': None if result is None else result['cleanup'],
                    'primary_failure': None if result is None else result['primary_failure'],
                    'cleanup_failure': None if result is None else result['cleanup_failure'],
                    'finalization_failure': None if result is None else result['finalization_failure'],
                    'finalization_errors': None if result is None else result.get('finalization_errors', []),
                    'completed_contexts': None, 'post_pins': 'UNKNOWN_UNLESS_MATCHED',
                    'native_budget_ledger_written': False})
        print(json.dumps({'status': 'FAIL', 'error': code}))
        return 1
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        for sig, handler in saved_handlers.items():
            signal.signal(sig, handler)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='action', required=True)
    run = sub.add_parser('execute')
    run.add_argument('--plan', required=True)
    run.add_argument('--charge', required=True)
    args = parser.parse_args()
    try:
        return execute(canonical(args.plan), canonical(args.charge))
    except BaseException:
        # execute owns bounded failure publication. Never begin an unguarded
        # stdout write after its timer has expired or freshness was refused.
        return 1


if __name__ == '__main__':
    sys.exit(main())
