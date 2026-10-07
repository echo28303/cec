"""LLWR component stress successor. Exact source/review pins required.

Independent real-process stress, not native qualification. No imports of candidate
until explicit gate, exact SHA and independent review binding all pass. FD limits
are changed only in isolated --worker subprocesses, never the runner/host.
"""
from __future__ import annotations

import argparse
import ctypes
import errno
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import resource
import select
import signal
import stat
import subprocess
import sys
import tempfile
import time
from unittest.mock import patch

class WorkerOwnershipFatal(BaseException):
    pass


# The expected PID comes from the live parent before spawn. If that parent dies
# before the guard is installed, the comparison refuses work instead of adopting
# PID1 as authority. A failed parent pidfd acquisition exits the entire harness;
# guarded workers cannot survive it, and no later cases silently continue.
WORKER_GUARD = '''import ctypes,os,signal,sys,runpy
parent=int(sys.argv.pop(1))
if ctypes.CDLL(None).prctl(1,signal.SIGKILL,0,0,0)!=0: raise SystemExit(71)
if os.getppid()!=parent: raise SystemExit(72)
path=sys.argv.pop(1)
sys.argv[0]=path
runpy.run_path(path,run_name="__main__")
'''

SCHEMA = 'cec-private-supervisor-stress-v1'
CASES = ('churn64', 'churn128', 'census_failure', 'fd_acquisition_failure',
         'alarm_retry', 'empty_known_unknown')
MAX_CHILDREN = 1
CHURN = 2048
REJECTED_SHA = {'75c12c112b7486f5be9bdbd34f2f49249ae50e4acbb480958ae58ab48186a8da'}
# The real children cannot survive abrupt death of their isolated worker. This
# guard belongs to the disposable fixture, never the candidate/runtime policy.
CHILD = """import ctypes,os,signal,sys
parent=int(sys.argv[1])
lib=ctypes.CDLL(None,use_errno=True)
if lib.prctl(1,signal.SIGKILL,0,0,0)!=0: raise SystemExit(71)
if os.getppid()!=parent: raise SystemExit(72)
sys.stdout.buffer.write(b'R');sys.stdout.buffer.flush()
sys.stdin.buffer.read(1)
"""
SLEEPER = """import ctypes,os,signal,time,sys
parent=int(sys.argv[1])
lib=ctypes.CDLL(None,use_errno=True)
if lib.prctl(1,signal.SIGKILL,0,0,0)!=0: raise SystemExit(71)
if os.getppid()!=parent: raise SystemExit(72)
time.sleep(60)
"""


def require(value, code):
    if not value:
        raise AssertionError(code)


def pinned(path, sha):
    require(len(sha) == 64 and all(c in '0123456789abcdef' for c in sha), 'HASH_SHAPE')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, 'rb') as stream:
        meta = os.fstat(stream.fileno())
        require(stat.S_ISREG(meta.st_mode) and meta.st_uid == os.getuid()
                and 0 < meta.st_size <= 262144, 'PIN_METADATA')
        data = stream.read(meta.st_size + 1)
        again = os.fstat(stream.fileno())
        stable = lambda row: (row.st_dev, row.st_ino, row.st_mode, row.st_uid,
                              row.st_size, row.st_mtime_ns, row.st_ctime_ns)
        require(len(data) == meta.st_size and stable(again) == stable(meta), 'PIN_CHANGED')
    require(hashlib.sha256(data).hexdigest() == sha, 'PIN_SHA')
    return data


def binding(args):
    require(os.environ.get('CEC_SUPERVISOR_STRESS_QUALIFY') == '1', 'QUALIFICATION_GATE')
    require(Path(args.candidate).is_absolute() and Path(args.review).is_absolute(), 'ABSOLUTE_PIN')
    require(Path(args.candidate).name not in ('supervisor-draft.py', 'supervisor-draft-02.py'),
            'SUPERSEDED_CANDIDATE_REFUSED')
    require(args.candidate_sha not in REJECTED_SHA, 'REJECTED_DRAFT02_SHA')
    pinned(args.candidate, args.candidate_sha)
    reviewed = json.loads(pinned(args.review, args.review_sha))
    require(reviewed == {'schema': 'cec-private-supervisor-stress-review-v1',
                        'candidate_path': args.candidate,
                        'candidate_sha256': args.candidate_sha,
                        'harness_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                        'source_review_status': 'CLEARED_FOR_FUTURE_SYNTHETIC_QUALIFICATION',
                        'root_execution_authorized': True,
                        'native_authority': False}, 'INDEPENDENT_REVIEW_BINDING')


def candidate(args):
    # Worker only: strict pins above precede import. No pycache writes.
    sys.dont_write_bytecode = True
    spec = importlib.util.spec_from_file_location('pinned_supervisor_stress_target', args.candidate)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def fd_count():
    # Constant small process-local census; not /proc traversal or native inspection.
    return len(os.listdir('/proc/self/fd'))


def ready(fd, seconds=2):
    poller = select.poll()
    poller.register(fd, select.POLLIN | select.POLLHUP)
    require(bool(poller.poll(int(seconds * 1000))), 'CHILD_READY_TIMEOUT')
    require(os.read(fd, 1) == b'R', 'CHILD_READY_PROTOCOL')


def dead(fd):
    poller = select.poll()
    poller.register(fd, select.POLLIN)
    return bool(poller.poll(0))


def churn(S):
    initial_fd = fd_count()
    owner = S.Owner()
    baseline_fd = fd_count()
    peak_fd = baseline_fd
    peak_known = 0
    completed = 0
    identities = set()
    child = None
    rescue = None
    try:
        for _ in range(CHURN):
            # Parent keeps stdin open so each identity must be acquired while
            # actually live. No timing-dependent short-lived-child assumption.
            child = subprocess.Popen([sys.executable, '-c', CHILD, str(os.getpid())], stdin=subprocess.PIPE,
                                     stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                     close_fds=True, start_new_session=True)
            ready(child.stdout.fileno())
            rescue = os.pidfd_open(child.pid)
            key = owner.acquire(child.pid, expected_parent=os.getpid())
            require(key is not None and key not in identities, 'LIVE_IDENTITY_ACQUISITION')
            identities.add(key)
            peak_known = max(peak_known, len(owner.known))
            peak_fd = max(peak_fd, fd_count())
            require(peak_known <= MAX_CHILDREN, 'CONCURRENT_HANDLE_EXCESS')
            child.stdin.write(b'X')
            child.stdin.flush()
            require(child.wait(timeout=2) == 0, 'CHURN_CHILD_EXIT')
            require(dead(rescue), 'KERNEL_EXIT_NOT_READY')
            child.stdin.close()
            child.stdout.close()
            child = None
            os.close(rescue)
            rescue = None
            owner.retire()
            require(fd_count() == baseline_fd, 'CUMULATIVE_DESCRIPTOR_LEAK')
            completed += 1
        require(not S.direct_children(os.getpid()), 'CHURN_CHILD_REMAINS')
        require(owner.observed == CHURN and owner.retired == CHURN, 'AGGREGATE_COUNTER_MISMATCH')
    finally:
        if rescue is not None:
            try:
                signal.pidfd_send_signal(rescue, signal.SIGKILL)
            except ProcessLookupError:
                pass
            if child is not None:
                child.wait(timeout=2)
                child.stdin.close()
                child.stdout.close()
            os.close(rescue)
        owner.close()
    require(fd_count() == initial_fd, 'FINAL_DESCRIPTOR_LEAK')
    return {'completed_real_children': completed, 'distinct_observed_identities': len(identities),
            'max_concurrent_owned_children': MAX_CHILDREN, 'peak_known_handles': peak_known,
            'initial_fds': initial_fd, 'peak_fds': peak_fd, 'final_fds': fd_count(),
            'actual_pid_number_reuse_observed': CHURN > len({pid for pid, _ in identities}),
            'remaining_owned': 0, 'remaining_owned_basis': 'FRESH_DIRECT_CENSUS_AND_ALL_WAITS'}


def cleanup_case(S, case):
    # No implementation of candidate cleanup is duplicated. We perturb only
    # external census/acquisition/blocking operations and assert receipt + kernel
    # evidence with an independently retained direct-child pidfd.
    with tempfile.TemporaryDirectory() as raw:
        out = Path(raw)
        os.chmod(out, 0o700)
        rescue = None
        entered = []
        read_fd, write_fd = os.pipe()
        extra = None
        patches = []
        blocked_at = []
        def fail_census(_owner):
            raise PermissionError(errno.EACCES, 'private')
        def block_census(_owner):
            blocked_at.append(time.monotonic())
            while True:
                try:
                    os.read(read_fd, 1)
                except Exception:
                    # Deliberately consumes Refused(Exception) SIGALRM. A real
                    # deadline escape must bypass this retry; one-shot alarm
                    # cancellation must never convert a timeout into a hang.
                    continue
        def after_spawn(child):
            nonlocal rescue, extra
            rescue = os.pidfd_open(child.pid)
            entered.append(time.monotonic())
            if case == 'fd_acquisition_failure':
                extra = subprocess.Popen([sys.executable, '-c', SLEEPER, str(os.getpid())],
                    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL, close_fds=True)
                opened = patch.object(S.os, 'pidfd_open', side_effect=OSError(errno.ENFILE, 'private'))
                opened.start()
                patches.append(opened)
            elif case == 'alarm_retry':
                swept = patch.object(S.Owner, 'sweep', block_census)
                swept.start()
                patches.append(swept)
            else:
                swept = patch.object(S.Owner, 'sweep', fail_census)
                swept.start()
                patches.append(swept)
            raise S.Refused('OUTPUT_BOUND')
        start = time.monotonic()
        try:
            result = S.supervise([sys.executable, '-c', SLEEPER, str(os.getpid())], {'PATH': '/usr/bin:/bin'},
                out, out, 30, 1.2, publication_seconds=0.3, after_spawn=after_spawn)
            elapsed = time.monotonic() - start
            require(entered and rescue is not None, 'TEST_DID_NOT_REACH_CLEANUP')
            require(result['primary_failure'] == 'OUTPUT_BOUND' and result['failure'] == 'OUTPUT_BOUND',
                    'PRIMARY_FAILURE_LOST')
            require(result['cleanup']['remaining_owned'] is None
                    and result['cleanup']['census_complete'] is False, 'UNKNOWN_FALSE_ZERO')
            require(result['cleanup_failure'] is not None, 'CLEANUP_FAILURE_LOST')
            require(dead(rescue), 'AUTHENTICATED_CHILD_NOT_SIGNALED')
            require(result['cleanup_deadline_monotonic'] < result['publication_deadline_monotonic']
                    < result['whole_deadline_monotonic'], 'EARLY_DEADLINE_EXTENDED')
            require(abs(result['publication_deadline_monotonic']
                        - result['cleanup_deadline_monotonic'] - 0.3) < 0.0001,
                    'PUBLICATION_ALLOWANCE_REPLACED')
            require(elapsed <= 1.8, 'ABSOLUTE_CLEANUP_BOUND_EXCEEDED')
            if case == 'alarm_retry':
                require(blocked_at and result['cleanup_failure'] == 'CLEANUP_TIMEOUT',
                        'ALARM_RETRY_NOT_EXERCISED')
            elif case == 'fd_acquisition_failure':
                require('PIDFD_ACQUISITION_FAILED' in result['cleanup']['errors'],
                        'FD_FAILURE_NOT_RETAINED')
            else:
                require('CLEANUP_CENSUS_FAILED' in result['cleanup']['errors'],
                        'CENSUS_FAILURE_NOT_RETAINED')
            if case == 'empty_known_unknown':
                require(result['cleanup']['known_handles_remaining'] == 0,
                        'EMPTY_KNOWN_SET_NOT_EXERCISED')
            return {'elapsed_seconds': elapsed, 'primary_failure': result['primary_failure'],
                    'cleanup_failure': result['cleanup_failure'],
                    'finalization_failure': result['finalization_failure'],
                    'remaining_owned': None, 'known_handles_remaining':
                        result['cleanup'].get('known_handles_remaining'),
                    'census_complete': False, 'kernel_direct_child_exit_ready': True,
                    'cleanup_deadline_monotonic': result['cleanup_deadline_monotonic'],
                    'publication_deadline_monotonic': result['publication_deadline_monotonic'],
                    'whole_deadline_monotonic': result['whole_deadline_monotonic']}
        finally:
            for patched in reversed(patches):
                patched.stop()
            os.close(read_fd)
            os.close(write_fd)
            if rescue is not None:
                try:
                    signal.pidfd_send_signal(rescue, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                os.close(rescue)
            if extra is not None:
                # Cleanup of this separately owned injection child is harness
                # scope; candidate UNKNOWN is retained. Popen is unreaped live
                # direct ownership. Use a fresh authenticated pidfd, never kill PID.
                if extra.poll() is None:
                    fd = os.pidfd_open(extra.pid)
                    try:
                        signal.pidfd_send_signal(fd, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    finally:
                        os.close(fd)
                extra.wait(timeout=2)


def worker(args):
    limit = 128 if args.worker == 'churn128' else 64
    _old_soft, old_hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    require(old_hard >= limit, 'LOW_FD_PREREQUISITE')
    resource.setrlimit(resource.RLIMIT_NOFILE, (limit, old_hard))
    require(resource.getrlimit(resource.RLIMIT_NOFILE)[0] == limit, 'LOW_FD_NOT_EFFECTIVE')
    S = candidate(args)
    details = churn(S) if args.worker.startswith('churn') else cleanup_case(S, args.worker)
    return {'schema': SCHEMA, 'status': 'PASS', 'case': args.worker,
            'candidate_sha256': args.candidate_sha, 'review_sha256': args.review_sha,
            'worker_nofile_soft': limit, 'native_status': 'NOT_RUN', 'details': details}


def run_case(args, case):
    limit = 180 if case.startswith('churn') else 5
    argv = [sys.executable, '-B', '-c', WORKER_GUARD, str(os.getpid()), str(Path(__file__).resolve()), '--candidate', args.candidate,
            '--candidate-sha', args.candidate_sha, '--review', args.review,
            '--review-sha', args.review_sha, '--worker', case]
    child = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                             close_fds=True, start_new_session=True,
                             env={'PATH': '/usr/bin:/bin', 'CEC_SUPERVISOR_STRESS_QUALIFY': '1'})
    try:
        fd = os.pidfd_open(child.pid)
    except OSError:
        # No PID/group fallback and no aggregation retry. The launcher must exit
        # now to activate its worker's kernel guard; outer ownership is unknown.
        raise WorkerOwnershipFatal('WORKER_PIDFD_ACQUISITION_FAILED') from None
    start = time.monotonic()
    try:
        try:
            output, _ = child.communicate(timeout=limit)
        except subprocess.TimeoutExpired:
            signal.pidfd_send_signal(fd, signal.SIGKILL)
            child.communicate(timeout=3)
            return {'schema': SCHEMA, 'status': 'FAIL', 'case': case,
                    'error': 'ISOLATED_WORKER_ABSOLUTE_BOUND_EXCEEDED',
                    'remaining_owned': None, 'census_complete': False,
                    'candidate_sha256': args.candidate_sha, 'native_status': 'NOT_RUN'}
        require(child.returncode == 0 and len(output) <= 8192, 'ISOLATED_WORKER_FAILED')
        result = json.loads(output)
        require(result['case'] == case and result['candidate_sha256'] == args.candidate_sha
                and result['status'] == 'PASS', 'WORKER_RECEIPT_BINDING')
        result['outer_elapsed_seconds'] = time.monotonic() - start
        return result
    finally:
        try:
            if child.poll() is None:
                # This pidfd belongs to our still-unreaped direct Popen child.
                # No exception in communicate/decoding may leave it running
                # while the aggregator starts another case.
                try:
                    signal.pidfd_send_signal(fd, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                child.communicate(timeout=3)
        except BaseException:
            raise WorkerOwnershipFatal('WORKER_CLEANUP_UNKNOWN') from None
        os.close(fd)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('candidate', 'candidate-sha', 'review', 'review-sha'):
        parser.add_argument('--' + name, required=True)
    parser.add_argument('--worker', choices=CASES)
    args = parser.parse_args()
    binding(args)
    if args.worker:
        result = worker(args)
        print(json.dumps(result, sort_keys=True))
        return 0
    results = []
    for case in CASES:
        try:
            results.append(run_case(args, case))
        except Exception:
            results.append({'schema': SCHEMA, 'status': 'FAIL', 'case': case,
                            'error': 'QUALIFICATION_CASE_FAILED', 'remaining_owned': None,
                            'candidate_sha256': args.candidate_sha, 'native_status': 'NOT_RUN'})
    print(json.dumps({'schema': SCHEMA, 'candidate_sha256': args.candidate_sha,
                      'review_sha256': args.review_sha, 'cases': results,
                      'passed': sum(x['status'] == 'PASS' for x in results),
                      'failed': sum(x['status'] == 'FAIL' for x in results),
                      'native_status': 'NOT_RUN'}, sort_keys=True))
    return int(any(x['status'] != 'PASS' for x in results))


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except WorkerOwnershipFatal as error:
        print(json.dumps({'schema': SCHEMA, 'status': 'FAIL',
                          'error': str(error) if str(error) in ('WORKER_PIDFD_ACQUISITION_FAILED',
                                                              'WORKER_CLEANUP_UNKNOWN') else 'WORKER_CLEANUP_UNKNOWN',
                          'remaining_owned': None, 'census_complete': False,
                          'native_status': 'NOT_RUN'}))
        raise SystemExit(1)
