"""Trusted local bridge from Producer to the concurrent supervisor's four hooks.

The coordinator supplies the actual reviewed Producer, a frozen driver digest,
and the same absolute deadline used by supervise(). This object never launches,
waits/reaps, signals, or enters a namespace. Its pidfd observes the retained
leader; the retained cleanup receipt is supplied by the reviewed launcher,
which checks helpers BEFORE reaping the session leader. Do not scan a recycled
session ID after that reap. Producer's owned callbacks still verify topology,
images, cgroups, namespaces and the entire driver/helper census.

The supervisor's process-record executable digest names the workload, not the
GNU-time leader. The launcher authenticates the actual executable chain. Raw
request/response publication and counter validation stay in Producer and the
independent consumer. The coordinator owns signal composition, pre-yield
children, final collection/cleanup budgets, and formal coverage acceptance.
"""
from __future__ import annotations

import os
from pathlib import Path
import re
import select
import subprocess


MAX_NS = 2**64 - 1


class HookFailure(Exception):
    """Fixed local diagnoses; producer supplies the public failure vocabulary."""


def require(value, code):
    if not value:
        raise HookFailure(code)


def number(value):
    return type(value) is int and 0 <= value <= MAX_NS


def remember(primary, error):
    if primary is None:
        return error
    if error is not primary:
        primary.cec_secondary_errors = (*getattr(primary, 'cec_secondary_errors', ()), error)[:8]
    return primary


def text(path):
    with Path(path).open('r', encoding='ascii') as stream:
        value = stream.read(8193)
    require(len(value) <= 8192, 'NETWORK_HOOK_PROC_BOUND')
    return value.strip()


class NetworkHook:
    def __init__(self, producer, *, whole_deadline_ns, driver_sha256):
        require(all(callable(getattr(producer, name, None)) for name in
                    ('before_driver', 'after_driver', 'cancel', 'close', 'outcome', 'now_ns')),
                'NETWORK_HOOK_PRODUCER_REQUIRED')
        require(producer.state == 'NEW' and number(whole_deadline_ns)
                and whole_deadline_ns == producer.whole_deadline_ns, 'NETWORK_HOOK_DEADLINE')
        require(type(driver_sha256) is str and re.fullmatch('[0-9a-f]{64}', driver_sha256),
                'NETWORK_HOOK_DRIVER_DIGEST')
        self.producer, self.deadline, self.driver_sha256 = producer, whole_deadline_ns, driver_sha256
        self.owner = os.getpid()
        self.state, self.child, self.pidfd, self.cleanup = 'NEW', None, None, None
        self.started = self.pid = None
        self.cancelled = self.cancel_result = self.cancel_error = None
        self.closed = self.producer_closed = False
        self.last_ns = producer.now_ns()
        require(number(self.last_ns) and self.last_ns < self.deadline, 'NETWORK_HOOK_DEADLINE')

    def _now(self):
        require(not self.closed and os.getpid() == self.owner, 'NETWORK_HOOK_OWNER_OR_CLOSED')
        require(self.producer.whole_deadline_ns == self.deadline, 'NETWORK_HOOK_DEADLINE_CHANGED')
        now = self.producer.now_ns()
        require(number(now) and now >= self.last_ns, 'NETWORK_HOOK_CLOCK_REGRESSION')
        self.last_ns = now
        require(now < self.deadline, 'NETWORK_HOOK_DEADLINE')
        return now

    def _failure(self, error):
        self.state = 'FAILED'
        # Producer may already have published INCOMPLETE. cancel() recognizes
        # that terminal state and never attempts another collection/publication.
        self.close(error)

    def before_driver(self):
        try:
            self._now()
            require(self.state == 'NEW', 'NETWORK_HOOK_PHASE_ORDER')
            result = self.producer.before_driver()
            self._now()
            require(self.producer.state == 'READY', 'NETWORK_HOOK_PRODUCER_STATE')
            self.state = 'READY'
            return result
        except BaseException as error:
            self._failure(error)
            raise

    def retain_driver(self, child, process_record, absolute_start_ns):
        try:
            now = self._now()
            require(self.state == 'READY', 'NETWORK_HOOK_PHASE_ORDER')
            require(number(absolute_start_ns) and absolute_start_ns <= now
                    and all(row['end_ns'] <= absolute_start_ns for row in self.producer.before.values()),
                    'NETWORK_HOOK_START_MARKER')
            require(isinstance(child, subprocess.Popen) and child.returncode is None,
                    'NETWORK_HOOK_RETAINED_CHILD_REQUIRED')
            require(type(child.pid) is int and child.pid > 0, 'NETWORK_HOOK_CHILD_IDENTITY')
            # WNOWAIT verifies a real waitable direct child without reaping it.
            require(os.waitid(os.P_PID, child.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is None,
                    'NETWORK_HOOK_CHILD_NOT_LIVE')
            fields = text(f'/proc/{child.pid}/stat').rsplit(')', 1)[1].split()
            require(fields[0] not in ('Z', 'X') and int(fields[1]) == self.owner
                    and int(fields[3]) == child.pid, 'NETWORK_HOOK_CHILD_OWNER_SESSION')
            require(type(process_record) is dict and process_record.get('pid') == child.pid
                    and type(process_record.get('pid')) is int
                    and type(process_record.get('start_ticks')) is int
                    and process_record['start_ticks'] == int(fields[19])
                    and type(process_record.get('session')) is int and process_record['session'] == child.pid
                    and process_record.get('boot_id') == text('/proc/sys/kernel/random/boot_id')
                    and process_record.get('state') == 'RUNNING'
                    and process_record.get('executable_sha256') == self.driver_sha256,
                    'NETWORK_HOOK_RECORDED_IDENTITY')
            require('work_deadline_monotonic_ns' not in process_record
                    or process_record['work_deadline_monotonic_ns'] == str(self.deadline),
                    'NETWORK_HOOK_DEADLINE_CHANGED')
            cleanup = getattr(child, 'cec_cleanup', None)
            require(type(cleanup) is dict and cleanup.get('live_members_after') is None
                    and cleanup.get('errors') == [] and cleanup.get('forced_termination') is False
                    and cleanup.get('members_signaled') == [], 'NETWORK_HOOK_CLEANUP_NOT_PENDING')
            self.pidfd = os.pidfd_open(child.pid)
            ready = select.poll()
            ready.register(self.pidfd, select.POLLIN)
            require(not ready.poll(0) and child.returncode is None, 'NETWORK_HOOK_CHILD_NOT_LIVE')
            self.retained_ns = self._now()
            self.child, self.pid, self.cleanup = child, child.pid, cleanup
            self.started, self.state = absolute_start_ns, 'RETAINED'
        except BaseException as error:
            self._failure(error)
            raise

    def after_driver(self, child, absolute_start_ns, absolute_finish_ns):
        try:
            now = self._now()
            require(self.state == 'RETAINED' and child is self.child and child.pid == self.pid,
                    'NETWORK_HOOK_CHILD_CHANGED')
            require(number(absolute_start_ns) and absolute_start_ns == self.started
                    and number(absolute_finish_ns) and self.retained_ns <= absolute_finish_ns <= now,
                    'NETWORK_HOOK_FINISH_MARKER')
            require(type(child.returncode) is int and child.returncode >= 0
                    and getattr(child, 'cec_cleanup', None) is self.cleanup
                    and self.cleanup.get('live_members_after') == [] and self.cleanup.get('errors') == []
                    and self.cleanup.get('forced_termination') is False
                    and self.cleanup.get('members_signaled') == [], 'NETWORK_HOOK_CLEANUP_INCOMPLETE')
            ready = select.poll()
            ready.register(self.pidfd, select.POLLIN)
            require(bool(ready.poll(0)), 'NETWORK_HOOK_CHILD_NOT_TERMINAL')
            try:
                os.waitid(os.P_PID, self.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
            except ChildProcessError:
                pass  # The existing owner already reaped the retained leader.
            else:
                raise HookFailure('NETWORK_HOOK_CHILD_NOT_REAPED')
            result = self.producer.after_driver(absolute_start_ns, absolute_finish_ns)
            require(self.producer.state == 'COMPLETE', 'NETWORK_HOOK_PRODUCER_STATE')
            self.state = 'COMPLETE'
            return result
        except BaseException as error:
            self._failure(error)
            raise

    def cancel(self):
        require(os.getpid() == self.owner, 'NETWORK_HOOK_OWNER_OR_CLOSED')
        if self.cancelled:
            if self.cancel_error is not None:
                raise self.cancel_error
            return self.cancel_result
        self.cancelled = True  # One attempt even if a callback raises.
        try:
            if self.producer.state == 'INCOMPLETE':
                self.cancel_result = self.producer.outcome()
            elif self.producer.state in ('NEW', 'READY'):
                self.cancel_result = self.producer.cancel()
            else:
                raise HookFailure('NETWORK_HOOK_CANCEL_AFTER_COMPLETE')
            self.state = 'CANCELLED'
            return self.cancel_result
        except BaseException as error:
            self.cancel_error = error
            raise

    def close(self, primary=None):
        """Close descriptors once; attach secondary failures to an active error."""
        error = primary
        if not self.closed:
            if self.state != 'COMPLETE':
                try:
                    self.cancel()
                except BaseException as secondary:
                    error = remember(error, secondary)
            if self.pidfd is not None:
                fd, self.pidfd = self.pidfd, None
                try:
                    os.close(fd)
                except BaseException as secondary:
                    error = remember(error, secondary)
            if not self.producer_closed:
                self.producer_closed = True
                try:
                    self.producer.close()
                except BaseException as secondary:
                    error = remember(error, secondary)
            self.closed = True
        if primary is None and error is not None:
            raise error

    def __enter__(self):
        return self

    def __exit__(self, _kind, error, _traceback):
        self.close(error)
        return False
