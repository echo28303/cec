"""Synchronous raw network-accounting publication for an owned coordinator.

This module has no CLI, imports no reviewed source itself, and creates no
process, namespace or socket. The coordinator freezes this source and supplies
the reviewed accounting adapter, the fully joined route plan, and actual
retained-owner callbacks. Merely copying the constructor's expected identities
inside a callback is not an ownership check.

collect(role, absolute_deadline_ns) returns one raw UTF-8 JSON snapshot.
check_owned(phase, absolute_deadline_ns, driver_interval) must inspect the held
Popen/start/boot/image/cgroup/namespace identities before returning exactly:
  binding_without_route, owned_process_roster, clock, namespaces, driver_terminal
The first four fields are actual current observations joined to the frozen
inputs. driver_terminal is None before the driver; afterwards it is True only
after the coordinator has verified its retained driver and helper group are
terminal, with the supplied absolute start/finish markers. Exceptions propagate.
Both callbacks must honor their absolute deadline themselves; this synchronous
library checks elapsed time but cannot preempt a blocking callback.

before_driver() must return READY before launch. after_driver(start, finish)
must complete before the consumer's finish(). Publication uses exclusive final
names: consumers may read only after the synchronous call returns. A crash or
failed write leaves its partial file in place, never overwritten or relabeled.
Exceptions retain a best-effort INCOMPLETE document and a null-scope outcome;
the original exception is re-raised. cancel() is the explicit no-retry closeout
for a driver that never reached a valid terminal marker. close() only closes
the held directory descriptor; it does not turn an unfinished phase into PASS.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import stat
import time


REQUEST_NAME = 'network-accounting-request.json'
RESPONSE_NAME = 'network-accounting-response.json'
MAX_DOCUMENT = 2 * 1024**2
MAX_SNAPSHOT = 256 * 1024
MAX_NODES = 65536
MAX_ROLES = 18
MAX_INTEGER = 2**64 - 1
MAX_WHOLE_NS = 3600 * 10**9
MAX_SNAPSHOT_NS = 30 * 10**9
HASH = re.compile(r'[0-9a-f]{64}')
UUID = re.compile(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}')
BINDING_FIELDS = frozenset(('run_id', 'mode', 'manifest_sha256', 'generated_public_sha256',
    'config_sha256', 'profile_id_hex', 'engine_genesis_sha256', 'freeze_sha256'))


class ProducerFailure(Exception):
    """Producer-generated fixed public codes only; arbitrary callback errors stay private."""


def require(value, code):
    if not value:
        raise ProducerFailure(code)


def integer(value, low=0, high=MAX_INTEGER):
    return type(value) is int and low <= value <= high


def bounded(value):
    pending, count = [(value, 0)], 0
    while pending:
        item, depth = pending.pop()
        count += 1
        require(count <= MAX_NODES and depth <= 16, 'NETWORK_PRODUCER_STRUCTURE_BOUND')
        if type(item) is dict:
            require(len(item) <= 4096 and all(type(key) is str and len(key) <= 96 for key in item),
                    'NETWORK_PRODUCER_OBJECT_BOUND')
            pending.extend((child, depth + 1) for child in item.values())
        elif type(item) is list:
            require(len(item) <= 4096, 'NETWORK_PRODUCER_ARRAY_BOUND')
            pending.extend((child, depth + 1) for child in item)
        elif type(item) is str:
            require(len(item) <= 4096, 'NETWORK_PRODUCER_STRING_BOUND')
        else:
            require(item is None or type(item) is bool or integer(item, -MAX_INTEGER),
                    'NETWORK_PRODUCER_JSON_TYPE')
    return value


def encode(value):
    bounded(value)
    raw = json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode('ascii')
    require(0 < len(raw) <= MAX_DOCUMENT, 'NETWORK_PRODUCER_DOCUMENT_BOUND')
    return raw


def pairs(items):
    value = {}
    for key, item in items:
        require(key not in value, 'NETWORK_PRODUCER_DUPLICATE_FIELD')
        value[key] = item
    return value


def decode(raw, maximum):
    require(type(raw) is bytes and 0 < len(raw) <= maximum, 'NETWORK_PRODUCER_RAW_BOUND')
    def number(_value):
        raise ProducerFailure('NETWORK_PRODUCER_NONINTEGER')
    try:
        value = json.loads(raw, object_pairs_hook=pairs, parse_float=number, parse_constant=number)
    except (UnicodeError, ValueError, RecursionError):
        raise ProducerFailure('NETWORK_PRODUCER_JSON_ENCODING') from None
    return bounded(value)


def clone(value):
    return decode(encode(value), MAX_DOCUMENT)


def file_identity(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
            info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def directory_identity(info):
    return info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid


def open_directory(path):
    require(type(path) is Path or isinstance(path, Path), 'NETWORK_PRODUCER_DIRECTORY_PATH')
    require(path.is_absolute() and '..' not in path.parts and 1 < len(path.parts) <= 64,
            'NETWORK_PRODUCER_DIRECTORY_PATH')
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open('/', flags)
    try:
        for part in path.parts[1:]:
            child = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = child
        info = os.fstat(fd)
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid() and info.st_mode & 0o077 == 0,
                'NETWORK_PRODUCER_PRIVATE_DIRECTORY')
        return fd
    except BaseException:
        os.close(fd)
        raise


class Producer:
    def __init__(self, private, *, adapter, route_plan, binding_without_route, processes, clock,
                 namespaces, collect, check_owned, whole_deadline_ns, snapshot_budget_ns,
                 now_ns=time.monotonic_ns):
        require(callable(collect) and callable(check_owned) and callable(now_ns),
                'NETWORK_PRODUCER_CALLBACK_REQUIRED')
        for owner, names in ((adapter, ('digest', 'incomplete')),
                             (adapter.ROUTING, ('validate_route_plan', 'checked_snapshot', 'project_interval'))):
            require(all(callable(getattr(owner, name, None)) for name in names),
                    'NETWORK_PRODUCER_ADAPTER_CONTRACT')
        self.adapter, self.collect, self.check_owned, self.now_ns = adapter, collect, check_owned, now_ns
        now = now_ns()
        require(integer(now) and integer(whole_deadline_ns, now + 1, now + MAX_WHOLE_NS)
                and integer(snapshot_budget_ns, 1, MAX_SNAPSHOT_NS), 'NETWORK_PRODUCER_DEADLINE_CONTRACT')
        self.owner_pid, self.last_ns = os.getpid(), now
        self.whole_deadline_ns, self.snapshot_budget_ns = whole_deadline_ns, snapshot_budget_ns
        self.plan, self.base, self.processes = clone(route_plan), clone(binding_without_route), clone(processes)
        self.clock, self.namespaces = clone(clock), clone(namespaces)
        self._validate_inputs()
        self.binding = {**self.base, 'route_plan_sha256': adapter.digest(self.plan)}
        require(HASH.fullmatch(self.binding['route_plan_sha256']) is not None, 'NETWORK_PRODUCER_ROUTE_DIGEST')
        self.expected = {'binding_without_route': self.base, 'owned_process_roster': self.processes,
                         'clock': self.clock, 'namespaces': self.namespaces}
        self.private = Path(private)
        self.fd = open_directory(self.private)
        self.parent_identity = directory_identity(os.fstat(self.fd))
        self.state, self.operation = 'NEW', 'contract'
        self.before, self.after, self.codes = {}, {}, []
        self.request_sha256 = self.request_identity = self.response_sha256 = None
        self.phase = None

    def _validate_inputs(self):
        require(type(self.base) is dict and set(self.base) == BINDING_FIELDS
                and type(self.base['run_id']) is str and re.fullmatch('[0-9a-f]{32}', self.base['run_id'])
                and self.base['mode'] in ('cec', 'bft-control')
                and all(type(self.base[key]) is str and HASH.fullmatch(self.base[key])
                        for key in BINDING_FIELDS - {'run_id', 'mode'}), 'NETWORK_PRODUCER_BINDING')
        self.adapter.ROUTING.validate_route_plan(self.plan, self.plan['context'], self.plan['roster'])
        require(self.plan['context'] == {key: self.base[key] for key in
                ('run_id', 'mode', 'manifest_sha256', 'generated_public_sha256', 'config_sha256', 'engine_genesis_sha256')},
                'NETWORK_PRODUCER_ROUTE_CONTEXT')
        self.roles = tuple(row['role'] for row in self.plan['participants']) + ('bridge',)
        require(3 <= len(self.roles) <= MAX_ROLES and len(set(self.roles)) == len(self.roles),
                'NETWORK_PRODUCER_ROLE_BOUND')
        require(type(self.clock) is dict and set(self.clock) == {'boot_id', 'clock_name', 'time_namespace'}
                and type(self.clock['boot_id']) is str and UUID.fullmatch(self.clock['boot_id'])
                and self.clock['clock_name'] == 'CLOCK_MONOTONIC' and integer(self.clock['time_namespace'], 1),
                'NETWORK_PRODUCER_CLOCK')
        require(type(self.namespaces) is dict and set(self.namespaces) == set(self.roles),
                'NETWORK_PRODUCER_NAMESPACE_CENSUS')
        for row in self.namespaces.values():
            require(type(row) is dict and set(row) == {'net', 'user'}
                    and all(integer(value, 1) for value in row.values()), 'NETWORK_PRODUCER_NAMESPACE')
        require(len({row['net'] for row in self.namespaces.values()}) == len(self.roles)
                and len({row['user'] for row in self.namespaces.values()}) == 1,
                'NETWORK_PRODUCER_NAMESPACE_CENSUS')
        operators = sorted(row['operator_id'] for row in self.plan['roster'])
        require(type(self.processes) is list and len(self.processes) == 2 * len(operators),
                'NETWORK_PRODUCER_PROCESS_CENSUS')
        identities, roles = set(), []
        for row in self.processes:
            require(type(row) is dict and set(row) == {'operator_id', 'kind', 'pid', 'start_ticks',
                    'boot_id', 'executable_sha256'} and row['operator_id'] in operators
                    and row['kind'] in ('node', 'engine') and integer(row['pid'], 1, 2**31 - 1)
                    and type(row['start_ticks']) is str and re.fullmatch('[1-9][0-9]{0,19}', row['start_ticks'])
                    and row['boot_id'] == self.clock['boot_id'] and type(row['executable_sha256']) is str
                    and HASH.fullmatch(row['executable_sha256']), 'NETWORK_PRODUCER_PROCESS_IDENTITY')
            require(row['pid'] not in identities, 'NETWORK_PRODUCER_DUPLICATE_PROCESS')
            identities.add(row['pid'])
            roles.append((row['operator_id'], row['kind']))
        require(roles == [(name, kind) for name in operators for kind in ('engine', 'node')],
                'NETWORK_PRODUCER_PROCESS_CENSUS')

    def _deadline(self, deadline=None):
        deadline = self.whole_deadline_ns if deadline is None else min(deadline, self.whole_deadline_ns)
        require(os.getpid() == self.owner_pid, 'NETWORK_PRODUCER_OWNER_CHANGED')
        now = self.now_ns()
        require(integer(now) and now >= self.last_ns, 'NETWORK_PRODUCER_CLOCK_REGRESSION')
        self.last_ns = now
        require(now < deadline, 'NETWORK_PRODUCER_DEADLINE')
        return now

    def _parent(self):
        require(self.fd is not None, 'NETWORK_PRODUCER_CLOSED')
        self._deadline()
        current = open_directory(self.private)
        try:
            require(directory_identity(os.fstat(current)) == self.parent_identity
                    == directory_identity(os.fstat(self.fd)), 'NETWORK_PRODUCER_PARENT_CHANGED')
        finally:
            os.close(current)

    def _read(self, name):
        require(name in (REQUEST_NAME, RESPONSE_NAME), 'NETWORK_PRODUCER_OUTPUT_NAME')
        self._parent()
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=self.fd)
        try:
            before = os.fstat(fd)
            require(stat.S_ISREG(before.st_mode) and stat.S_IMODE(before.st_mode) == 0o400
                    and before.st_uid == os.getuid() and before.st_nlink == 1
                    and 0 < before.st_size <= MAX_DOCUMENT, 'NETWORK_PRODUCER_FILE_IDENTITY')
            chunks, remaining = [], before.st_size
            while remaining:
                self._deadline()
                part = os.read(fd, min(remaining, 65536))
                require(part, 'NETWORK_PRODUCER_FILE_EOF')
                chunks.append(part)
                remaining -= len(part)
            require(not os.read(fd, 1), 'NETWORK_PRODUCER_FILE_GREW')
            require(file_identity(before) == file_identity(os.fstat(fd))
                    == file_identity(os.stat(name, dir_fd=self.fd, follow_symlinks=False)),
                    'NETWORK_PRODUCER_FILE_CHANGED')
            self._parent()
            raw = b''.join(chunks)
            return raw, file_identity(before)
        finally:
            os.close(fd)

    def _publish(self, name, value):
        require(name in (REQUEST_NAME, RESPONSE_NAME), 'NETWORK_PRODUCER_OUTPUT_NAME')
        raw = encode(value)
        self._parent()
        fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                     0o400, dir_fd=self.fd)
        try:
            view = memoryview(raw)
            while view:
                self._deadline()
                count = os.write(fd, view)
                require(count > 0, 'NETWORK_PRODUCER_FILE_WRITE')
                view = view[count:]
            os.fsync(fd)
        finally:
            os.close(fd)
        os.fsync(self.fd)
        retained, identity = self._read(name)
        require(retained == raw, 'NETWORK_PRODUCER_FILE_READBACK')
        return hashlib.sha256(raw).hexdigest(), identity

    def _request_unchanged(self):
        raw, identity = self._read(REQUEST_NAME)
        require(identity == self.request_identity and hashlib.sha256(raw).hexdigest() == self.request_sha256,
                'NETWORK_PRODUCER_REQUEST_REPLACED')

    def _owned(self, phase, deadline, interval):
        self.operation = 'ownership'
        deadline = min(deadline, self.whole_deadline_ns, self._deadline() + self.snapshot_budget_ns)
        self._deadline(deadline)
        observed = self.check_owned(phase, deadline, interval)
        self._deadline(deadline)
        if interval is not None:
            require(type(observed) is dict and observed.get('driver_terminal') is True,
                    'NETWORK_PRODUCER_DRIVER_NOT_TERMINAL')
        wanted = {**self.expected, 'driver_terminal': None if interval is None else True}
        require(encode(observed) == encode(wanted), 'NETWORK_PRODUCER_OWNERSHIP_CHANGED')

    def _collect(self, phase, target, interval):
        self._owned(phase, self.whole_deadline_ns, interval)
        for role in self.roles:
            deadline = min(self.whole_deadline_ns, self._deadline() + self.snapshot_budget_ns)
            self._owned(phase, deadline, interval)
            started = self._deadline(deadline)
            self.operation = 'collection'
            raw = self.collect(role, deadline)
            finished = self._deadline(deadline)
            row = decode(raw, MAX_SNAPSHOT)
            self.adapter.ROUTING.checked_snapshot(row, role, list(self.roles[:-1]))
            require(row['clock'] == self.clock and row['namespace'] == self.namespaces[role],
                    'NETWORK_PRODUCER_SNAPSHOT_CONTEXT')
            require(started <= row['start_ns'] <= row['end_ns'] <= finished,
                    'NETWORK_PRODUCER_SNAPSHOT_BRACKET')
            if interval is not None:
                require(row['start_ns'] >= interval[1], 'NETWORK_PRODUCER_AFTER_BOUNDARY')
            self._owned(phase, deadline, interval)
            target[role] = row
        self._owned(phase, self.whole_deadline_ns, interval)

    def _document(self, phase, complete):
        value = {'schema': 'cec-concurrent-network-accounting-' + ('request' if phase == 'before_driver' else 'response') + '-v1',
                 'status': ('READY' if phase == 'before_driver' else 'COMPLETE') if complete else 'INCOMPLETE',
                 'failure_codes': list(self.codes), 'binding': clone(self.binding),
                 'owned_process_roster': clone(self.processes)}
        if phase == 'before_driver':
            value.update(route_plan=clone(self.plan), before=clone(self.before))
        else:
            value.update(request_sha256=self.request_sha256, after=clone(self.after))
        return value

    def _failed(self, error):
        # Only this finite vocabulary enters raw evidence or public outcomes.
        # Never export a callback exception string, even if it is uppercase.
        if isinstance(error, (KeyboardInterrupt, SystemExit)) or (
                isinstance(error, ProducerFailure) and str(error) == 'NETWORK_PRODUCER_CANCELLED'):
            code = 'CONTROLLER_COLLECTION_CANCELLED'
        elif isinstance(error, ProducerFailure) and str(error) == 'NETWORK_PRODUCER_DEADLINE':
            code = 'CONTROLLER_COLLECTION_DEADLINE'
        elif isinstance(error, ProducerFailure) and str(error) == 'NETWORK_PRODUCER_DRIVER_NOT_TERMINAL':
            code = 'CONTROLLER_DRIVER_NOT_TERMINAL'
        elif self.operation == 'request_read':
            code = 'CONTROLLER_REQUEST_CHANGED'
        elif self.operation == 'ownership':
            code = 'CONTROLLER_OWNERSHIP_CHANGED'
        elif self.operation == 'publication':
            code = 'CONTROLLER_OUTPUT_FAILED'
        elif isinstance(error, ProducerFailure) or self.operation == 'projection':
            code = 'CONTROLLER_INPUT_INVALID'
        else:
            code = 'CONTROLLER_COLLECTION_FAILED' if self.operation == 'collection' else 'CONTROLLER_OUTPUT_FAILED'
        self.codes = [code]
        self.state = 'INCOMPLETE'
        name = REQUEST_NAME if self.phase == 'before_driver' else RESPONSE_NAME
        if name == RESPONSE_NAME and self.operation != 'request_read':
            try:
                self._request_unchanged()
            except BaseException:
                if 'CONTROLLER_REQUEST_CHANGED' not in self.codes:
                    self.codes.append('CONTROLLER_REQUEST_CHANGED')
        try:
            digest, identity = self._publish(name, self._document(self.phase, False))
            if name == REQUEST_NAME:
                self.request_sha256, self.request_identity = digest, identity
            else:
                self.response_sha256 = digest
        except BaseException:
            # An existing, partial, changed or inaccessible file is retained.
            # Never overwrite it, retry collection, or replace the primary error.
            if 'CONTROLLER_OUTPUT_FAILED' not in self.codes:
                self.codes.append('CONTROLLER_OUTPUT_FAILED')

    def before_driver(self):
        require(self.state == 'NEW', 'NETWORK_PRODUCER_PHASE_ORDER')
        self.phase = 'before_driver'
        try:
            self._collect(self.phase, self.before, None)
            self.operation = 'publication'
            self.request_sha256, self.request_identity = self._publish(REQUEST_NAME, self._document(self.phase, True))
            self.state = 'READY'
            return self.outcome()
        except BaseException as error:
            self._failed(error)
            raise

    def after_driver(self, driver_started_ns, driver_finished_ns):
        require(self.state == 'READY', 'NETWORK_PRODUCER_PHASE_ORDER')
        self.phase = 'after_driver'
        self.operation = 'boundary'
        try:
            now = self._deadline()
            require(integer(driver_started_ns) and integer(driver_finished_ns, driver_started_ns, now),
                    'NETWORK_PRODUCER_DRIVER_CLOCK')
            require(all(row['end_ns'] <= driver_started_ns for row in self.before.values()),
                    'NETWORK_PRODUCER_BEFORE_BOUNDARY')
            self.operation = 'request_read'
            self._request_unchanged()
            self._collect(self.phase, self.after, (driver_started_ns, driver_finished_ns))
            self.operation = 'projection'
            interval = self.adapter.ROUTING.project_interval(self.plan, self.before, self.after)
            require(interval['complete_counter_coverage'] is True, 'NETWORK_PRODUCER_INTERVAL_INVALID')
            self.operation = 'request_read'
            self._request_unchanged()
            self.operation = 'publication'
            self.response_sha256, _ = self._publish(RESPONSE_NAME, self._document(self.phase, True))
            self.state = 'COMPLETE'
            return self.outcome()
        except BaseException as error:
            self._failed(error)
            raise

    def cancel(self):
        require(self.state in ('NEW', 'READY'), 'NETWORK_PRODUCER_PHASE_ORDER')
        self.phase = 'before_driver' if self.state == 'NEW' else 'after_driver'
        self._failed(ProducerFailure('NETWORK_PRODUCER_CANCELLED'))
        return self.outcome()

    def outcome(self):
        if self.state == 'INCOMPLETE':
            return self.adapter.incomplete(self.binding, *self.codes, request_sha256=self.request_sha256,
                                           route_plan_sha256=None if self.request_sha256 is None
                                           else self.binding['route_plan_sha256'])
        return {'status': self.state, 'failure_codes': [], 'request_sha256': self.request_sha256,
                'response_sha256': self.response_sha256,
                'scope': 'Immutable raw snapshot publication only; no native workload or acceptance verdict.'}

    def close(self):
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None
