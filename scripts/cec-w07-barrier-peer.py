"""One-shot, capability-free W07 socket relay owned by the namespace parent.

The relay accepts one live Rust driver, validates its kernel credentials and
ready notice, forwards one canonical release frame, then remains alive until
its retained owner closes it. It has no authority to alter the benchmark plan.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import re
import socket
import stat
import struct
import time

CONTROL = 'cec-w07-barrier-peer-control-v1'
BARRIER = 'cec-w07-driver-barrier-v1'
READY_NOTICE = 'cec-w07-driver-ready-notice-v1'
MAX_FRAME = 65536
MAX_NOTICE = 4096
NAMESPACES = ('net', 'user', 'pid', 'time')
CAP_FIELDS = ('CapInh', 'CapPrm', 'CapEff', 'CapAmb', 'CapBnd')
DRIVER_CAP_FIELDS = ('CapInh', 'CapPrm', 'CapEff', 'CapAmb')
DRIVER_FIELDS = {'pid', 'uid', 'start_ticks', 'executable_sha256',
                 'pid_namespace_inode', 'time_namespace_inode'}


class Failure(Exception):
    """A fixed, safe W07 helper failure code."""


def _need(value, code):
    if not value:
        raise Failure(code)


def _integer(value, minimum=1, maximum=2**63 - 1):
    return type(value) is int and minimum <= value <= maximum


def _digest(raw):
    return hashlib.sha256(raw).hexdigest()


def _proc_path(pid, tail):
    return Path('/proc') / str(pid) / tail


def _small(S, path, maximum=65536):
    return S.mod('exec').small(str(path), maximum)


def _namespaces(pid):
    try:
        return {name: _proc_path(pid, 'ns/' + name).stat().st_ino for name in NAMESPACES}
    except (OSError, ValueError):
        raise Failure('W07_PEER_NAMESPACE') from None


def _capabilities(S, pid, *, require_bounding):
    raw = _small(S, _proc_path(pid, 'status'))
    try:
        fields = dict(line.split(':', 1) for line in raw.decode('ascii').splitlines() if ':' in line)
        names = CAP_FIELDS if require_bounding else DRIVER_CAP_FIELDS
        _need(all(name in fields for name in (*names, 'NoNewPrivs')), 'W07_PEER_STATUS')
        _need(all(int(fields[name].strip(), 16) == 0 for name in names), 'W07_PEER_CAPABILITIES')
        _need(int(fields['NoNewPrivs'].strip(), 10) == 1, 'W07_PEER_NO_NEW_PRIVS')
    except (UnicodeError, ValueError):
        raise Failure('W07_PEER_STATUS') from None


def _process(S, B, pid, *, require_bounding):
    _need(_integer(pid, 2, 2**31 - 1), 'W07_PEER_PID')
    try:
        process = S.process(pid)
        _need(process['pid'] == pid and _integer(process['start_ticks']), 'W07_PEER_PROCESS')
        info = _proc_path(pid, '').stat()
        _need(info.st_uid == os.getuid(), 'W07_PEER_UID')
        executable = B.sha(_proc_path(pid, 'exe'))
        namespaces = _namespaces(pid)
        _capabilities(S, pid, require_bounding=require_bounding)
        cgroup = _small(S, _proc_path(pid, 'cgroup'), 4096).decode('ascii').strip()
    except Failure:
        raise
    except (OSError, KeyError, TypeError, UnicodeError, ValueError):
        raise Failure('W07_PEER_PROCESS') from None
    expected = '0::' + S.PLAN['resources']['cgroup']
    _need(cgroup == expected, 'W07_PEER_CGROUP')
    _need(re.fullmatch('[0-9a-f]{64}', executable) is not None, 'W07_PEER_EXECUTABLE')
    after = S.process(pid)
    _need(process['state'] not in ('Z', 'X') and after['state'] not in ('Z', 'X')
          and all(after[key] == process[key] for key in ('pid', 'start_ticks', 'parent_pid')),
          'W07_PEER_PROCESS_CHANGED')
    return {'pid': pid, 'start_ticks': process['start_ticks'],
            'executable_sha256': executable, 'namespaces': namespaces,
            'pid_namespace_inode': namespaces['pid'],
            'time_namespace_inode': namespaces['time']}


def _validate_driver(S, B, driver, peer_namespaces):
    _need(type(driver) is dict and set(driver) == DRIVER_FIELDS
          and _integer(driver['pid'], 2, 2**31 - 1)
          and _integer(driver['uid'], 0, 2**31 - 1)
          and _integer(driver['start_ticks'])
          and type(driver['executable_sha256']) is str
          and re.fullmatch('[0-9a-f]{64}', driver['executable_sha256']) is not None
          and _integer(driver['pid_namespace_inode'])
          and _integer(driver['time_namespace_inode']), 'W07_DRIVER_IDENTITY_FIELDS')
    _need(driver['uid'] == os.geteuid(), 'W07_DRIVER_UID')
    actual = _process(S, B, driver['pid'], require_bounding=False)
    _need(actual['start_ticks'] == driver['start_ticks'], 'W07_DRIVER_START_TICKS')
    _need(actual['executable_sha256'] == driver['executable_sha256'], 'W07_DRIVER_EXECUTABLE')
    _need(actual['pid'] == driver['pid'], 'W07_DRIVER_PID')
    _need(actual['pid_namespace_inode'] == driver['pid_namespace_inode'] == peer_namespaces['pid']
          and actual['time_namespace_inode'] == driver['time_namespace_inode'] == peer_namespaces['time'],
          'W07_DRIVER_NAMESPACE')
    return actual


def _argv_bytes(argv):
    _need(type(argv) is list and argv and all(type(item) is str and '\x00' not in item for item in argv),
          'W07_PEER_ARGV')
    return b'\0'.join(item.encode() for item in argv) + b'\0'


def _remaining(S, deadline_ns=None, *, cleanup=False):
    caps = [S.PLAN['stop_deadline_ns'] if cleanup else S.PLAN['work_deadline_ns']]
    if deadline_ns is not None:
        caps.append(deadline_ns)
    call_deadline = getattr(S, 'CALL_DEADLINE_NS', None)
    if not cleanup and call_deadline is not None:
        caps.append(call_deadline)
    left = (min(caps) - S.now_ns()) / 1e9
    _need(left > 0, 'W07_PEER_DEADLINE')
    return S.remaining(left, cleanup=cleanup)


def _receive(line, S, deadline_ns=None, *, cleanup=False):
    return line.receive(_remaining(S, deadline_ns, cleanup=cleanup))


def _exact(value, fields, code):
    _need(type(value) is dict and set(value) == set(fields), code)


def _close_once(item):
    """Detach both pipe objects before close so cleanup cannot retry a reused fd."""
    if item is None:
        return None
    child = item['child']
    line, item['line'] = item.get('line'), None
    if line is not None:
        line.reader = line.writer = None
    streams = []
    for name in ('stdin', 'stdout'):
        stream = getattr(child, name, None)
        setattr(child, name, None)
        if stream is not None and all(stream is not old for old in streams):
            streams.append(stream)
    primary = None
    for stream in streams:
        try:
            if not stream.closed:
                stream.close()
        except BaseException as error:
            if primary is None:
                primary = error
            elif primary is not error:
                primary.cec_secondary_errors = (*getattr(primary, 'cec_secondary_errors', ()), error)[:8]
    return primary


class Peer:
    """Retained unprivileged relay; every operation binds to one live driver."""
    def __init__(self, S, B, run, deadline_ns):
        self.S, self.B, self.run, self.deadline_ns = S, B, run, deadline_ns
        self.item = None
        self.line = None
        self.closed = False
        self.connected = False
        self.released = False
        self.driver = None
        self.ready_sha = None
        self.identity = None
        self.binding = None
        _need(_integer(deadline_ns), 'W07_PEER_DEADLINE')
        image = S.PLAN['input']['tool_images']['python']
        argv = S.inner_args('--w07-barrier-peer')
        image_fd = None
        try:
            image_fd, verified = S.mod('exec').verified_executable(
                Path(image['path']), image['sha256'], time.monotonic() + _remaining(S, deadline_ns))
            if 'bytes' in image:
                _need(os.fstat(image_fd).st_size == image['bytes'], 'W07_PEER_IMAGE_SIZE')
            self.item = S.retain('w07-barrier-peer', argv, pass_fds=(image_fd,), image_fd=image_fd,
                interactive=True, drop_caps=True, drop_bounding_caps=True)
            self.item['record']['held_exec_image'] = verified
            self.line = self.item['line']
            self.argv = list(argv)
            self.python_sha256 = image['sha256']
            self.namespaces = _namespaces(os.getpid())
            self.identity = self._identity()
            ready = _receive(self.line, S, min(deadline_ns, S.now_ns() + 10 * 10**9))
            self._ready_message(ready)
            self.check()
            source_sha = S.CONTRACT.extra_sources.get('cec-w07-barrier-peer.py')
            _need(re.fullmatch('[0-9a-f]{64}', source_sha or '') is not None, 'W07_PEER_SOURCE_PIN')
            parent_actual = {**S.process(os.getpid()),
                             'executable_sha256': B.sha(Path('/proc/self/exe'))}
            parent_raw = S.mod('exec').small('/proc/self/cmdline')
            _need(parent_raw.endswith(b'\0'), 'W07_COORDINATOR_ARGV')
            self.binding = {'schema': 'cec-w07-peer-binding-v1',
                'coordinator': {key: parent_actual[key] for key in
                    ('pid', 'start_ticks', 'executable_sha256')},
                'coordinator_argv_sha256': _digest(parent_raw),
                'helper': dict(self.identity), 'helper_argv_sha256': _digest(_argv_bytes(argv)),
                'source_sha256': source_sha}
            S.save('w07-peer-binding.json', self.binding)
        finally:
            if image_fd is not None:
                os.close(image_fd)

    def _identity(self):
        actual = _process(self.S, self.B, self.item['child'].pid, require_bounding=True)
        _need(actual['executable_sha256'] == self.python_sha256, 'W07_PEER_EXECUTABLE')
        _need(all(actual['namespaces'][name] == self.namespaces[name] for name in NAMESPACES), 'W07_PEER_NAMESPACE')
        return {'pid': actual['pid'], 'start_ticks': actual['start_ticks'],
                'executable_sha256': actual['executable_sha256'],
                'pid_namespace_inode': actual['pid_namespace_inode'],
                'time_namespace_inode': actual['time_namespace_inode']}

    def _ready_message(self, value):
        _exact(value, {'schema', 'status', 'identity'}, 'W07_PEER_READY_FRAME')
        _need(value['schema'] == CONTROL and value['status'] == 'READY'
              and value['identity'] == self.identity, 'W07_PEER_READY_IDENTITY')

    def check(self):
        _need(not self.closed and self.item is not None and self.line is not None,
              'W07_PEER_NOT_RETAINED')
        _need(any(row is self.item for row in self.S.OWNED), 'W07_PEER_OWNERSHIP')
        actual = self.S.owned_identity(self.item, True)
        _need(actual['start_ticks'] == self.identity['start_ticks'], 'W07_PEER_START_TICKS')
        _need(_process(self.S, self.B, self.identity['pid'], require_bounding=True)
              ['executable_sha256'] == self.identity['executable_sha256'], 'W07_PEER_EXECUTABLE')
        raw = _small(self.S, _proc_path(self.identity['pid'], 'cmdline'), MAX_FRAME)
        _need(raw == _argv_bytes(self.argv), 'W07_PEER_ARGV')
        _need(_namespaces(self.identity['pid']) == self.namespaces, 'W07_PEER_NAMESPACE')
        _need(self.item['child'].returncode is None and not self.S.exit_observed(self.item),
              'W07_PEER_EXITED')
        _need(self.B.sha(Path(__file__)) ==
              self.S.CONTRACT.extra_sources['cec-w07-barrier-peer.py'], 'W07_PEER_SOURCE_PIN')
        return dict(self.identity)

    def connect(self, driver, ready_sha, remaining_seconds):
        self.check()
        _need(not self.connected and not self.released, 'W07_PEER_CONNECT_ONCE')
        _need(type(remaining_seconds) in (int, float) and 0 < remaining_seconds <= 120,
              'W07_PEER_CONNECT_DEADLINE')
        _need(type(ready_sha) is str and re.fullmatch('[0-9a-f]{64}', ready_sha) is not None,
              'W07_READY_SHA')
        _validate_driver(self.S, self.B, driver, self.namespaces)
        deadline = min(self.deadline_ns, self.S.now_ns() + int(remaining_seconds * 10**9))
        request = {'schema': CONTROL, 'op': 'connect', 'driver': driver,
                   'ready_sha256': ready_sha, 'deadline_ns': deadline}
        self.line.send(request)
        response = _receive(self.line, self.S, deadline)
        _exact(response, {'schema', 'status', 'peer'}, 'W07_PEER_CONNECT_FRAME')
        _need(response['schema'] == CONTROL and response['status'] == 'CONNECTED'
              and type(response['peer']) is list and len(response['peer']) == 3,
              'W07_PEER_CONNECT_FRAME')
        peer = tuple(response['peer'])
        _need(all(type(value) is int for value in peer)
              and peer == (driver['pid'], os.geteuid(), os.getegid()), 'W07_PEER_CREDENTIALS')
        self.check()
        self.driver, self.ready_sha, self.connected = dict(driver), ready_sha, True
        return peer

    def release(self, command, remaining_seconds):
        self.check()
        _need(self.connected and not self.released, 'W07_PEER_RELEASE_ORDER')
        _need(type(remaining_seconds) in (int, float) and 0 < remaining_seconds <= 120,
              'W07_PEER_RELEASE_DEADLINE')
        _exact(command, {'schema', 'command', 'ready_sha256', 'start_monotonic_ns'},
               'W07_PEER_RELEASE_FRAME')
        _need(command['schema'] == BARRIER and command['command'] == 'release'
              and command['ready_sha256'] == self.ready_sha
              and _integer(command['start_monotonic_ns'], 1, 2**64 - 1), 'W07_PEER_RELEASE_FRAME')
        self.check()
        deadline = min(self.deadline_ns, self.S.now_ns() + int(remaining_seconds * 10**9))
        self.line.send({'schema': CONTROL, 'op': 'release', 'command': command,
                        'deadline_ns': deadline})
        response = _receive(self.line, self.S, deadline)
        _exact(response, {'schema', 'status', 'sent_monotonic_ns', 'finished_monotonic_ns'},
               'W07_PEER_RELEASE_RESULT')
        sent, finished = response['sent_monotonic_ns'], response['finished_monotonic_ns']
        _need(response['schema'] == CONTROL and response['status'] == 'RELEASED'
              and _integer(sent) and _integer(finished) and sent <= finished <= self.S.now_ns(),
              'W07_PEER_RELEASE_RESULT')
        self.released = True
        return {'sent_monotonic_ns': sent, 'finished_monotonic_ns': finished}

    def close(self):
        if self.closed:
            return
        self.closed = True
        item, line = self.item, self.line
        self.item = self.line = None
        primary = None
        if item is None:
            return
        try:
            if item['child'].returncode is None and not item['record']['reaped'] and line is not None:
                try:
                    line.send({'schema': CONTROL, 'op': 'close', 'ready_sha256': self.ready_sha})
                    reply = _receive(line, self.S, self.S.now_ns() + 3 * 10**9, cleanup=True)
                    _exact(reply, {'schema', 'status'}, 'W07_PEER_CLOSE_FRAME')
                    _need(reply['schema'] == CONTROL and reply['status'] == 'CLOSED', 'W07_PEER_CLOSE_FRAME')
                except BaseException as error:
                    primary = error
            try:
                if not item['record']['reaped']:
                    self.S.reap(item, time.monotonic() + self.S.remaining(3, True))
                _need(item['record']['reaped'] is True
                      and type(item['record'].get('exit_code')) is int
                      and type(item['child'].returncode) is int
                      and item['record'].get('exit_code') == item['child'].returncode == 0,
                      'W07_PEER_EXIT')
                _need(os.fstat(item['stderr'].fileno()).st_size == 0, 'W07_PEER_STDERR')
            except BaseException as error:
                if primary is None:
                    primary = error
                elif primary is not error:
                    primary.cec_secondary_errors = (*getattr(primary, 'cec_secondary_errors', ()), error)[:8]
        finally:
            close_error = _close_once(item)
            if primary is None:
                primary = close_error
            elif close_error is not None and close_error is not primary:
                primary.cec_secondary_errors = (*getattr(primary, 'cec_secondary_errors', ()), close_error)[:8]
        if primary is not None:
            raise primary


def _recv_notice(stream, S, ready_sha, deadline_ns):
    raw = bytearray()
    while b'\n' not in raw:
        stream.settimeout(_remaining(S, deadline_ns))
        block = stream.recv(MAX_NOTICE + 1 - len(raw))
        _need(block, 'W07_READY_NOTICE_EOF')
        raw.extend(block)
        _need(len(raw) <= MAX_NOTICE, 'W07_READY_NOTICE_BOUND')
    _need(raw.endswith(b'\n') and raw.count(b'\n') == 1
          and S.parsed(bytes(raw), MAX_NOTICE) == {
              'schema': READY_NOTICE, 'ready_sha256': ready_sha}, 'W07_READY_NOTICE')


def _close_request(request, ready_sha):
    if request.get('op') != 'close':
        return False
    _exact(request, {'schema', 'op', 'ready_sha256'}, 'W07_PEER_CLOSE_ORDER')
    _need(request['schema'] == CONTROL and request['ready_sha256'] == ready_sha,
          'W07_PEER_CLOSE_ORDER')
    return True


def _command_deadline(S, request):
    deadline = request.get('deadline_ns')
    _need(_integer(deadline) and S.now_ns() < deadline <= S.PLAN['work_deadline_ns'],
          'W07_PEER_COMMAND_DEADLINE')
    return deadline


def serve(S, B):
    """Connect once to the Rust-owned socket using inherited private control pipes."""
    line = S.Line(0, 1)
    connection = None
    primary = None
    try:
        run = Path(S.PLAN['input']['run'])
        _need(run.is_absolute() and run.resolve(strict=True) == run, 'W07_SOCKET_PATH')
        path = run / 'w07.sock'
        helper = _process(S, B, os.getpid(), require_bounding=True)
        image = S.PLAN['input']['tool_images']['python']
        _need(helper['executable_sha256'] == image['sha256'], 'W07_PEER_EXECUTABLE')
        argv = S.inner_args('--w07-barrier-peer')
        _need(_small(S, '/proc/self/cmdline', MAX_FRAME) == _argv_bytes(argv), 'W07_PEER_ARGV')
        _need(B.sha(Path(__file__)) == S.CONTRACT.extra_sources['cec-w07-barrier-peer.py'],
              'W07_PEER_SOURCE_PIN')
        identity = {key: helper[key] for key in ('pid', 'start_ticks', 'executable_sha256',
                    'pid_namespace_inode', 'time_namespace_inode')}
        line.send({'schema': CONTROL, 'status': 'READY', 'identity': identity})

        # Preparation/warmup and post-release drain may take minutes. Only their
        # existing absolute run bounds limit idle waits; exchanges have deadlines.
        connect = _receive(line, S, cleanup=True)
        if _close_request(connect, None):
            line.send({'schema': CONTROL, 'status': 'CLOSED'})
            return 0
        _exact(connect, {'schema', 'op', 'driver', 'ready_sha256', 'deadline_ns'},
               'W07_PEER_CONNECT_ORDER')
        _need(connect['schema'] == CONTROL and connect['op'] == 'connect'
              and type(connect['ready_sha256']) is str
              and re.fullmatch('[0-9a-f]{64}', connect['ready_sha256']) is not None,
              'W07_PEER_CONNECT_ORDER')
        driver, ready_sha = connect['driver'], connect['ready_sha256']
        deadline = _command_deadline(S, connect)
        _validate_driver(S, B, driver, helper['namespaces'])
        info = path.lstat()
        _need(stat.S_ISSOCK(info.st_mode) and info.st_uid == os.geteuid()
              and stat.S_IMODE(info.st_mode) == 0o600, 'W07_SOCKET_CONTEXT')
        connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        connection.settimeout(_remaining(S, deadline))
        connection.connect(str(path))
        credentials = struct.unpack('3i', connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
        _need(credentials == (driver['pid'], os.geteuid(), os.getegid()), 'W07_SOCKET_PEER')
        _validate_driver(S, B, driver, helper['namespaces'])
        _recv_notice(connection, S, ready_sha, deadline)
        line.send({'schema': CONTROL, 'status': 'CONNECTED', 'peer': list(credentials)})

        release = _receive(line, S, cleanup=True)
        if _close_request(release, ready_sha):
            line.send({'schema': CONTROL, 'status': 'CLOSED'})
            return 0
        _exact(release, {'schema', 'op', 'command', 'deadline_ns'}, 'W07_PEER_RELEASE_ORDER')
        command = release['command']
        _need(release['schema'] == CONTROL and release['op'] == 'release', 'W07_PEER_RELEASE_ORDER')
        deadline = _command_deadline(S, release)
        _exact(command, {'schema', 'command', 'ready_sha256', 'start_monotonic_ns'}, 'W07_PEER_RELEASE_FRAME')
        _need(command['schema'] == BARRIER and command['command'] == 'release'
              and command['ready_sha256'] == ready_sha
              and _integer(command['start_monotonic_ns'], 1, 2**64 - 1), 'W07_PEER_RELEASE_FRAME')
        _validate_driver(S, B, driver, helper['namespaces'])
        connection.settimeout(_remaining(S, deadline))
        raw = S.encoded(command, MAX_NOTICE)
        sent = S.now_ns()
        connection.sendall(raw)
        connection.shutdown(socket.SHUT_WR)
        finished = S.now_ns()
        line.send({'schema': CONTROL, 'status': 'RELEASED',
                   'sent_monotonic_ns': sent, 'finished_monotonic_ns': finished})

        close = _receive(line, S, cleanup=True)
        _need(_close_request(close, ready_sha), 'W07_PEER_CLOSE_ORDER')
        line.send({'schema': CONTROL, 'status': 'CLOSED'})
        return 0
    except BaseException as error:
        primary = error
        raise
    finally:
        # Rust owns the pathname. The helper owns one socket and closes it once.
        owned, connection = connection, None
        line.reader = line.writer = None
        if owned is not None:
            try:
                owned.close()
            except BaseException as error:
                if primary is None:
                    raise
                primary.cec_secondary_errors = (*getattr(primary, 'cec_secondary_errors', ()), error)[:8]
