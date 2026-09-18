#!/usr/bin/env python3
"""Finite public forwarding calibration; no CEC keys or native application.

One fresh current-UID user namespace, one bridge-only network namespace and
two participant namespaces. Existing topology/routing/exec/forwarder sources
are pinned and unchanged. The outer RAM-only launcher owns the service and
external process/cgroup closeout. No host socket, link, route or firewall edit.
"""
from __future__ import annotations

import ctypes
import errno
import hashlib
import json
import os
from pathlib import Path
import select
import signal
import socket
import stat
import subprocess
import sys
import time
import types
import uuid

REPO = Path('/media/echo/WD4TB1/privacy_coin/cec')
SELF = Path(__file__).resolve()
PINS = {
    'cec-net-topology.py': '1b4cf72e020f7201b8d086f065336539df1fb3ea1c938f4d69af2022f07b92fb',
    'cec-net-routing.py': '4c430aed5a380acdcdc482ae1a8064b437bafe5eff816813bf9fc40a549418d1',
    'cec-net-exec.py': '8d6c92bbb549c59b3739045389a19418f52b3b03f3d4bd1c320b96d347f4a567',
    'cec-net-forwarder.py': '71260d5f5645c6fe4533926f85246f960e09defaad222813352ee81d597ebc9e',
}
ROLES = ('v000', 'client')
FLOWS = ((4096, 2048), (8192, 4096), (65536, 32768),
         (1024, 1536), (2048, 1024), (4096, 8192))
GROUPS = ((0, 1, 2), (3,), (4, 5))
API_PORT = 24003
MAX_FILE, MAX_MESSAGE, MAX_RESULT = 16 * 1024**2, 65536, 2 * 1024**2
OWNED, MODULES = [], {}
DIRECTORY = PLAN = None
STOP = False
sys.dont_write_bytecode = True


class Failure(Exception):
    pass


def need(value, code):
    if not value:
        raise Failure(code)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def identity(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_nlink,
            info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def read(path, maximum=MAX_FILE, private=False):
    need(path.is_absolute() and path.resolve(strict=True) == path, 'CANONICAL_FILE')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        first = os.fstat(fd)
        need(stat.S_ISREG(first.st_mode) and 0 <= first.st_size <= maximum, 'FILE_BOUND')
        if private:
            need(first.st_uid == os.getuid() and first.st_mode & 0o077 == 0 and first.st_nlink == 1,
                 'PRIVATE_FILE')
        raw = bytearray()
        while len(raw) <= first.st_size:
            block = os.read(fd, min(65536, first.st_size + 1 - len(raw)))
            if not block:
                break
            raw.extend(block)
            need(len(raw) <= first.st_size, 'FILE_GREW')
        need(len(raw) == first.st_size and identity(first) == identity(os.fstat(fd)) == identity(path.lstat()),
             'FILE_CHANGED')
        return bytes(raw)
    finally:
        os.close(fd)


def encoded(value):
    raw = (json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False) + '\n').encode()
    need(len(raw) <= MAX_RESULT, 'RESULT_BOUND')
    return raw


def new_file(path, raw, mode=0o400):
    need(len(raw) <= MAX_FILE, 'NEW_FILE_BOUND')
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, mode)
    try:
        remaining = memoryview(raw)
        while remaining:
            written = os.write(fd, remaining)
            need(written > 0, 'FILE_WRITE')
            remaining = remaining[written:]
        os.fsync(fd)
    finally:
        os.close(fd)


def save(name, value):
    new_file(DIRECTORY / name, encoded(value), 0o600)


def load_modules(base):
    for filename, expected in PINS.items():
        path = base / filename
        raw = read(path, 256 * 1024)
        need(digest(raw) == expected, 'REVIEWED_SOURCE_CHANGED')
        module = types.ModuleType('forwarding_calibration_' + filename.replace('-', '_').replace('.', '_'))
        module.__file__ = str(path)
        sys.modules[module.__name__] = module
        exec(compile(raw, str(path), 'exec'), module.__dict__)
        MODULES[filename] = module


def mod(name):
    return MODULES['cec-net-' + name + '.py']


def remaining(cap=2, cleanup=False):
    need(cleanup or not STOP, 'OPERATOR_STOPPED')
    end = PLAN['deadline_ns'] if cleanup else PLAN['work_deadline_ns']
    value = min(cap, (end - time.monotonic_ns()) / 1e9)
    need(value > 0, 'CALIBRATION_DEADLINE')
    return value


def namespaces():
    return {name: Path('/proc/self/ns/' + name).stat().st_ino for name in ('net', 'user')}


def clock():
    return {'boot_id': Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
            'clock_name': 'CLOCK_MONOTONIC', 'time_namespace': Path('/proc/self/ns/time').stat().st_ino}


def process(pid):
    return mod('exec').process_identity(pid)


def present(row):
    try:
        return process(row['pid'])['start_ticks'] == row['start_ticks']
    except FileNotFoundError:
        return False


class Line:
    """Bounded nonblocking control on already-owned pipes, not network data."""
    def __init__(self, reader, writer):
        self.reader, self.writer, self.raw = reader, writer, bytearray()
        for fd in (reader, writer):
            if fd is not None:
                os.set_blocking(fd, False)

    def send(self, value):
        raw = encoded(value)
        need(len(raw) <= MAX_MESSAGE and self.writer is not None, 'CONTROL_WRITE_BOUND')
        until = time.monotonic() + remaining()
        while raw:
            need(time.monotonic() < until, 'CONTROL_WRITE_DEADLINE')
            need(select.select([], [self.writer], [], max(0, until - time.monotonic()))[1], 'CONTROL_WRITE_DEADLINE')
            try:
                sent = os.write(self.writer, raw)
            except BlockingIOError:
                continue
            need(sent > 0, 'CONTROL_WRITE')
            raw = raw[sent:]
        need(time.monotonic() < until, 'CONTROL_WRITE_DEADLINE')

    def receive(self, cap=2):
        until = time.monotonic() + remaining(cap)
        while b'\n' not in self.raw:
            need(time.monotonic() < until, 'CONTROL_READ_DEADLINE')
            need(select.select([self.reader], [], [], max(0, until - time.monotonic()))[0], 'CONTROL_READ_DEADLINE')
            try:
                raw = os.read(self.reader, min(8192, MAX_MESSAGE + 1 - len(self.raw)))
            except BlockingIOError:
                continue
            need(raw, 'CONTROL_EOF')
            self.raw.extend(raw)
            need(len(self.raw) <= MAX_MESSAGE, 'CONTROL_READ_BOUND')
        raw, _, trailing = self.raw.partition(b'\n')
        self.raw = bytearray(trailing)
        value = mod('topology').parsed(raw)
        need(type(value) is dict and value.get('status') != 'FAIL', 'CHILD_REJECTED')
        need(time.monotonic() < until, 'CONTROL_READ_DEADLINE')
        return value


def retain(label, argv, pass_fds=()):
    remaining()
    need(len(OWNED) < 64 and len(os.listdir('/proc/self/task')) == 1, 'PROCESS_CENSUS_BOUND')
    error = (DIRECTORY / f'{os.getpid()}-{len(OWNED)}-{label}.stderr').open('xb')
    env = {'PATH': '/usr/bin:/bin', 'LANG': 'C', 'PYTHONDONTWRITEBYTECODE': '1',
           'CEC_LAB_REPOSITORY': str(DIRECTORY / 'frozen')}
    try:
        child = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=error,
                                 pass_fds=pass_fds, env=env,
                                 preexec_fn=mod('topology').parent_death(os.getpid()))
    except BaseException:
        error.close()
        raise
    row = {'child': child, 'pidfd': None, 'error': error, 'line': None,
           'record': {'pid': child.pid, 'label': label, 'argv': list(argv)}}
    OWNED.append(row)  # Retain before the first fallible identity/FD/persistence read.
    row['pidfd'] = os.pidfd_open(child.pid)
    row['record'].update(process(child.pid))
    row['record']['clock'] = clock()
    save(f'process-{os.getpid()}-{child.pid}.json', row['record'])
    row['line'] = Line(child.stdout.fileno(), child.stdin.fileno())
    return row


def owned_live(item):
    actual = process(item['child'].pid)
    need(actual['parent_pid'] == os.getpid() and actual['start_ticks'] == item['record']['start_ticks']
         and actual['state'] not in ('Z', 'X'), 'OWNED_CHILD_IDENTITY')
    need(mod('exec').small(f"/proc/{actual['pid']}/cgroup").strip() == ('0::' + PLAN['resources']['cgroup']).encode(),
         'OWNED_CHILD_CGROUP')
    return actual


def wait(item, cap=2):
    until = time.monotonic() + remaining(cap)
    code = item['child'].wait(timeout=max(0.001, until - time.monotonic()))
    need(time.monotonic() < until and code == 0, 'OWNED_CHILD_EXIT')
    need(os.fstat(item['error'].fileno()).st_size == 0, 'OWNED_CHILD_DIAGNOSTIC')
    return code


def close_all():
    rows = []
    with mod('topology').CleanupSignals() as deferred:
        for item in reversed(OWNED):
            child, fd = item['child'], item['pidfd']
            row = dict(item['record'])
            try:
                if fd is None:
                    # This direct child has not been reaped or adopted elsewhere.
                    if child.poll() is None:
                        child.kill()
                    child.wait(timeout=1)
                else:
                    mod('topology').stop_child(child, fd)
                row.update(exit_code=child.returncode, reaped=True,
                           identity_absent=not Path(f'/proc/{child.pid}').exists())
            except BaseException:
                row.update(reaped=False, cleanup_error='OWNED_CHILD_CLEANUP')
            finally:
                for pipe in (child.stdin, child.stdout):
                    if pipe is not None:
                        pipe.close()
                item['error'].close()
                if fd is not None:
                    os.close(fd)
                    item['pidfd'] = None
            rows.append(row)
        if deferred.pending:
            rows.append({'reaped': False, 'cleanup_error': 'CLEANUP_SIGNAL'})
    return rows


def inner_args(mode, *values):
    return [str(DIRECTORY / 'bin/python'), '-I', '-B',
            str(DIRECTORY / 'frozen/scripts' / SELF.name), mode, str(DIRECTORY),
            PLAN['plan_sha256'], *map(str, values)]


def isolated():
    current = namespaces()
    need(current['net'] != PLAN['parent_namespaces']['net']
         and current['user'] != PLAN['parent_namespaces']['user'], 'ISOLATED_NAMESPACES_REQUIRED')
    uid, gid = PLAN['uid'], PLAN['gid']
    need(os.getuid() == uid and os.getgid() == gid
         and mod('exec').small('/proc/self/uid_map').split() == [str(uid).encode()] * 2 + [b'1']
         and mod('exec').small('/proc/self/gid_map').split() == [str(gid).encode()] * 2 + [b'1'], 'CURRENT_ID_MAPPING')
    need(mod('forwarder').namespace_identity() == current, 'NAMESPACE_OWNER')
    need(clock() == PLAN['clock'], 'CLOCK_CHANGED')
    return current


def tool(arguments):
    """Only fixed public ip/ethtool commands in a verified non-host namespace."""
    isolated()
    need(arguments[0] in ('ip', 'ethtool'), 'TOOL_ALLOWLIST')
    item = retain('tool', inner_args('--tool', *arguments))
    until = time.monotonic() + remaining(2)
    raw = bytearray()
    while True:
        need(time.monotonic() < until, 'TOOL_DEADLINE')
        need(select.select([item['child'].stdout], [], [], max(0, until - time.monotonic()))[0], 'TOOL_DEADLINE')
        block = os.read(item['child'].stdout.fileno(), min(8192, MAX_MESSAGE + 1 - len(raw)))
        if not block:
            break
        raw.extend(block)
        need(len(raw) <= MAX_MESSAGE, 'TOOL_OUTPUT_BOUND')
    need(time.monotonic() < until, 'TOOL_DEADLINE')
    wait(item, max(0.001, until - time.monotonic()))
    need(time.monotonic() < until, 'TOOL_DEADLINE')
    remaining()
    item['record']['stdout_sha256'] = digest(raw)
    return bytes(raw)


def ip(*arguments):
    return tool(['ip', *arguments])


def snapshot(role, expected_namespace):
    begin = time.monotonic_ns()
    need(isolated() == expected_namespace, 'SNAPSHOT_NAMESPACE')
    links = mod('topology').link_projection(mod('topology').parsed(ip('-j', '-d', '-s', 'link', 'show')))
    if role == 'bridge':
        need(set(links) == {'lo', 'br0', 'b0', 'b1'} and links['br0']['identity']['kind'] == 'bridge', 'BRIDGE_LINK_CENSUS')
        need(all(links[f'b{i}']['identity']['kind'] == 'veth' and links[f'b{i}']['identity']['master'] == 'br0'
                 for i in range(2)), 'BRIDGE_PORT_CENSUS')
        addresses = mod('topology').parsed(ip('-j', 'address', 'show'))
        need(all(not row['addr_info'] if row['ifname'] != 'lo'
                 else {value['local'] for value in row['addr_info']} <= {'127.0.0.1', '::1'} for row in addresses),
             'BRIDGE_ADDRESS_CENSUS')
        need(mod('topology').parsed(ip('-j', '-4', 'route', 'show')) == []
             and mod('topology').parsed(ip('-j', '-6', 'route', 'show')) == [], 'BRIDGE_HAS_NO_ROUTE')
    else:
        address = next(row['address'] for row in PLAN['routes']['participants'] if row['role'] == role)
        mod('forwarder').inspect_topology({'namespace': expected_namespace,
            'links': {key: value['identity'] for key, value in links.items()}}, address,
            time.monotonic() + remaining(2))
    value = {'namespace': expected_namespace, 'clock': clock(), 'start_ns': begin,
             'end_ns': time.monotonic_ns(), 'links': links}
    mod('routing').checked_snapshot(value, role, list(ROLES))
    remaining()
    return value


def holder(role):
    libc = ctypes.CDLL(None, use_errno=True)
    need(libc.unshare(mod('exec').CLONE_NEWNET) == 0, 'PARTICIPANT_UNSHARE')
    context = isolated()
    need(socket.if_nameindex() == [(1, 'lo')], 'FRESH_PARTICIPANT')
    channel = Line(0, 1)
    channel.send({'status': 'READY', 'process': process(os.getpid()), 'namespace': context})
    index = ROLES.index(role)
    configured = False
    result = {'schema': 'cec-public-forwarding-holder-v1', 'status': 'FAIL', 'role': role}
    try:
        for _ in range(10):
            request = channel.receive(30)
            need(set(request) == {'op'}, 'HOLDER_CONTROL_FIELDS')
            if request['op'] == 'configure':
                need(not configured, 'CONFIGURE_ONCE')
                ip('link', 'set', f'p{index}', 'name', 'eth0')
                ip('link', 'set', 'eth0', 'addrgenmode', 'none')
                ip('link', 'set', 'eth0', 'address', f'02:ce:00:00:03:{index + 1:02x}', 'mtu', '1500')
                ip('link', 'set', 'eth0', 'alias', 'cec-forwarding-' + role)
                ip('address', 'add', f'172.28.99.{index + 2}/24', 'dev', 'eth0')
                ip('link', 'set', 'lo', 'up')
                ip('link', 'set', 'eth0', 'up')
                configured = True
                channel.send({'status': 'CONFIGURED'})
            elif request['op'] == 'snapshot':
                need(configured, 'CONFIGURATION_REQUIRED')
                channel.send({'status': 'SNAPSHOT', 'snapshot': snapshot(role, context)})
            elif request['op'] == 'offloads':
                need(configured, 'CONFIGURATION_REQUIRED')
                channel.send({'status': 'OFFLOADS', 'offloads': mod('topology').parse_offloads(tool(['ethtool', '-k', 'eth0']).decode('ascii'))})
            elif request['op'] == 'stop':
                result['status'] = 'PASS'
                channel.send({'status': 'STOPPED'})
                return
            else:
                raise Failure('HOLDER_OPERATION')
        raise Failure('HOLDER_REQUEST_BOUND')
    except BaseException as error:
        result['cause'] = failure_code(error)
        raise
    finally:
        result['cleanup'] = close_all()
        if not all(row.get('reaped') and row.get('identity_absent') for row in result['cleanup']):
            result['status'] = 'FAIL'
        save('holder-' + role + '-result.json', result)
        if 'cause' not in result:
            need(result['status'] == 'PASS', 'HOLDER_CLOSEOUT')


def public_bytes(index, response=False):
    return bytes([97 + index if response else 65 + index]) * FLOWS[index][1 if response else 0]


def public_socket():
    stream = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    stream.setblocking(False)
    stream.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    stream.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4096)
    stream.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
    return stream


def server_app():
    channel = Line(0, 1)
    listener = public_socket()
    live, seen, complete, owned = {}, set(), [], [listener]
    peak, accepted = 0, 0
    try:
        listener.bind(('127.0.0.1', API_PORT))
        listener.listen(4)
        channel.send({'status': 'PUBLIC_SERVER_READY'})
        while True:
            timeout = remaining(0.02)
            now = time.monotonic()
            readers = [channel.reader, listener, *(stream for stream, state in live.items()
                        if not state['eof'] and now >= state['resume'])]
            writers = [stream for stream, state in live.items() if state['index'] is not None
                       and (state['index'] in (0, 1) or state['eof'])
                       and state['sent'] < FLOWS[state['index']][1]]
            readable, writable, _ = select.select(readers, writers, [], timeout)
            remaining()
            if channel.reader in readable:
                need(channel.receive() == {'op': 'stop'}, 'SERVER_STOP_REQUEST')
                need(not live and sorted(complete) == list(range(len(FLOWS))), 'SERVER_FLOW_CENSUS')
                listener.close()
                need(all(stream.fileno() == -1 for stream in owned), 'SERVER_SOCKET_CLOSEOUT')
                channel.send({'status': 'PUBLIC_SERVER_COMPLETE', 'completed': sorted(complete),
                              'accepted': accepted, 'peak_connections': peak, 'owned_sockets_closed': True})
                return
            if listener in readable:
                for _ in range(4):
                    try:
                        stream, address = listener.accept()
                    except BlockingIOError:
                        break
                    owned.append(stream)
                    accepted += 1
                    need(address[0] == '127.0.0.1' and accepted <= len(FLOWS) and len(live) < 3,
                         'PUBLIC_SERVER_ACCEPT_BOUND')
                    stream.setblocking(False)
                    stream.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                    live[stream] = {'index': None, 'received': bytearray(), 'sent': 0, 'eof': False,
                                    'shut': False, 'resume': 0}
                    peak = max(peak, len(live))
            for stream in tuple(live):
                state = live[stream]
                if stream in readable:
                    try:
                        raw = stream.recv(4096)
                    except BlockingIOError:
                        raw = None
                    if raw == b'':
                        state['eof'] = True
                        need(state['index'] is not None and state['received'] == public_bytes(state['index']),
                             'PUBLIC_REQUEST_BYTES')
                    elif raw:
                        if state['index'] is None:
                            index, raw = raw[0], raw[1:]
                            need(index < len(FLOWS) and index not in seen, 'PUBLIC_FLOW_ID')
                            seen.add(index)
                            state['index'] = index
                            if index == 2:
                                state['resume'] = time.monotonic() + 0.08
                        state['received'].extend(raw)
                        need(len(state['received']) <= FLOWS[state['index']][0], 'PUBLIC_REQUEST_BOUND')
                if stream in writable:
                    response = public_bytes(state['index'], True)
                    try:
                        sent = stream.send(response[state['sent']:state['sent'] + 4096])
                    except BlockingIOError:
                        sent = 0
                    state['sent'] += sent
                if (state['index'] is not None and state['sent'] == FLOWS[state['index']][1]
                        and not state['shut']):
                    stream.shutdown(socket.SHUT_WR)
                    state['shut'] = True
                if state['eof'] and state['shut']:
                    complete.append(state['index'])
                    stream.close()
                    del live[stream]
    finally:
        for stream in owned:
            stream.close()


def client_app():
    channel = Line(0, 1)
    channel.send({'status': 'PUBLIC_CLIENT_READY'})
    need(channel.receive(20) == {'op': 'go'}, 'CLIENT_START_REQUEST')
    rows, peak = [], 0
    for group in GROUPS:
        live, owned = {}, []
        until = time.monotonic() + remaining(5)
        try:
            for index in group:
                stream = public_socket()
                owned.append(stream)
                stream.bind(('127.0.0.1', 0))
                connect_until = min(until, time.monotonic() + 2)
                code = stream.connect_ex(('127.0.0.1', API_PORT))
                need(code in (0, errno.EINPROGRESS, errno.EWOULDBLOCK), 'PUBLIC_CONNECT_REFUSED')
                need(time.monotonic() < connect_until, 'PUBLIC_CONNECT_DEADLINE')
                live[stream] = {'index': index, 'connecting': code != 0, 'connect_until': connect_until,
                                'sent': 0, 'received': bytearray(), 'shut': False, 'eof': False,
                                'started_ns': time.monotonic_ns(), 'source_port': stream.getsockname()[1]}
            peak = max(peak, len(live))
            while live:
                need(time.monotonic() < until, 'PUBLIC_FLOW_DEADLINE')
                for state in live.values():
                    need(not state['connecting'] or time.monotonic() < state['connect_until'], 'PUBLIC_CONNECT_DEADLINE')
                readable, writable, _ = select.select(
                    [stream for stream, state in live.items() if not state['connecting'] and not state['eof']],
                    [stream for stream, state in live.items() if state['connecting'] or not state['shut']],
                    [], min(0.02, remaining(), max(0, until - time.monotonic())))
                need(time.monotonic() < until, 'PUBLIC_FLOW_DEADLINE')
                for stream in tuple(live):
                    state = live[stream]
                    if stream in writable:
                        if state['connecting']:
                            need(time.monotonic() < state['connect_until']
                                 and stream.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) == 0
                                 and stream.getpeername() == ('127.0.0.1', API_PORT), 'PUBLIC_CONNECT_RESULT')
                            state['connecting'] = False
                        request = bytes([state['index']]) + public_bytes(state['index'])
                        try:
                            sent = stream.send(request[state['sent']:state['sent'] + 4096])
                        except BlockingIOError:
                            sent = 0
                        state['sent'] += sent
                        if state['sent'] == len(request):
                            stream.shutdown(socket.SHUT_WR)
                            state['shut'] = True
                    if stream in readable:
                        try:
                            raw = stream.recv(4096)
                        except BlockingIOError:
                            raw = None
                        if raw == b'':
                            need(state['received'] == public_bytes(state['index'], True), 'PUBLIC_RESPONSE_BYTES')
                            state['eof'] = True
                        elif raw:
                            state['received'].extend(raw)
                            need(len(state['received']) <= FLOWS[state['index']][1], 'PUBLIC_RESPONSE_BOUND')
                    # An early response EOF does not cancel this direction's
                    # outstanding request bytes. Finish both independent halves.
                    if state['shut'] and state['eof']:
                        rows.append({'index': state['index'], 'source_port': state['source_port'],
                                     'started_ns': state['started_ns'], 'finished_ns': time.monotonic_ns(),
                                     'request_bytes': state['sent'], 'response_bytes': len(state['received']),
                                     'request_half_closed': True, 'response_eof': True})
                        stream.close()
                        del live[stream]
            need(all(stream.fileno() == -1 for stream in owned), 'CLIENT_SOCKET_CLOSEOUT')
        finally:
            for stream in owned:
                stream.close()
    rows.sort(key=lambda row: row['index'])
    need(len(rows) == len(FLOWS) and peak == 3 and rows[3]['source_port'] != rows[4]['source_port'],
         'PUBLIC_CONCURRENCY_AND_RECONNECT')
    channel.send({'status': 'PUBLIC_CLIENT_COMPLETE', 'flows': rows, 'peak_connections': peak,
                  'owned_sockets_closed': True})


def start_exec(label, net_fd, user_fd, argv):
    launch = mod('exec').NamespaceLaunch(net_fd, user_fd, argv, PLAN['binaries']['python']['sha256'],
                                        PLAN['resources']['cgroup'])
    try:
        item = retain(label, launch.argv, launch.pass_fds)
        ready = launch.wait_exec(item['child'], timeout=remaining(3))
        actual = owned_live(item)
        need(actual['start_ticks'] == ready['start_ticks'], 'EXEC_PROCESS_CHANGED')
        item['record']['exec_handshake'] = ready
        save(f'exec-{item["child"].pid}.json', item['record'])
        remaining()
        return item
    finally:
        launch.close()


def call(item, operation):
    owned_live(item)
    item['line'].send({'op': operation})
    return item['line'].receive(3)


def coordinator():
    context = isolated()
    need(socket.if_nameindex() == [(1, 'lo')], 'FRESH_BRIDGE_NAMESPACE')
    result = {'schema': 'cec-public-forwarding-isolated-v1', 'status': 'FAIL', 'namespace': context,
              'routes_sha256': digest(encoded(PLAN['routes'])), 'native_or_cec_processes': False}
    holders, net_fds, forwarders, user_fd = {}, {}, {}, None
    try:
        ip('link', 'set', 'lo', 'up')
        ip('link', 'add', 'br0', 'type', 'bridge', 'stp_state', '0', 'mcast_snooping', '0')
        ip('link', 'set', 'br0', 'addrgenmode', 'none')
        ip('link', 'set', 'br0', 'up')
        user_fd = os.open('/proc/self/ns/user', os.O_RDONLY | os.O_CLOEXEC)
        for index, role in enumerate(ROLES):
            item = retain('holder-' + role, inner_args('--holder', role))
            holders[role] = item
            ready = item['line'].receive(3)
            need(ready['status'] == 'READY' and ready['process']['pid'] == item['child'].pid
                 and ready['process']['start_ticks'] == item['record']['start_ticks']
                 and ready['namespace']['user'] == context['user'] and ready['namespace']['net'] != context['net'],
                 'HOLDER_CONTEXT')
            net_fd = os.open(f'/proc/{item["child"].pid}/ns/net', os.O_RDONLY | os.O_CLOEXEC)
            net_fds[role] = net_fd
            mod('exec').namespace_identity(net_fd, 'net', ready['namespace']['net'])
            item['namespace'] = ready['namespace']
            ip('link', 'add', f'b{index}', 'type', 'veth', 'peer', 'name', f'p{index}')
            ip('link', 'set', f'b{index}', 'addrgenmode', 'none')
            ip('link', 'set', f'b{index}', 'master', 'br0')
            owned_live(item)
            ip('link', 'set', f'p{index}', 'netns', str(item['child'].pid))
            need(call(item, 'configure') == {'status': 'CONFIGURED'}, 'CONFIGURE_RESULT')
            ip('link', 'set', f'b{index}', 'up')
        need(len({row['namespace']['net'] for row in holders.values()} | {context['net']}) == 3,
             'NETWORK_NAMESPACE_CENSUS')

        def all_snapshots():
            values = {role: call(item, 'snapshot')['snapshot'] for role, item in holders.items()}
            values['bridge'] = snapshot('bridge', context)
            return values

        setup = all_snapshots()
        before_offload = {role: call(item, 'offloads')['offloads'] for role, item in holders.items()}
        result.update(setup=setup, offload_settings=before_offload)
        server = start_exec('public-server', net_fds['v000'], user_fd, inner_args('--server'))
        need(server['line'].receive(3) == {'status': 'PUBLIC_SERVER_READY'}, 'SERVER_READY')
        for role in ROLES:
            source = {'schema': 'cec-fixed-tcp-forwarder-input-v1', 'plan': PLAN['routes'], 'participant': role,
                      'namespace': holders[role]['namespace'],
                      'links': {key: value['identity'] for key, value in setup[role]['links'].items()},
                      'parent': {'pid': os.getpid(), 'start_ticks': process(os.getpid())['start_ticks'],
                                 'boot_id': PLAN['clock']['boot_id']},
                      'resources': PLAN['resources'], 'work_seconds': 30,
                      'connect_milliseconds': 2000, 'drain_milliseconds': 2000}
            path = DIRECTORY / (role + '-forwarder-input.json')
            raw = encoded(source)
            new_file(path, raw, 0o600)
            argv = [str(DIRECTORY / 'bin/python'), '-I', '-B', str(DIRECTORY / 'frozen/scripts/cec-net-forwarder.py'),
                    '--input', str(path), '--input-sha256', digest(raw)]
            item = start_exec('forwarder-' + role, net_fds[role], user_fd, argv)
            forwarders[role] = item
            ready = item['line'].receive(3)
            need(ready == {'schema': 'cec-fixed-tcp-forwarder-ready-v1', 'input_sha256': digest(raw),
                 'participant': role, 'pid': item['child'].pid, 'namespace': holders[role]['namespace'],
                 'listeners': 5 if role == 'v000' else 3}, 'FORWARDER_READY')
        client = start_exec('public-client', net_fds['client'], user_fd, inner_args('--client'))
        need(client['line'].receive(3) == {'status': 'PUBLIC_CLIENT_READY'}, 'CLIENT_READY')
        baseline = all_snapshots()
        result['baseline'] = baseline
        client['line'].send({'op': 'go'})
        flows = client['line'].receive(12)
        need(flows['status'] == 'PUBLIC_CLIENT_COMPLETE' and flows['owned_sockets_closed'], 'CLIENT_COMPLETE')
        wait(client)
        server_result = call(server, 'stop')
        need(server_result['status'] == 'PUBLIC_SERVER_COMPLETE' and server_result['owned_sockets_closed']
             and server_result['completed'] == list(range(6)) and server_result['accepted'] == 6
             and 2 <= server_result['peak_connections'] <= 3, 'SERVER_COMPLETE')
        wait(server)
        result.update(client=flows, server=server_result, forwarders={})
        for role, item in forwarders.items():
            owned_live(item)
            signal.pidfd_send_signal(item['pidfd'], signal.SIGTERM)
            row = item['line'].receive(3)
            need(row['status'] == 'STOPPED' and row['error'] is None and row['all_owned_sockets_closed']
                 and row['participant'] == role and row['context'] == PLAN['routes']['context'], 'FORWARDER_STOP')
            wait(item)
            counts = row['totals']
            expected_bytes = sum(1 + request + response for request, response in FLOWS)
            need(counts['completed'] == counts['accepted'] == counts['connected'] == 6
                 and counts['read_bytes'] == counts['forwarded_bytes'] == expected_bytes
                 and all(counts[key] == 0 for key in ('discarded_bytes', 'connect_failed', 'connect_timeout',
                                                     'stream_failed', 'peer_rejected'))
                 and counts['queue_full_pauses'] > 0 and row['peak_pending_userspace_bytes'] <= 8192,
                 'FORWARDER_PUBLIC_STREAM_CENSUS')
            result['forwarders'][role] = row
        after_offload = {role: call(item, 'offloads')['offloads'] for role, item in holders.items()}
        need(before_offload == after_offload, 'OFFLOAD_CHANGED')
        time.sleep(min(0.2, remaining()))
        final = all_snapshots()
        time.sleep(min(0.2, remaining()))
        quiet = all_snapshots()
        need(all(value == 0 for role in quiet for values in mod('routing').checked_delta(final[role], quiet[role]).values()
                 for value in values.values()), 'FINAL_COUNTERS_NOT_QUIET')
        accounting = mod('routing').project_interval(PLAN['routes'], baseline, quiet)
        need(accounting['complete_counter_coverage'] and not accounting['failure_codes'], 'COUNTER_COVERAGE')
        need(sum(accounting['whole_participant_veth'][key] for key in ('tx_bytes', 'rx_bytes')) < 8 * 1024**2,
             'ACTUAL_KERNEL_BYTE_BOUND')
        need(all(accounting['observed_participants'][role][scope][key] > 0 for role in ROLES
                 for scope in ('veth', 'loopback') for key in ('tx_bytes', 'rx_bytes')), 'PARTICIPANT_TRAFFIC_CENSUS')
        need(all(values[key] == 0 for role in quiet
                 for values in mod('routing').checked_delta(baseline[role], quiet[role]).values()
                 for key in ('tx_errors', 'rx_errors', 'tx_dropped', 'rx_dropped')), 'INTERFACE_ERROR_OR_DROP')
        need(max(row['end_ns'] for row in baseline.values()) <= min(row['started_ns'] for row in flows['flows'])
             and max(row['finished_ns'] for row in flows['flows']) <= min(row['start_ns'] for row in final.values()),
             'PUBLIC_FLOW_COUNTER_BRACKETS')
        result.update(final=final, final_quiet=quiet, accounting=accounting, status='PASS')
        for item in holders.values():
            need(call(item, 'stop') == {'status': 'STOPPED'}, 'HOLDER_STOP')
            wait(item)
    except BaseException as error:
        result.update(status='FAIL', cause=failure_code(error))
    finally:
        result['cleanup'] = close_all()
        for fd in [*net_fds.values(), *([] if user_fd is None else [user_fd])]:
            os.close(fd)
        result['all_retained_namespace_fds_closed'] = True
        if not all(row.get('reaped') and row.get('identity_absent') for row in result['cleanup']):
            result.update(status='FAIL', cleanup_failure='OWNED_CLOSEOUT_INCOMPLETE')
        save('isolated-result.json', result)
    return 0 if result['status'] == 'PASS' else 1


def failure_code(error):
    classes = (Failure, mod('topology').Failure, mod('routing').RoutingFailure,
               mod('exec').ExecFailure, mod('forwarder').ForwarderFailure)
    return str(error) if type(error) in classes else 'CALIBRATION_INTERNAL_FAILURE'


def validate_tool(arguments):
    need(arguments and arguments[0] in ('ip', 'ethtool'), 'FIXED_TOOL')
    if arguments[0] == 'ethtool':
        need(arguments == ['ethtool', '-k', 'eth0'], 'FIXED_TOOL_ARGUMENTS')
        return
    args = tuple(arguments[1:])
    allowed = {('-j', '-d', '-s', 'link', 'show'), ('-j', 'address', 'show'),
               ('-j', '-4', 'route', 'show'), ('-j', '-6', 'route', 'show'),
               ('link', 'set', 'lo', 'up'),
               ('link', 'add', 'br0', 'type', 'bridge', 'stp_state', '0', 'mcast_snooping', '0'),
               ('link', 'set', 'br0', 'addrgenmode', 'none'), ('link', 'set', 'br0', 'up'),
               ('link', 'set', 'eth0', 'addrgenmode', 'none'), ('link', 'set', 'eth0', 'up')}
    for index, role in enumerate(ROLES):
        allowed.update({('link', 'add', f'b{index}', 'type', 'veth', 'peer', 'name', f'p{index}'),
                        ('link', 'set', f'b{index}', 'addrgenmode', 'none'),
                        ('link', 'set', f'b{index}', 'master', 'br0'), ('link', 'set', f'b{index}', 'up'),
                        ('link', 'set', f'p{index}', 'name', 'eth0'),
                        ('link', 'set', 'eth0', 'address', f'02:ce:00:00:03:{index + 1:02x}', 'mtu', '1500'),
                        ('link', 'set', 'eth0', 'alias', 'cec-forwarding-' + role),
                        ('address', 'add', f'172.28.99.{index + 2}/24', 'dev', 'eth0')})
    if len(args) == 5 and args[:2] == ('link', 'set') and args[2] in ('p0', 'p1') and args[3] == 'netns':
        need(args[4].isdigit() and 0 < int(args[4]) < 2**31, 'OWNED_NETNS_PID')
        pid = int(args[4])
        row = mod('topology').parsed(read(DIRECTORY / f'process-{os.getppid()}-{pid}.json', MAX_MESSAGE, True))
        need(row['label'] == 'holder-' + ROLES[int(args[2][1])] and present(row)
             and process(pid)['parent_pid'] == os.getppid()
             and Path(f'/proc/{pid}/ns/user').stat().st_ino == namespaces()['user'], 'OWNED_NETNS_TARGET')
        return
    need(args in allowed, 'FIXED_TOOL_ARGUMENTS')


def tool_main(arguments):
    isolated()
    validate_tool(arguments)
    image = PLAN['binaries'][arguments[0]]
    fd, _ = mod('exec').verified_executable(Path(image['path']), image['sha256'],
                                           time.monotonic() + remaining(2))
    # Namespace capabilities are needed for these exact private topology
    # commands. Every command first refuses the host namespaces; application
    # and forwarder execs instead use NamespaceLaunch's capability drop.
    os.execve(fd, [image['path'], *arguments[1:]], os.environ)


def context_from_plan(directory, expected_hash):
    global DIRECTORY, PLAN
    DIRECTORY = directory
    need(directory.parent == REPO / '.local' and directory.resolve(strict=True) == directory
         and directory.name.startswith('net-forwarding-'), 'OWNED_DIRECTORY')
    info = directory.stat()
    need(stat.S_IMODE(info.st_mode) == 0o700 and info.st_uid == os.getuid(), 'OWNED_DIRECTORY_MODE')
    source_base = directory / 'frozen/scripts'
    load_modules(source_base)
    raw = read(directory / 'plan.json', MAX_RESULT, True)
    need(digest(raw) == expected_hash, 'PLAN_HASH_CHANGED')
    value = mod('topology').parsed(raw, MAX_RESULT)
    need(type(value) is dict and set(value) == {'schema', 'repository', 'directory', 'uid', 'gid', 'clock',
         'parent_namespaces', 'source_sha256', 'binaries', 'resources', 'routes', 'public_fixture_only',
         'work_deadline_ns', 'deadline_ns', 'origin_ns', 'flows', 'groups'}, 'PLAN_FIELDS')
    need(value['schema'] == 'cec-public-forwarding-plan-v1' and value['repository'] == str(REPO)
         and value['directory'] == str(directory) and value['public_fixture_only'] is True
         and value['flows'] == [list(flow) for flow in FLOWS] and value['groups'] == [list(group) for group in GROUPS],
         'PLAN_CONTEXT')
    need(value['source_sha256'] == {**PINS, SELF.name: digest(read(SELF, 256 * 1024))}, 'CONTROLLER_SOURCE_CHANGED')
    need(value['work_deadline_ns'] == value['origin_ns'] + 30_000_000_000
         and value['deadline_ns'] == value['origin_ns'] + 45_000_000_000 and clock() == value['clock'], 'PLAN_CLOCK')
    sentinel = mod('topology').parsed(read(directory / 'SENTINEL.json', MAX_MESSAGE, True))
    need(sentinel == {'schema': 'cec-public-forwarding-owned-v1', 'directory': str(directory),
                      'id': directory.name.removeprefix('net-forwarding-'), 'keys_or_native_history': False},
         'SENTINEL_CONTEXT')
    PLAN = {**value, 'plan_sha256': expected_hash}
    need(mod('exec').cgroup() == PLAN['resources']['cgroup'], 'CEC_SERVICE_CHANGED')
    mod('forwarder').checked_resources(PLAN['resources'])
    remaining()


def prepare(expected_source):
    global DIRECTORY, PLAN
    origin = time.monotonic_ns()
    need(len(os.listdir('/proc/self/task')) == 1 and digest(read(SELF, 256 * 1024)) == expected_source,
         'CONTROLLER_SOURCE_REQUIRED')
    load_modules(REPO / 'scripts')
    group = mod('exec').cgroup()
    base = Path('/sys/fs/cgroup') / group.lstrip('/')
    resources = {'cgroup': group, 'cpus': sorted(os.sched_getaffinity(0)),
                 'memory_max_bytes': int((base / 'memory.max').read_text().strip()),
                 'tasks_max': int((base / 'pids.max').read_text().strip())}
    need(1 <= len(resources['cpus']) <= 4 and resources['memory_max_bytes'] <= 4 * 1024**3
         and '/cec-ram-' in group, 'CALIBRATION_RAM_WRAPPER')
    before = mod('forwarder').checked_resources(resources)
    private = REPO / '.local'
    need(private.resolve(strict=True) == private and private.stat().st_uid == os.getuid()
         and stat.S_IMODE(private.stat().st_mode) == 0o700, 'PRIVATE_BASE')
    token = uuid.uuid4().hex
    DIRECTORY = private / ('net-forwarding-' + token)
    DIRECTORY.mkdir(mode=0o700)
    for name in ('bin', 'frozen', 'frozen/scripts'):
        (DIRECTORY / name).mkdir(mode=0o700)
    sources = {**PINS, SELF.name: expected_source}
    for name, expected in sources.items():
        raw = read(REPO / 'scripts' / name, 256 * 1024)
        need(digest(raw) == expected, 'SOURCE_COPY_CHANGED')
        new_file(DIRECTORY / 'frozen/scripts' / name, raw)
    binaries = {}
    for label, source in [('python', Path(sys.executable).resolve(strict=True)),
                          ('unshare', Path('/usr/bin/unshare').resolve(strict=True)),
                          ('ip', Path('/usr/sbin/ip').resolve(strict=True)),
                          ('ethtool', Path('/usr/sbin/ethtool').resolve(strict=True))]:
        raw = read(source)
        need(raw.startswith(b'\x7fELF'), 'PUBLIC_NATIVE_ELF')
        path = DIRECTORY / 'bin' / label
        new_file(path, raw, 0o500)
        binaries[label] = {'path': str(path), 'origin': str(source), 'sha256': digest(raw), 'bytes': len(raw)}
    roster = [{'operator_id': 'v000', 'engine_node_id': '01' * 20, 'cec_peer_id': '12D3KooW' + 'A' * 32,
               **{name: f'127.0.0.1:{24000 + index}' for index, name in enumerate(mod('routing').SERVICES)}}]
    limits = {'live_pairs_per_forwarder': 4, 'pending_bytes_per_direction': 1024,
              'accept_attempts_per_forwarder': 128, 'forwarded_bytes_per_forwarder': 512 * 1024}
    fixture = {'kind': 'PUBLIC_SYNTHETIC_NOT_A_NATIVE_RUN', 'roster': roster, 'flows': FLOWS, 'limits': limits}
    context = {'run_id': token, 'manifest_sha256': digest(encoded(fixture)),
               'generated_public_sha256': digest(encoded(roster)), 'config_sha256': digest(encoded(limits)),
               'engine_genesis_sha256': digest(b'PUBLIC_NO_ENGINE_GENESIS_V1'), 'mode': 'cec'}
    plan = {'schema': 'cec-public-forwarding-plan-v1', 'repository': str(REPO), 'directory': str(DIRECTORY),
            'uid': os.getuid(), 'gid': os.getgid(), 'clock': clock(), 'parent_namespaces': namespaces(),
            'source_sha256': sources, 'binaries': binaries, 'resources': resources,
            'routes': mod('routing').build_route_plan(context, roster, limits), 'public_fixture_only': True,
            'origin_ns': origin, 'work_deadline_ns': origin + 30_000_000_000, 'deadline_ns': origin + 45_000_000_000,
            'flows': [list(flow) for flow in FLOWS], 'groups': [list(group) for group in GROUPS]}
    save('SENTINEL.json', {'schema': 'cec-public-forwarding-owned-v1', 'directory': str(DIRECTORY),
                         'id': token, 'keys_or_native_history': False})
    save('public-fixture.json', fixture)
    raw = encoded(plan)
    new_file(DIRECTORY / 'plan.json', raw, 0o600)
    PLAN = {**plan, 'plan_sha256': digest(raw)}
    remaining()
    return before


def run(expected_source):
    before = prepare(expected_source)
    result = {'schema': 'cec-public-forwarding-closeout-v1', 'status': 'FAIL', 'directory': str(DIRECTORY),
              'plan_sha256': PLAN['plan_sha256'], 'source_sha256': PLAN['source_sha256'],
              'swap_before': before, 'swap_after': None, 'native_or_cec_processes': False}
    try:
        child = retain('coordinator', [str(DIRECTORY / 'bin/unshare'), '--user', '--net',
                       '--map-current-user', '--keep-caps', '--', *inner_args('--coordinator')])
        wait(child, remaining(35))
        raw = read(DIRECTORY / 'isolated-result.json', MAX_RESULT, True)
        isolated_result = mod('topology').parsed(raw, MAX_RESULT)
        need(isolated_result['status'] == 'PASS', 'ISOLATED_CALIBRATION_REJECTED')
        result.update(status='PASS', isolated_result_sha256=digest(raw))
    except BaseException as error:
        result.update(status='FAIL', cause=failure_code(error))
    finally:
        result['cleanup'] = close_all()
        try:
            records = sorted(DIRECTORY.glob('process-*.json'))
            need(1 <= len(records) <= 96, 'TOTAL_PROCESS_RECORD_BOUND')
            identities = [mod('topology').parsed(read(path, MAX_MESSAGE, True)) for path in records]
            need(len({(row['pid'], row['start_ticks']) for row in identities}) == len(identities), 'PROCESS_RECORD_DUPLICATE')
            result['all_recorded_identities_absent'] = all(not present(row) for row in identities)
            result['recorded_identities'] = [{'pid': row['pid'], 'start_ticks': row['start_ticks']} for row in identities]
            result['original_namespaces_unchanged'] = namespaces() == PLAN['parent_namespaces']
            result['source_bytes_unchanged'] = all(digest(read(REPO / 'scripts' / name, 256 * 1024)) == expected
                                                  and digest(read(DIRECTORY / 'frozen/scripts' / name, 256 * 1024, True)) == expected
                                                  for name, expected in PLAN['source_sha256'].items())
            result['public_binary_bytes_unchanged'] = all(digest(read(Path(row['origin']))) == row['sha256']
                                                        and digest(read(Path(row['path']), private=True)) == row['sha256']
                                                        for row in PLAN['binaries'].values())
            result['swap_after'] = mod('forwarder').checked_resources(PLAN['resources'])
            result['elapsed_ns'] = time.monotonic_ns() - PLAN['origin_ns']
            need(all(row.get('reaped') and row.get('identity_absent') for row in result['cleanup'])
                 and result['all_recorded_identities_absent'] and result['original_namespaces_unchanged']
                 and result['source_bytes_unchanged'] and result['public_binary_bytes_unchanged']
                 and result['swap_after'] == before and result['elapsed_ns'] <= 45_000_000_000, 'FINAL_READBACK')
        except BaseException as error:
            result.update(status='FAIL', closeout_failure=failure_code(error))
        save('result.json', result)
    print(json.dumps({'status': result['status'], 'cause': result.get('cause'),
                      'closeout_failure': result.get('closeout_failure'), 'private_result': str(DIRECTORY / 'result.json'),
                      'result_sha256': digest(encoded(result)), 'all_recorded_identities_absent':
                          result.get('all_recorded_identities_absent', False)}, sort_keys=True), flush=True)
    return 0 if result['status'] == 'PASS' else 1


def main():
    global STOP
    os.umask(0o077)
    def stopped(_number, _frame):
        global STOP
        STOP = True
    for number in (signal.SIGTERM, signal.SIGINT):
        signal.signal(number, stopped)
    need(not signal.pthread_sigmask(signal.SIG_BLOCK, set()).intersection({signal.SIGTERM, signal.SIGINT}),
         'UNBLOCKED_CRITICAL_SIGNALS_REQUIRED')
    args = sys.argv[1:]
    if len(args) == 3 and args[:2] == ['--calibrate', '--source-sha256']:
        return run(args[2])
    need(len(args) >= 3 and args[0] in ('--coordinator', '--holder', '--server', '--client', '--tool'), 'EXPECTED_CALIBRATE')
    context_from_plan(Path(args[1]), args[2])
    if args[0] == '--tool':
        tool_main(args[3:])
    need(len(args) == (4 if args[0] == '--holder' else 3), 'MODE_ARGUMENTS')
    if args[0] == '--holder':
        need(args[3] in ROLES, 'PARTICIPANT_ROLE')
        holder(args[3])
        return 0
    if args[0] == '--coordinator':
        return coordinator()
    isolated()
    status = dict(line.split(':', 1) for line in mod('exec').small('/proc/self/status').decode().splitlines() if ':' in line)
    need(all(int(status[key], 16) == 0 for key in ('CapInh', 'CapPrm', 'CapEff', 'CapAmb'))
         and status['NoNewPrivs'].strip() == '1', 'PUBLIC_APP_PRIVILEGES')
    if args[0] == '--server':
        server_app()
    else:
        client_app()
    return 0


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except Exception as error:
        code = failure_code(error) if len(MODULES) == len(PINS) else 'CALIBRATION_PREFLIGHT_FAILURE'
        print(json.dumps({'status': 'FAIL', 'cause': code}), file=sys.stderr, flush=True)
        raise SystemExit(1)
