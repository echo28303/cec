#!/usr/bin/env python3
"""Bounded fixed TCP byte forwarding inside an already-owned participant netns.

No namespace creation, child process, discovery, payload log or dynamic target.
The caller authenticates the plan's immutable manifest/generated-roster joins,
starts this process in the selected namespace/cgroup, and owns external cleanup.
The CLI has no component-test or topology-bypass mode.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import errno
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import selectors
import signal
import socket
import stat
import struct
import sys
import time
import types

ROOT = Path(os.environ.get('CEC_LAB_REPOSITORY', str(Path(__file__).resolve().parents[1]))).resolve()
ROUTING_SHA256 = '4c430aed5a380acdcdc482ae1a8064b437bafe5eff816813bf9fc40a549418d1'
MAX_JSON, MAX_OUTPUT = 256 * 1024, 64 * 1024
MAX_LINK_BYTES, MAX_NETLINK_ROWS = 128 * 1024, 256
MAX_LISTENERS, IO_CHUNK, KERNEL_BUFFER = 64, 16384, 65536
CLONE_NEWNET, CLONE_NEWUSER = 0x40000000, 0x10000000
COUNTERS = ('accept_attempts', 'accepted', 'connected', 'completed', 'connect_failed', 'connect_timeout',
            'stream_failed', 'peer_rejected', 'read_bytes', 'forwarded_bytes',
            'discarded_bytes', 'queue_full_pauses', 'closed_pairs')
sys.dont_write_bytecode = True


class ForwarderFailure(Exception):
    """Only module-authored fixed codes may enter the public result."""


def need(condition, code):
    if not condition:
        raise ForwarderFailure(code)


def integer(value, lower, upper, code):
    need(type(value) is int and lower <= value <= upper, code)
    return value


def pairs(rows):
    value = {}
    for key, item in rows:
        need(key not in value, 'DUPLICATE_JSON_FIELD')
        value[key] = item
    return value


def decode(raw):
    need(type(raw) is bytes and len(raw) <= MAX_JSON, 'CONTROL_JSON_BOUND')
    try:
        return json.loads(raw, object_pairs_hook=pairs,
                          parse_constant=lambda _: (_ for _ in ()).throw(ForwarderFailure('NONFINITE_JSON')))
    except (ValueError, RecursionError, UnicodeError):
        raise ForwarderFailure('CONTROL_JSON_ENCODING') from None


def encoded(value):
    raw = (json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False) + '\n').encode()
    need(len(raw) <= MAX_OUTPUT, 'CONTROL_OUTPUT_BOUND')
    return raw


def identity(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_nlink,
            info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def file_bytes(path, maximum, private=False):
    need(path.is_absolute() and path.resolve(strict=True) == path, 'CANONICAL_FILE_REQUIRED')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        need(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and before.st_size <= maximum,
             'REGULAR_FILE_BOUND')
        need(not private or before.st_uid == os.getuid() and before.st_mode & 0o077 == 0,
             'PRIVATE_CONTROL_REQUIRED')
        raw = bytearray()
        while len(raw) <= before.st_size:
            block = os.read(fd, min(65536, before.st_size + 1 - len(raw)))
            if not block:
                break
            raw.extend(block)
            need(len(raw) <= before.st_size, 'CONTROL_FILE_GREW')
        need(len(raw) == before.st_size and identity(before) == identity(os.fstat(fd)) == identity(path.lstat()),
             'CONTROL_FILE_CHANGED')
        return bytes(raw)
    finally:
        os.close(fd)


def routing_module():
    path = ROOT / 'scripts/cec-net-routing.py'
    raw = file_bytes(path, MAX_JSON)
    need(hashlib.sha256(raw).hexdigest() == ROUTING_SHA256, 'REVIEWED_ROUTING_SOURCE_CHANGED')
    module = types.ModuleType('cec_forwarder_fixed_routes')
    module.__file__ = str(path)
    exec(compile(raw, str(path), 'exec'), module.__dict__)
    return module


def endpoint(value):
    need(type(value) is str and len(value) <= 64, 'FIXED_ENDPOINT')
    host, separator, port = value.rpartition(':')
    need(separator and re.fullmatch('[1-9][0-9]{0,4}', port), 'FIXED_ENDPOINT')
    try:
        address = ipaddress.IPv4Address(host)
    except ipaddress.AddressValueError:
        raise ForwarderFailure('FIXED_ENDPOINT') from None
    need(str(address) == host and 1 <= int(port) <= 65535, 'FIXED_ENDPOINT')
    return host, int(port)


@dataclass(frozen=True)
class Route:
    index: int
    direction: str
    service: str
    target_operator: str
    listen: tuple[str, int]
    target: tuple[str, int]
    source_ip: str
    allowed_peers: tuple[str, ...]


def participant_routes(plan, role, routing):
    need(type(plan) is dict and type(role) is str, 'PARTICIPANT_PLAN')
    try:
        routing.validate_route_plan(plan, plan.get('context'), plan.get('roster'))
    except (routing.RoutingFailure, KeyError, TypeError, ValueError):
        raise ForwarderFailure('FIXED_ROUTE_PLAN_INVALID') from None
    addresses = {row['role']: row['address'] for row in plan['participants']}
    need(role in addresses, 'PARTICIPANT_NOT_IN_PLAN')
    selected = []
    for index, row in enumerate(plan['routes']):
        if row['namespace'] != role:
            continue
        incoming = row['direction'] == 'ingress'
        peers = tuple(sorted({addresses[other['namespace']] for other in plan['routes']
                              if other['direction'] == 'egress' and other['target_operator'] == role
                              and other['service'] == row['service']})) if incoming else ('127.0.0.1',)
        # n1 retains the fixed ingress census although its peer-only listeners
        # have no permitted source. An empty allowlist rejects every accept.
        selected.append(Route(index, row['direction'], row['service'], row['target_operator'],
                              endpoint(row['listen']), endpoint(row['target']),
                              '127.0.0.1' if incoming else addresses[role], peers))
    need(1 <= len(selected) <= MAX_LISTENERS, 'LISTENER_CENSUS_BOUND')
    return selected


def small(path, maximum=65536):
    with open(path, 'rb') as source:
        raw = source.read(maximum + 1)
    need(len(raw) <= maximum, 'KERNEL_READ_BOUND')
    return raw


def namespace_identity():
    result = {}
    descriptors = []
    try:
        for name, kind in [('net', CLONE_NEWNET), ('user', CLONE_NEWUSER)]:
            fd = os.open('/proc/self/ns/' + name, os.O_RDONLY | os.O_CLOEXEC)
            descriptors.append(fd)
            need(fcntl.ioctl(fd, 0xB703) == kind, 'NAMESPACE_TYPE')
            result[name] = os.fstat(fd).st_ino
        owner = fcntl.ioctl(descriptors[0], 0xB701)
        descriptors.append(owner)
        need(os.fstat(owner).st_ino == result['user'], 'NAMESPACE_OWNER')
        return result
    finally:
        for fd in descriptors:
            os.close(fd)


def attributes(raw):
    result, offset = {}, 0
    while offset < len(raw):
        need(len(raw) - offset >= 4, 'NETLINK_ATTRIBUTE_FRAME')
        size, kind = struct.unpack_from('=HH', raw, offset)
        kind &= 0x3fff
        need(4 <= size <= len(raw) - offset and kind not in result, 'NETLINK_ATTRIBUTE_FRAME')
        result[kind] = raw[offset + 4:offset + size]
        offset += (size + 3) & ~3
    need(offset == len(raw), 'NETLINK_ATTRIBUTE_PADDING')
    return result


def u32(raw):
    need(type(raw) is bytes and len(raw) == 4, 'NETLINK_INTEGER')
    return struct.unpack('=I', raw)[0]


def text_attribute(raw):
    need(type(raw) is bytes and 1 <= len(raw) <= 128 and raw.endswith(b'\0') and b'\0' not in raw[:-1],
         'NETLINK_TEXT')
    try:
        return raw[:-1].decode('ascii')
    except UnicodeError:
        raise ForwarderFailure('NETLINK_TEXT') from None


def netlink_dump(operation, response_type, payload, until):
    """Read-only bounded Linux RTNETLINK dump; no external ip process or mutation."""
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, socket.NETLINK_ROUTE) as channel:
        channel.bind((0, 0))
        port = channel.getsockname()[0]
        sequence, total, rows = 1, 0, []
        request = struct.pack('=IHHII', 16 + len(payload), operation, 0x301, sequence, port) + payload
        channel.settimeout(max(0.001, until - time.monotonic()))
        need(time.monotonic() < until and channel.sendto(request, (0, 0)) == len(request), 'NETLINK_DEADLINE')
        for _ in range(32):
            left = until - time.monotonic()
            need(left > 0, 'NETLINK_DEADLINE')
            channel.settimeout(left)
            raw, _, flags, sender = channel.recvmsg(65536)
            total += len(raw)
            need(sender == (0, 0) and not flags & socket.MSG_TRUNC and total <= MAX_LINK_BYTES,
                 'NETLINK_RESPONSE_BOUND')
            offset = 0
            while offset < len(raw):
                need(len(raw) - offset >= 16, 'NETLINK_MESSAGE_FRAME')
                size, kind, message_flags, seq, pid = struct.unpack_from('=IHHII', raw, offset)
                need(16 <= size <= len(raw) - offset and seq == sequence and pid in (0, port)
                     and not message_flags & 0x10, 'NETLINK_MESSAGE_FRAME')
                body = raw[offset + 16:offset + size]
                offset += (size + 3) & ~3
                if kind == 3:
                    need(body in (b'', b'\0' * 4) and offset == len(raw) and time.monotonic() < until,
                         'NETLINK_DONE')
                    return rows
                need(kind == response_type and len(rows) < MAX_NETLINK_ROWS, 'NETLINK_RESPONSE_TYPE')
                rows.append(body)
            need(offset == len(raw), 'NETLINK_MESSAGE_PADDING')
    raise ForwarderFailure('NETLINK_DUMP_BOUND')


def project_topology(link_rows, address_rows, route_rows, expected_links, own_address):
    """Typed current-interface projection. No arbitrary kernel text is exported."""
    links, indexes = {}, {}
    for raw in link_rows:
        need(len(raw) >= 16, 'LINK_FRAME')
        _, _, link_type, index, flags, _ = struct.unpack_from('=BBHiII', raw)
        values = attributes(raw[16:])
        name = text_attribute(values.get(3))
        need(name in {'lo', 'eth0'} and name not in links and flags & 1, 'PARTICIPANT_INTERFACE_SET')
        kind = 'loopback' if name == 'lo' else text_attribute(attributes(values.get(18, b'')).get(1))
        need(kind == ('loopback' if name == 'lo' else 'veth') and link_type == (772 if name == 'lo' else 1),
             'PARTICIPANT_INTERFACE_KIND')
        mac = values.get(1)
        need(type(mac) is bytes and len(mac) == 6 and index > 0 and index not in indexes, 'LINK_IDENTITY')
        row = {'ifindex': index, 'name': name, 'kind': kind,
               'link_type': 'loopback' if name == 'lo' else 'ether',
               'mac': ':'.join(f'{byte:02x}' for byte in mac), 'mtu': u32(values.get(4)),
               'peer_ifindex': u32(values.get(5)) if name == 'eth0' else None,
               'master': None, 'alias': text_attribute(values[20]) or None if 20 in values else None}
        need(10 not in values or u32(values[10]) == 0, 'PARTICIPANT_INTERFACE_MASTER')
        links[name], indexes[index] = row, name
    need(links == expected_links and set(links) == {'lo', 'eth0'}, 'PARTICIPANT_INTERFACE_CHANGED')
    addresses = set()
    for raw in address_rows:
        need(len(raw) >= 8, 'ADDRESS_FRAME')
        family, prefix, _, _, index = struct.unpack_from('=BBBBI', raw)
        values = attributes(raw[8:])
        need(index in indexes and family in (socket.AF_INET, socket.AF_INET6), 'PARTICIPANT_ADDRESS')
        packed = values.get(2, values.get(1))
        need(packed is not None and values.get(1, packed) == packed, 'PARTICIPANT_ADDRESS')
        try:
            address = socket.inet_ntop(family, packed)
        except (ValueError, OSError):
            raise ForwarderFailure('PARTICIPANT_ADDRESS') from None
        entry = (indexes[index], address, prefix)
        need(entry not in addresses, 'PARTICIPANT_ADDRESS_DUPLICATE')
        addresses.add(entry)
    required = {('lo', '127.0.0.1', 8), ('eth0', own_address, 24)}
    need(required <= addresses <= required | {('lo', '::1', 128)}, 'PARTICIPANT_ADDRESS_CENSUS')
    main = []
    local4 = {('lo', '127.0.0.0', 8, 2), ('lo', '127.0.0.1', 32, 2),
              ('lo', '127.0.0.0', 32, 3), ('lo', '127.255.255.255', 32, 3),
              ('eth0', own_address, 32, 2), ('eth0', '172.28.99.0', 32, 3),
              ('eth0', '172.28.99.255', 32, 3)}
    for raw in route_rows:
        need(len(raw) >= 12, 'ROUTE_FRAME')
        family, prefix, source_prefix, tos, table, protocol, scope, kind, _ = struct.unpack_from('=BBBBBBBBI', raw)
        values = attributes(raw[12:])
        table = u32(values[15]) if 15 in values else table
        need(family in (socket.AF_INET, socket.AF_INET6) and not source_prefix and not tos and protocol == 2
             and set(values) <= {1, 4, 6, 7, 8, 12, 15, 20}, 'ONLY_FIXED_KERNEL_ROUTES')
        index = u32(values.get(4))
        need(index in indexes and 1 in values, 'ONLY_FIXED_KERNEL_ROUTES')
        try:
            destination = socket.inet_ntop(family, values[1])
        except (ValueError, OSError):
            raise ForwarderFailure('ONLY_FIXED_KERNEL_ROUTES') from None
        row = (indexes[index], destination, prefix, kind)
        if table == 254:
            need(family == socket.AF_INET and row == ('eth0', '172.28.99.0', 24, 1) and scope == 253,
                 'NO_UPLINK_OR_DEFAULT_ROUTE')
            main.append(row)
        else:
            # Kernel-created local multicast routes do not add an uplink.
            need(table == 255 and (family == socket.AF_INET and row in local4
                                  or family == socket.AF_INET6 and row in {
                                      ('lo', '::1', 128, 2), ('lo', 'ff00::', 8, 5), ('eth0', 'ff00::', 8, 5)}),
                 'NO_FOREIGN_ROUTE_TABLE')
    need(len(main) == 1, 'CONNECTED_ROUTE_CENSUS')
    return {'links': links, 'addresses': sorted(addresses), 'connected_route': '172.28.99.0/24'}


def inspect_topology(expected, address, until):
    need(namespace_identity() == expected['namespace'], 'PARTICIPANT_NAMESPACE_CHANGED')
    deadline = min(until, time.monotonic() + 2)
    links = netlink_dump(18, 16, struct.pack('=BBHiII', 0, 0, 0, 0, 0, 0), deadline)
    addresses = netlink_dump(22, 20, struct.pack('=BBBBI', 0, 0, 0, 0, 0), deadline)
    routes = netlink_dump(26, 24, bytes(12), deadline)
    value = project_topology(links, addresses, routes, expected['links'], address)
    need(namespace_identity() == expected['namespace'] and time.monotonic() < deadline,
         'PARTICIPANT_TOPOLOGY_DEADLINE')
    return value


def checked_resources(expected):
    need(type(expected) is dict and set(expected) == {'cgroup', 'cpus', 'memory_max_bytes', 'tasks_max'},
         'RESOURCE_CONTRACT')
    group = small('/proc/self/cgroup').decode().strip()
    need(group == '0::' + expected['cgroup'] and expected['cgroup'].startswith('/user.slice/')
         and '..' not in Path(expected['cgroup']).parts and '/cec-' in expected['cgroup'], 'OWNED_CGROUP')
    cpus = expected['cpus']
    need(type(cpus) is list and 1 <= len(cpus) <= 12 and all(type(cpu) is int and 0 <= cpu < 4096 for cpu in cpus)
         and sorted(set(cpus)) == cpus and sorted(os.sched_getaffinity(0)) == cpus, 'CPU_AFFINITY')
    integer(expected['memory_max_bytes'], 1024**3, 32 * 1024**3, 'MEMORY_BOUND')
    integer(expected['tasks_max'], 1, 256, 'TASK_BOUND')
    base = Path('/sys/fs/cgroup') / expected['cgroup'].lstrip('/')
    need(base.resolve(strict=True) == base, 'CGROUP_CANONICAL')
    quota = small(base / 'cpu.max').decode().split()
    need(len(quota) == 2 and all(re.fullmatch('[1-9][0-9]{0,12}', item) for item in quota)
         and int(quota[0]) == len(cpus) * int(quota[1]), 'CPU_QUOTA')
    need(small(base / 'memory.max').strip() == str(expected['memory_max_bytes']).encode()
         and small(base / 'pids.max').strip() == str(expected['tasks_max']).encode(), 'CGROUP_LIMITS_CHANGED')
    need(small(base / 'memory.swap.max').strip() == b'0' and small(base / 'memory.swap.current').strip() == b'0',
         'ZERO_SWAP_REQUIRED')
    peak_path = base / 'memory.swap.peak'
    peak = small(peak_path).strip() if peak_path.exists() else None
    need(peak in (None, b'0'), 'ZERO_SWAP_PEAK_REQUIRED')
    events = {}
    for line in small(base / 'memory.swap.events').decode().splitlines():
        key, value = line.split()
        need(key in ('high', 'max', 'fail') and key not in events and re.fullmatch('0|[1-9][0-9]{0,19}', value),
             'SWAP_EVENTS')
        events[key] = integer(int(value), 0, 2**64 - 1, 'SWAP_EVENTS')
    need(set(events) == {'high', 'max', 'fail'}, 'SWAP_EVENTS')
    return {'max_bytes': 0, 'current_bytes': 0, 'peak_bytes': 0 if peak is not None else None, 'events': events}


@dataclass(eq=False)
class End:
    sock: socket.socket
    connecting: bool = False
    pending: bytearray = field(default_factory=bytearray)
    eof: bool = False
    shut: bool = False
    paused: bool = False


@dataclass(eq=False)
class Pair:
    route: Route
    ends: tuple[End, End]
    connect_until: float


class Forwarder:
    """Transport core. CLI topology authorization happens before construction.

    Component tests may construct only public fixed loopback Route objects.
    This is not a CLI-configurable bypass or a production application API.
    """
    def __init__(self, routes, limits, until, connect_seconds=2, drain_seconds=2, clock=time.monotonic):
        need(1 <= len(routes) <= MAX_LISTENERS and len({row.listen for row in routes}) == len(routes), 'ROUTE_CENSUS')
        need(len({row.index for row in routes}) == len(routes), 'ROUTE_INDEX_COLLISION')
        for name, low, high in [('live_pairs_per_forwarder', 1, 64), ('pending_bytes_per_direction', 1024, 65536),
                                ('accept_attempts_per_forwarder', 1, 1048576),
                                ('forwarded_bytes_per_forwarder', 1, 64 * 1024**3)]:
            integer(limits.get(name), low, high, 'FORWARDER_LIMITS')
        need(set(limits) == {'live_pairs_per_forwarder', 'pending_bytes_per_direction',
                           'accept_attempts_per_forwarder', 'forwarded_bytes_per_forwarder'}, 'FORWARDER_LIMITS')
        need(0 < connect_seconds <= 2 and 0 < drain_seconds <= 5 and 0 < until - clock() <= 1250, 'FORWARDER_TIME_BOUND')
        self.routes, self.limits, self.until, self.clock = tuple(routes), dict(limits), until, clock
        self.connect_seconds, self.drain_seconds = connect_seconds, drain_seconds
        self.selector, self.listeners, self.live = selectors.DefaultSelector(), {}, {}
        self.totals = {key: 0 for key in COUNTERS}
        self.counts = {route.index: {key: 0 for key in COUNTERS} for route in routes}
        self.error, self.stop_until, self.closed = None, None, False
        self.signals, self.peak_pairs, self.peak_pending = 0, 0, 0
        self.socket_buffer_max = {'send': 0, 'receive': 0}
        self.started = clock()

    def count(self, route, name, number=1):
        self.totals[name] += number
        self.counts[route.index][name] += number

    def tune(self, stream):
        stream.setblocking(False)
        stream.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        for option, label in [(socket.SO_SNDBUF, 'send'), (socket.SO_RCVBUF, 'receive')]:
            stream.setsockopt(socket.SOL_SOCKET, option, KERNEL_BUFFER)
            observed = stream.getsockopt(socket.SOL_SOCKET, option)
            need(0 < observed <= 1024**2, 'KERNEL_SOCKET_BUFFER_BOUND')
            self.socket_buffer_max[label] = max(self.socket_buffer_max[label], observed)

    def start(self):
        need(not self.closed and not self.listeners and not self.live, 'FORWARDER_START_ONCE')
        try:
            for route in self.routes:
                need(self.clock() < self.until, 'WORK_DEADLINE')
                listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                try:
                    listener.setblocking(False)
                    listener.bind(route.listen)
                    listener.listen(self.limits['live_pairs_per_forwarder'])
                    need(listener.getsockname() == route.listen, 'LISTENER_BIND_IDENTITY')
                    self.selector.register(listener, selectors.EVENT_READ, route)
                    self.listeners[route.index] = listener
                except BaseException:
                    listener.close()
                    raise
        except BaseException:
            self.close()
            raise

    def close_listeners(self):
        for listener in self.listeners.values():
            try:
                self.selector.unregister(listener)
            except KeyError:
                pass
            listener.close()
        self.listeners.clear()

    def request_stop(self):
        self.signals += 1
        if self.stop_until is None:
            self.stop_until = min(self.until, self.clock() + self.drain_seconds)
            self.close_listeners()

    def pending_size(self):
        return sum(len(end.pending) for pair in self.live.values() for end in pair.ends)

    def retire(self, pair, counter=None):
        if id(pair) not in self.live:
            return
        if counter:
            self.count(pair.route, counter)
        for end in pair.ends:
            self.count(pair.route, 'discarded_bytes', len(end.pending))
            end.pending.clear()
            try:
                self.selector.unregister(end.sock)
            except KeyError:
                pass
            end.sock.close()
        del self.live[id(pair)]
        self.count(pair.route, 'closed_pairs')

    def interest(self, pair):
        if id(pair) not in self.live:
            return
        for position, end in enumerate(pair.ends):
            other = pair.ends[1 - position]
            if other.eof and not end.pending and not end.connecting and not end.shut:
                try:
                    end.sock.shutdown(socket.SHUT_WR)
                    end.shut = True
                except OSError:
                    self.retire(pair, 'stream_failed')
                    return
            paused = len(other.pending) >= self.limits['pending_bytes_per_direction']
            if paused and not end.paused:
                self.count(pair.route, 'queue_full_pauses')
            end.paused = paused
            mask = selectors.EVENT_WRITE if end.connecting else 0
            if not end.connecting:
                if not end.eof and not paused:
                    mask |= selectors.EVENT_READ
                if end.pending:
                    mask |= selectors.EVENT_WRITE
            try:
                self.selector.get_key(end.sock)
                registered = True
            except KeyError:
                registered = False
            if mask:
                if registered:
                    self.selector.modify(end.sock, mask, (pair, position))
                else:
                    self.selector.register(end.sock, mask, (pair, position))
            elif registered:
                self.selector.unregister(end.sock)
        self.peak_pending = max(self.peak_pending, self.pending_size())
        if all(end.eof and not end.pending for end in pair.ends):
            self.retire(pair, 'completed')

    def accept(self, route):
        listener = self.listeners.get(route.index)
        if listener is None:
            return
        for _ in range(8):
            need(self.clock() < self.until, 'WORK_DEADLINE')
            need(self.totals['accept_attempts'] < self.limits['accept_attempts_per_forwarder'], 'ACCEPT_BOUND')
            self.count(route, 'accept_attempts')
            try:
                incoming, address = listener.accept()
            except BlockingIOError:
                return
            self.count(route, 'accepted')
            outgoing = None
            retained = False
            try:
                if address[0] not in route.allowed_peers:
                    self.count(route, 'peer_rejected')
                    continue
                need(len(self.live) < self.limits['live_pairs_per_forwarder'], 'CONNECTION_BOUND')
                self.tune(incoming)
                outgoing = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                self.tune(outgoing)
                outgoing.bind((route.source_ip, 0))
                connect_started = self.clock()
                code = outgoing.connect_ex(route.target)
                if code not in (0, errno.EINPROGRESS, errno.EWOULDBLOCK, errno.EALREADY):
                    self.count(route, 'connect_failed')
                    continue
                pair = Pair(route, (End(incoming), End(outgoing, code != 0)),
                            min(self.until, connect_started + self.connect_seconds))
                self.live[id(pair)] = pair
                retained = True
                self.peak_pairs = max(self.peak_pairs, len(self.live))
                # A nonblocking syscall may return after its budget elapsed,
                # including the immediate-success case. Both branches keep
                # the original attempt deadline.
                if self.clock() >= pair.connect_until:
                    self.retire(pair, 'connect_timeout')
                    continue
                if code == 0:
                    need(outgoing.getpeername() == route.target, 'CONNECTED_TARGET_CHANGED')
                    self.count(route, 'connected')
                self.interest(pair)
            finally:
                if not retained:
                    incoming.close()
                    if outgoing is not None:
                        outgoing.close()

    def transfer(self, pair, position, mask):
        if id(pair) not in self.live:
            return
        end, other = pair.ends[position], pair.ends[1 - position]
        try:
            if end.connecting:
                # A ready event can be delivered after select's requested
                # timeout. Never turn that late readiness into a connection.
                if self.clock() >= pair.connect_until:
                    self.retire(pair, 'connect_timeout')
                    return
                if end.sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR):
                    self.retire(pair, 'connect_failed')
                    return
                need(end.sock.getpeername() == pair.route.target, 'CONNECTED_TARGET_CHANGED')
                end.connecting = False
                self.count(pair.route, 'connected')
            if mask & selectors.EVENT_WRITE and end.pending:
                try:
                    count = end.sock.send(end.pending[:IO_CHUNK])
                except BlockingIOError:
                    count = 0
                if count:
                    del end.pending[:count]
                    self.count(pair.route, 'forwarded_bytes', count)
            if mask & selectors.EVENT_READ and not end.eof:
                capacity = self.limits['pending_bytes_per_direction'] - len(other.pending)
                if capacity:
                    remaining = self.limits['forwarded_bytes_per_forwarder'] - self.totals['read_bytes']
                    try:
                        if remaining == 0:
                            value = end.sock.recv(1, socket.MSG_PEEK)
                            need(not value, 'FORWARDED_BYTE_BOUND')
                        else:
                            value = end.sock.recv(min(IO_CHUNK, capacity, remaining))
                    except BlockingIOError:
                        value = None
                    if value == b'':
                        end.eof = True
                    elif value is not None:
                        other.pending.extend(value)
                        self.count(pair.route, 'read_bytes', len(value))
        except OSError:
            self.retire(pair, 'stream_failed')
            return
        self.interest(pair)

    def step(self, maximum_wait=0.05):
        need(not self.closed and 0 <= maximum_wait <= 0.05, 'EVENT_LOOP_STATE')
        try:
            now = self.clock()
            need(now < self.until, 'WORK_DEADLINE')
            for pair in list(self.live.values()):
                if any(end.connecting for end in pair.ends) and now >= pair.connect_until:
                    self.retire(pair, 'connect_timeout')
            if self.stop_until is not None:
                if not self.live:
                    return False
                need(now < self.stop_until, 'DRAIN_DEADLINE')
            deadlines = [self.until, *(pair.connect_until for pair in self.live.values()
                                      if any(end.connecting for end in pair.ends))]
            if self.stop_until is not None:
                deadlines.append(self.stop_until)
            wait = min(maximum_wait, max(0, min(deadlines) - now))
            for key, mask in self.selector.select(wait):
                need(self.clock() < self.until, 'WORK_DEADLINE')
                need(self.stop_until is None or self.clock() < self.stop_until, 'DRAIN_DEADLINE')
                if isinstance(key.data, Route):
                    self.accept(key.data)
                else:
                    self.transfer(*key.data, mask)
            return True
        except ForwarderFailure as error:
            self.error = str(error)
            self.close()
            raise
        except OSError:
            self.error = 'EVENT_LOOP_IO_FAILURE'
            self.close()
            raise ForwarderFailure(self.error) from None

    def close(self):
        if self.closed:
            return
        if self.live and self.error is None:
            self.error = 'ACTIVE_PAIRS_CLOSED'
        self.close_listeners()
        for pair in list(self.live.values()):
            self.retire(pair)
        self.selector.close()
        self.closed = True

    def result(self):
        need(self.closed and not self.live and not self.listeners, 'SOCKET_CLOSEOUT_REQUIRED')
        need(self.totals['read_bytes'] == self.totals['forwarded_bytes'] + self.totals['discarded_bytes'],
             'STREAM_BYTE_ACCOUNTING')
        return {'schema': 'cec-fixed-tcp-forwarder-result-v1',
                'status': 'STOPPED' if self.error is None and self.stop_until is not None else 'FAIL',
                'error': self.error, 'signal_requests': self.signals,
                'duration_ns': int((self.clock() - self.started) * 1_000_000_000),
                'totals': dict(self.totals), 'peak_live_pairs': self.peak_pairs,
                'peak_pending_userspace_bytes': self.peak_pending, 'kernel_socket_buffer_max': self.socket_buffer_max,
                'routes': [{'index': row.index, 'direction': row.direction, 'service': row.service,
                            'target_operator': row.target_operator, 'counters': self.counts[row.index]}
                           for row in self.routes],
                'all_owned_sockets_closed': True, 'payload_logged': False,
                'kernel_interface_bytes': None,
                'scope': 'Forwarded application stream bytes and owned proxy sockets; not kernel TX/RX, unique traffic or delivery/finality evidence.'}


def parent_identity(expected):
    need(type(expected) is dict and set(expected) == {'pid', 'start_ticks', 'boot_id'}, 'PARENT_FIELDS')
    integer(expected['pid'], 1, 2**31 - 1, 'PARENT_IDENTITY')
    integer(expected['start_ticks'], 1, 2**64 - 1, 'PARENT_IDENTITY')
    need(os.getppid() == expected['pid'] and small('/proc/sys/kernel/random/boot_id').decode().strip() == expected['boot_id'],
         'PARENT_IDENTITY')
    fields = small(f"/proc/{expected['pid']}/stat").rsplit(b')', 1)[1].split()
    need(fields[0] not in (b'Z', b'X') and int(fields[19]) == expected['start_ticks'], 'PARENT_IDENTITY')


def input_contract(raw, expected_hash, routing):
    need(type(expected_hash) is str and re.fullmatch('[0-9a-f]{64}', expected_hash)
         and hashlib.sha256(raw).hexdigest() == expected_hash, 'INPUT_HASH')
    value = decode(raw)
    need(type(value) is dict and set(value) == {'schema', 'plan', 'participant', 'namespace', 'links',
         'parent', 'resources', 'work_seconds', 'connect_milliseconds', 'drain_milliseconds'}, 'INPUT_FIELDS')
    need(value['schema'] == 'cec-fixed-tcp-forwarder-input-v1', 'INPUT_SCHEMA')
    integer(value['work_seconds'], 1, 1250, 'WORK_BOUND')
    integer(value['connect_milliseconds'], 1, 2000, 'CONNECT_BOUND')
    integer(value['drain_milliseconds'], 1, 5000, 'DRAIN_BOUND')
    routes = participant_routes(value['plan'], value['participant'], routing)
    need(type(value['namespace']) is dict and set(value['namespace']) == {'net', 'user'}, 'NAMESPACE_FIELDS')
    for number in value['namespace'].values():
        integer(number, 1, 2**64 - 1, 'NAMESPACE_IDENTITY')
    need(type(value['links']) is dict and set(value['links']) == {'lo', 'eth0'}, 'EXPECTED_INTERFACE_SET')
    # Reuse the pinned projector's exact interface identity schema, without
    # claiming that its synthetic zero counters are actual measurements.
    roles = [row['role'] for row in value['plan']['participants']]
    fake = {'namespace': value['namespace'], 'clock': {'boot_id': '00000000-0000-0000-0000-000000000000',
            'clock_name': 'CLOCK_MONOTONIC', 'time_namespace': 1}, 'start_ns': 0, 'end_ns': 0,
            'links': {name: {'identity': item, 'counters': {key: 0 for key in routing.COUNTERS}}
                      for name, item in value['links'].items()}}
    try:
        routing.checked_snapshot(fake, value['participant'], roles)
    except (routing.RoutingFailure, KeyError, TypeError, ValueError):
        raise ForwarderFailure('EXPECTED_INTERFACE_IDENTITY') from None
    return value, routes


def terminal_output(result, binding, before, after, additional_signals):
    """Serialize fixed diagnostics with the already validated input binding."""
    value = dict(result)
    if binding is not None:
        value.update(binding)
    value.update(swap_before=before, swap_after=after, additional_signal_count=additional_signals,
                 external_process_closeout='CALLER_REQUIRED')
    return encoded(value)


def main():
    os.umask(0o077)
    started, forwarder = time.monotonic(), None
    result = {'schema': 'cec-fixed-tcp-forwarder-result-v1', 'status': 'FAIL', 'error': None}
    before = after = binding = None
    pending_signals = []
    additional_signals = 0

    def stop(number, _frame):
        nonlocal additional_signals
        if len(pending_signals) < 2:
            pending_signals.append(number)
        else:
            additional_signals += 1

    for number in (signal.SIGTERM, signal.SIGINT):
        signal.signal(number, stop)
    try:
        # A fixed invocation also keeps malformed arguments out of diagnostic
        # text. No arbitrary argument or input field is reflected on failure.
        need(len(sys.argv) == 5 and sys.argv[1] == '--input' and sys.argv[3] == '--input-sha256'
             and len(sys.argv[2]) <= 4096, 'COMMAND_ARGUMENTS')
        input_path, input_sha256 = Path(sys.argv[2]), sys.argv[4]
        need(len(os.listdir('/proc/self/task')) == 1, 'SINGLE_EVENT_LOOP_REQUIRED')
        routing = routing_module()
        raw = file_bytes(input_path.absolute(), MAX_JSON, True)
        value, routes = input_contract(raw, input_sha256, routing)
        binding = {'input_sha256': input_sha256, 'participant': value['participant'],
                   'context': value['plan']['context'], 'namespace': value['namespace']}
        until = started + value['work_seconds']
        parent_identity(value['parent'])
        before = checked_resources(value['resources'])
        address = next(row['address'] for row in value['plan']['participants'] if row['role'] == value['participant'])
        inspect_topology(value, address, until)
        need(not pending_signals and time.monotonic() < until, 'STARTUP_CANCELLED_OR_EXPIRED')
        forwarder = Forwarder(routes, value['plan']['limits'], until,
                              value['connect_milliseconds'] / 1000, value['drain_milliseconds'] / 1000)
        forwarder.start()
        print(encoded({'schema': 'cec-fixed-tcp-forwarder-ready-v1', 'input_sha256': input_sha256,
                       'participant': value['participant'], 'pid': os.getpid(),
                       'namespace': value['namespace'], 'listeners': len(routes)}).decode(), end='', flush=True)
        checked_at, handled_signals = time.monotonic(), 0
        while True:
            # Signal handlers only set flags. Socket/selector mutations occur
            # here, never reentrantly in the middle of accept/transfer/cleanup.
            while handled_signals < len(pending_signals):
                forwarder.request_stop()
                handled_signals += 1
            if not forwarder.step():
                break
            if time.monotonic() - checked_at >= 1:
                parent_identity(value['parent'])
                need(namespace_identity() == value['namespace']
                     and {name: index for index, name in socket.if_nameindex()}
                     == {name: row['ifindex'] for name, row in value['links'].items()}, 'LIVE_INTERFACE_IDENTITY')
                need(checked_resources(value['resources'])['events'] == before['events'], 'SWAP_EVENTS_CHANGED')
                checked_at = time.monotonic()
        forwarder.close()
        inspect_topology(value, address, until)
        parent_identity(value['parent'])
        after = checked_resources(value['resources'])
        need(after['events'] == before['events'], 'SWAP_EVENTS_CHANGED')
        result = forwarder.result()
    except BaseException as error:
        code = str(error) if type(error) is ForwarderFailure else 'FORWARDER_INTERNAL_FAILURE'
        if forwarder is not None:
            forwarder.error = forwarder.error or code
            forwarder.close()
            result = forwarder.result()
        result.update(status='FAIL', error=code)
    finally:
        if forwarder is not None:
            forwarder.close()
        print(terminal_output(result, binding, before, after, additional_signals).decode(), end='', flush=True)
    return 0 if result['status'] == 'STOPPED' else 1


if __name__ == '__main__':
    raise SystemExit(main())
