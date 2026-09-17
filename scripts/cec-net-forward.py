#!/usr/bin/env python3
"""Bounded, byte-transparent worker for a caller-owned isolated topology.

This is an import-only component, not a namespace or process launcher. The
caller supplies independently validated run inputs, retained namespace FDs and
the actual interface/address/route census, then owns the worker's lifetime.
There is no host mode, payload log, DNS lookup, retrying connect or protocol
decoder. Counters describe userspace forwarding, never veth or unique bytes.
"""
from __future__ import annotations

import copy
import errno
import fcntl
import importlib.util
import math
import os
from pathlib import Path
import selectors
import socket
import time


def sibling(name, filename):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).resolve().with_name(filename))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


routing = sibling('cec_forward_routing', 'cec-net-routing.py')
execution = sibling('cec_forward_exec', 'cec-net-exec.py')
MAX_SECONDS = 1800
MAX_CONNECT_SECONDS = 10
MAX_SELECT_SECONDS = 0.05
IN_PROGRESS = frozenset((errno.EINPROGRESS, errno.EWOULDBLOCK, errno.EALREADY, errno.EINTR))
REFUSALS = ('ACCEPT_ERROR', 'PAIR_LIMIT', 'SOCKET_CREATE_FAILED', 'CONNECT_ERROR',
            'CONNECT_TIMEOUT', 'READ_ERROR', 'WRITE_ERROR', 'HALF_CLOSE_ERROR')
BOUNDS = ('PAIR_LIMIT', 'ACCEPT_ATTEMPT_LIMIT', 'FORWARDED_BYTE_LIMIT', 'RUNTIME_LIMIT')
COUNTERS = ('accept_attempts', 'accepted', 'accepted_without_pair', 'pairs_started',
            'pairs_connected', 'pairs_completed', 'pairs_aborted', 'read_to_target',
            'read_to_client', 'written_to_target', 'written_to_client',
            'discarded_to_target', 'discarded_to_client', 'eof_client', 'eof_target',
            'shutdown_target_write', 'shutdown_client_write')


class ForwardFailure(Exception):
    """Only fixed public failure codes cross this boundary."""


def require(value, code):
    if not value:
        raise ForwardFailure(code)


def seconds(value, maximum, code, zero=False):
    require(type(value) in (int, float) and math.isfinite(value)
            and (0 <= value if zero else 0 < value) and value <= maximum, code)
    return float(value)


class RetainedIdentity:
    """Own duplicates only. Never close, enter or change the caller's namespaces.

    `record` is the caller's verified role/context/namespace/parent/cgroup claim.
    All four FDs must be retained from that same topology, including the outer
    namespace pair captured before unshare. The caller must freeze this module
    and both sibling sources before importing it into its worker.
    """
    def __init__(self, record, *, net_fd, user_fd, outer_net_fd, outer_user_fd):
        self.record, self.fds, self.closed = copy.deepcopy(record), {}, False
        try:
            for name, fd in (('net', net_fd), ('user', user_fd),
                             ('outer_net', outer_net_fd), ('outer_user', outer_user_fd)):
                require(type(fd) is int and fd >= 0, 'FORWARD_NAMESPACE_FD')
                self.fds[name] = os.dup(fd)
                os.set_inheritable(self.fds[name], False)
            self.process = execution.process_identity(os.getpid())
        except BaseException:
            self.close()
            raise

    def verify(self, context, role):
        require(not self.closed, 'FORWARD_IDENTITY_CLOSED')
        record = self.record
        require(type(record) is dict and set(record) == {
            'role', 'context', 'namespace', 'outer_namespace', 'parent', 'cgroup'},
            'FORWARD_IDENTITY_FIELDS')
        require(record['role'] == role and record['context'] == context,
                'FORWARD_CONTEXT_CHANGED')
        for key in ('namespace', 'outer_namespace'):
            require(type(record[key]) is dict and set(record[key]) == {'net', 'user'}
                    and all(type(v) is int and 0 < v < 2**64 for v in record[key].values()),
                    'FORWARD_NAMESPACE_CLAIM')
        parent = record['parent']
        require(type(parent) is dict and set(parent) == {'pid', 'start_ticks'}
                and type(parent['pid']) is int and 1 < parent['pid'] < 2**31
                and type(parent['start_ticks']) is int and parent['start_ticks'] > 0,
                'FORWARD_PARENT_CLAIM')
        current = []
        try:
            for kind in ('net', 'user'):
                expected = execution.namespace_identity(self.fds[kind], kind, record['namespace'][kind])
                outer = execution.namespace_identity(self.fds['outer_' + kind], kind,
                                                     record['outer_namespace'][kind])
                require(expected != outer, 'FORWARD_ISOLATION_REQUIRED')
                fd = os.open('/proc/self/ns/' + kind, os.O_RDONLY | os.O_CLOEXEC)
                current.append(fd)
                require(execution.namespace_identity(fd, kind) == expected,
                        'FORWARD_NAMESPACE_CHANGED')
            owner = fcntl.ioctl(self.fds['net'], 0xB701)
            current.append(owner)
            require(execution.namespace_identity(owner, 'user') == record['namespace']['user'],
                    'FORWARD_NAMESPACE_OWNER')
            require(execution.small('/proc/self/uid_map').split() == [str(os.getuid()).encode()] * 2 + [b'1']
                    and execution.small('/proc/self/gid_map').split() == [str(os.getgid()).encode()] * 2 + [b'1']
                    and os.getuid() == os.geteuid() and os.getgid() == os.getegid(),
                    'FORWARD_IDENTITY_MAPPING')
            require(len(os.listdir('/proc/self/task')) == 1, 'FORWARD_SINGLE_THREAD_REQUIRED')
            actual = execution.process_identity(os.getpid())
            retained_parent = execution.process_identity(parent['pid'])
            require(actual['pid'] == self.process['pid'] and actual['start_ticks'] == self.process['start_ticks']
                    and actual['parent_pid'] == parent['pid'] and os.getppid() == parent['pid']
                    and retained_parent['start_ticks'] == parent['start_ticks']
                    and retained_parent['state'] not in ('Z', 'X'), 'FORWARD_PARENT_CHANGED')
            require(record['cgroup'] == execution.cgroup(), 'FORWARD_CGROUP_CHANGED')
            group = Path('/sys/fs/cgroup') / record['cgroup'].lstrip('/')
            require(execution.small(group / 'memory.swap.max', 64).strip() == b'0'
                    and execution.small(group / 'memory.swap.current', 64).strip() == b'0',
                    'FORWARD_ZERO_SWAP_REQUIRED')
            status = dict(line.split(':', 1) for line in execution.small('/proc/self/status').decode().splitlines() if ':' in line)
            require(status.get('NoNewPrivs', '').strip() == '1'
                    and all(int(status[key].strip(), 16) == 0 for key in ('CapInh', 'CapPrm', 'CapEff', 'CapAmb')),
                    'FORWARD_CAPABILITIES_REMAIN')
        except ForwardFailure:
            raise
        except (OSError, ValueError, KeyError, execution.ExecFailure):
            raise ForwardFailure('FORWARD_KERNEL_IDENTITY_REFUSED') from None
        finally:
            for fd in current:
                os.close(fd)

    def close(self):
        failed = False
        for fd in self.fds.values():
            try:
                os.close(fd)
            except OSError:
                failed = True
        self.fds.clear()
        self.closed = True
        return not failed


class Pair:
    def __init__(self, number, route, client, target, deadline):
        self.number, self.route = number, route
        self.sockets = (client, target)
        # Buffer i contains bytes read from socket i, destined for socket 1-i.
        self.pending = (bytearray(), bytearray())
        self.eof, self.half_closed = [False, False], [False, False]
        self.connecting, self.connect_deadline, self.closed = True, deadline, False


class Forwarder:
    """One namespace, all its canonical routes, one bounded selector loop.

    Pair/attempt/byte caps apply across every route, not independently per port.
    Call open only after the topology census. run owns only sockets and the
    supplied RetainedIdentity duplicates; its caller owns signals, process,
    namespace handles, result persistence and the outer service watchdog.
    """
    def __init__(self, plan, context, roster, role, identity, *, max_seconds, connect_timeout):
        try:
            self.plan = routing.validate_route_plan(plan, context, roster)
        except routing.RoutingFailure:
            raise ForwardFailure('FORWARD_ROUTE_PLAN_REFUSED') from None
        require(type(identity) is RetainedIdentity and role in [x['role'] for x in self.plan['participants']],
                'FORWARD_ROLE_OR_IDENTITY')
        self.role, self.identity = role, identity
        self.max_seconds = seconds(max_seconds, MAX_SECONDS, 'FORWARD_RUNTIME_BOUND')
        self.connect_timeout = seconds(connect_timeout, MAX_CONNECT_SECONDS, 'FORWARD_CONNECT_BOUND')
        self.routes = [r for r in self.plan['routes'] if r['namespace'] == role]
        self.limits = self.plan['limits']
        self.selector, self.listeners, self.pairs = None, {}, {}
        self.rows = [{**copy.deepcopy(route), 'counters': dict.fromkeys(COUNTERS, 0),
                      'refusals': dict.fromkeys(REFUSALS, 0)} for route in self.routes]
        self.bounds = dict.fromkeys(BOUNDS, 0)
        self.accept_attempts = self.written = self.next_pair = self.peak_pairs = self.peak_pending = 0
        self.started_ns = self.ended_ns = self.deadline = None
        self.state, self.stop_reason, self.close_errors = 'PREPARED', None, 0

    def _verify(self):
        self.identity.verify(self.plan['context'], self.role)

    def _bound(self, code):
        if not self.bounds[code]:
            self.bounds[code] = 1
        self.stop_reason = self.stop_reason or code

    def _time_left(self):
        value = self.deadline - time.monotonic()
        if value <= 0:
            self._bound('RUNTIME_LIMIT')
        return max(0, value)

    @staticmethod
    def _address(text):
        host, port = text.split(':')
        require(host == '127.0.0.1' or host.startswith('172.28.99.'), 'FORWARD_LITERAL_ADDRESS')
        socket.inet_pton(socket.AF_INET, host)
        return host, int(port)

    def open(self):
        require(self.state == 'PREPARED', 'FORWARD_OPEN_ONCE')
        self.started_ns = time.monotonic_ns()
        self.deadline = time.monotonic() + self.max_seconds
        try:
            # Every plan, namespace and cgroup check precedes even socket().
            self._verify()
            self.selector = selectors.DefaultSelector()
            for number, route in enumerate(self.routes):
                require(self._time_left() > 0, 'FORWARD_OPEN_DEADLINE')
                self._verify()
                listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                self.listeners[listener] = number  # Ownership before bind/register.
                listener.setblocking(False)
                listener.bind(self._address(route['listen']))
                listener.listen(self.limits['live_pairs_per_forwarder'])
                self.selector.register(listener, selectors.EVENT_READ, ('listen', number))
            self.state = 'OPEN'
            return self
        except BaseException as error:
            self.stop_reason = self.stop_reason or 'OPEN_REFUSED'
            self.close()
            if isinstance(error, ForwardFailure):
                raise
            if not isinstance(error, Exception):
                raise
            raise ForwardFailure('FORWARD_LISTENER_SETUP_REFUSED') from None

    def _refuse(self, route, code):
        self.rows[route]['refusals'][code] += 1

    def _count(self, pair, key, amount=1):
        self.rows[pair.route]['counters'][key] += amount

    def _unregister(self, stream):
        if self.selector is not None:
            try:
                self.selector.unregister(stream)
            except KeyError:
                pass
            except (OSError, ValueError):
                self.close_errors += 1

    def _close_socket(self, stream):
        self._unregister(stream)
        try:
            stream.close()
        except OSError:
            self.close_errors += 1

    def _finish(self, pair, complete=False):
        if pair.closed:
            return
        pair.closed = True
        for side, suffix in enumerate(('target', 'client')):
            self._count(pair, 'discarded_to_' + suffix, len(pair.pending[side]))
            pair.pending[side].clear()
        self._count(pair, 'pairs_completed' if complete else 'pairs_aborted')
        for stream in pair.sockets:
            self._close_socket(stream)
        self.pairs.pop(pair.number, None)

    def _interest(self, pair):
        if pair.closed:
            return
        for side, stream in enumerate(pair.sockets):
            mask = 0
            if side == 1 and pair.connecting:
                mask = selectors.EVENT_WRITE
            else:
                if not pair.eof[side] and len(pair.pending[side]) < self.limits['pending_bytes_per_direction']:
                    mask |= selectors.EVENT_READ
                if pair.pending[1 - side] and not pair.connecting:
                    mask |= selectors.EVENT_WRITE
            try:
                key = self.selector.get_key(stream)
            except KeyError:
                key = None
            if mask:
                if key is None:
                    self.selector.register(stream, mask, ('pair', pair.number, side))
                elif key.events != mask:
                    self.selector.modify(stream, mask, key.data)
            elif key is not None:
                self.selector.unregister(stream)

    def _accept(self, listener, route):
        if self.accept_attempts >= self.limits['accept_attempts_per_forwarder']:
            self._bound('ACCEPT_ATTEMPT_LIMIT')
            return
        self.accept_attempts += 1
        counters = self.rows[route]['counters']
        counters['accept_attempts'] += 1
        if self.accept_attempts == self.limits['accept_attempts_per_forwarder']:
            self._bound('ACCEPT_ATTEMPT_LIMIT')
        try:
            client, _address = listener.accept()
        except (BlockingIOError, InterruptedError):
            return
        except OSError:
            self._refuse(route, 'ACCEPT_ERROR')
            return
        counters['accepted'] += 1
        target = None
        pair = None
        try:
            if len(self.pairs) >= self.limits['live_pairs_per_forwarder']:
                self._refuse(route, 'PAIR_LIMIT')
                self._bound('PAIR_LIMIT')
                return
            self._verify()
            if not self._time_left():
                return
            client.setblocking(False)
            target = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            target.setblocking(False)
            self.next_pair += 1
            pair = Pair(self.next_pair, route, client, target,
                        min(self.deadline, time.monotonic() + self.connect_timeout))
            self.pairs[pair.number] = pair
            counters['pairs_started'] += 1
            self.peak_pairs = max(self.peak_pairs, len(self.pairs))
            result = target.connect_ex(self._address(self.routes[route]['target']))
            if result == 0:
                pair.connecting = False
                counters['pairs_connected'] += 1
            elif result not in IN_PROGRESS:
                self._refuse(route, 'CONNECT_ERROR')
                self._finish(pair)
            self._interest(pair)
        except OSError:
            self._refuse(route, 'SOCKET_CREATE_FAILED')
            self.stop_reason = self.stop_reason or 'SOCKET_CREATE_FAILED'
            if pair is not None:
                self._finish(pair)
        finally:
            if pair is None:
                counters['accepted_without_pair'] += 1
                self._close_socket(client)
                if target is not None:
                    self._close_socket(target)

    def _write(self, pair, destination):
        origin = 1 - destination
        pending = pair.pending[origin]
        if not pending:
            return
        left = self.limits['forwarded_bytes_per_forwarder'] - self.written
        if left <= 0:
            self._bound('FORWARDED_BYTE_LIMIT')
            return
        view = memoryview(pending)[:left]
        failed = False
        try:
            count = pair.sockets[destination].send(view)
        except (BlockingIOError, InterruptedError):
            return
        except OSError:
            failed = True
        finally:
            # No buffer clear/resize may retain a live view, including errors.
            view.release()
        if failed:
            self._refuse(pair.route, 'WRITE_ERROR')
            self._finish(pair)
            return
        if count <= 0:
            self._refuse(pair.route, 'WRITE_ERROR')
            self._finish(pair)
            return
        require(count <= len(pending) and count <= left, 'FORWARD_SEND_COUNT')
        del pending[:count]
        self.written += count
        self._count(pair, 'written_to_' + ('target' if origin == 0 else 'client'), count)
        if self.written == self.limits['forwarded_bytes_per_forwarder']:
            self._bound('FORWARDED_BYTE_LIMIT')

    def _read(self, pair, origin):
        room = self.limits['pending_bytes_per_direction'] - len(pair.pending[origin])
        if pair.eof[origin] or room <= 0:
            return
        try:
            raw = pair.sockets[origin].recv(room)
        except (BlockingIOError, InterruptedError):
            return
        except OSError:
            self._refuse(pair.route, 'READ_ERROR')
            self._finish(pair)
            return
        if raw:
            require(len(raw) <= room, 'FORWARD_RECEIVE_COUNT')
            pair.pending[origin].extend(raw)
            self._count(pair, 'read_to_' + ('target' if origin == 0 else 'client'), len(raw))
            self.peak_pending = max(self.peak_pending, sum(sum(map(len, p.pending)) for p in self.pairs.values()))
        else:
            pair.eof[origin] = True
            self._count(pair, 'eof_' + ('client' if origin == 0 else 'target'))

    def _half_close(self, pair):
        if pair.closed or pair.connecting:
            return
        for origin in (0, 1):
            if pair.eof[origin] and not pair.pending[origin] and not pair.half_closed[origin]:
                try:
                    pair.sockets[1 - origin].shutdown(socket.SHUT_WR)
                except OSError:
                    self._refuse(pair.route, 'HALF_CLOSE_ERROR')
                    self._finish(pair)
                    return
                pair.half_closed[origin] = True
                self._count(pair, 'shutdown_' + ('target' if origin == 0 else 'client') + '_write')
        if all(pair.half_closed):
            self._finish(pair, complete=True)

    def step(self, timeout=MAX_SELECT_SECONDS):
        require(self.state == 'OPEN', 'FORWARD_NOT_OPEN')
        timeout = seconds(timeout, MAX_SELECT_SECONDS, 'FORWARD_SELECT_BOUND', zero=True)
        try:
            self._verify()
            if not self._time_left() or self.stop_reason:
                self.close()
                return False
            for pair in list(self.pairs.values()):
                if pair.connecting and time.monotonic() >= pair.connect_deadline:
                    self._refuse(pair.route, 'CONNECT_TIMEOUT')
                    self._finish(pair)
            wait = min(timeout, self._time_left())
            deadlines = [p.connect_deadline for p in self.pairs.values() if p.connecting]
            if deadlines:
                wait = min(wait, max(0, min(deadlines) - time.monotonic()))
            events = self.selector.select(wait)
            for key, mask in events:
                if not self._time_left() or self.stop_reason:
                    break
                if key.data[0] == 'listen':
                    self._accept(key.fileobj, key.data[1])
                    continue
                _, number, side = key.data
                pair = self.pairs.get(number)
                if pair is None:
                    continue
                if side == 1 and pair.connecting:
                    if time.monotonic() >= pair.connect_deadline:
                        self._refuse(pair.route, 'CONNECT_TIMEOUT')
                        self._finish(pair)
                        continue
                    if pair.sockets[1].getsockopt(socket.SOL_SOCKET, socket.SO_ERROR):
                        self._refuse(pair.route, 'CONNECT_ERROR')
                        self._finish(pair)
                        continue
                    pair.connecting = False
                    self._count(pair, 'pairs_connected')
                if mask & selectors.EVENT_WRITE and not pair.connecting:
                    self._write(pair, side)
                if not pair.closed and not self.stop_reason and mask & selectors.EVENT_READ:
                    self._read(pair, side)
                self._half_close(pair)
                self._interest(pair)
            if not self._time_left() or self.stop_reason:
                self.close()
                return False
            return True
        except BaseException:
            self.stop_reason = self.stop_reason or 'FORWARD_RUNTIME_REFUSED'
            self.close()
            raise

    def run(self, stop_requested):
        require(callable(stop_requested), 'FORWARD_STOP_CALLBACK')
        try:
            self.open()
            while self.state == 'OPEN':
                stopping = stop_requested()
                require(type(stopping) is bool, 'FORWARD_STOP_VALUE')
                if stopping:
                    self.close('CALLER_STOP')
                    break
                self.step()
        except BaseException:
            self.stop_reason = self.stop_reason or 'FORWARD_CALLER_LOOP_FAILED'
            raise
        finally:
            self.close()
        return self.snapshot()

    def close(self, reason='CALLER_STOP'):
        require(reason == 'CALLER_STOP', 'FORWARD_CLOSE_REASON')
        if self.state == 'CLOSED':
            return
        self.stop_reason = self.stop_reason or reason
        for listener in list(self.listeners):
            self._close_socket(listener)
        self.listeners.clear()
        for pair in list(self.pairs.values()):
            self._finish(pair)
        if self.selector is not None:
            try:
                self.selector.close()
            except OSError:
                self.close_errors += 1
        if not self.identity.close():
            self.close_errors += 1
        self.state, self.ended_ns = 'CLOSED', time.monotonic_ns()

    def snapshot(self):
        rows = copy.deepcopy(self.rows)
        for index, row in enumerate(rows):
            pairs = [p for p in self.pairs.values() if p.route == index]
            row['live_pairs'] = len(pairs)
            row['pending_to_target'] = sum(len(p.pending[0]) for p in pairs)
            row['pending_to_client'] = sum(len(p.pending[1]) for p in pairs)
        limited = any(self.bounds.values())
        refused = any(any(row['refusals'].values()) for row in rows)
        unsent = sum(row['counters']['discarded_to_target'] + row['counters']['discarded_to_client'] for row in rows)
        status = self.state
        if status == 'CLOSED':
            status = ('LIMIT_REACHED' if limited else 'FAILED' if self.close_errors or self.stop_reason != 'CALLER_STOP'
                      else 'STOPPED_WITH_REFUSALS_OR_UNSENT' if refused or unsent else 'STOPPED')
        return {'schema': 'cec-isolated-forwarder-v1', 'context': copy.deepcopy(self.plan['context']),
                'role': self.role, 'namespace': copy.deepcopy(self.identity.record['namespace']),
                'status': status, 'stop_reason': self.stop_reason, 'bounds_reached': dict(self.bounds),
                'limits': copy.deepcopy(self.limits), 'max_seconds': self.max_seconds,
                'connect_timeout_seconds': self.connect_timeout, 'clock': 'CLOCK_MONOTONIC',
                'start_ns': self.started_ns, 'end_ns': self.ended_ns, 'routes': rows,
                'accept_attempts': self.accept_attempts, 'forwarded_bytes': self.written,
                'read_payload_bound_from_plan': self.limits['forwarded_bytes_per_forwarder']
                    + 2 * self.limits['pending_bytes_per_direction'] * self.limits['accept_attempts_per_forwarder'],
                'peak_live_pairs': self.peak_pairs, 'peak_pending_payload_bytes': self.peak_pending,
                'close_errors': self.close_errors, 'owned_listeners_remaining': len(self.listeners),
                'owned_pairs_remaining': len(self.pairs), 'payload_logged': False,
                'complete_transport': None, 'kernel_or_unique_bytes': None,
                'scope': 'Actual send/recv return counts at this worker only; not native acceptance or veth totals.'}


if __name__ == '__main__':
    # No argv can enable listeners outside the verified caller-owned lifecycle.
    raise SystemExit('FORWARDER_REQUIRES_OWNED_TOPOLOGY_CALLER')
