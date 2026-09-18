#!/usr/bin/env python3
"""Test-only, one-release gate over exact qualified CEC peer routes.

No namespace creation, child process, dynamic destination, protocol operation,
payload inspection or release API. The immutable input is owned and hashed by
the caller. All ordinary socket transfer remains in the pinned forwarder.
Importing this module defines helpers only; main performs runtime validation.
"""
from __future__ import annotations

from dataclasses import dataclass
import errno
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import socket
import stat
import sys
import time
import types

ROOT = Path(os.environ.get('CEC_LAB_REPOSITORY', str(Path(__file__).resolve().parents[1]))).resolve()
FORWARDER_SHA256 = '71260d5f5645c6fe4533926f85246f960e09defaad222813352ee81d597ebc9e'
ROUTING_SHA256 = '4c430aed5a380acdcdc482ae1a8064b437bafe5eff816813bf9fc40a549418d1'
MAX_JSON = 256 * 1024
MAX_OUTPUT = 256 * 1024
MAX_CONNECTIONS = 256
NANOSECONDS = 1_000_000_000


class GateFailure(Exception):
    pass


def need(value, code):
    if not value:
        raise GateFailure(code)


def canonical(value, maximum=MAX_JSON):
    raw = (json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False) + '\n').encode()
    need(len(raw) <= maximum, 'GATE_JSON_BOUND')
    return raw


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def forwarder_module():
    """Load exact public source without changing the original module/file."""
    path = ROOT / 'scripts/cec-net-forwarder.py'
    need(path.resolve(strict=True) == path, 'GATE_FORWARDER_CANONICAL_SOURCE')
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        need(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
             and 0 < before.st_size <= MAX_JSON, 'GATE_FORWARDER_SOURCE_BOUND')
        blocks, total = [], 0
        while total < before.st_size:
            block = os.read(fd, min(65536, before.st_size - total))
            need(block, 'GATE_FORWARDER_SOURCE_CHANGED')
            blocks.append(block)
            total += len(block)
        fields = lambda row: (row.st_dev, row.st_ino, row.st_mode, row.st_uid, row.st_nlink,
                              row.st_size, row.st_mtime_ns, row.st_ctime_ns)
        raw = b''.join(blocks)
        need(not os.read(fd, 1) and fields(before) == fields(os.fstat(fd)) == fields(path.lstat())
             and hashlib.sha256(raw).hexdigest() == FORWARDER_SHA256, 'GATE_FORWARDER_SOURCE_PIN')
    finally:
        os.close(fd)
    name = 'cec_delivery_gate_qualified_forwarder'
    need(name not in sys.modules, 'GATE_FORWARDER_MODULE_ALREADY_LOADED')
    module = types.ModuleType(name)
    module.__file__ = str(path)
    sys.modules[name] = module  # Required by dataclasses; never a __main__ import.
    try:
        exec(compile(raw, str(path), 'exec'), module.__dict__)
        need(module.ROUTING_SHA256 == ROUTING_SHA256, 'GATE_ROUTING_SOURCE_PIN')
    except BaseException:
        del sys.modules[name]
        raise
    return module


def clock_identity():
    # Same CLOCK_MONOTONIC/boot/time-namespace context used by namespace records.
    with open('/proc/sys/kernel/random/boot_id', 'rb') as stream:
        raw = stream.read(65)
    need(len(raw) <= 64, 'GATE_CLOCK_IDENTITY_BOUND')
    boot = raw.decode('ascii').strip()
    need(re.fullmatch('[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}', boot), 'GATE_BOOT_ID')
    fd = os.open('/proc/self/ns/time', os.O_RDONLY | os.O_CLOEXEC)
    try:
        namespace = os.fstat(fd).st_ino
    finally:
        os.close(fd)
    return (boot, 'CLOCK_MONOTONIC', namespace)


@dataclass(frozen=True)
class Policy:
    route_indices: tuple[int, ...]
    clock: tuple[str, str, int]
    start_ns: int
    release_ns: int
    end_ns: int
    max_connections: int
    plan_sha256: str
    context_sha256: str
    declaration_sha256: str


def input_contract(raw, expected_hash, forwarder, routing, now_ns, actual_clock):
    """Validate the unchanged forwarder input plus a finite immutable gate."""
    f = forwarder
    f.need(type(expected_hash) is str and re.fullmatch('[0-9a-f]{64}', expected_hash)
           and hashlib.sha256(raw).hexdigest() == expected_hash, 'GATE_INPUT_HASH')
    value = f.decode(raw)
    f.need(type(value) is dict and set(value) == {'schema', 'forwarder', 'forwarder_sha256', 'gate'}
           and value['schema'] == 'cec-fixed-cec-delivery-gate-input-v1', 'GATE_INPUT_FIELDS')
    base_raw = canonical(value['forwarder'])
    base, routes = f.input_contract(base_raw, value['forwarder_sha256'], routing)
    gate = value['gate']
    fields = {'route_indices', 'clock', 'start_ns', 'release_ns', 'end_ns', 'max_connections',
              'plan_sha256', 'context'}
    f.need(type(gate) is dict and set(gate) == fields, 'GATE_DECLARATION_FIELDS')
    f.need(gate['plan_sha256'] == digest(base['plan']) and gate['context'] == base['plan']['context']
           and gate['context']['mode'] == 'cec', 'GATE_ROUTE_PLAN_CONTEXT')
    indexes = gate['route_indices']
    f.need(type(indexes) is list and 1 <= len(indexes) <= f.MAX_LISTENERS
           and all(type(index) is int for index in indexes)
           and indexes == sorted(set(indexes)), 'GATE_ROUTE_INDEX_LIST')
    local = {route.index: route for route in routes}
    f.need(all(index in local and local[index].service == 'cec_peer' for index in indexes),
           'GATE_ONLY_EXACT_LOCAL_CEC_PEER_ROUTES')
    context = gate['clock']
    f.need(type(context) is dict and set(context) == {'boot_id', 'clock_name', 'time_namespace'},
           'GATE_CLOCK_FIELDS')
    clock = (context['boot_id'], context['clock_name'], context['time_namespace'])
    f.need(type(clock[0]) is str and re.fullmatch('[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}', clock[0])
           and clock[1] == 'CLOCK_MONOTONIC' and type(clock[2]) is int and 1 <= clock[2] <= 2**64 - 1
           and clock == actual_clock and clock[0] == base['parent']['boot_id'], 'GATE_CLOCK_CONTEXT')
    for field in ('start_ns', 'release_ns', 'end_ns'):
        f.integer(gate[field], 1, 2**64 - 1, 'GATE_TIME_INTEGER')
    f.integer(gate['max_connections'], 1, MAX_CONNECTIONS, 'GATE_CONNECTION_CENSUS_BOUND')
    f.need(type(now_ns) is int and gate['start_ns'] <= now_ns < gate['release_ns'] < gate['end_ns']
           and gate['end_ns'] - gate['start_ns'] <= base['work_seconds'] * NANOSECONDS,
           'GATE_ORIGINAL_WORK_DEADLINE')
    policy = Policy(tuple(indexes), clock, gate['start_ns'], gate['release_ns'], gate['end_ns'],
                    gate['max_connections'], gate['plan_sha256'], digest(gate['context']), digest(gate))
    return base, routes, policy


def release_record(forwarder, input_sha256, base):
    """Actual one-shot gate transition, emitted on its retained control pipe.

    No scheduled-time inference: called synchronously by advance after the
    transition and before any released connection can be admitted.
    """
    policy = forwarder.policy
    need(forwarder.released_ns is not None, 'GATE_RELEASE_EVENT_BEFORE_TRANSITION')
    with open('/proc/self/stat', 'rb') as stream:
        raw = stream.read(4097)
    need(len(raw) <= 4096, 'GATE_PROCESS_IDENTITY_BOUND')
    fields = raw[raw.rfind(b')') + 2:].split()
    return {'schema': 'cec-fixed-cec-delivery-gate-release-v1',
        'input_sha256': input_sha256, 'participant': base['participant'],
        'namespace': base['namespace'], 'context': base['plan']['context'],
        'process': {'pid': os.getpid(), 'start_ticks': int(fields[19]), 'boot_id': policy.clock[0]},
        'gate_declaration_sha256': policy.declaration_sha256,
        'route_plan_sha256': policy.plan_sha256, 'context_sha256': policy.context_sha256,
        'route_indices': list(policy.route_indices),
        'clock': dict(zip(('boot_id', 'clock_name', 'time_namespace'), policy.clock)),
        'start_ns': policy.start_ns, 'scheduled_release_ns': policy.release_ns,
        'end_ns': policy.end_ns, 'actual_release_ns': forwarder.released_ns,
        'release_count': 1, 'events': [dict(row) for row in forwarder.events],
        'blocked_connections': [dict(row) for row in forwarder.connections
            if row['route_index'] in policy.route_indices and row['phase'] == 'BLOCKED']}


def gate_class(forwarder):
    """Subclass only connection admission and gate checks around qualified IO."""
    f, base = forwarder, forwarder.Forwarder

    class DeliveryGate(base):
        def __init__(self, routes, limits, until, policy, connect_seconds=2, drain_seconds=2,
                     clock_ns=time.monotonic_ns, context=clock_identity, release_event=None):
            f.need(type(policy) is Policy and type(policy.route_indices) is tuple
                   and 1 <= len(policy.route_indices) <= f.MAX_LISTENERS
                   and all(type(index) is int for index in policy.route_indices)
                   and policy.route_indices == tuple(sorted(set(policy.route_indices)))
                   and type(policy.max_connections) is int and 1 <= policy.max_connections <= MAX_CONNECTIONS,
                   'GATE_FROZEN_POLICY')
            by_index = {route.index: route for route in routes}
            f.need(all(index in by_index and by_index[index].service == 'cec_peer'
                       for index in policy.route_indices), 'GATE_LOCAL_ROUTE_IDENTITY')
            self.policy, self.clock_ns, self.clock_context = policy, clock_ns, context
            self.release_event = release_event
            now = clock_ns()
            f.need(type(now) is int and policy.start_ns <= now < policy.release_ns < policy.end_ns
                   and context() == policy.clock, 'GATE_INITIAL_CLOCK_CONTEXT')
            self.gated = frozenset(policy.route_indices)
            self.released_ns, self.last_ns = None, now
            self.connections, self.pair_ids = [], {}
            self.blocked_accepts, self.blocked_live_pairs, self.untracked_closed = 0, 0, 0
            self.events = [{'event': 'ARMED', 'observed_ns': now}]
            base.__init__(self, routes, limits, min(until, policy.end_ns / NANOSECONDS),
                          connect_seconds, drain_seconds, clock=lambda: clock_ns() / NANOSECONDS)

        def advance(self):
            now = self.clock_ns()
            f.need(type(now) is int and now >= self.last_ns, 'GATE_MONOTONIC_CLOCK_REGRESSED')
            self.last_ns = now
            f.need(now < self.policy.end_ns and now / NANOSECONDS < self.until, 'GATE_WORK_DEADLINE')
            f.need(self.clock_context() == self.policy.clock, 'GATE_LIVE_CLOCK_CONTEXT')
            for pair in list(self.live.values()):
                if id(pair) not in self.pair_ids:
                    self.retire(pair)
            if self.untracked_closed:
                self.close()
                raise f.ForwarderFailure('GATE_PAIR_IDENTITY_MISSING')
            if self.released_ns is None:
                # Never let an existing selected stream or its queued bytes
                # cross the blocked interval or release boundary.
                for pair in list(self.live.values()):
                    if pair.route.index in self.gated:
                        self.blocked_live_pairs += 1
                        row = self.pair_ids.get(id(pair))
                        if row is not None:
                            row['disposition'] = 'GATE_BLOCKED_LIVE_PAIR'
                        self.retire(pair)
                if now >= self.policy.release_ns and self.stop_until is None:
                    self.released_ns = now
                    self.events.append({'event': 'RELEASED', 'observed_ns': now})
                    if self.release_event is not None:
                        self.release_event(self)
            return now

        def accept(self, route):
            # Qualified accept algorithm with one rejection branch *before*
            # any outgoing socket/connect/read, plus bounded identity rows.
            listener = self.listeners.get(route.index)
            if listener is None:
                return
            for _ in range(8):
                self.advance()
                f.need(self.totals['accept_attempts'] < self.limits['accept_attempts_per_forwarder'], 'ACCEPT_BOUND')
                f.need(len(self.connections) < self.policy.max_connections, 'GATE_CONNECTION_CENSUS_BOUND')
                self.count(route, 'accept_attempts')
                try:
                    incoming, address = listener.accept()
                except BlockingIOError:
                    return
                row = {'id': len(self.connections) + 1, 'route_index': route.index,
                       'accepted_ns': self.clock_ns(), 'phase': 'BLOCKED' if self.released_ns is None else 'RELEASED',
                       'paired': False, 'disposition': 'ACCEPTED', 'closed': False, 'closed_ns': None}
                self.connections.append(row)
                self.count(route, 'accepted')
                outgoing, retained = None, False
                try:
                    if address[0] not in route.allowed_peers:
                        self.count(route, 'peer_rejected')
                        row['disposition'] = 'PEER_REJECTED'
                        continue
                    if route.index in self.gated and self.released_ns is None:
                        self.blocked_accepts += 1
                        row['disposition'] = 'GATE_BLOCKED_WITHOUT_PAYLOAD_READ'
                        continue
                    f.need(len(self.live) < self.limits['live_pairs_per_forwarder'], 'CONNECTION_BOUND')
                    self.tune(incoming)
                    outgoing = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    self.tune(outgoing)
                    outgoing.bind((route.source_ip, 0))
                    connect_started = self.clock()
                    code = outgoing.connect_ex(route.target)
                    if code not in (0, errno.EINPROGRESS, errno.EWOULDBLOCK, errno.EALREADY):
                        self.count(route, 'connect_failed')
                        row['disposition'] = 'CONNECT_FAILED'
                        continue
                    pair = f.Pair(route, (f.End(incoming), f.End(outgoing, code != 0)),
                                  min(self.until, connect_started + self.connect_seconds))
                    self.live[id(pair)], self.pair_ids[id(pair)] = pair, row
                    retained, row['paired'], row['disposition'] = True, True, 'FORWARDING_PAIR'
                    self.peak_pairs = max(self.peak_pairs, len(self.live))
                    if self.clock() >= pair.connect_until:
                        self.retire(pair, 'connect_timeout')
                        continue
                    if code == 0:
                        f.need(outgoing.getpeername() == route.target, 'CONNECTED_TARGET_CHANGED')
                        self.count(route, 'connected')
                    self.interest(pair)
                finally:
                    if not retained:
                        incoming.close()
                        if outgoing is not None:
                            outgoing.close()
                        if row['disposition'] == 'ACCEPTED':
                            row['disposition'] = 'ACCEPT_REFUSED_OR_FAILED'
                        row.update(closed=True, closed_ns=self.clock_ns())

        def retire(self, pair, counter=None):
            if id(pair) not in self.live:
                return
            row = self.pair_ids.pop(id(pair), None)
            if row is None:
                self.untracked_closed += 1
                self.error = self.error or 'GATE_PAIR_IDENTITY_MISSING'
            base.retire(self, pair, counter)
            if row is not None:
                reason = counter.upper() if counter else (
                    row['disposition'] if row['disposition'].startswith('GATE_') else 'CLOSED')
                row.update(disposition=reason, closed=True, closed_ns=self.clock_ns())

        def transfer(self, pair, position, mask):
            self.advance()
            if id(pair) in self.live:
                base.transfer(self, pair, position, mask)

        def step(self, maximum_wait=0.05):
            try:
                f.need(not self.closed and 0 <= maximum_wait <= 0.05, 'EVENT_LOOP_STATE')
                self.advance()
                if self.released_ns is None:
                    maximum_wait = min(maximum_wait, max(0, (self.policy.release_ns - self.last_ns) / NANOSECONDS))
                return base.step(self, maximum_wait)
            except (f.ForwarderFailure, GateFailure) as error:
                code = str(error) if re.fullmatch('[A-Z][A-Z0-9_]{0,127}', str(error)) else 'GATE_OR_FORWARDER_REFUSAL'
                self.error = self.error or code
                self.close()
                raise
            except OSError:
                self.error = self.error or 'GATE_CONTEXT_IO_FAILURE'
                self.close()
                raise f.ForwarderFailure(self.error) from None

        def result(self):
            value = base.result(self)
            identities_closed = (not self.pair_ids and self.untracked_closed == 0
                                 and len(self.connections) == self.totals['accepted']
                                 and all(row['closed'] for row in self.connections))
            complete = self.released_ns is not None and identities_closed
            if not complete:
                value.update(status='FAIL', error=value['error'] or 'GATE_RELEASE_OR_CONNECTION_CLOSEOUT_INCOMPLETE')
            value.update(schema='cec-fixed-cec-delivery-gate-result-v1', gate={
                'declaration_sha256': self.policy.declaration_sha256, 'plan_sha256': self.policy.plan_sha256,
                'context_sha256': self.policy.context_sha256, 'route_indices': list(self.policy.route_indices),
                'clock': dict(zip(('boot_id', 'clock_name', 'time_namespace'), self.policy.clock)),
                'start_ns': self.policy.start_ns, 'release_ns': self.policy.release_ns, 'end_ns': self.policy.end_ns,
                'actual_release_ns': self.released_ns, 'release_count': int(self.released_ns is not None),
                'max_connections': self.policy.max_connections, 'blocked_accepts': self.blocked_accepts,
                'blocked_live_pairs_closed': self.blocked_live_pairs, 'untracked_pairs_closed': self.untracked_closed,
                'connections': self.connections, 'events': self.events,
                'all_accepted_connection_identities_closed': identities_closed,
                'blocked_unread_kernel_payload_bytes': None,
                'scope': 'Selected CEC peer TCP connections are rejected without payload reads or outgoing connects until one declared release. Unread kernel bytes are unmeasured. Userspace pending bytes closed at the gate remain discarded, never delivered. Opaque stream counters are not peer delivery, physical interface bytes, certificates, finality or protocol unlocking.'})
            return value

    return DeliveryGate


def main():
    os.umask(0o077)
    sys.dont_write_bytecode = True
    started, forwarder, f = time.monotonic(), None, None
    result = {'schema': 'cec-fixed-cec-delivery-gate-result-v1', 'status': 'FAIL', 'error': None}
    before = after = None
    pending, additional = [], 0

    def stop(number, _frame):
        nonlocal additional
        if len(pending) < 2:
            pending.append(number)
        else:
            additional += 1

    for number in (signal.SIGTERM, signal.SIGINT):
        signal.signal(number, stop)
    try:
        need(len(sys.argv) == 5 and sys.argv[1] == '--input' and sys.argv[3] == '--input-sha256'
             and len(sys.argv[2]) <= 4096, 'GATE_COMMAND_ARGUMENTS')
        f = forwarder_module()
        f.need(len(os.listdir('/proc/self/task')) == 1, 'SINGLE_EVENT_LOOP_REQUIRED')
        routing = f.routing_module()
        raw = f.file_bytes(Path(sys.argv[2]).absolute(), MAX_JSON, True)
        value, routes, policy = input_contract(raw, sys.argv[4], f, routing, time.monotonic_ns(), clock_identity())
        until = min(started + value['work_seconds'], policy.end_ns / NANOSECONDS)
        f.parent_identity(value['parent'])
        before = f.checked_resources(value['resources'])
        address = next(row['address'] for row in value['plan']['participants'] if row['role'] == value['participant'])
        f.inspect_topology(value, address, until)
        f.need(not pending and time.monotonic_ns() < policy.release_ns and time.monotonic() < until,
               'GATE_STARTUP_CANCELLED_OR_EXPIRED')
        forwarder = gate_class(f)(routes, value['plan']['limits'], until, policy,
                                 value['connect_milliseconds'] / 1000, value['drain_milliseconds'] / 1000,
                                 release_event=lambda gate: print(canonical(
                                     release_record(gate, sys.argv[4], value)).decode(), end='', flush=True))
        forwarder.start()
        f.need(time.monotonic_ns() < policy.release_ns and clock_identity() == policy.clock,
               'GATE_READY_AFTER_DECLARED_RELEASE')
        print(canonical({'schema': 'cec-fixed-cec-delivery-gate-ready-v1', 'input_sha256': sys.argv[4],
            'participant': value['participant'], 'pid': os.getpid(), 'namespace': value['namespace'],
            'listeners': len(routes), 'gate_state': 'BLOCKED', 'gate_declaration_sha256': policy.declaration_sha256,
            'route_indices': list(policy.route_indices), 'release_ns': policy.release_ns, 'end_ns': policy.end_ns}).decode(),
              end='', flush=True)
        checked_at, handled = time.monotonic(), 0
        while True:
            while handled < len(pending):
                forwarder.request_stop()
                handled += 1
            if not forwarder.step():
                break
            if time.monotonic() - checked_at >= 1:
                f.parent_identity(value['parent'])
                f.need(f.namespace_identity() == value['namespace']
                       and {name: index for index, name in socket.if_nameindex()}
                       == {name: row['ifindex'] for name, row in value['links'].items()}, 'LIVE_INTERFACE_IDENTITY')
                f.need(f.checked_resources(value['resources'])['events'] == before['events'], 'SWAP_EVENTS_CHANGED')
                checked_at = time.monotonic()
        forwarder.close()
        f.inspect_topology(value, address, until)
        f.parent_identity(value['parent'])
        after = f.checked_resources(value['resources'])
        f.need(after['events'] == before['events'], 'SWAP_EVENTS_CHANGED')
        result = forwarder.result()
        result.update(input_sha256=sys.argv[4], participant=value['participant'],
                      context=value['plan']['context'], namespace=value['namespace'])
    except BaseException as error:
        fixed = (GateFailure,) if f is None else (GateFailure, f.ForwarderFailure)
        code = str(error) if type(error) in fixed and re.fullmatch('[A-Z][A-Z0-9_]{0,127}', str(error)) else 'GATE_INTERNAL_FAILURE'
        if forwarder is not None:
            forwarder.error = forwarder.error or code
            forwarder.close()
            result = forwarder.result()
        result.update(status='FAIL', error=code)
    finally:
        if forwarder is not None:
            forwarder.close()
        result.update(swap_before=before, swap_after=after, additional_signal_count=additional,
                      external_process_closeout='CALLER_REQUIRED',
                      forwarder_source_sha256=FORWARDER_SHA256, routing_source_sha256=ROUTING_SHA256)
        print(canonical(result, MAX_OUTPUT).decode(), end='', flush=True)
    return 0 if result['status'] == 'STOPPED' else 1


if __name__ == '__main__':
    raise SystemExit(main())
