"""Bounded authenticated collection for the finite n4 CEC benchmark.

This module performs no signing, writes, retries or process adoption. The caller
must retain the exclusive run lease and the actual node Popen handles. The pure
projection module validates the exact storage body before it is retained.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import socket
import stat
import time

ROOT = Path(__file__).resolve().parents[1]
PROJECTION_SHA = 'd80ddff732912fc07801b5c3f9d3f318c97c317d3dc8633b9537ffb84b9dc784'
SCOPE = ('Authenticated CEC RocksDB samples before and after the whole driver, including setup, warmup and drain; '
    'excludes replay, teardown and physical-device attribution. Periodic sweeps and per-node request brackets are sequential, not simultaneous.')
MAX_SAMPLES = 204
PERIOD_NS = 5_000_000_000
REQUEST_NS = 2_000_000_000
SWEEP_NS = 30_000_000_000
FINAL_GRACE_NS = 32_000_000_000
MAX_BODY = 65536
MAX_HEADERS = 4096
MAX_GENERATED = 1024 * 1024
REASONS = frozenset({'REQUEST_TIMEOUT', 'API_BUSY', 'API_STORAGE_FAILURE', 'REQUEST_UNAVAILABLE',
    'REQUEST_NOT_ATTEMPTED', 'PROCESS_UNOBSERVED', 'PROCESS_CHANGED'})
HEALTH_COUNTERS = ('height', 'reserve_count', 'reserve_budget', 'durable_sequence',
    'backlog', 'verification_active', 'verification_queued')
METRIC_COUNTERS = ('submitted', 'rejected', 'collector_completed', 'collector_unresolved')
TRANSPORT_COUNTERS = ('logical_frame_bytes_sent', 'logical_frame_bytes_received', 'rejected')


class Invalid(ValueError):
    """Fixed codes only; no HTTP response, token, path or native error text."""


def require(ok, code):
    if not ok:
        raise Invalid(code)


def load_projection():
    path = ROOT / 'scripts/cec-storage-metrics.py'
    require(not path.is_symlink() and hashlib.sha256(path.read_bytes()).hexdigest() == PROJECTION_SHA,
            'STORAGE_PROJECTION_CHANGED')
    spec = importlib.util.spec_from_file_location('cec_bench_storage_projection', path)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


def pairs(items):
    value = {}
    for key, item in items:
        require(key not in value, 'STORAGE_HTTP_DUPLICATE_JSON')
        value[key] = item
    return value


def integer(value):
    require(type(value) is int and 0 <= value < 1 << 64, 'STORAGE_COUNTER_ENCODING')
    return value


def request(address, operation, *, token=None, deadline_ns):
    """One complete exchange, with a single absolute deadline and no retries."""
    require(type(address) is str and re.fullmatch(r'127\.0\.0\.1:[1-9][0-9]{0,4}', address),
            'STORAGE_LOOPBACK_ONLY')
    port = int(address.rsplit(':', 1)[1])
    require(port <= 65535 and operation in ('get_network', 'get_health', 'get_metrics'),
            'STORAGE_REQUEST_KIND')
    require(token is None or operation == 'get_metrics' and re.fullmatch('[0-9a-f]{64}', token),
            'STORAGE_TOKEN_FORMAT')
    deadline = min(deadline_ns, time.monotonic_ns() + REQUEST_NS)
    def remaining():
        left = deadline - time.monotonic_ns()
        if left <= 0:
            raise TimeoutError()
        return left / 1e9
    body = json.dumps({'operation': operation}, separators=(',', ':')).encode('ascii')
    headers = ['POST /v0 HTTP/1.1', 'Host: ' + address, 'Content-Type: application/json',
        'Connection: close', 'Content-Length: ' + str(len(body))]
    if token is not None:
        headers.append('Authorization: Bearer ' + token)
    wire = ('\r\n'.join(headers) + '\r\n\r\n').encode('ascii') + body
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as stream:
            stream.settimeout(remaining())
            stream.connect(('127.0.0.1', port))
            stream.settimeout(remaining())
            stream.sendall(wire)
            raw, header_end, length = bytearray(), None, None
            while True:
                stream.settimeout(remaining())
                chunk = stream.recv(4096)
                require(chunk, 'STORAGE_HTTP_TRUNCATED')
                raw.extend(chunk)
                require(len(raw) <= MAX_HEADERS + MAX_BODY + 4, 'STORAGE_HTTP_BODY_BOUND')
                if header_end is None:
                    marker = raw.find(b'\r\n\r\n')
                    require(marker >= 0 or len(raw) <= MAX_HEADERS, 'STORAGE_HTTP_HEADER_BOUND')
                    if marker < 0:
                        continue
                    require(marker <= MAX_HEADERS, 'STORAGE_HTTP_HEADER_BOUND')
                    header_end = marker + 4
                    try:
                        lines = bytes(raw[:marker]).decode('ascii').split('\r\n')
                    except UnicodeError:
                        raise Invalid('STORAGE_HTTP_HEADERS') from None
                    require(lines[0] == 'HTTP/1.1 200 OK', 'STORAGE_HTTP_STATUS')
                    fields = {}
                    for line in lines[1:]:
                        name, colon, value = line.partition(':')
                        name = name.lower()
                        require(colon and re.fullmatch('[a-z0-9-]+', name) and name not in fields,
                                'STORAGE_HTTP_HEADERS')
                        fields[name] = value.strip()
                    require('transfer-encoding' not in fields and
                        re.fullmatch(r'0|[1-9][0-9]{0,5}', fields.get('content-length', '')),
                        'STORAGE_HTTP_LENGTH')
                    length = int(fields['content-length'])
                    require(0 < length <= MAX_BODY, 'STORAGE_HTTP_BODY_BOUND')
                require(len(raw) - header_end <= length, 'STORAGE_HTTP_TRAILING_BYTES')
                if len(raw) - header_end == length:
                    break
            remaining()
            def no_float(_):
                raise Invalid('STORAGE_HTTP_JSON_NUMBER')
            try:
                value = json.loads(bytes(raw[header_end:]).decode('utf-8'), object_pairs_hook=pairs,
                    parse_float=no_float, parse_constant=no_float)
            except Invalid:
                raise
            except (UnicodeError, ValueError, RecursionError):
                raise Invalid('STORAGE_HTTP_JSON') from None
            require(type(value) is dict and set(value) == {'ok', 'code', 'data'}, 'STORAGE_HTTP_ENVELOPE')
            remaining()
            if value['ok'] is True and value['code'] is None and type(value['data']) is dict:
                remaining()
                return value['data'], None
            require(value['ok'] is False and value['data'] is None, 'STORAGE_HTTP_ENVELOPE')
            reasons = {'BUSY': 'API_BUSY', 'STORAGE_FAILURE': 'API_STORAGE_FAILURE',
                'UNAVAILABLE': 'REQUEST_UNAVAILABLE'}
            require(type(value['code']) is str and value['code'] in reasons, 'STORAGE_HTTP_REJECTED')
            remaining()
            return None, reasons[value['code']]
    except TimeoutError:
        return None, 'REQUEST_TIMEOUT'
    except OSError:
        return None, 'REQUEST_UNAVAILABLE'


def process_identity(pid):
    base = Path('/proc') / str(pid)
    try:
        fields = (base / 'stat').read_text().rsplit(')', 1)[1].split()
        require(base.stat().st_uid == os.getuid(), 'STORAGE_PROCESS_OWNER')
        if fields[0] == 'Z':
            return None
        return {'pid': str(pid), 'start_ticks': fields[19],
            'boot_id': Path('/proc/sys/kernel/random/boot_id').read_text().strip()}
    except (FileNotFoundError, ProcessLookupError):
        return None


def token_for(run, operator):
    path = run.path / 'validators' / operator / 'metrics-token'
    require(path == path.resolve(strict=True), 'STORAGE_TOKEN_PATH')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and info.st_mode & 0o077 == 0
                and info.st_size == 64, 'STORAGE_TOKEN_PRIVATE_FILE')
        raw = stream.read(65)
    require(re.fullmatch(b'[0-9a-f]{64}', raw), 'STORAGE_TOKEN_FORMAT')
    return raw.decode('ascii')


class Sampler:
    def __init__(self, lab, run, origin, *, operational_errors=()):
        self.errors = (ValueError, KeyError, TypeError, OSError, IndexError) + operational_errors
        self.M, self.lab, self.run, self.origin = load_projection(), lab, run, origin
        run.assert_owned_records()
        path = run.path / 'generated-public.json'
        require(path == path.resolve(strict=True), 'STORAGE_GENERATED_PATH')
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, 'rb') as stream:
            info = os.fstat(stream.fileno())
            require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and info.st_size <= MAX_GENERATED,
                    'STORAGE_GENERATED_BOUND')
            raw = stream.read(MAX_GENERATED + 1)
        require(len(raw) <= MAX_GENERATED and hashlib.sha256(raw).hexdigest()
            == run.manifest['immutable_files_sha256']['generated-public.json'], 'STORAGE_GENERATED_HASH')
        generated = json.loads(raw, object_pairs_hook=pairs)
        require(generated['schema'] == 'cec-lab-generated-v0' and
            all(generated[key] == run.manifest[key] for key in ('mode', 'config_hash_hex', 'profile_id_hex')),
            'STORAGE_GENERATED_CONTEXT')
        roster = run.manifest['validators']
        require(len(roster) == 4 and [row['operator_id'] for row in generated['validators']]
            == [row['operator_id'] for row in roster], 'STORAGE_GENERATED_ROSTER')
        self.handles, members = [], []
        for index, (member, public) in enumerate(zip(roster, generated['validators'])):
            operator = member['operator_id']
            require(operator == f'v{index:03}', 'STORAGE_EXPERIMENT_ROSTER')
            owned = [(handle, record) for handle, record in run.owned.children
                if record['operator'] == operator and record['kind'] == 'node']
            require(len(owned) == 1, 'STORAGE_NODE_HANDLE_REQUIRED')
            handle, record = owned[0]
            owner = self.M.process({'pid': str(record['pid']), 'start_ticks': str(record['start_ticks']),
                'boot_id': record['boot_id']})
            require(handle.pid == record['pid'] and run.check_process(record), 'STORAGE_NODE_NOT_OWNED')
            context = self.M.context({'run_id': run.manifest['run_id'], 'mode': run.manifest['mode'],
                'network_id_hex': generated['network_id_hex'], 'config_hash_hex': run.manifest['config_hash_hex'],
                'profile_id_hex': run.manifest['profile_id_hex'], 'transport_peer_id': public['libp2p_peer_id'],
                'native_engine_node_id': member['engine_node_id']})
            self.handles.append((handle, record))
            members.append({'validator_index': str(index), 'validator_id': operator,
                'expected_context': context, 'expected_process': owner})
        self.clock = self.M.clock({'process': process_identity(os.getpid()), 'origin_monotonic_ns': str(origin)})
        self.value = {'schema': 'cec-benchmark-storage-observations-v1', 'clock': self.clock, 'scope': SCOPE,
            'members': members, 'samples': [], 'driver_started_ns': None, 'driver_finished_ns': None, 'failure_codes': []}

    def offset(self):
        value = time.monotonic_ns() - self.origin
        self.M.u64(str(value))
        return str(value)

    def observe(self, index):
        handle, record = self.handles[index]
        require(any(handle is h and record is r for h, r in self.run.owned.children), 'STORAGE_HANDLE_CHANGED')
        require(handle.pid == int(self.value['members'][index]['expected_process']['pid']), 'STORAGE_HANDLE_CHANGED')
        if handle.poll() is not None or not self.run.check_process(record):
            return None
        self.run.require_service_child(handle)
        return process_identity(handle.pid)

    def empty(self, index):
        now = self.offset()
        return {'schema': 'cec-storage-endpoint-v1', 'clock': self.clock,
            'request_started_ns': now, 'request_finished_ns': now,
            'process_before': None, 'process_after': None, 'storage': None,
            'unavailable_reason': 'REQUEST_NOT_ATTEMPTED'}

    def collect(self, index, deadline):
        member = self.value['members'][index]
        expected, context = member['expected_process'], member['expected_context']
        address = self.run.manifest['validators'][index]['api_address']
        def call(operation, token=None):
            before, begin = self.observe(index), self.offset()
            value, reason = (None, 'REQUEST_NOT_ATTEMPTED') if before != expected else request(
                address, operation, token=token, deadline_ns=deadline)
            after, end = self.observe(index), self.offset()
            if before is None or after is None:
                value, reason = None, 'PROCESS_UNOBSERVED'
            elif before != expected or after != expected:
                value, reason = None, 'PROCESS_CHANGED'
            return value, reason, before, after, begin, end
        network, _, _, _, _, _ = call('get_network')
        if network is not None:
            require(all(network[key] == context[key] for key in
                ('network_id_hex', 'config_hash_hex', 'profile_id_hex', 'mode')), 'STORAGE_PREFLIGHT_CONTEXT')
        health, health_reason, _, _, _, _ = call('get_health')
        if health is not None:
            require(all(health[key] == context[key] for key in ('config_hash_hex', 'profile_id_hex')),
                'STORAGE_HEALTH_CONTEXT')
            require(all(type(health[key]) is bool for key in ('ready', 'signing_halted')), 'STORAGE_HEALTH_BOOLEAN')
            health = {**{key: integer(health[key]) for key in HEALTH_COUNTERS},
                **{key: health[key] for key in ('ready', 'signing_halted', 'config_hash_hex', 'profile_id_hex')}}
        endpoint = self.empty(index)
        endpoint.update(process_before=self.observe(index), request_started_ns=self.offset())
        endpoint.update(process_after=self.observe(index), request_finished_ns=self.offset())
        metric, reason = None, 'REQUEST_NOT_ATTEMPTED'
        if network is not None:
            metric, reason, before, after, begin, end = call('get_metrics', token_for(self.run, member['validator_id']))
            endpoint.update(request_started_ns=begin, request_finished_ns=end, process_before=before, process_after=after)
        if metric is not None:
            storage = self.M.project_storage(metric['storage'], context)
            metric = {**{key: integer(metric[key]) for key in METRIC_COUNTERS},
                'transport': {key: integer(metric['transport'][key]) for key in TRANSPORT_COUNTERS}, 'storage': storage}
            endpoint.update(storage=storage, unavailable_reason=None)
        elif reason in self.M.REQUEST_REASONS:
            endpoint['unavailable_reason'] = reason
        projected = self.M.project_endpoint(endpoint, context, expected, self.clock)
        if metric is None:
            reason = projected['unavailable_reason']
        return {'operator_id': member['validator_id'], 'health': health, 'metrics': metric,
            'health_unavailable_reason': health_reason, 'metrics_unavailable_reason': reason}, endpoint

    def sample(self, phase, *, deadline_ns=None):
        require(phase in ('before_driver', 'periodic', 'after_driver') and len(self.value['samples']) < MAX_SAMPLES,
            'STORAGE_SAMPLE_BOUND')
        begin = self.offset()
        deadline = time.monotonic_ns() + SWEEP_NS
        if deadline_ns is not None:
            require(type(deadline_ns) is int and deadline_ns >= 0, 'STORAGE_DEADLINE_ENCODING')
            deadline = min(deadline, deadline_ns)
        rows, endpoints, failed = [], [], False
        for index, member in enumerate(self.value['members']):
            try:
                if failed:
                    raise Invalid('STORAGE_COLLECTION_INVALID')
                row, endpoint = self.collect(index, deadline)
            except self.errors:
                failed = True
                row = {'operator_id': member['validator_id'], 'health': None, 'metrics': None,
                    'health_unavailable_reason': 'REQUEST_NOT_ATTEMPTED', 'metrics_unavailable_reason': 'REQUEST_NOT_ATTEMPTED'}
                endpoint = self.empty(index)
            rows.append(row)
            endpoints.append(endpoint)
        end = self.offset()
        if time.monotonic_ns() > deadline:
            failed = True
        self.value['samples'].append({'phase': phase, 'started_ns': begin, 'finished_ns': end, 'endpoints': endpoints})
        if failed:
            self.value['failure_codes'] = ['STORAGE_COLLECTION_INVALID']
        return {'elapsed_ns': int(begin), 'nodes': rows, 'sample_finished_elapsed_ns': int(end)}, failed
