"""Bounded authenticated collection for the finite n4 CEC benchmark.

This module performs no signing, writes, retries or process adoption. The caller
must retain the exclusive run lease and the actual node Popen handles. The pure
projection module validates the exact storage body before it is retained.
"""
from __future__ import annotations

import contextlib
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import socket
import stat
import time
import tomllib
import uuid

ROOT = Path(__file__).resolve().parents[1]
PROJECTION_SHA = 'd80ddff732912fc07801b5c3f9d3f318c97c317d3dc8633b9537ffb84b9dc784'
NATIVE_PROJECTION_SHA = '4f84e525ef0992e4b866371763699a4680cb19fe0ac0db84d7cfc74f5b959073'
SCOPE = ('Authenticated CEC RocksDB samples before and after the whole driver, including setup, warmup and drain; '
    'excludes replay, teardown and physical-device attribution. Periodic sweeps and per-node request brackets are sequential, not simultaneous.')
NATIVE_SCOPE = ('Authenticated native GoLevelDB endpoints before and after the whole driver, including setup, warmup and drain; '
    'excludes replay, teardown and physical-device attribution. Four engine requests per boundary are sequential, not simultaneous; '
    'no periodic native polling or unconditional native byte total.')
NATIVE_FAILURE_CODES = ('NATIVE_STORAGE_COLLECTION_INVALID', 'NATIVE_STORAGE_FINAL_COLLECTION_INVALID')
NATIVE_INVALID_REASONS = frozenset({'SOCKET_CHANGED', 'PEER_IDENTITY_MISMATCH', 'PROCESS_UNOBSERVED',
    'PROCESS_CHANGED', 'INVALID_NATIVE_STORAGE_EVIDENCE'})
NATIVE_UNATTEMPTED_REASONS = frozenset({'COLLECTION_BUDGET_EXHAUSTED',
    'NOT_ATTEMPTED_AFTER_COLLECTION_FAILURE', 'ATTEMPTED_NATIVE_EVIDENCE_INVALID'})
MAX_SAMPLES = 204
PERIOD_NS = 5_000_000_000
REQUEST_NS = 2_000_000_000
SWEEP_NS = 30_000_000_000
FINAL_GRACE_NS = 32_000_000_000
MAX_BODY = 65536
MAX_HEADERS = 4096
MAX_GENERATED = 1024 * 1024
MAX_NATIVE_CONFIG = 65536
MAX_NATIVE_IMAGE = 128 * 1024 * 1024
REASONS = frozenset({'REQUEST_TIMEOUT', 'API_BUSY', 'API_STORAGE_FAILURE', 'REQUEST_UNAVAILABLE',
    'REQUEST_NOT_ATTEMPTED', 'PROCESS_UNOBSERVED', 'PROCESS_CHANGED'})
HEALTH_COUNTERS = ('height', 'reserve_count', 'reserve_budget', 'durable_sequence',
    'backlog', 'verification_active', 'verification_queued')
METRIC_COUNTERS = ('submitted', 'rejected', 'collector_completed', 'collector_unresolved')
TRANSPORT_COUNTERS = ('logical_frame_bytes_sent', 'logical_frame_bytes_received', 'rejected')
DIAGNOSTIC_CAPACITY = 128
DIAGNOSTIC_FIXED = {
    'schema_version': 'cec-node-diagnostics-v1',
    'scope': 'rolling local observations since node metrics creation; snapshot does not drain; missing/cancelled/evicted observations are unknown; no wallet finality or cross-node clock inference',
    'admission_scope': 'Node SubmitPayment only; pre-handler HTTP capacity rejection unavailable; null tx when bounded decoding unavailable; attempted hash is not proof of validity',
    'outcome_scope': 'SUCCESS is method success, not wallet finality; publication relay SUCCESS completes a scan, not a quorum',
    'vote_scope': 'reserve/publish counts unique checked phase votes; publication relay counts remote checked replies within one scan only; no accumulation across attempts',
    'attempt_scope': 'collector and receipt retries are zero-based 0..2; publication scans have no per-transaction attempt counter',
}
DIAGNOSTIC_STAGES = frozenset('ADMISSION RETAINED_RESERVATION RETAINED_RECEIPT RESERVE PUBLISH RECEIPT_RETENTION RECEIPT_RELAY ENGINE_SUBMIT COLLECTOR PUBLICATION_RELAY'.split())
DIAGNOSTIC_ORIGINS = frozenset('READINESS_FLAG ANCHOR_SYNC_PAUSED DECODE STORAGE_READ_PERMIT STORAGE_READ VERIFICATION_PERMIT VALIDATION PAYMENT_QUEUE PENDING_LOCK LOCAL REMOTE TRANSPORT COLLECTOR OTHER_FIXED'.split())
DIAGNOSTIC_OUTCOMES = frozenset('STARTED SUCCESS ERROR CANDIDATE INVALID_ARTIFACT EXHAUSTED DEADLINE'.split())
# cec_api::Code, not an arbitrary uppercase-text pattern.
DIAGNOSTIC_CODES = frozenset('MALFORMED WRONG_NETWORK WRONG_PROFILE WRONG_EPOCH INVALID_PROOF INVALID_AUTHORIZATION INVALID_FEE DUPLICATE_NULLIFIER UNKNOWN_ANCHOR ALREADY_CHECKPOINTED RESERVATION_CONFLICT CERTIFIED_CONFLICT BUSY CAPACITY_EXHAUSTED STORAGE_FAILURE SAFETY_HALT INVALID_CERTIFICATE NOT_FOUND UNAVAILABLE NOT_READY FAST_PATH_DISABLED LOCAL_AUTH_REQUIRED'.split())
DIAGNOSTIC_EVENT_FIELDS = ('sequence', 'elapsed_ns', 'tx_id_hex', 'stage', 'origin',
    'outcome', 'code', 'attempt', 'peer_index', 'verified_votes', 'quorum')


class Invalid(ValueError):
    """Fixed codes only; no HTTP response, token, path or native error text."""


def require(ok, code):
    if not ok:
        raise Invalid(code)


def project_diagnostics(value, storage, projection):
    """Validate one bounded ring against already authenticated storage context.

    This preserves local observations only. The caller retains the same-process
    request brackets; elapsed_ns is not a storage or transaction clock.
    """
    M = projection
    require(type(value) is dict and type(value.get('available')) is bool,
        'DIAGNOSTIC_SHAPE')
    require(value.get('schema_version') == DIAGNOSTIC_FIXED['schema_version'],
        'DIAGNOSTIC_VERSION')
    context = M.context(value.get('context'))
    epoch = M.identifier(value.get('db_open_epoch_hex'), r'[0-9a-f]{32}')
    require(context == storage['context'] and epoch == storage['db_open_epoch_hex'],
        'DIAGNOSTIC_CONTEXT')
    common = {'schema_version': DIAGNOSTIC_FIXED['schema_version'],
        'available': value['available'], 'context': context, 'db_open_epoch_hex': epoch}
    if not value['available']:
        M.keys(value, (*common, 'unavailable_reason'))
        require(value['unavailable_reason'] == 'LOCK_POISONED', 'DIAGNOSTIC_UNAVAILABLE')
        return {**common, 'unavailable_reason': 'LOCK_POISONED'}
    M.keys(value, (*DIAGNOSTIC_FIXED, 'available', 'context', 'db_open_epoch_hex',
        'capacity', 'last_sequence', 'evicted', 'sequence_exhausted', 'lock_losses', 'events'))
    require(all(value[name] == expected for name, expected in DIAGNOSTIC_FIXED.items()),
        'DIAGNOSTIC_SCOPE')
    require(type(value['capacity']) is int and value['capacity'] == DIAGNOSTIC_CAPACITY
        and type(value['sequence_exhausted']) is bool, 'DIAGNOSTIC_BOUND')
    last, evicted, losses = (M.u64(value[name]) for name in ('last_sequence', 'evicted', 'lock_losses'))
    require(not value['sequence_exhausted'] or last == M.U64_MAX, 'DIAGNOSTIC_EXHAUSTION')
    events = value['events']
    require(type(events) is list and len(events) == min(last, DIAGNOSTIC_CAPACITY)
        and evicted == max(0, last - DIAGNOSTIC_CAPACITY), 'DIAGNOSTIC_RING_CENSUS')
    result, previous_ns = [], 0
    for index, event in enumerate(events):
        M.keys(event, DIAGNOSTIC_EVENT_FIELDS)
        sequence, elapsed = M.u64(event['sequence']), M.u64(event['elapsed_ns'])
        require(sequence == last - len(events) + index + 1 and elapsed >= previous_ns,
            'DIAGNOSTIC_EVENT_ORDER')
        previous_ns = elapsed
        tx = None if event['tx_id_hex'] is None else M.identifier(event['tx_id_hex'], r'[0-9a-f]{64}')
        for name, allowed in (('stage', DIAGNOSTIC_STAGES), ('origin', DIAGNOSTIC_ORIGINS),
                              ('outcome', DIAGNOSTIC_OUTCOMES)):
            require(type(event[name]) is str and event[name] in allowed, 'DIAGNOSTIC_FIXED_CODE')
        code = event['code']
        require(code is None or type(code) is str and code in DIAGNOSTIC_CODES, 'DIAGNOSTIC_FIXED_CODE')
        require((code is not None if event['outcome'] == 'ERROR' else True)
            and (code is None if event['outcome'] in ('STARTED', 'SUCCESS', 'CANDIDATE', 'INVALID_ARTIFACT', 'DEADLINE') else True),
            'DIAGNOSTIC_OUTCOME_CODE')
        for name, maximum in (('attempt', 2), ('peer_index', 3), ('verified_votes', 4), ('quorum', 4)):
            item = event[name]
            require(item is None or type(item) is int and 0 <= item <= maximum,
                'DIAGNOSTIC_EVENT_BOUND')
        require(event['quorum'] is None or event['quorum'] == 3, 'DIAGNOSTIC_N4_QUORUM')
        result.append({**{name: event[name] for name in DIAGNOSTIC_EVENT_FIELDS}, 'tx_id_hex': tx})
    return {**DIAGNOSTIC_FIXED, **common, 'capacity': DIAGNOSTIC_CAPACITY,
        'last_sequence': str(last), 'evicted': str(evicted),
        'sequence_exhausted': value['sequence_exhausted'], 'lock_losses': str(losses), 'events': result}


def load_projection():
    path = Path(__file__).resolve().parent / 'cec-storage-metrics.py'
    raw, _ = owned_file(path, 1024 * 1024)
    require(hashlib.sha256(raw).hexdigest() == PROJECTION_SHA,
            'STORAGE_PROJECTION_CHANGED')
    spec = importlib.util.spec_from_file_location('cec_bench_storage_projection', path)
    value = importlib.util.module_from_spec(spec)
    exec(compile(raw, str(path), 'exec'), value.__dict__)
    return value


def load_native_projection():
    path = Path(__file__).resolve().parent / 'cec-native-storage-metrics.py'
    raw, _ = owned_file(path, 1024 * 1024)
    require(hashlib.sha256(raw).hexdigest() == NATIVE_PROJECTION_SHA,
            'NATIVE_STORAGE_PROJECTION_CHANGED')
    spec = importlib.util.spec_from_file_location('cec_bench_native_storage_projection', path)
    value = importlib.util.module_from_spec(spec)
    exec(compile(raw, str(path), 'exec'), value.__dict__)
    require(value.DEADLINE_NS == REQUEST_NS, 'NATIVE_STORAGE_REQUEST_BOUND')
    return value


def file_identity(info):
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns,
        info.st_mode, info.st_uid, info.st_nlink)


def owned_file(path, maximum):
    """Hash/parse callers receive the same bounded bytes from one held file."""
    path = Path(path)
    require(path.is_absolute() and '..' not in path.parts and len(path.parts) <= 32,
            'NATIVE_STORAGE_FILE_PATH')
    with contextlib.ExitStack() as stack:
        directory = os.open('/', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        stack.callback(os.close, directory)
        held = []
        for name in path.parts[1:-1]:
            child = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=directory)
            stack.callback(os.close, child)
            held.append((directory, name, child))
            directory = child
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
        stream = stack.enter_context(os.fdopen(fd, 'rb'))
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and info.st_nlink == 1
            and 0 < info.st_size <= maximum, 'NATIVE_STORAGE_FILE_BOUND')
        original = file_identity(info)
        raw = stream.read(maximum + 1)
        require(len(raw) == info.st_size and file_identity(os.fstat(fd)) == original
            and file_identity(os.stat(path.name, dir_fd=directory, follow_symlinks=False)) == original,
            'NATIVE_STORAGE_FILE_CHANGED')
        for parent, name, child in held:
            observed, opened = os.stat(name, dir_fd=parent, follow_symlinks=False), os.fstat(child)
            require(stat.S_ISDIR(observed.st_mode) and (observed.st_dev, observed.st_ino)
                == (opened.st_dev, opened.st_ino), 'NATIVE_STORAGE_FILE_CHANGED')
        return raw, original


def native_config(manifest, run_path, validator_id):
    require(type(validator_id) is str and re.fullmatch(r'v[0-9]{3}', validator_id), 'NATIVE_STORAGE_VALIDATOR')
    relative = f'validators/{validator_id}/comet-home/config/config.toml'
    expected = manifest['immutable_files_sha256'][relative]
    require(type(expected) is str and re.fullmatch('[0-9a-f]{64}', expected), 'NATIVE_STORAGE_CONFIG_HASH')
    raw, _ = owned_file(Path(run_path) / relative, MAX_NATIVE_CONFIG)
    digest = hashlib.sha256(raw).hexdigest()
    require(digest == expected, 'NATIVE_STORAGE_CONFIG_HASH')
    try:
        value = tomllib.loads(raw.decode('utf-8'))
    except (UnicodeError, tomllib.TOMLDecodeError):
        raise Invalid('NATIVE_STORAGE_CONFIG_ENCODING') from None
    require(value.get('db_backend') == 'goleveldb' and value.get('db_dir') == 'data'
        and type(value.get('tx_index')) is dict and value['tx_index'].get('indexer') in ('kv', 'null'),
        'NATIVE_STORAGE_CONFIG_UNSUPPORTED')
    return {'digest': digest, 'db_backend': value['db_backend'], 'db_dir': value['db_dir'],
        'indexer': value['tx_index']['indexer']}


def process_image(pid, path):
    executable = Path('/proc') / str(pid) / 'exe'
    require(executable.resolve(strict=True) == path, 'NATIVE_STORAGE_PROCESS_IMAGE')
    return file_identity(executable.stat())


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
                # A retained forwarding route can accept before its API backend
                # starts listening, then close without returning any HTTP bytes.
                # This is unavailable, like connect refusal. Once any response
                # byte has arrived, truncation remains a fatal protocol error.
                if not chunk and not raw:
                    remaining()
                    return None, 'REQUEST_UNAVAILABLE'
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
    def __init__(self, lab, run, origin, *, operational_errors=(), requester=None, child_observer=None):
        require(requester is None or callable(requester), 'STORAGE_REQUESTER_REQUIRED')
        require(child_observer is None or callable(child_observer), 'STORAGE_CHILD_OBSERVER_REQUIRED')
        self.requester, self.child_observer = requester, child_observer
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
        live = handle.poll() is None if self.child_observer is None else self.child_observer(handle)
        require(type(live) is bool, 'STORAGE_CHILD_OBSERVATION')
        if not live or not self.run.check_process(record):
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
            value, reason = (None, 'REQUEST_NOT_ATTEMPTED') if before != expected else (
                request if self.requester is None else self.requester)(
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
            diagnostics = project_diagnostics(metric['diagnostics'], storage, self.M)
            metric = {**{key: integer(metric[key]) for key in METRIC_COUNTERS},
                'transport': {key: integer(metric['transport'][key]) for key in TRANSPORT_COUNTERS},
                'storage': storage, 'diagnostics': diagnostics}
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


class NativeSampler:
    """Eight maximum observations of the four already-owned native engines."""

    def __init__(self, lab, run, origin, *, operational_errors=(), child_observer=None):
        require(child_observer is None or callable(child_observer), 'NATIVE_STORAGE_CHILD_OBSERVER_REQUIRED')
        self.child_observer = child_observer
        self.errors = (ValueError, KeyError, TypeError, OSError, IndexError) + operational_errors
        self.N, self.run, self.origin = load_native_projection(), run, origin
        run.assert_owned_records()
        require(run.manifest['engine_genesis_sha256'] == run.manifest['immutable_files_sha256']['engine-genesis.json'],
            'NATIVE_STORAGE_GENESIS_BINDING')
        self.clock = load_projection().clock({'process': process_identity(os.getpid()),
            'origin_monotonic_ns': str(origin)})
        binary = run.manifest['binaries']['engine_guard']
        require(binary['file'] == 'bin/cec-engine-guard', 'NATIVE_STORAGE_ENGINE_IMAGE')
        self.image_path = run.path / binary['file']
        require(Path(run.binary('engine_guard')) == self.image_path, 'NATIVE_STORAGE_ENGINE_IMAGE')
        raw, self.image = owned_file(self.image_path, MAX_NATIVE_IMAGE)
        require(hashlib.sha256(raw).hexdigest() == binary['sha256']
            and stat.S_IMODE(self.image[5]) == 0o500, 'NATIVE_STORAGE_ENGINE_HASH')
        roster = run.manifest['validators']
        require(type(roster) is list and len(roster) == 4, 'NATIVE_STORAGE_ROSTER')
        self.handles, members = [], []
        for index, row in enumerate(roster):
            operator = row['operator_id']
            require(operator == f'v{index:03}', 'NATIVE_STORAGE_ROSTER')
            owned = [(handle, record) for handle, record in run.owned.children
                if record['operator'] == operator and record['kind'] == 'engine']
            require(len(owned) == 1, 'NATIVE_STORAGE_ENGINE_HANDLE_REQUIRED')
            handle, record = owned[0]
            owner = self.N.process({'pid': str(record['pid']), 'start_ticks': str(record['start_ticks']),
                'boot_id': record['boot_id']})
            require(handle.pid == record['pid'] and record['executable'] == str(self.image_path)
                and record['argv'][0] == str(self.image_path), 'NATIVE_STORAGE_ENGINE_NOT_OWNED')
            config = native_config(run.manifest, run.path, operator)
            ctx = self.N.context({'run_id': run.manifest['run_id'],
                'cec_config_hash': run.manifest['config_hash_hex'],
                'genesis_sha256': run.manifest['engine_genesis_sha256'], 'node_id': row['engine_node_id']})
            self.handles.append((handle, record))
            members.append({'validator_index': str(index), 'validator_id': operator,
                'expected_context': ctx, 'expected_process': owner, 'index_enabled': config['indexer'] == 'kv',
                'native_config_sha256': config['digest']})
        require(len({row['expected_context']['node_id'] for row in members}) == 4
            and len({row['expected_process']['pid'] for row in members}) == 4, 'NATIVE_STORAGE_DUPLICATE_MEMBER')
        self.value = {'schema': 'cec-benchmark-native-storage-observations-v1', 'clock': self.clock,
            'scope': NATIVE_SCOPE, 'members': members, 'samples': [], 'driver_started_ns': None,
            'driver_finished_ns': None, 'failure_codes': []}
        for index in range(4):
            self.observe(index)

    def offset(self):
        value = time.monotonic_ns() - self.origin
        self.N.number(str(value))
        return str(value)

    def observe(self, index):
        handle, record = self.handles[index]
        expected = self.value['members'][index]['expected_process']
        require(any(handle is h and record is r for h, r in self.run.owned.children)
            and handle.pid == int(expected['pid']), 'NATIVE_STORAGE_ENGINE_NOT_OWNED')
        live = handle.poll() is None if self.child_observer is None else self.child_observer(handle)
        require(type(live) is bool, 'NATIVE_STORAGE_CHILD_OBSERVATION')
        require(live and self.run.check_process(record), 'NATIVE_STORAGE_ENGINE_NOT_OWNED')
        self.run.require_service_child(handle)
        require(process_identity(handle.pid) == expected, 'NATIVE_STORAGE_ENGINE_NOT_OWNED')
        require(process_image(handle.pid, self.image_path) == self.image
            and file_identity(self.image_path.lstat()) == self.image, 'NATIVE_STORAGE_PROCESS_IMAGE')

    def sample(self, phase, *, deadline_ns, prior_failed=False):
        require(phase in ('before_driver', 'after_driver') and len(self.value['samples']) < 2
            and phase == ('before_driver' if not self.value['samples'] else 'after_driver'),
            'NATIVE_STORAGE_SAMPLE_BOUND')
        require(type(deadline_ns) is int and deadline_ns >= 0 and type(prior_failed) is bool,
            'NATIVE_STORAGE_DEADLINE_ENCODING')
        begin = self.offset()
        endpoints, failed = [], prior_failed
        for index, member in enumerate(self.value['members']):
            endpoint, attempted = None, False
            reason = 'NOT_ATTEMPTED_AFTER_COLLECTION_FAILURE' if failed else None
            try:
                if not failed:
                    self.observe(index)
                    if deadline_ns - time.monotonic_ns() < REQUEST_NS:
                        reason = 'COLLECTION_BUDGET_EXHAUSTED'
                    else:
                        attempted = True
                        value = self.N.read_endpoint(str(self.run.path), member['validator_id'],
                            member['expected_context'], member['expected_process'], uuid.uuid4().hex,
                            member['index_enabled'])
                        endpoint = self.N.project_endpoint(value, member['expected_context'],
                            member['expected_process'], member['index_enabled'])
                        # Preserve an attempted typed endpoint even when an independent
                        # caller observation or common deadline fails immediately after it.
                        self.observe(index)
                        require(endpoint['observer_process'] == self.clock['process']
                            and self.origin + int(begin) <= self.N.number(endpoint['request_started_ns'])
                            <= self.N.number(endpoint['request_finished_ns']) <= time.monotonic_ns()
                            and self.N.number(endpoint['request_deadline_ns']) <= deadline_ns,
                            'NATIVE_STORAGE_OBSERVATION_CLOCK')
                        require(endpoint['unavailable_reason'] not in NATIVE_INVALID_REASONS
                            and (endpoint['response'] is None or endpoint['response']['outcome'] != 'REFUSED'),
                            'NATIVE_STORAGE_INVALID_EVIDENCE')
            except self.errors:
                failed = True
                if endpoint is None:
                    reason = 'ATTEMPTED_NATIVE_EVIDENCE_INVALID' if attempted else 'NOT_ATTEMPTED_AFTER_COLLECTION_FAILURE'
            endpoints.append({'endpoint': endpoint, 'unavailable_reason': None if endpoint is not None else reason})
            if time.monotonic_ns() > deadline_ns:
                failed = True
        end = self.offset()
        if self.origin + int(end) > deadline_ns:
            failed = True
        self.value['samples'].append({'phase': phase, 'started_ns': begin, 'finished_ns': end, 'endpoints': endpoints})
        if failed and NATIVE_FAILURE_CODES[0] not in self.value['failure_codes']:
            self.value['failure_codes'].append(NATIVE_FAILURE_CODES[0])
        return failed
