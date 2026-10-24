#!/usr/bin/env python3
"""Finite negative native recovery tests; fresh runs, private evidence, no repair.

The altered-anchor case tests canonical parsing/advisory refusal only. It never
claims a valid proof for an uncommitted root. Native execution belongs to the
explicit dedicated-service entry point; importing this module starts nothing.
"""
import argparse
from contextlib import contextmanager
import base64
import errno
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import signal
import socket
import stat
import struct
import sys
import time
import uuid

ROOT = Path(os.environ.get('CEC_LAB_REPOSITORY', str(Path(__file__).resolve().parents[3]))).resolve()
os.environ['CEC_LAB_REPOSITORY'] = str(ROOT)
sys.dont_write_bytecode = True
POSITIVE = '16e94c4b35bc1a8b8d4a8cd64112bf07339e2d389b26f209710183c3f80ab513'
PLAN = 'fd4ca0ddc93a42b5d2691f2cf63ae320914cf739d163aeb78c1a46a54bffe182'
RAM_GUARD = '02e195c7c7c73809277ff6ebbda04a5ac59ef3b06a69301e4788292575f06228'
_base_path = ROOT / 'crates/cec-lab/tests/native_sync.py'
if hashlib.sha256(_base_path.read_bytes()).hexdigest() != POSITIVE:
    raise RuntimeError('FROZEN_POSITIVE_RUNNER_PIN')
_spec = importlib.util.spec_from_file_location('negative_frozen_positive_runner', _base_path)
base = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(base)
require, Failure = base.require, base.SyncFailure

SCENARIOS = ('sources-unavailable', 'blocks-withheld', 'uncommitted-anchor-probe')
ARTIFACTS = ('payment', 'reservation_certificate', 'publish_vote', 'receipt')
READ_OBSERVATIONS = ('get_health', 'get_payment_status', 'get_artifact', 'get_checkpoint')
TERMINALS = ('AllRootsCommitted', 'Deadline', 'ObservedHeightAdvance', 'HeightWentBackwards',
             'ObservationLimit', 'SourcesUnavailable', 'ControlRefused', 'Shutdown')
NEGATIVE_SECONDS = 65
COOLDOWN_SECONDS = 60
ANCHOR_OFFSET = 115 + 9
CEC_FIELDS = ('height', 'state_hash_hex', 'durable_sequence', 'reserve_count')


def validate_ram_headroom(meminfo, physical):
    require(len(meminfo) <= 16384, 'CEC_MEMINFO_BOUND')
    available = re.findall(r'^MemAvailable:\s+([0-9]+) kB$', meminfo, re.MULTILINE)
    budget, headroom = 32 * 1024**3, 16 * 1024**3
    require(len(available) == 1 and budget + headroom <= int(available[0]) * 1024
            and budget + headroom <= physical, 'CEC_AVAILABLE_RAM_HEADROOM')
    return {'memory_max_bytes': budget, 'required_host_headroom_bytes': headroom,
            'physical_bytes': physical, 'available_bytes_before': int(available[0]) * 1024}


def service_swap_snapshot(service, guard):
    group = service['properties']['ControlGroup']
    require(Path('/proc/self/cgroup').read_text().strip() == '0::' + group,
            'CEC_RAM_SERVICE_CGROUP_CHANGED')
    # This reviewed helper verifies effective maximum/current and, where
    # available, peak zero; event counters remain observations, not swap use.
    return guard.zero_swap_snapshot(group)


def ram_only_service(unit):
    service = base.service_limits(unit)
    guard = base.load('negative_reviewed_ram_guard', ROOT / 'scripts/cec-ram-only.py', RAM_GUARD)
    observed = base.subprocess.run(['systemctl', '--user', 'show', unit, '-p', 'MemorySwapMax'],
                                  capture_output=True, text=True, timeout=5, check=False)
    require(observed.returncode == 0 and observed.stdout.strip() == 'MemorySwapMax=0',
            'CEC_SERVICE_MEMORY_SWAP_MAX_REQUIRED')
    headroom = validate_ram_headroom(Path('/proc/meminfo').read_text(),
                                    os.sysconf('SC_PHYS_PAGES') * os.sysconf('SC_PAGE_SIZE'))
    before = service_swap_snapshot(service, guard)
    service['properties']['MemorySwapMax'] = '0'
    service['ram_only'] = {'guard_source_sha256': RAM_GUARD, 'headroom': headroom,
                           'before': before, 'after_cleanup': None,
                           'after_cleanup_status': 'NOT_RUN'}
    return service, guard


def record_swap_after_cleanup(result, service, guard, errors):
    # Called after both owned-child and helper cleanup attempts, even if the
    # experiment or either cleanup failed. A missing/failing observation cannot
    # turn into a successful zero-swap claim or prevent result preservation.
    try:
        service['ram_only']['after_cleanup'] = service_swap_snapshot(service, guard)
        service['ram_only']['after_cleanup_status'] = 'PASS'
    except BaseException as error:
        service['ram_only']['after_cleanup_status'] = 'FAIL'
        service['ram_only']['after_cleanup_error_type'] = type(error).__name__
        result['status'] = 'FAIL'
        errors.append('CEC_ZERO_SWAP_AFTER_CLEANUP_FAILED')


def terminal_allowed(scenario, reason):
    require(scenario in SCENARIOS, 'FIXED_NEGATIVE_SCENARIO')
    allowed = {'sources-unavailable': {'SourcesUnavailable'},
               'blocks-withheld': {'Deadline', 'ObservationLimit'},
               'uncommitted-anchor-probe': {'Deadline', 'ObservationLimit', 'ObservedHeightAdvance'}}
    require(reason in allowed[scenario], 'UNEXPECTED_NEGATIVE_TERMINAL_REASON')
    return reason


def tx_id(raw):
    return hashlib.sha256(b'CEC\0' + struct.pack('<H', 5) + b'TX-ID' + struct.pack('<H', 1)
                          + struct.pack('<Q', len(raw)) + raw).hexdigest()


def altered_anchor(raw, expected, genesis_anchor):
    require(type(expected.get('payment_bytes')) is int and len(raw) == expected['payment_bytes']
            and ANCHOR_OFFSET + 32 < len(raw) <= 65536, 'EXACT_GENUINE_PAYMENT_LENGTH')
    require(hashlib.sha256(raw).hexdigest() == expected.get('payment_sha256')
            and tx_id(raw) == expected.get('tx_id_hex'), 'GENUINE_PAYMENT_HASH_AND_ID')
    anchor = raw[ANCHOR_OFFSET:ANCHOR_OFFSET + 32]
    require(anchor.hex() == expected.get('anchor_hex') and anchor != bytes(32)
            and base.hex_string(genesis_anchor, 64) and genesis_anchor != '00' * 32,
            'KNOWN_ROOTS_MUST_DIFFER_FROM_PROBE')
    changed = raw[:ANCHOR_OFFSET] + bytes(32) + raw[ANCHOR_OFFSET + 32:]
    require(changed != raw and len(changed) == len(raw), 'ANCHOR_ONLY_MUTATION')
    return changed, {'tx_id_hex': tx_id(changed), 'payment_sha256': hashlib.sha256(changed).hexdigest(),
                     'payment_bytes': len(changed), 'anchor_hex': '00' * 32,
                     'native_payment_verified': False,
                     'scope': 'canonical untrusted anchor probe; altered proof and authorization are not valid'}


def exact_unknown(value, transaction):
    require(isinstance(value, dict) and set(value) == {'tx_id_hex', 'status', 'receipt_b64',
            'checkpoint_height', 'last_error'} and value['tx_id_hex'] == transaction
            and value['status'] == 'UNKNOWN' and value['receipt_b64'] is None
            and value['checkpoint_height'] is None and value['last_error'] is None,
            'NEGATIVE_TRANSACTION_MUST_NOT_BE_ADMITTED')


def no_commit_or_switch(events, height):
    accepted = [i for i, row in enumerate(events) if row.get('_msg') == 'CEC_NATIVE_SYNC_ACCEPTED']
    require(len(accepted) == 1, 'EXACT_ONE_WITHHELD_TICKET')
    for row in events[accepted[0] + 1:]:
        if row.get('_msg') == 'committed state' and row.get('module') == 'state':
            require(type(row.get('height')) is int and row['height'] <= height,
                    'WITHHELD_BLOCKS_MUST_NOT_COMMIT')
        require(not (row.get('_msg') == 'Time to switch to consensus reactor!'
                     and row.get('module') == 'blocksync'), 'WITHHELD_BLOCKS_MUST_NOT_SWITCH')


def cycle_events(path):
    """Read only bounded fixed plaintext operational labels, never arbitrary errors."""
    size = path.stat().st_size
    require(size <= 64 * 1024 * 1024, 'PRIVATE_LOG_BOUND')
    rows, consumed = [], 0
    with path.open('rb') as stream:
        while consumed < size:
            line = stream.readline(min(1024 * 1024 + 1, size - consumed))
            if not line:
                break
            consumed += len(line)
            require(consumed <= size and len(line) <= 1024 * 1024, 'LOG_LINE_BOUND')
            if not line.endswith(b'\n'):
                break
            if line.startswith(b'ANCHOR_SYNC_CYCLE_END '):
                reason = line[len(b'ANCHOR_SYNC_CYCLE_END '):-1].decode('ascii')
                require(reason in TERMINALS, 'UNKNOWN_CYCLE_TERMINAL_LABEL')
                rows.append({'reason': reason, 'end_offset': consumed})
                require(len(rows) <= 16, 'CYCLE_TRACE_BOUND')
    return rows


def validate_snapshot(before, after):
    require(all(after.get(key) == before.get(key) for key in CEC_FIELDS)
            and after.get('continuity_sha256') == before.get('continuity_sha256'),
            'SETTLED_CEC_STATE_CHANGED_WITHOUT_COMMIT')


def validate_stopped_child(process, record, check_process):
    require(process.pid == record['pid'] and process.poll() == 0
            and record.get('terminal') == 'OWNED_CHILD_REAPED' and record.get('exit_code') == 0
            and not record.get('forced_kill') and not check_process(record),
            'EXPECTED_STOPPED_ENGINE_IDENTITY')


def before_cooldown(trigger, now, needed=0):
    require(0 <= now - trigger and now + needed < trigger + COOLDOWN_SECONDS,
            'POST_CATCHUP_PROBE_MUST_PRECEDE_ORIGINAL_COOLDOWN')


@contextmanager
def read_observation_deadline(until):
    """Tighten the main-thread phase alarm across all I/O and BUSY attempts.

    urllib's socket timeout alone is not an absolute response deadline. The
    existing phase alarm is restored at its original absolute time, never
    renewed; SIGINT/SIGTERM handling and cleanup ownership remain unchanged.
    """
    now = time.monotonic()
    previous, interval = signal.getitimer(signal.ITIMER_REAL)
    require(interval == 0, 'UNEXPECTED_REPEATING_PHASE_ALARM')
    previous_until = now + previous if previous > 0 else None
    effective = min(until, previous_until) if previous_until is not None else until
    require(effective > now, 'READ_ONLY_OBSERVATION_DEADLINE')
    handler = signal.getsignal(signal.SIGALRM)

    def expired(_number, _frame):
        raise Failure('READ_ONLY_OBSERVATION_DEADLINE')

    signal.signal(signal.SIGALRM, expired)
    try:
        remaining = effective - time.monotonic()
        require(remaining > 0, 'READ_ONLY_OBSERVATION_DEADLINE')
        signal.setitimer(signal.ITIMER_REAL, remaining)
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, handler)
        if previous_until is not None:
            remaining = previous_until - time.monotonic()
            require(remaining > 0, 'NATIVE_SYNC_PHASE_DEADLINE')
            signal.setitimer(signal.ITIMER_REAL, remaining)


class Interruption:
    def __init__(self, result):
        self.result, self.cleaning = result, False

    def __call__(self, number, _frame):
        if not self.cleaning:
            raise Failure('FINITE_NATIVE_SYNC_NEGATIVE_INTERRUPTED')
        self.result['status'] = 'FAIL'
        if len(self.result['deferred_cleanup_signals']) < 64:
            self.result['deferred_cleanup_signals'].append(number)
        else:
            self.result['additional_cleanup_signals_coalesced'] = True


class Experiment(base.Experiment):
    def __init__(self, *args, scenario, **kwargs):
        require(scenario in SCENARIOS, 'FIXED_NEGATIVE_SCENARIO')
        super().__init__(*args, **kwargs)
        self.scenario = scenario
        self.expected_stopped = set()
        self.negative_observations = []
        self.terminal_observed = None
        self.negative_complete = False
        self.restored = False
        self.read_observation_attempts = []

    def healthy_processes(self):
        self.proxies.check()
        for process, record in self.owned.children:
            identity = record['operator'], record['kind']
            if identity in self.expected_stopped:
                validate_stopped_child(process, record, self.run.check_process)
            else:
                require(process.poll() is None and self.run.check_process(record), 'OWNED_PROCESS_EXITED')
            require((self.run.path / record['log']).stat().st_size <= 64 * 1024 * 1024,
                    'PRIVATE_NATIVE_LOG_BOUND')

    def continuity_hash(self):
        config = json.loads(self.cold.read(self.run.path / self.target['node_config'], 65536),
                            object_pairs_hook=base.pairs)
        expected = self.run.path / 'validators/v003/identity'
        require(config.get('identity') == str(expected), 'EXACT_TARGET_IDENTITY_DIRECTORY')
        path = expected / 'cec-continuity.bin'
        return hashlib.sha256(self.cold.read(path, 64 * 1024 * 1024)).hexdigest()

    def target_snapshot(self, *, ready=False):
        value = self.health(self.target, may_be_unready=not ready)
        require(all(type(value.get(k)) is int and value[k] >= 0
                    for k in ['durable_sequence', 'reserve_count', 'backlog', 'verification_active', 'verification_queued'])
                and base.hex_string(value.get('state_hash_hex'), 64), 'CEC_HEALTH_COUNTER_TYPES')
        return {**{k: value[k] for k in CEC_FIELDS}, 'continuity_sha256': self.continuity_hash(),
                'ready': value['ready'], 'backlog': value['backlog'],
                'verification_active': value['verification_active'],
                'verification_queued': value['verification_queued']}

    def settled_baseline(self):
        previous, count, since = None, 0, None
        while True:
            self.budget.remaining()
            self.healthy_processes()
            current = self.target_snapshot(ready=True)
            require(current['height'] == self.base_height and current['state_hash_hex'] == self.base_hash,
                    'NO_TARGET_COMMIT_BEFORE_NEGATIVE')
            idle = all(current[k] == 0 for k in ['backlog', 'verification_active', 'verification_queued'])
            if idle and current == previous:
                count += 1
            else:
                count, since = 1, time.monotonic()
            previous = current
            if idle and count >= 4 and time.monotonic() - since >= 1:
                self.cec_baseline = current
                require(self.retained_artifacts('settled') == self.old_artifacts, 'SETTLED_OLD_ARTIFACTS_CHANGED')
                self.save('settled-cec-baseline-private.json', current)
                return current
            time.sleep(0.25)

    def stop_hint_sources(self):
        require(self.scenario == 'sources-unavailable' and not self.expected_stopped, 'SOURCE_STOP_SCOPE')
        config = json.loads(self.cold.read(self.run.path / self.target['node_config'], 65536),
                            object_pairs_hook=base.pairs)
        sources = config.get('anchor_sync', {}).get('sources')
        expected = [{'node_id': row['engine_node_id'], 'rpc': row['engine_rpc']} for row in self.healthy]
        require(isinstance(sources, list) and len(sources) == 3
                and sorted(sources, key=lambda row: row['node_id']) == sorted(expected, key=lambda row: row['node_id']),
                'EXACT_IMMUTABLE_FIXED_HINT_SOURCES')
        higher = []
        for operator in self.healthy:
            value, raw = self.rpc(operator, 'status')
            require(value['node_info']['id'] == operator['engine_node_id']
                    and value['sync_info']['catching_up'] is False
                    and base.canonical_number(value['sync_info']['latest_block_height'], 2**63-1) >= self.base_height + 2,
                    'SOURCE_WAS_REALLY_HIGHER_BEFORE_STOP')
            higher.append({'operator': operator['operator_id'], 'node_id': operator['engine_node_id'],
                           'rpc': operator['engine_rpc'], 'height': value['sync_info']['latest_block_height'],
                           'status_response_sha256': hashlib.sha256(raw).hexdigest()})
        selected = [(p, r) for p, r in self.owned.children
                    if r['kind'] == 'engine' and r['operator'] in {'v000', 'v001', 'v002'}]
        require(len(selected) == 3 and {r['operator'] for _, r in selected} == {'v000', 'v001', 'v002'},
                'THREE_RETAINED_SOURCE_ENGINE_CHILDREN')
        with self.run.lock():
            for process, record in selected:
                require(process.pid == record['pid'] and process.poll() is None
                        and self.run.check_process(record), 'SOURCE_STOP_EXACT_PROCESS_IDENTITY')
                fd = os.pidfd_open(process.pid)
                try:
                    require(process.poll() is None and self.run.check_process(record), 'SOURCE_STOP_EXACT_PROCESS_IDENTITY')
                    signal.pidfd_send_signal(fd, signal.SIGTERM)
                    record['termination_signal'] = 'SIGTERM'
                finally:
                    os.close(fd)
            until = time.monotonic() + min(18, self.budget.remaining())
            while any(p.poll() is None for p, _ in selected) and time.monotonic() < until:
                self.budget.remaining()
                time.sleep(0.05)
            for process, record in selected:
                require(process.poll() is not None, 'SOURCE_STOP_REQUIRES_NORMAL_SHUTDOWN')
                record['exit_code'] = process.wait(timeout=1)
                record['terminal'] = 'OWNED_CHILD_REAPED'
                validate_stopped_child(process, record, self.run.check_process)
                self.run.guard_stopped(record)
                self.expected_stopped.add((record['operator'], record['kind']))
            self.run.save_processes(self.owned.records)
        refused = []
        for row in expected:
            host, port = self.proxy_module.endpoint(row['rpc'])
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as connection:
                connection.settimeout(min(1, self.budget.remaining()))
                code = connection.connect_ex((host, port))
            require(code == errno.ECONNREFUSED, 'FIXED_SOURCE_MUST_BE_CONNECTION_REFUSED')
            refused.append({'node_id': row['node_id'], 'rpc': row['rpc'], 'connect_errno': 'ECONNREFUSED'})
        self.healthy_processes()
        validate_snapshot(self.cec_baseline, self.target_snapshot(ready=True))
        self.source_stop = {'previously_higher_sources': higher, 'connection_refusals': refused,
                            'exact_owned_engine_children_reaped': 3, 'source_engines_restarted': False}
        return self.source_stop

    def prepare_probe(self):
        self.probe_label, self.probe = 'second', self.second
        if self.scenario == 'uncommitted-anchor-probe':
            original = self.cold.read(self.directory / 'second-payment.bin', 65536)
            changed, self.probe = altered_anchor(original, self.second, self.first['anchor_hex'])
            self.cold.write_new(self.directory / 'uncommitted-payment.bin', changed)
            self.probe_label = 'uncommitted'
            self.save('uncommitted-probe-scope.json', self.probe)

    def api(self, operator, payload, expected_error=None):
        # Apply the same bounded read policy to inherited health, retained
        # artifact and checkpoint collectors. Writes and DryRun stay single-shot.
        if payload.get('operation') in READ_OBSERVATIONS:
            return self.observation_api(operator, payload, expected_error)
        return super().api(operator, payload, expected_error)

    def observation_api(self, operator, payload, expected_error=None):
        operation = payload.get('operation')
        require((operation in ('get_health', 'get_payment_status', 'get_checkpoint') and expected_error is None)
                or (operation == 'get_artifact' and expected_error in (None, 'NOT_FOUND')),
                'READ_ONLY_NEGATIVE_OBSERVATION_REQUIRED')
        limit = 16 * 1024 * 1024 if operation == 'get_checkpoint' else 65536
        until = time.monotonic() + min(2, self.budget.remaining())
        with read_observation_deadline(until):
            while True:
                self.budget.remaining()
                require(time.monotonic() < until, 'READ_ONLY_OBSERVATION_DEADLINE')
                # The inherited transport retains every response, enforces
                # the original HTTP count/byte limits and fixed /v0 route.
                value, raw = self.http(operator['api_address'], payload, limit, native=False)
                if operation == 'get_checkpoint':
                    busy = value.code == 'BUSY'
                else:
                    require(isinstance(value, dict) and set(value) == {'ok', 'data', 'code'}
                            and type(value['ok']) is bool, 'API_ENVELOPE')
                    busy = value['ok'] is False and value['data'] is None and value['code'] == 'BUSY'
                self.read_observation_attempts.append({'http_call': self.calls, 'operation': operation,
                    'response_sha256': hashlib.sha256(raw).hexdigest(), 'busy': busy,
                    'elapsed_seconds': time.monotonic() - self.budget.started})
                require(len(self.read_observation_attempts) <= 1200, 'HTTP_CALL_BOUND')
                self.budget.remaining()
                require(time.monotonic() < until, 'READ_ONLY_OBSERVATION_DEADLINE')
                if busy:
                    time.sleep(min(0.02, max(0, until - time.monotonic())))
                    continue
                if operation == 'get_checkpoint':
                    return value.require_page().checkpoints[0]
                if expected_error is not None:
                    require(value['ok'] is False and value['data'] is None
                            and value['code'] == expected_error, 'EXPECTED_API_REFUSAL')
                    return value
                require(value['ok'] is True and value['code'] is None and isinstance(value['data'], dict),
                        'UNEXPECTED_API_REJECTION')
                return value['data']

    def no_admission(self):
        transaction = self.probe['tx_id_hex']
        value = self.observation_api(self.target, {'operation': 'get_payment_status', 'tx_id_hex': transaction})
        exact_unknown(value, transaction)
        for kind in ARTIFACTS:
            self.observation_api(self.target, {'operation': 'get_artifact', 'tx_id_hex': transaction, 'kind': kind}, 'NOT_FOUND')
        return {'tx_id_hex': transaction, 'status': 'UNKNOWN', 'all_artifacts': 'NOT_FOUND'}

    def trigger(self):
        self.prepare_probe()
        self.healthy_processes()
        validate_snapshot(self.cec_baseline, self.target_snapshot(ready=True))
        self.engine_offset = len(self.events(self.target_record))
        self.node_offset = len(self.events(self.target_node_record))
        self.cycle_offset = len(cycle_events(self.run.path / self.target_node_record['log']))
        self.trigger_started = time.monotonic()
        # Exactly one submission. An initial readiness race is a retained FAIL,
        # never a reason to retry or silently substitute a DryRun trigger.
        response = self.api(self.target, {'operation': 'submit_payment',
                            'payment_b64': self.payment_bytes(self.probe_label)}, 'UNKNOWN_ANCHOR')
        self.save('initial-unknown-anchor-submit.json', response)
        self.no_admission()
        return {'operation': 'submit_payment', 'code': 'UNKNOWN_ANCHOR', 'retries': 0,
                'tx_id_hex': self.probe['tx_id_hex']}

    def traces(self):
        node = self.events(self.target_node_record)[self.node_offset:]
        engine = self.events(self.target_record)[self.engine_offset:]
        requests = [v for v in node if v.get('event') == 'ANCHOR_SYNC_REQUESTING']
        accepted = [v for v in engine if v.get('_msg', v.get('msg')) == 'CEC_NATIVE_SYNC_ACCEPTED']
        require(len(requests) <= 1 and len(accepted) <= 1, 'NO_SECOND_NEGATIVE_RESTART')
        return requests, accepted, engine

    def terminal(self):
        rows = cycle_events(self.run.path / self.target_node_record['log'])[self.cycle_offset:]
        require(len(rows) <= 1, 'NO_AUTOMATIC_SECOND_NEGATIVE_CYCLE')
        if rows:
            terminal_allowed(self.scenario, rows[0]['reason'])
            if self.terminal_observed is None:
                self.terminal_observed = {**rows[0], 'observed_after_trigger_seconds': time.monotonic() - self.trigger_started,
                                          'scope': 'external observation latency; not exact internal cycle duration'}
        return self.terminal_observed

    def accepted_session(self):
        socket_path = self.run.path / self.target['native_guard_directory'] / 'sync-control.sock'
        while True:
            self.budget.remaining()
            self.healthy_processes()
            requests, accepted, _ = self.traces()
            joined = base.join_trace(requests, accepted, self.run.manifest['run_id'], self.base_height, self.hints)
            try:
                current = socket_path.lstat()
                replaced = (current.st_dev, current.st_ino) != self.socket_identity
            except FileNotFoundError:
                replaced = False
            if replaced and joined:
                current = self.control()
                require(current['outcome'] == 'STATUS' and current['session_nonce'] != self.base['session_nonce']
                        and current['block_sync'] is True and current['transition_pending'] is False
                        and int(current['native_height']) == self.base_height, 'NEW_NATIVE_BLOCKSYNC_SESSION_REQUIRED')
                require(self.process_identity(self.target_record) == self.engine_identity, 'SELF_EXEC_PROCESS_IDENTITY')
                snapshot = self.target_snapshot()
                validate_snapshot(self.cec_baseline, snapshot)
                require(snapshot['ready'] is False, 'SIGNING_ADMISSION_PAUSED_DURING_SYNC')
                stale = self.control(self.base['session_nonce'])
                require((stale['outcome'], stale['code']) == ('REFUSED', 'IDENTITY_OR_SESSION'), 'OLD_SESSION_REFUSED')
                self.newsession, self.joined = current, joined
                self.save('new-control-private.json', current)
                self.save('joined-native-acceptance.json', joined)
                require(time.monotonic() - self.trigger_started < 20, 'NATIVE_ACCEPTED_LIFECYCLE_BOUND')
                return {'joined_ticket': joined, 'same_process': self.engine_identity,
                        'new_session_blocksync_without_import': True}
            require(time.monotonic() - self.trigger_started < 20, 'NATIVE_ACCEPTED_LIFECYCLE_BOUND')
            time.sleep(0.1)

    def withheld_routes(self):
        rows = self.proxies.snapshot()['edges']
        target = [row for row in rows if 'v003' in (row['route']['source_operator'], row['route']['target_operator'])]
        require(len(target) == 6 and all(row['enabled'] is False for row in target), 'ALL_SIX_NATIVE_ROUTES_STILL_WITHHELD')

    def observe_negative(self):
        while True:
            self.budget.remaining()
            self.healthy_processes()
            requests, accepted, engine = self.traces()
            if self.scenario == 'sources-unavailable':
                require(not requests and not accepted, 'UNAVAILABLE_SOURCES_MUST_NOT_RESTART')
                validate_snapshot(self.cec_baseline, self.target_snapshot(ready=True))
                self.withheld_routes()
            elif self.scenario == 'blocks-withheld':
                require(len(requests) == len(accepted) == 1, 'CLAIMED_TICKET_REQUIRED')
                no_commit_or_switch(engine, self.base_height)
                snapshot = self.target_snapshot()
                validate_snapshot(self.cec_baseline, snapshot)
                require(snapshot['ready'] is False, 'WITHHELD_SYNC_ADMISSION_MUST_STAY_PAUSED')
                self.withheld_routes()
            else:
                require(len(requests) == len(accepted) == 1 and self.restored, 'UNCOMMITTED_PROBE_RESTART_REQUIRED')
                self.health(self.target, may_be_unready=True)
            no_admission = self.no_admission()
            terminal = self.terminal()
            elapsed = time.monotonic() - self.trigger_started
            self.negative_observations.append({'after_trigger_seconds': elapsed, 'terminal': terminal,
                                              'no_admission': no_admission})
            require(len(self.negative_observations) <= 140, 'NEGATIVE_OBSERVATION_BOUND')
            if terminal is not None and elapsed >= NEGATIVE_SECONDS:
                break
            require(elapsed < 70, 'ORIGINAL_NEGATIVE_OBSERVATION_DEADLINE')
            time.sleep(min(1, max(0, self.trigger_started + NEGATIVE_SECONDS - time.monotonic()))
                       if elapsed < NEGATIVE_SECONDS else 0.1)
        require(self.retained_artifacts('negative-terminal') == self.old_artifacts, 'OLD_ARTIFACTS_CHANGED_DURING_NEGATIVE')
        current = self.control()
        if self.scenario == 'sources-unavailable':
            socket_info = (self.run.path / self.target['native_guard_directory'] / 'sync-control.sock').lstat()
            require(current['outcome'] == 'STATUS' and current['session_nonce'] == self.base['session_nonce']
                    and not current['block_sync'] and not current['transition_pending']
                    and current['native_height'] == str(self.base_height) and current['app_hash'] == self.base_hash
                    and (socket_info.st_dev, socket_info.st_ino) == self.socket_identity
                    and self.process_identity(self.target_record) == self.engine_identity, 'NO_SOURCE_RESTART_OR_HEAD_CHANGE')
        elif self.scenario == 'blocks-withheld':
            require(current['outcome'] == 'STATUS' and current['session_nonce'] == self.newsession['session_nonce']
                    and current['block_sync'] and not current['transition_pending']
                    and current['native_height'] == str(self.base_height) and current['app_hash'] == self.base_hash,
                    'WITHHELD_SESSION_MUST_STILL_NEED_BLOCKS')
        self.negative_complete = True
        self.save('negative-observations.json', self.negative_observations)
        return {'terminal': self.terminal_observed, 'observed_seconds': elapsed,
                'negative_root_never_used_as_authority': True, 'no_second_cycle_or_ticket': True,
                'initial_submission_admitted': False, 'all_artifacts_absent': True,
                'native_history_scope': 'complete prefixes may extend; semantic stopped verification is separate'}

    def catchup(self, *, cleanup):
        if cleanup:
            require(self.scenario == 'blocks-withheld' and self.negative_complete
                    and time.monotonic() - self.trigger_started >= NEGATIVE_SECONDS, 'NEGATIVE_ORACLE_PRECEDES_CLEANUP_RECOVERY')
        else:
            require(self.scenario == 'uncommitted-anchor-probe', 'ONLY_PROBE_RESTORES_DURING_NEGATIVE')
            before_cooldown(self.trigger_started, time.monotonic())
        require(not self.restored and self.proxies.set_isolated('v003', False)['edges'] == 6, 'EXACT_ONCE_SIX_EDGE_RESTORE')
        self.restored = True
        started = time.monotonic()
        while True:
            self.budget.remaining()
            self.healthy_processes()
            health = self.health(self.target, may_be_unready=True)
            if health['ready'] and health['height'] >= self.first_checkpoint_height:
                checkpoint = self.api(self.target, {'operation': 'get_checkpoint', 'height': self.first_checkpoint_height})
                require(checkpoint.replay == self.first_checkpoint, 'ACTUAL_ABCI_COMMIT_ROOT_AND_HASH_CATCHUP')
                break
            require(time.monotonic() - started < 60, 'SEPARATE_CLEANUP_RECOVERY_BOUND')
            if not cleanup:
                before_cooldown(self.trigger_started, time.monotonic())
            time.sleep(0.25)
        transfer = base.native_catchup_events(self.events(self.target_record)[self.engine_offset:], self.base_height)
        if cleanup:
            dry = self.api(self.target, {'operation': 'dry_run', 'payment_b64': self.payment_bytes('second')})
            require(dry.get('status') == 'VALID_NOT_RESERVED' and dry.get('tx_id_hex') == self.second['tx_id_hex'],
                    'GENUINE_BYTES_VALID_ONLY_AFTER_COMMIT')
        else:
            # Reserve the complete single-call I/O allowance before dispatch;
            # no late validation may create a legitimate second cycle.
            before_cooldown(self.trigger_started, time.monotonic(), needed=2)
            dispatch = time.monotonic() - self.trigger_started
            self.api(self.target, {'operation': 'dry_run', 'payment_b64': self.payment_bytes(self.probe_label)}, 'UNKNOWN_ANCHOR')
            before_cooldown(self.trigger_started, time.monotonic())
            self.probe_retry = {'operation': 'dry_run', 'code': 'UNKNOWN_ANCHOR',
                                'dispatch_after_trigger_seconds': dispatch,
                                'completion_after_trigger_seconds': time.monotonic() - self.trigger_started,
                                'original_cooldown_seconds': COOLDOWN_SECONDS}
        self.no_admission()
        require(self.retained_artifacts('cleanup' if cleanup else 'probe-catchup') == self.old_artifacts,
                'OLD_CEC_ARTIFACTS_CHANGED_AFTER_SYNC')
        result = {'cleanup_only': cleanup, 'duration_seconds': time.monotonic() - started,
                  'native_transfer': transfer, 'caught_up_checkpoint': {'state_hash_hex':checkpoint.replay.state_hash.hex(),'root_hex':checkpoint.replay.root.hex(),'tree_size':checkpoint.replay.tree_size,'engine_block_hash_hex':checkpoint.replay.engine_block_hash.hex()},
                  'second_transaction_submitted_after_catchup': False}
        self.save('cleanup-recovery.json' if cleanup else 'probe-ordinary-catchup.json', result)
        return result

    def negative(self):
        initial = self.trigger()
        result = {'initial': initial}
        if self.scenario != 'sources-unavailable':
            result['accepted_lifecycle'] = self.accepted_session()
        if self.scenario == 'blocks-withheld':
            # This is a separately declared pause test, not a trigger retry:
            # require refusal before validation, exactly as production specifies.
            self.api(self.target, {'operation': 'submit_payment', 'payment_b64': self.payment_bytes('second')}, 'NOT_READY')
            result['paused_submission'] = 'NOT_READY'
        elif self.scenario == 'uncommitted-anchor-probe':
            result['ordinary_catchup'] = self.catchup(cleanup=False)
            result['pre_cooldown_probe'] = self.probe_retry
        result['bounded_negative'] = self.observe_negative()
        return result

    def negative_replay(self):
        first = self.fixture('replay', history_directory=str(self.first_history), history_height=self.first_checkpoint_height)
        require(first['ledger']['state_hash_hex'] == self.first_checkpoint.state_hash.hex() and first['ledger']['root_hex'] == self.first_checkpoint.root.hex() and first['ledger']['tree_size'] == self.first_checkpoint.tree_size,
                'GENUINE_FIRST_PAYMENT_SIGNED_REPLAY')
        if self.scenario == 'sources-unavailable':
            history, expected = self.collect_history(self.target, self.base_height, 'target-unchanged-prefix')
            target = self.fixture('replay', history_directory=str(history), history_height=self.base_height)
            require(target['ledger']['state_hash_hex'] == self.base_hash
                    and target['ledger']['root_hex'] == self.first['anchor_hex']
                    and target['native_tip_hex'] == expected.engine_block_hash.hex(), 'UNCHANGED_TARGET_SIGNED_PREFIX')
            return {'scope': 'retained genuine quorum T1 replay and live unchanged target prefix; stopped peer heads not queried',
                    'first_payment': first, 'target': target}
        tips = [self.health(op, may_be_unready=True)['height'] for op in self.operators]
        height = min(tips)
        require(height >= self.first_checkpoint_height, 'COMMON_POST_CATCHUP_HEIGHT')
        results = []
        roots = {self.first['anchor_hex'], first['ledger']['root_hex']}
        for operator in self.operators:
            history, expected = self.collect_history(operator, height, operator['operator_id'] + '-negative-final')
            replay = self.fixture('replay', history_directory=str(history), history_height=height)
            require(replay['ledger']['state_hash_hex'] == expected.state_hash.hex() and replay['ledger']['root_hex'] == expected.root.hex() and replay['ledger']['tree_size'] == expected.tree_size
                    and replay['native_tip_hex'] == expected.engine_block_hash.hex(), 'SIGNED_REPLAY_NODE_HASH')
            require(all(replay['ledger'][key] == first['ledger'][key]
                        for key in ['root_hex', 'tree_size', 'spent_count', 'burned_atomic']), 'NO_EXTRA_MONETARY_EFFECT')
            results.append(replay)
        require(all(value == results[0] for value in results), 'N4_SIGNED_REPLAY_DISAGREEMENT')
        if self.scenario == 'uncommitted-anchor-probe':
            require(self.probe['anchor_hex'] not in roots, 'PROBE_ROOT_NOT_IN_OBSERVED_HISTORY')
        self.no_admission()
        self.traces()
        self.terminal()
        return {'validators': 4, 'height': height, 'verified': results[0], 'only_T1_monetary_effect': True,
                'probe_scope': self.probe.get('scope', 'genuine native-verified received-output payment')}

    def negative_audit(self):
        audit = self.audit('final', self.prefixes)
        initial = {row['operator']: row for row in self.initial_audit['validators']}
        require([row['operator'] for row in audit['validators']] == [v['operator_id'] for v in self.operators], 'FINAL_NATIVE_AUDIT_N4')
        for row in audit['validators']:
            require(row['complete_private_history_verified'] is True and row['prefix_preserved'] is True
                    and all(row[key] == initial[row['operator']][key] for key in ['key_sha256', 'node_key_sha256', 'node_id']),
                    'NATIVE_PRIVATE_HISTORY_OR_IDENTITY_CHANGED')
        return {'native': audit, 'full_stopped_cec_writer_semantic_audit': 'NOT_RUN',
                'scope': 'native audit is read-only and retains genuine complete private prefixes; CEC scope is live settled sequence/continuity/artifacts and signed monetary replay'}


def main():
    budget = base.Budget()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--scenario', choices=SCENARIOS, required=True)
    parser.add_argument('--run', type=Path, required=True)
    parser.add_argument('--controller', type=Path, required=True)
    parser.add_argument('--input', type=Path, required=True)
    parser.add_argument('--wallet-helper', type=Path, required=True)
    parser.add_argument('--native-auditor', type=Path, required=True)
    parser.add_argument('--service-unit', required=True)
    args = parser.parse_args()
    os.umask(0o077)
    service, ram_guard = ram_only_service(args.service_unit)
    cold = base.load('sync_cold_utilities', ROOT / 'crates/cec-lab/tests/cold_backup.py', base.COLD)
    ownership = base.load('sync_owned_processes', ROOT / 'crates/cec-lab/tests/native_history_faults.py', base.OWNERSHIP)
    command_module = base.load('sync_owned_helpers', ROOT / 'crates/cec-lab/tests/mode_replay.py', base.COMMANDS)
    proxy_module = base.load('sync_bounded_proxies', ROOT / 'crates/cec-lab/tests/native_sync_proxy.py', base.PROXY)
    local = (ROOT / '.local').resolve(strict=True)
    for path, expected in [(args.wallet_helper, base.WALLET_HELPER), (args.native_auditor, base.NATIVE_AUDITOR)]:
        require(path.is_absolute() and path.is_relative_to(local), 'FROZEN_HELPER_PRIVATE_PATH')
        info = cold.private(path)
        require(stat.S_IMODE(info.st_mode) == 0o500 and base.digest(path) == expected, 'FROZEN_HELPER_BINARY_PIN')
    seed = json.loads(cold.read(args.input, 65536), object_pairs_hook=base.pairs)
    require(isinstance(seed, dict) and set(seed) == {'sender', 'recipient', 'amount', 'respend_recipient',
            'respend_amount', 'historical_sender', 'historical_amount'}, 'PRIVATE_INPUT_FIELDS')
    require(len({seed[key] for key in ['sender', 'recipient', 'respend_recipient', 'historical_sender']}) == 4
            and all(isinstance(seed[key], str) and re.fullmatch('[a-z][a-z0-9_]{0,31}', seed[key])
                    for key in ['sender', 'recipient', 'respend_recipient', 'historical_sender'])
            and all(type(seed[key]) is int and 0 < seed[key] < 2**63 for key in ['amount', 'respend_amount', 'historical_amount']),
            'PRIVATE_INPUT_TYPES')
    run_path = args.run.absolute()
    cold.private(run_path, True)
    require(run_path.is_relative_to(local), 'PRIVATE_RUN_PATH')
    lab = base.load('sync_frozen_driver', run_path / 'bin/cec-lab-driver.py', base.DRIVER)
    run = lab.Run(run_path)
    run.lab = lab
    require(run.manifest['mode'] in ['cec', 'bft-control'] and run.manifest['guarded_engine']['candidate_lock_sha256'] == base.CANDIDATE
            and [v['operator_id'] for v in run.manifest['validators']] == ['v000', 'v001', 'v002', 'v003']
            and len(run.manifest.get('native_peer_proxies', [])) == 12, 'FRESH_SYNC_CANDIDATE_N4')
    for name, expected in base.BINARIES.items():
        require(run.manifest['binaries'][name]['sha256'] == expected, 'FROZEN_CURRENT_RUNTIME_REQUIRED')
    require(all(run.manifest['resources'][key] == 1 for key in
                ['proof_workers', 'node_proof_threads', 'engine_workers', 'verification_workers', 'collector_workers'])
            and run.manifest['resources']['checkpoint_interval_ms'] == 5000, 'DECLARED_RESOURCE_AND_TIMER_PLAN')
    require(not run.processes() and not (run_path / 'LOCAL-APP-TEST.json').exists(), 'NEVER_STARTED_NATIVE_RUN')
    require(all(run.native_preflight(operator)['height'] == 0 for operator in run.manifest['validators']), 'PRISTINE_NATIVE_HISTORY')
    directory = args.controller.absolute()
    require(directory.parent.resolve(strict=True) == directory.parent and directory.is_relative_to(local)
            and not directory.exists() and not directory.is_symlink()
            and not directory.is_relative_to(run_path) and not run_path.is_relative_to(directory), 'NEW_DISJOINT_PRIVATE_CONTROLLER')
    cold.private(directory.parent, True)
    directory.mkdir(mode=0o700)
    cold.write_new(directory / 'operation.lock', b'')
    marker = {'schema': 'cec-native-sync-test-v0', 'run_id': run.manifest['run_id'], 'manifest_sha256': run.manifest_hash}
    cold.write_new(run_path / 'NATIVE-SYNC-TEST.json', cold.encoded(marker))
    cold.write_new(directory / 'CONTROLLER-SENTINEL.json', cold.encoded({**marker, 'canonical_path': str(directory),
                     'source_sha256': base.digest(Path(__file__)), 'scenario': args.scenario,
                     'positive_runner_sha256': POSITIVE, 'controller_id': uuid.uuid4().hex}))
    experiment = Experiment(run, directory, args.wallet_helper, args.native_auditor, cold, ownership,
                            command_module, proxy_module, budget, seed, scenario=args.scenario)
    result = {'schema': 'cec-native-sync-negative-result-v0', 'scenario': args.scenario, 'status': 'RUNNING', 'run_id': run.manifest['run_id'],
              'manifest_sha256': run.manifest_hash, 'mode': run.manifest['mode'], 'service_enforcement': service,
              'source_sha256': base.digest(Path(__file__)), 'plan_sha256': PLAN, 'positive_runner_sha256': POSITIVE,
              'scope': 'finite bounded native recovery negatives; no full stopped CEC semantic history audit; altered-root case has no valid-proof claim',
              'candidate_lock_sha256': base.CANDIDATE,
              'wallet_helper_sha256': base.WALLET_HELPER, 'native_auditor_sha256': base.NATIVE_AUDITOR,
              'deferred_cleanup_signals': [],
              'bounds': {'whole_seconds': 600, 'work_seconds': 535, 'service_runtime_seconds': 540, 'service_stop_seconds': 60,
                         'heavy_workers': 12, 'node_engine_workers': 8, 'proxy_selector_threads': 1,
                         'helper_rayon_threads': 1, 'nested_observer_go_threads': 2,
                         'replay_heights': 128, 'replay_total_bytes': 64 * 1024 * 1024,
                         'control_call_seconds': 2, 'control_reply_observation_limit': 512,
                         'coordinator_cycle_seconds': 60, 'native_lifecycle_seconds': 15,
                         'sampled_height_stop_is_not_literal_native_commit_cap': True,
                         'negative_observation_seconds': NEGATIVE_SECONDS, 'negative_phase_seconds': 70,
                         'read_only_observation_seconds': 2,
                         'separate_cleanup_recovery_seconds': 60, 'initial_submission_retries': 0}}
    interrupted = Interruption(result)
    for number in [signal.SIGINT, signal.SIGTERM, signal.SIGALRM]:
        signal.signal(number, interrupted)
    with cold.file_lock(directory / 'operation.lock'):
        try:
            result['initial'] = experiment.stage('initial_private_audit_and_payments', 80, experiment.prepare_initial)
            result['start'] = experiment.stage('genuine_native_start', 90, experiment.start)
            result['partition'] = experiment.stage('frozen_six_edge_native_partition', 35, experiment.partition)
            result['first_payment'] = experiment.stage('healthy_quorum_payment_checkpoint', 60, experiment.first_payment)
            result['second_payment_prepared'] = experiment.stage('verified_received_output_prepare', 60, experiment.prepare_respend)
            result['settled_cec_baseline'] = experiment.stage('settled_target_no_commit_baseline', 10, experiment.settled_baseline)
            if args.scenario == 'sources-unavailable':
                result['source_stop'] = experiment.stage('owned_higher_native_sources_stopped', 25, experiment.stop_hint_sources)
            result['negative'] = experiment.stage('bounded_negative_recovery_observation', 70, experiment.negative)
            if args.scenario == 'blocks-withheld':
                result['cleanup_recovery'] = experiment.stage('separate_post_negative_cleanup_recovery', 60,
                                                               lambda: experiment.catchup(cleanup=True))
            result['signed_replay'] = experiment.stage('independent_negative_signed_replay', 75, experiment.negative_replay)
            result['normal_stop'] = experiment.stage('SIGINT_SIGTERM_owned_normal_shutdown', 30, lambda: experiment.stop(True))
            result['stopped_native_history'] = experiment.stage('strict_retained_native_history_audit', 35, experiment.negative_audit)
            # Constructor revalidates every frozen binary/config/source identity.
            lab.Run(run_path)
            cold.stopped(run)
            result['status'] = 'PASS'
        except BaseException as error:
            result['status'] = 'FAIL'
            result['error'] = str(error) if isinstance(error, (Failure, proxy_module.ProxyFailure)) else type(error).__name__
        finally:
            interrupted.cleaning = True
            signal.setitimer(signal.ITIMER_REAL, 0)
            errors = []
            # Do not close the attached listeners before owned signing processes.
            # A repeated signal is deferred, never allowed to interrupt cleanup.
            for action in [lambda: experiment.stop(False), experiment.commands.cleanup]:
                try:
                    action()
                except BaseException as error:
                    errors.append(type(error).__name__)
            if experiment.proxies is not None:
                try:
                    result['proxy_counters'] = experiment.proxies.snapshot()
                except BaseException as error:
                    errors.append(type(error).__name__)
                try:
                    experiment.proxies.close()
                except BaseException as error:
                    errors.append(type(error).__name__)
            for fd in experiment.fds:
                try:
                    os.close(fd)
                except OSError:
                    errors.append('OWNED_DESCRIPTOR_CLOSE_FAILED')
            try:
                cold.stopped(run)
            except BaseException as error:
                errors.append(type(error).__name__)
            record_swap_after_cleanup(result, service, ram_guard, errors)
            if errors:
                result['status'] = 'FAIL'
                result['cleanup_errors'] = errors
            result['stages'] = experiment.stages
            result['cleanup_observations'] = experiment.cleanup_observations
            result['duration_seconds'] = time.monotonic() - budget.started
            result['http_calls'] = experiment.calls
            result['http_response_bytes'] = experiment.call_bytes
            result['signed_history_bytes'] = experiment.history_bytes
            result['negative_terminal_observed'] = experiment.terminal_observed
            result['negative_complete'] = experiment.negative_complete
            result['read_only_observation_count'] = len(experiment.read_observation_attempts)
            result['read_only_busy_count'] = sum(row['busy'] for row in experiment.read_observation_attempts)
            result['all_recorded_direct_children_reaped'] = all(p.poll() is not None for p, _ in experiment.owned.children)
            result['all_helper_groups_stopped'] = all(p.returncode is not None for p, _ in experiment.commands.children)
            experiment.save('health-observations.json', experiment.observations)
            experiment.save('control-observations.json', experiment.control_observations)
            experiment.save('negative-observations-final.json', experiment.negative_observations)
            experiment.save('read-only-observation-attempts.json', experiment.read_observation_attempts)
            experiment.save('result.json', result)
    print(json.dumps({'status': result['status'], 'scenario': args.scenario, 'run_id': result['run_id'], 'result': str(directory / 'result.json')}))
    return 0 if result['status'] == 'PASS' else 1


if __name__ == '__main__':
    raise SystemExit(main())
