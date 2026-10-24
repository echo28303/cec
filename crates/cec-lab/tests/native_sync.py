#!/usr/bin/env python3
"""Finite genuine unknown-anchor -> guarded native self-exec -> payment catch-up.

Fresh n4 only, immutable directed loopback P2P proxies, no imported state/history.
All payment requests, control sessions, logs and histories remain owner-only.
"""
import argparse
import base64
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
import subprocess
import sys
import time
import urllib.request
import uuid
ROOT = Path(os.environ.get('CEC_LAB_REPOSITORY', str(Path(__file__).resolve().parents[3]))).resolve()
os.environ['CEC_LAB_REPOSITORY'] = str(ROOT)
sys.dont_write_bytecode = True
DRIVER = '1019ecf7c4d2d3ca000fc27cc3914bc0092d4890b77782a725e9bca591e68663'
COLD = '8f797eaeed98895c945c2214356028f3811a932a43355b0c7fd6f0c0e4f3ecbf'
OWNERSHIP = 'fe154c72a155595d13bd7331ff58c5b95b442192cf74eb9f6ea37e95feeecd1c'
COMMANDS = '23e013b192672be5b6e57eba1cd6c047dc0f40fbeb1761a7877368266c7b7b17'
PROXY = '3475bd0924f70a05639b7db988888594232b95e18e420633adc27b9ba6d4d319'
CANDIDATE = '48adab4387c976516edb8ee40424058dad9b99141326c4b49760cb6b8ffd570b'
WALLET_HELPER = 'ec439de5b7bc3a4918ade126684eb9b549a6e69b826199f4d72bed5a63c36cbe'
NATIVE_AUDITOR = '07e7928e32b183298ebee4d7c1bae1634722f91eed14f934081f4c2eb86a6208'
BINARIES = {'node': '77c8446134d82505e4d8d5df5f8a033292423b5979763b825ac0b1d5d0fc1b99', 'wallet': '5d87f5206a24502045b8d80093ed7d63eeb49a4198dfedcca183a81eaa71e679', 'generator': 'e205664bae7ff91f8ae3be2bc66ac005b813510ea6f0a616066385c10dc466a8'}

class SyncFailure(Exception):
    pass

def require(value, code):
    if not value:
        raise SyncFailure(code)

def digest(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()

def load(name, path, expected):
    require(digest(path) == expected, 'REVIEWED_SOURCE_PIN')
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

def canonical_number(value, maximum):
    require(isinstance(value, str) and value.isascii() and value.isdigit() and (str(int(value)) == value) and (int(value) <= maximum), 'CANONICAL_DECIMAL')
    return int(value)

def hex_string(value, length):
    return isinstance(value, str) and re.fullmatch('[0-9a-f]{' + str(length) + '}', value) is not None

def validate_control(reply, request):
    fields = {'schema', 'run_id', 'cec_config_hash', 'genesis_sha256', 'node_id', 'request_id', 'session_nonce', 'control_epoch', 'outcome', 'code', 'native_height', 'block_id_hash', 'app_hash', 'block_sync', 'transition_pending'}
    require(isinstance(reply, dict) and set(reply) == fields, 'CONTROL_RESPONSE_FIELDS')
    require(all((reply[k] == request[k] for k in ['schema', 'run_id', 'cec_config_hash', 'genesis_sha256', 'node_id', 'request_id'])), 'CONTROL_RESPONSE_IDENTITY')
    require(hex_string(reply['session_nonce'], 64) and type(reply['block_sync']) is bool and (type(reply['transition_pending']) is bool), 'CONTROL_RESPONSE_TYPES')
    canonical_number(reply['control_epoch'], 2 ** 64 - 1)
    canonical_number(reply['native_height'], 2 ** 63 - 1)
    require(all((reply[k] == '' or hex_string(reply[k], 64) for k in ['block_id_hash', 'app_hash'])), 'CONTROL_RESPONSE_HASH')
    require((reply['outcome'], reply['code']) in [('STATUS', 'OK'), ('REFUSED', 'IDENTITY_OR_SESSION'),
                                                ('BUSY', 'VERIFIER_OCCUPIED')], 'CONTROL_STATUS_OUTCOME')
    if reply['outcome'] == 'STATUS':
        require(int(reply['control_epoch']) > 0, 'CONTROL_STATUS_ZERO_EPOCH')
    if reply['outcome'] == 'BUSY':
        # The unbuffered verifier has not inspected native state or established
        # a status barrier. Its atomic epoch is only an observation, not proof.
        require(reply['native_height'] == '0' and reply['block_id_hash'] == '' and reply['app_hash'] == ''
                and not reply['block_sync'] and not reply['transition_pending'], 'CONTROL_BUSY_HAS_NO_NATIVE_STATE')
    return reply

def join_trace(requests, accepted, run_id, height, hint_hashes):
    candidates = []
    for request in requests:
        require(set(request) == {'event', 'run_id', 'request_id', 'expected_height', 'expected_control_epoch', 'commit_hint_sha256'}, 'REQUEST_TRACE_FIELDS')
        require(request['run_id'] == run_id and hex_string(request['request_id'], 32) and (canonical_number(request['expected_height'], 2 ** 63 - 1) == height) and (canonical_number(request['expected_control_epoch'], 2 ** 64 - 1) > 0) and (request['commit_hint_sha256'] in hint_hashes), 'REQUEST_TRACE_CONTEXT')
        matching = [event for event in accepted if event.get('run_id') == run_id and event.get('request_id') == request['request_id'] and (event.get('native_height') == str(height))]
        require(len(matching) <= 1, 'DUPLICATE_NATIVE_ACCEPTED_TRACE')
        if matching:
            candidates.append({'request': request, 'native_accepted': {'run_id': run_id, 'request_id': request['request_id'], 'native_height': str(height)}})
    require(len(candidates) <= 1, 'MULTIPLE_NATIVE_RESTARTS')
    return candidates[0] if candidates else None

def complete_prefix(raw):
    offset = 0
    sequence = 0
    tip = '0' * 64
    last = 0
    while len(raw) - offset >= 4:
        length = struct.unpack_from('>I', raw, offset)[0]
        require(0 < length <= 65536 and sequence < 131072, 'NATIVE_PREFIX_FRAME_BOUND')
        if offset + 4 + length + 32 > len(raw):
            break
        body = raw[offset + 4:offset + 4 + length]
        checksum = raw[offset + 4 + length:offset + 4 + length + 32]
        require(hashlib.sha256(body).digest() == checksum, 'NATIVE_PREFIX_CHECKSUM')
        row = json.loads(body, object_pairs_hook=pairs)
        sequence += 1
        require(set(row) == {'sequence', 'previous', 'kind', 'data'} and row['sequence'] == sequence and (row['previous'] == tip), 'NATIVE_PREFIX_SEQUENCE')
        offset += 4 + length + 32
        tip = checksum.hex()
        if row['kind'] in ['BIND', 'COMMIT', 'REJECT']:
            last = offset
    require(last > 0, 'NATIVE_COMPLETE_PREFIX_REQUIRED')
    return {'bytes': last, 'sha256': hashlib.sha256(raw[:last]).hexdigest()}

def pairs(items):
    out = {}
    for key, value in items:
        require(key not in out, 'DUPLICATE_JSON_FIELD')
        out[key] = value
    return out


def request_url(address, native):
    require(re.fullmatch(r'127\.0\.0\.1:[1-9][0-9]{0,4}', address) is not None, 'LOOPBACK_HTTP')
    require(type(native) is bool, 'FIXED_HTTP_ROUTE')
    return 'http://' + address + ('/' if native else '/v0')

def native_catchup_events(events, base_height):
    accepted = [i for i, row in enumerate(events) if row.get('_msg') == 'CEC_NATIVE_SYNC_ACCEPTED']
    require(len(accepted) == 1, 'EXACT_ONE_CLAIMED_NATIVE_TICKET')
    switches = [(i, row) for i, row in enumerate(events) if i > accepted[0]
                and row.get('_msg') == 'Time to switch to consensus reactor!'
                and row.get('module') == 'blocksync' and row.get('level') == 'info']
    require(switches, 'POST_EXEC_NATIVE_CONSENSUS_SWITCH_REQUIRED')
    first_index, first = switches[0]
    require(type(first.get('height')) is int and first['height'] >= base_height + 2,
            'ZERO_BLOCK_SWITCH_IS_NOT_BLOCKSYNC')
    commits = [(i, row) for i, row in enumerate(events) if accepted[0] < i < first_index
               and row.get('_msg') == 'committed state' and row.get('module') == 'state'
               and row.get('level') == 'info' and type(row.get('height')) is int]
    require(any(row['height'] == base_height + 1 for _, row in commits),
            'HPLUS1_ABCI_COMMIT_MUST_PRECEDE_FIRST_SWITCH')
    return {'scope': 'source-backed native ApplyVerifiedBlock/ABCI Commit before first consensus switch; no packet-body claim',
            'ordered_events': [{'log_index': i, 'event': row['_msg'], 'module': row['module'], 'height': row['height']}
                               for i, row in commits + [switches[0]]]}
class Budget:
    """Absolute work deadline includes preflight; final65s is for teardown."""
    def __init__(self, clock=time.monotonic):
        self.clock = clock
        self.started = clock()
        self.work_until = self.started + 535
        self.phase_until = self.work_until

    def enter(self, seconds):
        require(0 < seconds <= 195 and self.work_until - self.clock() >= seconds,
                "INSUFFICIENT_REMAINING_PHASE_BUDGET")
        self.phase_until = self.clock() + seconds

    def remaining(self):
        value = min(self.phase_until, self.work_until) - self.clock()
        require(value > 0, "NATIVE_SYNC_PHASE_DEADLINE")
        return value


def validate_service(properties, kernel, pid, unit, self_group, affinity):
    require(properties.get("Id") == unit and properties.get("MainPID") == str(pid)
            and properties.get("ActiveState") == "active"
            and properties.get("ControlGroup") == self_group
            and self_group.startswith("/user.slice/") and self_group.endswith("/" + unit),
            "DEDICATED_SERVICE_IDENTITY")
    require(properties.get("RuntimeMaxUSec", "").replace(" ", "") == "9min"
            and properties.get("TimeoutStopUSec") == "1min"
            and properties.get("KillMode") == "mixed" and properties.get("SendSIGKILL") == "yes",
            "WHOLE_EXPERIMENT_WATCHDOG_REQUIRED")
    quota = kernel["cpu_max"].split()
    require(len(quota) == 2 and all(v.isascii() and v.isdigit() for v in quota)
            and int(quota[1]) > 0 and int(quota[0]) == 12 * int(quota[1])
            and kernel["memory_max"] == str(32 * 1024**3)
            and kernel["pids_max"] == "256" and len(affinity) == 12,
            "EFFECTIVE_KERNEL_RESOURCE_LIMITS_REQUIRED")


def service_limits(unit):
    require(re.fullmatch(r"cec-native-sync-[a-z0-9][a-z0-9-]{0,63}\.service", unit) is not None,
            "DEDICATED_NATIVE_SYNC_SERVICE_NAME")
    wanted = ["Id", "InvocationID", "MainPID", "ControlGroup", "RuntimeMaxUSec", "TimeoutStopUSec",
              "KillMode", "SendSIGKILL", "MemoryMax", "TasksMax", "ActiveState", "CPUAffinity"]
    observed = subprocess.run(["systemctl", "--user", "show", unit, "--property=" + ",".join(wanted)],
                              capture_output=True, text=True, timeout=5, check=False)
    require(observed.returncode == 0 and len(observed.stdout) <= 16384,
            "SERVICE_PROPERTIES_UNAVAILABLE")
    properties = dict(line.split("=", 1) for line in observed.stdout.splitlines())
    self_cgroup = Path("/proc/self/cgroup").read_text().strip()
    require(self_cgroup.startswith("0::/") and "\n" not in self_cgroup, "UNIFIED_OWNED_SERVICE_CGROUP")
    group_name = self_cgroup[3:]
    group = Path("/sys/fs/cgroup") / group_name.lstrip("/")
    require(group.resolve(strict=True) == group, "CGROUP_CANONICAL_PATH")
    kernel = {name: (group / filename).read_text().strip() for name, filename in
              [("cpu_max", "cpu.max"), ("memory_max", "memory.max"), ("pids_max", "pids.max")]}
    affinity = sorted(os.sched_getaffinity(0))
    validate_service(properties, kernel, os.getpid(), unit, group_name, affinity)
    return {"properties": properties, "kernel": kernel, "cpu_affinity": affinity,
            "cpuset_enforcement": "unavailable; inherited affinity plus kernel whole-service CPU quota",
            "terminal_cgroup_empty_check": "required from external service wait/closeout, not asserted by live runner"}



class Experiment:
    def __init__(self, run, directory, wallet_helper, auditor, cold, ownership, command_module, proxy_module, budget, seed):
        self.run, self.directory, self.cold, self.budget = run, directory, cold, budget
        self.helper, self.auditor, self.seed = wallet_helper, auditor, seed
        self.owned = ownership.OwnedProcesses(run)
        self.commands = command_module.Commands(cold, directory)
        self.proxy_module, self.proxies = proxy_module, None
        self.calls, self.call_bytes, self.history_bytes = 0, 0, 0
        self.control_observations = []
        self.stages, self.observations = [], []
        self.fds, self.cleanup_observations = [], []
        self.helper_index = 0
        self.operators = run.manifest['validators']
        self.target = self.operators[3]
        self.healthy = self.operators[:3]
        self.original_request = run.lab.request
        run.spawn = self.spawn
        run.lab.command = self.command
        run.lab.request = self.driver_request

    def stage(self, name, seconds, action):
        self.budget.enter(seconds)
        row = {'name': name, 'limit_seconds': seconds, 'status': 'RUNNING'}
        self.stages.append(row)
        start = time.monotonic()
        signal.setitimer(signal.ITIMER_REAL, self.budget.remaining())
        try:
            value = action()
            self.budget.remaining()
            row['status'] = 'PASS'
            return value
        finally:
            if row['status'] != 'PASS':
                row['status'] = 'FAIL'
            row['duration_seconds'] = time.monotonic() - start
            signal.setitimer(signal.ITIMER_REAL, 0)

    def save(self, name, value):
        self.cold.write_new(self.directory / name, self.cold.encoded(value))

    def command(self, argv, log, timeout, workers=1):
        require(workers == 1, 'ONE_HELPER_PROOF_WORKER')
        return self.commands(argv, log, min(timeout, max(1, int(self.budget.remaining()))), 1)

    def driver_request(self, address, value, **options):
        self.budget.remaining()
        options['timeout'] = min(options.get('timeout', 2), self.budget.remaining())
        result = self.original_request(address, value, **options)
        self.budget.remaining()
        return result

    def spawn(self, operator, kind, records):
        self.budget.remaining()
        self.proxies.check()
        self.owned.records = records
        return self.owned.spawn(operator, kind)[1]

    def healthy_processes(self):
        self.proxies.check()
        for process, record in self.owned.children:
            require(process.poll() is None and self.run.check_process(record), 'OWNED_PROCESS_EXITED')
            require((self.run.path / record['log']).stat().st_size <= 64 * 1024 * 1024, 'PRIVATE_NATIVE_LOG_BOUND')

    def http(self, address, payload, limit, *, native):
        self.budget.remaining()
        require(re.fullmatch(r'127\.0\.0\.1:[1-9][0-9]{0,4}', address) is not None, 'LOOPBACK_HTTP')
        self.calls += 1
        require(self.calls <= 1200, 'HTTP_CALL_BOUND')
        request = urllib.request.Request(request_url(address, native), data=self.cold.encoded(payload),
                                        headers={'Content-Type': 'application/json'}, method='POST')
        with self.run.lab.OPENER.open(request, timeout=min(2, self.budget.remaining())) as response:
            raw = response.read(limit + 1)
        require(len(raw) <= limit, 'HTTP_RESPONSE_BOUND')
        self.call_bytes += len(raw)
        require(self.call_bytes <= 128 * 1024 * 1024, 'HTTP_TOTAL_BYTE_BOUND')
        self.cold.write_new(self.directory / f'http-{self.calls:04}.raw', raw)
        self.budget.remaining()
        if not native and self.run.lab.checkpoints.is_checkpoint(payload):
            return self.run.lab.checkpoints.decode(raw,payload,response.headers),raw
        return json.loads(raw, object_pairs_hook=pairs), raw

    def api(self, operator, payload, expected_error=None):
        value, _ = self.http(operator['api_address'], payload,
                             16 * 1024 * 1024 if payload['operation'] == 'get_checkpoint' else 65536, native=False)
        if self.run.lab.checkpoints.is_checkpoint(payload):
            if expected_error is not None:
                require(value.code == expected_error,'EXPECTED_API_REFUSAL')
                return value
            page=value.require_page()
            return page.checkpoints[0] if payload['operation']=='get_checkpoint' else page
        require(isinstance(value, dict) and set(value) == {'ok', 'data', 'code'}, 'API_ENVELOPE')
        if expected_error is not None:
            require(value['ok'] is False and value['data'] is None and value['code'] == expected_error,
                    'EXPECTED_API_REFUSAL')
            return value
        require(value['ok'] is True and value['code'] is None and isinstance(value['data'], dict),
                'UNEXPECTED_API_REJECTION')
        return value['data']

    def rpc(self, operator, method, params=None, limit=65536):
        value, raw = self.http(operator['engine_rpc'], {'jsonrpc': '2.0', 'id': 1, 'method': method, 'params': params or {}}, limit, native=True)
        require(isinstance(value, dict) and value.get('jsonrpc') == '2.0' and value.get('id') == 1
                and not value.get('error') and isinstance(value.get('result'), dict), 'NATIVE_RPC_ENVELOPE')
        return value['result'], raw

    def health(self, operator, *, may_be_unready=False):
        value = self.api(operator, {'operation': 'get_health'})
        require(value.get('config_hash_hex') == self.run.manifest['config_hash_hex']
                and value.get('profile_id_hex') == self.run.manifest['profile_id_hex']
                and value.get('signing_halted') is False and type(value.get('height')) is int
                and 0 <= value['height'] <= 128 and type(value.get('ready')) is bool,
                'HEALTH_CONTEXT_OR_HALT')
        self.observations.append({'elapsed_seconds': time.monotonic() - self.budget.started,
                                  'operator': operator['operator_id'], 'health': value})
        require(len(self.observations) <= 1024, 'HEALTH_OBSERVATION_BOUND')
        require(may_be_unready or value['ready'], 'UNEXPECTED_NODE_NOT_READY')
        return value

    def fixture(self, action, **fields):
        self.helper_index += 1
        label = f'fixture-{self.helper_index:02}-{action}'
        output = self.directory / (label + '-result.json')
        job = {'schema': 'cec-anchor-sync-fixture-v0', 'run': str(self.run.path),
               'run_id': self.run.manifest['run_id'], 'manifest_sha256': self.run.manifest_hash,
               'action': action, 'output': str(output), **fields}
        path = self.directory / (label + '-job.json')
        self.cold.write_new(path, self.cold.encoded(job))
        self.command([str(self.helper), '--input', str(path)], self.directory / (label + '.log'), 90)
        result = json.loads(self.cold.read(output, 4 * 1024 * 1024), object_pairs_hook=pairs)
        require(result.get('schema') == 'cec-anchor-sync-fixture-result-v0' and result.get('status') == 'PASS'
                and result.get('run_id') == self.run.manifest['run_id'] and result.get('manifest_sha256') == self.run.manifest_hash
                and result.get('action') == action and result.get('mode') == self.run.manifest['mode'], 'WALLET_FIXTURE_RESULT')
        return result['data']

    def audit(self, action, prefixes):
        output = self.directory / ('native-audit-' + action + '-result.json')
        job = {'schema': 'cec-native-sync-audit-v0', 'run': str(self.run.path),
               'run_id': self.run.manifest['run_id'], 'manifest_sha256': self.run.manifest_hash,
               'action': action, 'output': str(output), 'prefixes': prefixes}
        path = self.directory / ('native-audit-' + action + '-job.json')
        self.cold.write_new(path, self.cold.encoded(job))
        self.command([str(self.auditor), '-test.run=^TestNativeSyncAuditJob$', '-test.timeout=25s',
                      '-cec-native-sync-audit-input=' + str(path)], self.directory / ('native-audit-' + action + '.log'), 30)
        result = json.loads(self.cold.read(output, 65536), object_pairs_hook=pairs)
        require(result.get('schema') == 'cec-native-sync-audit-result-v0' and result.get('status') == 'PASS'
                and result.get('run_id') == self.run.manifest['run_id'] and result.get('manifest_sha256') == self.run.manifest_hash
                and result.get('action') == action and result.get('no_signing_or_history_change') is True,
                'NATIVE_AUDIT_RESULT')
        return result

    def prepare_initial(self):
        initial = self.audit('initial', [])
        require(len(initial['validators']) == 4, 'INITIAL_NATIVE_AUDIT_N4')
        values = {}
        for label, sender, amount in [('first', self.seed['sender'], self.seed['amount']),
                                      ('historical', self.seed['historical_sender'], self.seed['historical_amount'])]:
            recipient = self.seed['recipient'] if label == 'first' else self.seed['respend_recipient']
            values[label] = self.fixture('prepare', sender=sender, recipient=recipient, amount=amount,
                payment_file=str(self.directory / (label + '-payment.bin')),
                request_file=str(self.directory / (label + '-request.json')))
            require(values[label]['ledger']['height'] == 0 and values[label]['native_payment_verified'] is True
                    and values[label]['received_output_consumed'] is False, 'GENESIS_PAYMENT_ORACLE')
        self.first, self.historical = values['first'], values['historical']
        self.initial_audit = initial
        return {'audit': initial, **values}

    def start(self):
        self.proxies = self.proxy_module.ProxyNetwork(self.run.manifest['native_peer_proxies'])
        self.run.attach_native_peer_proxies({key: value.fileno() for key, value in self.proxies.listeners.items()})
        result = self.run.start()
        require(result['ready'] and len(result['nodes']) == 4, 'N4_READY')
        self.healthy_processes()
        for process, _ in self.owned.children:
            require(os.sched_getaffinity(process.pid) == os.sched_getaffinity(0), 'DESCENDANT_CPU_AFFINITY')
        self.target_record = self.run.latest(self.owned.records, 'v003', 'engine')
        self.target_node_record = self.run.latest(self.owned.records, 'v003', 'node')
        self.engine_identity = self.process_identity(self.target_record)
        return result

    def process_identity(self, record):
        require(self.run.check_process(record), 'PROCESS_IDENTITY')
        executable = Path(f'/proc/{record["pid"]}/exe').stat()
        return {'pid': record['pid'], 'start_ticks': record['start_ticks'], 'boot_id': record['boot_id'],
                'executable_device': executable.st_dev, 'executable_inode': executable.st_ino}

    def control(self, nonce=''):
        # All attempts share the original two-second I/O deadline and the
        # current phase budget. Only the exact non-barrier BUSY is retryable.
        until = time.monotonic() + min(2, self.budget.remaining())
        while True:
            self.budget.remaining()
            require(time.monotonic() < until, 'CONTROL_IO_DEADLINE')
            self.healthy_processes()
            reply = self.control_exchange(nonce, until)
            require(len(self.control_observations) < 512, 'CONTROL_OBSERVATION_BOUND')
            self.control_observations.append({'elapsed_seconds': time.monotonic() - self.budget.started,
                                              'reply': reply})
            self.budget.remaining()
            require(time.monotonic() < until, 'CONTROL_IO_DEADLINE')
            if reply['outcome'] != 'BUSY':
                return reply
            time.sleep(min(0.02, max(0, until - time.monotonic())))

    def control_exchange(self, nonce, until):
        directory = self.run.path / self.target['native_guard_directory']
        self.cold.private(directory, True)
        fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            path = f'/proc/self/fd/{fd}/sync-control.sock'
            before = os.lstat(path)
            require(stat.S_ISSOCK(before.st_mode) and stat.S_IMODE(before.st_mode) == 0o600
                    and before.st_uid == os.getuid() and before.st_nlink == 1, 'CONTROL_SOCKET_IDENTITY')
            request = {'schema': 'cec-native-sync-control-v0', 'command': 'status',
                       'run_id': self.run.manifest['run_id'], 'cec_config_hash': self.run.manifest['config_hash_hex'],
                       'genesis_sha256': self.run.manifest['engine_genesis_sha256'], 'node_id': self.target['engine_node_id'],
                       'request_id': uuid.uuid4().hex, 'session_nonce': nonce}
            raw = self.cold.encoded(request)
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
                remaining = until - time.monotonic()
                require(remaining > 0, 'CONTROL_IO_DEADLINE')
                connection.settimeout(remaining)
                connection.connect(path)
                pid, uid, _ = struct.unpack('3i', connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
                after = os.lstat(path)
                require(pid == self.target_record['pid'] and uid == os.getuid()
                        and (before.st_dev, before.st_ino) == (after.st_dev, after.st_ino), 'CONTROL_PEER_AUTHENTICATION')
                remaining = until - time.monotonic()
                require(remaining > 0, 'CONTROL_IO_DEADLINE')
                connection.settimeout(remaining)
                connection.sendall(struct.pack('>I', len(raw)) + raw)
                def read_exact(length):
                    out = bytearray()
                    while len(out) < length:
                        remaining = until - time.monotonic()
                        require(remaining > 0, 'CONTROL_IO_DEADLINE')
                        connection.settimeout(remaining)
                        part = connection.recv(length - len(out))
                        require(part, 'CONTROL_EOF')
                        out.extend(part)
                    return bytes(out)
                size = struct.unpack('>I', read_exact(4))[0]
                require(0 < size <= 4096, 'CONTROL_FRAME_BOUND')
                reply = validate_control(json.loads(read_exact(size), object_pairs_hook=pairs), request)
            return reply
        finally:
            os.close(fd)

    def wait_partition_baseline(self):
        stable, previous = 0, None
        while True:
            self.budget.remaining()
            self.healthy_processes()
            # A commit can briefly leave the durable and native heads unaligned.
            # Observe this within the existing phase budget, while requiring all
            # nodes to be ready before accepting a stable partition baseline.
            target = self.health(self.target, may_be_unready=True)
            healthy = [self.health(operator, may_be_unready=True) for operator in self.healthy]
            heights = [value['height'] for value in healthy]
            stable = stable + 1 if target['height'] == previous else 0
            previous = target['height']
            if (stable >= 3 and target['height'] >= 1 and min(heights) >= target['height'] + 2
                    and target['ready'] and all(value['ready'] for value in healthy)):
                return target
            time.sleep(0.25)

    def partition(self):
        before = self.proxies.snapshot()
        net_info = {}
        for operator in self.operators:
            info, _ = self.rpc(operator, 'net_info')
            peers = info.get('peers')
            require(isinstance(peers, list) and 2 <= len(peers) <= 3, 'NATIVE_FIXED_PEER_CONNECTIONS')
            allowed = {row['engine_node_id'] for row in self.operators if row != operator}
            require(all(p.get('node_info', {}).get('id') in allowed for p in peers), 'NATIVE_PEER_NODE_ID')
            net_info[operator['operator_id']] = [{'id': p['node_info']['id'], 'is_outbound': p['is_outbound'],
                                                 'remote_ip': p['remote_ip']} for p in peers]
        require(self.proxies.set_isolated('v003', True)['edges'] == 6, 'EXACT_SIX_EDGE_CUT')
        target = self.wait_partition_baseline()
        self.base = self.control()
        require(self.base['outcome'] == 'STATUS' and not self.base['block_sync'] and not self.base['transition_pending']
                and int(self.base['native_height']) == target['height'] and self.base['app_hash'] == target['state_hash_hex'],
                'ISOLATED_NATIVE_AND_DURABLE_HEAD')
        self.base_height, self.base_hash = target['height'], target['state_hash_hex']
        path = self.run.path / self.target['native_guard_directory'] / 'sync-control.sock'
        hold = os.open(path, os.O_PATH | os.O_NOFOLLOW)
        self.fds.append(hold)
        st = os.fstat(hold)
        self.socket_identity = st.st_dev, st.st_ino
        self.save('initial-control-private.json', self.base)
        return {'height': self.base_height, 'state_hash_hex': self.base_hash, 'control_epoch': self.base['control_epoch'],
                'native_connections': net_info, 'proxies_before': before, 'proxies_after': self.proxies.snapshot()}

    def payment_bytes(self, label):
        return base64.b64encode(self.cold.read(self.directory / (label + '-payment.bin'), 65536)).decode()

    def wait_checkpoint(self, tx, operators):
        observations = []
        while True:
            self.healthy_processes()
            values = [self.api(operator, {'operation': 'get_payment_status', 'tx_id_hex': tx}) for operator in operators]
            for value in values:
                require(value.get('tx_id_hex') == tx and value.get('status') in
                        ['UNKNOWN', 'PENDING_UNKNOWN', 'FINAL_NOT_YET_SPENDABLE', 'CHECKPOINTED']
                        and value.get('last_error') is None, 'PAYMENT_STATUS_FAILURE')
            observations.append([{'status': v['status'], 'checkpoint_height': v['checkpoint_height']} for v in values])
            if all(value['status'] == 'CHECKPOINTED' for value in values):
                heights = [value['checkpoint_height'] for value in values]
                require(all(type(height) is int and 1 <= height <= 128 for height in heights) and len(set(heights)) == 1,
                        'PAYMENT_CHECKPOINT_HEIGHT')
                return {'height': heights[0], 'observations': observations}
            require(len(observations) <= 160, 'PAYMENT_POLL_BOUND')
            time.sleep(0.25)

    def retained_artifacts(self, suffix):
        values = {}
        if self.run.manifest['mode'] == 'cec':
            for kind in ['payment', 'reservation_certificate', 'publish_vote', 'receipt']:
                data = self.api(self.target, {'operation': 'get_artifact', 'tx_id_hex': self.first['tx_id_hex'], 'kind': kind})
                require(data.get('tx_id_hex') == self.first['tx_id_hex'] and data.get('kind') == kind, 'ARTIFACT_CONTEXT')
                raw = base64.b64decode(data['artifact_b64'], validate=True)
                require(raw and len(raw) <= 65536 and base64.b64encode(raw).decode() == data['artifact_b64'], 'ARTIFACT_ENCODING')
                self.cold.write_new(self.directory / (f'target-{kind}-{suffix}.bin'), raw)
                values[kind] = hashlib.sha256(raw).hexdigest()
        return values

    def collect_history(self, operator, height, label):
        require(type(height) is int and 1 <= height <= 128, 'SIGNED_REPLAY_HEIGHT_BOUND')
        directory = self.directory / ('history-' + label)
        directory.mkdir(mode=0o700)
        last = None
        for current in range(1, height + 1):
            self.healthy_processes()
            last = self.api(operator, {'operation': 'get_checkpoint', 'height': current})
            require(last.height == current,'COMMITTED_CHECKPOINT_CONTEXT')
            for raw,kind in [(last.block,'block'),(last.commit,'commit')]:
                require(raw and len(raw)<=16*1024*1024,'SIGNED_HISTORY_BYTES')
                self.history_bytes += len(raw)
                require(self.history_bytes <= 64 * 1024 * 1024, 'SIGNED_HISTORY_TOTAL_BOUND')
                self.cold.write_new(directory / f'{kind}-{current}.json', raw)
        return directory,last.replay

    def first_payment(self):
        operator = self.target if self.run.manifest['mode'] == 'cec' else self.healthy[0]
        submitted = self.api(operator, {'operation': 'submit_payment', 'payment_b64': self.payment_bytes('first')})
        require(submitted.get('tx_id_hex') == self.first['tx_id_hex'] and submitted.get('status') == 'PENDING_UNKNOWN', 'FIRST_PAYMENT_SUBMISSION')
        included = self.wait_checkpoint(self.first['tx_id_hex'], self.healthy)
        require(included['height'] > self.base_height, 'NEW_MONETARY_CHECKPOINT_REQUIRED')
        self.old_artifacts = self.retained_artifacts('before')
        require(self.health(self.target)['height'] == self.base_height, 'PARTITION_BYPASS_OR_TARGET_ADVANCED')
        self.prefixes = []
        for operator in self.operators:
            path = self.run.path / operator['native_guard_directory'] / 'journal.bin'
            self.cold.private(path)
            with path.open('rb') as stream:
                size = os.fstat(stream.fileno()).st_size
                require(0 < size <= 64 * 1024 * 1024, 'NATIVE_PREFIX_SIZE')
                raw = stream.read(size)
            require(len(raw) == size, 'NATIVE_PREFIX_TRUNCATED')
            self.prefixes.append({'operator': operator['operator_id'], **complete_prefix(raw)})
        self.save('native-prefixes-before.json', self.prefixes)
        self.hints = []
        for operator in self.healthy:
            tip, _ = self.rpc(operator, 'status')
            require(canonical_number(tip['sync_info']['latest_block_height'], 2**63-1) >= self.base_height + 2,
                    'CANONICAL_HINT_SOURCE_HEIGHT')
            response, raw = self.rpc(operator, 'commit', {'height': str(self.base_height + 1)}, 512 * 1024)
            require(response.get('canonical') is True, 'CANONICAL_HPLUS1_COMMIT')
            self.cold.write_new(self.directory / (operator['operator_id'] + '-hint-commit.json'), raw)
            self.hints.append(hashlib.sha256(raw).hexdigest())
        height = included['height']
        history, checkpoint = self.collect_history(self.healthy[0], height, 'first-payment')
        self.first_history, self.first_checkpoint = history, checkpoint
        self.first_checkpoint_height = height
        return {'included': included, 'retained_artifact_sha256': self.old_artifacts,
                'hint_response_sha256': self.hints, 'checkpoint': {
                    'state_hash_hex':checkpoint.state_hash.hex(),'root_hex':checkpoint.root.hex(),
                    'tree_size':checkpoint.tree_size,'engine_block_hash_hex':checkpoint.engine_block_hash.hex()}}

    def prepare_respend(self):
        self.second = self.fixture('prepare', sender=self.seed['recipient'], recipient=self.seed['respend_recipient'],
            amount=self.seed['respend_amount'], payment_file=str(self.directory / 'second-payment.bin'),
            request_file=str(self.directory / 'second-request.json'), history_directory=str(self.first_history),
            history_height=self.first_checkpoint_height, received_tx_id_hex=self.first['tx_id_hex'],
            received_request_file=str(self.directory / 'first-request.json'))
        require(self.second['received_output_consumed'] is True and self.second['native_payment_verified'] is True
                and self.second['anchor_hex'] == self.first_checkpoint.root.hex()
                and self.second['anchor_hex'] != self.first['anchor_hex'], 'EXACT_RECEIVED_OUTPUT_AND_MISSING_ROOT')
        return self.second

    def events(self, record):
        path = self.run.path / record['log']
        size = path.stat().st_size
        require(size <= 64 * 1024 * 1024, 'PRIVATE_LOG_BOUND')
        output = []
        with path.open('rb') as stream:
            # A current partial final line is ignored; prior complete lines must
            # stay parseable JSON or fixed unstructured operational text.
            consumed = 0
            while consumed < size:
                line = stream.readline(min(1024 * 1024 + 1, size - consumed))
                if not line:
                    break
                consumed += len(line)
                require(consumed <= size and len(line) <= 1024 * 1024, 'LOG_LINE_BOUND')
                if not line.endswith(b'\n'):
                    break
                if line.startswith(b'{'):
                    value = json.loads(line, object_pairs_hook=pairs)
                    if isinstance(value, dict):
                        output.append(value)
        return output

    def synchronize(self):
        self.healthy_processes()
        require(self.health(self.target)['height'] == self.base_height, 'PARTITION_BYPASS_BEFORE_TRIGGER')
        engine_events_before = len(self.events(self.target_record))
        node_events_before = len(self.events(self.target_node_record))
        start = time.monotonic()
        response = self.api(self.target, {'operation': 'dry_run', 'payment_b64': self.payment_bytes('second')}, 'UNKNOWN_ANCHOR')
        self.save('unknown-anchor-response.json', response)
        joined, newsession = None, None
        socket_path = self.run.path / self.target['native_guard_directory'] / 'sync-control.sock'
        while newsession is None:
            self.healthy_processes()
            requests = [v for v in self.events(self.target_node_record)[node_events_before:] if v.get('event') == 'ANCHOR_SYNC_REQUESTING']
            accepted = [v for v in self.events(self.target_record)[engine_events_before:] if v.get('_msg', v.get('msg')) == 'CEC_NATIVE_SYNC_ACCEPTED']
            joined = join_trace(requests, accepted, self.run.manifest['run_id'], self.base_height, self.hints)
            try:
                current = socket_path.lstat()
                replaced = (current.st_dev, current.st_ino) != self.socket_identity
            except FileNotFoundError:
                replaced = False
            # STATUS advances a fence: never issue it to the old in-flight
            # session. Holding O_PATH prevents accidental old-inode reuse.
            if replaced and joined:
                newsession = self.control()
                require(newsession['outcome'] == 'STATUS' and newsession['session_nonce'] != self.base['session_nonce']
                        and newsession['block_sync'] is True and newsession['transition_pending'] is False,
                        'NEW_NATIVE_BLOCKSYNC_SESSION_REQUIRED')
                require(self.process_identity(self.target_record) == self.engine_identity, 'SELF_EXEC_PROCESS_IDENTITY')
                require(int(newsession['native_height']) == self.base_height, 'NEW_SESSION_NO_IMPORTED_STATE')
                require(self.health(self.target, may_be_unready=True)['ready'] is False, 'SIGNING_ADMISSION_PAUSED_DURING_SYNC')
                stale = self.control(self.base['session_nonce'])
                require((stale['outcome'], stale['code']) == ('REFUSED', 'IDENTITY_OR_SESSION'), 'OLD_SESSION_REFUSED')
            require(time.monotonic() - start < 20, 'NATIVE_ACCEPTED_LIFECYCLE_BOUND')
            if newsession is None:
                time.sleep(0.1)
        self.save('new-control-private.json', newsession)
        self.save('joined-native-acceptance.json', joined)
        require(self.proxies.set_isolated('v003', False)['edges'] == 6, 'EXACT_SIX_EDGE_RESTORE')
        while True:
            self.healthy_processes()
            health = self.health(self.target, may_be_unready=True)
            if health['ready'] and health['height'] >= self.first_checkpoint_height:
                checkpoint = self.api(self.target, {'operation': 'get_checkpoint', 'height': self.first_checkpoint_height})
                require(checkpoint.replay == self.first_checkpoint, 'ACTUAL_ABCI_COMMIT_ROOT_AND_HASH_CATCHUP')
                break
            require(time.monotonic() - start < 60, 'ORIGINAL_COORDINATOR_CYCLE_BOUND')
            time.sleep(0.25)
        after = self.events(self.target_record)[engine_events_before:]
        transfer = native_catchup_events(after, self.base_height)
        # These native fixed events plus !consensus/new blocksync, the withheld
        # routes and exact committed-state replay establish ordinary transfer.
        summary = {'ticket': joined, 'same_process': self.engine_identity, 'new_session_observed': True,
                   'block_sync_before_routes_restored': True, 'duration_seconds': time.monotonic() - start,
                   'native_transfer': transfer,
                   'caught_up_checkpoint': {'state_hash_hex':checkpoint.replay.state_hash.hex(),'root_hex':checkpoint.replay.root.hex(),'tree_size':checkpoint.replay.tree_size,'engine_block_hash_hex':checkpoint.replay.engine_block_hash.hex()}}
        self.save('native-catchup-events.json', summary)
        require(self.retained_artifacts('after') == self.old_artifacts, 'OLD_CEC_ARTIFACTS_CHANGED_AFTER_SYNC')
        return summary

    def respend(self):
        for label, expected in [('second', self.second), ('historical', self.historical)]:
            dry = self.api(self.target, {'operation': 'dry_run', 'payment_b64': self.payment_bytes(label)})
            require(dry.get('status') == 'VALID_NOT_RESERVED' and dry.get('tx_id_hex') == expected['tx_id_hex'],
                    'FULL_NATIVE_DRYRUN_AFTER_CATCHUP')
        sent = self.api(self.target, {'operation': 'submit_payment', 'payment_b64': self.payment_bytes('second')})
        require(sent.get('tx_id_hex') == self.second['tx_id_hex'] and sent.get('status') == 'PENDING_UNKNOWN', 'RESPEND_SUBMITTED')
        checkpoint = self.wait_checkpoint(self.second['tx_id_hex'], self.operators)
        require(checkpoint['height'] > self.first_checkpoint_height, 'RECEIVED_OUTPUT_LATER_CHECKPOINT')
        current = self.control()
        require(current['session_nonce'] != self.base['session_nonce'] and current['outcome'] == 'STATUS'
                and not current['transition_pending'] and not current['block_sync'], 'STABLE_POST_SYNC_CONTROL')
        accepted = [v for v in self.events(self.target_record) if v.get('_msg', v.get('msg')) == 'CEC_NATIVE_SYNC_ACCEPTED']
        require(len(accepted) == 1, 'HISTORICAL_ROOT_TRIGGERED_SECOND_SYNC')
        self.final_height = checkpoint['height']
        return {'checkpoint': checkpoint, 'historical_root_accepted': True, 'received_output_respended': True}

    def final_replay(self):
        results = []
        for operator in self.operators:
            history, expected = self.collect_history(operator, self.final_height, operator['operator_id'] + '-final')
            replay = self.fixture('replay', history_directory=str(history), history_height=self.final_height)
            require(replay['ledger']['state_hash_hex'] == expected.state_hash.hex()
                    and replay['ledger']['root_hex'] == expected.root.hex()
                    and replay['ledger']['tree_size'] == expected.tree_size
                    and replay['native_tip_hex'] == expected.engine_block_hash.hex(), 'SIGNED_REPLAY_NODE_HASH')
            results.append(replay)
        require(all(value == results[0] for value in results), 'N4_SIGNED_REPLAY_DISAGREEMENT')
        self.replay_result = results[0]
        return {'validators': 4, 'height': self.final_height, 'verified': results[0]}

    def stop(self, normal):
        errors = []
        with self.run.lock():
            for kind, wait in [('engine', 18), ('node', 8)]:
                selected = [(p, r) for p, r in self.owned.children if r['kind'] == kind]
                for process, record in selected:
                    try:
                        if process.poll() is None:
                            require(self.run.check_process(record), 'STOP_EXACT_PROCESS_IDENTITY')
                            fd = os.pidfd_open(process.pid)
                            try:
                                require(self.run.check_process(record), 'STOP_EXACT_PROCESS_IDENTITY')
                                sig = signal.SIGINT if kind == 'engine' and record['operator'] == 'v003' else signal.SIGTERM
                                signal.pidfd_send_signal(fd, sig)
                                record['termination_signal'] = signal.Signals(sig).name
                            finally:
                                os.close(fd)
                    except BaseException:
                        errors.append('OWNED_SIGNAL_FAILED')
                until = time.monotonic() + wait
                while any(p.poll() is None for p, _ in selected) and time.monotonic() < until:
                    time.sleep(0.05)
                for process, record in selected:
                    if process.poll() is None:
                        # Still an unreaped retained direct child, even if the
                        # persistent identity check failed; never a foreign PID.
                        process.kill()
                        record['forced_kill'] = True
                        errors.append('NORMAL_SHUTDOWN_REQUIRED_FORCED_KILL')
                    try:
                        record['exit_code'] = process.wait(timeout=3)
                        record['terminal'] = 'OWNED_CHILD_REAPED'
                        if normal and record['exit_code'] != 0:
                            errors.append('NORMAL_SHUTDOWN_NONZERO_EXIT')
                        if kind == 'engine':
                            self.run.guard_stopped(record)
                    except BaseException:
                        errors.append('OWNED_STOP_OR_HISTORY_OBSERVATION_FAILED')
                self.run.save_processes(self.owned.records)
            self.cold.stopped(self.run)
        self.cleanup_observations.append({'normal': normal, 'errors': errors,
                                          'records': len(self.owned.records), 'all_direct_children_reaped': all(p.poll() is not None for p, _ in self.owned.children)})
        require(not errors, 'OWNED_STOP_FAILURE')
        return self.cleanup_observations[-1]

    def final_audit(self):
        audit = self.audit('final', self.prefixes)
        initial = {row['operator']: row for row in self.initial_audit['validators']}
        require([row['operator'] for row in audit['validators']] == [v['operator_id'] for v in self.operators], 'FINAL_NATIVE_AUDIT_N4')
        for row in audit['validators']:
            require(row['complete_private_history_verified'] is True and row['prefix_preserved'] is True
                    and all(row[key] == initial[row['operator']][key] for key in ['key_sha256', 'node_key_sha256', 'node_id']),
                    'NATIVE_PRIVATE_HISTORY_OR_IDENTITY_CHANGED')
        inspected = self.fixture('inspect', transaction_ids=[self.first['tx_id_hex'], self.second['tx_id_hex']])
        require(inspected['complete_cec_history_unchanged'] is True and len(inspected['validators']) == 4, 'STOPPED_CEC_HISTORY')
        for row in inspected['validators']:
            require(row['ledger']['height'] >= self.final_height and row['ledger']['root_hex'] == self.replay_result['ledger']['root_hex']
                    and row['ledger']['tree_size'] == self.replay_result['ledger']['tree_size'], 'STOPPED_MONETARY_STATE')
        return {'native': audit, 'cec': inspected}

def main():
    budget = Budget()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--run', type=Path, required=True)
    parser.add_argument('--controller', type=Path, required=True)
    parser.add_argument('--input', type=Path, required=True)
    parser.add_argument('--wallet-helper', type=Path, required=True)
    parser.add_argument('--native-auditor', type=Path, required=True)
    parser.add_argument('--service-unit', required=True)
    args = parser.parse_args()
    os.umask(0o077)
    service = service_limits(args.service_unit)
    cold = load('sync_cold_utilities', ROOT / 'crates/cec-lab/tests/cold_backup.py', COLD)
    ownership = load('sync_owned_processes', ROOT / 'crates/cec-lab/tests/native_history_faults.py', OWNERSHIP)
    command_module = load('sync_owned_helpers', ROOT / 'crates/cec-lab/tests/mode_replay.py', COMMANDS)
    proxy_module = load('sync_bounded_proxies', ROOT / 'crates/cec-lab/tests/native_sync_proxy.py', PROXY)
    local = (ROOT / '.local').resolve(strict=True)
    for path, expected in [(args.wallet_helper, WALLET_HELPER), (args.native_auditor, NATIVE_AUDITOR)]:
        require(path.is_absolute() and path.is_relative_to(local), 'FROZEN_HELPER_PRIVATE_PATH')
        info = cold.private(path)
        require(stat.S_IMODE(info.st_mode) == 0o500 and digest(path) == expected, 'FROZEN_HELPER_BINARY_PIN')
    seed = json.loads(cold.read(args.input, 65536), object_pairs_hook=pairs)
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
    lab = load('sync_frozen_driver', run_path / 'bin/cec-lab-driver.py', DRIVER)
    run = lab.Run(run_path)
    run.lab = lab
    require(run.manifest['mode'] in ['cec', 'bft-control'] and run.manifest['guarded_engine']['candidate_lock_sha256'] == CANDIDATE
            and [v['operator_id'] for v in run.manifest['validators']] == ['v000', 'v001', 'v002', 'v003']
            and len(run.manifest.get('native_peer_proxies', [])) == 12, 'FRESH_SYNC_CANDIDATE_N4')
    for name, expected in BINARIES.items():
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
                     'source_sha256': digest(Path(__file__)), 'controller_id': uuid.uuid4().hex}))
    experiment = Experiment(run, directory, args.wallet_helper, args.native_auditor, cold, ownership,
                            command_module, proxy_module, budget, seed)
    result = {'schema': 'cec-native-sync-result-v0', 'status': 'RUNNING', 'run_id': run.manifest['run_id'],
              'manifest_sha256': run.manifest_hash, 'mode': run.manifest['mode'], 'service_enforcement': service,
              'source_sha256': digest(Path(__file__)), 'candidate_lock_sha256': CANDIDATE,
              'wallet_helper_sha256': WALLET_HELPER, 'native_auditor_sha256': NATIVE_AUDITOR,
              'deferred_cleanup_signals': [],
              'bounds': {'whole_seconds': 600, 'work_seconds': 535, 'service_runtime_seconds': 540, 'service_stop_seconds': 60,
                         'heavy_workers': 12, 'node_engine_workers': 8, 'proxy_selector_threads': 1,
                         'helper_rayon_threads': 1, 'nested_observer_go_threads': 2,
                         'replay_heights': 128, 'replay_total_bytes': 64 * 1024 * 1024,
                         'control_call_seconds': 2, 'control_reply_observation_limit': 512,
                         'coordinator_cycle_seconds': 60, 'native_lifecycle_seconds': 15,
                         'sampled_height_stop_is_not_literal_native_commit_cap': True}}
    cleaning = False

    def interrupted(number, _frame):
        if cleaning:
            result['deferred_cleanup_signals'].append(number)
            result['status'] = 'FAIL'
        else:
            raise SyncFailure('FINITE_NATIVE_SYNC_INTERRUPTED')

    for number in [signal.SIGINT, signal.SIGTERM, signal.SIGALRM]:
        signal.signal(number, interrupted)
    with cold.file_lock(directory / 'operation.lock'):
        try:
            result['initial'] = experiment.stage('initial_private_audit_and_payments', 80, experiment.prepare_initial)
            result['start'] = experiment.stage('genuine_native_start', 90, experiment.start)
            result['partition'] = experiment.stage('frozen_six_edge_native_partition', 35, experiment.partition)
            result['first_payment'] = experiment.stage('healthy_quorum_payment_checkpoint', 60, experiment.first_payment)
            result['second_payment_prepared'] = experiment.stage('verified_received_output_prepare', 60, experiment.prepare_respend)
            result['native_sync'] = experiment.stage('production_unknown_anchor_native_lifecycle', 70, experiment.synchronize)
            result['respend'] = experiment.stage('actual_received_output_repend_and_historical_root', 45, experiment.respend)
            result['full_signed_replay'] = experiment.stage('independent_n4_full_signed_replay', 75, experiment.final_replay)
            result['normal_stop'] = experiment.stage('SIGINT_SIGTERM_owned_normal_shutdown', 30, lambda: experiment.stop(True))
            result['stopped_history'] = experiment.stage('strict_retained_native_cec_history_audit', 50, experiment.final_audit)
            # Constructor revalidates every frozen binary/config/source identity.
            lab.Run(run_path)
            cold.stopped(run)
            result['status'] = 'PASS'
        except BaseException as error:
            result['status'] = 'FAIL'
            result['error'] = str(error) if isinstance(error, (SyncFailure, proxy_module.ProxyFailure)) else type(error).__name__
        finally:
            cleaning = True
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
                result['proxy_counters'] = experiment.proxies.snapshot()
                try:
                    experiment.proxies.close()
                except BaseException as error:
                    errors.append(type(error).__name__)
            for fd in experiment.fds:
                os.close(fd)
            try:
                cold.stopped(run)
            except BaseException as error:
                errors.append(type(error).__name__)
            if errors:
                result['status'] = 'FAIL'
                result['cleanup_errors'] = errors
            result['stages'] = experiment.stages
            result['cleanup_observations'] = experiment.cleanup_observations
            result['duration_seconds'] = time.monotonic() - budget.started
            result['http_calls'] = experiment.calls
            result['http_response_bytes'] = experiment.call_bytes
            result['signed_history_bytes'] = experiment.history_bytes
            result['all_recorded_direct_children_reaped'] = all(p.poll() is not None for p, _ in experiment.owned.children)
            result['all_helper_groups_stopped'] = all(p.returncode is not None for p, _ in experiment.commands.children)
            experiment.save('health-observations.json', experiment.observations)
            experiment.save('control-observations.json', experiment.control_observations)
            experiment.save('result.json', result)
    print(json.dumps({'status': result['status'], 'run_id': result['run_id'], 'result': str(directory / 'result.json')}))
    return 0 if result['status'] == 'PASS' else 1


if __name__ == '__main__':
    raise SystemExit(main())
