#!/usr/bin/env python3
"""One fresh n4 Ironwood H0 -> signed H2 namespace smoke, then owned stop.

Caller supplies an independently qualified build/input and the RAM-only unit.
This controller does not initialize runs, generate keys, change bound endpoints,
or grant benchmark/monetary-workload credit. All detailed observations are private.
Only fixed topology commands run with the fresh user-namespace capabilities.
Native applications, forwarders and read-only helpers have no capabilities.
"""
from __future__ import annotations

import base64
import contextlib
import ctypes
import fcntl
import hashlib
import errno
import json
import math
import os
from pathlib import Path
import re
import select
import signal
import socket
import stat
import subprocess
import sys
import threading
import time
import tomllib
import types

REPO = Path('/media/echo/WD4TB1/privacy_coin/cec')
SELF = Path(__file__).resolve()
PINS = {
    'cec_checkpoints.py': '3d58d33cc8c0ee276108649a6cb0948e4923b662303904f83fe4cd9b653b3d32',
    'cec-lab': 'c18f2b4b35230296005707da690566fc63a036779bb801cf578604b22909145b',
    'cec_artifacts.py': 'b01c0eb41dd1c6c3d7a493efb6d9e006f8d9783930231dd62027b230c1a4596e',
    'cec-net-topology.py': '1b4cf72e020f7201b8d086f065336539df1fb3ea1c938f4d69af2022f07b92fb',
    'cec-net-routing.py': '4c430aed5a380acdcdc482ae1a8064b437bafe5eff816813bf9fc40a549418d1',
    'cec-net-exec.py': 'bbea6dd38118bcbcccc48619ac1517449524bde9881fb44a498a82ffa0070620',
    'cec-net-forwarder.py': 'fae80f72b5948034e75f364b9cced932a529ae9b8ed3cf87a6f9f2f77b30d9ad',
}
CANDIDATE = '0e30afedccc3c8f1fd22ecb2d902d11aa2b51d2486a829d6de42c870b68c71e1'
GUARD = 'ccd6952ddffccb2799f82ff2fea4c289349db2d4a0a1217725351fe97bce6e4a'
ORIGINAL_ENGINE = '7208bc199d77a540652ae511eb7bb3d416b9bc3c9e495fd672f6fca6c8ae078c'
ROLES = ('v000', 'v001', 'v002', 'v003', 'client')
VALIDATORS = ROLES[:-1]
PROFILE_FIELDS = {'schema', 'profile_name', 'profile_id_hex', 'artifact_sha256', 'driver_sha256'}
PROFILE_FILES = {'crypto-profile.json', 'crypto-lock.json', 'verification-key.bin', 'Cargo.lock'}
BINARY_NAMES = {'engine', 'engine_guard', 'helper', 'node', 'wallet', 'generator', 'driver', 'scenario', 'artifact_helper'}
SOURCE_LIMIT = 512 * 1024
FILE_LIMIT, MESSAGE_LIMIT = 64 * 1024**2, 65536
MAX_JSON = 64 * 1024**2
MAX_HISTORY = 1024 * 1024**2
MAX_BLOCK_JSON = 48 * 1024**2
MAX_COMMIT_JSON = 4 * 1024**2
MAX_CHECKPOINT_RESPONSE = 64 * 1024**2
RESULT_LIMIT, LOG_LIMIT, TOTAL_LOG_LIMIT = 64 * 1024**2, 16 * 1024**2, 256 * 1024**2
CHILD_LIMIT = 384
WORK_SECONDS, STOP_SECONDS = 1000, 45
PROBE_SECONDS, HEALTH_SECONDS, REPLAY_SECONDS = 75, 120, 150
INFO_REQUEST = b'\x02\x1a\x00'  # tendermint-proto 0.40.4 v0_38 Request.Info, delimited.
SCOPE = ('Fresh n4 guarded Ironwood startup and four signed full H2 replays; '
         'sequential interface snapshots include startup, readiness, replay requests and ordinary teardown. '
         'No payment, collector, anchor-sync completion, fault, matched workload or A5 claim.')
MODULES, OWNED = {}, []
READINESS_EVIDENCE_FAILURES = []
DIRECTORY = PLAN = None
STOP = False
CLEANING = False
CLEANUP_UNTIL_NS = None
AUXILIARY = False
RUN = None
CALL_DEADLINE_NS = None
DRIVER_COMMON = None
sys.dont_write_bytecode = True


class Failure(Exception):
    pass


def need(value, code):
    if not value:
        raise Failure(code)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def hexdigest(value, size=64):
    return type(value) is str and re.fullmatch('[0-9a-f]{' + str(size) + '}', value) is not None


def integer(value, low, high):
    return type(value) is int and low <= value <= high


class RuntimeContract:
    """Closed local contract selected by frozen code, never from input JSON.

    The concurrent contract only enables reusable validation/helper APIs. It
    does not authenticate a service MainPID or grant the old smoke topology
    entry authority. That separate coordinator remains required.
    """
    __slots__ = ('kind', 'input_schema', 'schema', 'directory_name', 'scope',
                 'entrypoint', 'extra_sources', 'checkpoint_limit', 'child_limit',
                 'deadline_profile', 'service_seconds', 'work_seconds', 'benchmark_sha256')
    CONCURRENT_SOURCES = frozenset(('ironwood-concurrent-namespace.py',
        'cec-bench-concurrent.py', 'cec-bench-closed-loop.py', 'cec-bench-storage.py',
        'cec-bench-network.py', 'cec-bench-network-producer.py', 'cec-bench-network-hook.py',
        'cec-bench-client-transport.py', 'cec-storage-metrics.py',
        'cec-native-storage-metrics.py', 'cec-ram-only.py',
        'cec-bench-sequential.py', 'cec-sequential-drain.py', 'cec-benchmark-summary.py',
        'cec-benchmark-outage.py', 'cec-w07-barrier-peer.py'))

    PUBLICATION_SOURCES = frozenset(('ironwood-publication-namespace.py',
        'cec-publication-artifact-transport.py', 'cec-net-delivery-gate.py',
        'cec-publication-delivery-adapter.py', 'cec-publication-recovery-observer.py'))
    FORMED_WITHHOLDING_SOURCES = frozenset(('ironwood-formed-withholding.py',
        'cec-formed-withholding-client.py'))

    # Short service profiles reserve 135s after the 45s retained cleanup.
    # Preparation (90s) and final collection (200s) are inside the work bound.
    DEADLINE_PROFILES = types.MappingProxyType({
        'ordinary': (1250, 1000), 'n02-positive': (900, 720), 'w09': (900, 720),
        'recovery': (600, 420), 'privacy-memo': (600, 420), 'w06-readiness': (600, 420), 'w06-measured': (1250, 1000)})

    def __init__(self, kind='smoke', *, extra_sources=None, deadline_profile='ordinary',
                 benchmark_sha256=None):
        need(kind in ('smoke', 'concurrent', 'publication', 'formed-withholding'), 'RUNTIME_CONTRACT_KIND')
        need(type(deadline_profile) is str and deadline_profile in self.DEADLINE_PROFILES
             and (kind == 'concurrent' or deadline_profile == 'ordinary')
             and (benchmark_sha256 is None or kind == 'concurrent' and hexdigest(benchmark_sha256))
             and (deadline_profile == 'ordinary' or benchmark_sha256 is not None), 'RUNTIME_DEADLINE_PROFILE')
        service_seconds, work_seconds = self.DEADLINE_PROFILES[deadline_profile]
        extras = {} if extra_sources is None else extra_sources
        need(type(extras) is dict and set(extras) == (set() if kind == 'smoke' else
             self.CONCURRENT_SOURCES if kind == 'concurrent' else
             self.FORMED_WITHHOLDING_SOURCES if kind == 'formed-withholding' else self.PUBLICATION_SOURCES)
             and all(hexdigest(value) for value in extras.values()), 'RUNTIME_CONTRACT_SOURCES')
        values = {'kind': kind, 'deadline_profile': deadline_profile,
            'service_seconds': service_seconds, 'work_seconds': work_seconds,
            'benchmark_sha256': benchmark_sha256, 'extra_sources': types.MappingProxyType(dict(extras)),
            'input_schema': 'cec-ironwood-namespace-smoke-input-v1' if kind == 'smoke'
                else 'cec-ironwood-concurrent-namespace-input-v1',
            'schema': 'cec-ironwood-namespace-runtime-v1' if kind == 'smoke'
                else 'cec-ironwood-concurrent-namespace-runtime-v1',
            'directory_name': 'ironwood-namespace-smoke-01' if kind == 'smoke'
                else 'ironwood-concurrent-namespace-01',
            'scope': SCOPE if kind == 'smoke' else
                'Fresh n4 guarded Ironwood concurrent namespace runtime; actual workload, '
                'counter coverage, replay and terminal ownership require separate measured evidence.',
            'entrypoint': SELF.name if kind == 'smoke' else 'ironwood-concurrent-namespace.py',
            'checkpoint_limit': 2 if kind == 'smoke' else 4096,
            'child_limit': 1536 if kind in ('publication', 'formed-withholding') else CHILD_LIMIT}
        if kind == 'publication':
            values.update(input_schema='cec-ironwood-publication-namespace-input-v1',
                schema='cec-ironwood-publication-namespace-runtime-v1',
                directory_name='ironwood-publication-namespace-01',
                entrypoint='ironwood-publication-namespace.py',
                scope='Fresh n4 Ironwood publication fault runtime; separate original availability, recovery, '
                      'cryptographic verification, signed replay, stopped inspection and closure are required.')
        if kind == 'formed-withholding':
            values.update(input_schema='cec-ironwood-formed-withholding-namespace-input-v1',
                schema='cec-ironwood-formed-withholding-namespace-runtime-v1',
                directory_name='ironwood-formed-withholding-namespace-01',
                entrypoint='ironwood-formed-withholding.py',
                scope='Fresh n4 F01 complete-receipt withholding; formation, live conflicts, signed '
                      'empty prefixes, exact release, replay and stopped inspection remain distinct oracles.')
        for name, value in values.items():
            object.__setattr__(self, name, value)

    def __setattr__(self, _name, _value):
        raise Failure('IMMUTABLE_RUNTIME_CONTRACT')


SMOKE_CONTRACT = RuntimeContract()
CONTRACT = SMOKE_CONTRACT


def runtime_contract(value):
    need(type(value) is RuntimeContract, 'TRUSTED_RUNTIME_CONTRACT_REQUIRED')
    return value


@contextlib.contextmanager
def deadline_scope(until_ns):
    """One absolute bound shared by every nested retained operation."""
    global CALL_DEADLINE_NS
    need(integer(until_ns, 1, 2**64 - 1) and PLAN is not None
         and now_ns() < until_ns <= PLAN['work_deadline_ns'], 'ABSOLUTE_WORK_DEADLINE')
    previous = CALL_DEADLINE_NS
    CALL_DEADLINE_NS = until_ns if previous is None else min(previous, until_ns)
    try:
        remaining()
        yield
        remaining()
    finally:
        CALL_DEADLINE_NS = previous


def pairs(values):
    result = {}
    for key, value in values:
        need(key not in result, 'DUPLICATE_JSON_FIELD')
        result[key] = value
    return result


def parsed(raw, maximum=FILE_LIMIT):
    need(type(raw) is bytes and 0 < len(raw) <= maximum, 'JSON_BYTE_BOUND')
    try:
        return json.loads(raw, object_pairs_hook=pairs,
                          parse_constant=lambda _: (_ for _ in ()).throw(Failure('JSON_NONFINITE')))
    except (UnicodeError, ValueError, RecursionError):
        raise Failure('JSON_ENCODING') from None


def encoded(value, maximum=RESULT_LIMIT):
    raw = (json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False) + '\n').encode()
    need(len(raw) <= maximum, 'ENCODED_BYTE_BOUND')
    return raw


def identity(info):
    return tuple(getattr(info, name) for name in ('st_dev', 'st_ino', 'st_mode', 'st_uid',
                 'st_nlink', 'st_size', 'st_mtime_ns', 'st_ctime_ns'))


def private_dir(path):
    need(path.is_absolute() and path.resolve(strict=True) == path, 'CANONICAL_DIRECTORY')
    info = path.stat()
    need(stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid()
         and stat.S_IMODE(info.st_mode) == 0o700, 'PRIVATE_DIRECTORY')


def read(path, maximum=FILE_LIMIT, private=True):
    need(path.is_absolute() and path.resolve(strict=True) == path, 'CANONICAL_FILE')
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        first = os.fstat(fd)
        need(stat.S_ISREG(first.st_mode) and 0 <= first.st_size <= maximum, 'FILE_BOUND')
        if private:
            need(first.st_uid == os.getuid() and first.st_mode & 0o077 == 0
                 and first.st_nlink == 1, 'PRIVATE_FILE')
        raw = bytearray()
        while len(raw) <= first.st_size:
            block = os.read(fd, min(65536, first.st_size + 1 - len(raw)))
            if not block:
                break
            raw.extend(block)
            need(len(raw) <= first.st_size, 'FILE_GREW')
        need(len(raw) == first.st_size and identity(first) == identity(os.fstat(fd))
             == identity(path.lstat()), 'FILE_CHANGED')
        return bytes(raw)
    finally:
        os.close(fd)


def new_file(path, raw, mode=0o400, *, maximum=RESULT_LIMIT):
    need(integer(maximum, 1, MAX_JSON) and type(raw) is bytes and len(raw) <= maximum, 'NEW_FILE_BOUND')
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, mode)
    try:
        view = memoryview(raw)
        while view:
            count = os.write(fd, view)
            need(count > 0, 'FILE_WRITE')
            view = view[count:]
        os.fsync(fd)
    finally:
        os.close(fd)


def save(name, value):
    need(re.fullmatch('[a-zA-Z0-9_.-]{1,100}', name) is not None, 'OUTPUT_NAME')
    new_file(DIRECTORY / name, encoded(value), 0o600)


def load_modules(base):
    for name, expected in PINS.items():
        raw = read(base / name, SOURCE_LIMIT, False)
        need(sha(raw) == expected, 'REVIEWED_SOURCE_CHANGED')
        module = types.ModuleType('native_namespace_' + name.replace('-', '_').replace('.', '_'))
        module.__file__ = str(base / name)
        sys.modules[module.__name__] = module
        exec(compile(raw, module.__file__, 'exec'), module.__dict__)
        MODULES[name] = module


def mod(name):
    return MODULES['cec-lab' if name == 'lab' else 'cec-net-' + name + '.py']


def now_ns():
    return time.monotonic_ns()


def remaining(cap=2, cleanup=False):
    need(cleanup or CLEANING or not STOP, 'OPERATOR_STOPPED')
    need(cleanup or CLEANING or DRIVER_COMMON is None or DRIVER_COMMON.TERMINATION_REQUESTED is None,
         'OPERATOR_STOPPED')
    end = PLAN['stop_deadline_ns'] if cleanup or CLEANING or AUXILIARY else PLAN['work_deadline_ns']
    if (cleanup or CLEANING) and CLEANUP_UNTIL_NS is not None:
        end = min(end, CLEANUP_UNTIL_NS)
    if not (cleanup or CLEANING) and CALL_DEADLINE_NS is not None:
        end = min(end, CALL_DEADLINE_NS)
    value = min(cap, (end - now_ns()) / 1e9)
    need(value > 0, 'CONTROLLER_DEADLINE')
    return value


def stopped_signal(_number, _frame):
    global STOP
    STOP = True  # Never raise through Popen -> ownership retention.


def install_signals():
    critical = {signal.SIGTERM, signal.SIGINT, signal.SIGALRM}
    need(len(os.listdir('/proc/self/task')) == 1, 'SINGLE_THREAD_REQUIRED')
    need(not signal.pthread_sigmask(signal.SIG_BLOCK, set()).intersection(critical), 'CRITICAL_SIGNAL_BLOCKED')
    for number in critical:
        signal.signal(number, stopped_signal)


def namespaces(pid='self'):
    return {name: Path(f'/proc/{pid}/ns/{name}').stat().st_ino for name in ('net', 'user')}


def clock():
    return {'boot_id': Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
            'clock_name': 'CLOCK_MONOTONIC', 'time_namespace': Path('/proc/self/ns/time').stat().st_ino}


def process(pid):
    return mod('exec').process_identity(pid)


def isolated():
    value = namespaces()
    need(value['net'] != PLAN['host_namespaces']['net'] and value['user'] != PLAN['host_namespaces']['user'],
         'HOST_NAMESPACE_REFUSED')
    need(os.getuid() == PLAN['uid'] and os.getgid() == PLAN['gid']
         and mod('exec').small('/proc/self/uid_map').split() == [str(os.getuid()).encode()] * 2 + [b'1']
         and mod('exec').small('/proc/self/gid_map').split() == [str(os.getgid()).encode()] * 2 + [b'1'],
         'CURRENT_ID_MAPPING')
    need(clock() == PLAN['clock'] and mod('exec').cgroup() == PLAN['resources']['cgroup'], 'CLOCK_OR_SERVICE_CHANGED')
    need(mod('forwarder').namespace_identity() == value, 'NAMESPACE_OWNER')
    return value


def failure_code(error):
    # Native stdout/stderr, arbitrary exception text, paths and key fingerprints
    # never become public diagnostics. Even known modules get only fixed labels.
    if type(error) is Failure and re.fullmatch('[A-Z][A-Z0-9_]{1,79}', str(error)):
        return str(error)
    for name, label in (('lab', 'LAB_PREFLIGHT_OR_HISTORY_FAILURE'), ('exec', 'NAMESPACE_EXEC_FAILURE'),
                        ('routing', 'ROUTING_OR_COUNTER_FAILURE'), ('forwarder', 'FORWARDER_BOUND_FAILURE'),
                        ('topology', 'TOPOLOGY_FAILURE')):
        if name == 'lab':
            kind = getattr(mod(name), 'LabError', None)
        else:
            kind = getattr(mod(name), {'exec': 'ExecFailure', 'routing': 'RoutingFailure',
                           'forwarder': 'ForwarderFailure', 'topology': 'Failure'}[name], None)
        if type(error) is kind:
            return label
    return 'CONTROLLER_INTERNAL_FAILURE'


def profile_shape(value, expected_artifacts, driver_hash):
    need(type(value) is dict and set(value) == PROFILE_FIELDS
         and value['schema'] == 'cec-lab-profile-identity-v1'
         and value['profile_name'] == 'CEC-IRONWOOD-V3' and hexdigest(value['profile_id_hex'])
         and type(value['artifact_sha256']) is dict and set(value['artifact_sha256']) == PROFILE_FILES
         and value['artifact_sha256'] == expected_artifacts and all(hexdigest(v) for v in expected_artifacts.values())
         and value['driver_sha256'] == driver_hash == PINS['cec-lab'], 'COMPILED_PROFILE_CONTEXT')


def input_shape(value, contract=SMOKE_CONTRACT):
    contract = runtime_contract(contract)
    fields = {'schema', 'run', 'run_id', 'manifest_sha256', 'sentinel_sha256', 'generated_public_sha256',
              'profile_identity', 'config_hash_hex', 'engine_genesis_sha256', 'mode', 'binary_sha256',
              'route_plan', 'route_plan_sha256', 'build_freeze', 'tool_images', 'source_sha256', 'cpus'}
    need(type(value) is dict and set(value) == fields and value['schema'] == contract.input_schema,
         'INPUT_FIELDS')
    need(value['mode'] in ('cec', 'bft-control') and hexdigest(value['run_id'], 32), 'INPUT_CONTEXT')
    for field in ('manifest_sha256', 'sentinel_sha256', 'generated_public_sha256', 'config_hash_hex',
                  'engine_genesis_sha256', 'route_plan_sha256'):
        need(hexdigest(value[field]), 'INPUT_HASH')
    need(type(value['binary_sha256']) is dict and set(value['binary_sha256']) == BINARY_NAMES
         and all(hexdigest(v) for v in value['binary_sha256'].values()), 'INPUT_BINARY_CENSUS')
    need(value['binary_sha256']['engine_guard'] == GUARD
         and value['binary_sha256']['engine'] == ORIGINAL_ENGINE
         and value['binary_sha256']['driver'] == PINS['cec-lab'], 'INPUT_NATIVE_AUTHORITY')
    need(value['binary_sha256']['artifact_helper'] == PINS['cec_artifacts.py'], 'INPUT_ARTIFACT_HELPER_PIN')
    pins = {**PINS, **contract.extra_sources}
    need(type(value['source_sha256']) is dict and set(value['source_sha256']) == {*pins, SELF.name}
         and all(value['source_sha256'].get(k) == v for k, v in pins.items())
         and hexdigest(value['source_sha256'][SELF.name]), 'INPUT_SOURCE_CENSUS')
    for field in ('route_plan', 'run'):
        need(type(value[field]) is str and Path(value[field]).is_absolute(), 'INPUT_PATH')
    record = value['build_freeze']
    need(type(record) is dict and set(record) == {'path', 'sha256'} and hexdigest(record['sha256'])
         and type(record['path']) is str and Path(record['path']).is_absolute(), 'INPUT_BUILD_RECORD')
    need(type(value['tool_images']) is dict and set(value['tool_images']) == {'python', 'unshare', 'ip', 'ethtool'},
         'TOOL_IMAGE_CENSUS')
    for image in value['tool_images'].values():
        need(type(image) is dict and set(image) == {'path', 'sha256', 'bytes'} and hexdigest(image['sha256'])
             and type(image['path']) is str and Path(image['path']).is_absolute()
             and integer(image['bytes'], 4, 16 * 1024**2), 'TOOL_IMAGE_FIELDS')
    cpus = value['cpus']
    need(type(cpus) is list and 1 <= len(cpus) <= 12 and all(integer(v, 0, 4095) for v in cpus)
         and cpus == sorted(set(cpus)), 'CPU_INPUT')
    identity_value = value['profile_identity']
    need(type(identity_value) is dict and type(identity_value.get('artifact_sha256')) is dict, 'INPUT_PROFILE')
    profile_shape(identity_value, identity_value['artifact_sha256'], value['binary_sha256']['driver'])


def immutable_json(run, manifest, relative, maximum=FILE_LIMIT):
    need(type(relative) is str and str(Path(relative)) == relative and not Path(relative).is_absolute()
         and '..' not in Path(relative).parts, 'IMMUTABLE_RELATIVE_PATH')
    path = run / relative
    raw = read(path, maximum)
    need(manifest['immutable_files_sha256'].get(relative) == sha(raw), 'IMMUTABLE_INPUT_CHANGED')
    return parsed(raw, maximum)


def derive_roster(manifest, generated, request, descriptor, configs, settings):
    """Pure full ordinary-run join; the lab's absent fault-proxy fast path is insufficient."""
    operators = manifest['validators']
    for rows in (operators, generated['validators'], request['validators']):
        need(type(rows) is list and [r.get('operator_id') for r in rows] == list(VALIDATORS), 'EXACT_N4_ROSTER')
    need(descriptor['mode'] == generated['mode'] == manifest['mode']
         and descriptor['profile_id_hex'] == generated['profile_id_hex'] == manifest['profile_id_hex'], 'DESCRIPTOR_CONTEXT')
    need(type(descriptor['roster']) is list and len(descriptor['roster']) == 4, 'DESCRIPTOR_ROSTER')
    routes = [{'peer_id': r['libp2p_peer_id'], 'address': r['listen_multiaddress']} for r in generated['validators']]
    rows = []
    for index, (operator, member, original) in enumerate(zip(operators, generated['validators'], request['validators'])):
        name = operator['operator_id']
        node, native = configs[name], settings[name]
        peer = member['listen_multiaddress']
        need(type(peer) is str and re.fullmatch(r'/ip4/127\.0\.0\.1/tcp/[1-9][0-9]{0,4}', peer), 'CEC_LOOPBACK_ENDPOINT')
        pinned = descriptor['roster'][index]
        need(pinned == {'cec_public_key_hex': member['cec_public_key_hex'],
                        'comet_public_key_hex': member['comet_public_key_hex'],
                        'transport_peer_id': member['libp2p_peer_id']}, 'DESCRIPTOR_MEMBER')
        need(original['engine_node_id'] == node['engine_node_id'] == operator['engine_node_id']
             and original['comet_public_key_hex'] == member['comet_public_key_hex']
             and original['listen_multiaddress'] == peer and node['routes'] == routes, 'PEER_IDENTITY_OR_ROUTES')
        for key, public_key in (('api_address', 'api_listen_address'), ('abci_address', 'abci_listen_address')):
            need(operator[key] == node[key] == member[public_key] == original[public_key], 'LOCAL_ENDPOINT_JOIN')
        need(native['rpc']['laddr'] == 'tcp://' + operator['engine_rpc']
             and node['engine_rpc'] == operator['engine_rpc']
             and native['proxy_app'] == 'tcp://' + operator['abci_address'], 'NATIVE_LOCAL_ENDPOINT_JOIN')
        p2p = native['p2p']
        need(type(p2p['laddr']) is str and p2p['laddr'].startswith('tcp://127.0.0.1:'), 'NATIVE_P2P_LOOPBACK')
        need(p2p['external_address'] == p2p['seeds'] == '' and p2p['pex'] is False
             and p2p['addr_book_strict'] is False and p2p['allow_duplicate_ip'] is True, 'NATIVE_FIXED_PEER_POLICY')
        rows.append({'operator_id': name, 'engine_node_id': operator['engine_node_id'],
                     'cec_peer_id': member['libp2p_peer_id'], 'cec_peer': '127.0.0.1:' + peer.rsplit('/', 1)[1],
                     'native_p2p': p2p['laddr'][6:], 'native_rpc': operator['engine_rpc'],
                     'api': operator['api_address'], 'abci': operator['abci_address']})
    for row in rows:
        name = row['operator_id']
        expected = ','.join(other['engine_node_id'] + '@' + other['native_p2p'] for other in rows if other != row)
        need(settings[name]['p2p']['persistent_peers'] == expected, 'NATIVE_COMPLETE_PERSISTENT_PEERS')
        sources = [{'node_id': other['engine_node_id'], 'rpc': other['native_rpc']} for other in rows if other != row]
        need(configs[name]['anchor_sync']['sources'] == sources, 'COMPLETE_NATIVE_RPC_SOURCES')
    return rows


def route_join(value, manifest, generated, request, descriptor, configs, settings, route_plan):
    need('native_peer_proxies' not in manifest, 'FAULT_PROXY_NOT_THIS_TOPOLOGY')
    roster = derive_roster(manifest, generated, request, descriptor, configs, settings)
    context = {'run_id': value['run_id'], 'manifest_sha256': value['manifest_sha256'],
               'generated_public_sha256': value['generated_public_sha256'], 'config_sha256': value['config_hash_hex'],
               'engine_genesis_sha256': value['engine_genesis_sha256'], 'mode': value['mode']}
    need(type(route_plan) is dict and type(route_plan.get('limits')) is dict, 'ROUTE_SIDECAR')
    expected = mod('routing').build_route_plan(context, roster, route_plan['limits'])
    need(route_plan == expected and len(route_plan['routes']) == 68, 'COMPLETE_IMMUTABLE_ROUTE_JOIN')
    return expected


def qualified_build(value, manifest):
    """Bind actual retained build metadata; caller still independently qualifies its command/source archive."""
    reference = value['build_freeze']
    raw = read(Path(reference['path']), FILE_LIMIT, False)
    need(sha(raw) == reference['sha256'], 'QUALIFIED_BUILD_RECORD_CHANGED')
    build = parsed(raw)
    need(build.get('schema') == 'cec-ironwood-smoke-build-freeze-v1'
         and build.get('driver_sha256') == PINS['cec-lab'] and type(build.get('source_files')) is dict,
         'QUALIFIED_BUILD_SCHEMA')
    need(build['source_files'].get('scripts/cec-lab') == PINS['cec-lab'], 'BUILD_EMBEDDED_DRIVER')
    need(build['source_files'].get('scripts/cec_checkpoints.py') == PINS['cec_checkpoints.py'],
         'BUILD_CHECKPOINT_HELPER')
    for label in ('node', 'wallet', 'generator'):
        binary_name = {'node': 'cec-node', 'wallet': 'cec-wallet', 'generator': 'cec-lab'}[label]
        record = build['binary_files'][binary_name]
        need(record['sha256'] == value['binary_sha256'][label] == manifest['binaries'][label]['sha256']
             and integer(record['bytes'], 4, 1024**3), 'BUILD_BINARY_LINKAGE')
    native = build['native_input_sha256']
    need(native.get('.local/engine-guard-builds/storage-candidate-01/bin/cec-engine-guard') == GUARD
         and native.get('.local/bin/cometbft-v0.38.26-cec-p0-deps') == ORIGINAL_ENGINE
         and native.get('.local/bin/cec-engine-observer') == value['binary_sha256']['helper']
         and native.get('../cec-support/evidence/p6-native-storage/candidate-01/candidate-lock.json') == CANDIDATE,
         'BUILD_NATIVE_LINKAGE')
    for name, expected in value['profile_identity']['artifact_sha256'].items():
        relative = name if name == 'Cargo.lock' else 'artifacts/' + name
        need(build['public_files'].get(relative) == build['source_files'].get(relative) == expected,
             'BUILD_PROFILE_LINKAGE')
    command_raw = read(Path(build['release_record']), 2 * 1024**2, False)
    need(sha(command_raw) == build['release_record_sha256'], 'BUILD_COMMAND_RECORD_CHANGED')
    command = parsed(command_raw)
    need(command.get('state') == 'TERMINAL' and command.get('exit_code') == 0
         and command.get('timed_out') is False, 'BUILD_COMMAND_NOT_SUCCESSFUL')
    return build


class Line:
    """One bounded newline frame; used only with retained direct child pipes."""
    def __init__(self, reader, writer):
        self.reader, self.writer, self.raw = reader, writer, bytearray()
        for fd in (reader, writer):
            if fd is not None:
                os.set_blocking(fd, False)

    def send(self, value):
        raw = encoded(value, MESSAGE_LIMIT)
        need(self.writer is not None, 'CONTROL_WRITER')
        until = time.monotonic() + remaining(2)
        while raw:
            need(time.monotonic() < until, 'CONTROL_SEND_DEADLINE')
            need(select.select([], [self.writer], [], max(0, until - time.monotonic()))[1], 'CONTROL_SEND_DEADLINE')
            try:
                count = os.write(self.writer, raw)
            except BlockingIOError:
                continue
            need(count > 0, 'CONTROL_SEND')
            raw = raw[count:]
        need(time.monotonic() < until, 'CONTROL_SEND_DEADLINE')

    def receive(self, seconds=3):
        return self._receive(seconds, terminal=False)

    def receive_terminal(self, seconds=3):
        # Only terminal evidence consumers may retain a FAIL frame. Readiness
        # and control messages continue to reject it before returning.
        return self._receive(seconds, terminal=True)

    def _receive(self, seconds, *, terminal):
        until = time.monotonic() + remaining(seconds)
        while b'\n' not in self.raw:
            check_logs()
            need(time.monotonic() < until, 'CONTROL_RECEIVE_DEADLINE')
            ready = select.select([self.reader], [], [], min(0.05, max(0, until - time.monotonic())))[0]
            if not ready:
                remaining()
                continue
            try:
                block = os.read(self.reader, min(8192, MESSAGE_LIMIT + 1 - len(self.raw)))
            except BlockingIOError:
                continue
            need(block, 'CONTROL_EOF')
            self.raw.extend(block)
            need(len(self.raw) <= MESSAGE_LIMIT, 'CONTROL_RECEIVE_BOUND')
        raw, _, self.raw = self.raw.partition(b'\n')
        self.raw = bytearray(self.raw)
        result = parsed(bytes(raw), MESSAGE_LIMIT)
        need(type(result) is dict and (terminal or result.get('status') != 'FAIL'), 'CHILD_CONTROL_FAILURE')
        need(time.monotonic() < until, 'CONTROL_RECEIVE_DEADLINE')
        return result


def drop_child_bounding_capabilities(libc):
    """Child-only Linux bounding-set removal, before losing CAP_SETPCAP."""
    supported = []
    for capability in range(64):
        ctypes.set_errno(0)
        present = libc.prctl(23, capability, 0, 0, 0)  # PR_CAPBSET_READ
        if present == -1 and ctypes.get_errno() == errno.EINVAL:
            need(capability > 0, 'CHILD_CAPABILITY_BOUND_UNSUPPORTED')
            break
        need(present in (0, 1), 'CHILD_CAPABILITY_BOUND_READ')
        supported.append(capability)
        if present:
            need(libc.prctl(24, capability, 0, 0, 0) == 0,  # PR_CAPBSET_DROP
                 'CHILD_CAPABILITY_BOUND_DROP')
    else:
        raise Failure('CHILD_CAPABILITY_BOUND_LIMIT')
    need(all(libc.prctl(23, capability, 0, 0, 0) == 0 for capability in supported),
         'CHILD_CAPABILITY_BOUND_REMAINS')
    status = mod('exec').small('/proc/self/status', 65536).decode('ascii')
    row = re.search(r'^CapBnd:\s*([0-9a-f]+)$', status, re.M)
    need(row is not None and int(row[1], 16) == 0, 'CHILD_CAPABILITY_BOUND_STATUS')


def child_preexec(drop_caps, *, drop_bounding_caps=False):
    need(type(drop_bounding_caps) is bool and (not drop_bounding_caps or drop_caps is True),
         'CHILD_CAPABILITY_BOUND_FLAG')
    parent = os.getpid()
    def execute():
        libc = ctypes.CDLL(None, use_errno=True)
        if libc.prctl(1, signal.SIGKILL, 0, 0, 0) != 0 or os.getppid() != parent:
            os._exit(125)
        if drop_caps:
            if libc.prctl(38, 1, 0, 0, 0) != 0:
                os._exit(125)
            if drop_bounding_caps:
                try:
                    drop_child_bounding_capabilities(libc)
                except BaseException:
                    os._exit(125)
            mod('exec').drop_namespace_capabilities(libc)
    return execute


def retain(label, argv, *, pass_fds=(), image_fd=None, interactive=False, drop_caps=False, workers=None, daemon_logs=False, drop_bounding_caps=False, w08_runtime=None):
    """Popen ownership is appended before *any* fallible identity/pidfd/save work."""
    need(type(drop_bounding_caps) is bool and (not drop_bounding_caps or drop_caps is True),
         'CHILD_CAPABILITY_BOUND_FLAG')
    remaining()
    need(len(OWNED) < CONTRACT.child_limit and len(os.listdir('/proc/self/task')) == 1, 'PROCESS_CENSUS_BOUND')
    need(re.fullmatch('[a-z0-9-]{1,45}', label) is not None, 'PROCESS_LABEL')
    need(workers is None or integer(workers, 1, 12), 'COMMAND_WORKER_BOUND')
    need(type(daemon_logs) is bool, 'DAEMON_LOG_SELECTION')
    log_directory = DIRECTORY
    if daemon_logs:
        need(not interactive and label in {role + '-' + kind for role in VALIDATORS
             for kind in ('node', 'engine')}, 'DAEMON_LOG_ROLE')
        log_directory = Path(PLAN['input']['run']) / 'logs'
        private_dir(log_directory)
    index = len(OWNED)
    stdout = None if interactive else (log_directory / f'{os.getpid()}-{index}-{label}.stdout').open('xb')
    stderr = (log_directory / f'{os.getpid()}-{index}-{label}.stderr').open('xb')
    environment = {'PATH': '/usr/bin:/bin', 'LANG': 'C', 'CEC_LAB_REPOSITORY': str(REPO),
                   'PYTHONDONTWRITEBYTECODE': '1', 'GOMAXPROCS': '2', 'RAYON_NUM_THREADS': '1'}
    if workers is not None:
        environment.update(GOMAXPROCS=str(workers), RAYON_NUM_THREADS=str(workers))
    if w08_runtime is not None:
        need(type(w08_runtime) is W08NodeRuntime and daemon_logs and not interactive
             and label == w08_runtime.role + '-node', 'W08_RETAINED_NODE_ONLY')
        w08_runtime.check()
        environment.update(CEC_W08_NODE_CONTEXT=str(w08_runtime.path),
                           CEC_W08_NODE_CONTEXT_SHA256=w08_runtime.pin)
    def create_retained():
        try:
            child = subprocess.Popen(argv, executable=None if image_fd is None else f'/proc/self/fd/{image_fd}',
                cwd=REPO, stdin=subprocess.PIPE if interactive else subprocess.DEVNULL,
                stdout=subprocess.PIPE if interactive else stdout, stderr=stderr, env=environment,
                pass_fds=tuple(pass_fds), preexec_fn=child_preexec(drop_caps, drop_bounding_caps=drop_bounding_caps))
        except BaseException:
            stderr.close()
            if stdout is not None:
                stdout.close()
            raise
        item = {'child': child, 'pidfd': None, 'stdout': stdout, 'stderr': stderr, 'line': None,
                'record': {'label': label, 'pid': child.pid, 'start_ticks': None, 'parent_pid': os.getpid(),
                           'boot_id': PLAN['clock']['boot_id'], 'argv': list(argv), 'signals': [], 'reaped': False}}
        OWNED.append(item)
        return item
    item = (create_retained() if DRIVER_COMMON is None
            else DRIVER_COMMON.cleanup_guard(create_retained)())
    child = item['child']
    if DRIVER_COMMON is not None and DRIVER_COMMON.TERMINATION_REQUESTED is not None:
        raise DRIVER_COMMON.Termination('EXTERNAL_TERMINATION')
    # STOP may have arrived inside Popen. The handle already belongs to cleanup.
    item['pidfd'] = os.pidfd_open(child.pid)
    actual = process(child.pid)
    need(actual['parent_pid'] == os.getpid(), 'CHILD_PARENT_CHANGED')
    item['record']['start_ticks'] = actual['start_ticks']
    item['record']['initial_state'] = actual['state']
    if interactive:
        item['line'] = Line(child.stdout.fileno(), child.stdin.fileno())
    save(f'process-{os.getpid()}-{child.pid}.json', item['record'])
    remaining()
    return item


def check_logs():
    total = 0
    for item in OWNED:
        for key in ('stdout', 'stderr'):
            stream = item[key]
            if stream is not None and not stream.closed:
                size = os.fstat(stream.fileno()).st_size
                need(size <= LOG_LIMIT, 'CHILD_LOG_BOUND')
                total += size
    need(total <= TOTAL_LOG_LIMIT, 'TOTAL_CHILD_LOG_BOUND')


def owned_identity(item, live=False):
    need(not item['record']['reaped'] and item['child'].returncode is None, 'CHILD_ALREADY_REAPED')
    actual = process(item['child'].pid)
    expected = item['record']['start_ticks']
    need(actual['parent_pid'] == os.getpid() and (expected is None or actual['start_ticks'] == expected),
         'OWNED_CHILD_CHANGED')
    need(not live or actual['state'] not in ('Z', 'X'), 'OWNED_CHILD_NOT_LIVE')
    need(mod('exec').small(f"/proc/{actual['pid']}/cgroup", 4096).strip()
         == ('0::' + PLAN['resources']['cgroup']).encode(), 'OWNED_CHILD_CGROUP')
    return actual


def exit_observed(item):
    if item['record']['reaped']:
        return True
    need(item['child'].returncode is None, 'UNRECORDED_REAP')
    result = os.waitid(os.P_PID, item['child'].pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
    return result is not None


def reap(item, until):
    while not exit_observed(item):
        need(time.monotonic() < until, 'CHILD_EXIT_DEADLINE')
        if item['record']['start_ticks'] is not None:
            owned_identity(item)
        check_logs()
        remaining()
        time.sleep(min(0.02, max(0, until - time.monotonic())))
    if not item['record']['reaped']:
        def finish_item():
            if item['record']['start_ticks'] is not None:
                owned_identity(item)
            code = item['child'].wait(timeout=max(0.001, until - time.monotonic()))
            item['record'].update(reaped=True, exit_code=code, terminal_observed_ns=now_ns(),
                                  identity_absent=not Path(f'/proc/{item["child"].pid}').exists())
            save(f'terminal-{os.getpid()}-{item["child"].pid}.json', item['record'])
        # Defer throwing signals through wait4, Popen status, and publication.
        # An enclosing cleanup guard retains responsibility for pending stop.
        if DRIVER_COMMON is None:
            finish_item()
        else:
            DRIVER_COMMON.cleanup_guard(finish_item)()
            if (DRIVER_COMMON.TERMINATION_REQUESTED is not None
                    and DRIVER_COMMON.CLEANUP_DEPTH == 0 and not CLEANING):
                raise DRIVER_COMMON.Termination('EXTERNAL_TERMINATION')
    need(time.monotonic() < until, 'CHILD_EXIT_DEADLINE')
    check_logs()
    return item['record']['exit_code']


def send_signal(item, number):
    if item['record']['reaped'] or exit_observed(item):
        return
    if item['record']['start_ticks'] is not None:
        owned_identity(item, live=True)
    item['record']['signals'].append({'signal': number, 'at_ns': now_ns()})
    if item['pidfd'] is not None:
        signal.pidfd_send_signal(item['pidfd'], number)
    else:
        # A never-reaped retained direct child cannot have its PID reused.
        # This covers the first pidfd/start-record acquisition failure only.
        need(item['child'].returncode is None, 'UNKNOWN_IDENTITY_ALREADY_REAPED')
        os.kill(item['child'].pid, number)


def close_all():
    """Best-effort exact direct-child closeout; never selects processes by name/group."""
    rows = []
    closed_streams = set()
    for item in reversed(OWNED):
        try:
            if not item['record']['reaped']:
                send_signal(item, signal.SIGTERM)
                until = time.monotonic() + remaining(0.35, True)
                while not exit_observed(item) and time.monotonic() < until:
                    time.sleep(0.01)
                if not exit_observed(item):
                    send_signal(item, signal.SIGKILL)
                reap(item, time.monotonic() + remaining(1, True))
        except BaseException:
            item['record']['cleanup_error'] = 'OWNED_CHILD_CLEANUP_FAILED'
        finally:
            for stream in (item['stdout'], item['stderr'], item['child'].stdin,
                           item['child'].stdout, item['child'].stderr):
                if stream is not None and id(stream) not in closed_streams:
                    closed_streams.add(id(stream))
                    try:
                        if not stream.closed:
                            stream.close()
                    except BaseException:
                        item['record']['cleanup_error'] = 'OWNED_CHILD_CLEANUP_FAILED'
            if item['pidfd'] is not None:
                descriptor, item['pidfd'] = item['pidfd'], None
                try:
                    os.close(descriptor)
                except BaseException:
                    # close may consume the descriptor before raising. Never
                    # retry a number which could now identify another resource.
                    item['record']['cleanup_error'] = 'OWNED_CHILD_CLEANUP_FAILED'
        rows.append(dict(item['record']))
    return rows


def read_output(item, maximum):
    need(item['record']['reaped'] and item['stdout'] is not None, 'TERMINAL_OUTPUT_REQUIRED')
    return read(Path(item['stdout'].name), maximum)


def command(label, argv, expected_sha, seconds, maximum=65536, drop_caps=True, *, workers=None):
    until = time.monotonic() + remaining(seconds)
    fd, image = mod('exec').verified_executable(Path(argv[0]), expected_sha, until)
    try:
        before = identity(os.fstat(fd))
        item = retain(label, argv, pass_fds=(fd,), image_fd=fd, drop_caps=drop_caps, workers=workers)
        item['record']['held_exec_image'] = image
        code = reap(item, until)
        need(identity(os.fstat(fd)) == before == identity(Path(argv[0]).lstat()), 'COMMAND_IMAGE_CHANGED')
        raw = read_output(item, maximum)
        need(code == 0 and os.fstat(item['stderr'].fileno()).st_size == 0, 'COMMAND_FAILED')
        need(time.monotonic() < until, 'COMMAND_DEADLINE')
        return raw, item
    finally:
        os.close(fd)


def profile_query(run, generator, expected_binary_sha256):
    """Owned implementation of the lab's actual public query; no cache/bypass."""
    lab = mod('lab')
    expected = lab.profile_artifact_hashes(REPO / 'artifacts', REPO / 'Cargo.lock')
    path = Path(generator)
    need(path.resolve(strict=True) == path == Path(run.binary('generator')), 'PROFILE_GENERATOR_PATH')
    expected_binary = PLAN['input']['binary_sha256']['generator']
    need(expected_binary_sha256 == expected_binary, 'PROFILE_BINARY_CONTEXT')
    started = time.monotonic()
    raw, item = command('profile-query', [str(path), '__profile_identity'], expected_binary, 30, 4096)
    value = parsed(raw, 4096)
    profile_shape(value, expected, sha(read(Path(lab.__file__), SOURCE_LIMIT, False)))
    need(value == PLAN['input']['profile_identity']
         and lab.profile_artifact_hashes(REPO / 'artifacts', REPO / 'Cargo.lock') == expected,
         'PROFILE_ARTIFACT_CHANGED')
    record = {'argv': [str(path), '__profile_identity'], 'timeout_seconds': 30,
              'duration_seconds': time.monotonic() - started, 'exit_code': 0,
              'binary_sha256': expected_binary, 'log_sha256': sha(raw), 'owned_pid': item['child'].pid}
    return value, record, raw


class HeldRunLease:
    """One actual flock descriptor; borrowers cannot reacquire, transfer or adopt it."""
    def __init__(self, path, run_id, manifest_sha256, deadline_ns):
        need(type(path) is Path or isinstance(path, Path), 'OPERATION_RUN_PATH')
        private_dir(path)
        need(hexdigest(run_id, 32) and hexdigest(manifest_sha256)
             and integer(deadline_ns, 1, 2**64 - 1)
             and now_ns() < deadline_ns <= now_ns() + WORK_SECONDS * 10**9, 'OPERATION_LEASE_CONTEXT')
        self.path, self.run_id, self.manifest_sha256 = path, run_id, manifest_sha256
        self.deadline_ns, self.owner, self.thread, self.clock = deadline_ns, os.getpid(), threading.get_ident(), clock()
        self.fd, self.parent_fd, self.depth, self.entered = None, None, 0, False
        self.close_errors, self.close_uncertain = (), ()

    def __enter__(self):
        need(not self.entered, 'OPERATION_LEASE_ONCE')
        self.entered = True
        try:
            self.parent_fd = os.open(self.path, os.O_RDONLY | os.O_CLOEXEC | os.O_DIRECTORY | os.O_NOFOLLOW)
            self.parent_info = os.fstat(self.parent_fd)
            self.fd = os.open('operation.lock', os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK,
                              dir_fd=self.parent_fd)
            self.info = os.fstat(self.fd)
            need(stat.S_ISREG(self.info.st_mode) and self.info.st_uid == os.getuid()
                 and self.info.st_mode & 0o077 == 0 and self.info.st_nlink == 1, 'OPERATION_LOCK_IDENTITY')
            fcntl.flock(self.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.assert_held()
            return self
        except BaseException as error:
            self._close(error)
            raise

    def assert_held(self, run=None, *, check_deadline=True):
        need(self.fd is not None and self.parent_fd is not None and self.owner == os.getpid()
             and self.thread == threading.get_ident() and clock() == self.clock, 'OPERATION_LEASE_OWNER')
        need(not check_deadline or now_ns() < self.deadline_ns, 'OPERATION_LEASE_EXPIRED')
        need(os.path.samestat(self.parent_info, os.fstat(self.parent_fd))
             and os.path.samestat(self.parent_info, self.path.lstat()), 'OPERATION_RUN_REPLACED')
        named = os.stat('operation.lock', dir_fd=self.parent_fd, follow_symlinks=False)
        need(identity(self.info) == identity(os.fstat(self.fd)) == identity(named), 'OPERATION_LOCK_REPLACED')
        raw = read(self.path / 'manifest.json', 4 * 1024**2)
        need(sha(raw) == self.manifest_sha256 and parsed(raw).get('run_id') == self.run_id,
             'OPERATION_MANIFEST_CHANGED')
        if run is not None:
            need(run.path == self.path and run.manifest_hash == self.manifest_sha256
                 and run.manifest.get('run_id') == self.run_id, 'OPERATION_FOREIGN_RUN')

    @contextlib.contextmanager
    def borrow(self, run, *, exclusive=True):
        need(type(exclusive) is bool and self.depth < 16, 'OPERATION_BORROW_BOUND')
        self.assert_held(run)
        self.depth += 1
        try:
            yield self
            self.assert_held(run)
        finally:
            self.depth -= 1

    @staticmethod
    def _secondary(primary, error):
        # One validation error and at most two distinct descriptor errors.
        errors = getattr(primary, 'cec_lease_close_errors', ())
        primary.cec_lease_close_errors = (*errors, error)[:3]
        primary.cec_lease_close_error = primary.cec_lease_close_errors[0]

    def _close(self, primary=None):
        if self.fd is None and self.parent_fd is None:
            return
        # The installed driver policy can throw between Python statements.
        # Reuse its finite cleanup guard across ownership transfer and attempts.
        if DRIVER_COMMON is None:
            self._close_retained(primary)
        else:
            DRIVER_COMMON.cleanup_guard(self._close_retained)(primary)
            if primary is None and DRIVER_COMMON.TERMINATION_REQUESTED is not None:
                raise DRIVER_COMMON.Termination('EXTERNAL_TERMINATION')

    def _close_retained(self, primary):
        pending = (('fd', self.fd), ('parent_fd', self.parent_fd))
        # A failed close may already have consumed/reused its number. Transfer
        # ownership before any attempt, and never retry even an uncertain close.
        self.fd = self.parent_fd = None
        attempted, errors, uncertain = set(), [], []
        for name, fd in pending:
            if fd is None or fd in attempted:
                continue
            attempted.add(fd)
            try:
                os.close(fd)
            except BaseException as error:
                errors.append(error)
                uncertain.append(name)
        if not errors:
            return
        # Retain uncertainty across repeated cleanup; detached is not closed.
        self.close_errors, self.close_uncertain = tuple(errors), tuple(uncertain)
        if primary is None:
            primary = errors[0]
            for error in errors[1:]:
                self._secondary(primary, error)
            raise primary
        for error in errors:
            self._secondary(primary, error)

    def __exit__(self, kind, error, _traceback):
        def finish_lease():
            primary = error
            try:
                need(self.depth == 0, 'OPERATION_BORROW_STILL_ACTIVE')
                self.assert_held(check_deadline=False)
            except BaseException as close_error:
                if primary is None:
                    primary = close_error
                else:
                    self._secondary(primary, close_error)
            finally:
                self._close(primary)
            if error is None and primary is not None:
                raise primary
        if DRIVER_COMMON is None:
            finish_lease()
        else:
            DRIVER_COMMON.cleanup_guard(finish_lease)()


@contextlib.contextmanager
def lease(run):
    value = PLAN['input']
    need(run.path == Path(value['run']), 'OPERATION_RUN_CONTEXT')
    with HeldRunLease(run.path, value['run_id'], value['manifest_sha256'], PLAN['work_deadline_ns']) as held:
        yield held


class RetainedRunOperations:
    """The base's actual client-local lab operations, bound to one frozen plan.

    A bridge MainPID cannot use request() here: own_role('client') still refuses
    it. A future coordinator must supply a reviewed retained client transport;
    no callback/destination/namespace is accepted from the runtime document.
    """
    def __init__(self, held):
        need(type(held) is HeldRunLease, 'HELD_RUN_LEASE_REQUIRED')
        held.assert_held()
        self.held, self.run = held, None
        self.plan, self.directory, self.contract = PLAN, DIRECTORY, CONTRACT
        need(type(self.plan) is dict and hexdigest(self.plan.get('plan_sha256')), 'RUN_RUNTIME_REQUIRED')
        self.plan_sha256 = self.plan['plan_sha256']
        self.check()

    def check(self, run=None):
        need(PLAN is self.plan and DIRECTORY == self.directory and CONTRACT is self.contract,
             'RUN_RUNTIME_REPLACED')
        need(sha(encoded({k: v for k, v in self.plan.items() if k != 'plan_sha256'})) == self.plan_sha256
             and sha(read(self.directory / 'runtime-plan.json')) == self.plan_sha256, 'RUN_RUNTIME_CHANGED')
        value = self.plan['input']
        need(self.held.path == Path(value['run']) and self.held.run_id == value['run_id']
             and self.held.manifest_sha256 == value['manifest_sha256']
             and clock() == self.plan['clock'], 'RUN_RUNTIME_BINDING')
        self.held.assert_held(run)
        if run is not None:
            need(self.run is run, 'RUN_RUNTIME_FOREIGN_OBJECT')
        remaining()

    def bind(self, run):
        need(self.run is None and type(run) is mod('lab').Run, 'RUN_RUNTIME_BIND_ONCE')
        self.held.assert_held(run)
        self.run = run
        self.check(run)

    def profile_query(self, run, generator, expected_binary_sha256):
        self.check(run)
        with deadline_scope(min(self.held.deadline_ns, now_ns() + 30 * 10**9)):
            result = profile_query(run, generator, expected_binary_sha256)
            self.check(run)
            return result

    def request(self, run, address, body, *, timeout=5):
        self.check(run)
        need(integer(timeout, 1, 30), 'RUN_REQUEST_TIMEOUT')
        with deadline_scope(min(self.held.deadline_ns, now_ns() + timeout * 10**9)):
            result = request(address, body, CALL_DEADLINE_NS / 1e9)
            self.check(run)
            return result

    def lease(self, run, *, exclusive=True):
        self.check(run)
        return self.held.borrow(run, exclusive=exclusive)

    def replay(self, run, argv, log, timeout, workers):
        self.check(run)
        need(type(argv) is list and len(argv) == 5 and argv[:3] == [run.binary('generator'), '__replay', str(run.path)]
             and type(argv[4]) is str and re.fullmatch('[1-9][0-9]{0,3}', argv[4]) is not None
             and int(argv[4]) <= self.contract.checkpoint_limit, 'RUN_REPLAY_ARGUMENTS')
        directory, log = Path(argv[3]), Path(log)
        private_dir(directory)
        need(directory.name in VALIDATORS and directory.parent.parent == run.path / 'evidence'
             and re.fullmatch(r'verify-[0-9]{8}T[0-9]{6}-[0-9a-f]{8}', directory.parent.name) is not None
             and log == directory.parent / (directory.name + '-observer.log'), 'RUN_REPLAY_PATH')
        need(integer(timeout, 1, 300) and integer(workers, 1, 12)
             and workers == run.manifest['resources']['proof_workers'], 'RUN_REPLAY_BUDGET')
        started = time.monotonic()
        with deadline_scope(min(self.held.deadline_ns, now_ns() + timeout * 10**9)):
            raw, item = command('lab-replay-' + directory.name, argv,
                run.manifest['binaries']['generator']['sha256'], timeout, 65536, workers=workers)
            need(any(owned is item for owned in OWNED) and item['record']['reaped'] is True
                 and item['record']['exit_code'] == 0 and item['record']['identity_absent'] is True,
                 'RUN_REPLAY_NOT_RETAINED_TERMINAL')
            self.check(run)
            new_file(log, raw, 0o600)
            need(read(log, 65536) == raw, 'RUN_REPLAY_LOG_READBACK')
            return {'argv': list(argv), 'timeout_seconds': timeout, 'duration_seconds': time.monotonic() - started,
                    'exit_code': 0, 'log_sha256': sha(raw), 'owned_pid': item['child'].pid}


def persisted_owned(run, daemon_items):
    actual = run.processes()
    expected = [item['native_record'] for item in daemon_items if 'native_record' in item]
    need(actual == expected, 'FOREIGN_OR_CHANGED_PROCESS_RECORD')


def start_exec(label, net_fd, user_fd, argv, expected_sha, interactive=False, witness_fds=(), *, workers=None, daemon_logs=False, w08_runtime=None):
    if w08_runtime is not None:
        need(type(w08_runtime) is W08NodeRuntime and label == w08_runtime.role + '-node'
             and daemon_logs and not interactive and not witness_fds
             and workers == w08_runtime.run.manifest['resources']['node_proof_threads'],
             'W08_EXEC_NODE_ONLY')
        w08_runtime.check()
        need(argv == w08_runtime.argv and expected_sha == w08_runtime.image_sha256,
             'W08_FIXED_ENTRY_IMAGE')
    witness_argv = argv[:-2] if CONTRACT.kind in ('publication', 'formed-withholding') and len(argv) >= 2 and argv[-2] == '--work-deadline-ns' else argv
    probe_witness = (label in ('abci-probe-' + role for role in VALIDATORS)
                     and witness_argv[-4:-1] == [label.removeprefix('abci-probe-'), *map(str, witness_fds)])
    publication_witness = (CONTRACT.kind == 'publication' and len(witness_argv) >= 10
        and witness_argv[:4] == [PLAN['input']['tool_images']['python']['path'], '-I', '-B',
                               str(DIRECTORY / 'source' / CONTRACT.entrypoint)]
        and witness_argv[5:7] == [str(DIRECTORY), PLAN['plan_sha256']]
        and witness_argv[7:9] == list(map(str, witness_fds)) and hexdigest(witness_argv[9])
        and ((label == 'publication-control-server' and witness_argv[4] == '--control-server' and len(witness_argv) == 10)
             or (re.fullmatch(r'artifact-[0-9]{4}', label) and witness_argv[4] == '--artifact-request'
                 and len(witness_argv) == 12 and witness_argv[10] == str(DIRECTORY / ('artifact-request-' + label[9:] + '.json'))
                 and hexdigest(witness_argv[11]))))
    formed_witness = (CONTRACT.kind == 'formed-withholding'
        and label == 'formed-readonly-server' and interactive is True
        and workers is None and daemon_logs is False
        and len(witness_argv) == 10 and len(argv) == 12
        and witness_argv[:4] == [PLAN['input']['tool_images']['python']['path'], '-I', '-B',
                               str(DIRECTORY / 'source' / CONTRACT.entrypoint)]
        and witness_argv[4:7] == ['--formed-readonly-server', str(DIRECTORY), PLAN['plan_sha256']]
        and witness_argv[7:9] == list(map(str, witness_fds)) and hexdigest(witness_argv[9])
        and argv[-2] == '--work-deadline-ns' and re.fullmatch('[1-9][0-9]{0,19}', argv[-1])
        and now_ns() < int(argv[-1]) <= PLAN['work_deadline_ns'])
    need(not witness_fds or (type(witness_fds) is tuple and len(witness_fds) == 2
         and len(set(witness_fds)) == 2 and all(integer(fd, 3, 2**31 - 1) for fd in witness_fds)
         and (probe_witness or publication_witness or formed_witness)), 'PROBE_WITNESS_EXEC_ALLOWLIST')
    launch, python_fd, primary = None, None, None
    try:
        python = PLAN['input']['tool_images']['python']
        python_fd, python_image = mod('exec').verified_executable(
            Path(python['path']), python['sha256'], time.monotonic() + remaining(5))
        need(os.fstat(python_fd).st_size == python['bytes'], 'LAUNCHER_IMAGE_SIZE')
        source_path = Path(mod('exec').__file__)
        source = read(source_path, SOURCE_LIMIT, False)
        need(sha(source) == PINS['cec-net-exec.py'], 'LAUNCHER_SOURCE_PIN')
        launch = mod('exec').NamespaceLaunch(net_fd, user_fd, argv, expected_sha, PLAN['resources']['cgroup'])
        # Same-PID namespace entry leaves sys.executable as /proc/self/fd/N.
        # Popen closes that unlisted descriptor before exec. Launch the exact
        # held interpreter explicitly, and prevent its FD leaking into native
        # descendants after the adapter's final exec.
        bootstrap = ('import os\nos.set_inheritable(' + str(python_fd) + ', False)\n'
            + '__file__ = ' + repr(str(source_path)) + '\n'
            + 'exec(compile(' + repr(source) + ', __file__, "exec"))\n')
        need(len(bootstrap.encode()) <= 120 * 1024, 'LAUNCHER_SOURCE_BOUND')
        helper = [python['path'], '-I', '-B', '-c', bootstrap, *launch.argv[3:]]
        item = retain(label, helper, image_fd=python_fd,
                      pass_fds=(python_fd, *launch.pass_fds, *witness_fds),
                      interactive=interactive, workers=workers, daemon_logs=daemon_logs,
                      **({'w08_runtime': w08_runtime} if w08_runtime is not None else {}))
        item['record']['held_interpreter_image'] = python_image
        ready = launch.wait_exec(item['child'], timeout=remaining(10))
        actual = owned_identity(item, True)
        need(actual['start_ticks'] == ready['start_ticks'], 'EXEC_CHILD_CHANGED')
        item['record']['exec_handshake'] = ready
        item['record']['actual_argv'] = list(argv)
        save(f'exec-{os.getpid()}-{item["child"].pid}.json', item['record'])
        remaining()
        return item
    except BaseException as error:
        primary = error
        raise
    finally:
        cleanup_error = None
        def close_launch():
            nonlocal python_fd, cleanup_error
            descriptor, python_fd = python_fd, None
            actions = [] if launch is None else [launch.close]
            if descriptor is not None:
                actions.append(lambda: os.close(descriptor))
            for action in actions:
                try:
                    action()
                except BaseException as error:
                    previous = primary if primary is not None else cleanup_error
                    if previous is None:
                        cleanup_error = error
                    elif previous is not error:
                        previous.cec_secondary_errors = (*getattr(previous, 'cec_secondary_errors', ()), error)[:8]
        if DRIVER_COMMON is None:
            close_launch()
        else:
            DRIVER_COMMON.cleanup_guard(close_launch)()
        if primary is None:
            if cleanup_error is not None:
                raise cleanup_error
            if DRIVER_COMMON is not None and DRIVER_COMMON.TERMINATION_REQUESTED is not None:
                raise DRIVER_COMMON.Termination('EXTERNAL_TERMINATION')


def inner_args(mode, *values):
    argv = [PLAN['input']['tool_images']['python']['path'], '-I', '-B',
            str(DIRECTORY / 'source' / CONTRACT.entrypoint), mode, str(DIRECTORY), PLAN['plan_sha256'], *map(str, values)]
    if CALL_DEADLINE_NS is not None:
        argv.extend(('--work-deadline-ns', str(CALL_DEADLINE_NS)))
    return argv


def own_role(role):
    need(role in (*ROLES, 'bridge'), 'NAMESPACE_ROLE')
    value = parsed(read(DIRECTORY / ('namespace-' + role + '.json'), MESSAGE_LIMIT), MESSAGE_LIMIT)
    need(set(value) == {'role', 'namespace', 'owner'} and value['role'] == role
         and value['namespace'] == isolated(), 'ROLE_NAMESPACE_CHANGED')
    owner = process(value['owner']['pid'])
    need(owner['start_ticks'] == value['owner']['start_ticks'] and owner['state'] not in ('Z', 'X')
         and namespaces(owner['pid']) == value['namespace'], 'ROLE_OWNER_CHANGED')
    return value


def probe_descriptor(fd, kind, expected_inode):
    """An actual nsfs descriptor, not a pathname or a caller-asserted Boolean."""
    need(integer(fd, 3, 2**31 - 1) and kind in ('net', 'user'), 'PROBE_DESCRIPTOR_ARGUMENT')
    mod('exec').namespace_identity(fd, kind, expected_inode)
    info = os.fstat(fd)
    return {'device': info.st_dev, 'inode': info.st_ino}


def probe_holder(role, item, net_fd, user_fd):
    need(role in VALIDATORS, 'PROBE_RETAINED_HOLDER_REQUIRED')
    return _namespace_holder(role, item, net_fd, user_fd)


def _namespace_holder(role, item, net_fd, user_fd):
    """Capability-retaining coordinator checks the live, retained holder."""
    need((role in VALIDATORS or (CONTRACT.kind in ('publication', 'formed-withholding') and role == 'client'))
         and any(owned is item for owned in OWNED)
         and item['record']['label'] == 'holder-' + role and item['pidfd'] is not None,
         'PROBE_RETAINED_HOLDER_REQUIRED')
    own_role('client' if CONTRACT.kind == 'smoke' else 'bridge')
    owner = owned_identity(item, True)
    need(not select.select([item['pidfd']], [], [], 0)[0], 'PROBE_HOLDER_EXITED')
    record = parsed(read(DIRECTORY / ('namespace-' + role + '.json'), MESSAGE_LIMIT), MESSAGE_LIMIT)
    need(set(record) == {'role', 'namespace', 'owner'} and record['role'] == role
         and record['owner'] == {'pid': owner['pid'], 'start_ticks': owner['start_ticks']}
         and namespaces(owner['pid']) == record['namespace'], 'PROBE_HOLDER_CONTEXT')
    descriptors = {kind: probe_descriptor(fd, kind, record['namespace'][kind])
                   for kind, fd in (('net', net_fd), ('user', user_fd))}
    for kind, expected in descriptors.items():
        info = Path(f'/proc/{owner["pid"]}/ns/{kind}').stat()
        need({'device': info.st_dev, 'inode': info.st_ino} == expected, 'PROBE_HOLDER_DESCRIPTOR_CHANGED')
    owner_user = fcntl.ioctl(net_fd, 0xB701)  # NS_GET_USERNS; performed only by the coordinator.
    try:
        need(probe_descriptor(owner_user, 'user', record['namespace']['user']) == descriptors['user'],
             'PROBE_NETWORK_USER_NAMESPACE')
    finally:
        os.close(owner_user)
    after = owned_identity(item, True)
    need(after['start_ticks'] == owner['start_ticks'] and not select.select([item['pidfd']], [], [], 0)[0],
         'PROBE_HOLDER_CHANGED')
    return {'owner': record['owner'], 'namespace': record['namespace'], 'descriptors': descriptors}


def start_probe(role, holder_item, net_fd, user_fd):
    observed = probe_holder(role, holder_item, net_fd, user_fd)
    parent = process(os.getpid())
    authority = {'schema': 'cec-namespace-probe-authority-v1', 'role': role,
                 'plan_sha256': PLAN['plan_sha256'], 'input_sha256': PLAN['input_sha256'],
                 'parent': {'pid': parent['pid'], 'start_ticks': parent['start_ticks']}, **observed}
    raw = encoded(authority, MESSAGE_LIMIT)
    new_file(DIRECTORY / ('probe-authority-' + role + '.json'), raw, 0o600)
    with contextlib.ExitStack() as close:
        witnesses = []
        for source_fd in (net_fd, user_fd):
            fd = os.dup(source_fd)
            close.callback(os.close, fd)
            witnesses.append(fd)
        argv = inner_args('--probe', role, *witnesses, sha(raw))
        item = start_exec('abci-probe-' + role, net_fd, user_fd, argv,
                          PLAN['input']['tool_images']['python']['sha256'], interactive=True,
                          witness_fds=tuple(witnesses))
        item['record']['probe_authority_sha256'] = sha(raw)
        return item


def dropped_probe_role(role, net_fd, user_fd, expected):
    """Explicit inherited-descriptor path. Never falls back from own_role failure."""
    need(role in VALIDATORS, 'PROBE_AUTHORITY_ARGUMENT')
    return _dropped_namespace_role(role, net_fd, user_fd, expected)


def _dropped_namespace_role(role, net_fd, user_fd, expected):
    need((role in VALIDATORS or (CONTRACT.kind == 'publication' and role == 'client'))
         and net_fd != user_fd and hexdigest(expected), 'PROBE_AUTHORITY_ARGUMENT')
    raw = read(DIRECTORY / ('probe-authority-' + role + '.json'), MESSAGE_LIMIT)
    return _validate_namespace_authority(role, net_fd, user_fd, expected, raw,
                                         'cec-namespace-probe-authority-v1')


def _validate_namespace_authority(role, net_fd, user_fd, expected, raw, schema):
    # Entry-specific guards choose the tag/path. This shared body preserves the
    # qualified descriptor, live owner, parent, cgroup and capability checks.
    need(sha(raw) == expected, 'PROBE_AUTHORITY_PIN')
    authority = parsed(raw, MESSAGE_LIMIT)
    need(set(authority) == {'schema', 'role', 'plan_sha256', 'input_sha256', 'parent', 'owner', 'namespace', 'descriptors'}
         and authority['schema'] == schema and authority['role'] == role
         and authority['plan_sha256'] == PLAN['plan_sha256'] and authority['input_sha256'] == PLAN['input_sha256'],
         'PROBE_AUTHORITY_CONTEXT')
    record = parsed(read(DIRECTORY / ('namespace-' + role + '.json'), MESSAGE_LIMIT), MESSAGE_LIMIT)
    need(record == {'role': role, 'owner': authority['owner'], 'namespace': authority['namespace']}
         and authority['namespace'] == isolated(), 'PROBE_SELF_CONTEXT')
    parent_role = 'client' if CONTRACT.kind == 'smoke' else 'bridge'
    parent_record = parsed(read(DIRECTORY / ('namespace-' + parent_role + '.json'), MESSAGE_LIMIT), MESSAGE_LIMIT)
    need(set(parent_record) == {'role', 'namespace', 'owner'} and parent_record['role'] == parent_role
         and parent_record['owner'] == authority['parent'], 'PROBE_PARENT_RECORD')
    parent = process(os.getppid())
    owner = process(authority['owner']['pid'])
    need(authority['parent'] == {'pid': parent['pid'], 'start_ticks': parent['start_ticks']}
         and parent['state'] not in ('Z', 'X') and owner['parent_pid'] == parent['pid']
         and authority['owner'] == {'pid': owner['pid'], 'start_ticks': owner['start_ticks']}
         and owner['state'] not in ('Z', 'X'), 'PROBE_PARENT_OR_HOLDER_CHANGED')
    need(all(mod('exec').small(f'/proc/{row["pid"]}/cgroup', 4096).strip()
             == ('0::' + PLAN['resources']['cgroup']).encode() for row in (parent, owner)), 'PROBE_PARENT_OR_HOLDER_CGROUP')
    caps = dict(line.split(':', 1) for line in mod('exec').small('/proc/self/status', 65536).decode('ascii').splitlines() if ':' in line)
    need(all(caps.get(name, '').strip() == '0000000000000000' for name in ('CapInh', 'CapPrm', 'CapEff', 'CapAmb'))
         and caps.get('NoNewPrivs', '').strip() == '1', 'PROBE_DROPPED_CAPABILITIES_REQUIRED')
    need(type(authority['descriptors']) is dict and set(authority['descriptors']) == {'net', 'user'}, 'PROBE_DESCRIPTOR_CENSUS')
    for kind, fd in (('net', net_fd), ('user', user_fd)):
        expected_descriptor = authority['descriptors'][kind]
        need(type(expected_descriptor) is dict and set(expected_descriptor) == {'device', 'inode'}
             and all(integer(v, 1, 2**64 - 1) for v in expected_descriptor.values()), 'PROBE_DESCRIPTOR_FIELDS')
        actual = probe_descriptor(fd, kind, authority['namespace'][kind])
        self_fd = os.open('/proc/self/ns/' + kind, os.O_RDONLY | os.O_CLOEXEC)
        try:
            need(actual == expected_descriptor == probe_descriptor(self_fd, kind, authority['namespace'][kind]),
                 'PROBE_DESCRIPTOR_SELF_MISMATCH')
        finally:
            os.close(self_fd)
    return record


class PublicationClientAuthority:
    """Publication-only inherited nsfs authority; revalidated for every request."""
    __slots__ = ('_net', '_user', '_sha')

    def __init__(self, net_fd, user_fd, expected):
        need(CONTRACT.kind == 'publication', 'PUBLICATION_CLIENT_CONTRACT')
        self._net, self._user, self._sha = net_fd, user_fd, expected
        self.check()

    def check(self):
        need(CONTRACT.kind == 'publication', 'PUBLICATION_CLIENT_CONTRACT')
        return _dropped_namespace_role('client', self._net, self._user, self._sha)


def start_publication_client(label, holder_item, net_fd, user_fd, mode, *values):
    need(CONTRACT.kind == 'publication' and (
        (mode == '--artifact-request' and re.fullmatch(r'artifact-[0-9]{4}', label) and len(values) == 2)
        or (mode == '--control-server' and label == 'publication-control-server' and not values)),
        'PUBLICATION_CLIENT_ENTRY')
    observed = _namespace_holder('client', holder_item, net_fd, user_fd)
    parent = process(os.getpid())
    authority = {'schema': 'cec-namespace-probe-authority-v1', 'role': 'client',
                 'plan_sha256': PLAN['plan_sha256'], 'input_sha256': PLAN['input_sha256'],
                 'parent': {'pid': parent['pid'], 'start_ticks': parent['start_ticks']}, **observed}
    raw = encoded(authority, MESSAGE_LIMIT)
    path = DIRECTORY / 'probe-authority-client.json'
    if path.exists():
        need(read(path, MESSAGE_LIMIT) == raw, 'PUBLICATION_CLIENT_AUTHORITY_CHANGED')
    else:
        new_file(path, raw, 0o400)
    with contextlib.ExitStack() as close:
        witnesses = []
        for source_fd in (net_fd, user_fd):
            fd = os.dup(source_fd)
            close.callback(os.close, fd)
            witnesses.append(fd)
        argv = inner_args(mode, *witnesses, sha(raw), *values)
        item = start_exec(label, net_fd, user_fd, argv, PLAN['input']['tool_images']['python']['sha256'],
                          interactive=True, witness_fds=tuple(witnesses))
        item['record']['publication_client_authority_sha256'] = sha(raw)
        return item


class FormedClientAuthority:
    """Distinct F01 read-only authority; never a publication/probe authority."""
    __slots__ = ('_net', '_user', '_sha')

    def __init__(self, net_fd, user_fd, expected):
        self._net, self._user, self._sha = net_fd, user_fd, expected
        self.check()

    def check(self):
        need(CONTRACT.kind == 'formed-withholding' and self._net != self._user
             and hexdigest(self._sha), 'FORMED_CLIENT_CONTRACT')
        raw = read(DIRECTORY / 'formed-client-authority.json', MESSAGE_LIMIT)
        return _validate_namespace_authority('client', self._net, self._user, self._sha, raw,
                                             'cec-formed-client-authority-v1')


def formed_client_authority(authority):
    need(CONTRACT.kind == 'formed-withholding' and type(authority) is FormedClientAuthority,
         'FORMED_CLIENT_TYPED_AUTHORITY')
    return authority.check()


def start_formed_client(holder_item, net_fd, user_fd, *, server_deadline_ns):
    need(CONTRACT.kind == 'formed-withholding', 'FORMED_CLIENT_ENTRY')
    need(integer(server_deadline_ns, 1, 2**64 - 1)
         and now_ns() < server_deadline_ns <= PLAN['work_deadline_ns'], 'FORMED_SERVER_LIFETIME')
    observed = _namespace_holder('client', holder_item, net_fd, user_fd)
    parent = process(os.getpid())
    value = {'schema': 'cec-formed-client-authority-v1', 'role': 'client',
             'plan_sha256': PLAN['plan_sha256'], 'input_sha256': PLAN['input_sha256'],
             'parent': {'pid': parent['pid'], 'start_ticks': parent['start_ticks']}, **observed}
    raw = encoded(value, MESSAGE_LIMIT)
    # One retained server per entry; a failed start is terminal, not replaceable.
    new_file(DIRECTORY / 'formed-client-authority.json', raw, 0o400)
    witnesses, primary = [], None
    try:
        for source_fd in (net_fd, user_fd):
            witnesses.append(os.dup(source_fd))
        argv = inner_args('--formed-readonly-server', *witnesses, sha(raw))
        # F captures the enclosing lifetime before entering a request scope.
        # Keep that short current scope for start_exec/readiness, while the
        # retained child gets its explicit, independently bounded lifetime.
        if CALL_DEADLINE_NS is not None:
            need(argv[-2:] == ['--work-deadline-ns', str(CALL_DEADLINE_NS)], 'FORMED_LAUNCH_DEADLINE')
            argv = argv[:-2]
        argv += ['--work-deadline-ns', str(server_deadline_ns)]
        item = start_exec('formed-readonly-server', net_fd, user_fd, argv,
                          PLAN['input']['tool_images']['python']['sha256'], interactive=True,
                          witness_fds=tuple(witnesses))
        item['record']['formed_client_authority_sha256'] = sha(raw)
        return item
    except BaseException as error:
        primary = error
        raise
    finally:
        active_error = primary is not None
        for fd in reversed(witnesses):
            try:
                os.close(fd)
            except BaseException as error:
                if primary is None:
                    primary = error
                else:
                    HeldRunLease._secondary(primary, error)
        if not active_error and primary is not None:
            raise primary


def _client_authority(authority):
    if authority is None:
        own_role('client')
    else:
        need(CONTRACT.kind == 'publication' and type(authority) is PublicationClientAuthority,
             'PUBLICATION_CLIENT_TYPED_AUTHORITY')
        authority.check()


def peer_targets():
    value = parsed(read(DIRECTORY / 'topology-peers.json', MESSAGE_LIMIT), MESSAGE_LIMIT)
    need(type(value) is dict and set(value) == set(ROLES), 'TOPOLOGY_PEER_CENSUS')
    coordinator = value['client']
    if CONTRACT.kind in ('concurrent', 'publication', 'formed-withholding'):
        bridge = parsed(read(DIRECTORY / 'namespace-bridge.json', MESSAGE_LIMIT), MESSAGE_LIMIT)
        need(set(bridge) == {'role', 'namespace', 'owner'} and bridge['role'] == 'bridge', 'BRIDGE_OWNER_RECORD')
        coordinator = bridge['owner']
        owner = process(coordinator['pid'])
        need(owner['start_ticks'] == coordinator['start_ticks'] and owner['state'] not in ('Z', 'X')
             and namespaces(owner['pid']) == bridge['namespace'] == namespaces(), 'BRIDGE_OWNER_CHANGED')
    for role, entry in value.items():
        need(set(entry) == {'pid', 'start_ticks', 'namespace'}, 'TOPOLOGY_PEER_FIELDS')
        actual = process(entry['pid'])
        need(actual['start_ticks'] == entry['start_ticks'] and actual['state'] not in ('Z', 'X')
             and namespaces(entry['pid']) == entry['namespace']
             and entry['namespace']['user'] == namespaces()['user'], 'TOPOLOGY_PEER_CHANGED')
        need((CONTRACT.kind == 'smoke' and role == 'client')
             or actual['parent_pid'] == coordinator['pid'], 'TOPOLOGY_PEER_OWNERSHIP')
    need(len({entry['namespace']['net'] for entry in value.values()}) == 5, 'TOPOLOGY_NAMESPACE_DUPLICATE')
    return value


def validate_tool(role, arguments, targets=None):
    need(role in (*ROLES, 'bridge') and type(arguments) is list and arguments, 'FIXED_TOOL')
    if arguments[0] == 'ethtool':
        names = [f'b{i}' for i in range(5)] if role == 'bridge' else ['eth0']
        need(len(arguments) == 3 and arguments[1] == '-k' and arguments[2] in names, 'FIXED_OFFLOAD_QUERY')
        return
    need(arguments[0] == 'ip', 'FIXED_TOOL')
    args = tuple(arguments[1:])
    allowed = {('-j', '-d', '-s', 'link', 'show'), ('-j', 'address', 'show'),
               ('-j', '-4', 'route', 'show'), ('-j', '-6', 'route', 'show'), ('link', 'set', 'lo', 'up')}
    if role == 'bridge':
        allowed.update({('link', 'add', 'br0', 'type', 'bridge', 'stp_state', '0', 'mcast_snooping', '0'),
                        ('link', 'set', 'br0', 'addrgenmode', 'none'), ('link', 'set', 'br0', 'up')})
        for index in range(5):
            allowed.update({('link', 'add', f'b{index}', 'type', 'veth', 'peer', 'name', f'p{index}'),
                            ('link', 'set', f'b{index}', 'addrgenmode', 'none'),
                            ('link', 'set', f'b{index}', 'master', 'br0'), ('link', 'set', f'b{index}', 'up')})
        if len(args) == 5 and args[:2] == ('link', 'set') and args[2] in {f'p{i}' for i in range(5)} and args[3] == 'netns':
            need(targets is not None and set(targets) == set(ROLES), 'FIXED_MOVE_TARGETS')
            target = targets[ROLES[int(args[2][1:])]]
            need(args[4] == str(target['pid']), 'FIXED_MOVE_OWNED_TARGET')
            return
    else:
        index = ROLES.index(role)
        allowed.update({('link', 'set', f'p{index}', 'name', 'eth0'),
                        ('link', 'set', 'eth0', 'addrgenmode', 'none'), ('link', 'set', 'eth0', 'up'),
                        ('link', 'set', 'eth0', 'address', f'02:ce:00:00:04:{index + 1:02x}', 'mtu', '1500'),
                        ('link', 'set', 'eth0', 'alias', 'cec-ironwood-' + role),
                        ('address', 'add', f'172.28.99.{index + 2}/24', 'dev', 'eth0')})
    need(args in allowed, 'FIXED_TOOL_ARGUMENTS')


def tool(role, *arguments):
    own_role(role)
    validate_tool(role, list(arguments), peer_targets() if role == 'bridge' else None)
    # The fixed helper validates again in its own inherited namespace and then
    # executes a held exact ELF. It keeps capabilities only for these commands.
    raw, _ = command('topology-tool', inner_args('--tool', role, *arguments),
                     PLAN['input']['tool_images']['python']['sha256'], 3, MESSAGE_LIMIT, False)
    return raw


def configure(role):
    own_role(role)
    ip = lambda *args: tool(role, 'ip', *args)
    ip('link', 'set', 'lo', 'up')
    if role == 'bridge':
        targets = peer_targets()
        ip('link', 'add', 'br0', 'type', 'bridge', 'stp_state', '0', 'mcast_snooping', '0')
        ip('link', 'set', 'br0', 'addrgenmode', 'none')
        ip('link', 'set', 'br0', 'up')
        for index, target_role in enumerate(ROLES):
            ip('link', 'add', f'b{index}', 'type', 'veth', 'peer', 'name', f'p{index}')
            ip('link', 'set', f'b{index}', 'addrgenmode', 'none')
            ip('link', 'set', f'b{index}', 'master', 'br0')
            ip('link', 'set', f'p{index}', 'netns', str(targets[target_role]['pid']))
            ip('link', 'set', f'b{index}', 'up')
    else:
        index = ROLES.index(role)
        ip('link', 'set', f'p{index}', 'name', 'eth0')
        ip('link', 'set', 'eth0', 'addrgenmode', 'none')
        ip('link', 'set', 'eth0', 'address', f'02:ce:00:00:04:{index + 1:02x}', 'mtu', '1500')
        ip('link', 'set', 'eth0', 'alias', 'cec-ironwood-' + role)
        ip('address', 'add', f'172.28.99.{index + 2}/24', 'dev', 'eth0')
        ip('link', 'set', 'eth0', 'up')


def snapshot(role, *, deadline_ns=None):
    if deadline_ns is not None:
        with deadline_scope(deadline_ns):
            return snapshot(role)
    begin = now_ns()
    context = own_role(role)['namespace']
    links = mod('topology').link_projection(parsed(tool(role, 'ip', '-j', '-d', '-s', 'link', 'show'), MESSAGE_LIMIT))
    if role == 'bridge':
        need(set(links) == {'lo', 'br0', *(f'b{i}' for i in range(5))}
             and links['br0']['identity']['kind'] == 'bridge', 'BRIDGE_LINK_CENSUS')
        need(all(links[f'b{i}']['identity']['kind'] == 'veth' and links[f'b{i}']['identity']['master'] == 'br0'
                 for i in range(5)), 'BRIDGE_PORT_CENSUS')
        addresses = parsed(tool(role, 'ip', '-j', 'address', 'show'), MESSAGE_LIMIT)
        need({r['ifname'] for r in addresses} == set(links)
             and all(not row['addr_info'] if row['ifname'] != 'lo'
                     else {v['local'] for v in row['addr_info']} <= {'127.0.0.1', '::1'} for row in addresses),
             'ADDRESS_FREE_BRIDGE')
        need(parsed(tool(role, 'ip', '-j', '-4', 'route', 'show'), MESSAGE_LIMIT) == []
             and parsed(tool(role, 'ip', '-j', '-6', 'route', 'show'), MESSAGE_LIMIT) == [], 'BRIDGE_NO_UPLINK')
    else:
        address = next(r['address'] for r in PLAN['routes']['participants'] if r['role'] == role)
        mod('forwarder').inspect_topology({'namespace': context,
            'links': {key: row['identity'] for key, row in links.items()}}, address,
            time.monotonic() + remaining(2))
    value = {'namespace': context, 'clock': clock(), 'start_ns': begin, 'end_ns': now_ns(), 'links': links}
    mod('routing').checked_snapshot(value, role, list(ROLES))
    return value


def offloads(role):
    names = [f'b{i}' for i in range(5)] if role == 'bridge' else ['eth0']
    result = {}
    for name in names:
        text = tool(role, 'ethtool', '-k', name).decode('ascii')
        header = f'Features for {name}:\n'
        need(text.startswith(header), 'OFFLOAD_INTERFACE_HEADER')
        # The pinned parser has one literal eth0 header. Authenticate the exact
        # requested interface first; preserve its feature body byte-for-byte.
        result[name] = mod('topology').parse_offloads('Features for eth0:\n' + text[len(header):])
    return result


def call(item, operation, seconds=10, *, deadline_ns=None):
    if deadline_ns is not None:
        need(operation in ('snapshot', 'offloads'), 'BOUNDED_HOLDER_OPERATION')
        with deadline_scope(deadline_ns):
            owned_identity(item, True)
            item['line'].send({'op': operation, 'deadline_ns': CALL_DEADLINE_NS})
            result = item['line'].receive(remaining(seconds))
            owned_identity(item, True)
            return result
    owned_identity(item, True)
    item['line'].send({'op': operation})
    return item['line'].receive(seconds)


def holder(role, *, client_server=None):
    global CLEANING
    allowed = (*VALIDATORS, 'bridge') if CONTRACT.kind == 'smoke' else ROLES
    need(role in allowed, 'HOLDER_ROLE')
    need((client_server is None) if role != 'client' or CONTRACT.kind in ('publication', 'formed-withholding')
         else callable(client_server), 'HOLDER_CLIENT_SERVER')
    libc = ctypes.CDLL(None, use_errno=True)
    need(libc.unshare(mod('exec').CLONE_NEWNET) == 0, 'HOLDER_UNSHARE')
    context = isolated()
    need(socket.if_nameindex() == [(1, 'lo')], 'FRESH_HOLDER_NAMESPACE')
    channel = Line(0, 1)
    channel.send({'status': 'READY', 'process': process(os.getpid()), 'namespace': context})
    configured = False
    client_handler = None
    result = {'schema': 'cec-native-namespace-holder-v1', 'role': role, 'status': 'FAIL'}
    try:
        for _ in range(32780 if CONTRACT.kind == 'concurrent' else 12):
            request = channel.receive(remaining(WORK_SECONDS))
            if request.get('op') == 'client_request':
                need(CONTRACT.kind == 'concurrent' and role == 'client' and configured,
                     'HOLDER_CLIENT_OPERATION')
                if client_handler is None:
                    client_handler = client_server()
                channel.send(client_handler.handle(request))
                continue
            need(set(request) in ({'op'}, {'op', 'deadline_ns'}), 'HOLDER_CONTROL_FIELDS')
            operation = request['op']
            if 'deadline_ns' in request:
                need(operation in ('snapshot', 'offloads') and configured, 'BOUNDED_HOLDER_OPERATION')
                with deadline_scope(request['deadline_ns']):
                    if operation == 'snapshot':
                        channel.send({'status': 'SNAPSHOT', 'snapshot': snapshot(role)})
                    else:
                        channel.send({'status': 'OFFLOADS', 'offloads': offloads(role)})
                continue
            if operation == 'configure':
                need(not configured, 'HOLDER_CONFIGURE_ONCE')
                configure(role)
                configured = True
                channel.send({'status': 'CONFIGURED'})
            elif operation == 'snapshot':
                need(configured, 'HOLDER_NOT_CONFIGURED')
                channel.send({'status': 'SNAPSHOT', 'snapshot': snapshot(role)})
            elif operation == 'offloads':
                need(configured, 'HOLDER_NOT_CONFIGURED')
                channel.send({'status': 'OFFLOADS', 'offloads': offloads(role)})
            elif operation == 'stop':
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
        CLEANING = True
        result['cleanup'] = close_all()
        if not all(row.get('reaped') and row.get('identity_absent') for row in result['cleanup']):
            result['status'] = 'FAIL'
        if any(row.get('cleanup_error') for row in result['cleanup']):
            result['status'] = 'FAIL'
            result['cleanup_failure_codes'] = ['OWNED_CHILD_CLEANUP_FAILED']
        save('holder-' + role + '-result.json', result)
        if 'cause' not in result:
            need(result['status'] == 'PASS', 'HOLDER_CLOSEOUT')


def tool_main(role, arguments):
    own_role(role)
    validate_tool(role, arguments, peer_targets() if role == 'bridge' else None)
    image = PLAN['input']['tool_images'][arguments[0]]
    fd, _ = mod('exec').verified_executable(Path(image['path']), image['sha256'], time.monotonic() + remaining(2))
    os.execve(fd, [image['path'], *arguments[1:]], os.environ)


def probe_main(role, net_fd, user_fd, authority_sha256):
    """No forwarder in this path: probe own loopback in the target validator netns."""
    try:
        dropped_probe_role(role, net_fd, user_fd, authority_sha256)
    finally:
        try:
            os.close(net_fd)
        finally:
            os.close(user_fd)
    need(role in VALIDATORS, 'PROBE_VALIDATOR')
    row = next(r for r in PLAN['routes']['roster'] if r['operator_id'] == role)
    port = mod('routing').loopback_port(row['abci'])
    channel = Line(0, 1)
    channel.send({'status': 'PROBE_READY', 'role': role, 'namespace': namespaces()})
    # Keep this child alive through NamespaceLaunch's actual exec observation.
    need(channel.receive(10) == {'op': 'go'}, 'PROBE_GO')
    until = time.monotonic() + remaining(PROBE_SECONDS)
    attempts = 0
    while time.monotonic() < until:
        attempts += 1
        need(attempts <= 750, 'PROBE_ATTEMPT_BOUND')
        try:
            with socket.create_connection(('127.0.0.1', port), timeout=min(0.2, max(0.001, until - time.monotonic()))):
                need(time.monotonic() < until, 'ABCI_PROBE_DEADLINE')
                channel.send({'status': 'ABCI_LISTENING', 'role': role, 'endpoint': row['abci'],
                              'namespace': namespaces(), 'attempts': attempts})
                need(channel.receive(10) == {'op': 'stop'}, 'PROBE_STOP')
                return
        except OSError:
            remaining()
            time.sleep(min(0.1, max(0, until - time.monotonic())))
    raise Failure('ABCI_PROBE_DEADLINE')


def response_header(raw, maximum):
    need(len(raw) <= 8192, 'HTTP_HEADER_BOUND')
    lines = raw.split(b'\r\n')
    need(1 <= len(lines) <= 65 and lines[0] in (b'HTTP/1.1 200 OK', b'HTTP/1.0 200 OK'), 'HTTP_STATUS')
    headers = {}
    for line in lines[1:]:
        name, separator, value = line.partition(b':')
        need(separator and re.fullmatch(b'[a-zA-Z0-9-]{1,80}', name), 'HTTP_HEADER_ENCODING')
        key = name.lower()
        need(key not in headers and len(value) <= 4096, 'HTTP_HEADER_DUPLICATE')
        headers[key] = value.strip()
    length = headers.get(b'content-length')
    need(type(length) is bytes and re.fullmatch(b'(0|[1-9][0-9]{0,8})', length)
         and 0 < int(length) <= maximum and b'transfer-encoding' not in headers, 'HTTP_LENGTH')
    return int(length)


def public_request_operation(operation, checkpoint_limit):
    need(type(operation) is dict and integer(checkpoint_limit, 1, 4096), 'API_FIXED_OPERATION')
    health = set(operation) == {'operation'} and operation['operation'] == 'get_health'
    checkpoint = set(operation) == {'operation', 'height'} and operation['operation'] == 'get_checkpoint'\
        and integer(operation['height'], 1, checkpoint_limit)
    need(health or checkpoint, 'API_FIXED_OPERATION')


def request(address, operation, until, *, publication_authority=None):
    """Fixed public API requests with a whole-exchange nonblocking deadline."""
    _client_authority(publication_authority)
    need(address in [row['api'] for row in PLAN['routes']['roster']], 'API_FIXED_DESTINATION')
    public_request_operation(operation, CONTRACT.checkpoint_limit)
    maximum = 65536 if operation['operation'] == 'get_health' else MAX_JSON
    return _request_http(address, operation, until, maximum, False)


def formed_request_operation(operation, checkpoint_limit):
    need(type(operation) is dict, 'FORMED_READONLY_OPERATION')
    if operation.get('operation') in ('get_health', 'get_checkpoint'):
        public_request_operation(operation, checkpoint_limit)
        return
    need(operation.get('operation') in ('get_payment_status', 'get_artifact')
         and hexdigest(operation.get('tx_id_hex')), 'FORMED_READONLY_OPERATION')
    keys = {'operation', 'tx_id_hex'}
    if operation['operation'] == 'get_artifact':
        keys.add('kind')
        need(operation.get('kind') in ('payment', 'reservation_certificate', 'publish_vote', 'receipt'),
             'FORMED_READONLY_ARTIFACT')
    need(set(operation) == keys, 'FORMED_READONLY_FIELDS')


def formed_request(address, operation, until, *, authority):
    """Exact raw JSON body, including typed unavailable replies; no inference of absence."""
    formed_client_authority(authority)
    need(address in [row['api'] for row in PLAN['routes']['roster']], 'API_FIXED_DESTINATION')
    formed_request_operation(operation, CONTRACT.checkpoint_limit)
    need(type(until) in (int, float) and math.isfinite(until), 'API_DEADLINE')
    checkpoint = operation['operation'] == 'get_checkpoint'
    until = min(until, time.monotonic() + (30 if checkpoint else 1))
    raw = _request_http(address, operation, until, MAX_JSON if checkpoint else 65536, True)
    formed_client_authority(authority)
    need(time.monotonic() < until, 'API_DEADLINE')
    return raw


def _request_http(address, operation, until, maximum, raw_envelope):
    need(type(until) in (int, float) and math.isfinite(until) and time.monotonic() < until, 'API_DEADLINE')
    port = mod('routing').loopback_port(address)
    body = encoded(operation, 256)
    outgoing = (f'POST /v0 HTTP/1.1\r\nHost: {address}\r\nContent-Type: application/json\r\n'
                f'Content-Length: {len(body)}\r\nConnection: close\r\n\r\n').encode() + body
    incoming, length, offset = bytearray(), None, None
    stream = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    stream.setblocking(False)
    try:
        connected = stream.connect_ex(('127.0.0.1', port))
        need(connected != errno.ECONNREFUSED, 'API_CONNECTION_REFUSED')
        need(connected in (0, errno.EINPROGRESS, errno.EALREADY, errno.EWOULDBLOCK), 'API_CONNECT')
        pending = connected != 0
        while True:
            need(time.monotonic() < until, 'API_DEADLINE')
            remaining()
            check_logs()
            readers = [] if pending or outgoing else [stream]
            writers = [stream] if pending or outgoing else []
            ready_r, ready_w, _ = select.select(readers, writers, [], min(0.05, max(0, until - time.monotonic())))
            need(time.monotonic() < until, 'API_DEADLINE')
            if stream in ready_w:
                if pending:
                    error_number = stream.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
                    need(error_number != errno.ECONNREFUSED, 'API_CONNECTION_REFUSED')
                    need(error_number == 0, 'API_CONNECT')
                    pending = False
                try:
                    sent = stream.send(outgoing)
                except BlockingIOError:
                    sent = 0
                outgoing = outgoing[sent:]
            if stream in ready_r:
                try:
                    block = stream.recv(min(65536, maximum + 8193 - len(incoming)))
                except BlockingIOError:
                    continue
                need(block or not incoming, 'HTTP_TRUNCATED_RESPONSE')
                need(block, 'API_PREMATURE_EOF')
                incoming.extend(block)
                need(len(incoming) <= maximum + 8192, 'API_RESPONSE_BOUND')
                if offset is None:
                    index = incoming.find(b'\r\n\r\n')
                    need(index >= 0 or len(incoming) <= 8192, 'HTTP_HEADER_BOUND')
                    if index >= 0:
                        length = response_header(bytes(incoming[:index]), maximum)
                        offset = index + 4
                if offset is not None and len(incoming) >= offset + length:
                    need(len(incoming) == offset + length, 'HTTP_TRAILING_BYTES')
                    if operation['operation'] == 'get_checkpoint':
                        helper = mod('lab').checkpoints
                        headers = [line.split(':',1) for line in bytes(incoming[:offset-4]).decode('ascii').split('\r\n')[1:]]
                        try:
                            decoded = helper.decode(bytes(incoming[offset:]),operation,headers)
                        except ValueError:
                            raise Failure('API_CHECKPOINT_MALFORMED') from None
                        need(time.monotonic() < until,'API_DEADLINE')
                        if raw_envelope:
                            need(decoded.code is None or decoded.code in ('BUSY','UNAVAILABLE','NOT_READY'),'API_REJECTED')
                            return bytes(incoming[offset:])
                        if decoded.code in ('BUSY','UNAVAILABLE','NOT_READY'):
                            raise Failure('API_'+decoded.code)
                        need(decoded.code is None,'API_REJECTED')
                        return decoded.page.checkpoints[0]
                    result = parsed(bytes(incoming[offset:]), maximum)
                    need(time.monotonic() < until, 'API_DEADLINE')
                    need(type(result) is dict and set(result) == {'ok', 'code', 'data'}, 'API_ENVELOPE')
                    if raw_envelope:
                        need((result['ok'] is True and result['code'] is None and type(result['data']) is dict)
                             or (result['ok'] is False and result['data'] is None
                                 and (result['code'] in ('BUSY', 'UNAVAILABLE', 'NOT_READY')
                                      or (operation['operation'] == 'get_artifact' and result['code'] == 'NOT_FOUND'))),
                             'API_REJECTED')
                        return bytes(incoming[offset:])
                    if result['ok'] is False and result['data'] is None and result['code'] in ('BUSY', 'UNAVAILABLE', 'NOT_READY'):
                        raise Failure('API_' + result['code'])
                    need(result['ok'] is True and result['code'] is None
                         and type(result['data']) is dict, 'API_REJECTED')
                    need(time.monotonic() < until, 'API_DEADLINE')
                    return result['data']
    finally:
        stream.close()


def info_varint(raw, offset):
    """Unsigned protobuf varint, bounded to u64 and the minimal spelling."""
    value = 0
    for index in range(10):
        need(offset + index < len(raw), 'INFO_VARINT_EOF')
        byte = raw[offset + index]
        need(index < 9 or byte <= 1, 'INFO_VARINT_OVERFLOW')
        value |= (byte & 127) << (7 * index)
        if byte < 128:
            need(index == 0 or byte != 0, 'INFO_VARINT_NONMINIMAL')
            return value, offset + index + 1
    raise Failure('INFO_VARINT_OVERFLOW')


def info_fields(raw, schema):
    need(type(raw) is bytes and len(raw) <= MESSAGE_LIMIT, 'INFO_MESSAGE_BOUND')
    fields, offset = {}, 0
    while offset < len(raw):
        key, offset = info_varint(raw, offset)
        number, wire = key >> 3, key & 7
        need(number in schema, 'INFO_UNSUPPORTED_FIELD')
        need(number not in fields, 'INFO_DUPLICATE_FIELD')
        need(wire == schema[number], 'INFO_FIELD_TYPE')
        value, offset = info_varint(raw, offset)
        if wire == 2:
            need(value <= MESSAGE_LIMIT and value <= len(raw) - offset, 'INFO_FIELD_BOUND')
            value, offset = raw[offset:offset + value], offset + value
        fields[number] = value
    return fields


def info_response(raw):
    """One exact v0_38 Response.Info; no raw strings enter the observation."""
    need(type(raw) is bytes and 0 < len(raw) <= MESSAGE_LIMIT + 10, 'INFO_FRAME_BOUND')
    length, offset = info_varint(raw, 0)
    need(0 < length <= MESSAGE_LIMIT, 'INFO_FRAME_BOUND')
    need(len(raw) == offset + length, 'INFO_FRAME_LENGTH')
    outer = info_fields(raw[offset:], {4: 2})
    need(set(outer) == {4}, 'INFO_RESPONSE_VARIANT')
    value = info_fields(outer[4], {1: 2, 2: 2, 3: 0, 4: 0, 5: 2})
    # These bytes are the qualified CecApplication producer, not peer-selected metadata.
    need(value.get(1) == b'cec-v0-reference' and value.get(2) == b'0.1.0'
         and value.get(3, 0) == 0, 'INFO_APPLICATION_IDENTITY')
    height, state_hash = value.get(4, 0), value.get(5)
    need(integer(height, 0, 2**63 - 1) and type(state_hash) is bytes and len(state_hash) == 32,
         'INFO_COMMITTED_IDENTITY')
    return {'height': height, 'state_hash_hex': state_hash.hex()}


def request_info(address, until, *, publication_authority=None):
    """Fixed ABCI Info only; one nonblocking exchange, <=2s including parsing."""
    _client_authority(publication_authority)
    return _request_info(address, until)


def formed_request_info(address, until, *, authority):
    formed_client_authority(authority)
    need(type(until) in (int, float) and math.isfinite(until), 'INFO_REQUEST_DEADLINE')
    until = min(until, time.monotonic() + 2)
    value = _request_info(address, until)
    formed_client_authority(authority)
    need(time.monotonic() < until, 'INFO_REQUEST_DEADLINE')
    return value


def _request_info(address, until):
    until = min(until, time.monotonic() + 2)
    incoming, outgoing, total = bytearray(), INFO_REQUEST, None

    def guard():
        remaining()
        check_logs()
        need(time.monotonic() < until,
             'INFO_PARTIAL_RESPONSE_DEADLINE' if incoming else 'INFO_REQUEST_DEADLINE')

    need(address in [row['abci'] for row in PLAN['routes']['roster']], 'INFO_FIXED_DESTINATION')
    port = mod('routing').loopback_port(address)
    guard()
    stream = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        stream.setblocking(False)
        guard()
        connected = stream.connect_ex(('127.0.0.1', port))
        guard()
        need(connected != errno.ECONNREFUSED, 'INFO_CONNECTION_REFUSED')
        need(connected in (0, errno.EINPROGRESS, errno.EALREADY, errno.EWOULDBLOCK), 'INFO_CONNECT')
        pending = connected != 0
        while True:
            guard()
            readers = [] if pending or outgoing else [stream]
            writers = [stream] if pending or outgoing else []
            ready_r, ready_w, _ = select.select(readers, writers, [], min(0.05, max(0, until - time.monotonic())))
            guard()
            if stream in ready_w:
                if pending:
                    error_number = stream.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
                    need(error_number != errno.ECONNREFUSED, 'INFO_CONNECTION_REFUSED')
                    need(error_number == 0, 'INFO_CONNECT')
                    pending = False
                guard()
                try:
                    sent = stream.send(outgoing)
                except BlockingIOError:
                    continue
                need(0 < sent <= len(outgoing), 'INFO_SEND_FAILED')
                outgoing = outgoing[sent:]
                guard()
            if stream in ready_r:
                guard()
                try:
                    block = stream.recv(MESSAGE_LIMIT + 11 - len(incoming))
                except BlockingIOError:
                    continue
                need(block, 'INFO_FRAME_EOF' if incoming else 'INFO_PREMATURE_EOF')
                incoming.extend(block)
                guard()
                need(len(incoming) <= MESSAGE_LIMIT + 10, 'INFO_FRAME_BOUND')
                if total is None:
                    prefix = next((index + 1 for index, byte in enumerate(incoming[:10]) if byte < 128), None)
                    need(prefix is not None or len(incoming) < 10, 'INFO_VARINT_OVERFLOW')
                    if prefix is not None:
                        length, offset = info_varint(incoming, 0)
                        need(0 < length <= MESSAGE_LIMIT, 'INFO_FRAME_BOUND')
                        total = offset + length
                if total is not None:
                    need(len(incoming) <= total, 'INFO_TRAILING_BYTES')
                    if len(incoming) == total:
                        value = info_response(bytes(incoming))
                        guard()
                        return value
    except OSError:
        if incoming:
            raise Failure('INFO_FRAME_EOF') from None
        raise
    finally:
        stream.close()


def transient_info(error):
    if type(error) is Failure and str(error) in {
            'INFO_CONNECTION_REFUSED', 'INFO_PREMATURE_EOF', 'INFO_REQUEST_DEADLINE'}:
        return str(error)
    if isinstance(error, OSError):
        return {errno.ECONNREFUSED: 'INFO_CONNECTION_REFUSED', errno.ECONNRESET: 'INFO_CONNECTION_RESET',
                errno.ECONNABORTED: 'INFO_CONNECTION_ABORTED', errno.ETIMEDOUT: 'INFO_TRANSPORT_TIMEOUT'}.get(error.errno)
    return None


def health_context(value, manifest, profile):
    need(value.get('config_hash_hex') == manifest['config_hash_hex']
         and value.get('profile_id_hex') == manifest['profile_id_hex'], 'HEALTH_CONTEXT')
    versions = value.get('version_hashes')
    need(type(versions) is dict and versions.get('node_binary_sha256') == manifest['binaries']['node']['sha256']
         and versions.get('cargo_lock_sha256') == profile['artifact_sha256']['Cargo.lock']
         and versions.get('crypto_profile_sha256') == profile['artifact_sha256']['crypto-profile.json']
         and versions.get('crypto_lock_sha256') == profile['artifact_sha256']['crypto-lock.json'], 'HEALTH_IMAGE_OR_PROFILE')
    need(type(value.get('ready')) is bool and type(value.get('signing_halted')) is bool
         and integer(value.get('height'), 0, 2**64 - 1), 'HEALTH_TYPES')
    return value['ready'] and not value['signing_halted'] and value['height'] >= 2


def pristine_h2_health(value, manifest, profile):
    good = health_context(value, manifest, profile)
    if good:
        need(integer(value.get('reserve_count'), 0, 2**64 - 1) and value['reserve_count'] == 0
             and integer(value.get('backlog'), 0, 2**64 - 1) and value['backlog'] == 0,
             'POST_ENGINE_PRISTINE_COUNTS')
    return good


def transient_api(error):
    """Finite transport/availability retry class; controller and schema gates stay fatal."""
    if type(error) is Failure and str(error) in {
            'API_CONNECTION_REFUSED', 'API_PREMATURE_EOF', 'API_DEADLINE',
            'API_BUSY', 'API_UNAVAILABLE', 'API_NOT_READY'}:
        return str(error)
    if isinstance(error, OSError):
        return {errno.ECONNREFUSED: 'API_CONNECTION_REFUSED', errno.ECONNRESET: 'API_CONNECTION_RESET',
                errno.ECONNABORTED: 'API_CONNECTION_ABORTED', errno.ETIMEDOUT: 'API_TRANSPORT_TIMEOUT'}.get(error.errno)
    return None


def persist_readiness(name, value, primary):
    need(name in ('loaded-h0-private.json', 'readiness-private.json'), 'READINESS_EVIDENCE_NAME')
    try:
        save(name, value)
    except BaseException:
        # Preserve a pre-existing body failure. Failure to persist its bounded
        # observations is also retained in the controller's fixed cleanup codes.
        code = 'READINESS_EVIDENCE_PERSIST_FAILED'
        if code not in READINESS_EVIDENCE_FAILURES:
            READINESS_EVIDENCE_FAILURES.append(code)
        if primary is None:
            raise Failure(code) from None


def fresh_node_heads(run, daemon_items, *, info_transport=None):
    """Observe loaded H0 via ABCI; Info marks the volatile handshake flag."""
    need(info_transport is None or callable(info_transport), 'INFO_TRANSPORT_REQUIRED')
    expected = immutable_json(run.path, run.manifest, 'generated-public.json')
    until = time.monotonic() + remaining(30)
    pending, observations, polls, primary, responses = list(run.manifest['validators']), {}, [], None, 0
    try:
        nodes = {item['native_record']['operator']: item for item in daemon_items}
        need(len(daemon_items) == len(nodes) == 4 and set(nodes) == set(VALIDATORS)
             and all(item['native_record']['kind'] == 'node' and item['record']['label'] == role + '-node'
                     for role, item in nodes.items()), 'H0_EXACT_NODE_CENSUS')
        for _ in range(120):
            remaining()
            for item in daemon_items:
                owned_identity(item, True)
                need(run.check_process(item['native_record']), 'NODE_EXITED_BEFORE_H0')
            for operator in pending[:]:
                name = operator['operator_id']
                try:
                    need(time.monotonic() < until, 'INITIAL_H0_DEADLINE')
                    before = owned_identity(nodes[name], True)
                    need(run.check_process(nodes[name]['native_record']), 'NODE_EXITED_BEFORE_H0')
                    deadline = min(until, time.monotonic() + 2)
                    value = (request_info(operator['abci_address'], deadline) if info_transport is None
                             else info_transport(operator['abci_address'], int(deadline * 10**9)))
                    after = owned_identity(nodes[name], True)
                    need(before['pid'] == after['pid'] and before['start_ticks'] == after['start_ticks']
                         and run.check_process(nodes[name]['native_record']), 'H0_NODE_IDENTITY_CHANGED')
                    need(time.monotonic() < until, 'INITIAL_H0_DEADLINE')
                    responses += 1
                    need(type(value) is dict and set(value) == {'height', 'state_hash_hex'}
                         and integer(value['height'], 0, 0)
                         and value['state_hash_hex'] == expected['genesis_state_hash_hex'],
                         'NODE_STORE_NOT_PRISTINE_GENESIS')
                except (OSError, Failure) as error:
                    code = transient_info(error)
                    polls.append({'operator': name, 'at_ns': now_ns(), 'failure': code or failure_code(error),
                                  'retryable': code is not None})
                    if code is None:
                        raise
                    need(time.monotonic() < until, 'INITIAL_H0_DEADLINE')
                    continue
                polls.append({'operator': name, 'at_ns': now_ns(), 'height': value['height'], 'pristine': True})
                need(len(polls) <= 480, 'H0_OBSERVATION_BOUND')
                observations[name] = value
                pending.remove(operator)
            if not pending:
                need(time.monotonic() < until, 'INITIAL_H0_DEADLINE')
                return
            need(time.monotonic() < until, 'INITIAL_H0_DEADLINE')
            time.sleep(min(0.1, max(0, until - time.monotonic())))
        raise Failure('INITIAL_H0_POLL_BOUND')
    except BaseException as error:
        primary = error
        raise
    finally:
        persist_readiness('loaded-h0-private.json', {'polls': polls, 'final': observations,
                          'failure': None if primary is None else failure_code(primary),
                          'observation': 'ABCI_INFO_V0_38', 'completed_info_responses': responses,
                          'info_effect': 'Info marks volatile handshake_observed; it is not an engine/guard readiness proof.',
                          'reservation_evidence': ('Publication was genuinely seeded before node startup; ABCI Info establishes only loaded genesis H0. The publication controller separately requires ready H2 reserve_count=1; no pristine reserve_count=0/backlog=0 assertion is claimed.'
                              if CONTRACT.kind in ('publication', 'formed-withholding') else 'Genuine initializer checks reserve_count=0; later same-node ready H2 health must report reserve_count=0 and backlog=0. No pre-engine collector metric is fabricated.')}, primary)


def checkpoint_parts(checkpoint, height):
    """Retain exact native files after the sole current frame was decoded."""
    need(checkpoint.height == height, 'CHECKPOINT_SEQUENCE')
    parts = []
    for raw,label,bound in ((checkpoint.block,'block',MAX_BLOCK_JSON),
                            (checkpoint.commit,'commit',MAX_COMMIT_JSON)):
        need(type(raw) is bytes and 0 < len(raw) <= bound,'CHECKPOINT_BYTES')
        parts.append((label,raw,bound))
    return parts


def replay_summary(summary, checkpoint, genesis):
    fields = {'status', 'height', 'state_hash_hex', 'root_hex', 'tree_size', 'spent_count',
              'issued_atomic', 'burned_atomic', 'native_tip_hex', 'verified_blocks', 'engine_genesis_sha256'}
    need(type(summary) is dict and set(summary) == fields and summary['status'] == 'VERIFIED_SIGNED_FULL_REPLAY'
         and type(summary['height']) is int and summary['height'] == 2
         and type(summary['verified_blocks']) is int and summary['verified_blocks'] == 2
         and summary['engine_genesis_sha256'] == genesis, 'SIGNED_H2_REPLAY_SCOPE')
    need(checkpoint.height == 2, 'H2_CHECKPOINT')
    need(summary['state_hash_hex'] == checkpoint.replay.state_hash.hex()
         and summary['root_hex'] == checkpoint.replay.root.hex()
         and summary['tree_size'] == checkpoint.replay.tree_size,'SIGNED_H2_NODE_DISAGREEMENT')
    need(summary['native_tip_hex'] == checkpoint.replay.engine_block_hash.hex(),'SIGNED_H2_NATIVE_ID')
    need(all(hexdigest(summary[key]) for key in ('state_hash_hex', 'root_hex', 'native_tip_hex'))
         and integer(summary['tree_size'], 0, 2**32), 'SIGNED_H2_ENCODING')
    return {key: summary[key] for key in ('status', 'height', 'verified_blocks', 'state_hash_hex',
                                         'root_hex', 'native_tip_hex', 'engine_genesis_sha256')}


class W08NodeRuntime:
    """Closed test-only node launch binding, held by the existing run lease.

    The coordinator must first authenticate the W08 image/build graph. This
    binding independently fixes the selected role, run, context bytes and argv;
    it cannot add arbitrary environment variables or launch commands.
    """
    SELECTOR = ('--ignored', '--exact', 'w08_gate::native_entry', '--nocapture', '--test-threads=1')
    FIELDS = {'schema', 'run_directory', 'run_id', 'manifest_sha256', 'node_config',
        'node_config_sha256', 'node_image_sha256', 'network_id_hex', 'config_hash_hex',
        'profile_id_hex', 'engine_genesis_sha256_hex', 'transport_peer_id', 'kind',
        'mode', 'operator_id', 'signer_index', 'gate_context_sha256'}

    def __init__(self, run, operator, held, path, pin, *, plan_version, kind):
        need(plan_version == 'cec-concurrent-load-plan-v4' and CONTRACT.kind == 'concurrent'
             and type(held) is HeldRunLease and kind in ('real_wallet', 'consensus_only'),
             'W08_TYPED_RUNTIME_CONTEXT')
        need(operator in run.manifest['validators'] and operator['operator_id'] in VALIDATORS,
             'W08_RUNTIME_ROLE')
        self.run, self.held, self.plan, self.contract = run, held, PLAN, CONTRACT
        self.role, self.kind = operator['operator_id'], kind
        self.path, self.pin = Path(path), pin
        self.config = run.path / operator['node_config']
        self.image_sha256 = PLAN['input']['binary_sha256']['node']
        self.argv = [run.binary('node'), *self.SELECTOR]
        self.check()

    def check(self):
        need(PLAN is self.plan and CONTRACT is self.contract, 'W08_RUNTIME_OWNER_CHANGED')
        self.held.assert_held(self.run)
        value, run = PLAN['input'], self.run
        need(self.role in VALIDATORS and self.kind in ('real_wallet', 'consensus_only')
             and self.argv == [run.binary('node'), *self.SELECTOR]
             and self.image_sha256 == value['binary_sha256']['node'], 'W08_FIXED_RUNTIME_ENTRY')
        need(run.path == Path(value['run']) and run.manifest_hash == value['manifest_sha256']
             and run.manifest['run_id'] == value['run_id'] and run.manifest['mode'] == value['mode']
             and self.image_sha256 == run.manifest['binaries']['node']['sha256'], 'W08_RUNTIME_RUN')
        need(self.path == run.path / 'w08-runtime' / self.role / 'context.json'
             and self.path.resolve(strict=True) == self.path and hexdigest(self.pin), 'W08_RUNTIME_PATH')
        for directory in (run.path / 'w08-runtime', self.path.parent):
            private_dir(directory)
            need(stat.S_IMODE(directory.stat().st_mode) == 0o700, 'W08_RUNTIME_DIRECTORY_MODE')
        raw = read(self.path, 16384)
        need(sha(raw) == self.pin, 'W08_RUNTIME_CONTEXT_CHANGED')
        context = parsed(raw, 16384)
        need(type(context) is dict and set(context) == self.FIELDS
             and context['schema'] == 'cec-w08-test-runtime-context-v1', 'W08_RUNTIME_FIELDS')
        index = int(self.role[1:])
        peers = [row for row in PLAN['routes']['roster'] if row['operator_id'] == self.role]
        need(len(peers) == 1, 'W08_RUNTIME_ROSTER')
        expected = {'run_directory': str(run.path), 'run_id': run.manifest['run_id'],
            'manifest_sha256': run.manifest_hash, 'node_config': str(self.config),
            'node_config_sha256': run.manifest['immutable_files_sha256'][str(self.config.relative_to(run.path))],
            'node_image_sha256': self.image_sha256, 'network_id_hex': run.manifest['network_id_hex'],
            'config_hash_hex': run.manifest['config_hash_hex'], 'profile_id_hex': run.manifest['profile_id_hex'],
            'engine_genesis_sha256_hex': run.manifest['engine_genesis_sha256'],
            'transport_peer_id': peers[0]['cec_peer_id'], 'kind': self.kind,
            'mode': run.manifest['mode'], 'operator_id': self.role, 'signer_index': index}
        need(all(type(context[k]) is type(v) and context[k] == v for k, v in expected.items()),
             'W08_RUNTIME_IDENTITY')
        need(sha(read(self.config, 1024**2)) == expected['node_config_sha256'], 'W08_NODE_CONFIG_CHANGED')
        if run.manifest['mode'] == 'cec' and self.role == 'v000':
            gate_path = run.path / 'w08-node-gate/v000/context.json'
            need(gate_path.resolve(strict=True) == gate_path and hexdigest(context['gate_context_sha256']),
                 'W08_GATE_CONTEXT_PATH')
            gate_raw = read(gate_path, 16384)
            need(sha(gate_raw) == context['gate_context_sha256']
                 and parsed(gate_raw, 16384) == {'schema': 'cec-w08-node-gate-context-v1', **expected},
                 'W08_GATE_CONTEXT_JOIN')
        else:
            need(context['gate_context_sha256'] is None, 'W08_NONGATED_ROLE')


def start_daemon(run, operator, kind, net_fd, user_fd, daemon_items, *, w08_runtime=None):
    persisted_owned(run, daemon_items)
    argv = run.launch_arguments(operator, kind)  # Includes genuine active-profile query, every time.
    if w08_runtime is not None:
        need(type(w08_runtime) is W08NodeRuntime and w08_runtime.run is run
             and w08_runtime.role == operator['operator_id'] and kind == 'node', 'W08_NODE_LAUNCH_BINDING')
        w08_runtime.check()
        need(argv == [run.binary('node'), '--config', str(w08_runtime.config)], 'W08_ORDINARY_NODE_COMMAND')
        argv = list(w08_runtime.argv)
    state = None
    if kind == 'engine':
        state = run.native_preflight(operator)
        need(state['height'] == state['round'] == state['step'] == 0, 'FRESH_NATIVE_H0_BEFORE_SIGNING')
        run.save_native_guard(operator, state, True, 'before_owned_engine_launch')
    workers = None if CONTRACT.kind == 'smoke' else run.manifest['resources'][
        'node_proof_threads' if kind == 'node' else 'engine_workers']
    item = start_exec(operator['operator_id'] + '-' + kind, net_fd, user_fd, argv,
                      PLAN['input']['binary_sha256']['node' if kind == 'node' else 'engine_guard'],
                      workers=workers, daemon_logs=True,
                      **({'w08_runtime': w08_runtime} if w08_runtime is not None else {}))
    record = {'operator': operator['operator_id'], 'kind': kind, 'pid': item['child'].pid,
              'start_ticks': str(item['record']['start_ticks']), 'boot_id': PLAN['clock']['boot_id'],
              'executable': argv[0], 'argv': argv,
              'log': str(Path(item['stdout'].name).relative_to(run.path)),
              'started_utc': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()), 'terminal': None}
    if state is not None:
        record['native_signing_state_before'] = state
    item['native_record'] = record
    daemon_items.append(item)
    need(run.check_process(record), 'ACTUAL_NATIVE_EXEC_NOT_LIVE')
    run.save_processes([row['native_record'] for row in daemon_items])
    return item


def daemons_live(run, daemon_items):
    persisted_owned(run, daemon_items)
    need(len(daemon_items) == 8, 'EXACT_EIGHT_DAEMONS')
    for item in daemon_items:
        owned_identity(item, True)
        need(run.check_process(item['native_record']), 'NATIVE_PROCESS_CHANGED_OR_EXITED')


def signed_h2(run, daemon_items, *, api_request=None):
    need(api_request is None or callable(api_request), 'H2_TRANSPORT_REQUIRED')
    query = request if api_request is None else api_request
    until = time.monotonic() + remaining(HEALTH_SECONDS)
    polls, ready, primary = [], {}, None
    try:
        for _ in range(600):
            remaining()
            daemons_live(run, daemon_items)
            for operator in run.manifest['validators']:
                name = operator['operator_id']
                try:
                    value = query(operator['api_address'], {'operation': 'get_health'}, min(until, time.monotonic() + 2))
                    good = pristine_h2_health(value, run.manifest, PLAN['input']['profile_identity'])
                except (OSError, Failure) as error:
                    code = transient_api(error)
                    polls.append({'operator': name, 'at_ns': now_ns(), 'failure': code or failure_code(error),
                                  'retryable': code is not None})
                    if code is None:
                        raise
                    ready.pop(name, None)
                else:
                    polls.append({'operator': name, 'at_ns': now_ns(), 'ready': good, 'height': value['height']})
                    if good:
                        ready[name] = value
                    else:
                        ready.pop(name, None)
                need(len(polls) <= 2400, 'READINESS_POLL_BOUND')
            if set(ready) == set(VALIDATORS):
                break
            need(time.monotonic() < until, 'HEALTH_H2_DEADLINE')
            time.sleep(min(0.2, max(0, until - time.monotonic())))
        need(set(ready) == set(VALIDATORS) and time.monotonic() < until, 'HEALTH_H2_DEADLINE')
    except BaseException as error:
        primary = error
        raise
    finally:
        persist_readiness('readiness-private.json', {'polls': polls, 'final': ready,
                          'failure': None if primary is None else failure_code(primary)}, primary)
    summaries, projections = [], []
    for operator in run.manifest['validators']:
        daemons_live(run, daemon_items)
        directory = DIRECTORY / ('h2-' + operator['operator_id'])
        directory.mkdir(mode=0o700)
        byte_count, checkpoint = 0, None
        for height in (1, 2):
            checkpoint = query(operator['api_address'], {'operation': 'get_checkpoint', 'height': height},
                                 time.monotonic() + remaining(5))
            for label, raw, bound in checkpoint_parts(checkpoint, height):
                byte_count += len(raw)
                need(byte_count <= min(MAX_HISTORY, 2 * MAX_CHECKPOINT_RESPONSE), 'H2_CAPTURE_BOUND')
                new_file(directory / f'{label}-{height}.json', raw, maximum=bound)
        raw, _ = command('signed-h2-' + operator['operator_id'],
                         [run.binary('generator'), '__replay', str(run.path), str(directory), '2'],
                         PLAN['input']['binary_sha256']['generator'], REPLAY_SECONDS, 65536)
        summary = parsed(raw, 65536)
        projections.append(replay_summary(summary, checkpoint, run.manifest['engine_genesis_sha256']))
        summaries.append(summary)
        new_file(directory / 'full-private-replay.json', raw)
        new_file(directory / 'checkpoint-metadata-private.json', encoded({
            'height':checkpoint.height,'state_hash_hex':checkpoint.replay.state_hash.hex(),
            'root_hex':checkpoint.replay.root.hex(),'tree_size':checkpoint.replay.tree_size,
            'engine_block_hash_hex':checkpoint.replay.engine_block_hash.hex()}))
        daemons_live(run, daemon_items)
    need(len(summaries) == 4 and all(value == summaries[0] for value in summaries), 'FOUR_SIGNED_H2_DISAGREEMENT')
    return projections


def begin_cleanup():
    global CLEANING, CLEANUP_UNTIL_NS
    CLEANING = True
    if CLEANUP_UNTIL_NS is None:
        CLEANUP_UNTIL_NS = min(PLAN['stop_deadline_ns'], now_ns() + STOP_SECONDS * 10**9)


def daemon_stop(run, daemon_items, strict):
    """Keep all relays up while exact engines, then nodes, terminate."""
    persisted_owned(run, daemon_items)  # Never adopts or signals a disk-record PID.
    errors = []
    known = {f'{role}-{kind}' for role in VALIDATORS for kind in ('node', 'engine')}
    # Include a child whose exec handshake/first process-row save failed. Its
    # retained handle is cleanup authority; it does not gain a successful row.
    items = [item for item in OWNED if item['record']['label'] in known]
    for kind in ('engine', 'node'):
        group = [item for item in items if item['record']['label'].endswith('-' + kind)]
        until = time.monotonic() + remaining(12, True)
        for item in group:
            try:
                if strict:
                    need(not item['record']['reaped'] and not exit_observed(item), 'NATIVE_EARLY_EXIT')
                send_signal(item, signal.SIGTERM)
            except BaseException as error:
                errors.append(failure_code(error))
        for item in group:
            try:
                code = reap(item, until)
                need(code == 0, 'NATIVE_ORDINARY_EXIT_NOT_ZERO')
            except BaseException as error:
                errors.append(failure_code(error))
                try:
                    send_signal(item, signal.SIGKILL)
                    reap(item, time.monotonic() + remaining(1, True))
                except BaseException:
                    errors.append('NATIVE_OWNED_REAP_INCOMPLETE')
        for item in group:
            record = item.get('native_record')
            if record is not None and item['record']['reaped']:
                record['terminal'] = 'EXIT_OBSERVED'
                record['exit_code'] = item['record']['exit_code']
        if all(item['record']['reaped'] for item in group):
            run.save_processes([item['native_record'] for item in daemon_items])
    for item in daemon_items:
        if item['native_record']['kind'] == 'engine' and item['record']['reaped']:
            try:
                run.guard_stopped(item['native_record'])
            except BaseException as error:
                errors.append(failure_code(error))
    run.save_processes([item['native_record'] for item in daemon_items])
    need(all(item['record']['reaped'] for item in items), 'NATIVE_TEARDOWN_INCOMPLETE')
    need(not errors, 'NATIVE_ORDINARY_SHUTDOWN_FAILED')


class W07DaemonCleanup:
    """Opt-in, single-use cleanup for initial n4 plus one v003 restart.

    Caller contract: construct under the continuous run lease with the original
    eight live handles, before Outage.arm. After Outage's durable STOP_INTENT,
    call begin_scheduled_stop(intent), then replace its two SIGTERM dispatches
    with signal_scheduled_stop(exact_item). Only successful dispatches with
    durable receipts can explain an early terminal. After measured evidence closes,
    Outage.restart calls authorize_restart before launching either replacement;
    the coordinator must not call authorize_restart separately. Authorization
    freezes the original terminal observations. Call stop under begin_cleanup
    even if arm/restart/history publication failed; do not retry the adapter.

    The only additional owned native handles admitted are the exact v003-node,
    then v003-engine prefix appended by that authorized restart. A failed exec
    may have only its runtime-owned child and no native history row. Such a
    child is cleanup authority, never a successful process-history entry.

    stop returns INCOMPLETE on any cancellation, publication/guard/census error,
    even if its independent retained-handle fallback reaps every child. Caller
    must still run close_all in a separate finally/attempt, retain both results,
    and refuse complete teardown/history/accounting claims on either failure.
    This API neither changes daemon_stop nor qualifies W07/A5 accounting.
    """
    labels = frozenset(f'v{index:03}-{kind}' for index in range(4)
                       for kind in ('node', 'engine'))
    victims = ('v003-engine', 'v003-node')
    restart_labels = ('v003-node', 'v003-engine')

    def __init__(self, run, held, daemon_items):
        self.run, self.held = run, held
        self.initial = tuple(daemon_items)
        self.bindings, self.restarts, self.frozen = [], [], {}
        self.authorized = self.used = False
        self.stop_started = self.transition_failed = False
        self.scheduled = []
        self.intent_raw = self.stop_binding_raw = None
        self.directory, self.created_ns = DIRECTORY, now_ns()
        self.restart_owned_index = None
        self.context = (run.path, run.manifest_hash, encoded(run.manifest), encoded(PLAN))
        self._context()
        need(run.manifest['mode'] in ('cec', 'bft-control')
             and [row['operator_id'] for row in run.manifest['validators']]
                 == [f'v{index:03}' for index in range(4)], 'W07_CLEANUP_N4_MODE')
        native = [item for item in OWNED if item['record']['label'] in self.labels]
        need(len(self.initial) == 8 and len({id(item) for item in self.initial}) == 8
             and len(native) == 8 and all(a is b for a, b in zip(native, self.initial)),
             'W07_CLEANUP_INITIAL_CENSUS')
        for item in self.initial:
            binding = self._bind(item, partial=False)
            self._live(binding)
            need(item['native_record'].get('terminal') is None
                 and 'native_signing_state_after_stop' not in item['native_record'],
                 'W07_CLEANUP_INITIAL_LIVE_HISTORY')
            self.bindings.append(binding)
        need({b['label'] for b in self.bindings} == self.labels, 'W07_CLEANUP_INITIAL_LABELS')
        persisted_owned(run, daemon_items)

    def _context(self):
        self.held.assert_held(self.run)
        need(RUN is self.run and self.context == (self.run.path, self.run.manifest_hash,
             encoded(self.run.manifest), encoded(PLAN)), 'W07_CLEANUP_CONTEXT_CHANGED')
        need(DIRECTORY == self.directory, 'W07_CLEANUP_EVIDENCE_DIRECTORY_CHANGED')
        need(str(self.run.path) == PLAN['input']['run']
             and self.run.manifest_hash == PLAN['input']['manifest_sha256']
             and self.run.manifest['run_id'] == PLAN['input']['run_id'], 'W07_CLEANUP_RUN_BINDING')

    @staticmethod
    def _native_identity(record):
        return encoded({key: value for key, value in record.items()
                        if key not in ('terminal', 'exit_code', 'native_signing_state_after_stop')})

    @staticmethod
    def _row_identity(row):
        return encoded({key: row.get(key) for key in
                        ('label', 'pid', 'start_ticks', 'parent_pid', 'boot_id', 'argv')})

    @staticmethod
    def _fd_identity(fd):
        if fd is None:
            return None
        info = os.fstat(fd)
        return info.st_dev, info.st_ino, info.st_mode

    def _bind(self, item, *, partial):
        row, child = item['record'], item['child']
        need(sum(item is candidate for candidate in OWNED) == 1
             and row['label'] in self.labels and type(row['pid']) is int and row['pid'] > 0
             and child.pid == row['pid'] and row['boot_id'] == PLAN['clock']['boot_id'],
             'W07_CLEANUP_RETAINED_HANDLE')
        need((type(row.get('start_ticks')) is int and row['start_ticks'] > 0
              and type(item['pidfd']) is int and item['pidfd'] >= 0)
             or (partial and 'native_record' not in item), 'W07_CLEANUP_ACQUISITION_STATE')
        native = item.get('native_record')
        if native is not None:
            need(native['operator'] + '-' + native['kind'] == row['label']
                 and native['pid'] == row['pid'] and native['start_ticks'] == str(row['start_ticks'])
                 and native['boot_id'] == row['boot_id'], 'W07_CLEANUP_NATIVE_BINDING')
        else:
            need(partial, 'W07_CLEANUP_MISSING_NATIVE_HISTORY')
        return {'item': item, 'child': child, 'row': row, 'pidfd': item['pidfd'],
                'fd_identity': self._fd_identity(item['pidfd']),
                'label': row['label'], 'row_identity': self._row_identity(row),
                'native': native, 'native_identity': None if native is None else self._native_identity(native)}

    def _handle(self, binding):
        item, child, row = binding['item'], binding['child'], binding['row']
        need(sum(item is candidate for candidate in OWNED) == 1
             and item['child'] is child and item['record'] is row and item['pidfd'] == binding['pidfd']
             and self._fd_identity(item['pidfd']) == binding['fd_identity']
             and child.pid == row['pid'] and self._row_identity(row) == binding['row_identity'],
             'W07_CLEANUP_HANDLE_CHANGED')
        return item

    def _native(self, binding):
        item = self._handle(binding)
        native = binding['native']
        need(native is not None and item.get('native_record') is native
             and self._native_identity(native) == binding['native_identity'],
             'W07_CLEANUP_NATIVE_CHANGED')
        return native

    def _live(self, binding):
        item = self._handle(binding)
        need(item['record'].get('reaped') is False and item['child'].returncode is None
             and not exit_observed(item), 'W07_CLEANUP_INITIAL_NOT_LIVE')
        actual = owned_identity(item, True)
        need(actual['pid'] == item['record']['pid']
             and actual['start_ticks'] == item['record']['start_ticks'], 'W07_CLEANUP_LIVE_IDENTITY')

    def _terminal(self, binding):
        item = self._handle(binding)
        row = item['record']
        need(row.get('reaped') is True and row.get('identity_absent') is True
             and type(row.get('exit_code')) is int and row['exit_code'] == 0
             and item['child'].returncode == 0, 'W07_CLEANUP_TERMINAL_REQUIRED')

    def _freeze(self, binding):
        need(self._planned(binding), 'W07_CLEANUP_UNSCHEDULED_ORIGINAL_STOP')
        self._terminal(binding)
        native = self._native(binding)
        need(native.get('terminal') == 'EXIT_OBSERVED' and type(native.get('exit_code')) is int
             and native['exit_code'] == 0,
             'W07_CLEANUP_TERMINAL_HISTORY')
        if binding['label'].endswith('-engine'):
            need(type(native.get('native_signing_state_after_stop')) is dict,
                 'W07_CLEANUP_STOPPED_OBSERVATION_REQUIRED')
        self.frozen[binding['label']] = (encoded(native), encoded(binding['row']))

    def _public_identity(self, binding):
        self._handle(binding)
        return {key: binding['row'][key] for key in ('label', 'pid', 'start_ticks', 'boot_id')}

    def _stop_evidence(self):
        need(self.intent_raw is not None and self.stop_binding_raw is not None,
             'W07_CLEANUP_STOP_BINDING_REQUIRED')
        need(read(self.directory / 'w07-fault-event-00.json', 65536) == self.intent_raw
             and read(self.directory / 'w07-scheduled-stop-binding.json', 65536) == self.stop_binding_raw,
             'W07_CLEANUP_STOP_BINDING_CHANGED')

    def begin_scheduled_stop(self, intent):
        """After durable STOP_INTENT, before either signal; no dispatch occurs."""
        need(not self.used and not self.stop_started and not CLEANING, 'W07_CLEANUP_STOP_TRANSITION_ONCE')
        self.stop_started = True
        try:
            self._context()
            need(type(intent) is dict and set(intent) == {'sequence', 'event', 'at_ns', 'run_id', 'mode',
                 'warmup', 'converged_heads', 'victim_operator', 'affected_processes'}
                 and type(intent['sequence']) is int and intent['sequence'] == 0
                 and intent['event'] == 'STOP_INTENT' and intent['run_id'] == self.run.manifest['run_id']
                 and intent['mode'] == self.run.manifest['mode']
                 and intent['victim_operator'] == 'v003' and intent['affected_processes'] == ['engine', 'node']
                 and type(intent['at_ns']) is int and self.created_ns <= intent['at_ns'] <= now_ns(),
                 'W07_CLEANUP_STOP_INTENT')
            raw = encoded(intent)
            need(read(self.directory / 'w07-fault-event-00.json', 65536) == raw,
                 'W07_CLEANUP_STOP_INTENT_NOT_DURABLE')
            persisted_owned(self.run, list(self.initial))
            for binding in self.bindings:
                self._native(binding)
                self._live(binding)
            record = {'schema': 'cec-w07-scheduled-stop-binding-v1',
                'run_id': self.run.manifest['run_id'], 'mode': self.run.manifest['mode'],
                'manifest_sha256': self.run.manifest_hash, 'stop_intent_sha256': sha(raw),
                'live_before_stop_ns': now_ns(),
                'original_processes': [self._public_identity(binding) for binding in self.bindings]}
            save('w07-scheduled-stop-binding.json', record)
            self.intent_raw, self.stop_binding_raw = raw, encoded(record)
            self._stop_evidence()
        except BaseException:
            self.transition_failed = True
            raise

    def _planned(self, binding):
        entries = [entry for entry in self.scheduled if entry['binding'] is binding]
        if not entries:
            return False
        need(len(entries) == 1, 'W07_CLEANUP_STOP_TRANSITION_DUPLICATE')
        self._handle(binding)
        self._stop_evidence()
        entry = entries[0]
        signals = binding['row'].get('signals')
        need(type(signals) is list and len(signals) >= entry['signal_count']
             and encoded(signals[:entry['signal_count']]) == entry['signals_raw']
             and read(self.directory / entry['filename'], 65536) == entry['receipt_raw'],
             'W07_CLEANUP_DISPATCH_EVIDENCE_CHANGED')
        return True

    def _stopped_event(self, binding, sequence):
        need(self._planned(binding), 'W07_CLEANUP_STOP_DISPATCH_REQUIRED')
        self._terminal(binding)
        native = self._native(binding)
        need(native.get('terminal') == 'EXIT_OBSERVED' and type(native.get('exit_code')) is int
             and native['exit_code'] == 0, 'W07_CLEANUP_TERMINAL_HISTORY')
        entry = next(entry for entry in self.scheduled if entry['binding'] is binding)
        event = parsed(read(self.directory / f'w07-fault-event-{sequence:02d}.json', 65536), 65536)
        need(type(event) is dict and set(event) == {'sequence', 'event', 'at_ns', 'run_id', 'mode', 'label', 'exit_code'}
             and type(event['sequence']) is int and event['sequence'] == sequence
             and event['event'] == 'PROCESS_STOPPED' and event['run_id'] == self.run.manifest['run_id']
             and event['mode'] == self.run.manifest['mode']
             and event['label'] == binding['label'] and type(event['exit_code']) is int and event['exit_code'] == 0
             and type(event['at_ns']) is int and entry['dispatch_ns'] <= event['at_ns'] <= now_ns(),
             'W07_CLEANUP_PROCESS_STOPPED_EVENT')

    def signal_scheduled_stop(self, item):
        """Dispatch exact engine then node; durable success receipt is mandatory."""
        try:
            need(not self.used and not CLEANING and not self.transition_failed
                 and self.stop_started and len(self.scheduled) < 2, 'W07_CLEANUP_STOP_DISPATCH_STATE')
            self._context()
            self._stop_evidence()
            label = self.victims[len(self.scheduled)]
            binding = next(binding for binding in self.bindings if binding['label'] == label)
            need(item is binding['item'], 'W07_CLEANUP_STOP_DISPATCH_HANDLE')
            if self.scheduled:
                self._stopped_event(self.scheduled[0]['binding'], 1)
            self._live(binding)
            before = now_ns()
            signals = item['record'].get('signals')
            need(type(signals) is list, 'W07_CLEANUP_SIGNAL_HISTORY_REQUIRED')
            prior = encoded(signals)
            count = len(signals)
            send_signal(item, int(signal.SIGTERM))
            signals = item['record'].get('signals')
            need(type(signals) is list and len(signals) == count + 1 and encoded(signals[:-1]) == prior
                 and type(signals[-1]) is dict and set(signals[-1]) == {'signal', 'at_ns'}
                 and type(signals[-1]['signal']) is int and signals[-1]['signal'] == signal.SIGTERM
                 and type(signals[-1]['at_ns']) is int and before <= signals[-1]['at_ns'] <= now_ns(),
                 'W07_CLEANUP_SUCCESSFUL_DISPATCH_REQUIRED')
            observed = now_ns()
            receipt = {'schema': 'cec-w07-scheduled-stop-dispatch-v1',
                'run_id': self.run.manifest['run_id'], 'mode': self.run.manifest['mode'],
                'manifest_sha256': self.run.manifest_hash, 'binding_sha256': sha(self.stop_binding_raw),
                'original_process': self._public_identity(binding), 'live_before_dispatch_ns': before,
                'dispatch_observed_ns': observed, 'signal': int(signal.SIGTERM)}
            filename = f'w07-scheduled-dispatch-{len(self.scheduled):02d}.json'
            raw = encoded(receipt)
            save(filename, receipt)
            need(read(self.directory / filename, 65536) == raw, 'W07_CLEANUP_DISPATCH_NOT_DURABLE')
            self.scheduled.append({'binding': binding, 'signal_count': len(signals), 'signals_raw': encoded(signals),
                                   'dispatch_ns': observed, 'filename': filename, 'receipt_raw': raw})
        except BaseException:
            self.transition_failed = True
            raise

    def authorize_restart(self):
        need(not self.used and not self.authorized and not CLEANING, 'W07_CLEANUP_RESTART_ONCE')
        self._context()
        need(not self.transition_failed and len(self.scheduled) == 2, 'W07_CLEANUP_SCHEDULED_STOPS_REQUIRED')
        need([item for item in OWNED if item['record']['label'] in self.labels] == list(self.initial),
             'W07_CLEANUP_RESTART_ALREADY_STARTED')
        persisted_owned(self.run, list(self.initial))
        for binding in self.bindings:
            if binding['label'] in self.victims:
                self._stopped_event(binding, 1 if binding['label'].endswith('-engine') else 2)
                self._freeze(binding)
            else:
                self._live(binding)
        self.restart_owned_index = len(OWNED)
        self.authorized = True

    def _capture_restarts(self):
        native = [item for item in OWNED if item['record']['label'] in self.labels]
        need(len(native) >= 8 and all(a is b for a, b in zip(native[:8], self.initial)),
             'W07_CLEANUP_ORIGINAL_ROSTER_CHANGED')
        additions = native[8:]
        need(not additions or self.authorized, 'W07_CLEANUP_RESTART_NOT_AUTHORIZED')
        need(len(additions) <= 2, 'W07_CLEANUP_RESTART_BOUND')
        for index, item in enumerate(additions):
            need(item['record']['label'] == self.restart_labels[index]
                 and any(item is row for row in OWNED[self.restart_owned_index:]),
                 'W07_CLEANUP_RESTART_GENERATION')
            self.restarts.append(self._bind(item, partial=True))

    def stop(self, daemon_items):
        """Best effort within cleanup deadline; callers must inspect the result."""
        need(not self.used, 'W07_CLEANUP_ONCE')
        self.used = True
        errors = []
        if self.transition_failed:
            errors.append('W07_CLEANUP_SCHEDULE_TRANSITION_INCOMPLETE')
        can_publish = False
        can_guard = False
        published = None

        def attempt(action):
            try:
                return action()
            except BaseException as error:
                errors.append('W07_CLEANUP_CANCELLED' if isinstance(error, KeyboardInterrupt)
                              else failure_code(error))
                return None

        def validate():
            nonlocal can_publish, can_guard, published
            need(CLEANING, 'W07_CLEANUP_PHASE_REQUIRED')
            self._context()
            self._capture_restarts()
            if not self.authorized:
                # No later generation exists. Retain a completed arm's original
                # observations; a partial arm without a guard is finished below.
                for binding in self.bindings:
                    native = binding['native']
                    if (binding['label'] in self.victims and binding['row'].get('reaped') is True
                            and native.get('terminal') == 'EXIT_OBSERVED'
                            and (binding['label'].endswith('-node') or
                                 type(native.get('native_signing_state_after_stop')) is dict)):
                        self._freeze(binding)
            expected = self.initial + tuple(b['item'] for b in self.restarts if b['native'] is not None)
            need(len(daemon_items) == len(expected)
                 and all(a is b for a, b in zip(daemon_items, expected)), 'W07_CLEANUP_HISTORY_CENSUS')
            for binding in self.bindings + self.restarts:
                self._native(binding)
                if binding['label'] in self.frozen and binding in self.bindings:
                    need(self._planned(binding), 'W07_CLEANUP_SCHEDULED_STOPS_REQUIRED')
                    self._terminal(binding)
                    need(self.frozen[binding['label']] ==
                         (encoded(binding['native']), encoded(binding['row'])), 'W07_CLEANUP_ORIGINAL_OBSERVATION_CHANGED')
                elif binding['row'].get('reaped') is True:
                    need(self._planned(binding),
                         'W07_CLEANUP_UNEXPECTED_EARLY_EXIT')
                    self._terminal(binding)
                else:
                    need('native_signing_state_after_stop' not in binding['native'],
                         'W07_CLEANUP_LIVE_STOPPED_OBSERVATION')
                    need(binding['native'].get('terminal') is None
                         and 'exit_code' not in binding['native'], 'W07_CLEANUP_LIVE_TERMINAL_HISTORY')
                    if not (self._planned(binding) and exit_observed(binding['item'])):
                        self._live(binding)
            can_guard = True
            persisted_owned(self.run, daemon_items)
            published = encoded(self.run.processes())
            can_publish = True

        attempt(validate)
        all_bindings = self.bindings + self.restarts

        def mirror():
            for binding in all_bindings:
                if binding in self.bindings and binding['label'] in self.frozen:
                    continue
                item = self._handle(binding)
                if item['record'].get('reaped') is True and binding['native'] is not None:
                    native = self._native(binding)
                    native.update(terminal='EXIT_OBSERVED', exit_code=item['record']['exit_code'])

        def publish():
            nonlocal can_publish, published
            if not can_publish:
                return
            # Never replace changed or foreign disk history, even during cleanup.
            try:
                self._context()
                need(encoded(self.run.processes()) == published, 'W07_CLEANUP_PERSISTED_HISTORY_CHANGED')
                rows = [self._native(binding) for binding in all_bindings]
                candidate = encoded(rows)
                self.run.save_processes(rows)
                need(encoded(self.run.processes()) == candidate, 'W07_CLEANUP_HISTORY_READBACK')
                published = candidate
            except BaseException:
                can_publish = False
                raise

        # Exact-handle closeout does not depend on readable/published native rows.
        for kind in ('engine', 'node'):
            for binding in all_bindings:
                if not binding['label'].endswith('-' + kind):
                    continue
                def stop_one(binding=binding):
                    item = self._handle(binding)
                    if item['record'].get('reaped') is True:
                        need(self._planned(binding),
                             'W07_CLEANUP_UNEXPECTED_EARLY_EXIT')
                        self._terminal(binding)
                        return
                    need(not exit_observed(item) or self._planned(binding),
                         'W07_CLEANUP_UNEXPECTED_EARLY_EXIT')
                    send_signal(item, signal.SIGTERM)
                    need(reap(item, time.monotonic() + remaining(12, True)) == 0,
                         'W07_CLEANUP_NONZERO_EXIT')
                    self._terminal(binding)
                attempt(stop_one)
            attempt(mirror)
            attempt(publish)

        # Independent fallback: publication failure/cancellation above cannot
        # prevent attempts on every exact original/authorized restart handle.
        for binding in all_bindings:
            def fallback(binding=binding):
                item = self._handle(binding)
                if not item['record'].get('reaped'):
                    send_signal(item, signal.SIGKILL)
                    reap(item, time.monotonic() + remaining(1, True))
                    errors.append('W07_CLEANUP_FORCED_REAP')
                self._terminal(binding)
            attempt(fallback)
        attempt(mirror)

        # Only each current engine generation may update its stopped guard.
        # Frozen original v003 observations are immutable, including on failure.
        for binding in all_bindings:
            if not can_guard or not binding['label'].endswith('-engine') or binding['native'] is None:
                continue
            if binding in self.bindings and binding['label'] in self.frozen:
                continue
            def guard(binding=binding):
                self._context()
                self._terminal(binding)
                native = self._native(binding)
                peers = [b for b in (self.restarts if binding in self.restarts else self.bindings)
                         if b['label'] == binding['label'].replace('-engine', '-node')]
                need(len(peers) == 1, 'W07_CLEANUP_GENERATION_NODE_MISSING')
                self._terminal(peers[0])
                if 'native_signing_state_after_stop' not in native:
                    self.run.guard_stopped(native)
                need(type(native.get('native_signing_state_after_stop')) is dict,
                     'W07_CLEANUP_STOPPED_OBSERVATION_REQUIRED')
            attempt(guard)
        attempt(publish)
        terminal = []
        for binding in all_bindings:
            if attempt(lambda binding=binding: (self._terminal(binding), True)[1]):
                terminal.append(binding['label'])
        def preserved():
            return all((encoded(self._native(binding)), encoded(binding['row'])) == self.frozen[binding['label']]
                       for binding in self.bindings if binding['label'] in self.frozen)
        original_preserved = attempt(preserved)
        if original_preserved is not True:
            errors.append('W07_CLEANUP_ORIGINAL_OBSERVATION_CHANGED')
        complete = not errors and can_publish and len(terminal) == len(all_bindings)
        return {'schema': 'cec-w07-daemon-cleanup-v1', 'status': 'COMPLETE' if complete else 'INCOMPLETE',
                'errors': errors, 'retained_handles': len(all_bindings), 'terminal_handles': len(terminal),
                'history_complete': complete, 'original_observations_preserved': original_preserved,
                'independent_close_all_required': True}


def all_snapshots(holders):
    values = {role: call(holders[role], 'snapshot', 15)['snapshot'] for role in (*VALIDATORS, 'bridge')}
    values['client'] = snapshot('client')
    return values


def all_offloads(holders):
    values = {role: call(holders[role], 'offloads', 15)['offloads'] for role in (*VALIDATORS, 'bridge')}
    values['client'] = offloads('client')
    return values


def context_record(role, namespace, owner):
    save('namespace-' + role + '.json', {'role': role, 'namespace': namespace,
         'owner': {'pid': owner['pid'], 'start_ticks': owner['start_ticks']}})


def topology_start():
    need(CONTRACT.kind == 'smoke', 'SMOKE_TOPOLOGY_AUTHORITY_REQUIRED')
    own = isolated()
    outer = parsed(read(DIRECTORY / 'owner.json', MESSAGE_LIMIT), MESSAGE_LIMIT)['outer']
    need(os.getppid() == outer['pid'] and process(outer['pid'])['start_ticks'] == outer['start_ticks'],
         'COORDINATOR_PARENT_CHANGED')
    libc = ctypes.CDLL(None, use_errno=True)
    need(libc.prctl(1, signal.SIGKILL, 0, 0, 0) == 0 and os.getppid() == outer['pid'],
         'COORDINATOR_PARENT_DEATH_GUARD')
    need(socket.if_nameindex() == [(1, 'lo')], 'FRESH_CLIENT_NAMESPACE')
    context_record('client', own, process(os.getpid()))
    holders, descriptors = {}, {}
    descriptors['client'] = os.open('/proc/self/ns/net', os.O_RDONLY | os.O_CLOEXEC)
    user_fd = os.open('/proc/self/ns/user', os.O_RDONLY | os.O_CLOEXEC)
    try:
        for role in (*VALIDATORS, 'bridge'):
            item = retain('holder-' + role, inner_args('--holder', role), interactive=True)
            holders[role] = item
            ready = item['line'].receive(10)
            need(set(ready) == {'status', 'process', 'namespace'} and ready['status'] == 'READY'
                 and ready['process']['pid'] == item['child'].pid
                 and ready['process']['start_ticks'] == item['record']['start_ticks']
                 and ready['namespace']['user'] == own['user'] and ready['namespace']['net'] != own['net'],
                 'HOLDER_CONTEXT')
            need(namespaces(item['child'].pid) == ready['namespace'], 'HOLDER_NAMESPACE_CHANGED')
            fd = os.open(f'/proc/{item["child"].pid}/ns/net', os.O_RDONLY | os.O_CLOEXEC)
            descriptors[role] = fd
            mod('exec').namespace_identity(fd, 'net', ready['namespace']['net'])
            item['namespace'] = ready['namespace']
            context_record(role, ready['namespace'], ready['process'])
        need(len({own['net'], *(item['namespace']['net'] for item in holders.values())}) == 6,
             'SIX_DISTINCT_NETWORK_NAMESPACES')
        targets = {role: {'pid': item['child'].pid, 'start_ticks': item['record']['start_ticks'],
                          'namespace': item['namespace']} for role, item in holders.items() if role != 'bridge'}
        targets['client'] = {'pid': os.getpid(), 'start_ticks': process(os.getpid())['start_ticks'], 'namespace': own}
        save('topology-peers.json', targets)
        need(call(holders['bridge'], 'configure', 90) == {'status': 'CONFIGURED'}, 'BRIDGE_CONFIGURE')
        for role in VALIDATORS:
            need(call(holders[role], 'configure', 30) == {'status': 'CONFIGURED'}, 'PARTICIPANT_CONFIGURE')
        configure('client')
        return holders, descriptors, user_fd
    except BaseException:
        for fd in (*descriptors.values(), user_fd):
            os.close(fd)
        raise


def forwarders_start(before, net_fds, user_fd):
    result = {}
    for role in ROLES:
        source = {'schema': 'cec-fixed-tcp-forwarder-input-v1', 'plan': PLAN['routes'], 'participant': role,
                  'namespace': before[role]['namespace'],
                  'links': {name: row['identity'] for name, row in before[role]['links'].items()},
                  'parent': {'pid': os.getpid(), 'start_ticks': process(os.getpid())['start_ticks'],
                             'boot_id': PLAN['clock']['boot_id']},
                  'resources': PLAN['resources'], 'work_seconds': 1200,
                  'connect_milliseconds': 2000, 'drain_milliseconds': 3000}
        raw = encoded(source)
        path = DIRECTORY / (role + '-forwarder-input.json')
        new_file(path, raw)
        argv = [PLAN['input']['tool_images']['python']['path'], '-I', '-B',
                str(DIRECTORY / 'source/cec-net-forwarder.py'), '--input', str(path), '--input-sha256', sha(raw)]
        item = start_exec('forwarder-' + role, net_fds[role], user_fd, argv,
                          PLAN['input']['tool_images']['python']['sha256'], interactive=True)
        result[role] = item
        item['forwarder_input'] = source
        item['forwarder_input_sha256'] = sha(raw)
        need(item['line'].receive(10) == {'schema': 'cec-fixed-tcp-forwarder-ready-v1', 'input_sha256': sha(raw),
             'participant': role, 'pid': item['child'].pid, 'namespace': before[role]['namespace'],
             'listeners': 12 if role == 'client' else 14}, 'EXACT_FORWARDER_READY')
    return result


def forwarder_terminal(row, role, item):
    """Authenticate a retained pipe's terminal report without promoting FAIL."""
    source = item.get('forwarder_input')
    need(type(source) is dict and source['participant'] == role
         and source['parent'] == {'pid': os.getpid(), 'start_ticks': process(os.getpid())['start_ticks'],
                                 'boot_id': PLAN['clock']['boot_id']}
         and source['plan'] == PLAN['routes']
         and sha(encoded(source)) == item.get('forwarder_input_sha256'), 'FORWARDER_INPUT_CHANGED')
    fields = {'schema', 'status', 'error', 'signal_requests', 'duration_ns', 'totals', 'peak_live_pairs',
              'peak_pending_userspace_bytes', 'kernel_socket_buffer_max', 'routes', 'all_owned_sockets_closed',
              'payload_logged', 'kernel_interface_bytes', 'scope', 'input_sha256', 'participant', 'context',
              'namespace', 'swap_before', 'swap_after', 'additional_signal_count', 'external_process_closeout'}
    need(type(row) is dict and set(row) == fields and row['schema'] == 'cec-fixed-tcp-forwarder-result-v1'
         and row['status'] in ('STOPPED', 'FAIL') and row['input_sha256'] == item['forwarder_input_sha256']
         and row['participant'] == role and row['context'] == PLAN['routes']['context']
         and row['namespace'] == source['namespace'] and row['all_owned_sockets_closed'] is True
         and row['payload_logged'] is False and row['kernel_interface_bytes'] is None
         and row['external_process_closeout'] == 'CALLER_REQUIRED'
         and row['scope'] == ('Forwarded application stream bytes and owned proxy sockets; not kernel TX/RX, '
                              'unique traffic or delivery/finality evidence.'), 'FORWARDER_STOP_RESULT')
    limits = source['plan']['limits']
    for key in ('signal_requests', 'duration_ns', 'additional_signal_count'):
        need(integer(row[key], 0, 2**64 - 1), 'FORWARDER_TERMINAL_COUNTER')
    need((row['status'] == 'STOPPED' and row['error'] is None and row['signal_requests'] >= 1)
         or (row['status'] == 'FAIL' and type(row['error']) is str
             and re.fullmatch('[A-Z][A-Z0-9_]{0,95}', row['error'])), 'FORWARDER_TERMINAL_STATUS')
    need(integer(row['peak_live_pairs'], 0, limits['live_pairs_per_forwarder'])
         and integer(row['peak_pending_userspace_bytes'], 0,
                     2 * limits['live_pairs_per_forwarder'] * limits['pending_bytes_per_direction'])
         and type(row['kernel_socket_buffer_max']) is dict
         and set(row['kernel_socket_buffer_max']) == {'send', 'receive'}
         and all(integer(n, 0, 1024**2) for n in row['kernel_socket_buffer_max'].values()),
         'FORWARDER_TERMINAL_COUNTER')
    counters = set(mod('forwarder').COUNTERS)
    expected_routes = [{'index': index, **{key: route[key] for key in ('direction', 'service', 'target_operator')}}
                       for index, route in enumerate(source['plan']['routes']) if route['namespace'] == role]
    need(type(row['routes']) is list and len(row['routes']) == len(expected_routes), 'FORWARDER_TERMINAL_ROUTES')
    def checked_counts(value):
        need(type(value) is dict and set(value) == counters
             and all(integer(n, 0, 2**64 - 1) for n in value.values()), 'FORWARDER_TERMINAL_COUNTER')
        need(value['read_bytes'] == value['forwarded_bytes'] + value['discarded_bytes']
             and value['completed'] <= value['closed_pairs'] <= value['accepted'] <= value['accept_attempts']
             and value['connected'] <= value['accepted'] and value['peer_rejected'] <= value['accepted'],
             'FORWARDER_TERMINAL_ACCOUNTING')
    checked_counts(row['totals'])
    for expected, actual in zip(expected_routes, row['routes']):
        need(type(actual) is dict and set(actual) == {*expected, 'counters'}
             and all(type(actual[key]) is type(value) and actual[key] == value for key, value in expected.items()),
             'FORWARDER_TERMINAL_ROUTES')
        checked_counts(actual['counters'])
    need(all(row['totals'][key] == sum(route['counters'][key] for route in row['routes']) for key in counters)
         and row['totals']['accept_attempts'] <= limits['accept_attempts_per_forwarder']
         and row['totals']['read_bytes'] <= limits['forwarded_bytes_per_forwarder'], 'FORWARDER_TERMINAL_ACCOUNTING')
    for swap in (row['swap_before'], row['swap_after']):
        if swap is None:
            need(row['status'] == 'FAIL', 'FORWARDER_TERMINAL_SWAP')
            continue
        need(type(swap) is dict and set(swap) == {'max_bytes', 'current_bytes', 'peak_bytes', 'events'}
             and all(integer(swap[key], 0, 2**64 - 1) for key in ('max_bytes', 'current_bytes'))
             and (swap['peak_bytes'] is None or integer(swap['peak_bytes'], 0, 2**64 - 1))
             and type(swap['events']) is dict and set(swap['events']) == {'high', 'max', 'fail'}
             and all(integer(n, 0, 2**64 - 1) for n in swap['events'].values()), 'FORWARDER_TERMINAL_SWAP')
        if row['status'] == 'STOPPED':
            need(swap['max_bytes'] == swap['current_bytes'] == 0 and swap['peak_bytes'] in (None, 0)
                 and all(n == 0 for n in swap['events'].values()), 'FORWARDER_TERMINAL_SWAP')
    return row


def forwarders_stop(forwarders):
    """Drain and reap every retained role, preserving authenticated failures."""
    until = time.monotonic() + remaining(6, True)
    rows, errors, owned = {}, [], []
    def attempt(action):
        try:
            return action()
        except BaseException as error:
            errors.append(error)
            return None
    for role, item in forwarders.items():
        def check(item=item, role=role):
            need(any(retained is item for retained in OWNED) and item['record']['label'] == 'forwarder-' + role,
                 'FORWARDER_RETAINED_CHILD_REQUIRED')
            return owned_identity(item)
        actual = attempt(check)
        if actual is not None:
            owned.append((role, item))
            def context(item=item, actual=actual):
                if actual['state'] in ('Z', 'X'):
                    raise Failure('OWNED_CHILD_NOT_LIVE')
                need(namespaces(item['child'].pid) == item['forwarder_input']['namespace'], 'FORWARDER_NAMESPACE_CHANGED')
                image = os.stat(f'/proc/{item["child"].pid}/exe')
                pinned = item['record']['held_interpreter_image']
                need((image.st_dev, image.st_ino) == (pinned['device'], pinned['inode']), 'FORWARDER_IMAGE_CHANGED')
            attempt(context)
    # A broken role never prevents the other retained roles receiving STOP.
    for role, item in owned:
        attempt(lambda item=item: send_signal(item, signal.SIGTERM))
    for role, item in owned:
        def drain(role=role, item=item):
            row = item['line'].receive_terminal(max(0.001, until - time.monotonic()))
            rows[role] = forwarder_terminal(row, role, item)
            if row['status'] == 'FAIL':
                errors.append(Failure('FORWARDER_TERMINAL_FAILURE'))
        attempt(drain)
        def finish(item=item, role=role):
            code = reap(item, until)
            if role in rows:
                need(code == (0 if rows[role]['status'] == 'STOPPED' else 1), 'FORWARDER_EXIT_NOT_ZERO')
        if attempt(finish) is None and not item['record']['reaped']:
            # A frame timeout or a hung producer must still close this exact
            # handle. Never retry a consumed descriptor or select a PID anew.
            attempt(lambda item=item: send_signal(item, signal.SIGKILL))
            attempt(lambda item=item: reap(item, time.monotonic() + remaining(1, True)))
    if errors:
        primary = errors[0]
        primary.forwarder_evidence = rows
        raise primary
    return rows


def fresh_run(run):
    value, manifest = PLAN['input'], run.manifest
    need(run.manifest_hash == value['manifest_sha256'] and manifest['run_id'] == value['run_id']
         and manifest['mode'] == value['mode'] and manifest['config_hash_hex'] == value['config_hash_hex']
         and manifest['engine_genesis_sha256'] == value['engine_genesis_sha256']
         and manifest['profile_id_hex'] == value['profile_identity']['profile_id_hex'], 'FRESH_RUN_CONTEXT')
    need(run.processes() == [] and not any((run.path / name).exists() for name in
         ('LOCAL-APP-TEST.json', 'INIT-FAILED.json', 'native-peer-proxies.json', 'last-start.json', 'last-stop.json')),
         'NEVER_STARTED_RUN_REQUIRED')
    need(sha(read(run.path / 'RUN-SENTINEL.json', MESSAGE_LIMIT)) == value['sentinel_sha256'], 'FRESH_SENTINEL')
    need({name: row['sha256'] for name, row in manifest['binaries'].items()} == value['binary_sha256'], 'FRESH_BINARY_CENSUS')
    need(manifest['immutable_files_sha256'].get('engine-genesis.json') == value['engine_genesis_sha256']
         and manifest['immutable_files_sha256'].get('engine-guard-candidate.json') == CANDIDATE, 'FRESH_GUARD_CONTEXT')
    run.require_reference_signing()
    for operator in manifest['validators']:
        state = run.native_preflight(operator)
        guard = mod('lab').read_json(run.guard_path(operator))
        need(state['height'] == state['round'] == state['step'] == 0
             and guard['engine_may_have_signed'] is False and guard['event'] == 'fresh_native_identity',
             'PRISTINE_NATIVE_HISTORY_REQUIRED')
    raw, _ = command('native-genesis-validate', [run.binary('generator'), '__validate', str(run.path)],
                     value['binary_sha256']['generator'], 120)
    checked = parsed(raw, 65536)
    generated = immutable_json(run.path, manifest, 'generated-public.json')
    need(checked == {'status': 'VALIDATED', 'validators': 4, 'config_hash_hex': value['config_hash_hex'],
                     'genesis_state_hash_hex': generated['genesis_state_hash_hex']}, 'GENUINE_GENESIS_VALIDATION_RESULT')


def coordinator():
    global RUN
    need(CONTRACT.kind == 'smoke', 'SMOKE_COORDINATOR_AUTHORITY_REQUIRED')
    context = isolated()
    outer_owner = parsed(read(DIRECTORY / 'owner.json', MESSAGE_LIMIT), MESSAGE_LIMIT)['outer']
    need(os.getppid() == outer_owner['pid']
         and process(outer_owner['pid'])['start_ticks'] == outer_owner['start_ticks'], 'COORDINATOR_PARENT_CHANGED')
    libc = ctypes.CDLL(None, use_errno=True)
    need(libc.prctl(1, signal.SIGKILL, 0, 0, 0) == 0 and os.getppid() == outer_owner['pid'],
         'COORDINATOR_PARENT_DEATH_GUARD')
    channel = Line(0, 1)
    channel.send({'status': 'COORDINATOR_READY', 'namespace': context, 'process': process(os.getpid())})
    # The outer owner observes the actual interpreter, argv, new namespaces and
    # retained start identity before any lab native-state/private-key preflight.
    need(channel.receive(10) == {'op': 'go'}, 'COORDINATOR_GO')
    result = {'schema': 'cec-ironwood-namespace-isolated-v1', 'status': 'FAIL', 'scope': SCOPE,
              'run_id': PLAN['input']['run_id'], 'mode': PLAN['input']['mode'], 'input_sha256': PLAN['input_sha256'],
              'failure_codes': [], 'cleanup_failure_codes': []}
    holders, descriptors, forwarders, daemon_items = {}, {}, {}, []
    user_fd, native_stopped, body_pass = None, False, False
    lab = mod('lab')
    # Acquire the actual lock before Run/freshness, and retain through all cleanup.
    with lease(types.SimpleNamespace(path=Path(PLAN['input']['run']))) as held:
        try:
            operations = RetainedRunOperations(held)
            RUN = lab.Run(Path(PLAN['input']['run']), context=lab.RunContext(operations))
            fresh_run(RUN)
            holders, descriptors, user_fd = topology_start()
            before_offload = all_offloads(holders)
            baseline = all_snapshots(holders)
            result.update(baseline=baseline, offloads_before=before_offload)
            forwarders = forwarders_start(baseline, descriptors, user_fd)
            for operator in RUN.manifest['validators']:
                start_daemon(RUN, operator, 'node', descriptors[operator['operator_id']], user_fd, daemon_items)
            probes = []
            probe_until = time.monotonic() + remaining(PROBE_SECONDS)
            for role in VALIDATORS:
                item = start_probe(role, holders[role], descriptors[role], user_fd)
                probes.append((role, item))
                need(item['line'].receive(10) == {'status': 'PROBE_READY', 'role': role,
                     'namespace': baseline[role]['namespace']}, 'PROBE_READY_CONTEXT')
                save('probe-holder-' + role + '-before-go.json', probe_holder(role, holders[role], descriptors[role], user_fd))
                item['line'].send({'op': 'go'})
            result['abci_probes'] = []
            for role, item in probes:
                ready = item['line'].receive(max(0.001, probe_until - time.monotonic()))
                row = next(row for row in PLAN['routes']['roster'] if row['operator_id'] == role)
                need(ready['status'] == 'ABCI_LISTENING' and ready['role'] == role
                     and ready['namespace'] == baseline[role]['namespace'] and ready['endpoint'] == row['abci']
                     and integer(ready['attempts'], 1, 750), 'DIRECT_ABCI_PROBE_CONTEXT')
                save('probe-holder-' + role + '-after-result.json', probe_holder(role, holders[role], descriptors[role], user_fd))
                item['line'].send({'op': 'stop'})
                need(reap(item, time.monotonic() + remaining(3)) == 0, 'PROBE_EXIT')
                result['abci_probes'].append(ready)
            fresh_node_heads(RUN, daemon_items)
            for role in VALIDATORS:
                save('probe-holder-' + role + '-before-engines.json', probe_holder(role, holders[role], descriptors[role], user_fd))
            for operator in RUN.manifest['validators']:
                start_daemon(RUN, operator, 'engine', descriptors[operator['operator_id']], user_fd, daemon_items)
            result['signed_h2'] = signed_h2(RUN, daemon_items)
            begin_cleanup()
            daemon_stop(RUN, daemon_items, strict=True)
            native_stopped = True
            result['forwarders'] = forwarders_stop(forwarders)
            result['offloads_after'] = all_offloads(holders)
            need(result['offloads_after'] == before_offload, 'OFFLOAD_CONFIGURATION_CHANGED')
            final = all_snapshots(holders)
            time.sleep(min(0.2, remaining()))
            quiet = all_snapshots(holders)
            result.update(final=final, quiet=quiet,
                          accounting=mod('routing').project_interval(PLAN['routes'], baseline, quiet),
                          quiet_interval=mod('routing').project_interval(PLAN['routes'], final, quiet))
            need(result['accounting']['complete_counter_coverage'], 'COUNTER_COVERAGE_INCOMPLETE')
            # A single bounded quiet observation is retained even if background
            # kernel counters move. No repeated sample-selection or loss claim.
            for role, item in holders.items():
                need(call(item, 'stop', 3) == {'status': 'STOPPED'}, 'HOLDER_STOP')
                need(reap(item, time.monotonic() + remaining(3)) == 0, 'HOLDER_EXIT')
            body_pass = True
        except BaseException as error:
            if type(getattr(error, 'forwarder_evidence', None)) is dict:
                result['forwarders'] = error.forwarder_evidence
            result['failure_codes'].append(failure_code(error))
        finally:
            begin_cleanup()
            if RUN is not None and not native_stopped:
                try:
                    daemon_stop(RUN, daemon_items, strict=False)
                    native_stopped = True
                except BaseException as error:
                    result['cleanup_failure_codes'].append(failure_code(error))
            result['cleanup'] = close_all()
            result['namespace_fds_closed'] = True
            for fd in dict.fromkeys([*descriptors.values(), *([] if user_fd is None else [user_fd])]):
                try:
                    os.close(fd)
                except BaseException:
                    result['namespace_fds_closed'] = False
                    if 'NAMESPACE_DESCRIPTOR_CLOSE_FAILED' not in result['cleanup_failure_codes']:
                        result['cleanup_failure_codes'].append('NAMESPACE_DESCRIPTOR_CLOSE_FAILED')
            try:
                result['resources_after'] = mod('forwarder').checked_resources(PLAN['resources'])
            except BaseException:
                result['resources_after'] = None
                result['cleanup_failure_codes'].append('RESOURCE_CLOSEOUT_UNAVAILABLE')
            if not all(row.get('reaped') and row.get('identity_absent') for row in result['cleanup']):
                result['cleanup_failure_codes'].append('OWNED_CLOSEOUT_INCOMPLETE')
            if any(row.get('start_ticks') is None for row in result['cleanup']):
                result['cleanup_failure_codes'].append('OWNED_IDENTITY_OBSERVATION_INCOMPLETE')
            if any(row.get('cleanup_error') for row in result['cleanup']):
                result['cleanup_failure_codes'].append('OWNED_CHILD_CLEANUP_FAILED')
            result['cleanup_failure_codes'].extend(READINESS_EVIDENCE_FAILURES)
            if body_pass and native_stopped and not result['failure_codes'] and not result['cleanup_failure_codes']:
                result['status'] = 'PASS'
            save('isolated-result.json', result)
    return 0 if result['status'] == 'PASS' else 1


def joined_public_run(value):
    """Read only the exact named public run inputs; private keys stay with lab preflight."""
    run = Path(value['run'])
    private_dir(run)
    need(run.parent == REPO / '.local/runs', 'FRESH_RUN_LOCATION')
    manifest_raw = read(run / 'manifest.json', 4 * 1024**2)
    need(sha(manifest_raw) == value['manifest_sha256'], 'MANIFEST_PIN')
    manifest = parsed(manifest_raw, 4 * 1024**2)
    sentinel_raw = read(run / 'RUN-SENTINEL.json', MESSAGE_LIMIT)
    need(sha(sentinel_raw) == value['sentinel_sha256'], 'SENTINEL_PIN')
    sentinel = parsed(sentinel_raw, MESSAGE_LIMIT)
    need(manifest.get('schema') == 'cec-lab-manifest-v0' and sentinel.get('schema') == 'cec-lab-run-v0'
         and sentinel['run_id'] == manifest['run_id'] == value['run_id']
         and sentinel['canonical_path'] == manifest['canonical_path'] == str(run)
         and manifest['sentinel_sha256'] == value['sentinel_sha256'], 'RUN_IDENTITY_JOIN')
    need(manifest['mode'] == value['mode'] and manifest['config_hash_hex'] == value['config_hash_hex']
         and manifest['profile_id_hex'] == value['profile_identity']['profile_id_hex']
         and manifest['engine_genesis_sha256'] == value['engine_genesis_sha256']
         and manifest['driver_sha256'] == PINS['cec-lab'], 'RUN_PROFILE_JOIN')
    need(manifest['immutable_files_sha256'].get('engine-genesis.json') == value['engine_genesis_sha256']
         and manifest['immutable_files_sha256'].get('engine-guard-candidate.json') == CANDIDATE, 'RUN_CANDIDATE_JOIN')
    need({name: row['sha256'] for name, row in manifest['binaries'].items()} == value['binary_sha256'], 'RUN_BINARY_MAP')
    generated = immutable_json(run, manifest, 'generated-public.json')
    need(manifest['immutable_files_sha256']['generated-public.json'] == value['generated_public_sha256'], 'GENERATED_PIN')
    original = immutable_json(run, manifest, 'generation-request.json')
    need(original.get('run_directory') == str(run) and original['plan']['mode'] == value['mode'], 'GENERATION_REQUEST_CONTEXT')
    descriptor = immutable_json(run, manifest, 'network-descriptor.json')
    configs, settings = {}, {}
    need([row.get('operator_id') for row in manifest['validators']] == list(VALIDATORS), 'EXACT_N4_ROSTER')
    for operator in manifest['validators']:
        name = operator['operator_id']
        need(operator['node_config'] == f'validators/{name}/node.json'
             and operator['engine_home'] == f'validators/{name}/comet-home'
             and operator['native_guard_directory'] == f'validators/{name}/native-guard', 'FIXED_OPERATOR_PATHS')
        configs[name] = immutable_json(run, manifest, operator['node_config'], 1024**2)
        relative = f'validators/{name}/comet-home/config/config.toml'
        raw = read(run / relative, 1024**2)
        need(sha(raw) == manifest['immutable_files_sha256'].get(relative), 'NATIVE_CONFIG_PIN')
        settings[name] = tomllib.loads(raw.decode())
    route_path = Path(value['route_plan'])
    need(route_path.is_relative_to(run) and route_path.name == 'namespace-routes.json', 'RUN_ROUTE_SIDECAR')
    raw = read(route_path, 1024**2)
    need(sha(raw) == value['route_plan_sha256'], 'ROUTE_PLAN_PIN')
    routes = route_join(value, manifest, generated, original, descriptor, configs, settings, parsed(raw, 1024**2))
    profile = mod('lab').profile_artifact_hashes(REPO / 'artifacts', REPO / 'Cargo.lock')
    profile_shape(value['profile_identity'], profile, PINS['cec-lab'])
    for name in PROFILE_FILES:
        raw = read(run / 'profile' / name, 8 * 1024**2)
        need(sha(raw) == profile[name] == manifest['immutable_files_sha256'].get('profile/' + name), 'RUN_PROFILE_BYTES')
    qualified_build(value, manifest)
    return manifest, routes


def headroom():
    text = mod('exec').small('/proc/meminfo', 65536).decode('ascii')
    values = dict(line.split(':', 1) for line in text.splitlines() if ':' in line)
    available = values['MemAvailable'].split()
    need(len(available) == 2 and available[1] == 'kB' and available[0].isdigit(), 'HOST_RAM_READBACK')
    amount = int(available[0]) * 1024
    need(amount >= 48 * 1024**3, 'HOST_RAM_HEADROOM')
    return {'mem_available_bytes': amount, 'job_budget_bytes': 32 * 1024**3, 'reserved_headroom_bytes': 16 * 1024**3}


def prepare(input_path, input_sha256, source_sha256, *, contract=SMOKE_CONTRACT):
    global PLAN, DIRECTORY, CONTRACT
    contract = runtime_contract(contract)
    origin = now_ns()
    need(hexdigest(input_sha256) and hexdigest(source_sha256), 'CALLER_PINS')
    need(SELF == REPO / 'scripts' / SELF.name and sha(read(SELF, SOURCE_LIMIT, False)) == source_sha256, 'CONTROLLER_SOURCE_PIN')
    raw = read(input_path, 2 * 1024**2)
    need(sha(raw) == input_sha256, 'INPUT_PIN')
    value = parsed(raw, 2 * 1024**2)
    input_shape(value, contract)
    need(value['source_sha256'][SELF.name] == source_sha256, 'INPUT_CONTROLLER_PIN')
    load_modules(REPO / 'scripts')
    need(mod('lab').ROOT == REPO, 'CANONICAL_LAB_REPOSITORY')
    group = mod('exec').cgroup()
    base = Path('/sys/fs/cgroup') / group.lstrip('/')
    resources = {'cgroup': group, 'cpus': sorted(os.sched_getaffinity(0)),
                 'memory_max_bytes': int(mod('exec').small(base / 'memory.max', 64)),
                 'tasks_max': int(mod('exec').small(base / 'pids.max', 64))}
    need(resources['cpus'] == value['cpus'] and resources['memory_max_bytes'] == 32 * 1024**3,
         'DECLARED_NATIVE_RESOURCE_CONTRACT')
    before = mod('forwarder').checked_resources(resources)
    ram = headroom()
    manifest, routes = joined_public_run(value)
    run = Path(value['run'])
    need(not any((run / name).exists() for name in ('LOCAL-APP-TEST.json', 'INIT-FAILED.json', 'native-peer-proxies.json')),
         'REFERENCE_FRESH_RUN_REQUIRED')
    for image in value['tool_images'].values():
        path = Path(image['path'])
        need(path.is_relative_to(REPO / '.local'), 'PRIVATE_TOOL_IMAGE_LOCATION')
        private_dir(path.parent)
        fd, _ = mod('exec').verified_executable(path, image['sha256'], time.monotonic() + 10)
        try:
            need(os.fstat(fd).st_size == image['bytes'], 'TOOL_IMAGE_SIZE')
        finally:
            os.close(fd)
    need(now_ns() < origin + 90 * 10**9, 'PREPARATION_DEADLINE')
    private_dir(run / 'evidence')
    DIRECTORY = run / 'evidence' / contract.directory_name
    DIRECTORY.mkdir(mode=0o700)  # Exists => retain failure; never retry the same lineage.
    (DIRECTORY / 'source').mkdir(mode=0o700)
    for name, expected in value['source_sha256'].items():
        source = read(REPO / 'scripts' / name, SOURCE_LIMIT, False)
        need(sha(source) == expected, 'SOURCE_SNAPSHOT_CHANGED')
        new_file(DIRECTORY / 'source' / name, source)
    new_file(DIRECTORY / 'input.json', raw)
    plan = {'schema': contract.schema, 'directory': str(DIRECTORY),
            'input': value, 'input_sha256': input_sha256, 'routes': routes,
            'uid': os.getuid(), 'gid': os.getgid(), 'clock': clock(), 'host_namespaces': namespaces(),
            'resources': resources, 'origin_ns': origin, 'work_deadline_ns': origin + contract.work_seconds * 10**9,
            'stop_deadline_ns': origin + (contract.work_seconds + STOP_SECONDS) * 10**9,
            'scope': contract.scope, 'host_ram_before': ram}
    if contract.benchmark_sha256 is not None:
        plan['benchmark_sha256'] = contract.benchmark_sha256
    raw_plan = encoded(plan)
    new_file(DIRECTORY / 'runtime-plan.json', raw_plan)
    PLAN, CONTRACT = {**plan, 'plan_sha256': sha(raw_plan)}, contract
    save('owner.json', {'schema': 'cec-ironwood-namespace-output-owner-v1', 'run_id': value['run_id'],
                        'manifest_sha256': value['manifest_sha256'], 'input_sha256': input_sha256,
                        'canonical_directory': str(DIRECTORY), 'outer': process(os.getpid()), 'clock': clock()})
    return before


def read_runtime_plan(directory, expected, *, contract=SMOKE_CONTRACT):
    """Validate an exact freeze without installing globals or claiming entry authority."""
    contract = runtime_contract(contract)
    private_dir(directory)
    need(directory.name == contract.directory_name and directory.parent.name == 'evidence'
         and directory.parent.parent.parent == REPO / '.local/runs', 'FIXED_RUNTIME_DIRECTORY')
    raw = read(directory / 'runtime-plan.json', RESULT_LIMIT)
    need(sha(raw) == expected, 'RUNTIME_PLAN_PIN')
    plan = parsed(raw, RESULT_LIMIT)
    need(type(plan) is dict, 'RUNTIME_PLAN_FIELDS')
    fields = {'schema', 'directory', 'input', 'input_sha256', 'routes', 'uid', 'gid', 'clock', 'host_namespaces',
              'resources', 'origin_ns', 'work_deadline_ns', 'stop_deadline_ns', 'scope', 'host_ram_before'}
    if contract.benchmark_sha256 is not None:
        fields.add('benchmark_sha256')
        need(plan.get('benchmark_sha256') == contract.benchmark_sha256
             and sha(read(directory / 'benchmark-input.json', 65536)) == contract.benchmark_sha256,
             'RETAINED_BENCHMARK_PIN')
    need(type(plan) is dict and set(plan) == fields and plan['schema'] == contract.schema
         and plan['directory'] == str(directory) and plan['scope'] == contract.scope, 'RUNTIME_PLAN_FIELDS')
    value = plan['input']
    input_shape(value, contract)
    need(all(integer(plan[name], 1, 2**64 - 1) for name in ('origin_ns', 'work_deadline_ns', 'stop_deadline_ns'))
         and plan['origin_ns'] <= now_ns()
         and plan['work_deadline_ns'] == plan['origin_ns'] + contract.work_seconds * 10**9
         and plan['stop_deadline_ns'] == plan['origin_ns'] + (contract.work_seconds + STOP_SECONDS) * 10**9
         and clock() == plan['clock'], 'RUNTIME_CLOCK')
    need(str(directory.parent.parent) == value['run'], 'RUNTIME_RUN_CONTEXT')
    input_raw = read(directory / 'input.json', 2 * 1024**2)
    need(sha(input_raw) == plan['input_sha256'] and parsed(input_raw) == value, 'RETAINED_INPUT_PIN')
    for name, expected_source in value['source_sha256'].items():
        need(sha(read(directory / 'source' / name, SOURCE_LIMIT)) == expected_source, 'RETAINED_SOURCE_PIN')
    need(sha(read(SELF, SOURCE_LIMIT)) == value['source_sha256'][SELF.name], 'RETAINED_CONTROLLER_PIN')
    return {**plan, 'plan_sha256': expected}


def context_from_plan(directory, expected, *, contract=SMOKE_CONTRACT):
    global DIRECTORY, PLAN, CONTRACT
    plan = read_runtime_plan(directory, expected, contract=contract)
    DIRECTORY, PLAN, CONTRACT = directory, plan, contract
    load_modules(directory / 'source')
    need(mod('lab').ROOT == REPO, 'CANONICAL_LAB_REPOSITORY')
    mod('routing').validate_route_plan(plan['routes'], plan['routes']['context'], plan['routes']['roster'])
    need(mod('exec').cgroup() == plan['resources']['cgroup'], 'RUNTIME_CGROUP')
    mod('forwarder').checked_resources(plan['resources'])
    remaining()


@contextlib.contextmanager
def driver_signal_policy(common):
    """Compose the topology stop bit with the exact frozen supervisor handlers."""
    global STOP, DRIVER_COMMON
    need(CONTRACT.kind == 'concurrent' and type(common) is types.ModuleType,
         'DRIVER_SIGNAL_RUNTIME')
    path = DIRECTORY / 'source/cec-bench-closed-loop.py'
    need(Path(common.__file__) == path and sha(read(path, SOURCE_LIMIT))
         == CONTRACT.extra_sources['cec-bench-closed-loop.py'], 'DRIVER_SIGNAL_SOURCE')
    critical = {signal.SIGTERM, signal.SIGINT, signal.SIGALRM}
    need(len(os.listdir('/proc/self/task')) == 1 and not STOP and DRIVER_COMMON is None
         and common.TERMINATION_REQUESTED is None
         and common.CLEANUP_DEPTH == 0, 'DRIVER_SIGNAL_CONTEXT')
    need(all(signal.getsignal(number) is stopped_signal for number in critical), 'TOPOLOGY_SIGNAL_POLICY')
    original_mask = signal.pthread_sigmask(signal.SIG_BLOCK, critical)
    installed = False
    try:
        need(not original_mask.intersection(critical), 'CRITICAL_SIGNAL_BLOCKED')
        installed = True
        for number in critical:
            signal.signal(number, common.request_termination)
        DRIVER_COMMON = common
        signal.pthread_sigmask(signal.SIG_SETMASK, original_mask)
        yield
    finally:
        signal.pthread_sigmask(signal.SIG_BLOCK, critical)
        try:
            if installed:
                STOP = STOP or common.TERMINATION_REQUESTED is not None
                for number in critical:
                    signal.signal(number, stopped_signal)
            DRIVER_COMMON = None
        finally:
            signal.pthread_sigmask(signal.SIG_SETMASK, original_mask)


def closed_census(own_pid):
    """Exact retained terminal identities plus live service census, without adopting any PID."""
    paths = sorted(DIRECTORY.glob('terminal-*.json'))
    need(len(paths) <= 1024, 'TERMINAL_CENSUS_BOUND')
    rows, seen = [], set()
    for path in paths:
        row = parsed(read(path, MESSAGE_LIMIT), MESSAGE_LIMIT)
        need(integer(row.get('pid'), 1, 2**31 - 1) and integer(row.get('start_ticks'), 1, 2**64 - 1)
             and row.get('boot_id') == PLAN['clock']['boot_id'] and row.get('reaped') is True,
             'TERMINAL_IDENTITY_INCOMPLETE')
        key = row['pid'], row['start_ticks']
        need(key not in seen, 'TERMINAL_IDENTITY_DUPLICATE')
        seen.add(key)
        try:
            actual = process(row['pid'])
        except FileNotFoundError:
            absent = True
        else:
            absent = actual['start_ticks'] != row['start_ticks']
        need(absent, 'OWNED_TERMINAL_IDENTITY_PRESENT')
        rows.append({'pid': row['pid'], 'start_ticks': row['start_ticks'], 'boot_id': row['boot_id'],
                     'label': row['label'], 'exit_code': row['exit_code'], 'identity_absent': absent})
    originals = sorted(DIRECTORY.glob('process-*.json'))
    need(len(originals) == len(paths), 'MISSING_TERMINAL_PROCESS_RECORD')
    for path in originals:
        row = parsed(read(path, MESSAGE_LIMIT), MESSAGE_LIMIT)
        need((row['pid'], row['start_ticks']) in seen, 'MISSING_TERMINAL_IDENTITY')
    # The RAM wrapper ancestors are caller-owned and still live. Bind them by
    # the recorded outer ancestry, not a guessed path/name or unrestricted set.
    group = Path('/sys/fs/cgroup') / PLAN['resources']['cgroup'].lstrip('/')
    current = {int(v) for v in mod('exec').small(group / 'cgroup.procs', 65536).split()}
    allowed, pid = {own_pid}, os.getppid()
    for _ in range(12):
        if pid <= 1 or pid not in current:
            break
        allowed.add(pid)
        pid = process(pid)['parent_pid']
    need(current <= allowed, 'UNOWNED_OR_UNREAPED_SERVICE_PROCESS')
    return {'identities': rows, 'identities_absent': len(rows), 'live_cgroup_pids': sorted(current),
            'only_outer_and_wrapper_ancestors_live': True,
            'identity_census_scope': 'All children directly launched by these controllers/holders; transient application-owned native observer children are not separately sampled.',
            'external_unit_and_cgroup_absence': 'REQUIRED_AFTER_WRAPPER_EXIT'}


def outer(input_path, input_sha256, source_sha256):
    before = prepare(input_path, input_sha256, source_sha256)
    result = {'schema': 'cec-ironwood-native-namespace-smoke-v1', 'status': 'FAIL', 'scope': SCOPE,
              'run_id': PLAN['input']['run_id'], 'mode': PLAN['input']['mode'], 'input_sha256': input_sha256,
              'controller_sha256': source_sha256, 'resources_before': before, 'failure_codes': []}
    try:
        image = PLAN['input']['tool_images']['unshare']
        fd, _ = mod('exec').verified_executable(Path(image['path']), image['sha256'], time.monotonic() + remaining(5))
        python_image = PLAN['input']['tool_images']['python']
        python_fd = None
        try:
            python_fd, expected_image = mod('exec').verified_executable(Path(python_image['path']), python_image['sha256'],
                                                                       time.monotonic() + remaining(5))
            argv = [image['path'], '--user', '--net', '--map-current-user', '--keep-caps', *inner_args('--coordinator')]
            item = retain('client-coordinator', argv, pass_fds=(fd,), image_fd=fd, interactive=True)
            ready = item['line'].receive(10)
            actual = owned_identity(item, True)
            current_image = os.stat(f'/proc/{item["child"].pid}/exe')
            need(ready['status'] == 'COORDINATOR_READY' and ready['process']['pid'] == item['child'].pid
                 and ready['process']['start_ticks'] == actual['start_ticks'] == item['record']['start_ticks']
                 and namespaces(item['child'].pid) == ready['namespace']
                 and ready['namespace']['net'] != PLAN['host_namespaces']['net']
                 and ready['namespace']['user'] != PLAN['host_namespaces']['user'], 'COORDINATOR_EXEC_CONTEXT')
            need((current_image.st_dev, current_image.st_ino) == (expected_image['device'], expected_image['inode'])
                 and os.path.samestat(os.fstat(python_fd), Path(python_image['path']).lstat())
                 and os.readlink(f'/proc/{item["child"].pid}/exe') == python_image['path']
                 and mod('exec').small(f'/proc/{item["child"].pid}/cmdline')
                 == b'\0'.join(a.encode() for a in inner_args('--coordinator')) + b'\0', 'COORDINATOR_EXEC_IMAGE')
            save('coordinator-exec.json', {'process': actual, 'namespace': ready['namespace'], 'image': expected_image})
            item['line'].send({'op': 'go'})
        finally:
            os.close(fd)
            if python_fd is not None:
                os.close(python_fd)
        # The child has its own work + stop envelope. Outer continues observing
        # through the stop envelope, while the independent service caps the tree.
        while not exit_observed(item):
            need(now_ns() < PLAN['stop_deadline_ns'], 'COORDINATOR_TERMINAL_DEADLINE')
            check_logs()
            if STOP:
                send_signal(item, signal.SIGTERM)
            time.sleep(0.05)
        code = reap(item, time.monotonic() + remaining(2, True))
        inner = parsed(read(DIRECTORY / 'isolated-result.json', RESULT_LIMIT))
        need(not STOP and code == 0 and inner['status'] == 'PASS' and inner['run_id'] == result['run_id']
             and inner['mode'] == result['mode'] and inner['input_sha256'] == input_sha256, 'ISOLATED_NATIVE_SMOKE_FAILED')
        # Exact public allowlist: raw history, monetary amounts, private journals,
        # daemon output and arbitrary endpoint objects never enter this result.
        result.update(signed_h2=inner['signed_h2'], accounting=inner['accounting'],
                      quiet_interval=inner['quiet_interval'], daemon_exits_zero=True,
                      native_history_preserved=True, active_profile='CEC-IRONWOOD-V3',
                      route_listeners=68, participant_forwarders=5, network_namespaces=6,
                      census=closed_census(os.getpid()), status='PASS')
    except BaseException as error:
        result['failure_codes'].append(failure_code(error))
    finally:
        begin_cleanup()
        cleanup = close_all()
        save('outer-cleanup-private.json', cleanup)
        if not all(row.get('reaped') and row.get('identity_absent') for row in cleanup):
            result['status'] = 'FAIL'
            result['failure_codes'].append('OUTER_CHILD_CLEANUP_INCOMPLETE')
        if any(row.get('cleanup_error') for row in cleanup):
            result['status'] = 'FAIL'
            result['failure_codes'].append('OWNED_CHILD_CLEANUP_FAILED')
        try:
            result['resources_after'] = mod('forwarder').checked_resources(PLAN['resources'])
        except BaseException:
            result['resources_after'] = None
            result['status'] = 'FAIL'
            result['failure_codes'].append('RESOURCE_CLOSEOUT_UNAVAILABLE')
        save('result.json', result)
    print(json.dumps({'status': result['status'], 'run_id': result['run_id'],
                      'mode': result['mode'], 'result': str(DIRECTORY / 'result.json'), 'scope': SCOPE}, sort_keys=True))
    return 0 if result['status'] == 'PASS' else 1


def main():
    global AUXILIARY, CALL_DEADLINE_NS
    os.umask(0o077)
    install_signals()
    arguments = sys.argv[1:]
    if len(arguments) == 6 and arguments[0] == '--input' and arguments[2] == '--input-sha256' and arguments[4] == '--source-sha256':
        return outer(Path(arguments[1]), arguments[3], arguments[5])
    need(len(arguments) >= 3 and arguments[0] in ('--coordinator', '--holder', '--tool', '--probe'), 'CONTROLLER_ARGUMENTS')
    mode, directory, expected, *rest = arguments
    requested_deadline = None
    if len(rest) >= 2 and rest[-2] == '--work-deadline-ns':
        need(re.fullmatch('[1-9][0-9]{0,19}', rest[-1]) is not None, 'HELPER_DEADLINE_ARGUMENT')
        requested_deadline, rest = int(rest[-1]), rest[:-2]
    AUXILIARY = mode in ('--holder', '--tool')
    context_from_plan(Path(directory), expected)
    if requested_deadline is not None:
        need(mode in ('--holder', '--tool', '--probe') and now_ns() < requested_deadline <= PLAN['work_deadline_ns'],
             'HELPER_WORK_DEADLINE')
        CALL_DEADLINE_NS = requested_deadline
    if mode == '--coordinator':
        need(not rest, 'COORDINATOR_ARGUMENTS')
        return coordinator()
    if mode == '--holder':
        need(len(rest) == 1, 'HOLDER_ARGUMENTS')
        holder(rest[0])
    elif mode == '--tool':
        need(2 <= len(rest) <= 16, 'TOOL_ARGUMENTS')
        tool_main(rest[0], rest[1:])
    else:
        need(len(rest) == 4 and all(re.fullmatch('[1-9][0-9]{0,9}', item) for item in rest[1:3])
             and all(3 <= int(item) < 2**31 for item in rest[1:3]) and rest[1] != rest[2], 'PROBE_ARGUMENTS')
        probe_main(rest[0], int(rest[1]), int(rest[2]), rest[3])
    return 0


if __name__ == '__main__':
    try:
        sys.exit(main())
    except BaseException as error:
        if isinstance(error, SystemExit):
            raise
        # Failure details stay in owner-only evidence when available. No raw
        # native exception/path/command output is printed, even before prepare.
        code = failure_code(error) if len(MODULES) == len(PINS) else 'NAMESPACE_SMOKE_REFUSED'
        if type(error) is Failure and re.fullmatch('[A-Z][A-Z0-9_]{1,79}', str(error)):
            code = str(error)
        print(json.dumps({'status': 'FAIL', 'error': code}), file=sys.stderr)
        sys.exit(1)
