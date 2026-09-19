#!/usr/bin/env python3
"""Dedicated bounded publication experiments; explicit pinned service entry.

The caller freezes this source, the publication-only runtime contract, actual
entry/namespace ownership and fixture provenance before compose(). CLI entry requires explicit source/input/template pins; helper modes remain narrow. No smoke/concurrent workload switch,
source discovery, retry, submission, route mutation or acceptance promotion.
"""
from __future__ import annotations

import base64
import contextlib
import hashlib
import fcntl
import threading
import os
from pathlib import Path
import re
import signal
import socket
import sys
import time
import types

SELF = Path(__file__).resolve()
BASE_SHA = '961a8cd1c961b029cde757cafa4f969c2e04b331f1ffdde28de210bb9e27a61d'
PINS = {'cec-net-delivery-gate.py': '99b2904bbb580c45508df1cb6908e570895c75a2a83374c96ae9f02be7326cda',
        'cec-publication-delivery-adapter.py': '06aec5752cd102c326eaf06d5962b35f4f78ea55ec936a7f9aadc931ea73f2f1',
        'cec-publication-recovery-observer.py': '39dda1073019d5d070229f2b0d634403b117ad327ba3b3bdf7b31383b1d75653',
        'cec-publication-artifact-transport.py': 'a865e426631e79ed1f4fff9f61fcaafc866e73ed00037751bacff7b0e42fbbf7'}
ORIGINAL = 'crates/cec-lab/tests/publication_availability.py'
FIXTURE_VALIDATOR = 'crates/cec-lab/tests/ironwood_publication_conflict.py'
HELD_INPUTS = {ORIGINAL: '10bb587e5924850ff0be8c474386c502f797772779828e089fbb8f81edf725cb',
    FIXTURE_VALIDATOR: '83fbd358cdf3e3c71a0b09f46f0429b2061f0edb5769601dab5fbcba24788559'}
COLLECTOR_INPUTS = {
    'scripts/cec-collector-loss-lifecycle.py': '9c2d561d9fb0e43ab79b4886af953c4d9e19205b676fee56a7332bed8d47c3e7',
    'scripts/cec-collector-loss-restart.py': 'f8ea0c274ae0670d6d6a302601abdc704a2bee26da48e2d97c7bc25ad988ffcb',
    'scripts/cec-collector-loss-session.py': '7f817bb9df02936cb90ef3e37b26ac78b82f95a51b5664e7dff80a45b149fa98',
    'scripts/cec-publication-collector-client.py': 'effffbcdb4666e3e3adf87d4652ed9c04f3a55a6557a9ccb4799a8f17a2a9e4c'}
CASE_SCHEMAS = {
    'cec-publication-namespace-template-v1': ('cec-publication-namespace-freeze-v1', 'publication-r1'),
    'cec-collector-loss-namespace-template-v1': ('cec-collector-loss-namespace-freeze-v1', 'collector-loss')}
FIXTURE_BUILD_SHA = '5ece27e7317c1967f8cb432f0263c038b552f0821d5762926393bba41486cef7'
RUNTIME_BUILD_SHA = '410eb020db3f65815e8bc65607656590abfffcfb3729fb3ac42c8b17b85ea30d'
HELPER_SHA = 'e8f5168aae3c403dbcf3b192db6a1ff3e776b35b833aae55402e13d077f8a720'
RUNTIME_COMMIT = 'c61952eca6a9b56c08c7769df664a8367a33ad12'
# Actual canonical v3 component build; live collector acceptance is separate.
# Historical fixture02 is never a collector execution fallback.
COLLECTOR_FIXTURE = {
    'source_commit': 'faede97e59df9e7528d1bc30754b6c04a71acf6a',
    'source_sha256': 'd455e5a20ec8fe21ca185473eba7707d4e7f1923c01deef8fa2b8377ff23a22d',
    'build_sha256': '5614d6f502e3891223ea103f4c2be214bd2d80523634ffd6350b8bf49b1fe67e',
    'helper_sha256': '8d320a04a68bab7ee7843e5f4f4fe8fc8052c5f8c839a27c2a78a95022a1be3e'}
COLLECTOR_FIXTURE_SOURCE = 'crates/cec-lab/examples/ironwood_publication_conflict_fixture.rs'
COLLECTOR_FIXTURE_SOURCE_SHA = 'd455e5a20ec8fe21ca185473eba7707d4e7f1923c01deef8fa2b8377ff23a22d'
NS = 10**9
CONTROL_MAX_CALLS = 4 * 4096 + 4 * 120 + 4 * 40 + 4  # checkpoints + H0 + readiness + verify health
CONTROL_MAX_BYTES = 2 * 1024**3
S = G = D = O = A = V = None


class Failure(Exception):
    pass


def need(ok, code):
    if not ok:
        raise Failure(code)


def collector_case(value):
    need(type(value) is dict and type(value.get('schema')) is str
         and value['schema'] in {r[0] for r in CASE_SCHEMAS.values()},
         'PUBLICATION_EXPLICIT_CASE_TAG')
    return value['schema'] == 'cec-collector-loss-namespace-freeze-v1'


def fixture_pins(value):
    if not collector_case(value):
        return {'source_commit':RUNTIME_COMMIT, 'source_sha256':None,
                'build_sha256':FIXTURE_BUILD_SHA, 'helper_sha256':HELPER_SHA}
    pins = COLLECTOR_FIXTURE
    need(type(pins) is dict and set(pins) == {'source_commit','source_sha256','build_sha256','helper_sha256'}
         and S.hexdigest(pins['source_commit'],40) and pins['source_commit'] != RUNTIME_COMMIT
         and pins['source_sha256'] == COLLECTOR_FIXTURE_SOURCE_SHA
         and S.hexdigest(pins['build_sha256']) and S.hexdigest(pins['helper_sha256']),
         'PUBLICATION_COLLECTOR_FIXTURE_NOT_FROZEN')
    return dict(pins)


def fixture_build_join(build, value):
    pins = fixture_pins(value)
    need(type(build) is dict, 'PUBLICATION_BUILD_HELPER_RUNTIME_JOIN')
    if not collector_case(value):
        need(build['schema'] == 'cec-ironwood-publication-conflict-helper-build-v2'
             and build['production_runtime_checkpoint'] == build['source_checkpoint'] == RUNTIME_COMMIT
             and build['binary']['sha256'] == HELPER_SHA and build['binary']['path'] == value['fixture_helper']['path']
             and build['qualified_runtime_source_reference'] == S.PLAN['input']['build_freeze'],
             'PUBLICATION_BUILD_HELPER_RUNTIME_JOIN')
        return build
    source = build.get('source_sha256')
    binary = build.get('binary')
    need(build.get('schema') == 'cec-ironwood-publication-conflict-helper-build-v3'
         and build.get('status') == 'COMPONENT_QUALIFIED_NATIVE_NOT_RUN'
         and build.get('native_execution') is False
         and build.get('production_runtime_checkpoint') == RUNTIME_COMMIT
         and build.get('source_checkpoint') == pins['source_commit']
         and build.get('qualified_runtime_source_reference') == S.PLAN['input']['build_freeze']
         and type(source) is dict and source.get(COLLECTOR_FIXTURE_SOURCE) == pins['source_sha256']
         and all(type(name) is str and name and not Path(name).is_absolute()
                 and '..' not in Path(name).parts and str(Path(name)) == name
                 and S.hexdigest(pin) for name,pin in source.items())
         and type(binary) is dict and set(binary) == {'path','sha256','bytes'}
         and binary['path'] == value['fixture_helper']['path'] and binary['sha256'] == pins['helper_sha256']
         and S.integer(binary['bytes'],4,S.mod('exec').MAX_EXECUTABLE),
         'PUBLICATION_COLLECTOR_BUILD_V3_JOIN')
    return build


def held_inputs(value):
    return {**HELD_INPUTS, **(COLLECTOR_INPUTS if collector_case(value) else {})}


def collector_session_type():
    modules = {}
    for name,pin in COLLECTOR_INPUTS.items():
        path = S.DIRECTORY/'publication-sources'/Path(name).name
        raw = S.read(path,S.SOURCE_LIMIT)
        need(S.sha(raw) == pin, 'PUBLICATION_HELD_SOURCE_CHANGED')
        modules[Path(name).name] = module(Path(name).name,raw,path)
    return modules['cec-collector-loss-session.py'].session_type(sys.modules[__name__],
        modules['cec-collector-loss-lifecycle.py'],modules['cec-publication-collector-client.py'],
        modules['cec-collector-loss-restart.py'])


def held(path, expected, maximum=512 * 1024):
    need(path.is_absolute() and path.resolve(strict=True) == path, 'PUBLICATION_CANONICAL_SOURCE')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        import stat
        need(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and 0 < before.st_size <= maximum,
             'PUBLICATION_SOURCE_BOUND')
        raw = bytearray()
        while len(raw) < before.st_size:
            chunk = os.read(fd, min(65536, before.st_size - len(raw)))
            need(chunk, 'PUBLICATION_SOURCE_TRUNCATED')
            raw.extend(chunk)
        identity = lambda row: (row.st_dev, row.st_ino, row.st_mode, row.st_uid, row.st_nlink,
                                row.st_size, row.st_mtime_ns, row.st_ctime_ns)
        need(not os.read(fd, 1) and identity(before) == identity(os.fstat(fd)) == identity(path.lstat())
             and (expected is None or hashlib.sha256(raw).hexdigest() == expected), 'PUBLICATION_SOURCE_PIN')
        return bytes(raw)
    finally:
        os.close(fd)


def module(name, raw, path):
    name = 'cec_publication_' + name.replace('-', '_').replace('.', '_')
    need(name not in sys.modules, 'PUBLICATION_MODULE_ONCE')
    result = types.ModuleType(name)
    result.__file__ = str(path)
    sys.modules[name] = result
    try:
        exec(compile(raw, str(path), 'exec'), result.__dict__)
    except BaseException:
        del sys.modules[name]
        raise
    return result


def bootstrap():
    global S, G, D, O, A
    S = module('runtime', held(SELF.parent / 'ironwood-native-namespace-smoke.py', BASE_SHA),
               SELF.parent / 'ironwood-native-namespace-smoke.py')
    modules = {name: module(name, held(SELF.parent / name, pin), SELF.parent / name) for name, pin in PINS.items()}
    G, D, O, A = [modules[name] for name in ('cec-net-delivery-gate.py', 'cec-publication-delivery-adapter.py',
        'cec-publication-recovery-observer.py', 'cec-publication-artifact-transport.py')]
    need(D.SOURCES['ironwood-native-namespace-smoke.py'] == BASE_SHA
         and D.SOURCES['cec-net-delivery-gate.py'] == PINS['cec-net-delivery-gate.py']
         and O.DELIVERY_SHA256 == PINS['cec-publication-delivery-adapter.py'], 'PUBLICATION_PIN_JOIN')
    return S.RuntimeContract('publication', extra_sources={**PINS, SELF.name: hashlib.sha256(held(SELF, None)).hexdigest()})


def freeze_shape(value, plan, controller_sha):
    fields = {'schema', 'runtime_plan_sha256', 'controller_sha256', 'run_id', 'manifest_sha256',
              'network_id', 'config_hash', 'profile_id', 'source_commit', 'sources',
              'fixture_build', 'fixture_helper', 'seed_input_sha256', 'entry_authority_sha256'}
    need(type(value) is dict and set(value) == fields and type(value['schema']) is str and value['schema'] in {r[0] for r in CASE_SCHEMAS.values()},
         'PUBLICATION_FREEZE_FIELDS')
    need(value['runtime_plan_sha256'] == plan['plan_sha256'] and value['controller_sha256'] == controller_sha
         and value['sources'] == {**PINS, 'ironwood-native-namespace-smoke.py': BASE_SHA,
                                 SELF.name: controller_sha, **held_inputs(value)}
         and value['run_id'] == plan['input']['run_id'] and value['manifest_sha256'] == plan['input']['manifest_sha256']
         and value['config_hash'] == plan['input']['config_hash_hex'] and value['profile_id'] == 'CEC-IRONWOOD-V3'
         and value['source_commit'] == RUNTIME_COMMIT and plan['input']['mode'] == 'cec', 'PUBLICATION_FREEZE_CONTEXT')
    need(S.hexdigest(value['network_id']) and S.hexdigest(value['seed_input_sha256'])
         and S.hexdigest(value['entry_authority_sha256']), 'PUBLICATION_FREEZE_HASHES')
    pins = fixture_pins(value)
    for key, expected in (('fixture_build', pins['build_sha256']), ('fixture_helper', pins['helper_sha256'])):
        row = value[key]
        need(type(row) is dict and set(row) == {'path', 'sha256'} and type(row['path']) is str
             and Path(row['path']).is_absolute() and '..' not in Path(row['path']).parts
             and row['sha256'] == expected, 'PUBLICATION_FROZEN_FIXTURE_REFERENCE')
    need(plan['input']['build_freeze']['sha256'] == RUNTIME_BUILD_SHA, 'PUBLICATION_RUNTIME_FREEZE11')
    return value


def prepare_freeze(raw, expected, seed_raw, entry_raw):
    """Create-only publication freeze after dedicated S.prepare; no launch.

    Caller independently pins raw input and entry authority. Never substitute a
    hash inferred from an unreviewed run/source. Runtime preparation stays under
    S's exact frozen native resource/identity validation.
    """
    global V
    need(S.CONTRACT.kind == 'publication' and type(raw) is bytes and S.sha(raw) == expected,
         'PUBLICATION_FREEZE_PIN')
    value = freeze_shape(S.parsed(raw, 65536), S.PLAN, S.CONTRACT.extra_sources[SELF.name])
    need(S.sha(seed_raw) == value['seed_input_sha256'] and S.sha(entry_raw) == value['entry_authority_sha256'],
         'PUBLICATION_PRIVATE_INPUT_PIN')
    source_dir = S.DIRECTORY / 'publication-sources'
    source_dir.mkdir(mode=0o700)
    for name, pin in held_inputs(value).items():
        source = held(S.REPO / name, pin)
        S.new_file(source_dir / Path(name).name, source)
    V = module('fixture_validator', S.read(source_dir / Path(FIXTURE_VALIDATOR).name, S.SOURCE_LIMIT),
               source_dir / Path(FIXTURE_VALIDATOR).name)
    V.validate_seed(S.parsed(seed_raw, 65536))
    pins = fixture_pins(value)
    build_raw = held(Path(value['fixture_build']['path']), pins['build_sha256'], 16 * 1024**2)
    build = fixture_build_join(S.parsed(build_raw,16 * 1024**2), value)
    helper = Path(value['fixture_helper']['path'])
    need(helper.is_relative_to(S.REPO / '.local'), 'PUBLICATION_PRIVATE_HELPER')
    fd, _ = S.mod('exec').verified_executable(helper, pins['helper_sha256'], time.monotonic() + S.remaining(10))
    try:
        if collector_case(value):
            need(os.fstat(fd).st_size == build['binary']['bytes'], 'PUBLICATION_COLLECTOR_HELPER_SIZE')
    finally:
        os.close(fd)
    for name, content in (('publication-freeze.json', raw), ('publication-seed-input.json', seed_raw),
                          ('publication-entry-authority.json', entry_raw)):
        S.new_file(S.DIRECTORY / name, content)
    return {'schema': 'cec-publication-prepared-v1', 'status': 'PREPARED_NATIVE_NOT_RUN', 'input_sha256': expected}


def entry_authority(raw, expected):
    need(S.sha(raw) == expected, 'PUBLICATION_ENTRY_PIN')
    value = S.parsed(raw, 65536)
    need(type(value) is dict and set(value) == {'schema', 'process', 'clock', 'cgroup', 'namespace',
         'runtime_plan_sha256', 'controller_sha256'} and value['schema'] == 'cec-publication-entry-authority-v1',
         'PUBLICATION_ENTRY_FIELDS')
    actual = S.process(os.getpid())
    need(value['process'] == {k: actual[k] for k in ('pid', 'start_ticks', 'parent_pid')}
         and value['clock'] == S.clock() and value['cgroup'] == S.PLAN['resources']['cgroup']
         and value['namespace'] == S.isolated() and value['runtime_plan_sha256'] == S.PLAN['plan_sha256']
         and value['controller_sha256'] == S.CONTRACT.extra_sources[SELF.name], 'PUBLICATION_EXACT_ENTRY_OWNER')
    return value


def load_freeze(expected):
    global V
    raw = S.read(S.DIRECTORY / 'publication-freeze.json', 65536)
    need(S.sha(raw) == expected, 'PUBLICATION_FREEZE_PIN')
    value = freeze_shape(S.parsed(raw, 65536), S.PLAN, S.CONTRACT.extra_sources[SELF.name])
    for name, pin in held_inputs(value).items():
        raw_source = S.read(S.DIRECTORY / 'publication-sources' / Path(name).name, S.SOURCE_LIMIT)
        need(S.sha(raw_source) == pin, 'PUBLICATION_HELD_SOURCE_CHANGED')
        if name == FIXTURE_VALIDATOR and V is None:
            V = module('fixture_validator', raw_source, S.DIRECTORY / 'publication-sources' / Path(name).name)
    seed = S.read(S.DIRECTORY / 'publication-seed-input.json', 65536)
    need(S.sha(seed) == value['seed_input_sha256'], 'PUBLICATION_SEED_CHANGED')
    V.validate_seed(S.parsed(seed, 65536))
    return value


def secondary(primary, error):
    if primary is None:
        return error
    primary.cec_secondary_errors = (*getattr(primary, 'cec_secondary_errors', ()), error)[:8]
    return primary


def close_item(item, until_ns, primary=None):
    try:
        if primary is not None:
            S.send_signal(item, signal.SIGKILL)
        with S.deadline_scope(until_ns):
            code = S.reap(item, until_ns / NS)
            need(primary is not None or code == 0, 'PUBLICATION_HELPER_EXIT')
            if primary is None and item.get('line') is not None:
                need(not item['line'].raw and not os.read(item['line'].reader, 65537), 'PUBLICATION_HELPER_TRAILING')
    except BaseException as error:
        primary = secondary(primary, error)
    finally:
        for stream in (item['stdout'], item['stderr'], item['child'].stdin, item['child'].stdout):
            try:
                if stream is not None and not stream.closed:
                    stream.close()
            except BaseException as error:
                primary = secondary(primary, error)
        if item['pidfd'] is not None:
            fd, item['pidfd'] = item['pidfd'], None
            try:
                os.close(fd)
            except BaseException as error:
                primary = secondary(primary, error)
    return primary


def schedule(arm_ns):
    """Controller declaration-arm is an actual retained monotonic observation.

    Gate's later internal ARMED time is a separate observation. Its interval is
    not called a full60-second block. No phase extends these frozen deadlines.
    """
    need(type(arm_ns) is int and arm_ns > 0, 'PUBLICATION_ARM_TIME')
    return {name: arm_ns + seconds * NS for name, seconds in {
        'arm_ns': 0, 'gate_ready_ns': 5, 'node_ready_ns': 45, 'pre_deadline_ns': 59,
        'release_ns': 60, 'release_observed_ns': 65, 'observation_end_ns': 125,
        'verify_end_ns': 155, 'replay_end_ns': 245, 'native_stop_ns': 290,
        'inspect_end_ns': 350, 'gate_end_ns': 360}.items()}


class Control:
    """Only existing read-only health/checkpoint/ABCI Info for startup/replay.

    Artifacts use the distinct raw Client; this parsed transport is never passed
    into Observer. All destinations come from the held roster.
    """
    def __init__(self, guard):
        need(type(guard) is A.Client, 'PUBLICATION_RAW_GUARD_REQUIRED')
        self.guard, self.sequence, self.retained, self.item = guard, 0, 0, None

    def request(self, address, body, *, timeout=2, info=False, deadline_ns=None):
        self.guard.check()
        need(type(info) is bool and type(timeout) in (int, float) and 0 < timeout <= 30
             and self.sequence < CONTROL_MAX_CALLS and self.retained + 32 * 1024**2 <= CONTROL_MAX_BYTES,
             'PUBLICATION_CONTROL_BOUND')
        need(address in [r['abci' if info else 'api'] for r in S.PLAN['routes']['roster']], 'PUBLICATION_CONTROL_ENDPOINT')
        if info:
            need(body == {'operation': 'abci_info'}, 'PUBLICATION_INFO_ONLY')
        else:
            S.public_request_operation(body, S.CONTRACT.checkpoint_limit)
        until = min(S.PLAN['work_deadline_ns'], S.CALL_DEADLINE_NS or S.PLAN['work_deadline_ns'],
                    S.now_ns() + int(timeout * NS),
                    deadline_ns if deadline_ns is not None else S.PLAN['work_deadline_ns'])
        need(until - S.now_ns() > 200_000_000, 'PUBLICATION_CONTROL_RESERVE')
        sequence = self.sequence
        self.sequence += 1
        value = {'schema': 'cec-publication-control-request-v1', 'sequence': sequence,
                 'runtime_plan_sha256': S.PLAN['plan_sha256'], 'deadline_ns': until,
                 'address': address, 'body': body, 'info': info,
                 'parent': {k: S.process(os.getpid())[k] for k in ('pid', 'start_ticks')},
                 'namespace': self.guard.holder['namespace']}
        raw = S.encoded(value, 2048)
        path = S.DIRECTORY / f'publication-control-{sequence:05}.json'
        S.new_file(path, raw)
        start, primary, response = len(S.OWNED), None, None
        try:
            with S.deadline_scope(until - 150_000_000):
                if self.item is None:
                    self.item = S.start_publication_client('publication-control-server', self.guard.holder,
                        self.guard.net_fd, self.guard.user_fd, '--control-server')
                    need(self.item['line'].receive(S.remaining(2)) == {'schema': 'cec-publication-control-ready-v1'},
                         'PUBLICATION_CONTROL_SERVER_READY')
                S.owned_identity(self.item, True)
                self.item['line'].send({'op': 'request', 'path': str(path), 'sha256': S.sha(raw), 'deadline_ns': until})
                reply = self.item['line'].receive(S.remaining(30))
                need(type(reply) is dict and set(reply) == {'schema', 'sequence', 'input_sha256', 'bytes', 'sha256'}
                     and reply['schema'] == 'cec-publication-control-response-v1'
                     and type(reply['sequence']) is int and reply['sequence'] == sequence
                     and reply['input_sha256'] == S.sha(raw), 'PUBLICATION_CONTROL_RESPONSE')
                response = S.read(S.DIRECTORY / f'publication-control-{sequence:05}.response', 32 * 1024**2)
                need(type(reply['bytes']) is int and len(response) == reply['bytes']
                     and S.sha(response) == reply['sha256'], 'PUBLICATION_CONTROL_RESPONSE_PIN')
                self.retained += len(response)
                self.guard.check()
                S.owned_identity(self.item, True)
        except BaseException as error:
            primary = error
        finally:
            if primary is not None:
                for item in ([self.item] if self.item is not None else S.OWNED[start:]):
                    primary = close_item(item, until, primary)
        if primary is not None:
            raise primary
        result = S.parsed(response, 32 * 1024**2)
        need(type(result) is dict and set(result) == {'value', 'reason'}, 'PUBLICATION_CONTROL_RESULT')
        if result['reason'] is not None:
            need(result['reason'] in {'API_CONNECTION_REFUSED', 'API_PREMATURE_EOF', 'API_DEADLINE',
                 'API_BUSY', 'API_UNAVAILABLE', 'API_NOT_READY', 'INFO_CONNECTION_REFUSED',
                 'INFO_PREMATURE_EOF', 'INFO_REQUEST_DEADLINE'}, 'PUBLICATION_CONTROL_REASON')
            raise S.Failure(result['reason'])
        need(type(result['value']) is dict, 'PUBLICATION_CONTROL_VALUE')
        return result['value']

    def close(self, until_ns):
        if self.item is None:
            return
        with S.deadline_scope(until_ns):
            self.item['line'].send({'op': 'stop'})
            need(self.item['line'].receive(S.remaining(2)) == {'schema': 'cec-publication-control-stopped-v1'},
                 'PUBLICATION_CONTROL_SERVER_STOP')
            error = close_item(self.item, until_ns)
            if error is not None:
                raise error

    def info(self, address, deadline_ns):
        return self.request(address, {'operation': 'abci_info'}, timeout=2, info=True, deadline_ns=deadline_ns)


def control_child(path, expected, authority):
    raw = S.read(path, 2048)
    need(S.sha(raw) == expected and path.parent == S.DIRECTORY
         and re.fullmatch(r'publication-control-[0-9]{5}\.json', path.name), 'PUBLICATION_CONTROL_INPUT')
    value = S.parsed(raw, 65536)
    need(type(value) is dict and set(value) == {'schema', 'sequence', 'runtime_plan_sha256', 'deadline_ns',
         'address', 'body', 'info', 'parent', 'namespace'}
         and value['schema'] == 'cec-publication-control-request-v1'
         and value['runtime_plan_sha256'] == S.PLAN['plan_sha256']
         and type(value['sequence']) is int and 0 <= value['sequence'] < CONTROL_MAX_CALLS
         and type(value['info']) is bool, 'PUBLICATION_CONTROL_FIELDS')
    need(type(authority) is S.PublicationClientAuthority, 'PUBLICATION_CONTROL_TYPED_AUTHORITY')
    own = authority.check()
    parent = S.process(os.getppid())
    bridge = S.parsed(S.read(S.DIRECTORY / 'namespace-bridge.json', 65536), 65536)
    need(value['parent'] == bridge['owner'] == {k: parent[k] for k in ('pid', 'start_ticks')}
         and parent['state'] not in ('Z', 'X') and value['namespace'] == own['namespace'] == S.namespaces(),
         'PUBLICATION_CONTROL_OWNER')
    need(value['address'] in [r['abci' if value['info'] else 'api'] for r in S.PLAN['routes']['roster']],
         'PUBLICATION_CONTROL_ENDPOINT')
    if value['info']:
        need(value['body'] == {'operation': 'abci_info'}, 'PUBLICATION_INFO_ONLY')
    else:
        S.public_request_operation(value['body'], S.CONTRACT.checkpoint_limit)
    with S.deadline_scope(value['deadline_ns']):
        result, reason = None, None
        try:
            until = (value['deadline_ns'] - 150_000_000) / NS
            result = S.request_info(value['address'], until, publication_authority=authority) if value['info'] else S.request(value['address'], value['body'], until, publication_authority=authority)
        except S.Failure as error:
            reason = S.transient_info(error) if value['info'] else S.transient_api(error)
            if reason is None:
                raise
        raw = S.encoded({'value': result, 'reason': reason}, 32 * 1024**2)
        S.new_file(S.DIRECTORY / f"publication-control-{value['sequence']:05}.response", raw, maximum=32 * 1024**2)
        print(S.encoded({'schema': 'cec-publication-control-response-v1', 'sequence': value['sequence'],
              'input_sha256': expected, 'bytes': len(raw), 'sha256': S.sha(raw)}).decode(), end='', flush=True)


def control_server(authority):
    """One retained read-only child; finite calls/storage, exact sequential input."""
    authority.check()
    channel = S.Line(0, 1)
    channel.send({'schema': 'cec-publication-control-ready-v1'})
    total = 0
    for sequence in range(CONTROL_MAX_CALLS + 1):
        request = channel.receive(S.remaining(1000))
        if request == {'op': 'stop'}:
            channel.send({'schema': 'cec-publication-control-stopped-v1'})
            return
        need(sequence < CONTROL_MAX_CALLS and type(request) is dict and set(request) == {'op', 'path', 'sha256', 'deadline_ns'}
             and request['op'] == 'request' and S.hexdigest(request['sha256']), 'PUBLICATION_CONTROL_SEQUENCE')
        path = S.DIRECTORY / f'publication-control-{sequence:05}.json'
        need(request['path'] == str(path) and total + 32 * 1024**2 <= CONTROL_MAX_BYTES,
             'PUBLICATION_CONTROL_STORAGE_BOUND')
        value = S.parsed(S.read(path, 65536), 65536)
        need(value['sequence'] == sequence and value['deadline_ns'] == request['deadline_ns'],
             'PUBLICATION_CONTROL_REQUEST_JOIN')
        with S.deadline_scope(request['deadline_ns']):
            control_child(path, request['sha256'], authority)
        total += (S.DIRECTORY / f'publication-control-{sequence:05}.response').stat().st_size
    raise Failure('PUBLICATION_CONTROL_CALL_BOUND')


def operations(held):
    class Operations(S.RetainedRunOperations):
        control = None
        def request(self, run, address, body, *, timeout=5):
            self.check(run)
            need(type(self.control) is Control, 'PUBLICATION_CONTROL_REQUIRED')
            result = self.control.request(address, body, timeout=timeout)
            self.check(run)
            return result
    return Operations(held)


class Session:
    """Concrete stages over caller-authenticated retained namespace ownership.

    Construct only after prepare_freeze and publication entry/topology. No
    callback stages or caller-supplied request function can replace production
    operations. Public tests exercise lower boundaries with labelled fixtures.
    """
    def __init__(self, freeze_sha, run, held, ops, holders, net_fds, user_fd, before, phases):
        self.value = load_freeze(freeze_sha)
        entry_authority(S.read(S.DIRECTORY / 'publication-entry-authority.json', 65536),
                        self.value['entry_authority_sha256'])
        need(S.CONTRACT.kind == 'publication' and tuple(holders) == S.ROLES
             and set(net_fds) == set(S.ROLES) and run.path == held.path
             and ops.run is run, 'PUBLICATION_SESSION_OWNERSHIP')
        held.assert_held(run)
        self.run, self.held, self.ops, self.phases = run, held, ops, phases
        self.holders, self.net_fds, self.user_fd, self.before = holders, net_fds, user_fd, before
        self.items, self.fixture_result, self.delivery, self.observer = [], None, None, None
        self.directory = S.DIRECTORY / 'publication-artifacts'
        self.directory.mkdir(mode=0o700)
        self.result = {'schema': 'cec-publication-namespace-result-v1', 'status': 'RUNNING',
            'native_R1_acceptance': 'NOT_CLAIMED', 'original': {'status': 'NOT_RUN'},
            'recovery': {'status': 'NOT_RUN'}, 'stages': {}, 'cleanup': []}

    def fixture(self, action, deadline):
        self.held.assert_held(self.run)
        seed = S.parsed(S.read(S.DIRECTORY / 'publication-seed-input.json', 65536), 65536)
        pre = None if self.fixture_result is None else self.fixture_result['pre_state_sha256']
        job = V.fixture_job(action, self.run, self.directory, seed, pre)
        path = self.directory / (action + '-job.json')
        S.new_file(path, S.encoded(job), 0o600)
        with S.deadline_scope(deadline):
            if action in ('seed', 'inspect'):
                need(all(i['record'].get('reaped') and i['record'].get('identity_absent')
                         and i['record'].get('exit_code') == 0 for i in self.items), 'PUBLICATION_OFFLINE_NATIVE_STOPPED')
                if action == 'inspect':
                    S.persisted_owned(self.run, self.items)
                self.phases.release_for_helper(action, self.run)
            raw, item = S.command('publication-fixture-' + action,
                [self.value['fixture_helper']['path'], '--input', str(path)], HELPER_SHA,
                min(120, max(1, int(S.remaining(120)))), maximum=65536, workers=1)
            need(item['record']['reaped'] and item['record']['identity_absent'] and item['record']['exit_code'] == 0,
                 'PUBLICATION_FIXTURE_TERMINAL')
            if action in ('seed', 'inspect'):
                held = self.phases.reacquire(action)
                # A fresh Run/operations/context owns each new lease. No trusted
                # object is rebound to an adopted/reopened lock descriptor.
                ops = operations(held)
                run = S.mod('lab').Run(held.path, context=S.mod('lab').RunContext(ops))
                need(run.manifest_hash == self.run.manifest_hash and run.manifest == self.run.manifest,
                     'PUBLICATION_PHASE_RUN_CHANGED')
                self.run, self.ops, self.held, S.RUN = run, ops, held, run
            S.new_file(self.directory / (action + '-helper.log'), raw, 0o600)
            value = S.parsed(S.read(Path(job['output']), 1024**2), 1024**2)
            pre_raw = S.read(self.directory / 'pre-state.json', 1024**2)
            V.validate_fixture_result(value, action, self.run, S.sha(pre_raw), self.fixture_result)
            need(item['record']['reaped'] and item['record']['identity_absent'] and item['record']['exit_code'] == 0,
                 'PUBLICATION_FIXTURE_TERMINAL')
        if action == 'seed':
            self.fixture_result = value
        return value

    def continuity(self):
        self.held.assert_held(self.run)
        S.daemons_live(self.run, self.items)
        self.delivery.live_children()
        S.check_logs()
        identities = []
        for item in self.items:
            row = S.owned_identity(item, True)
            identities.append({k: row[k] for k in ('pid', 'start_ticks', 'parent_pid')})
        for role, holder in self.holders.items():
            S.owned_identity(holder, True)
            need(S.namespaces(holder['child'].pid) == holder['namespace'], 'PUBLICATION_HOLDER_CONTINUITY')
            S.mod('exec').namespace_identity(self.net_fds[role], 'net', holder['namespace']['net'])
        return identities

    def ready(self, control, until):
        observations = {}
        with S.deadline_scope(until):
            started = S.now_ns()
            # Forty rounds are a request cap, not a four-second readiness
            # timeout. Spread them over the already-declared absolute window,
            # reserving four one-second requests plus retention slack at its end.
            last_round = max(started, until - 4 * NS - 250_000_000)
            for index in range(40):
                slot = started + (last_round - started) * index // 39
                while True:
                    delay = (slot - S.now_ns()) / NS
                    if delay <= 0:
                        break
                    time.sleep(S.remaining(min(.1, delay)))
                S.remaining()
                self.continuity()
                for operator in self.run.manifest['validators']:
                    role = operator['operator_id']
                    if role in observations:
                        continue
                    S.remaining()
                    try:
                        value = control.request(operator['api_address'], {'operation': 'get_health'}, timeout=1,
                                                deadline_ns=until)
                        good = S.health_context(value, self.run.manifest, S.PLAN['input']['profile_identity'])
                        need(type(value.get('reserve_count')) is int and value['reserve_count'] == 1,
                             'PUBLICATION_SEEDED_RESERVATION_COUNT')
                    except (OSError, S.Failure) as error:
                        if S.transient_api(error) is None:
                            raise
                        continue
                    if good:
                        observations[role] = {'observed_ns': S.now_ns(), 'health': value}
                if len(observations) == 4:
                    S.new_file(S.DIRECTORY / 'publication-native-readiness.json', S.encoded(observations), maximum=S.RESULT_LIMIT)
                    return observations
        raise Failure('PUBLICATION_NATIVE_READINESS_BOUND')

    def observe(self, deadlines, readiness, identities, control):
        pre_raw = S.read(self.directory / 'pre-state.json', 1024**2)
        pre = S.parsed(pre_raw, 1024**2)
        vote = next(row['publish_vote_hex'] for row in pre['members'] if row['operator'] == 'v000')
        need(type(vote) is str and len(vote) <= 2 * 65536 and re.fullmatch('[0-9a-f]+', vote), 'PUBLICATION_SEED_OWN_VOTE')
        seed = {'payment': S.read(self.directory / 'exact-payment.bin', 65536),
                'reservation_certificate': S.read(self.directory / 'exact-rc.bin', 65536),
                'publish_vote': bytes.fromhex(vote)}
        context = {k: self.value[k] for k in ('run_id', 'network_id', 'config_hash', 'profile_id',
                   'manifest_sha256', 'source_commit', 'runtime_plan_sha256')}
        context.update(route_plan_sha256=G.digest(S.PLAN['routes']), seed_state_sha256=S.sha(pre_raw),
            process_identity_sha256=S.sha(S.encoded(identities)), boot_id=S.PLAN['clock']['boot_id'],
            time_namespace=str(S.PLAN['clock']['time_namespace']))
        declaration = {'schema': 'cec-publication-recovery-input-v1', 'context': context,
            'sources': {'publication_availability.py': O.ORIGINAL_SHA256,
                'cec-publication-recovery-observer.py': PINS['cec-publication-recovery-observer.py'],
                'cec-publication-delivery-adapter.py': PINS['cec-publication-delivery-adapter.py']},
            'tx_id': self.fixture_result['tx_id_hex'], 'seed_sha256': {k: S.sha(v) for k, v in seed.items()},
            'pre_deadline_ns': deadlines['pre_deadline_ns'], 'release_ns': deadlines['release_ns'],
            'work_deadline_ns': deadlines['observation_end_ns']}
        raw = S.encoded(declaration)
        original = S.read(S.DIRECTORY / 'publication-sources/publication_availability.py', 65536)
        self.observer = O.Observer(original, raw, S.sha(raw), PINS['cec-publication-recovery-observer.py'],
            context, seed, S.DIRECTORY / 'publication-observation', control.guard.request)
        with self.observer:
            self.observer.pre_release()
            need(self.continuity() == identities, 'PUBLICATION_PRE_RELEASE_CONTINUITY')
            with S.deadline_scope(deadlines['release_observed_ns']):
                actual = self.delivery.await_release()
            need(actual['input_sha256'] == self.delivery.input_sha
                 and actual['context'] == S.PLAN['routes']['context']
                 and actual['scheduled_release_ns'] == deadlines['release_ns']
                 and actual['evidence_sha256'] == S.sha(self.delivery.release_evidence), 'PUBLICATION_ACTUAL_RELEASE_JOIN')
            rejection = self.delivery.require_post_readiness_failures(readiness['v000']['observed_ns'])
            need(self.continuity() == identities, 'PUBLICATION_RELEASE_CONTINUITY')
            self.result['release'] = {'adapter': actual, 'post_readiness_rejections': rejection,
                'actual_gate_interval_ns': actual['actual_release_ns'] - S.parsed(self.delivery.release_raw)['events'][0]['observed_ns']}
            mapped = {**actual, 'input_sha256': S.sha(raw), 'context': context}
            result = self.observer.post_release(mapped)
            need(self.continuity() == identities, 'PUBLICATION_POST_OBSERVATION_CONTINUITY')
            self.result['original'], self.result['recovery'] = result['original'], result['recovery']
            # Helper expects these exact names. Original observer writes them
            # directly; late recovery values remain separately identified.
            for role in S.VALIDATORS:
                for kind in ('payment', 'reservation_certificate', 'publish_vote'):
                    artifact = self.observer.seen.get((role, kind))
                    need(type(artifact) is bytes, 'PUBLICATION_VERIFIABLE_ARTIFACT_SET')
                    S.new_file(self.directory / f'api-{role}-{kind}.bin', artifact, 0o600)
            need(result['recovery']['status'] == 'PASS', 'PUBLICATION_RECOVERY_NOT_PASS')
        return result

    def execute(self):
        S.fresh_run(self.run)
        self.phases.create_marker(self.run)
        self.result['stages']['seed'] = self.fixture('seed', min(S.PLAN['work_deadline_ns'], S.now_ns() + 120 * NS))
        arm = S.now_ns()
        deadlines = schedule(arm)
        need(deadlines['gate_end_ns'] < S.PLAN['work_deadline_ns'], 'PUBLICATION_FROZEN_WORK_RESERVE')
        self.result['deadlines'] = deadlines
        S.new_file(S.DIRECTORY / 'publication-arm.json', S.encoded({'schema': 'cec-publication-declaration-arm-v1',
            'definition': 'Actual controller declaration-arm; gate internal ARMED is separately measured',
            'clock': S.clock(), 'deadlines': deadlines}))
        plan = S.PLAN['routes']
        declaration = {'schema': 'cec-publication-delivery-input-v1',
            'sources': {**D.SOURCES, D.NAME: PINS[D.NAME]}, 'runtime_plan_sha256': S.PLAN['plan_sha256'],
            'route_plan_sha256': G.digest(plan), 'context': plan['context'],
            'route_indices': [i for i, row in enumerate(plan['routes']) if row['namespace'] == 'v000'
                              and row['direction'] == 'egress' and row['service'] == 'cec_peer'],
            'clock': S.PLAN['clock'], 'start_ns': arm, 'ready_ns': deadlines['gate_ready_ns'],
            'release_ns': deadlines['release_ns'], 'end_ns': deadlines['gate_end_ns'], 'max_connections': 256}
        raw = S.encoded(declaration)
        self.delivery = D.DeliverySession(S, G, S.mod('forwarder'), S.mod('routing'), raw, S.sha(raw),
            PINS[D.NAME], self.before, self.net_fds, self.user_fd)
        with self.delivery:
            gate_ready = S.now_ns()
            need(gate_ready < deadlines['gate_ready_ns'], 'PUBLICATION_GATE_STARTUP_FIVE_SECONDS')
            self.result['gate_ready_observed_ns'] = gate_ready
            guard = A.Client(S, self.holders['client'], self.net_fds['client'], self.user_fd,
                             self.fixture_result['tx_id_hex'])
            control = self.ops.control = Control(guard)
            with S.deadline_scope(deadlines['node_ready_ns']):
                self.result['node_start_ns'] = S.now_ns()
                for operator in self.run.manifest['validators']:
                    S.start_daemon(self.run, operator, 'node', self.net_fds[operator['operator_id']], self.user_fd, self.items)
                pre_engine(self.run, self.items, self.holders, self.net_fds, self.user_fd, control)
                for operator in self.run.manifest['validators']:
                    S.start_daemon(self.run, operator, 'engine', self.net_fds[operator['operator_id']], self.user_fd, self.items)
                readiness = self.ready(control, deadlines['node_ready_ns'])
            identities = self.continuity()
            self.result['stages']['observation'] = self.observe(deadlines, readiness, identities, control)
            live = S.parsed(self.delivery.release_raw)
            need(arm <= live['events'][0]['observed_ns'] <= gate_ready <= self.result['node_start_ns']
                 and gate_ready - arm <= 5 * NS, 'PUBLICATION_GATE_ARM_BEFORE_NATIVE_START')
            self.result['stages']['artifact_verification'] = self.fixture('verify', deadlines['verify_end_ns'])
            with S.deadline_scope(deadlines['replay_end_ns']):
                self.continuity()
                replay = self.run.verify()
                need(replay['status'] == 'PASS' and replay['validators'] == 4
                     and replay['verified']['status'] == 'VERIFIED_SIGNED_FULL_REPLAY', 'PUBLICATION_FOUR_SIGNED_REPLAYS')
                self.result['stages']['signed_replay'] = replay
            control.close(deadlines['replay_end_ns'])
            with S.deadline_scope(deadlines['native_stop_ns']):
                self.continuity()
                S.daemon_stop(self.run, self.items, strict=True)
            self.result['stages']['normal_stop'] = {'status': 'STOPPED', 'ordinary_zero_exit': True}
            inspection = self.fixture('inspect', deadlines['inspect_end_ns'])
            need(replay['verified']['root_hex'] == inspection['root_hex']
                 and replay['verified']['tree_size'] == inspection['tree_size'], 'PUBLICATION_SIGNED_STOPPED_STATE_JOIN')
            self.result['stages']['inspection'] = inspection
            self.result['signed_prefix_height'] = replay['height']
            self.result['stopped_heights'] = {r['operator']: r['height'] for r in inspection['validators']}
            self.result['transport_requests'] = {'artifact_calls': guard.sequence, 'artifact_bytes': guard.retained,
                                                  'control_calls': control.sequence, 'control_bytes': control.retained}
        self.result['status'] = 'STAGES_COMPLETE_NO_NATIVE_ACCEPTANCE'
        if self.observer.original_error is not None:
            self.result['status'] = 'ORIGINAL_OBSERVER_FAIL'
            self.observer.require_original_pass()  # Same literal original error object, after ordinary closeout.
        return self.result


# Qualified topology algorithm copied from the reviewed namespace coordinator.
# No concurrent bootstrap, workload, source-census or entry authority is invoked.
def topology(holders, descriptors):
    """Populate caller-owned containers before any fallible readiness check."""
    own = S.isolated()
    need(socket.if_nameindex() == [(1, 'lo')], 'FRESH_BRIDGE_NAMESPACE')
    S.context_record('bridge', own, S.process(os.getpid()))
    user_fd = os.open('/proc/self/ns/user', os.O_RDONLY | os.O_CLOEXEC)
    descriptors.append(user_fd)
    net_fds = {}
    for role in S.ROLES:
        image = S.PLAN['input']['tool_images']['python']
        fd, pinned = S.mod('exec').verified_executable(Path(image['path']), image['sha256'],
                                                      time.monotonic() + S.remaining(5))
        try:
            item = S.retain('holder-' + role, S.inner_args('--holder', role), interactive=True,
                            image_fd=fd, pass_fds=(fd,))
        finally:
            os.close(fd)
        holders[role] = item
        ready = item['line'].receive(10)
        actual = S.owned_identity(item, True)
        need(type(ready) is dict and set(ready) == {'status', 'process', 'namespace'}
                and ready['status'] == 'READY' and ready['process']['pid'] == item['child'].pid
                and ready['process']['start_ticks'] == actual['start_ticks']
                and ready['namespace'] == S.namespaces(item['child'].pid)
                and ready['namespace']['user'] == own['user']
                and ready['namespace']['net'] != own['net'], 'HOLDER_EXEC_CONTEXT')
        actual_image = os.stat(f'/proc/{item["child"].pid}/exe')
        need((actual_image.st_dev, actual_image.st_ino) == (pinned['device'], pinned['inode'])
                and S.mod('exec').small(f'/proc/{item["child"].pid}/cmdline')
                == b'\0'.join(v.encode() for v in S.inner_args('--holder', role)) + b'\0', 'HOLDER_EXEC_IMAGE')
        fd = os.open(f'/proc/{item["child"].pid}/ns/net', os.O_RDONLY | os.O_CLOEXEC)
        descriptors.append(fd)
        net_fds[role] = fd
        S.mod('exec').namespace_identity(fd, 'net', ready['namespace']['net'])
        item['namespace'] = ready['namespace']
        S.context_record(role, ready['namespace'], actual)
    need(len({own['net'], *(item['namespace']['net'] for item in holders.values())}) == 6,
            'SIX_DISTINCT_NAMESPACES')
    S.save('topology-peers.json', {role: {'pid': item['child'].pid,
        'start_ticks': item['record']['start_ticks'], 'namespace': item['namespace']}
        for role, item in holders.items()})
    S.configure('bridge')
    for role in S.ROLES:
        need(S.call(holders[role], 'configure', 30) == {'status': 'CONFIGURED'}, 'HOLDER_CONFIGURE')
    return net_fds, user_fd



def pre_engine(run, items, holders, net_fds, user_fd, client):
    probes = []
    until = time.monotonic() + S.remaining(S.PROBE_SECONDS)
    for role in S.VALIDATORS:
        item = S.start_probe(role, holders[role], net_fds[role], user_fd)
        probes.append((role, item))
        need(item['line'].receive(10) == {'status': 'PROBE_READY', 'role': role,
                'namespace': holders[role]['namespace']}, 'PROBE_READY_CONTEXT')
        S.save('probe-holder-' + role + '-before-go.json',
               S.probe_holder(role, holders[role], net_fds[role], user_fd))
        item['line'].send({'op': 'go'})
    results = []
    for role, item in probes:
        ready = item['line'].receive(max(.001, until - time.monotonic()))
        row = next(row for row in S.PLAN['routes']['roster'] if row['operator_id'] == role)
        need(ready['status'] == 'ABCI_LISTENING' and ready['role'] == role
                and ready['namespace'] == holders[role]['namespace'] and ready['endpoint'] == row['abci']
                and S.integer(ready['attempts'], 1, 750), 'DIRECT_ABCI_PROBE_CONTEXT')
        S.save('probe-holder-' + role + '-after-result.json',
               S.probe_holder(role, holders[role], net_fds[role], user_fd))
        item['line'].send({'op': 'stop'})
        need(S.reap(item, time.monotonic() + S.remaining(3)) == 0, 'PROBE_EXIT')
        results.append(ready)
    S.fresh_node_heads(run, items, info_transport=client.info)
    for role in S.VALIDATORS:
        S.save('probe-holder-' + role + '-before-engines.json',
               S.probe_holder(role, holders[role], net_fds[role], user_fd))
    return results



def closure_summary(rows):
    """Bounded aggregate; full argv/terminal records stay in per-child files."""
    need(type(rows) is list and len(rows) <= 1536, 'PUBLICATION_CLOSEOUT_CENSUS')
    keys = ('label', 'pid', 'start_ticks', 'parent_pid', 'exit_code', 'reaped', 'identity_absent')
    result = [{key: row.get(key) for key in keys} for row in rows]
    need(len(S.encoded(result, 1024 * 1024)) <= 1024 * 1024, 'PUBLICATION_CLOSEOUT_JSON_BOUND')
    return result


# Qualified S.closed_census checks, with a publication-only total1536 cap.
def whole_tree_census():
    own_pid = os.getpid()
    """Exact retained terminal identities plus live service census, without adopting any PID."""
    need(S.CONTRACT.kind == 'publication', 'PUBLICATION_TREE_CONTRACT')
    paths = sorted(S.DIRECTORY.glob('terminal-*.json'))
    need(len(paths) <= 1536, 'TERMINAL_CENSUS_BOUND')
    rows, seen = [], set()
    for path in paths:
        row = S.parsed(S.read(path, S.MESSAGE_LIMIT), S.MESSAGE_LIMIT)
        need(S.integer(row.get('pid'), 1, 2**31 - 1) and S.integer(row.get('start_ticks'), 1, 2**64 - 1)
             and row.get('boot_id') == S.PLAN['clock']['boot_id'] and row.get('reaped') is True,
             'TERMINAL_IDENTITY_INCOMPLETE')
        key = row['pid'], row['start_ticks']
        need(key not in seen, 'TERMINAL_IDENTITY_DUPLICATE')
        seen.add(key)
        try:
            actual = S.process(row['pid'])
        except FileNotFoundError:
            absent = True
        else:
            absent = actual['start_ticks'] != row['start_ticks']
        need(absent, 'OWNED_TERMINAL_IDENTITY_PRESENT')
        rows.append({'pid': row['pid'], 'start_ticks': row['start_ticks'], 'boot_id': row['boot_id'],
                     'label': row['label'], 'exit_code': row['exit_code'], 'identity_absent': absent})
    originals = sorted(S.DIRECTORY.glob('process-*.json'))
    need(len(originals) == len(paths), 'MISSING_TERMINAL_PROCESS_RECORD')
    for path in originals:
        row = S.parsed(S.read(path, S.MESSAGE_LIMIT), S.MESSAGE_LIMIT)
        need((row['pid'], row['start_ticks']) in seen, 'MISSING_TERMINAL_IDENTITY')
    # The RAM wrapper ancestors are caller-owned and still live. Bind them by
    # the recorded outer ancestry, not a guessed path/name or unrestricted set.
    group = Path('/sys/fs/cgroup') / S.PLAN['resources']['cgroup'].lstrip('/')
    current = {int(v) for v in S.mod('exec').small(group / 'cgroup.procs', 65536).split()}
    allowed, pid = {own_pid}, os.getppid()
    for _ in range(12):
        if pid <= 1 or pid not in current:
            break
        allowed.add(pid)
        pid = S.process(pid)['parent_pid']
    need(current <= allowed, 'UNOWNED_OR_UNREAPED_SERVICE_PROCESS')
    need(len(S.encoded(rows, 1024 * 1024)) <= 1024 * 1024, 'PUBLICATION_TREE_JSON_BOUND')
    return {'identities': rows, 'identities_absent': len(rows), 'live_cgroup_pids': sorted(current),
            'only_outer_and_wrapper_ancestors_live': True,
            'identity_census_scope': 'All children directly launched by these controllers/holders; transient application-owned native observer children are not separately sampled.',
            'external_unit_and_cgroup_absence': 'REQUIRED_AFTER_WRAPPER_EXIT'}


@contextlib.contextmanager
def publication_lease(run, phase=None):
    need(phase in (None, 'fresh', 'live', 'stopped'), 'PUBLICATION_LEASE_PHASE')
    primary = None
    try:
        with S.lease(run) as held_lease:
            yield held_lease
    except BaseException as error:
        primary = error
        raise
    finally:
        try:
            S.new_file(S.DIRECTORY / ('publication-lease-terminal' + ('' if phase is None else '-' + phase) + '.json'), S.encoded({
                'schema': 'cec-publication-lease-terminal-v1',
                'status': 'CLOSED' if primary is None else 'FAIL',
                'stage_or_close_exception': primary is not None,
                'lease_close_exception': bool(getattr(primary, 'cec_lease_close_errors', ())) if primary else False}))
        except BaseException as error:
            if primary is None:
                raise
            secondary(primary, error)


class PublicationPhases:
    """Retained controller ownership across explicit offline-helper lock handoff.

    The separate run/lock descriptors are identity witnesses, never flocked or
    duplicated from the operational lease. Each operational acquisition creates
    a fresh HeldRunLease; each live RunContext is bound once to that new lease.
    """
    def __init__(self, path, *, collector_loss=False):
        need(type(collector_loss) is bool, 'PUBLICATION_PHASE_CASE')
        self._collector_loss = collector_loss
        self.path, self.pid, self.thread, self.clock = path, os.getpid(), threading.get_ident(), S.clock()
        self.active = self.context = None
        self.controller_fd = self.directory_fd = self.lock_fd = None
        self.state, self.marker_raw, self.process_raw = 'NEW', None, None

    @property
    def collector_loss(self):
        return self._collector_loss

    def __enter__(self):
        need(self.state == 'NEW' and self.path == Path(S.PLAN['input']['run']), 'PUBLICATION_PHASE_ENTRY')
        try:
            self.controller_path = S.DIRECTORY / 'publication-controller.lock'
            self.controller_raw = S.encoded({'schema': 'cec-publication-controller-owner-v1',
                'process': {k: S.process(self.pid)[k] for k in ('pid', 'start_ticks', 'parent_pid')},
                'clock': self.clock, 'runtime_plan_sha256': S.PLAN['plan_sha256'],
                'run_id': S.PLAN['input']['run_id'], 'manifest_sha256': S.PLAN['input']['manifest_sha256']})
            S.new_file(self.controller_path, self.controller_raw)
            self.controller_fd = os.open(self.controller_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
            fcntl.flock(self.controller_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.controller_info = os.fstat(self.controller_fd)
            self.directory_fd = os.open(self.path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
            self.directory_info = os.fstat(self.directory_fd)
            self.lock_fd = os.open('operation.lock', os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=self.directory_fd)
            self.lock_info = os.fstat(self.lock_fd)
            self.state = 'OWNED'
            self.check()
            self.acquire('fresh')
            return self
        except BaseException as error:
            self.__exit__(type(error), error, error.__traceback__)
            raise

    def check(self):
        need(self.state not in ('NEW', 'CLOSED') and self.pid == os.getpid()
             and self.thread == threading.get_ident() and self.clock == S.clock()
             and S.mod('exec').cgroup() == S.PLAN['resources']['cgroup'], 'PUBLICATION_PHASE_OWNER')
        need(S.identity(self.controller_info) == S.identity(os.fstat(self.controller_fd))
             == S.identity(self.controller_path.lstat()) and S.read(self.controller_path, 65536) == self.controller_raw,
             'PUBLICATION_CONTROLLER_OWNER_CHANGED')
        need(os.path.samestat(self.directory_info, os.fstat(self.directory_fd))
             and os.path.samestat(self.directory_info, self.path.lstat()), 'PUBLICATION_PHASE_RUN_REPLACED')
        need(S.identity(self.lock_info) == S.identity(os.fstat(self.lock_fd))
             == S.identity(os.stat('operation.lock', dir_fd=self.directory_fd, follow_symlinks=False)),
             'PUBLICATION_PHASE_LOCK_REPLACED')
        need(S.sha(S.read(self.path / 'manifest.json', 4 * 1024**2)) == S.PLAN['input']['manifest_sha256'],
             'PUBLICATION_PHASE_MANIFEST_CHANGED')
        if self.marker_raw is not None:
            need(S.read(self.path / 'PUBLICATION-CONFLICT-TEST.json', 65536) == self.marker_raw,
                 'PUBLICATION_PHASE_MARKER_CHANGED')

    def acquire(self, phase):
        self.check()
        need(self.active is None and self.context is None
             and (self.state, phase) in (('OWNED', 'fresh'), ('helper-seed', 'live'), ('helper-inspect', 'stopped')),
             'PUBLICATION_PHASE_ALREADY_HELD')
        context = publication_lease(types.SimpleNamespace(path=self.path), phase)
        held = context.__enter__()
        self.context, self.active, self.state = context, held, phase
        return held

    def create_marker(self, run):
        self.check()
        need(self.state == 'fresh' and self.marker_raw is None and self.active is not None,
             'PUBLICATION_MARKER_ONCE')
        self.active.assert_held(run)
        need(run.processes() == [] and not (self.path / 'LOCAL-APP-TEST.json').exists(), 'PUBLICATION_MARKER_FRESH_NATIVE')
        marker = {'schema': 'cec-publication-conflict-test-v0', 'run_id': run.manifest['run_id'],
                  'manifest_sha256': run.manifest_hash}
        self.marker_raw = S.encoded(marker)
        S.new_file(self.path / 'PUBLICATION-CONFLICT-TEST.json', self.marker_raw)
        self.check()

    def release_for_helper(self, action, run):
        self.check()
        need((action, self.state) in (('seed', 'fresh'), ('inspect', 'live'))
             and self.marker_raw is not None and self.active is not None, 'PUBLICATION_OFFLINE_PHASE_ORDER')
        self.active.assert_held(run)
        rows = run.processes()
        need((not rows if action == 'seed' else len(rows) == (10 if self.collector_loss else 8) and all(
            r.get('terminal') == 'EXIT_OBSERVED' and r.get('exit_code') == 0 for r in rows)),
            'PUBLICATION_OFFLINE_PROCESS_HISTORY')
        if action == 'inspect' and self.collector_loss:
            need(type(rows) is list and all(type(r) is dict
                 and type(r.get('exit_code')) is int and r['exit_code'] == 0
                 and S.integer(r.get('pid'),1,2**31-1)
                 and type(r.get('start_ticks')) is str and re.fullmatch('[1-9][0-9]{0,19}',r['start_ticks'])
                 and int(r['start_ticks']) < 2**64 and r.get('boot_id') == S.PLAN['clock']['boot_id']
                 for r in rows), 'PUBLICATION_COLLECTOR_TYPED_TERMINALS')
            need({(r.get('operator'),r.get('kind')) for r in rows[:8]}
                 == {(role,kind) for role in S.VALIDATORS for kind in ('node','engine')}
                 and [(r.get('operator'),r.get('kind')) for r in rows[8:]] == [('v001','node'),('v001','engine')]
                 and len({(r.get('pid'),r.get('start_ticks')) for r in rows}) == 10,
                 'PUBLICATION_COLLECTOR_TEN_RETAINED_IDENTITIES')
            retained = [item for item in S.OWNED if 'native_record' in item]
            need(len(retained) == 10 and [i['native_record'] for i in retained] == rows
                 and all(i['record'].get('label') == r['operator']+'-'+r['kind']
                     and i['record'].get('pid') == r['pid'] == i['child'].pid
                     and type(i['record'].get('start_ticks')) is int
                     and str(i['record']['start_ticks']) == r['start_ticks']
                     and i['record'].get('boot_id') == r['boot_id']
                     and i['record'].get('reaped') is True and i['record'].get('identity_absent') is True
                     and type(i['record'].get('exit_code')) is int and i['record']['exit_code'] == 0
                     and i['child'].returncode == 0 and not Path('/proc',str(r['pid'])).exists()
                     for i,r in zip(retained,rows)), 'PUBLICATION_COLLECTOR_OWNED_TERMINALS')
        self.process_raw = S.read(self.path / 'processes.json', S.RESULT_LIMIT)
        if self.collector_loss:
            need(S.parsed(self.process_raw,S.RESULT_LIMIT).get('processes') == rows,
                 'PUBLICATION_COLLECTOR_HISTORY_READBACK')
        context, self.context, self.active = self.context, None, None
        self.state = 'helper-' + action
        context.__exit__(None, None, None)
        self.check()
        S.new_file(S.DIRECTORY / ('publication-handoff-' + action + '.json'), S.encoded({
            'schema': 'cec-publication-offline-handoff-v1', 'action': action, 'observed_ns': S.now_ns(),
            'controller_owner_sha256': S.sha(self.controller_raw), 'marker_sha256': S.sha(self.marker_raw),
            'process_history_sha256': S.sha(self.process_raw), 'operational_lease': 'RELEASED_FOR_HELPER'}))

    def reacquire(self, action):
        self.check()
        need(action in ('seed', 'inspect') and self.state == 'helper-' + action, 'PUBLICATION_REACQUIRE_ORDER')
        held = self.acquire('live' if action == 'seed' else 'stopped')
        self.check()
        need(S.read(self.path / 'processes.json', S.RESULT_LIMIT) == self.process_raw,
             'PUBLICATION_OFFLINE_PROCESS_HISTORY_CHANGED')
        S.new_file(S.DIRECTORY / ('publication-reacquired-' + action + '.json'), S.encoded({
            'schema': 'cec-publication-lease-reacquired-v1', 'action': action, 'observed_ns': S.now_ns(),
            'controller_owner_sha256': S.sha(self.controller_raw), 'marker_sha256': S.sha(self.marker_raw),
            'process_history_sha256': S.sha(self.process_raw), 'new_held_run_lease': True}))
        return held

    def __exit__(self, kind, error, traceback):
        primary = error
        if self.state not in ('NEW', 'CLOSED'):
            try:
                self.check()
            except BaseException as close_error:
                primary = secondary(primary, close_error)
        context, self.context, self.active = self.context, None, None
        self.state = 'CLOSED'
        if context is not None:
            try:
                context.__exit__(type(primary) if primary is not None else kind, primary,
                                 primary.__traceback__ if primary is not None else traceback)
            except BaseException as close_error:
                primary = secondary(primary, close_error)
        for name in ('lock_fd', 'directory_fd', 'controller_fd'):
            fd = getattr(self, name)
            setattr(self, name, None)
            if fd is not None:
                try:
                    os.close(fd)
                except BaseException as close_error:
                    primary = secondary(primary, close_error)
        if error is None and primary is not None:
            raise primary


def compose(freeze_sha):
    """Native stage coordinator after independently authenticated service entry.

    The task adding this library does not authorize its execution. The explicit
    same-PID service entry calls this function with a pinned prepared freeze; caller still owns service absence,
    real export/privacy qualification, and any final acceptance decision.
    """
    value = load_freeze(freeze_sha)
    entry_authority(S.read(S.DIRECTORY / 'publication-entry-authority.json', 65536), value['entry_authority_sha256'])
    holders, descriptors, session, primary = {}, [], None, None
    final = {'schema': 'cec-publication-namespace-closeout-v1', 'status': 'FAIL',
             'scope': 'bounded component orchestration; no native acceptance or export/privacy claim'}
    is_collector = collector_case(value)
    if is_collector:
        final['schema'] = 'cec-collector-loss-namespace-closeout-v1'
    with PublicationPhases(Path(S.PLAN['input']['run']), collector_loss=is_collector) as phases:
        held_lease = phases.active
        try:
            ops = operations(held_lease)
            lab = S.mod('lab')
            run = lab.Run(held_lease.path, context=lab.RunContext(ops))
            S.RUN = run
            need(S.immutable_json(run.path, run.manifest, 'generated-public.json')['network_id_hex'] == value['network_id'], 'PUBLICATION_NETWORK_JOIN')
            net_fds, user_fd = topology(holders, descriptors)
            before = {role: S.call(holder, 'snapshot', 30)['snapshot'] for role, holder in holders.items()}
            selected = collector_session_type() if is_collector else Session
            session = selected(freeze_sha, run, held_lease, ops, holders, net_fds, user_fd, before, phases)
            final['result'] = session.execute()
            final['status'] = 'STAGES_COMPLETE_NO_NATIVE_ACCEPTANCE'
        except BaseException as error:
            primary = error
            if session is not None:
                final['result'] = session.result
        finally:
            if primary is None:
                try:
                    stop_until = min(S.PLAN['work_deadline_ns'], S.now_ns() + 15 * NS)
                    with S.deadline_scope(stop_until):
                        for holder in holders.values():
                            need(S.call(holder, 'stop', 3) == {'status': 'STOPPED'}, 'PUBLICATION_HOLDER_STOP')
                            need(S.reap(holder, stop_until / NS) == 0, 'PUBLICATION_HOLDER_EXIT')
                except BaseException as error:
                    primary = secondary(primary, error)
            S.begin_cleanup()
            try:
                rows = S.close_all()
                final['children'] = closure_summary(rows)
                need(all(r.get('reaped') and r.get('identity_absent') and not r.get('cleanup_error') for r in rows),
                     'PUBLICATION_WHOLE_TREE_CLOSEOUT')
            except BaseException as error:
                primary = secondary(primary, error)
            try:
                final['whole_tree'] = whole_tree_census()
            except BaseException as error:
                primary = secondary(primary, error)
            for fd in reversed(descriptors):
                try:
                    os.close(fd)
                except BaseException as error:
                    primary = secondary(primary, error)
            try:
                final['swap_after'] = S.mod('forwarder').checked_resources(S.PLAN['resources'])
            except BaseException as error:
                primary = secondary(primary, error)
            if primary is not None:
                final['status'] = 'FAIL'
            try:
                S.save('publication-closeout-private.json', final)
            except BaseException as error:
                primary = secondary(primary, error)
        if primary is not None:
            raise primary  # Deliver the original failure through lease cleanup, preserving its identity.
    return final


def template(raw, expected, input_sha, controller_sha):
    need(type(raw) is bytes and S.sha(raw) == expected, 'PUBLICATION_TEMPLATE_PIN')
    value = S.parsed(raw, 65536)
    fields = {'schema', 'runtime_input_sha256', 'controller_sha256', 'run_id', 'manifest_sha256',
              'network_id', 'config_hash', 'profile_id', 'source_commit', 'sources',
              'fixture_build', 'fixture_helper', 'seed_input', 'seed_input_sha256', 'unit'}
    need(type(value) is dict and set(value) == fields and type(value['schema']) is str and value['schema'] in CASE_SCHEMAS
         and value['runtime_input_sha256'] == input_sha and value['controller_sha256'] == controller_sha,
         'PUBLICATION_TEMPLATE_FIELDS')
    freeze_schema, unit_prefix = CASE_SCHEMAS[value['schema']]
    need(type(value['unit']) is str and re.fullmatch('cec-ram-'+unit_prefix+r'-[a-z0-9][a-z0-9-]{0,47}\.service', value['unit'])
         and type(value['seed_input']) is str and Path(value['seed_input']).is_absolute()
         and Path(value['seed_input']).is_relative_to(S.REPO / '.local'), 'PUBLICATION_TEMPLATE_PATHS')
    projected = {k: v for k, v in value.items() if k not in ('runtime_input_sha256', 'seed_input', 'unit')}
    projected.update(schema=freeze_schema, runtime_plan_sha256=S.PLAN['plan_sha256'],
                     entry_authority_sha256='0' * 64)
    freeze_shape(projected, S.PLAN, controller_sha)
    return value


def service_identity(unit):
    """Bounded read-only systemd probe; retain and close its exact direct child."""
    import subprocess
    need(Path(S.PLAN['resources']['cgroup']).name == unit and S.hexdigest(os.environ.get('INVOCATION_ID'), 32),
         'PUBLICATION_DEDICATED_SERVICE')
    fields = ('Id', 'ActiveState', 'SubState', 'MainPID', 'ControlGroup', 'InvocationID',
              'MemoryMax', 'MemorySwapMax', 'TasksMax', 'KillMode', 'SendSIGKILL', 'RuntimeMaxUSec', 'TimeoutStopUSec')
    child, record, primary = None, None, None
    try:
        blocked = signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGTERM, signal.SIGINT, signal.SIGALRM})
        try:
            child = subprocess.Popen(['/usr/bin/systemctl', '--user', 'show', unit,
                '--property=' + ','.join(fields)], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            record = {'pid': child.pid, 'start_ticks': S.process(child.pid)['start_ticks'], 'parent_pid': os.getpid()}
        finally:
            signal.pthread_sigmask(signal.SIG_SETMASK, blocked)
        out, err = child.communicate(timeout=3)
        need(child.returncode == 0 and len(out) <= 8192 and not err, 'PUBLICATION_SERVICE_PROBE')
        values = {}
        for line in out.decode('ascii').splitlines():
            key, sep, value = line.partition('=')
            need(sep and key in fields and key not in values, 'PUBLICATION_SERVICE_FIELDS')
            values[key] = value
        need(set(values) == set(fields) and values['Id'] == unit and values['ActiveState'] == 'active'
             and values['SubState'] == 'running' and values['MainPID'] == str(os.getpid())
             and values['ControlGroup'] == S.PLAN['resources']['cgroup']
             and values['InvocationID'] == os.environ['INVOCATION_ID']
             and values['MemoryMax'] == str(S.PLAN['resources']['memory_max_bytes'])
             and values['MemorySwapMax'] == '0' and values['TasksMax'] == str(S.PLAN['resources']['tasks_max'])
             and values['KillMode'] == 'control-group' and values['SendSIGKILL'] == 'yes'
             and values['RuntimeMaxUSec'] in ('16min 40s', '1000s') and values['TimeoutStopUSec'] == '45s',
             'PUBLICATION_SERVICE_IDENTITY_OR_BOUND')
        return {'properties': values, 'probe': record}
    except BaseException as error:
        primary = error
        raise
    finally:
        try:
            if child is not None and child.poll() is None:
                child.kill()
                child.wait(timeout=1)
            if child is not None:
                if record is None:
                    record = {'pid': child.pid, 'start_ticks': None, 'parent_pid': os.getpid()}
                record.update(exit_code=child.returncode, reaped=child.returncode is not None,
                              identity_absent=not Path(f'/proc/{child.pid}').exists())
                for stream in (child.stdout, child.stderr):
                    stream.close()
                S.new_file(S.DIRECTORY / 'publication-service-probe.json', S.encoded(record))
        except BaseException as error:
            if primary is None:
                raise
            secondary(primary, error)


def enter(input_path, input_sha, controller_sha, template_path, template_sha, contract):
    """Exact frozen input; prepare, then exec into namespaces as same MainPID."""
    need(SELF == S.REPO / 'scripts' / SELF.name and S.sha(held(SELF, controller_sha)) == controller_sha,
         'PUBLICATION_ENTRY_SOURCE')
    before = S.prepare(input_path, input_sha, BASE_SHA, contract=contract)
    S.new_file(S.DIRECTORY / 'publication-entry-resources.json', S.encoded({
        'schema': 'cec-publication-entry-resources-v1', 'resources': S.PLAN['resources'],
        'swap': before, 'observed_ns': S.now_ns()}))
    raw = S.read(template_path, 65536)
    value = template(raw, template_sha, input_sha, controller_sha)
    service = service_identity(value['unit'])
    S.new_file(S.DIRECTORY / 'publication-template.json', raw)
    need(not Path(f'/proc/self/task/{os.getpid()}/children').read_text().strip(), 'PUBLICATION_ENTRY_CHILD_CENSUS')
    unshare, python = (S.PLAN['input']['tool_images'][name] for name in ('unshare', 'python'))
    unshare_fd, _ = S.mod('exec').verified_executable(Path(unshare['path']), unshare['sha256'], time.monotonic() + S.remaining(5))
    python_fd = None
    try:
        python_fd, image = S.mod('exec').verified_executable(Path(python['path']), python['sha256'], time.monotonic() + S.remaining(5))
        entry = {'schema': 'cec-publication-same-pid-entry-v1',
            'process': {k: S.process(os.getpid())[k] for k in ('pid', 'start_ticks', 'parent_pid')},
            'clock': S.clock(), 'cgroup': S.PLAN['resources']['cgroup'],
            'runtime_plan_sha256': S.PLAN['plan_sha256'], 'controller_sha256': controller_sha,
            'template_sha256': template_sha, 'invocation_id': os.environ['INVOCATION_ID'],
            'python_fd': python_fd, 'python_image': image, 'service': service}
        raw_entry = S.encoded(entry)
        S.new_file(S.DIRECTORY / 'publication-same-pid-entry.json', raw_entry)
        os.set_inheritable(python_fd, True)
        argv = [unshare['path'], '--user', '--net', '--map-current-user', '--keep-caps',
            f'/proc/self/fd/{python_fd}', '-I', '-B', str(S.DIRECTORY / 'source' / SELF.name),
            '--bridge', str(S.DIRECTORY), S.PLAN['plan_sha256'], template_sha, S.sha(raw_entry), str(python_fd)]
        os.execve(unshare_fd, argv, dict(os.environ))
        raise Failure('PUBLICATION_NAMESPACE_EXEC_RETURNED')
    finally:
        os.close(unshare_fd)
        if python_fd is not None:
            os.close(python_fd)


def bridge(arguments):
    need(len(arguments) == 3 and all(S.hexdigest(v) for v in arguments[:2])
         and re.fullmatch('[1-9][0-9]{0,9}', arguments[2]), 'PUBLICATION_BRIDGE_ARGUMENTS')
    template_sha, entry_sha, fd = arguments
    fd = int(fd)
    raw = S.read(S.DIRECTORY / 'publication-same-pid-entry.json', 65536)
    need(S.sha(raw) == entry_sha, 'PUBLICATION_SAME_PID_ENTRY_PIN')
    entry = S.parsed(raw, 65536)
    fields = {'schema', 'process', 'clock', 'cgroup', 'runtime_plan_sha256', 'controller_sha256',
              'template_sha256', 'invocation_id', 'python_fd', 'python_image', 'service'}
    actual = S.process(os.getpid())
    need(type(entry) is dict and set(entry) == fields and entry['schema'] == 'cec-publication-same-pid-entry-v1'
         and entry['process'] == {k: actual[k] for k in ('pid', 'start_ticks', 'parent_pid')}
         and entry['runtime_plan_sha256'] == S.PLAN['plan_sha256']
         and entry['controller_sha256'] == S.CONTRACT.extra_sources[SELF.name]
         and entry['template_sha256'] == template_sha and entry['clock'] == S.clock()
         and entry['cgroup'] == S.PLAN['resources']['cgroup']
         and entry['invocation_id'] == os.environ.get('INVOCATION_ID')
         and fd >= 3 and entry['python_fd'] == fd, 'PUBLICATION_SAME_SERVICE_MAINPID')
    image = entry['python_image']
    executable = os.stat('/proc/self/exe')
    need(os.path.samestat(executable, os.fstat(fd)) and (executable.st_dev, executable.st_ino)
         == (image['device'], image['inode']), 'PUBLICATION_ENTRY_IMAGE_IDENTITY')
    wanted = [f'/proc/self/fd/{fd}', '-I', '-B', str(SELF), '--bridge', str(S.DIRECTORY),
              S.PLAN['plan_sha256'], template_sha, entry_sha, str(fd)]
    need(S.mod('exec').small('/proc/self/cmdline') == b'\0'.join(v.encode() for v in wanted) + b'\0',
         'PUBLICATION_ENTRY_ARGV')
    namespace = S.isolated()
    os.close(fd)
    raw_template = S.read(S.DIRECTORY / 'publication-template.json', 65536)
    value = template(raw_template, template_sha, S.PLAN['input_sha256'], entry['controller_sha256'])
    need(entry['service']['properties']['Id'] == value['unit']
         and entry['service']['probe']['reaped'] is True and entry['service']['probe']['identity_absent'] is True,
         'PUBLICATION_SERVICE_PROBE_CLOSED')
    authority = {'schema': 'cec-publication-entry-authority-v1', 'process': entry['process'],
        'clock': entry['clock'], 'cgroup': entry['cgroup'], 'namespace': namespace,
        'runtime_plan_sha256': entry['runtime_plan_sha256'], 'controller_sha256': entry['controller_sha256']}
    authority_raw = S.encoded(authority)
    freeze = {k: v for k, v in value.items() if k not in ('runtime_input_sha256', 'seed_input', 'unit')}
    freeze.update(schema=CASE_SCHEMAS[value['schema']][0], runtime_plan_sha256=S.PLAN['plan_sha256'],
                  entry_authority_sha256=S.sha(authority_raw))
    freeze_raw = S.encoded(freeze)
    prepare_freeze(freeze_raw, S.sha(freeze_raw), S.read(Path(value['seed_input']), 65536), authority_raw)
    compose(S.sha(freeze_raw))
    return 0


def main():
    """Explicit frozen service entry or fixed retained helper modes."""
    os.umask(0o077)
    contract = bootstrap()
    S.install_signals()
    args = sys.argv[1:]
    if len(args) == 10 and args[::2] == ['--input', '--input-sha256', '--source-sha256', '--publication', '--publication-sha256']:
        return enter(Path(args[1]), args[3], args[5], Path(args[7]), args[9], contract)
    need(len(args) >= 3 and args[0] in ('--bridge', '--artifact-request', '--control-server', '--holder', '--tool', '--probe'),
         'PUBLICATION_HELPER_ENTRY_ONLY')
    mode, directory, expected, *rest = args
    deadline = None
    if len(rest) >= 2 and rest[-2] == '--work-deadline-ns':
        need(re.fullmatch('[1-9][0-9]{0,19}', rest[-1]), 'PUBLICATION_HELPER_DEADLINE')
        deadline, rest = int(rest[-1]), rest[:-2]
    S.AUXILIARY = mode in ('--holder', '--tool')
    S.context_from_plan(Path(directory), expected, contract=contract)
    if deadline is not None:
        need(S.now_ns() < deadline <= S.PLAN['work_deadline_ns'], 'PUBLICATION_HELPER_ABSOLUTE_DEADLINE')
        S.CALL_DEADLINE_NS = deadline
    if mode == '--bridge':
        need(deadline is None, 'PUBLICATION_BRIDGE_NO_OVERRIDE')
        return bridge(rest)
    if mode == '--control-server':
        need(len(rest) == 3 and deadline is not None, 'PUBLICATION_CONTROL_SERVER_ARGUMENTS')
        authority = S.PublicationClientAuthority(int(rest[0]), int(rest[1]), rest[2])
        S.CALL_DEADLINE_NS = None  # Startup bound ends; each request supplies its own unchanged absolute bound.
        control_server(authority)
    elif mode == '--artifact-request':
        need(len(rest) == 5 and S.hexdigest(rest[4]) and deadline is not None, 'PUBLICATION_REQUEST_ARGUMENTS')
        authority = S.PublicationClientAuthority(int(rest[0]), int(rest[1]), rest[2])
        A.child(S, Path(rest[3]), rest[4], authority)
    elif mode == '--holder':
        need(len(rest) == 1, 'PUBLICATION_HOLDER_ARGUMENTS')
        S.holder(rest[0])
    elif mode == '--tool':
        need(2 <= len(rest) <= 16, 'PUBLICATION_TOOL_ARGUMENTS')
        S.tool_main(rest[0], rest[1:])
    else:
        need(len(rest) == 4 and all(re.fullmatch('[1-9][0-9]{0,9}', v) for v in rest[1:3])
             and all(3 <= int(v) < 2**31 for v in rest[1:3]) and rest[1] != rest[2], 'PUBLICATION_PROBE_ARGUMENTS')
        S.probe_main(rest[0], int(rest[1]), int(rest[2]), rest[3])
    return 0


def entrypoint():
    """Early refusal remains diagnosable without printing exception payloads."""
    try:
        return main()
    except Exception as error:
        code = 'PUBLICATION_NAMESPACE_HELPER_REFUSED'
        # Only enumerated entry checks may pass through, never arbitrary text
        # (including uppercase text that merely resembles a diagnostic code).
        known = {'PUBLICATION_CANONICAL_SOURCE', 'PUBLICATION_SOURCE_BOUND',
            'PUBLICATION_SOURCE_TRUNCATED', 'PUBLICATION_SOURCE_PIN', 'PUBLICATION_MODULE_ONCE',
            'PUBLICATION_PIN_JOIN', 'PUBLICATION_ENTRY_SOURCE', 'PUBLICATION_TEMPLATE_PIN',
            'PUBLICATION_TEMPLATE_FIELDS', 'PUBLICATION_TEMPLATE_PATHS',
            'PUBLICATION_DEDICATED_SERVICE', 'PUBLICATION_SERVICE_PROBE',
            'PUBLICATION_SERVICE_FIELDS', 'PUBLICATION_SERVICE_IDENTITY_OR_BOUND',
            'PUBLICATION_ENTRY_CHILD_CENSUS', 'PUBLICATION_HELPER_ENTRY_ONLY',
            'PUBLICATION_NATIVE_READINESS_BOUND', 'PUBLICATION_SEEDED_RESERVATION_COUNT'}
        if type(error) is Failure and len(error.args) == 1 and type(error.args[0]) is str and error.args[0] in known:
            code = error.args[0]
        elif S is not None:
            try:
                mapped = S.failure_code(error)
                if type(mapped) is str and mapped in {'LAB_PREFLIGHT_OR_HISTORY_FAILURE',
                        'NAMESPACE_EXEC_FAILURE', 'ROUTING_OR_COUNTER_FAILURE',
                        'FORWARDER_BOUND_FAILURE', 'TOPOLOGY_FAILURE', 'CONTROLLER_INTERNAL_FAILURE'}:
                    code = mapped
            except Exception:
                pass  # Incomplete bootstrap must not expose a secondary error.
        print(code, file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(entrypoint())
