#!/usr/bin/env python3
"""Fresh Ironwood namespace measurement coordinator.

The service MainPID becomes the address-free bridge without forking. Five
retained children own the validator/client namespaces. This local test target
composes the qualified native startup, ordinary workload supervisor, raw counter
producer and independent consumer. A successful collection is not an A5 verdict.
"""
from __future__ import annotations

import contextlib
import base64
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import select
import signal
import socket
import stat
import sys
import time
import types

SELF = Path(__file__).resolve()
BASE_SHA = '7d67b80cb679bb9609cf926349fe7bfb718f11af31355a8a4adecfe536effa07'
PINS = {
    'cec-w07-barrier-peer.py': '9a1f0756e46fef90693ae243587bfe9ce5957d052f83fd22f17cae2afe088151',
    # Reviewed f7140e8 component; native freezes remain separately required.
    'cec-sequential-drain.py': '4e8376bb355ec72a83beadee1cc345e24b08f9e3b0a914a28bee23d4108e8321',
    'cec-bench-sequential.py': '0f8f37b336f05f26084872a05238ed385e1484791fc8f29e4c68c400dfe73134',
    'cec-benchmark-summary.py': '42c41187a686ff386f8ec8470247a7507310e29d478a55b73a2480b21eaada6f',
    'cec-bench-concurrent.py': '486a38e117f43bd916712f06ad2d72ee2e2f8726d2adb02b7d595d1970520771',
    'cec-benchmark-outage.py': '3e1faf1093d9f8172b0ba3cbc7bb8776c563630fa19dc08e8fa28e8c831fbbb6',
    'cec-bench-closed-loop.py': 'f5fdff4c0acba775b8b5bd7af0fb022416b262d72a33b2778bb55910d0074345',
    'cec-bench-storage.py': '9c12cc1383e869f03c11f91738d891df1a5c6d4a8ad5c61128c65f89f3dfc7d7',
    'cec-bench-network.py': '0890d0ffd184ebe2806de8fdd6c253d5f41efc71e8ac276b175d8429d877cdec',
    'cec-bench-network-producer.py': '669f5fe523b629f80f1a884c3b14bfbd4b053a879fd1c0506e5ad11c70b6d67a',
    'cec-bench-network-hook.py': 'b96a28782335e483cbda65db2f02c11185f65337a90aed8b2a208d4fcdc4710f',
    'cec-bench-client-transport.py': '1421e7cb80ee91f7a718f251af78fe19329f1d96bbb36e53ffd2eee010b47acd',
    'cec-storage-metrics.py': 'd80ddff732912fc07801b5c3f9d3f318c97c317d3dc8633b9537ffb84b9dc784',
    'cec-native-storage-metrics.py': '4f84e525ef0992e4b866371763699a4680cb19fe0ac0db84d7cfc74f5b959073',
    'cec-ram-only.py': '3d314c7f32c5f45c102434143c7e993c836dce3dc9447f04bcb778f795f062ff',
}
FINAL_WORK_RESERVE_NS = 200 * 10**9
SNAPSHOT_NS = 30 * 10**9
MODULES = {}
S = B = C = T = N = P = H = V = J = D = Q = None
POSITIVE_SCHEMA = 'cec-ironwood-n02-positive-namespace-benchmark-v1'
POSITIVE_AUTHORITY_SCHEMA = 'cec-ironwood-n02-positive-source-authority-v1'
POSITIVE_CONTROLLER = 'crates/cec-lab/tests/ironwood_n02_native.py'
POSITIVE_ADAPTER = 'crates/cec-lab/tests/ironwood_n02_positive_adapter.py'
POSITIVE_BUILDER = 'scripts/cec-n02-positive-inputs.py'
POSITIVE_HELPER_SOURCE = 'crates/cec-node/examples/n02_malformed_pressure.rs'
POSITIVE_PROOF_SOURCE = 'crates/cec-crypto/examples/a4_malformed_proof.rs'
POSITIVE_AUTHORITY_SHA256 = None
W07_SCHEMA = 'cec-ironwood-w07-namespace-benchmark-v1'
W08_SCHEMA = 'cec-ironwood-w08-namespace-benchmark-v1'
W09_SCHEMA = 'cec-ironwood-w09-successor-namespace-benchmark-v1'
W06_SCHEMA = 'cec-ironwood-w06-successor-namespace-benchmark-v1'
PRIVACY_SCHEMA = 'cec-ironwood-a4-privacy-memo-namespace-benchmark-v1'
PRIVACY_CONTROLLER = 'crates/cec-lab/tests/a4_successor_privacy_native.py'
RECOVERY_SCHEMA = 'cec-ironwood-a4-recovery-namespace-benchmark-v1'
W09_CONTROLLER = 'crates/cec-lab/tests/a5_conflict_native.py'
W06_CONTROLLER = 'crates/cec-lab/tests/a5_malformed_native.py'
RECOVERY_CONTROLLER = 'crates/cec-lab/tests/a4_successor_recovery_native.py'
MEASURED_PREPARER = 'scripts/cec-namespace-benchmark-prepare.py'
MEASURED_PUBLISHER = 'scripts/qualification/native-validation/publish.py'
MEASURED_BUILD = 'scripts/qualification/native-validation/build.py'
MEASURED_PLANNER = 'scripts/cec-a5-campaign-plan.py'
MEASURED_CONTROLLER = 'scripts/ironwood-concurrent-namespace.py'
MEASURED_FIELDS = {'source_commit', 'workload_id', 'purpose', 'performance_population',
                   'measured_preparation_plan'}


class Refused(Exception):
    pass


def require(ok, code):
    if not ok:
        raise Refused(code)


def held_source(path, wanted):
    """Bootstrap source once, refusing symlinked parents and changed files."""
    require(path.is_absolute() and '..' not in path.parts, 'SOURCE_PATH')
    with contextlib.ExitStack() as close:
        parent = os.open('/', os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        close.callback(os.close, parent)
        chain = []
        for part in path.parts[1:-1]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                            dir_fd=parent)
            close.callback(os.close, child)
            chain.append((parent, part, child))
            parent = child
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                     dir_fd=parent)
        close.callback(os.close, fd)
        before = os.fstat(fd)
        def identity(info):
            return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_nlink,
                    info.st_size, info.st_mtime_ns, info.st_ctime_ns)
        require(stat.S_ISREG(before.st_mode) and before.st_uid == os.getuid()
                and before.st_nlink == 1 and 0 < before.st_size <= 512 * 1024, 'SOURCE_FILE')
        raw = bytearray()
        while len(raw) < before.st_size:
            chunk = os.read(fd, min(65536, before.st_size - len(raw)))
            require(chunk, 'SOURCE_TRUNCATED')
            raw.extend(chunk)
        require(not os.read(fd, 1) and identity(before) == identity(os.fstat(fd))
                == identity(os.stat(path.name, dir_fd=parent, follow_symlinks=False)), 'SOURCE_CHANGED')
        for parent_fd, name, child_fd in chain:
            named = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
            opened = os.fstat(child_fd)
            require(stat.S_ISDIR(named.st_mode) and (named.st_dev, named.st_ino)
                    == (opened.st_dev, opened.st_ino), 'SOURCE_PARENT_CHANGED')
        raw = bytes(raw)
        require(wanted is None or hashlib.sha256(raw).hexdigest() == wanted, 'SOURCE_PIN')
        return raw


def load(name, expected):
    raw = held_source(SELF.parent / name, expected)
    spec = importlib.util.spec_from_file_location('cec_namespace_' + name.replace('-', '_'),
                                                 SELF.parent / name)
    value = importlib.util.module_from_spec(spec)
    exec(compile(raw, str(SELF.parent / name), 'exec'), value.__dict__)
    MODULES[name] = value
    return value


def bootstrap():
    global S, B, C, T, N, P, H, V, J, D, Q
    S = load('ironwood-native-namespace-smoke.py', BASE_SHA)
    os.environ['CEC_LAB_REPOSITORY'] = str(S.REPO)
    B, C, T, N, P, H = [load(name, PINS[name]) for name in (
        'cec-bench-concurrent.py', 'cec-bench-closed-loop.py', 'cec-bench-client-transport.py',
        'cec-bench-network.py', 'cec-bench-network-producer.py', 'cec-bench-network-hook.py')]
    V = load('cec-bench-sequential.py', PINS['cec-bench-sequential.py'])
    J = load('cec-benchmark-summary.py', PINS['cec-benchmark-summary.py'])
    D = load('cec-sequential-drain.py', PINS['cec-sequential-drain.py'])
    Q = load('cec-w07-barrier-peer.py', PINS['cec-w07-barrier-peer.py'])
    require(B.LIFECYCLE_SHA == PINS['cec-bench-closed-loop.py']
            and B.STORAGE_SAMPLER_SHA == PINS['cec-bench-storage.py']
            and B.NETWORK_ACCOUNTING_SHA == PINS['cec-bench-network.py']
            and B.LAB_SHA == S.PINS['cec-lab'], 'COMPONENT_PIN_JOIN')
    own = hashlib.sha256(held_source(SELF, None)).hexdigest()
    return S.RuntimeContract('concurrent', extra_sources={**PINS, SELF.name: own})


def positive_source_paths():
    # Path names, never hashes of a consumer that itself pins this coordinator.
    # The independently qualified full source map supplies those hashes.
    return {*(('scripts/' + name) for name in {*S.PINS, *PINS, SELF.name, S.SELF.name}),
            POSITIVE_CONTROLLER, POSITIVE_ADAPTER, POSITIVE_BUILDER,
            POSITIVE_HELPER_SOURCE, POSITIVE_PROOF_SOURCE}


def positive_reference(reference, maximum=8 * 1024**2):
    require(type(reference) is dict and set(reference) == {'path', 'sha256'}
            and type(reference['path']) is str and Path(reference['path']).is_absolute()
            and S.hexdigest(reference['sha256']), 'POSITIVE_REFERENCE')
    raw = S.read(Path(reference['path']), maximum, False)
    require(S.sha(raw) == reference['sha256'], 'POSITIVE_REFERENCE_CHANGED')
    return raw


def positive_authority(authority, plan, sequential):
    """Recheck external qualified identities before accepting selected code."""
    fields = {'schema', 'source_commit', 'build', 'source_archive', 'network', 'driver',
              'source_sha256', 'helper_image', 'proof_generator_image', 'invalid_proof'}
    require(type(authority) is dict and set(authority) == fields
            and authority['schema'] == POSITIVE_AUTHORITY_SCHEMA
            and S.hexdigest(authority['source_commit'], 40), 'POSITIVE_AUTHORITY_FIELDS')
    require(authority['build'] == plan['input']['build_freeze']
            and authority['network'] == {'path': sequential['network_freeze'],
                                         'sha256': sequential['network_freeze_sha256']}
            and authority['driver'] == {'path': sequential['driver_freeze'],
                                        'sha256': sequential['driver_freeze_sha256']},
            'POSITIVE_AUTHORITY_CONTEXT')
    build, driver, network = (S.parsed(positive_reference(authority[name]), 8 * 1024**2)
                              for name in ('build', 'driver', 'network'))
    require(build.get('source_commit') == driver.get('git_head') == authority['source_commit'],
            'POSITIVE_SOURCE_COMMIT_JOIN')
    full = build.get('source_files')
    require(type(full) is dict and 1 <= len(full) <= 1024
            and full == driver.get('source_sha256') == network.get('source_sha256'),
            'POSITIVE_FULL_SOURCE_JOIN')
    selected = authority['source_sha256']
    require(type(selected) is dict and set(selected) == positive_source_paths()
            and all(S.hexdigest(pin) and full.get(name) == pin for name, pin in selected.items()),
            'POSITIVE_SELECTED_SOURCE_JOIN')
    runtime = {**S.PINS, **S.CONTRACT.extra_sources, S.SELF.name: BASE_SHA}
    require(all(selected.get('scripts/' + name) == pin for name, pin in runtime.items()),
            'POSITIVE_RUNTIME_SOURCE_JOIN')
    require(authority['source_archive'] == {'path': build.get('source_archive'),
                                            'sha256': build.get('source_archive_sha256')},
            'POSITIVE_ARCHIVE_BINDING')
    image = authority['helper_image']
    require(type(image) is dict and set(image) == {'role', 'path', 'sha256', 'sidecar', 'observer'}
            and image['role'] == 'n02_test_only_malformed_pressure'
            and image['path'] == str(Path(plan['input']['run']) / 'bin/n02_malformed_pressure')
            and S.hexdigest(image['sha256'])
            and image['observer'] == network.get('binaries', {}).get('helper')
            and image['observer']['sha256'] != image['sha256'], 'POSITIVE_HELPER_IMAGE_BINDING')
    sidecar = S.parsed(positive_reference(image['sidecar']), 8 * 1024**2)
    require(type(sidecar) is dict and set(sidecar) == {'schema', 'state', 'source_commit',
            'helper_source_sha256', 'binary', 'build_freeze', 'network_freeze',
            'compile_source_commit', 'compile_helper_source_sha256', 'compile_evidence'}
            and sidecar.get('schema') == 'cec-n02-helper-runtime-image-v1'
            and sidecar.get('state') == 'REVIEWED_LOCAL_BUILD'
            and sidecar.get('source_commit') == authority['source_commit']
            and sidecar.get('helper_source_sha256') == selected[POSITIVE_HELPER_SOURCE]
            and sidecar.get('compile_source_commit') == authority['source_commit']
            and sidecar.get('compile_helper_source_sha256') == selected[POSITIVE_HELPER_SOURCE]
            and sidecar.get('binary') == {'path': image['path'], 'sha256': image['sha256']}
            and sidecar.get('build_freeze') == authority['build']
            and sidecar.get('network_freeze') == authority['network'],
            'POSITIVE_HELPER_SIDECAR_UNQUALIFIED')
    positive_reference(sidecar['compile_evidence'])
    generator = authority['proof_generator_image']
    require(type(generator) is dict and set(generator) == {'role', 'path', 'sha256', 'sidecar'}
            and generator['role'] == 'n02_test_only_invalid_proof_generator'
            and generator['path'] == str(Path(plan['input']['run']) / 'bin/a4_malformed_proof')
            and S.hexdigest(generator['sha256'])
            and generator['sha256'] not in (image['sha256'], image['observer']['sha256']),
            'POSITIVE_PROOF_IMAGE_BINDING')
    proof_sidecar = S.parsed(positive_reference(generator['sidecar']), 8 * 1024**2)
    require(type(proof_sidecar) is dict and set(proof_sidecar) == {
            'schema', 'state', 'source_commit', 'proof_source_sha256', 'binary',
            'build_freeze', 'network_freeze', 'compile_source_commit',
            'compile_proof_source_sha256', 'compile_evidence'}
            and proof_sidecar.get('schema') == 'cec-a4-malformed-proof-runtime-image-v1'
            and proof_sidecar.get('state') == 'REVIEWED_LOCAL_BUILD'
            and proof_sidecar.get('source_commit') == authority['source_commit']
            and proof_sidecar.get('compile_source_commit') == authority['source_commit']
            and proof_sidecar.get('proof_source_sha256') == selected[POSITIVE_PROOF_SOURCE]
            and proof_sidecar.get('compile_proof_source_sha256') == selected[POSITIVE_PROOF_SOURCE]
            and proof_sidecar.get('binary') == {'path': generator['path'], 'sha256': generator['sha256']}
            and proof_sidecar.get('build_freeze') == authority['build']
            and proof_sidecar.get('network_freeze') == authority['network'],
            'POSITIVE_PROOF_SIDECAR_UNQUALIFIED')
    positive_reference(proof_sidecar['compile_evidence'])
    proof = authority['invalid_proof']
    require(type(proof) is dict and set(proof) == {'payment', 'report', 'accepted_root_hex', 'fee_atomic'}
            and S.hexdigest(proof.get('accepted_root_hex'))
            and type(proof.get('fee_atomic')) is int and 0 < proof['fee_atomic'] <= 2**63 - 1,
            'POSITIVE_INVALID_PROOF_DECLARATION')
    generated_raw = S.read(Path(plan['input']['run']) / 'generated-public.json', 4 * 1024**2)
    require(S.sha(generated_raw) == plan['input']['generated_public_sha256'],
            'POSITIVE_INVALID_PROOF_GENERATED_BINDING')
    generated = S.parsed(generated_raw, 4 * 1024**2)
    require(generated.get('config_hash_hex') == plan['input']['config_hash_hex']
            and proof['accepted_root_hex'] == generated.get('genesis_root_hex'),
            'POSITIVE_INVALID_PROOF_CONTEXT')
    for name, leaf, maximum in (('payment', 'invalid-proof.bin', 9257),
                              ('report', 'invalid-proof.json', 65536)):
        require(type(proof[name]) is dict
                and proof[name].get('path') == str(Path(plan['input']['run']) / 'evidence/native-n02' / leaf),
                'POSITIVE_INVALID_PROOF_PATH')
        metadata = Path(proof[name]['path']).lstat()
        require(stat.S_ISREG(metadata.st_mode) and metadata.st_uid == os.getuid()
                and metadata.st_nlink == 1 and stat.S_IMODE(metadata.st_mode) == 0o600,
                'POSITIVE_INVALID_PROOF_PRIVATE_FILE')
        raw = positive_reference(proof[name], maximum)
        if name == 'payment':
            require(len(raw) == 9257, 'POSITIVE_INVALID_PROOF_LENGTH')
        else:
            report = S.parsed(raw, maximum)
            expected_report = {
                'schema': 'cec-a4-malformed-proof-v1', 'status': 'PASS',
                'classification': 'INVALID_PROOF', 'payment_bytes': 9257,
                'payment_sha256': proof['payment']['sha256'],
                'network_id_hex': generated['network_id_hex'],
                'config_hash_hex': plan['input']['config_hash_hex'],
                'profile_id_hex': generated['profile_id_hex'],
                'accepted_root_hex': proof['accepted_root_hex'], 'fee_atomic': proof['fee_atomic'],
                'private_material_persisted': False}
            require(S.encoded(report) == S.encoded(expected_report), 'POSITIVE_INVALID_PROOF_REPORT')
    return authority


def positive_benchmark(raw, plan):
    value = S.parsed(raw, 65536)
    require(type(value) is dict and set(value) == {'schema', 'sequential', 'n02', 'source_authority'}
            and value['schema'] == POSITIVE_SCHEMA
            and plan['input']['mode'] == 'cec', 'POSITIVE_BENCHMARK_FIELDS')
    sequential = benchmark(S.encoded(value['sequential']), plan)
    require(sequential.get('execution') == 'sequential' and sequential['kind'] == 'real_wallet',
            'POSITIVE_SEQUENTIAL_REQUIRED')
    config = value['n02']
    require(type(config) is dict and set(config) == {'schema', 'output_name', 'limits', 'resources'}
            and config['schema'] == 'cec-ironwood-n02-positive-config-v1'
            and type(config['output_name']) is str
            and re.fullmatch('native-n02-positive-[a-z0-9][a-z0-9-]{0,31}', config['output_name']),
            'POSITIVE_CONFIG_FIELDS')
    positive_authority(value['source_authority'], plan, sequential)
    return value


def retain_positive_sources(value, *, create):
    """Retain repository paths while keeping the ordinary runtime unchanged."""
    global POSITIVE_AUTHORITY_SHA256
    authority = positive_authority(value['source_authority'], S.PLAN, value['sequential'])
    selected = authority['source_sha256']
    source_root = S.DIRECTORY / 'positive-source-root'
    if create:
        # No unpacking or path inference: copy only the fixed selected paths.
        positive_reference(authority['source_archive'], 64 * 1024**2)
        source_root.mkdir(mode=0o700)
        for relative, expected in sorted(selected.items()):
            original = S.REPO / relative
            raw = held_source(original, expected)
            destination = source_root / relative
            destination.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            S.new_file(destination, raw, 0o400)
    for relative, expected in selected.items():
        held_source(source_root / relative, expected)
    POSITIVE_AUTHORITY_SHA256 = S.sha(S.encoded(authority))
    loaded = {}
    for label, relative in (('controller', POSITIVE_CONTROLLER), ('adapter', POSITIVE_ADAPTER),
                            ('builder', POSITIVE_BUILDER)):
        path = source_root / relative
        raw = held_source(path, selected[relative])
        spec = importlib.util.spec_from_file_location('cec_positive_' + label, path)
        module = importlib.util.module_from_spec(spec)
        exec(compile(raw, str(path), 'exec'), module.__dict__)
        loaded[label] = module
    return loaded


def successor_module(relative, sources):
    require(relative in (W06_CONTROLLER, W09_CONTROLLER, RECOVERY_CONTROLLER, PRIVACY_CONTROLLER,
                         MEASURED_PREPARER, MEASURED_PUBLISHER, MEASURED_BUILD, MEASURED_PLANNER)
            and type(sources) is dict
            and S.hexdigest(sources.get(relative)), 'SUCCESSOR_FIXED_SOURCE_REFERENCE')
    path = S.REPO / relative
    raw = held_source(path, sources[relative])
    spec = importlib.util.spec_from_file_location('cec_successor_' + path.stem, path)
    value = importlib.util.module_from_spec(spec)
    exec(compile(raw, str(path), 'exec'), value.__dict__)
    return value


def benchmark(raw, plan):
    value = S.parsed(raw, 65536)
    fields = {'schema', 'name', 'kind', 'run_id', 'manifest_sha256', 'workload', 'workload_sha256',
              'driver', 'driver_sha256', 'driver_freeze', 'driver_freeze_sha256',
              'network_freeze', 'network_freeze_sha256', 'cgroup_io_mode', 'time_image'}
    require(type(value) is dict, 'BENCHMARK_FIELDS')
    marked = bool((MEASURED_FIELDS - {'workload_id'}) & set(value))
    if marked:
        require(MEASURED_FIELDS <= set(value)
                and value.get('purpose') == 'A5_MEASURED_POPULATION'
                and value.get('performance_population') is True
                and type(value.get('source_commit')) is str
                and re.fullmatch('[0-9a-f]{40}', value['source_commit'])
                and value.get('workload_id') in ('W01', 'W02', 'W03-W04', 'W05', 'W06', 'W07', 'W08', 'W09'),
                'MEASURED_BENCHMARK_METADATA')
        ref = value['measured_preparation_plan']
        require(type(ref) is dict and set(ref) == {'path', 'sha256'}
                and type(ref['path']) is str and Path(ref['path']).is_absolute()
                and '..' not in Path(ref['path']).parts and S.hexdigest(ref['sha256']),
                'MEASURED_PREPARATION_REFERENCE')
        fields |= MEASURED_FIELDS
    if value.get('schema') == W07_SCHEMA:
        require(set(value) == fields | {'workload_id'} and value['workload_id'] == 'W07',
                'W07_SELECTED_BENCHMARK')
    elif value.get('schema') == W08_SCHEMA:
        require(set(value) == fields | {'workload_id', 'w08_node_build'} and value['workload_id'] == 'W08',
                'W08_SELECTED_BENCHMARK')
        selected = value['w08_node_build']
        require(type(selected) is dict and set(selected) == {'path', 'sha256'}
                and type(selected['path']) is str and Path(selected['path']).is_absolute()
                and '..' not in Path(selected['path']).parts and S.hexdigest(selected['sha256']),
                'W08_NODE_BUILD_REFERENCE')
    elif value.get('schema') == W09_SCHEMA:
        require(set(value) == fields | {'workload_id', 'w09_authority'} and value['workload_id'] == 'W09', 'W09_SELECTED_BENCHMARK')
        ref = value['w09_authority']
        require(type(ref) is dict and set(ref) == {'path', 'sha256'} and type(ref['path']) is str
                and Path(ref['path']).is_absolute() and '..' not in Path(ref['path']).parts
                and S.hexdigest(ref['sha256']), 'W09_AUTHORITY_REFERENCE')
    elif value.get('schema') == W06_SCHEMA:
        require(set(value) == fields | {'workload_id', 'w06_authority'} and value['workload_id'] == 'W06',
                'W06_SELECTED_BENCHMARK')
        ref = value['w06_authority']
        require(type(ref) is dict and set(ref) == {'path', 'sha256'} and type(ref['path']) is str
                and Path(ref['path']).is_absolute() and '..' not in Path(ref['path']).parts
                and S.hexdigest(ref['sha256']), 'W06_AUTHORITY_REFERENCE')
    elif value.get('schema') == PRIVACY_SCHEMA:
        require(set(value) == fields | {'a4_privacy','workload_id'}
                and value['workload_id'] == 'A4_PRIVACY_MEMO' and value['name'] == 'a4-privacy-memo-01'
                and value['kind'] == 'real_wallet' and plan['input']['mode'] == 'cec', 'PRIVACY_SELECTED_BENCHMARK')
        require(type(value['a4_privacy']) is dict, 'PRIVACY_DECLARATION')
    elif value.get('schema') == RECOVERY_SCHEMA:
        require(set(value) == fields | {'a4_recovery', 'workload_id'}
                and value['workload_id'] == 'NET_TESTS_RECOVERY' and value['kind'] == 'real_wallet'
                and plan['input']['mode'] == 'cec', 'RECOVERY_SELECTED_BENCHMARK')
        require(type(value['a4_recovery']) is dict, 'RECOVERY_DECLARATION')
    elif value.get('schema') == 'cec-ironwood-sequential-namespace-benchmark-v1':
        require(set(value) == fields | {'execution'} and value['execution'] == 'sequential'
                and value['kind'] == 'real_wallet', 'SEQUENTIAL_BENCHMARK_FIELDS')
    else:
        require(set(value) == fields and value.get('schema') == 'cec-ironwood-namespace-benchmark-v1',
                'BENCHMARK_FIELDS')
    require(type(value['name']) is str and re.fullmatch('[a-z0-9][a-z0-9-]{0,47}', value['name'])
            and value['kind'] in ('real_wallet', 'consensus_only')
            and value['cgroup_io_mode'] in ('required', 'unavailable'), 'BENCHMARK_SETTINGS')
    require(value['run_id'] == plan['input']['run_id']
            and value['manifest_sha256'] == plan['input']['manifest_sha256'], 'BENCHMARK_RUN')
    for name in ('workload', 'driver', 'driver_freeze', 'network_freeze'):
        require(type(value[name]) is str and Path(value[name]).is_absolute()
                and '..' not in Path(value[name]).parts and S.hexdigest(value[name + '_sha256']),
                'BENCHMARK_REFERENCE')
    image = value['time_image']
    require(type(image) is dict and set(image) == {'path', 'sha256', 'bytes'}
            and type(image['path']) is str and '..' not in Path(image['path']).parts
            and Path(image['path']).is_relative_to(S.REPO / '.local')
            and image['sha256'] == B.GNU_TIME_SHA and S.integer(image['bytes'], 4, 1024**3),
            'BENCHMARK_TIME_IMAGE')
    return value


def validate_measured_context(value, run, freezes):
    """Recheck the actual measured declaration before any native startup."""
    if 'measured_preparation_plan' not in value:
        return None
    sources = freezes['source_sha256']
    preparer = successor_module(MEASURED_PREPARER, sources)
    publisher = successor_module(MEASURED_PUBLISHER, sources)
    publisher.B = successor_module(MEASURED_BUILD, sources)
    planner = successor_module(MEASURED_PLANNER, sources)

    def held_reference(reference):
        require(type(reference) is dict and set(reference) == {'path', 'sha256'}
                and S.hexdigest(reference['sha256']), 'MEASURED_PINNED_REFERENCE')
        path = Path(reference['path'])
        selected_source = path == S.REPO / MEASURED_PUBLISHER
        path = B.canonical(path, S.REPO if selected_source else B.SUPPORT / 'evidence')
        raw = (held_source(path, reference['sha256']) if selected_source
               else S.read(path, 4 * 1024**2, False))
        require(S.sha(raw) == reference['sha256'], 'MEASURED_INPUT_CHANGED')
        return raw

    preparation_ref = value['measured_preparation_plan']
    p = preparer.parsed(held_reference(preparation_ref))
    preparer.plan_shape(p)
    require(preparer.is_a5_measured(p) and p['case'] == value['workload_id']
            and p['source_commit'] == value['source_commit'] == run.manifest['code_commit']
            and p['run'] == str(run.path) and p['run_id'] == value['run_id'] == run.manifest['run_id']
            and p['manifest_sha256'] == value['manifest_sha256'] == run.manifest_hash
            and p['mode'] == run.manifest['mode'] and p['kind'] == value['kind']
            and p['name'] == value['name'] and p['self_sha256'] == sources[MEASURED_PREPARER]
            and p['controller_sha256'] == sources[MEASURED_CONTROLLER]
            and (p['execution'] == 'sequential') == (value.get('execution') == 'sequential'),
            'MEASURED_RUN_CONTEXT')
    refs = {name: held_reference(reference) for name, reference in p['references'].items()}
    build, driver, network = [preparer.parsed(refs[name]) for name in
                               ('build_freeze', 'driver_freeze', 'network_freeze')]
    require(p['references']['build_freeze'] == S.PLAN['input']['build_freeze']
            and p['references']['driver_freeze']['sha256'] == freezes['driver_freeze_sha256']
            and p['references']['network_freeze']['sha256'] == freezes['network_freeze_sha256']
            and build['source_commit'] == driver['git_head'] == p['source_commit']
            and build['source_files'] == network['source_sha256'] == sources
            and p['references']['workload']['sha256'] == value['workload_sha256'],
            'MEASURED_FREEZE_CONTEXT')
    try:
        preparer.validation_publication(p, build, driver, network, refs)
    except preparer.Refused as error:
        code = str(error)
        raise Refused(code if re.fullmatch('[A-Z][A-Z0-9_]{1,79}', code)
                      else 'MEASURED_PREPARATION_REFUSED') from error
    route, adoption = [preparer.parsed(refs[name]) for name in ('freeze_route', 'freeze_adoption')]
    if preparer.is_owner_measured(p):
        binding = preparer.owner_measurement_binding(p['references']['freeze_adoption'], sources, p['source_commit'])
        require(p['references']['freeze_route'] == {key:binding['historical_route'][key] for key in ('path','sha256')}
                and p['references']['freeze_producer'] == {key:binding['publisher'][key] for key in ('path','sha256')},
                'OWNER_MEASURED_AUTHORITY_JOIN')
    else:
        producer_path = S.REPO / MEASURED_BUILD
        producer_raw = held_source(producer_path, sources[MEASURED_BUILD])
        producer_ref = {'path': str(producer_path), 'sha256': S.sha(producer_raw), 'bytes': len(producer_raw)}
        try:
            publisher.validate_adoption_scope(adoption, route, p['references']['freeze_route'], producer_ref)
            review = preparer.parsed(held_reference(adoption['independent_artifact_review']))
            publisher.validate_independent_review(review, adoption, route, p['references']['freeze_route'], producer_ref)
        except publisher.Refused as error:
            code = str(error)
            raise Refused(code if re.fullmatch('[A-Z][A-Z0-9_]{1,79}', code)
                          else 'MEASURED_PUBLICATION_REFUSED') from error
        for name in ('qualification', 'actual_freeze'):
            held_reference(adoption[name])
    expected_workload, initializers, _ = planner.definitions()[p['case']]
    workload, initializer = [preparer.parsed(refs[name]) for name in ('workload', 'initializer_plan')]
    require(workload == expected_workload and initializer == initializers[p['mode']],
            'MEASURED_FIXED_PUBLIC_INPUTS')
    request_path = run.path / 'generation-request.json'
    request_raw = S.read(request_path, 4 * 1024**2)
    require(S.sha(request_raw) == run.manifest['immutable_files_sha256']['generation-request.json']
            and preparer.parsed(request_raw).get('plan') == initializer,
            'MEASURED_IMMUTABLE_INITIALIZER')
    context = {key: value[key] for key in MEASURED_FIELDS}
    if preparer.is_owner_measured(p):
        context.update(owner_measurement_binding_reference=p['references']['freeze_adoption'],
                       measurement_authority_scope='OWNER_DIRECT_MEASUREMENT_ONLY',
                       current_operational_tests=binding['current_operational_tests'], requirements_promoted=[])
    return context


def close_descriptors(descriptors, errors):
    """Each exact retained descriptor is attempted once, even after an error."""
    complete, attempted = True, set()
    while descriptors:
        fd = descriptors.pop()
        if fd in attempted:
            continue
        attempted.add(fd)
        try:
            os.close(fd)
        except BaseException:
            complete = False
            errors.append('NAMESPACE_DESCRIPTOR_CLOSE_FAILED')
    return complete


def forwarders_closeout(result, forwarders):
    """Publish authenticated partial terminal evidence before propagating failure."""
    try:
        result['forwarders'] = S.forwarders_stop(forwarders)
    except BaseException as error:
        if type(getattr(error, 'forwarder_evidence', None)) is dict:
            result['forwarders'] = error.forwarder_evidence
        raise


def topology(holders, descriptors):
    """Populate caller-owned containers before any fallible readiness check."""
    own = S.isolated()
    require(socket.if_nameindex() == [(1, 'lo')], 'FRESH_BRIDGE_NAMESPACE')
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
        require(type(ready) is dict and set(ready) == {'status', 'process', 'namespace'}
                and ready['status'] == 'READY' and ready['process']['pid'] == item['child'].pid
                and ready['process']['start_ticks'] == actual['start_ticks']
                and ready['namespace'] == S.namespaces(item['child'].pid)
                and ready['namespace']['user'] == own['user']
                and ready['namespace']['net'] != own['net'], 'HOLDER_EXEC_CONTEXT')
        actual_image = os.stat(f'/proc/{item["child"].pid}/exe')
        require((actual_image.st_dev, actual_image.st_ino) == (pinned['device'], pinned['inode'])
                and S.mod('exec').small(f'/proc/{item["child"].pid}/cmdline')
                == b'\0'.join(v.encode() for v in S.inner_args('--holder', role)) + b'\0', 'HOLDER_EXEC_IMAGE')
        fd = os.open(f'/proc/{item["child"].pid}/ns/net', os.O_RDONLY | os.O_CLOEXEC)
        descriptors.append(fd)
        net_fds[role] = fd
        S.mod('exec').namespace_identity(fd, 'net', ready['namespace']['net'])
        item['namespace'] = ready['namespace']
        S.context_record(role, ready['namespace'], actual)
    require(len({own['net'], *(item['namespace']['net'] for item in holders.values())}) == 6,
            'SIX_DISTINCT_NAMESPACES')
    S.save('topology-peers.json', {role: {'pid': item['child'].pid,
        'start_ticks': item['record']['start_ticks'], 'namespace': item['namespace']}
        for role, item in holders.items()})
    S.configure('bridge')
    for role in S.ROLES:
        require(S.call(holders[role], 'configure', 30) == {'status': 'CONFIGURED'}, 'HOLDER_CONFIGURE')
    return net_fds, user_fd


def snapshot_all(holders):
    values = {role: S.call(holders[role], 'snapshot', 30)['snapshot'] for role in S.ROLES}
    values['bridge'] = S.snapshot('bridge')
    return values


def offloads_all(holders):
    values = {role: S.call(holders[role], 'offloads', 30)['offloads'] for role in S.ROLES}
    values['bridge'] = S.offloads('bridge')
    return values


def operations(held):
    class Operations(S.RetainedRunOperations):
        client = None
        def request(self, run, address, body, *, timeout=5):
            self.check(run)
            require(type(self.client) is T.Client, 'RETAINED_CLIENT_REQUIRED')
            with S.deadline_scope(min(self.held.deadline_ns, S.now_ns() + timeout * 10**9)):
                result = self.client.request(address, body, timeout=timeout)
                self.check(run)
                return result
    return Operations(held)


class W08RuntimeContexts:
    """Create the fixed four-role test contexts after image/run qualification.

    Context creation neither changes the initialized manifest nor touches keys.
    The base still owns every node/engine process, signal and wait4 observation.
    """
    def __init__(self, run, held, kind, schedule, node_build, driver, network):
        require(schedule['schema'] == 'cec-concurrent-load-plan-v4'
                and kind in ('real_wallet', 'consensus_only'), 'W08_CONTEXT_SELECTION')
        B.validate_w08_node_build(node_build, driver, network)
        held.assert_held(run)
        run.require_network_identity()
        require(node_build['binary']['sha256'] == run.manifest['binaries']['node']['sha256']
                == S.PLAN['input']['binary_sha256']['node'], 'W08_INITIALIZED_NODE_IMAGE')
        self.run, self.held, self.kind, self.bindings = run, held, kind, {}
        self.gate_pin = None
        runtime_root = run.path / 'w08-runtime'
        gate_root = run.path / 'w08-node-gate'
        require(not os.path.lexists(runtime_root) and not os.path.lexists(gate_root),
                'W08_FRESH_RUNTIME_CONTEXTS')
        lab = S.mod('lab')
        lab.new_directory(runtime_root)
        if run.manifest['mode'] == 'cec':
            lab.new_directory(gate_root)
            lab.new_directory(gate_root / 'v000')
        require([row['operator_id'] for row in run.manifest['validators']] == list(S.VALIDATORS),
                'W08_FOUR_MATCHED_NODE_ROLES')
        for index, operator in enumerate(run.manifest['validators']):
            role = operator['operator_id']
            config = run.path / operator['node_config']
            config_pin = run.manifest['immutable_files_sha256'][operator['node_config']]
            require(S.sha(S.read(config, 1024**2)) == config_pin, 'W08_NODE_CONFIG_CHANGED')
            peers = [row for row in S.PLAN['routes']['roster'] if row['operator_id'] == role]
            require(len(peers) == 1, 'W08_CONTEXT_ROSTER')
            common = {'run_directory': str(run.path), 'run_id': run.manifest['run_id'],
                'manifest_sha256': run.manifest_hash, 'node_config': str(config),
                'node_config_sha256': config_pin, 'node_image_sha256': node_build['binary']['sha256'],
                'network_id_hex': run.manifest['network_id_hex'], 'config_hash_hex': run.manifest['config_hash_hex'],
                'profile_id_hex': run.manifest['profile_id_hex'],
                'engine_genesis_sha256_hex': run.manifest['engine_genesis_sha256'],
                'transport_peer_id': peers[0]['cec_peer_id'], 'kind': kind, 'mode': run.manifest['mode'],
                'operator_id': role, 'signer_index': index}
            gate_pin = None
            if run.manifest['mode'] == 'cec' and role == 'v000':
                raw = lab.encoded({'schema': 'cec-w08-node-gate-context-v1', **common})
                lab.write_new(gate_root / role / 'context.json', raw)
                gate_pin = self.gate_pin = S.sha(raw)
            directory = runtime_root / role
            lab.new_directory(directory)
            path = directory / 'context.json'
            raw = lab.encoded({'schema': 'cec-w08-test-runtime-context-v1', **common,
                               'gate_context_sha256': gate_pin})
            lab.write_new(path, raw)
            self.bindings[role] = S.W08NodeRuntime(run, operator, held, path, S.sha(raw),
                                                  plan_version=schedule['schema'], kind=kind)

    def projection(self):
        for binding in self.bindings.values():
            binding.check()
        return {'schema': 'cec-w08-runtime-context-projection-v1',
            'run_id': self.run.manifest['run_id'], 'manifest_sha256': self.run.manifest_hash,
            'mode': self.run.manifest['mode'], 'kind': self.kind, 'gate_context_sha256': self.gate_pin,
            'contexts': {role: {'path': str(b.path.relative_to(self.run.path)), 'sha256': b.pin,
                               'node_image_sha256': b.image_sha256, 'argv': b.argv}
                         for role, b in self.bindings.items()}}

    def cancel(self):
        # Driver cleanup has already joined retained children before this call.
        # An expiry does not prevent best-effort cancellation under the real lease.
        self.held.assert_held(self.run, check_deadline=False)
        if self.gate_pin is None:
            return
        path = self.run.path / 'w08-node-gate/v000/cancel-all.json'
        value = {'schema': 'cec-w08-node-cancel-all-v1', 'context_sha256': self.gate_pin,
                 'reason': 'driver_cleanup'}
        if os.path.lexists(path):
            require(S.parsed(S.read(path, 16384), 16384) == value, 'W08_CANCEL_CHANGED')
        else:
            # Match serde_json's pretty Value encoding; never overwrite an intent.
            S.mod('lab').write_new(path, json.dumps(value, sort_keys=True, indent=2).encode())
        require(S.parsed(S.read(path, 16384), 16384) == value, 'W08_CANCEL_READBACK')


class OwnedRun:
    """Sampler facade around one plain Run and the base's retained handles."""
    def __init__(self, run, held, daemon_items, accounting):
        self.run, self.held, self.items, self.accounting = run, held, daemon_items, accounting
        self.w07 = None

    def __getattr__(self, name):
        return getattr(self.run, name)

    @property
    def owned(self):
        return types.SimpleNamespace(children=[(item['child'], item['native_record']) for item in self.items])

    def item(self, child):
        found = [item for item in self.items if item['child'] is child]
        require(len(found) == 1 and any(item is found[0] for item in S.OWNED), 'RETAINED_NATIVE_HANDLE')
        return found[0]

    def observe(self, child):
        self.held.assert_held(self.run)
        item = self.item(child)
        if S.exit_observed(item):
            return False
        S.owned_identity(item, True)
        require(self.run.check_process(item['native_record']), 'NATIVE_EXEC_IDENTITY_CHANGED')
        return True

    def require_service_child(self, child):
        require(self.observe(child), 'OWNED_NATIVE_NOT_LIVE')

    def assert_owned_records(self):
        self.held.assert_held(self.run)
        S.persisted_owned(self.run, self.items)
        live = self.live_items()
        require(all(self.observe(item['child']) for item in live),
                'EIGHT_LIVE_NATIVE_CHILDREN')

    def live_items(self):
        if self.w07 is None or len(self.w07.events) < 4:
            require(len(self.items) == 8, 'EIGHT_LIVE_NATIVE_CHILDREN')
            return self.items
        if len(self.w07.events) in (4, 5):
            census = self.w07.measurement_census([b['record'] for b in self.w07.original], self.check_process)
            return [item for item in self.items
                    if any(item['native_record'] is record for record in census['live_records'])]
        self.w07.require_primary_roles()
        stopped = [b['record'] for b in self.w07.original if b['validator_index'] == 3]
        live = [item for item in self.items if not any(item['native_record'] is row for row in stopped)]
        require(len(live) == 8 and len(self.items) == 10, 'W07_RESTART_LIVE_CENSUS')
        return live

    def check_process(self, record):
        found = [item for item in self.items
                 if B.process_identity(item['native_record']) == B.process_identity(record)]
        return len(found) == 1 and self.observe(found[0]['child'])

    def observations(self):
        values = []
        for item in self.items:
            child, native, record = item['child'], item['native_record'], item['record']
            require(self.item(child) is item, 'RETAINED_NATIVE_HANDLE')
            index = getattr(child, 'cec_accounting_index', None)
            require(type(index) is int and 0 <= index < len(self.accounting.rows)
                    and self.accounting.handles.get(index) is child, 'NATIVE_ACCOUNTING_HANDLE')
            row = self.accounting.rows[index]
            require(type(row['start_ticks']) is int and row['start_ticks'] > 0
                    and native['pid'] == record['pid'] == row['pid'] == child.pid
                    and str(native['start_ticks']) == str(record['start_ticks']) == str(row['start_ticks'])
                    and native['kind'] == row['role'] in ('node', 'engine'), 'NATIVE_ACCOUNTING_IDENTITY')
            require(record['reaped'] is True and record['identity_absent'] is True
                    and native.get('terminal') == 'EXIT_OBSERVED' and row['terminal'] == 'WAIT4_REAPED'
                    and type(child.returncode) is int
                    and native.get('exit_code') == record['exit_code'] == row['exit_code'] == child.returncode,
                    'NATIVE_ACCOUNTING_TERMINAL')
            values.append({'pid': child.pid, 'start_ticks': native['start_ticks'], 'kind': native['kind'],
                           'terminal': 'OWNED_CHILD_REAPED', 'exit_code': child.returncode})
        return values


def w07_barrier_plan(run, peer):
    """Bind the retained capability-free socket peer before preparation."""
    path = run.path / 'w07.sock'
    require(len(os.fsencode(path)) < 108 and not path.exists() and not path.is_symlink(),
            'W07_FRESH_SOCKET_PATH')
    peer.check()
    supervisor = peer.identity
    return {'schema': 'cec-w07-driver-barrier-v1', 'socket_path': str(path),
        'supervisor_pid': supervisor['pid'], 'supervisor_start_ticks': supervisor['start_ticks'],
        'supervisor_executable_sha256': supervisor['executable_sha256'], 'hold_timeout_seconds': 120}


def w07_descendant_chain(driver, leader, process, observe):
    """Check the actual descendant chain, not equality with the time wrapper."""
    require(driver['pid'] != leader.pid and leader.returncode is None
            and process['pid'] == leader.pid, 'W07_RETAINED_DRIVER_LEADER')
    root = observe(leader.pid)
    require(root['start_ticks'] == process['start_ticks'] and root['state'] not in ('Z', 'X'),
            'W07_RETAINED_DRIVER_LEADER')
    actual, seen, ancestry = observe(driver['pid']), set(), []
    require(actual['start_ticks'] == driver['start_ticks'], 'W07_RUST_DRIVER_IDENTITY')
    while actual['pid'] != leader.pid:
        require(actual['pid'] not in seen and len(seen) < 32 and actual['state'] not in ('Z', 'X'),
                'W07_RUST_DRIVER_DESCENDANT')
        seen.add(actual['pid'])
        ancestry.append({key:actual[key] for key in ('pid','start_ticks','parent_pid')})
        require(actual['parent_pid'] > 1, 'W07_RUST_DRIVER_DESCENDANT')
        actual = observe(actual['parent_pid'])
    after = observe(leader.pid)
    require(actual['start_ticks'] == root['start_ticks']
            and all(after[key] == root[key] for key in ('pid', 'start_ticks', 'parent_pid'))
            and after['state'] not in ('Z', 'X'),
            'W07_RETAINED_DRIVER_LEADER_CHANGED')
    ancestry.append({key:actual[key] for key in ('pid','start_ticks','parent_pid')})
    return ancestry


def w07_socket_peer(peer, driver):
    require(type(peer) is tuple and len(peer) == 3
            and peer[:2] == (driver['pid'], os.geteuid()) and driver['uid'] == os.geteuid(),
            'W07_SOCKET_PEER')


class W07Coordinator:
    """One retained warmup/stop/release/close/restart transition; no CLI authority."""
    def __init__(self, owned, directory, plan, freezes, launch, outage, generations, deadline_ns, peer):
        self.owned, self.directory, self.plan, self.freezes = owned, directory, plan, freezes
        self.launch, self.outage, self.accounting = launch, outage, generations
        self.deadline_ns, self.leader, self.process = deadline_ns, None, None
        self.driver_fd, self.stream, self.ready, self.ready_sha = None, None, None, None
        self.released = False
        self.peer = peer

    def continuity(self):
        self.outage.continuity()

    def authenticate(self, peer=None):
        self.peer.check()
        self.launch.check_holder()
        driver = self.ready['driver']
        require(any(row['child'] is self.leader for row in self.launch.children), 'W07_RETAINED_LAUNCH')
        w07_descendant_chain(driver, self.leader, self.process, S.process)
        pid = driver['pid']
        require(driver['uid'] == os.geteuid() and os.stat(f'/proc/{pid}').st_uid == os.geteuid()
                and os.getsid(pid) == self.leader.pid
                and B.unified_cgroup(Path(f'/proc/{pid}/cgroup')) == S.PLAN['resources']['cgroup']
                and B.sha(Path(f'/proc/{pid}/exe')) == driver['executable_sha256']
                    == self.freezes['expected_trace_provenance']['executing_binary_sha256'],
                'W07_RUST_DRIVER_EXEC_CONTEXT')
        for field, name in (('pid_namespace_inode', 'pid'), ('time_namespace_inode', 'time')):
            require(os.stat(f'/proc/{pid}/ns/{name}').st_ino == driver[field]
                    == os.stat(f'/proc/self/ns/{name}').st_ino, 'W07_DRIVER_NAMESPACE')
        if peer is not None:
            w07_socket_peer(peer, driver)
        if self.driver_fd is not None:
            poll = select.poll()
            poll.register(self.driver_fd, select.POLLIN)
            require(not poll.poll(0), 'W07_RUST_DRIVER_EXITED')
        return w07_descendant_chain(driver, self.leader, self.process, S.process)

    def remaining(self):
        require(C.TERMINATION_REQUESTED is None, 'EXTERNAL_TERMINATION')
        left = (self.deadline_ns - S.now_ns()) / 10**9
        require(left > 0, 'W07_BARRIER_DEADLINE')
        return min(left, S.remaining())

    def after_driver_start(self, child, process):
        require(self.leader is None, 'W07_BARRIER_ONCE')
        self.leader, self.process = child, process
        ready_path = self.directory / 'driver/warmup-terminal.json'
        while not ready_path.exists():
            self.continuity()
            require(child.returncode is None and not C.child_exited(child), 'W07_DRIVER_EXIT_BEFORE_READY')
            time.sleep(min(0.05, self.remaining()))
        self.ready, self.ready_sha = B.validate_w07_ready(self.directory, self.plan,
            self.owned.manifest['run_id'], self.owned.manifest_hash, self.owned.manifest['mode'],
            self.freezes['expected_trace_provenance'])
        bridge = self.ready['clock_bridge']
        clock = S.clock()
        require(clock == S.PLAN['clock'] and bridge['clock_name'] == clock['clock_name']
                and bridge['boot_id'] == clock['boot_id']
                and bridge['time_namespace_inode'] == clock['time_namespace']
                and bridge['monotonic_after_ns'] <= S.now_ns(), 'W07_LIVE_CLOCK_JOIN')
        self.deadline_ns = min(self.deadline_ns, bridge['monotonic_before_ns']
            + self.ready['hold_deadline_relative_ns'] - bridge['rust_relative_marker_ns'])
        self.authenticate()
        self.driver_fd = os.pidfd_open(self.ready['driver']['pid'])
        self.authenticate()
        path = Path(self.plan['w07_barrier']['socket_path'])
        info = path.lstat()
        require(stat.S_ISSOCK(info.st_mode) and info.st_uid == os.geteuid()
                and stat.S_IMODE(info.st_mode) == 0o600, 'W07_SOCKET_CONTEXT')
        self.stream = self.peer
        peer = self.peer.connect(self.ready['driver'], self.ready_sha, self.remaining())
        self.authenticate(peer)
        self.authenticate(peer)
        # Adapter evidence references are relative to the retained runtime directory.
        raw = S.read(ready_path, 65536)
        require(S.sha(raw) == self.ready_sha, 'W07_READY_CHANGED')
        S.new_file(S.DIRECTORY / 'w07-warmup-terminal.json', raw)
        armed = self.outage.arm({'path':'w07-warmup-terminal.json','sha256':self.ready_sha}, self.deadline_ns)
        ancestry = self.authenticate(peer)
        command = {'schema':'cec-w07-driver-barrier-v1','command':'release',
                   'ready_sha256':self.ready_sha,'start_monotonic_ns':armed['start_ns']}
        before_send = S.now_ns()
        timing = self.peer.release(command, self.remaining())
        sent_ns, finished_ns = timing['sent_monotonic_ns'], timing['finished_monotonic_ns']
        require(type(sent_ns) is int and type(finished_ns) is int
                and before_send <= sent_ns <= finished_ns <= S.now_ns(), 'W07_PEER_SEND_CLOCK')
        self.released = True
        barrier = self.plan['w07_barrier']
        S.new_file(self.directory/'w07-dispatch.json', S.encoded({
            'schema':'cec-w07-dispatch-v1','run_id':self.owned.manifest['run_id'],
            'mode':self.owned.manifest['mode'],'ready_sha256':self.ready_sha,
            'plan_sha256':self.ready['concurrent_plan_sha256'],'driver':self.ready['driver'],
            'retained_parent':{'pid':child.pid,'start_ticks':process['start_ticks'],
                               'lifecycle_index':child.cec_accounting_index},
            'supervisor':{'pid':barrier['supervisor_pid'],'start_ticks':barrier['supervisor_start_ticks'],
                          'executable_sha256':barrier['supervisor_executable_sha256']},
            'ancestry':ancestry,'command':command,'sent_monotonic_ns':sent_ns,
            'finished_monotonic_ns':finished_ns}))
        # Keep the authenticated Rust pidfd through measurement and terminal
        # closeout. The retained /usr/bin/time session owns child cleanup.
        # Rust authenticates its live peer again after receiving the release.
        # Retain the capability-free peer until the driver has terminated.

    def finish_measurement(self, resource, observation):
        require(self.released and resource['network_accounting']['status'] == 'COMPLETE'
                and self.leader.returncode == 0, 'W07_MEASURED_COLLECTION_INCOMPLETE')
        for filename in ('driver/trace.json', 'driver/summary.json', 'resources.json'):
            require((self.directory / filename).is_file(), 'W07_TERMINAL_EVIDENCE_REQUIRED')
        # The strict B validator has consumed the actual cutoff census, traces,
        # release and resource evidence. Retain its public observation and exact
        # bytes in the adapter's runtime evidence domain before any restart.
        raw = S.read(self.directory/'resources.json', 8 * 1024**2)
        S.new_file(S.DIRECTORY/'w07-measured-resources.json', raw, maximum=8 * 1024**2)
        S.save('w07-measured-census.json', {'schema':'cec-w07-measured-census-v1',
            'run_id':self.owned.manifest['run_id'], 'mode':self.owned.manifest['mode'],
            'measurement_cutoff_ns':self.accounting.cutoff_ns,'validation':observation,
            'trace_sha256':B.sha(self.directory/'driver/trace.json'),
            'summary_sha256':B.sha(self.directory/'driver/summary.json'),'resources_sha256':S.sha(raw)})
        self.outage.close_measurement(self.accounting.cutoff_ns,
            {'path':'w07-measured-census.json','sha256':B.sha(S.DIRECTORY/'w07-measured-census.json')},
            {'path':'w07-measured-resources.json','sha256':S.sha(raw)})

    def close(self):
        # Socket pathname remains as immutable run evidence. Never unlink/reuse it.
        stream, descriptor = self.stream, self.driver_fd
        self.stream = self.driver_fd = None
        primary = None
        for action in (lambda: stream.close() if stream is not None else None,
                       lambda: os.close(descriptor) if descriptor is not None else None):
            try:
                action()
            except BaseException as error:
                primary = B.remember_failure(primary, error)
        if primary is not None:
            raise primary


class Preparation:
    """Existing workload preparation with retained, authenticated address helpers."""
    def __init__(self, run):
        self.run, self.sequence = run, 0

    def read_address(self, path):
        value = B.read_json(path, 65536, True)
        require(type(value) is dict and type(value.get('address')) is str, 'ADDRESS_HELPER_OUTPUT')
        return value['address']

    def command_record(self, lab, argv, stdout, stderr, seconds):
        require(argv[:3] == [self.run.binary('wallet'), 'address', '--config'] and len(argv) == 4
                and str(Path(argv[3]).relative_to(self.run.path)) in self.run.manifest['immutable_files_sha256'],
                'ADDRESS_HELPER_ARGUMENTS')
        raw, item = S.command('wallet-address-' + str(self.sequence), argv,
            S.PLAN['input']['binary_sha256']['wallet'], seconds)
        self.sequence += 1
        require(item['record']['reaped'] and item['record']['exit_code'] == 0, 'ADDRESS_HELPER_TERMINAL')
        lab.write_new(stdout, raw)
        lab.write_new(stderr, b'')
        return 0


class W06NetworkHook:
    """Compose counter collection with the fixed W06 pressure capability."""
    def __init__(self, transport, pressure):
        require(all(callable(getattr(transport, name, None)) for name in
                    ('before_driver', 'retain_driver', 'after_driver', 'cancel', 'close'))
                and all(callable(getattr(pressure, name, None)) for name in
                    ('before_driver', 'retain_driver', 'after_driver', 'cancel', 'resource_children')),
                'W06_HOOK_CAPABILITY')
        self.transport, self.pressure = transport, pressure
        self.closed = False

    def before_driver(self):
        result = self.transport.before_driver()
        self.pressure.before_driver()
        return result

    def retain_driver(self, child, process, started_ns):
        self.transport.retain_driver(child, process, started_ns)
        self.pressure.retain_driver(child, process, started_ns)

    def after_driver(self, child, started_ns, finished_ns):
        self.pressure.after_driver(child, started_ns, finished_ns)
        return self.transport.after_driver(child, started_ns, finished_ns)

    def resource_children(self):
        return self.pressure.resource_children()

    def cancel(self):
        primary = None
        for action in (self.pressure.cancel, self.transport.cancel):
            try:
                action()
            except BaseException as error:
                primary = B.remember_failure(primary, error)
        if primary is not None:
            raise primary

    def close(self, primary=None):
        error = primary
        if not self.closed:
            if not self.pressure.finished:
                try:
                    self.pressure.cancel()
                except BaseException as secondary:
                    error = B.remember_failure(error, secondary)
            try:
                self.transport.close(error)
            except BaseException as secondary:
                error = B.remember_failure(error, secondary)
            self.closed = True
        if primary is None and error is not None:
            raise error


class CounterOwner:
    def __init__(self, run, holders, net_fds, user_fd, forwarders, launch, freezes):
        self.run, self.holders, self.net_fds, self.user_fd = run, holders, net_fds, user_fd
        self.forwarders, self.launch, self.freezes, self.hook = forwarders, launch, freezes, None

    def namespaces(self):
        values = {'bridge': S.namespaces()}
        for role, item in self.holders.items():
            S.owned_identity(item, True)
            observed = S.namespaces(item['child'].pid)
            require(observed == item['namespace'], 'COUNTER_HOLDER_NAMESPACE')
            S.mod('exec').namespace_identity(self.net_fds[role], 'net', observed['net'])
            S.mod('exec').namespace_identity(self.user_fd, 'user', observed['user'])
            values[role] = observed
        require(set(values) == {*S.ROLES, 'bridge'} and len({v['net'] for v in values.values()}) == 6,
                'COUNTER_NAMESPACE_CENSUS')
        return values

    def check(self, phase, deadline_ns, interval):
        with S.deadline_scope(deadline_ns):
            self.launch.check_holder()
            self.run.assert_owned_records()
            namespaces = self.namespaces()
            for role, item in self.forwarders.items():
                S.owned_identity(item, True)
                require(S.namespaces(item['child'].pid) == namespaces[role], 'FORWARDER_NAMESPACE_CHANGED')
                image = os.stat(f'/proc/{item["child"].pid}/exe')
                expected = Path(S.PLAN['input']['tool_images']['python']['path']).stat()
                require(os.path.samestat(image, expected), 'FORWARDER_IMAGE_CHANGED')
            for item in self.run.live_items():
                require(S.namespaces(item['child'].pid) == namespaces[item['native_record']['operator']],
                        'NATIVE_NAMESPACE_CHANGED')
            terminal = None
            if interval is not None:
                hook = self.hook
                require(hook is not None and hook.child is not None
                        and any(row['child'] is hook.child for row in self.launch.children)
                        and hook.child.returncode is not None
                        and type(interval) is tuple and len(interval) == 2
                        and hook.started == interval[0], 'COUNTER_DRIVER_IDENTITY')
                for retained in self.launch.children:
                    child = retained['child']
                    cleanup = getattr(child, 'cec_cleanup', None)
                    require(child.returncode is not None and type(cleanup) is dict
                            and cleanup.get('errors') == [] and cleanup.get('live_members_after') == []
                            and cleanup.get('forced_termination') is False, 'COUNTER_DRIVER_CLEANUP')
                    row = self.run.accounting.rows[child.cec_accounting_index]
                    require(self.run.accounting.handles[row['index']] is child
                            and row['terminal'] == 'WAIT4_REAPED' and row['exit_code'] == child.returncode,
                            'COUNTER_DRIVER_WAIT_CENSUS')
                terminal = True
            generated = self.run.path / 'generated-public.json'
            require(B.sha(generated) == self.run.manifest['immutable_files_sha256']['generated-public.json'],
                    'COUNTER_GENERATED_CONTEXT')
            return {'binding_without_route': N.expected_binding(self.run, self.freezes, B.sha(generated)),
                    'owned_process_roster': N.expected_processes(self.run.processes(), self.freezes['binary_sha256']),
                    'clock': S.clock(), 'namespaces': namespaces, 'driver_terminal': terminal}

    def collect(self, role, deadline_ns):
        require(role in (*S.ROLES, 'bridge'), 'COUNTER_ROLE')
        if role == 'bridge':
            # Topology helpers use the same declared transport budget in both
            # modes; restore driver affinity before the next ownership check.
            with B.launch_affinity(B.ALL_CPUS):
                value = S.snapshot(role, deadline_ns=deadline_ns)
        else:
            value = S.call(self.holders[role], 'snapshot', 30, deadline_ns=deadline_ns)['snapshot']
        return S.encoded(value)


def pre_engine(run, items, holders, net_fds, user_fd, client):
    probes = []
    until = time.monotonic() + S.remaining(S.PROBE_SECONDS)
    for role in S.VALIDATORS:
        item = S.start_probe(role, holders[role], net_fds[role], user_fd)
        probes.append((role, item))
        require(item['line'].receive(10) == {'status': 'PROBE_READY', 'role': role,
                'namespace': holders[role]['namespace']}, 'PROBE_READY_CONTEXT')
        S.save('probe-holder-' + role + '-before-go.json',
               S.probe_holder(role, holders[role], net_fds[role], user_fd))
        item['line'].send({'op': 'go'})
    results = []
    for role, item in probes:
        ready = item['line'].receive(max(.001, until - time.monotonic()))
        row = next(row for row in S.PLAN['routes']['roster'] if row['operator_id'] == role)
        require(ready['status'] == 'ABCI_LISTENING' and ready['role'] == role
                and ready['namespace'] == holders[role]['namespace'] and ready['endpoint'] == row['abci']
                and S.integer(ready['attempts'], 1, 750), 'DIRECT_ABCI_PROBE_CONTEXT')
        S.save('probe-holder-' + role + '-after-result.json',
               S.probe_holder(role, holders[role], net_fds[role], user_fd))
        item['line'].send({'op': 'stop'})
        require(S.reap(item, time.monotonic() + S.remaining(3)) == 0, 'PROBE_EXIT')
        results.append(ready)
    S.fresh_node_heads(run, items, info_transport=client.info)
    for role in S.VALIDATORS:
        S.save('probe-holder-' + role + '-before-engines.json',
               S.probe_holder(role, holders[role], net_fds[role], user_fd))
    return results


def h2_request(client, address, body, until):
    value, reason = client.exchange(address, body,
        deadline_ns=min(S.PLAN['work_deadline_ns'], int(until * 10**9)))
    if reason is not None:
        codes = {'API_BUSY': 'API_BUSY', 'API_NOT_READY': 'API_NOT_READY',
                 'REQUEST_UNAVAILABLE': 'API_UNAVAILABLE', 'REQUEST_TIMEOUT': 'API_DEADLINE'}
        raise S.Failure(codes.get(reason, 'H2_TRANSPORT_FAILURE'))
    return value


class W07SignedHeads:
    """Existing genuine full-history replay, restricted to requested live roles."""
    def __init__(self, run):
        self.run, self.sequence = run, 0

    def __call__(self, roles, deadline_ns):
        require(roles in (('v000', 'v001', 'v002', 'v003'), ('v000', 'v001', 'v002')),
                'W07_SIGNED_HEAD_ROLES')
        run, heads = self.run, {}
        selected = [v for v in run.manifest['validators'] if v['operator_id'] in roles]
        with S.deadline_scope(deadline_ns):
            # A common committed height is checked independently on every live
            # role. This does not reinterpret health labels as a signed head.
            while True:
                heights = []
                for operator in selected:
                    try:
                        health = run.public_request(operator['api_address'], {'operation':'get_health'}, timeout=2)
                    except T.TransportFailure as error:
                        require(str(error) in {'CLIENT_REQUEST_TIMEOUT', 'CLIENT_API_BUSY',
                            'CLIENT_REQUEST_UNAVAILABLE', 'CLIENT_API_NOT_READY'},
                            'W07_HEAD_TRANSPORT_FAILURE')
                        break
                    good = S.health_context(health, run.manifest, S.PLAN['input']['profile_identity'])
                    if not good:
                        break
                    require(1 <= health['height'] <= 4096, 'W07_HEAD_HEIGHT_BOUND')
                    heights.append(health['height'])
                if len(heights) == len(roles) and (len(roles) == 3 or len(set(heights)) == 1):
                    break
                time.sleep(min(0.2, S.remaining()))
            height = min(heights)
            sequence = self.sequence
            self.sequence += 1
            for operator in selected:
                role = operator['operator_id']
                directory = S.DIRECTORY / f'w07-signed-{sequence:02d}-{role}'
                directory.mkdir(mode=0o700)
                size, checkpoint = 0, None
                for current in range(1, height+1):
                    S.remaining()
                    checkpoint = run.public_request(operator['api_address'],
                        {'operation':'get_checkpoint','height':current}, timeout=2)
                    require(checkpoint['height'] == current, 'W07_CHECKPOINT_SEQUENCE')
                    for field, name, limit in (('block_json_b64', f'block-{current}.json', 16*1024**2),
                                               ('commit_json_b64', f'commit-{current}.json', 4*1024**2)):
                        text = checkpoint[field]
                        require(type(text) is str and len(text) <= 2*limit, 'W07_CHECKPOINT_BOUND')
                        raw = base64.b64decode(text, validate=True)
                        size += len(raw)
                        require(0 < len(raw) <= limit and size <= 256*1024**2
                                and base64.b64encode(raw).decode() == text, 'W07_CHECKPOINT_BOUND')
                        S.new_file(directory/name, raw, maximum=limit)
                raw, _ = S.command(f'w07-replay-{sequence:02d}-{role}',
                    [run.binary('generator'),'__replay',str(run.path),str(directory),str(height)],
                    S.PLAN['input']['binary_sha256']['generator'], S.remaining(120), 65536,
                    workers=run.manifest['resources']['proof_workers'])
                replay = S.parsed(raw, 65536)
                require(replay['status'] == 'VERIFIED_SIGNED_FULL_REPLAY'
                        and replay['height'] == replay['verified_blocks'] == height
                        and replay['engine_genesis_sha256'] == run.manifest['engine_genesis_sha256'],
                        'W07_SIGNED_REPLAY_SCOPE')
                require(all(replay[field] == checkpoint['replay'][field]
                            for field in ('state_hash_hex','root_hex','tree_size'))
                        and replay['native_tip_hex'] == checkpoint['replay']['engine_block_hash_hex']
                        and S.hexdigest(replay['state_hash_hex']), 'W07_SIGNED_REPLAY_JOIN')
                S.new_file(directory/'verified-replay.json', raw)
                heads[role] = {'height':height,'app_hash':replay['state_hash_hex']}
            require(len({(h['height'],h['app_hash']) for h in heads.values()}) == 1,
                    'W07_SIGNED_HEAD_DISAGREEMENT')
        return heads


def checked_failure(error):
    classes = (Refused, S.Failure, B.Failure, C.Failure, C.Termination)
    if Q is not None:
        classes += (Q.Failure,)
    if V is not None:
        classes += (V.Failure,)
    if J is not None:
        classes += (J.Invalid,)
    if D is not None:
        classes += (D.Invalid,)
    outage_module = MODULES.get('cec-benchmark-outage.py')
    outage_failure = None if outage_module is None else getattr(outage_module, 'Failure', None)
    if isinstance(outage_failure, type) and issubclass(outage_failure, BaseException):
        classes += (outage_failure,)
    if isinstance(error, classes) \
            and re.fullmatch('[A-Z][A-Z0-9_]{1,79}', str(error)):
        return str(error)
    return 'NAMESPACE_MEASUREMENT_FAILED'


def positive_checked_failure(error, modules):
    """Preserve fixed failure codes from retained positive-only modules."""
    classes = []
    if type(modules) is dict:
        for module in modules.values():
            for name in ("Failure", "Invalid"):
                candidate = getattr(module, name, None)
                if isinstance(candidate, type) and issubclass(candidate, BaseException):
                    classes.append(candidate)
    if classes and isinstance(error, tuple(classes)) \
            and re.fullmatch('[A-Z][A-Z0-9_]{1,79}', str(error)):
        return str(error)
    return checked_failure(error)


def sequential_exit(observation, exit_code):
    """Return collection status; a valid drain cannot rescue an action outcome."""
    require(type(exit_code) is int, 'SEQUENTIAL_DRIVER_EXIT')
    if observation.get('schema') == 'cec-sequential-driver-observation-v2':
        drain = observation.get('drain')
        require(type(drain) is dict and drain.get('terminal') is True
                and drain.get('collection_state') in {'COLLECTION_COMPLETE', 'INCOMPLETE'},
                'SEQUENTIAL_DRAIN_NOT_TERMINAL')
        require(observation.get('state') in {'PASS', 'INCOMPLETE'}
                and type(observation.get('expected_driver_exit_code')) is int
                and observation['expected_driver_exit_code'] == exit_code
                and exit_code == (0 if observation['state'] == 'PASS' else 1),
                'SEQUENTIAL_DRAIN_DRIVER_EXIT')
        return 'PASS'
    else:
        require(observation.get('schema') == 'cec-sequential-driver-observation-v1'
                and (exit_code != 0 or observation.get('state') == 'PASS'),
                'SEQUENTIAL_DRIVER_FALSE_PASS')
        return 'PASS' if exit_code == 0 else 'FAIL'


def execute(value, accounting):
    lab = S.mod('lab')
    sequential = value.get('execution') == 'sequential'
    selected_w07 = value.get('schema') == W07_SCHEMA
    selected_w08 = value.get('schema') == W08_SCHEMA
    selected_w06 = value.get('schema') == W06_SCHEMA
    selected_w09 = value.get('schema') == W09_SCHEMA
    selected_privacy = value.get('schema') == PRIVACY_SCHEMA
    privacy_session = privacy_module = None
    selected_recovery = value.get('schema') == RECOVERY_SCHEMA
    recovery_session = w09_module = w09_execution = None
    w06_module = w06_execution = w06_authority = w06_paths = combined_hook = None
    directory = Path(S.PLAN['input']['run']) / 'evidence' / (
        ('sequential-' if sequential else 'concurrent-') + value['name'])
    lab.new_directory(directory)
    result = {'schema': 'cec-sequential-namespace-supervisor-v1' if sequential else 'cec-concurrent-supervisor-v1', 'status': 'RUNNING',
              'run_id': value['run_id'], 'mode': S.PLAN['input']['mode'], 'kind': value['kind'],
              'manifest_sha256': value['manifest_sha256'], 'cgroup_io_mode': value['cgroup_io_mode'],
              'workload_sha256': value['workload_sha256'], 'supervisor_sha256': PINS['cec-bench-concurrent.py'],
              'namespace_controller_sha256': S.CONTRACT.extra_sources[SELF.name],
              'namespace_runtime_plan_sha256': S.PLAN['plan_sha256'],
              'scope': ('Bounded sequential E2E actions over owned namespaces; collection PASS is not an A5 verdict.'
                        if sequential else 'Bounded independent arrivals over owned namespaces; collection PASS is not an A5 verdict.'),
              'transport_resource_scope': 'Namespace holders and TCP forwarding helpers share CPUs0-11 in both modes; '
                  'native applications use0-7 and the driver/supervisor use8-11. Whole-service accounting includes helpers.',
              'cleanup_failure_codes': []}
    lab.write_new(directory / 'result.json', lab.encoded(result))
    unit = 'cec-bench-concurrent-' + value['name'] + '.service'
    holders, descriptors, items, forwarders = {}, [], [], {}
    launch = hook = producer = owned = run = None
    w07 = w07_peer = generations = outage = daemon_cleanup = None
    w08_runtime = None
    native_stopped, primary = False, None
    try:
        with S.lease(types.SimpleNamespace(path=Path(S.PLAN['input']['run']))) as held:
            try:
                result['cpu_topology'] = B.topology()
                result['host_ram_before'] = B.host_ram_headroom()
                result['resource_contract_before'] = B.resource_contract(unit, io_mode=value['cgroup_io_mode'],
                    expected_service_seconds=S.CONTRACT.service_seconds)
                require(result['resource_contract_before']['relative_path'] == S.PLAN['resources']['cgroup'],
                        'SERVICE_CGROUP_CHANGED')
                ops = operations(held)
                run = lab.Run(held.path, context=lab.RunContext(ops))
                S.RUN = run
                resources = B.matched_native_resources(C, run.manifest['resources'],
                    'cec-w08-workload-v1' if selected_w08 else None, 'MATCHED_NATIVE_RESOURCES')
                result['validated_resource_settings'] = resources
                workload_path = B.canonical(Path(value['workload']), S.REPO / '.local', True)
                workload_raw = S.read(workload_path, 65536)
                require(S.sha(workload_raw) == value['workload_sha256'], 'WORKLOAD_PIN')
                workload = S.parsed(workload_raw, 65536)
                require((workload.get('schema') == 'cec-w07-workload-v1') == selected_w07,
                        'W07_EXPLICIT_WORKLOAD_SELECTION')
                require((workload.get('schema') == 'cec-w08-workload-v1') == selected_w08,
                        'W08_EXPLICIT_WORKLOAD_SELECTION')
                if selected_w06:
                    ref = value['w06_authority']
                    path = B.canonical(Path(ref['path']), B.SUPPORT / 'evidence')
                    require(B.sha(path) == ref['sha256'], 'W06_AUTHORITY_CHANGED')
                    w06_authority = B.read_json(path)
                    w06_module = successor_module(W06_CONTROLLER, w06_authority.get('source_sha256'))
                    purpose = ('measured' if workload.get('schema') == w06_module.MEASURED else 'readiness')
                    w06_module.workload(workload, allow_measured=purpose == 'measured')
                    w06_module.honest_workload(workload, value['kind'], allow_measured=purpose == 'measured')
                    schedule = {'schema': 'cec-concurrent-load-plan-v3'}
                elif selected_w09:
                    ref = value['w09_authority']
                    path = B.canonical(Path(ref['path']), B.SUPPORT / 'evidence')
                    require(B.sha(path) == ref['sha256'], 'W09_AUTHORITY_CHANGED')
                    w09_authority = B.read_json(path)
                    w09_module = successor_module(W09_CONTROLLER, w09_authority.get('source_sha256'))
                    schedule = w09_module.validate_workload(workload)
                else:
                    schedule = V.validate_workload(workload) if sequential else B.validate_workload(workload)
                args = types.SimpleNamespace(**{name: Path(value[name]) if name in
                    ('driver', 'driver_freeze', 'network_freeze') else value[name] for name in
                    ('driver', 'driver_freeze', 'network_freeze', 'driver_sha256',
                     'driver_freeze_sha256', 'network_freeze_sha256')})
                measured_context = None
                if not selected_w07:
                    executable, freezes = (V.load_freezes(args, run, B) if sequential else
                                           B.load_freezes(args, run, 'cec-concurrent-load-plan-v1' if selected_w09
                                                          else schedule['schema']))
                    measured_context = validate_measured_context(value, run, freezes)
                    if measured_context is not None:
                        result.update(measured_context)
                if selected_w08:
                    node_ref = value['w08_node_build']
                    node_path = B.canonical(Path(node_ref['path']), B.SUPPORT / 'evidence')
                    require(B.sha(node_path) == node_ref['sha256'], 'W08_NODE_BUILD_CHANGED')
                    node_build = B.read_json(node_path)
                    driver_build, _, _ = B.resolve_driver_freeze(args.driver_freeze, args.driver_freeze_sha256)
                    network_build = B.read_json(args.network_freeze)
                    B.validate_w08_node_build(node_build, driver_build, network_build)
                require(os.statvfs(run.path).f_bavail * os.statvfs(run.path).f_frsize >= B.MIN_FREE,
                        'DISK_RESOURCE_STOP')
                owner_binding_reference = (measured_context.get('owner_measurement_binding_reference')
                    if measured_context is not None else None)
                accounting.phase = 'prepare'
                S.fresh_run(run)
                if selected_w06:
                    if owner_binding_reference is not None:
                        w06_module.validate_owner_measured_authority(w06_authority, S.PLAN, freezes, B, run,
                            binding_reference=owner_binding_reference)
                    else:
                        w06_module.validate_authority(w06_authority, S.PLAN, freezes, B, run, purpose=purpose)
                    plan, hashes, w06_paths, w06_execution = w06_module.prepare(S=S, B=B, common=Preparation(run),
                        lab=lab, run=run, held=held, directory=directory, workload_value=workload,
                        freezes=freezes, authority_value=w06_authority, purpose=purpose, kind=value['kind'],
                        **({'operational_binding_reference': owner_binding_reference}
                           if owner_binding_reference is not None else {}))
                    selected_plan = B.read_json(plan, 65536, True)
                    executable, freezes = B.load_freezes(args, run, selected_plan['schema'],
                                                          concurrent_plan=selected_plan)
                    # The second load adds exact barrier provenance only; every source, image and descriptor
                    # already authenticated before proof generation must remain identical.
                    if owner_binding_reference is not None:
                        w06_module.validate_owner_measured_authority(w06_authority, S.PLAN, freezes, B, run,
                            binding_reference=owner_binding_reference)
                    else:
                        w06_module.validate_authority(w06_authority, S.PLAN, freezes, B, run, purpose=purpose)
                    result['w06_authority'] = value['w06_authority']
                    result['w06_purpose'] = w06_module.MEASURED_SCOPE if purpose == 'measured' else w06_module.SCOPE
                    result['planned_actions'] = workload['honest']['measured_actions'] + 1
                    result['warmup_actions'] = 1
                    result['measured_actions'] = workload['honest']['measured_actions']
                elif selected_w09:
                    if owner_binding_reference is not None:
                        w09_module.owner_measured_authority(w09_authority, S.PLAN, freezes, B,
                            binding_reference=owner_binding_reference)
                    else:
                        w09_module.authority(w09_authority, S.PLAN, freezes, B,
                                             expected_purpose=w09_module.workload_purpose(workload))
                    plan, hashes, w09_paths = w09_module.prepare(S, B, lab, run, held, directory, value, workload, freezes, w09_authority,
                        **({'operational_binding_reference': owner_binding_reference}
                           if owner_binding_reference is not None else {}))
                    result['w09_authority'] = value['w09_authority']
                    result['planned_actions'], result['warmup_actions'], result['measured_actions'] = 5, 1, 4
                elif selected_privacy:
                    privacy_module = successor_module(PRIVACY_CONTROLLER, freezes['source_sha256'])
                    declaration = privacy_module.shape(value['a4_privacy'])
                    privacy_authority = privacy_module.authority_record(declaration['authority'], B)
                    privacy_module.validate_authority(privacy_authority, S.PLAN, freezes, B, run)
                    require(declaration['run_id'] == run.manifest['run_id']
                            and declaration['manifest_sha256'] == run.manifest_hash
                            and declaration['wallet_binary_sha256'] == run.manifest['binaries']['wallet']['sha256'], 'PRIVACY_RUN_BINDING')
                    lab.new_directory(directory / 'private');plan = directory / 'private/privacy-declaration.json'
                    raw = S.encoded(declaration);lab.write_new(plan,raw)
                    hashes = {'wrapper_sha256':S.sha(raw),'reference_sha256':S.sha(raw)}
                    result.update(planned_actions=1,warmup_actions=0,measured_actions=0,scenario_actions=1,
                                  performance_population=False,privacy_scan='NOT_RUN')
                elif selected_recovery:
                    recovery_module = successor_module(RECOVERY_CONTROLLER, freezes['source_sha256'])
                    declaration = recovery_module.shape(value['a4_recovery'])
                    recovery_authority = recovery_module.authority_record(declaration['authority'], B)
                    recovery_module.validate_authority(recovery_authority, S.PLAN, freezes, B, run)
                    require(declaration['run_id'] == run.manifest['run_id']
                            and declaration['manifest_sha256'] == run.manifest_hash
                            and declaration['wallet_binary_sha256'] == run.manifest['binaries']['wallet']['sha256'],
                            'RECOVERY_RUN_BINDING')
                    for name in ('sender_config', 'recipient_config', 'payment_request'):
                        ref = declaration[name]
                        original = Path(ref['path'])
                        require(original.is_relative_to(run.path), 'RECOVERY_PRIVATE_INPUT_SCOPE')
                        require(S.sha(S.read(original, recovery_module.MAX_JSON)) == ref['sha256'],
                                'RECOVERY_PRIVATE_INPUT_CHANGED')
                        if name != 'payment_request':
                            require(run.manifest['immutable_files_sha256'].get(str(original.relative_to(run.path)))
                                    == ref['sha256'], 'RECOVERY_INITIALIZER_PIN')
                    lab.new_directory(directory / 'private')
                    plan = directory / 'private/recovery-declaration.json'
                    declaration_raw = S.encoded(declaration)
                    lab.write_new(plan, declaration_raw)
                    hashes = {'wrapper_sha256': S.sha(declaration_raw),
                              'reference_sha256': S.sha(declaration_raw)}
                    result.update(planned_actions=1, warmup_actions=0, measured_actions=0,
                                  scenario_actions=1, performance_population=False)
                elif sequential:
                    plan, counts = V.prepare(Preparation(run), lab, run, directory, workload, value['kind'])
                    hashes = {'wrapper_sha256': B.sha(plan), 'reference_sha256': B.sha(plan)}
                    result['planned_actions'] = counts['planned_actions']
                    result['warmup_actions'] = counts['warmup_actions']
                    result['measured_actions'] = counts['measured_actions']
                else:
                    if selected_w07:
                        w07_peer = Q.Peer(S, B, run, S.PLAN['work_deadline_ns'])
                    plan, hashes = B.prepare(Preparation(run), lab, run, directory, workload, value['kind'],
                        **({'w07_barrier':w07_barrier_plan(run, w07_peer)} if selected_w07 else {}),
                        **({'w08_qualification': {
                            'schema': 'cec-w08-preparation-qualification-v1',
                            'run_directory': str(run.path), 'run_id': run.manifest['run_id'],
                            'manifest_sha256': run.manifest_hash, 'mode': run.manifest['mode'], 'kind': value['kind'],
                            'node_build': node_build, 'driver_build': driver_build, 'network_build': network_build,
                            'references': {'node_build': value['w08_node_build'],
                                'driver_build': {'path': str(args.driver_freeze), 'sha256': args.driver_freeze_sha256},
                                'network_build': {'path': str(args.network_freeze), 'sha256': args.network_freeze_sha256}}}}
                           if selected_w08 else {}))
                if selected_w07:
                    # New component pins are supplied only by the primary's
                    # reviewed final freeze; this integration never guesses them.
                    require(S.hexdigest(PINS.get('cec-benchmark-outage.py')), 'W07_REVIEWED_ADAPTER_PIN_REQUIRED')
                    outage_module = load('cec-benchmark-outage.py', PINS['cec-benchmark-outage.py'])
                    selected_plan = B.read_json(plan, 65536, True)
                    executable, freezes = B.load_freezes(args, run, schedule['schema'], concurrent_plan=selected_plan)
                    measured_context = validate_measured_context(value, run, freezes)
                    if measured_context is not None:
                        result.update(measured_context)
                result['freezes'] = freezes
                result['plans'] = hashes
                if selected_w08:
                    w08_runtime = W08RuntimeContexts(run, held, value['kind'], schedule,
                        node_build, driver_build, network_build)
                    result['w08_runtime_contexts'] = w08_runtime.projection()
                    result['w08_node_build'] = value['w08_node_build']
                lab.atomic_json(directory / 'result.json', result)
                accounting.phase = 'startup'
                net_fds, user_fd = topology(holders, descriptors)
                before_offloads = offloads_all(holders)
                baseline = snapshot_all(holders)
                S.save('topology-before-private.json', {'offloads': before_offloads, 'snapshots': baseline})
                forwarders = S.forwarders_start(baseline, net_fds, user_fd)
                client = T.Client(S, holders['client'], net_fds['client'], user_fd)
                ops.client = client
                with B.launch_affinity(B.NETWORK_CPUS, restore=B.ALL_CPUS):
                    for index, operator in enumerate(run.manifest['validators']):
                        item = S.start_daemon(run, operator, 'node', net_fds[operator['operator_id']], user_fd, items,
                            **({'w08_runtime': w08_runtime.bindings[operator['operator_id']]}
                               if w08_runtime is not None else {}))
                        accounting.tag(item['child'], 'node', index)
                result['abci_probes'] = pre_engine(run, items, holders, net_fds, user_fd, client)
                with B.launch_affinity(B.NETWORK_CPUS, restore=B.ALL_CPUS):
                    for index, operator in enumerate(run.manifest['validators']):
                        item = S.start_daemon(run, operator, 'engine', net_fds[operator['operator_id']], user_fd, items)
                        accounting.tag(item['child'], 'engine', index)
                result['signed_h2'] = S.signed_h2(run, items,
                    api_request=lambda address, body, until: h2_request(client, address, body, until))
                owned = OwnedRun(run, held, items, accounting)
                if selected_w07:
                    daemon_cleanup = S.W07DaemonCleanup(run, held, items)
                    generations = B.W07ExpectedGenerations(accounting, run_id=value['run_id'],
                        mode=run.manifest['mode'], workload='W07', plan_version=selected_plan['schema'],
                        original=[(item['native_record'], item['child']) for item in items],
                        event_directory=S.DIRECTORY)
                    owned.w07 = generations
                    outage = outage_module.Outage(S, B, run, held, items, accounting, net_fds, user_fd,
                        W07SignedHeads(run), cleanup=daemon_cleanup, event_observer=generations.accept_event,
                        restart_observer=generations.bind_restart)
                os.sched_setaffinity(0, B.DRIVER_CPUS)
                py = S.PLAN['input']['tool_images']['python']
                image = value['time_image']
                fd, _ = S.mod('exec').verified_executable(Path(image['path']), image['sha256'],
                                                          time.monotonic() + S.remaining(5))
                try:
                    require(os.fstat(fd).st_size == image['bytes'], 'TIME_IMAGE_SIZE')
                finally:
                    os.close(fd)
                if selected_w09:
                    executable = Path(py['path'])
                    w09_execution = B.W09DriverExecution(python_image=py, driver_source=w09_paths['driver_source'],
                        source_sha256=w09_authority['source_sha256'], run_id=run.manifest['run_id'], manifest_sha256=run.manifest_hash,
                        purpose=w09_module.workload_purpose(workload))
                launch = B.RetainedNamespaceLaunch(holders['client']['child'],
                    service_cgroup=S.PLAN['resources']['cgroup'], python_image=py['path'], time_image=image['path'],
                    executable_hashes={py['path']: py['sha256'], image['path']: image['sha256'],
                                       str(executable): py['sha256'] if selected_w09 else value['driver_sha256'],
                                       **({str(w06_paths['malformed_helper']):
                                           w06_authority['roles']['malformed_helper']['sha256']}
                                          if selected_w06 else {})})
                counter = CounterOwner(owned, holders, net_fds, user_fd, forwarders, launch, freezes)
                namespaces = counter.namespaces()
                generated_sha = B.sha(run.path / 'generated-public.json')
                work_deadline = S.PLAN['work_deadline_ns'] - FINAL_WORK_RESERVE_NS
                require(S.now_ns() + 60 * 10**9 < work_deadline, 'DRIVER_AND_FINAL_COLLECTION_BUDGET')
                if selected_w07:
                    w07 = W07Coordinator(owned, directory, selected_plan, freezes, launch, outage,
                                         generations, work_deadline, w07_peer)
                producer = P.Producer(directory / 'private', adapter=N, route_plan=S.PLAN['routes'],
                    binding_without_route=N.expected_binding(run, freezes, generated_sha),
                    processes=N.expected_processes(run.processes(), freezes['binary_sha256']),
                    clock=S.clock(), namespaces=namespaces, collect=counter.collect, check_owned=counter.check,
                    whole_deadline_ns=work_deadline, snapshot_budget_ns=SNAPSHOT_NS)
                hook = H.NetworkHook(producer, whole_deadline_ns=work_deadline,
                                     driver_sha256=py['sha256'] if selected_w09 else value['driver_sha256'])
                counter.hook = hook
                if selected_w06:
                    w06_execution.configure_live(route_plan=S.PLAN['routes'], launch=launch)
                    combined_hook = W06NetworkHook(hook, w06_execution)
                accounting.phase = 'driver'
                if selected_privacy:
                    privacy_session = privacy_module.prepare_native(S=S,B=B,C=C,lab=lab,run=run,held=held,
                        holders=holders,net_fds=net_fds,user_fd=user_fd,items=items,accounting=accounting,
                        client=client,owned=owned,launch=launch,directory=directory,
                        declaration=value['a4_privacy'],work_deadline=work_deadline,freezes=freezes)
                    result['a4_privacy'] = privacy_session.result
                    privacy_session.execute();result['driver_exit_code']=0;hook.close()
                elif selected_recovery:
                    recovery_module = successor_module(RECOVERY_CONTROLLER, freezes['source_sha256'])
                    recovery_session = recovery_module.prepare_native(S=S, B=B, C=C, lab=lab, run=run, held=held,
                        holders=holders, net_fds=net_fds, user_fd=user_fd, items=items, accounting=accounting,
                        client=client, owned=owned, launch=launch, directory=directory,
                        declaration=value['a4_recovery'], work_deadline=work_deadline, freezes=freezes)
                    result['a4_recovery'] = recovery_session.execute()
                    result['driver_exit_code'] = 0
                    hook.close()
                else:
                    result['driver_exit_code'] = B.supervise(C, T.LabFacade(lab, client), owned,
                        directory, executable, plan, unit, S.PLAN['resources']['cgroup'], value['cgroup_io_mode'],
                        {'freezes': freezes, 'generated_public_sha256': generated_sha,
                         'route_plan': S.PLAN['routes'], 'namespaces': namespaces},
                        network_hook=combined_hook if selected_w06 else hook,
                        launch_context=launch, driver_work_deadline_ns=work_deadline,
                        storage_requester=client.sample_request, child_observer=owned.observe,
                        expected_service_seconds=S.CONTRACT.service_seconds,
                        plan_version='cec-concurrent-load-plan-v1' if sequential else schedule['schema'],
                        **({'w07_hook':w07} if selected_w07 else {}),
                        **({'w09_driver':w09_execution} if selected_w09 else {}))
                    require(C.TERMINATION_REQUESTED is None, 'EXTERNAL_TERMINATION')
                    resource = B.read_json(directory / 'resources.json', B.MAX_RESOURCE_JSON, True)
                    require(resource['network_accounting']['status'] == 'COMPLETE', 'NETWORK_COUNTERS_INCOMPLETE')
                    (combined_hook if selected_w06 else hook).close()
                if selected_w06:
                    result['honest_driver'] = B.validate_trace(directory, value['run_id'], value['manifest_sha256'],
                        run.manifest['mode'], value['kind'], hashes['wrapper_sha256'],
                        freezes['expected_trace_provenance'])
                if selected_w07:
                    result['driver'] = B.validate_trace(directory, value['run_id'], value['manifest_sha256'],
                        run.manifest['mode'], value['kind'], hashes['wrapper_sha256'],
                        freezes['expected_trace_provenance'], w07=generations)
                    w07.finish_measurement(resource, result['driver'])
                    result['w07_fault_events'] = outage.restart(S.PLAN['work_deadline_ns'])
                accounting.phase = 'replay'
                result['verified_replay'] = run.verify()
                if selected_w06 or selected_w09 or selected_recovery or selected_privacy:
                    S.daemon_stop(run, items, strict=True)
                    native_stopped = True
                    result['stopped'] = {'status':'STOPPED','process_records':len(items),'history_preserved':True,'already_stopped':False}
                    if selected_privacy:
                        result['a4_privacy'] = privacy_session.after_stopped(result['verified_replay'])
                        result['status'] = 'PASS'
                    elif selected_recovery:
                        result['a4_recovery'] = recovery_session.after_stopped(result['verified_replay'])
                        result['status'] = 'PASS'
                    elif selected_w06:
                        result['driver'] = w06_execution.after_stopped(result['verified_replay'], result['honest_driver'])
                        result['status'] = 'PASS' if result['driver_exit_code'] == 0 else 'FAIL'
                    else:
                        result['driver'] = w09_module.after_stopped(S=S, B=B, run=run, directory=directory,
                            authority_value=w09_authority, replay=result['verified_replay'], plan_hash=hashes['wrapper_sha256'])
                        result['status'] = 'PASS' if result['driver_exit_code'] == 0 else 'FAIL'
                elif sequential:
                    result['driver'] = V.validate_trace(directory, run, hashes, freezes, B, J,
                                                        drain_validator=D)
                    result['status'] = sequential_exit(result['driver'], result['driver_exit_code'])
                elif not selected_w07:
                    result['driver'] = B.validate_trace(directory, value['run_id'], value['manifest_sha256'],
                        run.manifest['mode'], value['kind'], hashes['wrapper_sha256'], freezes['expected_trace_provenance'])
                    result['status'] = 'PASS' if result['driver_exit_code'] == 0 else 'FAIL'
                else:
                    result['status'] = 'PASS' if result['driver_exit_code'] == 0 else 'FAIL'
            except BaseException as error:
                primary = error
                result['status'], result['failure_code'] = 'FAIL', checked_failure(error)
            finally:
                # Non-throwing cancellation during closeout cannot erase an earlier
                # exception or prevent another retained child/descriptor attempt.
                @C.cleanup_guard
                def cleanup():
                    nonlocal primary, native_stopped
                    accounting.phase = 'teardown'
                    def attempt(action):
                        nonlocal primary
                        try:
                            return action()
                        except BaseException as error:
                            primary = B.remember_failure(primary, error)
                            result['cleanup_failure_codes'].append(checked_failure(error))
                            return None
                    if privacy_session is not None:
                        attempt(lambda: privacy_session.close(S.PLAN['stop_deadline_ns']))
                    if recovery_session is not None:
                        attempt(lambda: recovery_session.close(S.PLAN['stop_deadline_ns']))
                    attempt(S.begin_cleanup)
                    if w07 is not None:
                        attempt(w07.close)
                    if w07_peer is not None:
                        attempt(w07_peer.close)
                    if combined_hook is not None:
                        attempt(lambda: combined_hook.close(primary))
                    elif hook is not None:
                        attempt(lambda: hook.close(primary))
                    elif producer is not None:
                        attempt(producer.close)
                    if launch is not None:
                        # Include pre-yield children even if supervise never tagged
                        # them as the primary driver. The launcher owns their exact
                        # private-session cleanup; none is inferred from a PID file.
                        for row in launch.children:
                            if row['child'].returncode is None or row['cleanup'].get('live_members_after') != []:
                                attempt(lambda row=row: C.cleanup_child(row['child'], row['cleanup']))
                        attempt(launch.close)
                    if w08_runtime is not None:
                        attempt(w08_runtime.cancel)
                    attempt(lambda: os.sched_setaffinity(0, B.ALL_CPUS))
                    if run is not None and not native_stopped:
                        def stop_native():
                            nonlocal native_stopped
                            if daemon_cleanup is None:
                                S.daemon_stop(run, items, strict=primary is None)
                            else:
                                result['w07_cleanup'] = daemon_cleanup.stop(items)
                                require(result['w07_cleanup']['status'] == 'COMPLETE', 'W07_CLEANUP_INCOMPLETE')
                            native_stopped = True
                            result['stopped'] = {'status': 'STOPPED', 'process_records': len(items),
                                                 'history_preserved': True, 'already_stopped': False}
                            if w08_runtime is not None:
                                result['w08_node_closeout'] = B.w08_gate_closeout(run.path, w08_runtime.gate_pin)
                        attempt(stop_native)
                    if forwarders:
                        attempt(lambda: forwarders_closeout(result, forwarders))
                    if len(holders) == 5 and native_stopped:
                        def finish_topology():
                            after = offloads_all(holders)
                            require(after == before_offloads, 'OFFLOAD_CONFIGURATION_CHANGED')
                            S.save('topology-after-private.json', {'offloads': after, 'snapshots': snapshot_all(holders)})
                        attempt(finish_topology)
                    for item in holders.values():
                        def stop_holder(item=item):
                            require(S.call(item, 'stop', 3) == {'status': 'STOPPED'}, 'HOLDER_STOP')
                            require(S.reap(item, time.monotonic() + S.remaining(3, True)) == 0, 'HOLDER_EXIT')
                        attempt(stop_holder)
                    rows = attempt(S.close_all)
                    result['namespace_cleanup'] = rows
                    if rows is None or any(not row.get('reaped') or not row.get('identity_absent')
                                           or row.get('cleanup_error') for row in rows):
                        result['cleanup_failure_codes'].append('OWNED_CLOSEOUT_INCOMPLETE')
                    result['namespace_fds_closed'] = close_descriptors(descriptors, result['cleanup_failure_codes'])
                    if run is not None:
                        result['storage_after_stop'] = attempt(lambda: C.storage_snapshot(run))
                    result['dedicated_cgroup_after'] = attempt(C.cgroup_snapshot)
                    result['namespace_census'] = attempt(lambda: S.closed_census(os.getpid()))
                    result['owned_network_children'] = [] if owned is None else attempt(owned.observations)
                cleanup()
        result['namespace_lease_released'] = True
    except BaseException as error:
        primary = B.remember_failure(primary, error)
        result['status'] = 'FAIL'
        result.setdefault('failure_code', checked_failure(primary))
        result['cleanup_failure_codes'].append(checked_failure(error))
        result['namespace_lease_released'] = False
    finally:
        # Lease validation/release is part of closeout. Never persist PASS while
        # it can still fail, or allow a late error to leave a RUNNING result.
        @C.cleanup_guard
        def finalize():
            nonlocal primary
            try:
                result['swap_after'] = B.load_ram_only().zero_swap_snapshot(S.PLAN['resources']['cgroup'])
            except BaseException as error:
                primary = B.remember_failure(primary, error)
                result['swap_after'] = None
                result['cleanup_failure_codes'].append('RAM_ONLY_FINAL_OBSERVATION_FAILED')
            if C.TERMINATION_REQUESTED is not None:
                result['termination_signal'] = C.TERMINATION_REQUESTED
                result.setdefault('failure_code', 'EXTERNAL_TERMINATION')
                result['status'] = 'FAIL'
            if primary is not None or result['cleanup_failure_codes'] or not native_stopped:
                result['status'] = 'FAIL'
                if primary is not None:
                    result.setdefault('failure_code', checked_failure(primary))
            try:
                if result['status'] == 'PASS':
                    if generations is None:
                        accounting.require_primary_roles()
                    else:
                        accounting.require_primary_roles(w07=generations)
                observed = accounting.finish()
            except BaseException as error:
                primary = B.remember_failure(primary, error)
                result['status'] = 'FAIL'
                result.setdefault('failure_code', 'FINAL_ACCOUNTING_UNAVAILABLE')
                result['cleanup_failure_codes'].append('FINAL_ACCOUNTING_UNAVAILABLE')
                lab.atomic_json(directory / 'result.json', result)
            else:
                if generations is not None:
                    try:
                        projection = B.w07_generation_projection(generations)
                        # Public exact event copies support an independent offline
                        # join without exposing the private runtime directory.
                        for entry in generations.events:
                            event, digest = entry['event'], entry['sha256']
                            raw = S.read(S.DIRECTORY / f'w07-fault-event-{event["sequence"]:02d}.json', 65536)
                            require(S.sha(raw) == digest, 'W07_FINAL_EVENT_CHANGED')
                            lab.write_new(directory / f'w07-fault-event-{event["sequence"]:02d}.json', raw)
                        for name in ('w07-warmup-terminal.json', 'w07-measured-census.json',
                                     'w07-measured-resources.json', 'fault-events.json'):
                            lab.write_new(directory/name, S.read(S.DIRECTORY/name, 8*1024**2))
                        B.validate_w07_generations(projection, run_id=value['run_id'], mode=result['mode'],
                            lifecycle=observed, retained=result['owned_network_children'], event_directory=S.DIRECTORY)
                        lab.write_new(directory/'w07-generations.json', lab.encoded(projection))
                        result['w07_generations_sha256'] = B.sha(directory/'w07-generations.json')
                    except BaseException as error:
                        primary = B.remember_failure(primary, error)
                        result['status'] = 'FAIL'
                        result['cleanup_failure_codes'].append('W07_PUBLIC_PROJECTION_INCOMPLETE')
                B.persist_final_accounting(lab, directory, result, observed)
        finalize()
    print(lab.encoded({'status': result['status'], 'run_id': value['run_id'],
                      'mode': result['mode'], 'result': str(directory / 'result.json')}).decode().strip())
    return 0 if result['status'] == 'PASS' else 1


def positive_accounting_roles(accounting):
    """This lifecycle retains the initial eight daemons and two restarts."""
    expected = [(kind, index) for kind in ('node', 'engine') for index in range(4)]
    expected += [('node', 3), ('engine', 3), ('driver', None)]
    actual = [(row['role'], row['validator_index']) for row in accounting.rows
              if row['role'] != 'supervisor_child']
    require(sorted(actual, key=str) == sorted(expected, key=str),
            'POSITIVE_ACCOUNTING_ROLE_CENSUS')


def positive_topology_inputs(held, holders, net_fds, user_fd, client, accounting, value):
    resources = S.PLAN['resources']
    return {'held': held, 'holders': holders, 'net_fds': net_fds, 'user_fd': user_fd,
            'client': client, 'accounting': accounting, 'service_cgroup': resources['cgroup'],
            'service_resources': {'cpus': resources['cpus'],
                                  'memory_max_bytes': resources['memory_max_bytes'],
                                  'memory_swap_max_bytes': 0},
            'host_netns_inode': S.PLAN['host_namespaces']['net'],
            'host_userns_inode': S.PLAN['host_namespaces']['user'],
            'python_image': S.PLAN['input']['tool_images']['python'],
            'time_image': value['sequential']['time_image'], 'routes': S.PLAN['routes']}


def execute_positive_runtime(value, accounting, modules):
    """Compose the retained lifecycle; a collection result does not pass A4/A5."""
    positive_authority(value['source_authority'], S.PLAN, value['sequential'])
    require(type(modules) is dict and set(modules) == {'controller', 'adapter', 'builder'},
            'POSITIVE_RUNTIME_MODULES')
    lab = S.mod('lab')
    measurement = value['sequential']
    directory = Path(S.PLAN['input']['run']) / 'evidence' / ('positive-service-' + measurement['name'])
    lab.new_directory(directory)
    result = {'schema': 'cec-ironwood-positive-namespace-supervisor-v1', 'status': 'RUNNING',
              'run_id': measurement['run_id'], 'mode': 'cec', 'kind': 'real_wallet',
              'manifest_sha256': measurement['manifest_sha256'],
              'source_authority_sha256': POSITIVE_AUTHORITY_SHA256,
              'namespace_runtime_plan_sha256': S.PLAN['plan_sha256'],
              'scope': 'Owned positive lifecycle collection; mixed native acceptance and A4/A5 remain separate.',
              'mixed_traffic_native_acceptance': 'NOT_RUN', 'cleanup_failure_codes': []}
    lab.write_new(directory / 'result.json', lab.encoded(result))
    unit = 'cec-bench-concurrent-' + measurement['name'] + '.service'
    holders, descriptors, native_items, forwarders = {}, [], [], {}
    run = session = helper_launch = before_offloads = None
    native_stopped, primary = False, None
    try:
        with S.lease(types.SimpleNamespace(path=Path(S.PLAN['input']['run']))) as held:
            try:
                result['cpu_topology'] = B.topology()
                result['host_ram_before'] = B.host_ram_headroom()
                result['resource_contract_before'] = B.resource_contract(unit, io_mode=measurement['cgroup_io_mode'],
                    expected_service_seconds=S.CONTRACT.service_seconds)
                require(result['resource_contract_before']['relative_path'] == S.PLAN['resources']['cgroup'],
                        'SERVICE_CGROUP_CHANGED')
                ops = operations(held)
                run = lab.Run(held.path, context=lab.RunContext(ops))
                S.RUN = run
                require(run.manifest['resources'] == {**C.EXPECTED_RESOURCES, 'max_pending': 4},
                        'MATCHED_NATIVE_RESOURCES')
                require(os.statvfs(run.path).f_bavail * os.statvfs(run.path).f_frsize >= B.MIN_FREE,
                        'DISK_RESOURCE_STOP')
                accounting.phase = 'prepare'
                S.fresh_run(run)
                net_fds, user_fd = topology(holders, descriptors)
                before_offloads = offloads_all(holders)
                baseline = snapshot_all(holders)
                S.save('topology-before-private.json', {'offloads': before_offloads, 'snapshots': baseline})
                forwarders = S.forwarders_start(baseline, net_fds, user_fd)
                client = T.Client(S, holders['client'], net_fds['client'], user_fd)
                ops.client = client
                generated_raw = S.read(run.path / 'generated-public.json', 4 * 1024**2)
                require(S.sha(generated_raw) == run.manifest['immutable_files_sha256']['generated-public.json'],
                        'POSITIVE_GENERATED_PUBLIC_PIN')
                generated = S.parsed(generated_raw, 4 * 1024**2)
                inputs = modules['builder'].build_positive_inputs(run=run, generated=generated,
                    benchmark=value, source_authority=value['source_authority'],
                    topology=positive_topology_inputs(held, holders, net_fds, user_fd, client, accounting, value),
                    writer=lab, net_exec=S.mod('exec'), controller=modules['controller'])
                # Retain the prepared descriptor owner before constructing any
                # subsequent component that can fail, and before any daemon starts.
                helper_launch = inputs['helper_launch']
                session = modules['adapter'].prepare_positive_session(inputs['contract'], generated,
                    helper_launch, inputs['runtime'], plain_run=run, namespace_runtime=S,
                    namespace_controller=sys.modules[__name__], supervisor=B, held=held,
                    holders=holders, net_fds=net_fds, user_fd=user_fd, client=client,
                    accounting=accounting, common=C, lab=lab, sequential=V, summary=J,
                    drain_validator=D, namespace_adapter=S.mod('exec'),
                    n02_controller=modules['controller'], native_items=native_items)
                os.sched_setaffinity(0, B.DRIVER_CPUS)
                require(frozenset(os.sched_getaffinity(0)) == B.DRIVER_CPUS, 'AFFINITY_SET_FAILED')
                accounting.phase = 'positive_lifecycle'
                result['lifecycle'] = session.execute()
                require(C.TERMINATION_REQUESTED is None, 'EXTERNAL_TERMINATION')
                result['status'] = 'PASS'
            except BaseException as error:
                primary = error
                result['status'], result['failure_code'] = 'FAIL', positive_checked_failure(error, modules)
            finally:
                @C.cleanup_guard
                def cleanup():
                    nonlocal primary, native_stopped
                    accounting.phase = 'teardown'
                    def attempt(action):
                        nonlocal primary
                        try:
                            return action()
                        except BaseException as error:
                            primary = B.remember_failure(primary, error)
                            result['cleanup_failure_codes'].append(positive_checked_failure(error, modules))
                            return None
                    attempt(S.begin_cleanup)
                    if session is not None:
                        stopped = attempt(lambda: session.close(S.PLAN['stop_deadline_ns']))
                        if stopped is not None:
                            result['stopped'], native_stopped = stopped, True
                    elif run is not None and not native_items:
                        # Preparation never launched a native child. Any failed
                        # start retained only in S.OWNED is still closed below.
                        native_stopped = True
                    if helper_launch is not None and not getattr(helper_launch, 'closed', False):
                        attempt(helper_launch.close)
                    attempt(lambda: os.sched_setaffinity(0, B.ALL_CPUS))
                    if forwarders:
                        attempt(lambda: forwarders_closeout(result, forwarders))
                    if len(holders) == 5 and native_stopped and before_offloads is not None:
                        def finish_topology():
                            after = offloads_all(holders)
                            require(after == before_offloads, 'OFFLOAD_CONFIGURATION_CHANGED')
                            S.save('topology-after-private.json', {'offloads': after, 'snapshots': snapshot_all(holders)})
                        attempt(finish_topology)
                    for item in holders.values():
                        def stop_holder(item=item):
                            require(S.call(item, 'stop', 3) == {'status': 'STOPPED'}, 'HOLDER_STOP')
                            require(S.reap(item, time.monotonic() + S.remaining(3, True)) == 0, 'HOLDER_EXIT')
                        attempt(stop_holder)
                    rows = attempt(S.close_all)
                    result['namespace_cleanup'] = rows
                    if rows is None or any(not row.get('reaped') or not row.get('identity_absent')
                                           or row.get('cleanup_error') for row in rows):
                        result['cleanup_failure_codes'].append('OWNED_CLOSEOUT_INCOMPLETE')
                    result['namespace_fds_closed'] = close_descriptors(descriptors, result['cleanup_failure_codes'])
                    if run is not None:
                        result['storage_after_stop'] = attempt(lambda: C.storage_snapshot(run))
                    result['dedicated_cgroup_after'] = attempt(C.cgroup_snapshot)
                    result['namespace_census'] = attempt(lambda: S.closed_census(os.getpid()))
                cleanup()
        result['namespace_lease_released'] = True
    except BaseException as error:
        primary = B.remember_failure(primary, error)
        result['status'] = 'FAIL'
        result.setdefault('failure_code', positive_checked_failure(primary, modules))
        result['cleanup_failure_codes'].append(positive_checked_failure(error, modules))
        result['namespace_lease_released'] = False
    finally:
        @C.cleanup_guard
        def finalize():
            nonlocal primary
            try:
                result['swap_after'] = B.load_ram_only().zero_swap_snapshot(S.PLAN['resources']['cgroup'])
            except BaseException as error:
                primary = B.remember_failure(primary, error)
                result['swap_after'] = None
                result['cleanup_failure_codes'].append('RAM_ONLY_FINAL_OBSERVATION_FAILED')
            if C.TERMINATION_REQUESTED is not None:
                result['termination_signal'] = C.TERMINATION_REQUESTED
                result.setdefault('failure_code', 'EXTERNAL_TERMINATION')
                result['status'] = 'FAIL'
            if primary is not None or result['cleanup_failure_codes'] or not native_stopped:
                result['status'] = 'FAIL'
                if primary is not None:
                    result.setdefault('failure_code', positive_checked_failure(primary, modules))
            if result['status'] == 'PASS':
                try:
                    positive_accounting_roles(accounting)
                except BaseException as error:
                    primary = B.remember_failure(primary, error)
                    result['status'], result['failure_code'] = 'FAIL', positive_checked_failure(error, modules)
            try:
                observed = accounting.finish()
            except BaseException as error:
                primary = B.remember_failure(primary, error)
                result['status'] = 'FAIL'
                result.setdefault('failure_code', 'FINAL_ACCOUNTING_UNAVAILABLE')
                result['cleanup_failure_codes'].append('FINAL_ACCOUNTING_UNAVAILABLE')
                lab.atomic_json(directory / 'result.json', result)
            else:
                B.persist_final_accounting(lab, directory, result, observed)
        finalize()
    print(lab.encoded({'status': result['status'], 'run_id': measurement['run_id'],
                      'mode': 'cec', 'result': str(directory / 'result.json')}).decode().strip())
    return 0 if result['status'] == 'PASS' else 1


def replace_with_namespace(unshare_fd, python_fd, unshare_path, entrypoint, arguments):
    """Exec already-authenticated images; no fork or new accounting interval."""
    require(type(unshare_fd) is int and type(python_fd) is int
            and unshare_fd >= 3 and python_fd >= 3 and unshare_fd != python_fd, 'ENTRY_EXEC_DESCRIPTORS')
    os.set_inheritable(python_fd, True)
    argv = [str(unshare_path), '--user', '--net', '--map-current-user', '--keep-caps',
            f'/proc/self/fd/{python_fd}', '-I', '-B', str(entrypoint), *arguments]
    os.execve(unshare_fd, argv, dict(os.environ))
    raise Refused('NAMESPACE_EXEC_RETURNED')


def deadline_contract(contract, value, benchmark_sha, *, positive=False):
    """Select fixed deadlines only after benchmark/input hashes and shape join.

    Schema, case and authenticated workload purpose distinguish readiness from
    measured W06. JSON and environment never supply a numeric runtime budget.
    """
    profile = 'ordinary'
    require(type(value) is dict and value.get('schema') in (POSITIVE_SCHEMA, W06_SCHEMA, W09_SCHEMA,
            RECOVERY_SCHEMA, PRIVACY_SCHEMA, W07_SCHEMA, W08_SCHEMA, 'cec-ironwood-namespace-benchmark-v1',
            'cec-ironwood-sequential-namespace-benchmark-v1')
            and (value['schema'] == POSITIVE_SCHEMA) == positive, 'DEADLINE_PROFILE_BENCHMARK')
    if positive:
        require(value.get('schema') == POSITIVE_SCHEMA, 'DEADLINE_PROFILE_BENCHMARK')
        profile = 'n02-positive'
    elif value.get('schema') in (W06_SCHEMA, W09_SCHEMA):
        require(value.get('workload_id') == ('W06' if value['schema'] == W06_SCHEMA else 'W09'),
                'DEADLINE_PROFILE_CASE')
        measured = value.get('purpose') == 'A5_MEASURED_POPULATION'
        require(('purpose' not in value or measured) and (value.get('performance_population') is True) == measured,
                'DEADLINE_PROFILE_PURPOSE')
        raw = S.read(Path(value['workload']), 65536)
        require(S.sha(raw) == value['workload_sha256'], 'DEADLINE_PROFILE_WORKLOAD_PIN')
        workload = S.parsed(raw, 65536)
        if value['schema'] == W06_SCHEMA:
            expected = ('cec-a5-w06-measured-workload-v1',
                        'FUTURE_MEASURED_POPULATION_NOT_AUTHORIZED_IN_THIS_GOAL') if measured else (
                        'cec-a5-w06-readiness-workload-v2', 'READINESS_EXCLUDED_FROM_PERFORMANCE_POPULATION')
            profile = 'w06-measured' if measured else 'w06-readiness'
        else:
            expected = ('cec-a5-w09-measured-workload-v1', 'A5_MEASURED_POPULATION') if measured else (
                        'cec-a5-w09-readiness-workload-v1', 'READINESS_EXCLUDED_FROM_PERFORMANCE_POPULATION')
            profile = 'w09'
        require(type(workload) is dict and (workload.get('schema'), workload.get('purpose')) == expected,
                'DEADLINE_PROFILE_WORKLOAD_PURPOSE')
    elif value.get('schema') == PRIVACY_SCHEMA:
        require(value.get('workload_id') == 'A4_PRIVACY_MEMO' and value.get('name') == 'a4-privacy-memo-01'
                and value['a4_privacy'].get('schema') == 'cec-a4-privacy-memo-native-v1', 'DEADLINE_PROFILE_PRIVACY')
        profile = 'privacy-memo'
    elif value.get('schema') == RECOVERY_SCHEMA:
        require(value.get('workload_id') == 'NET_TESTS_RECOVERY', 'DEADLINE_PROFILE_CASE')
        require(value['a4_recovery'].get('schema') == 'cec-a4-successor-recovery-native-v1',
                'DEADLINE_PROFILE_RECOVERY')
        profile = 'recovery'
    return S.RuntimeContract('concurrent', extra_sources=dict(contract.extra_sources),
                             deadline_profile=profile, benchmark_sha256=benchmark_sha)


def retained_deadline_contract(directory, expected, contract):
    # The child receives the exact plan hash in its authenticated launch argv.
    raw = S.read(directory / 'runtime-plan.json', S.RESULT_LIMIT)
    require(S.hexdigest(expected) and S.sha(raw) == expected, 'RUNTIME_PLAN_PIN')
    plan = S.parsed(raw, S.RESULT_LIMIT)
    require(type(plan) is dict, 'RUNTIME_PLAN_FIELDS')
    benchmark_sha = plan.get('benchmark_sha256')
    require(S.hexdigest(benchmark_sha), 'RETAINED_BENCHMARK_PIN')
    raw_bench = S.read(directory / 'benchmark-input.json', 65536)
    require(S.sha(raw_bench) == benchmark_sha, 'RETAINED_BENCHMARK_PIN')
    bench_value = S.parsed(raw_bench, 65536)
    require(type(bench_value) is dict, 'BENCHMARK_FIELDS')
    positive = bench_value.get('schema') == POSITIVE_SCHEMA
    value = positive_benchmark(raw_bench, plan) if positive else benchmark(raw_bench, plan)
    return deadline_contract(contract, value, benchmark_sha, positive=positive)


def enter(input_path, input_sha, source_sha, benchmark_path, benchmark_sha, contract, *, positive=False):
    """Prepare without children, then replace this same service MainPID."""
    require(SELF == S.REPO / 'scripts' / SELF.name
            and hashlib.sha256(held_source(SELF, source_sha)).hexdigest() == source_sha,
            'COORDINATOR_SOURCE_PIN')
    require(not B.direct_children() and B.subreaper() == 0, 'FRESH_ENTRY_PROCESS')
    before = B.accounting_snapshot()
    input_raw = S.read(input_path, 2 * 1024**2)
    require(S.hexdigest(input_sha) and S.sha(input_raw) == input_sha, 'INPUT_PIN')
    input_value = S.parsed(input_raw, 2 * 1024**2)
    S.input_shape(input_value, contract)
    raw = S.read(benchmark_path, 65536)
    require(S.hexdigest(benchmark_sha) and S.sha(raw) == benchmark_sha, 'BENCHMARK_PIN')
    value = positive_benchmark(raw, {'input': input_value}) if positive else benchmark(raw, {'input': input_value})
    contract = deadline_contract(contract, value, benchmark_sha, positive=positive)
    S.prepare(input_path, input_sha, BASE_SHA, contract=contract)
    require(S.PLAN['resources']['cpus'] == sorted(B.ALL_CPUS), 'MATCHED_NAMESPACE_CPU_BUDGET')
    raw = S.read(benchmark_path, 65536)
    require(S.hexdigest(benchmark_sha) and S.sha(raw) == benchmark_sha, 'BENCHMARK_PIN')
    value = positive_benchmark(raw, S.PLAN) if positive else benchmark(raw, S.PLAN)
    measurement = value['sequential'] if positive else value
    require(Path(S.PLAN['resources']['cgroup']).name
            == 'cec-bench-concurrent-' + measurement['name'] + '.service', 'ENTRY_SERVICE_NAME')
    S.new_file(S.DIRECTORY / 'benchmark-input.json', raw, 0o400)
    if positive:
        retain_positive_sources(value, create=True)
    image, python = (S.PLAN['input']['tool_images'][name] for name in ('unshare', 'python'))
    unshare_fd, _ = S.mod('exec').verified_executable(Path(image['path']), image['sha256'],
                                                    time.monotonic() + S.remaining(5))
    py_fd = None
    try:
        py_fd, py_image = S.mod('exec').verified_executable(Path(python['path']), python['sha256'],
                                                          time.monotonic() + S.remaining(5))
        require(not B.direct_children() and B.accounting_snapshot()['children'] == before['children'],
                'NO_CHILDREN_BEFORE_NAMESPACE_ENTRY')
        entry = {'schema': 'cec-ironwood-service-namespace-entry-v1', 'process': S.process(os.getpid()),
                 'clock': S.clock(), 'cgroup': S.PLAN['resources']['cgroup'],
                 'plan_sha256': S.PLAN['plan_sha256'], 'benchmark_sha256': benchmark_sha,
                 'controller_sha256': source_sha, 'python_image': py_image,
                 'python_fd': py_fd, 'accounting_before': before,
                 'invocation_id': os.environ.get('INVOCATION_ID')}
        if positive:
            entry.update(schema='cec-ironwood-positive-service-namespace-entry-v1', execution='n02-positive')
        require(S.hexdigest(entry['invocation_id'], 32), 'ENTRY_INVOCATION_ID')
        raw_entry = S.encoded(entry)
        S.new_file(S.DIRECTORY / 'service-entry.json', raw_entry, 0o400)
        # A fork would change MainPID, lifecycle accounting and ownership.
        # The held executable descriptors survive only as explicitly needed.
        replace_with_namespace(unshare_fd, py_fd, image['path'], S.DIRECTORY / 'source' / SELF.name,
            ['--bridge-n02-positive' if positive else '--bridge', str(S.DIRECTORY),
             S.PLAN['plan_sha256'], benchmark_sha, S.sha(raw_entry), str(py_fd)])
    finally:
        os.close(unshare_fd)
        if py_fd is not None:
            os.close(py_fd)


def bridge(arguments, *, positive=False):
    require(len(arguments) == 3 and all(S.hexdigest(v) for v in arguments[:2])
            and re.fullmatch('[1-9][0-9]{0,9}', arguments[2]), 'BRIDGE_ARGUMENTS')
    benchmark_sha, entry_sha, descriptor = arguments
    descriptor = int(descriptor)
    raw = S.read(S.DIRECTORY / 'service-entry.json', 65536)
    require(S.sha(raw) == entry_sha, 'SERVICE_ENTRY_PIN')
    entry = S.parsed(raw, 65536)
    current = S.process(os.getpid())
    expected = ['schema', 'process', 'clock', 'cgroup', 'plan_sha256', 'benchmark_sha256',
                'controller_sha256', 'python_image', 'python_fd', 'accounting_before', 'invocation_id']
    if positive:
        expected.append('execution')
        require(entry.get('execution') == 'n02-positive', 'POSITIVE_ENTRY_EXECUTION')
    require(type(entry) is dict and set(entry) == set(expected)
            and entry['schema'] == ('cec-ironwood-positive-service-namespace-entry-v1' if positive
                                    else 'cec-ironwood-service-namespace-entry-v1')
            and entry['plan_sha256'] == S.PLAN['plan_sha256']
            and entry['benchmark_sha256'] == benchmark_sha
            and entry['controller_sha256'] == S.CONTRACT.extra_sources[SELF.name]
            and entry['clock'] == S.clock()
            and entry['cgroup'] == S.PLAN['resources']['cgroup']
            and entry['invocation_id'] == os.environ.get('INVOCATION_ID')
            and all(entry['process'][key] == current[key] for key in ('pid', 'start_ticks', 'parent_pid')),
            'SAME_SERVICE_MAINPID_REQUIRED')
    require(descriptor >= 3 and entry['python_fd'] == descriptor, 'ENTRY_PYTHON_DESCRIPTOR')
    retained = os.fstat(descriptor)
    actual = os.stat('/proc/self/exe')
    image = entry['python_image']
    require(os.path.samestat(retained, actual) and (actual.st_dev, actual.st_ino)
            == (image['device'], image['inode'])
            and B.sha(Path(f'/proc/self/fd/{descriptor}')) == B.PYTHON_EXECUTABLE_SHA,
            'ENTRY_PYTHON_IMAGE')
    wanted = [f'/proc/self/fd/{descriptor}', '-I', '-B', str(SELF),
              '--bridge-n02-positive' if positive else '--bridge', str(S.DIRECTORY),
              S.PLAN['plan_sha256'], benchmark_sha, entry_sha, str(descriptor)]
    require(S.mod('exec').small('/proc/self/cmdline') == b'\0'.join(v.encode() for v in wanted) + b'\0',
            'ENTRY_ARGUMENTS_CHANGED')
    S.isolated()
    require(not B.direct_children() and B.subreaper() == 0, 'FRESH_BRIDGE_ACCOUNTING')
    raw_bench = S.read(S.DIRECTORY / 'benchmark-input.json', 65536)
    require(S.sha(raw_bench) == benchmark_sha, 'RETAINED_BENCHMARK_PIN')
    value = positive_benchmark(raw_bench, S.PLAN) if positive else benchmark(raw_bench, S.PLAN)
    positive_modules = retain_positive_sources(value, create=False) if positive else None
    # The same-PID exec preserves accumulated usage. Account preparation and
    # entry as well as all subsequent children; reject an unobserved pre-entry
    # wait instead of silently starting the resource interval later.
    with B.LifecycleAccounting() as accounting:
        before = entry['accounting_before']
        require(accounting.before['children'] == before['children']
                and before['finished_ns'] <= accounting.before['started_ns'], 'ENTRY_ACCOUNTING_CONTINUITY')
        accounting.before = before
        with S.driver_signal_policy(C):
            return (execute_positive_runtime(value, accounting, positive_modules) if positive
                    else execute(value, accounting))


def main():
    os.umask(0o077)
    contract = bootstrap()
    S.install_signals()
    args = sys.argv[1:]
    positive = args[:1] == ['--n02-positive']
    if positive:
        args = args[1:]
    if len(args) == 10 and args[::2] == ['--input', '--input-sha256', '--source-sha256',
                                       '--benchmark', '--benchmark-sha256']:
        return enter(Path(args[1]), args[3], args[5], Path(args[7]), args[9], contract, positive=positive)
    require(not positive and len(args) >= 3
            and args[0] in ('--bridge', '--bridge-n02-positive', '--holder', '--tool', '--probe',
                           '--w07-barrier-peer'),
            'ENTRY_ARGUMENTS')
    mode, directory, expected, *rest = args
    deadline = None
    if len(rest) >= 2 and rest[-2] == '--work-deadline-ns':
        require(re.fullmatch('[1-9][0-9]{0,19}', rest[-1]), 'HELPER_DEADLINE_ARGUMENT')
        deadline, rest = int(rest[-1]), rest[:-2]
    S.AUXILIARY = mode in ('--holder', '--tool', '--w07-barrier-peer')
    contract = retained_deadline_contract(Path(directory), expected, contract)
    S.context_from_plan(Path(directory), expected, contract=contract)
    storage = load('cec-bench-storage.py', PINS['cec-bench-storage.py'])
    S.MODULES['cec-bench-storage.py'] = storage
    if deadline is not None:
        require(mode not in ('--bridge', '--bridge-n02-positive')
                and S.now_ns() < deadline <= S.PLAN['work_deadline_ns'],
                'HELPER_ABSOLUTE_DEADLINE')
        S.CALL_DEADLINE_NS = deadline
    if mode in ('--bridge', '--bridge-n02-positive'):
        return bridge(rest, positive=mode == '--bridge-n02-positive')
    if mode == '--w07-barrier-peer':
        require(not rest, 'W07_PEER_ARGUMENTS')
        return Q.serve(S, B)
    if mode == '--holder':
        require(len(rest) == 1, 'HOLDER_ARGUMENTS')
        S.holder(rest[0], client_server=(lambda: T.Server(S, storage)) if rest[0] == 'client' else None)
    elif mode == '--tool':
        require(2 <= len(rest) <= 16, 'TOOL_ARGUMENTS')
        S.tool_main(rest[0], rest[1:])
    else:
        require(len(rest) == 4 and all(re.fullmatch('[1-9][0-9]{0,9}', value) for value in rest[1:3])
                and all(3 <= int(value) < 2**31 for value in rest[1:3])
                and rest[1] != rest[2], 'PROBE_ARGUMENTS')
        S.probe_main(rest[0], int(rest[1]), int(rest[2]), rest[3])
    return 0


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except Exception:
        # Private detail belongs to the owned runtime evidence, never stderr.
        print('IRONWOOD_NAMESPACE_MEASUREMENT_REFUSED', file=sys.stderr)
        raise SystemExit(1)
