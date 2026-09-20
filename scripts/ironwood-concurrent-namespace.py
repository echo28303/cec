#!/usr/bin/env python3
"""Fresh Ironwood namespace measurement coordinator.

The service MainPID becomes the address-free bridge without forking. Five
retained children own the validator/client namespaces. This local test target
composes the qualified native startup, ordinary workload supervisor, raw counter
producer and independent consumer. A successful collection is not an A5 verdict.
"""
from __future__ import annotations

import contextlib
import hashlib
import importlib.util
import os
from pathlib import Path
import re
import signal
import socket
import stat
import sys
import time
import types

SELF = Path(__file__).resolve()
BASE_SHA = '46a206e1c68a7dc1721c082e43d722da2b436eb1d87f55808248f289835a974e'
PINS = {
    # Reviewed f7140e8 component; native freezes remain separately required.
    'cec-sequential-drain.py': '4e8376bb355ec72a83beadee1cc345e24b08f9e3b0a914a28bee23d4108e8321',
    'cec-bench-sequential.py': '0f8f37b336f05f26084872a05238ed385e1484791fc8f29e4c68c400dfe73134',
    'cec-benchmark-summary.py': '4ea8e0935b0580beafc7280418241ee4be784abbf7f370e5eecd98f3458ecae2',
    'cec-bench-concurrent.py': 'ce22482dc8501f11c40c9287b43a16bd9e3d8625fd93110c98fd5dd0c9b32dd9',
    'cec-bench-closed-loop.py': 'c8af24d756896f0e5fde2ac1d36eb6ef9127d8d6ddba0e1871e908c3f3f2c5c8',
    'cec-bench-storage.py': '9c12cc1383e869f03c11f91738d891df1a5c6d4a8ad5c61128c65f89f3dfc7d7',
    'cec-bench-network.py': '0890d0ffd184ebe2806de8fdd6c253d5f41efc71e8ac276b175d8429d877cdec',
    'cec-bench-network-producer.py': '669f5fe523b629f80f1a884c3b14bfbd4b053a879fd1c0506e5ad11c70b6d67a',
    'cec-bench-network-hook.py': 'b96a28782335e483cbda65db2f02c11185f65337a90aed8b2a208d4fcdc4710f',
    'cec-bench-client-transport.py': '1421e7cb80ee91f7a718f251af78fe19329f1d96bbb36e53ffd2eee010b47acd',
    'cec-storage-metrics.py': 'd80ddff732912fc07801b5c3f9d3f318c97c317d3dc8633b9537ffb84b9dc784',
    'cec-native-storage-metrics.py': '4f84e525ef0992e4b866371763699a4680cb19fe0ac0db84d7cfc74f5b959073',
    'cec-ram-only.py': '02e195c7c7c73809277ff6ebbda04a5ac59ef3b06a69301e4788292575f06228',
}
FINAL_WORK_RESERVE_NS = 200 * 10**9
SNAPSHOT_NS = 30 * 10**9
MODULES = {}
S = B = C = T = N = P = H = V = J = D = None
POSITIVE_SCHEMA = 'cec-ironwood-n02-positive-namespace-benchmark-v1'
POSITIVE_AUTHORITY_SCHEMA = 'cec-ironwood-n02-positive-source-authority-v1'
POSITIVE_CONTROLLER = 'crates/cec-lab/tests/ironwood_n02_native.py'
POSITIVE_ADAPTER = 'crates/cec-lab/tests/ironwood_n02_positive_adapter.py'
POSITIVE_BUILDER = 'scripts/cec-n02-positive-inputs.py'
POSITIVE_HELPER_SOURCE = 'crates/cec-node/examples/n02_malformed_pressure.rs'
POSITIVE_AUTHORITY_SHA256 = None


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
    global S, B, C, T, N, P, H, V, J, D
    S = load('ironwood-native-namespace-smoke.py', BASE_SHA)
    os.environ['CEC_LAB_REPOSITORY'] = str(S.REPO)
    B, C, T, N, P, H = [load(name, PINS[name]) for name in (
        'cec-bench-concurrent.py', 'cec-bench-closed-loop.py', 'cec-bench-client-transport.py',
        'cec-bench-network.py', 'cec-bench-network-producer.py', 'cec-bench-network-hook.py')]
    V = load('cec-bench-sequential.py', PINS['cec-bench-sequential.py'])
    J = load('cec-benchmark-summary.py', PINS['cec-benchmark-summary.py'])
    D = load('cec-sequential-drain.py', PINS['cec-sequential-drain.py'])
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
            POSITIVE_CONTROLLER, POSITIVE_ADAPTER, POSITIVE_BUILDER, POSITIVE_HELPER_SOURCE}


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
              'source_sha256', 'helper_image'}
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
            and S.hexdigest(sidecar.get('compile_source_commit'), 40)
            and sidecar.get('compile_helper_source_sha256') == selected[POSITIVE_HELPER_SOURCE]
            and sidecar.get('binary') == {'path': image['path'], 'sha256': image['sha256']}
            and sidecar.get('build_freeze') == authority['build']
            and sidecar.get('network_freeze') == authority['network'],
            'POSITIVE_HELPER_SIDECAR_UNQUALIFIED')
    positive_reference(sidecar['compile_evidence'])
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


def benchmark(raw, plan):
    value = S.parsed(raw, 65536)
    fields = {'schema', 'name', 'kind', 'run_id', 'manifest_sha256', 'workload', 'workload_sha256',
              'driver', 'driver_sha256', 'driver_freeze', 'driver_freeze_sha256',
              'network_freeze', 'network_freeze_sha256', 'cgroup_io_mode', 'time_image'}
    require(type(value) is dict, 'BENCHMARK_FIELDS')
    if value.get('schema') == 'cec-ironwood-sequential-namespace-benchmark-v1':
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


class OwnedRun:
    """Sampler facade around one plain Run and the base's retained handles."""
    def __init__(self, run, held, daemon_items, accounting):
        self.run, self.held, self.items, self.accounting = run, held, daemon_items, accounting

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
        require(len(self.items) == 8 and all(self.observe(item['child']) for item in self.items),
                'EIGHT_LIVE_NATIVE_CHILDREN')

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
            for item in self.run.items:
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


def checked_failure(error):
    classes = (Refused, S.Failure, B.Failure, C.Failure, C.Termination)
    if V is not None:
        classes += (V.Failure,)
    if J is not None:
        classes += (J.Invalid,)
    if D is not None:
        classes += (D.Invalid,)
    if isinstance(error, classes) \
            and re.fullmatch('[A-Z][A-Z0-9_]{1,79}', str(error)):
        return str(error)
    return 'NAMESPACE_MEASUREMENT_FAILED'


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
    native_stopped, primary = False, None
    try:
        with S.lease(types.SimpleNamespace(path=Path(S.PLAN['input']['run']))) as held:
            try:
                result['cpu_topology'] = B.topology()
                result['host_ram_before'] = B.host_ram_headroom()
                result['resource_contract_before'] = B.resource_contract(unit, io_mode=value['cgroup_io_mode'])
                require(result['resource_contract_before']['relative_path'] == S.PLAN['resources']['cgroup'],
                        'SERVICE_CGROUP_CHANGED')
                ops = operations(held)
                run = lab.Run(held.path, context=lab.RunContext(ops))
                S.RUN = run
                resources = {**C.EXPECTED_RESOURCES, 'max_pending': 4}
                require(run.manifest['resources'] == resources, 'MATCHED_NATIVE_RESOURCES')
                result['validated_resource_settings'] = resources
                workload_path = B.canonical(Path(value['workload']), S.REPO / '.local', True)
                workload_raw = S.read(workload_path, 65536)
                require(S.sha(workload_raw) == value['workload_sha256'], 'WORKLOAD_PIN')
                workload = S.parsed(workload_raw, 65536)
                schedule = V.validate_workload(workload) if sequential else B.validate_workload(workload)
                args = types.SimpleNamespace(**{name: Path(value[name]) if name in
                    ('driver', 'driver_freeze', 'network_freeze') else value[name] for name in
                    ('driver', 'driver_freeze', 'network_freeze', 'driver_sha256',
                     'driver_freeze_sha256', 'network_freeze_sha256')})
                executable, freezes = (V.load_freezes(args, run, B) if sequential else
                                       B.load_freezes(args, run, schedule['schema']))
                result['freezes'] = freezes
                require(os.statvfs(run.path).f_bavail * os.statvfs(run.path).f_frsize >= B.MIN_FREE,
                        'DISK_RESOURCE_STOP')
                accounting.phase = 'prepare'
                S.fresh_run(run)
                if sequential:
                    plan, counts = V.prepare(Preparation(run), lab, run, directory, workload, value['kind'])
                    hashes = {'wrapper_sha256': B.sha(plan), 'reference_sha256': B.sha(plan)}
                    result['planned_actions'] = counts['planned_actions']
                    result['warmup_actions'] = counts['warmup_actions']
                    result['measured_actions'] = counts['measured_actions']
                else:
                    plan, hashes = B.prepare(Preparation(run), lab, run, directory, workload, value['kind'])
                result['plans'] = hashes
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
                        item = S.start_daemon(run, operator, 'node', net_fds[operator['operator_id']], user_fd, items)
                        accounting.tag(item['child'], 'node', index)
                result['abci_probes'] = pre_engine(run, items, holders, net_fds, user_fd, client)
                with B.launch_affinity(B.NETWORK_CPUS, restore=B.ALL_CPUS):
                    for index, operator in enumerate(run.manifest['validators']):
                        item = S.start_daemon(run, operator, 'engine', net_fds[operator['operator_id']], user_fd, items)
                        accounting.tag(item['child'], 'engine', index)
                result['signed_h2'] = S.signed_h2(run, items,
                    api_request=lambda address, body, until: h2_request(client, address, body, until))
                owned = OwnedRun(run, held, items, accounting)
                os.sched_setaffinity(0, B.DRIVER_CPUS)
                py = S.PLAN['input']['tool_images']['python']
                image = value['time_image']
                fd, _ = S.mod('exec').verified_executable(Path(image['path']), image['sha256'],
                                                          time.monotonic() + S.remaining(5))
                try:
                    require(os.fstat(fd).st_size == image['bytes'], 'TIME_IMAGE_SIZE')
                finally:
                    os.close(fd)
                launch = B.RetainedNamespaceLaunch(holders['client']['child'],
                    service_cgroup=S.PLAN['resources']['cgroup'], python_image=py['path'], time_image=image['path'],
                    executable_hashes={py['path']: py['sha256'], image['path']: image['sha256'],
                                       str(executable): value['driver_sha256']})
                counter = CounterOwner(owned, holders, net_fds, user_fd, forwarders, launch, freezes)
                namespaces = counter.namespaces()
                generated_sha = B.sha(run.path / 'generated-public.json')
                work_deadline = S.PLAN['work_deadline_ns'] - FINAL_WORK_RESERVE_NS
                require(S.now_ns() + 60 * 10**9 < work_deadline, 'DRIVER_AND_FINAL_COLLECTION_BUDGET')
                producer = P.Producer(directory / 'private', adapter=N, route_plan=S.PLAN['routes'],
                    binding_without_route=N.expected_binding(run, freezes, generated_sha),
                    processes=N.expected_processes(run.processes(), freezes['binary_sha256']),
                    clock=S.clock(), namespaces=namespaces, collect=counter.collect, check_owned=counter.check,
                    whole_deadline_ns=work_deadline, snapshot_budget_ns=SNAPSHOT_NS)
                hook = H.NetworkHook(producer, whole_deadline_ns=work_deadline,
                                     driver_sha256=value['driver_sha256'])
                counter.hook = hook
                accounting.phase = 'driver'
                result['driver_exit_code'] = B.supervise(C, T.LabFacade(lab, client), owned,
                    directory, executable, plan, unit, S.PLAN['resources']['cgroup'], value['cgroup_io_mode'],
                    {'freezes': freezes, 'generated_public_sha256': generated_sha,
                     'route_plan': S.PLAN['routes'], 'namespaces': namespaces},
                    network_hook=hook, launch_context=launch, driver_work_deadline_ns=work_deadline,
                    storage_requester=client.sample_request, child_observer=owned.observe)
                require(C.TERMINATION_REQUESTED is None, 'EXTERNAL_TERMINATION')
                resource = B.read_json(directory / 'resources.json', B.MAX_RESOURCE_JSON, True)
                require(resource['network_accounting']['status'] == 'COMPLETE', 'NETWORK_COUNTERS_INCOMPLETE')
                hook.close()
                accounting.phase = 'replay'
                result['verified_replay'] = run.verify()
                if sequential:
                    result['driver'] = V.validate_trace(directory, run, hashes, freezes, B, J,
                                                        drain_validator=D)
                    result['status'] = sequential_exit(result['driver'], result['driver_exit_code'])
                else:
                    result['driver'] = B.validate_trace(directory, value['run_id'], value['manifest_sha256'],
                        run.manifest['mode'], value['kind'], hashes['wrapper_sha256'], freezes['expected_trace_provenance'])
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
                    attempt(S.begin_cleanup)
                    if hook is not None:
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
                    attempt(lambda: os.sched_setaffinity(0, B.ALL_CPUS))
                    if run is not None:
                        def stop_native():
                            nonlocal native_stopped
                            S.daemon_stop(run, items, strict=primary is None)
                            native_stopped = True
                            result['stopped'] = {'status': 'STOPPED', 'process_records': len(items),
                                                 'history_preserved': True, 'already_stopped': False}
                        attempt(stop_native)
                    if forwarders:
                        result['forwarders'] = attempt(lambda: S.forwarders_stop(forwarders))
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
                    accounting.require_primary_roles()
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
                result['resource_contract_before'] = B.resource_contract(unit, io_mode=measurement['cgroup_io_mode'])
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
                result['status'], result['failure_code'] = 'FAIL', checked_failure(error)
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
                            result['cleanup_failure_codes'].append(checked_failure(error))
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
                        result['forwarders'] = attempt(lambda: S.forwarders_stop(forwarders))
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
        result.setdefault('failure_code', checked_failure(primary))
        result['cleanup_failure_codes'].append(checked_failure(error))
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
                    result.setdefault('failure_code', checked_failure(primary))
            if result['status'] == 'PASS':
                try:
                    positive_accounting_roles(accounting)
                except BaseException as error:
                    primary = B.remember_failure(primary, error)
                    result['status'], result['failure_code'] = 'FAIL', checked_failure(error)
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


def enter(input_path, input_sha, source_sha, benchmark_path, benchmark_sha, contract, *, positive=False):
    """Prepare without children, then replace this same service MainPID."""
    require(SELF == S.REPO / 'scripts' / SELF.name
            and hashlib.sha256(held_source(SELF, source_sha)).hexdigest() == source_sha,
            'COORDINATOR_SOURCE_PIN')
    require(not B.direct_children() and B.subreaper() == 0, 'FRESH_ENTRY_PROCESS')
    before = B.accounting_snapshot()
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
            and args[0] in ('--bridge', '--bridge-n02-positive', '--holder', '--tool', '--probe'),
            'ENTRY_ARGUMENTS')
    mode, directory, expected, *rest = args
    deadline = None
    if len(rest) >= 2 and rest[-2] == '--work-deadline-ns':
        require(re.fullmatch('[1-9][0-9]{0,19}', rest[-1]), 'HELPER_DEADLINE_ARGUMENT')
        deadline, rest = int(rest[-1]), rest[:-2]
    S.AUXILIARY = mode in ('--holder', '--tool')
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
