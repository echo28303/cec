#!/usr/bin/env python3
"""Bounded B07 ordinary-service owner: one custody set, at most three invocations.

Preparation never launches a service. Collection never repeats a runtime effect.
SIGUSR1 closes financial admission; native owners stop with ABCI still present;
SIGTERM then joins the node's remaining listeners. Every output is create-new.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import http.client
import importlib.util
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import threading
import time

CHECKOUT = Path(__file__).resolve().parents[1]
ROOT = CHECKOUT / '.local/dpos-b07/service-01'
AREA = ROOT.parent
SELECTOR = 'b07_service_tests::fixture_phase'
spec = importlib.util.spec_from_file_location('b07_primitives', CHECKOUT / 'scripts/dpos-b01-native-lifecycle.py')
b01 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(b01)
base, s11, s08 = b01.base, b01.s11, b01.s08
need, read, digest, encoded = base.need, base.read, base.digest, base.encoded
artifacts = base.module('b07_artifacts', CHECKOUT / 'scripts/cec_artifacts.py')


def put(path, raw):
    """Existing no-overwrite/fsync primitive plus durable parent directory."""
    base.put(path, raw)
    artifacts.fsync_dir(Path(path).parent)


def save(path, value):
    put(path, encoded(value))


def private_directory(path):
    path.mkdir(mode=0o700)
    artifacts.fsync_dir(path.parent)


def environment(root, fixture=None):
    return {**os.environ, 'CEC_B07_ROOT': str(root), 'CEC_B07_HELPER': str(root / 'bin/helper'),
            'CEC_B07_FIXTURE_BINARY': str(fixture or root / 'bin/fixture'),
            'GOMAXPROCS': '2', 'RAYON_NUM_THREADS': '2'}


def phase(owned, root, name, seconds=300, output=None):
    need(15 < seconds <= 600, 'FINITE_PHASE_WORK_AND_CLEANUP_BUDGET')
    extra = {'CEC_B07_PHASE': name}
    if output:
        extra['CEC_B07_OUTPUT'] = str(output)
    label = 'phase-' + name + ('-' + output.name if output else '')
    owned.finite(label, [owned.env['CEC_B07_FIXTURE_BINARY'], '--exact', SELECTOR, '--ignored',
                 '--nocapture', '--test-threads=1'], seconds, extra)
    raw = (owned.root / (label + '.stdout')).read_bytes()
    need(b'1 passed; 0 failed; 0 ignored' in raw, 'EXACT_NONZERO_FIXTURE_SELECTOR')


def preflight(selection):
    store = artifacts.Store(create=False)
    build_id, build = store.select(selection)
    need(set(build['roles']) == {'node', 'fixture', 'engine', 'guard', 'helper', 'inspector', 'driver'},
         'EXACT_B07_ROLES')
    need(build['roles']['driver']['sha256'] == digest(Path(__file__)), 'CURRENT_DRIVER')
    provenance = build['provenance']
    need(provenance['boundary'] == 'B07', 'B07_SELECTION')
    for path, expected in provenance['input_source_sha256'].items():
        need(digest(CHECKOUT / path) == expected, 'SOURCE_CHANGED_' + path)
    for role, filename, field in [('engine', 'abci-engine-lock.json', 'engine'),
                                  ('helper', 'abci-observer-b07-lock.json', None)]:
        lock = read(CHECKOUT / 'artifacts' / filename)
        pin = lock[field] if field else lock
        need(build['roles'][role]['sha256'] == pin['binary_sha256'], 'PINNED_' + role)
    return store, build_id, build


def original(root, command, index):
    network, public = read(root / 'network.json'), read(root / 'public.json')
    return [root / 'bin/guard', command, '--home', root / f'v{index}/engine',
            '--guard-dir', root / f'v{index}/guard', '--run-id', network['run_id'],
            '--cec-config-hash', public['config_hash_hex'],
            '--genesis-sha256', digest(root / 'engine-genesis.json')]


def ports(count):
    held = []
    try:
        for _ in range(count):
            handle = socket.socket()
            handle.bind(('127.0.0.1', 0))
            held.append(handle)
        return [handle.getsockname()[1] for handle in held]
    finally:
        for handle in held:
            handle.close()


def prepare(selection):
    store, build_id, build = preflight(selection)
    need(not ROOT.exists(), 'ONE_FRESH_ROOT_NO_REPLACEMENT')
    private_directory(ROOT)
    for name in ('bin', 'history'):
        private_directory(ROOT / name)
    for role, row in build['roles'].items():
        store.materialize(row['sha256'], ROOT / 'bin' / role, row['bytes'])
    save(ROOT / 'artifact-build.json', {'build_id': build_id, 'build': build})
    owned = b01.Owned(ROOT, environment(ROOT, store.object(build['roles']['fixture']['sha256'])))
    try:
        numbers, nodes = ports(24), []
        for i in range(4):
            private_directory(ROOT / f'v{i}')
            home, guard = ROOT / f'v{i}/engine', ROOT / f'v{i}/guard'
            owned.finite(f'provision-{i}', [ROOT / 'bin/guard', 'provision', '--home', home,
                                          '--guard-dir', guard], 45)
            identity = read(ROOT / f'provision-{i}.stdout')
            custody = [home / 'config/priv_validator_key.json', home / 'data/priv_validator_state.json',
                       home / 'config/node_key.json', guard / 'journal.bin']
            before = [digest(p) for p in custody]
            owned.finite(f'engine-init-{i}', [ROOT / 'bin/engine', 'init', '--home', home], 45)
            need(before == [digest(p) for p in custody], 'FRESH_CUSTODY_PRESERVED')
            endpoint = lambda offset: f'127.0.0.1:{numbers[6*i+offset]}'
            nodes.append({'index': i, 'abci': endpoint(0), 'rpc': 'http://' + endpoint(1),
                          'p2p': endpoint(2), 'api': endpoint(3), 'financial': endpoint(4),
                          'financial_proxy': endpoint(5), 'node_id': identity['node_id'],
                          'public_key_hex': identity['public_key_hex'],
                          'pub_key': read(home / 'config/genesis.json')['validators'][0]['pub_key']})
        save(ROOT / 'network.json', {'schema': 'cec-b07-native-loopback-v1',
             'run_id': os.urandom(16).hex(), 'nodes': nodes, 'block_interval_ms': 12000,
             'epoch_blocks': 5, 'request_timeout_ms': 30000, 'proxy_hold_seconds': 15})
        phase(owned, ROOT, 'init', 600)
        public = read(ROOT / 'public.json')
        powers = {row['consensus_hex']: row['power'] for row in public['powers']}
        total = sum(powers.values())
        survivor = sum(powers[n['public_key_hex']] for n in nodes[:3])
        need(len(powers) == 4 and all(p > 0 for p in powers.values()) and 3*survivor > 2*total,
             'THREE_SURVIVORS_STRICT_WEIGHTED_QUORUM')
        genesis = read(ROOT / 'v0/engine/config/genesis.json')
        genesis.update(chain_id=public['chain_id'], initial_height='1', app_hash=public['app_hash_hex'].upper(),
                       app_state=public['app_state'], genesis_time=time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()))
        genesis['validators'] = [{'address': hashlib.sha256(bytes.fromhex(n['public_key_hex'])).digest()[:20].hex().upper(),
             'pub_key': n['pub_key'], 'power': str(powers[n['public_key_hex']]), 'name': f"b07-v{n['index']}"} for n in nodes]
        genesis['consensus_params']['block'].update(max_bytes='2097152', max_gas='-1')
        genesis['consensus_params']['evidence'].update(max_age_duration=str(6*86400*10**9),
                                                       max_age_num_blocks='4096', max_bytes='8192')
        genesis['consensus_params'].setdefault('version', {})['app'] = '0'
        genesis['consensus_params'].setdefault('abci', {})['vote_extensions_enable_height'] = '0'
        save(ROOT / 'engine-genesis.json', genesis)
        lab = base.module('b07_lab', CHECKOUT / 'scripts/cec-lab')
        for n in nodes:
            i = n['index']
            directory = ROOT / f'v{i}/engine/config'
            (directory / 'genesis.json').write_bytes(encoded(genesis))
            peers = ','.join(f"{p['node_id']}@{p['p2p']}" for p in nodes if p != n)
            s08.configure(lab, directory / 'config.toml', n, peers)
            owned.finite(f'genesis-pop-{i}', [ROOT / 'bin/guard', 'genesis-pop', '--home', directory.parent,
                 '--guard-dir', ROOT / f'v{i}/guard', '--input', ROOT / f'genesis-pop-request-{i}.json'], 45)
            want, got = read(ROOT / f'genesis-pop-expected-{i}.json'), read(ROOT / f'genesis-pop-{i}.stdout')
            need(all(got[k] == want[k] for k in ('public_key_hex', 'signature_hex')), 'REAL_GENESIS_POP')
            owned.finite(f'bind-{i}', original(ROOT, 'bind', i), 45)
        phase(owned, ROOT, 'prepare-config', 300)
        phase(owned, ROOT, 'preflight', 300)
        for i in range(4):
            owned.finite(f'node-preflight-{i}', [ROOT / 'bin/node', '--config', ROOT / f'v{i}/node.json', '--preflight'], 300)
        save(ROOT / 'prepared.json', {'schema': 'cec-b07-prepared-v1', 'build_id': build_id,
             'root_device': ROOT.stat().st_dev, 'root_inode': ROOT.stat().st_ino,
             'profile': public['profile'], 'total_power': total, 'survivor_power': survivor,
             'candidate_sha256': digest(ROOT / 'original.candidate'),
             'context_sha256': digest(ROOT / 'engine-genesis.json'),
             'initial_custody': custody_snapshot(), 'first_database_creation': 'offline-preflight-only'})
    finally:
        save(ROOT / 'preparation-cleanup.json', b01.cleanup(owned))


def custody_snapshot():
    result = {}
    for i in range(4):
        for relative in ('engine/config/priv_validator_key.json', 'engine/config/node_key.json',
                         'engine/config/genesis.json', 'engine/config/config.toml', 'writer/identity',
                         'transport.key', 'node.json'):
            path = ROOT / f'v{i}' / relative
            if path.is_file():
                result[str(path.relative_to(ROOT))] = {'sha256': digest(path), 'mode': path.stat().st_mode & 0o777}
    return result


def financial_custody(index):
    directory = ROOT / f'v{index}/writer/identity'
    key, journal = directory / 'cec-signing-key.bin', directory / 'cec-continuity.bin'
    return {'key_sha256': digest(key), 'journal_sha256': digest(journal),
            'journal_bytes': journal.stat().st_size,
            'key_mode': key.stat().st_mode & 0o777,
            'journal_mode': journal.stat().st_mode & 0o777}


def finish_prepare(selection):
    """Finish only the diagnosed pre-writer boundary on original custody."""
    store, build_id, build = preflight(selection)
    need(ROOT.exists() and not (ROOT / 'prepared.json').exists(), 'ORIGINAL_UNFINISHED_PREPARATION')
    need((ROOT / 'phase-init-finite.json').exists()
         and read(ROOT / 'phase-init-finite.json')['exit_code'] == 0,
         'GENUINE_ORIGINAL_CANDIDATE_ALREADY_COMPLETE')
    need(not any((ROOT / f'v{i}/writer/db').exists() for i in range(4)), 'NO_PREVIOUS_WRITER_CREATION')
    original_build = read(ROOT / 'artifact-build.json')['build']
    for role in ('node', 'engine', 'guard', 'helper'):
        need(build['roles'][role] == original_build['roles'][role], 'UNCHANGED_NATIVE_AND_FINANCIAL_ROLES')
    need(not (AREA / 'invocations').exists(), 'PRE_SERVICE_ONLY_CONTINUATION')
    public = read(ROOT / 'public.json')
    need(digest(ROOT / 'original.candidate') == public['original_sha256'], 'ORIGINAL_CANDIDATE_UNCHANGED')
    reconciliation = read(AREA / 'preparation-reconciliation.json')
    need(reconciliation['original_root_inode'] == ROOT.stat().st_ino
         and reconciliation['candidate_sha256'] == public['original_sha256']
         and reconciliation['only_unsigned_manifest_canonicalization'] is True
         and reconciliation['canonical_sha256'] == digest(ROOT / 'authorization.json'),
         'EXACT_STOPPED_PREPARATION_RECONCILIATION')
    output = AREA / 'preparation-continuation-01'
    private_directory(output)
    owned = b01.Owned(output, environment(ROOT, store.object(build['roles']['fixture']['sha256'])))
    before = custody_snapshot()
    try:
        phase(owned, ROOT, 'preflight', 300)
        for i in range(4):
            owned.finite(f'node-preflight-{i}', [ROOT / 'bin/node', '--config', ROOT / f'v{i}/node.json', '--preflight'], 300)
        need(custody_snapshot() == before, 'ORIGINAL_CUSTODY_PRESERVED_THROUGH_PREFLIGHT')
        powers = {row['consensus_hex']: row['power'] for row in public['powers']}
        nodes = read(ROOT / 'network.json')['nodes']
        total = sum(powers.values())
        survivor = sum(powers[n['public_key_hex']] for n in nodes[:3])
        need(3*survivor > 2*total, 'STRICT_WEIGHTED_SURVIVOR_QUORUM')
        save(ROOT / 'prepared.json', {'schema': 'cec-b07-prepared-v1', 'build_id': build_id,
             'root_device': ROOT.stat().st_dev, 'root_inode': ROOT.stat().st_ino,
             'profile': public['profile'], 'total_power': total, 'survivor_power': survivor,
             'candidate_sha256': digest(ROOT / 'original.candidate'),
             'context_sha256': digest(ROOT / 'engine-genesis.json'), 'initial_custody': before,
             'first_database_creation': 'diagnosed-offline-preflight-only',
             'original_preparation_failure_retained': True})
    finally:
        save(output / 'cleanup.json', b01.cleanup(owned))


class ByteProxy:
    """Test-owned finite byte relay; holds real encrypted transport, never forges it."""
    def __init__(self, address, target, deadline):
        self.target = target
        self.deadline = deadline
        self.closed = threading.Event()
        self.release = threading.Event()
        self.release.set()
        self.lock = threading.Lock()
        self.connections = set()
        self.threads = []
        self.held_bytes = 0
        self.hold_end = 0.0
        self.listener = socket.socket()
        self.listener.bind(address)
        self.listener.listen(8)
        self.listener.settimeout(.2)
        self.acceptor = threading.Thread(target=self.accept, daemon=False)
        self.acceptor.start()

    def hold(self, seconds):
        need(0 < seconds <= 15, 'BOUNDED_PROXY_HOLD')
        self.hold_end = min(self.deadline, time.monotonic() + seconds)
        self.release.clear()

    def accept(self):
        while not self.closed.is_set() and time.monotonic() < self.deadline:
            try:
                incoming, _ = self.listener.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with self.lock:
                if len(self.connections) >= 16:
                    incoming.close()
                    continue
                try:
                    outgoing = socket.create_connection(self.target, timeout=1)
                except OSError:
                    incoming.close()
                    continue
                self.connections.update((incoming, outgoing))
                for source, destination in ((incoming, outgoing), (outgoing, incoming)):
                    thread = threading.Thread(target=self.relay, args=(source, destination), daemon=False)
                    self.threads.append(thread)
                    thread.start()

    def relay(self, source, destination):
        try:
            source.settimeout(.2)
            destination.settimeout(.2)
            while not self.closed.is_set() and time.monotonic() < self.deadline:
                try:
                    raw = source.recv(65536)
                except socket.timeout:
                    continue
                if not raw:
                    break
                if not self.release.is_set():
                    with self.lock:
                        self.held_bytes += len(raw)
                    self.release.wait(max(0, self.hold_end - time.monotonic()))
                if self.closed.is_set():
                    break
                destination.sendall(raw)
        except OSError:
            pass
        finally:
            for handle in (source, destination):
                try:
                    handle.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                handle.close()
            with self.lock:
                self.connections.discard(source)
                self.connections.discard(destination)

    def close(self):
        self.closed.set()
        self.release.set()
        self.listener.close()
        with self.lock:
            connections = list(self.connections)
        for handle in connections:
            try:
                handle.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        self.acceptor.join(2)
        for thread in self.threads:
            thread.join(2)
        need(not self.acceptor.is_alive() and not any(t.is_alive() for t in self.threads), 'PROXY_THREADS_JOINED')


def address(value):
    host, port = value.removeprefix('http://').rsplit(':', 1)
    need(host == '127.0.0.1', 'LOOPBACK_ONLY')
    return host, int(port)


def api(index, operation, timeout=2, **fields):
    node = read(ROOT / 'network.json')['nodes'][index]
    connection = http.client.HTTPConnection(*address(node['api']), timeout=timeout)
    try:
        headers = {'Content-Type': 'application/json'}
        if operation == 'dpos_p5_control':
            headers['Authorization'] = 'Bearer ' + (ROOT / f'v{index}/metrics.token').read_text().strip()
        connection.request('POST', '/v0', encoded({'operation': operation, **fields}), headers)
        reply = connection.getresponse()
        raw = reply.read(2*1024*1024+1)
        need(reply.status == 200 and len(raw) <= 2*1024*1024, 'BOUNDED_API_REPLY')
        return json.loads(raw)
    finally:
        connection.close()


def invocation(prepared, build_id, reconciliation):
    directory = AREA / 'invocations'
    directory.mkdir(mode=0o700, exist_ok=True)
    prior = sorted(directory.iterdir())
    need(len(prior) < 3 and all(p.name == f'{i+1:04d}' for i, p in enumerate(prior)), 'AT_MOST_THREE_NO_GAPS')
    elapsed = 0
    for p in prior:
        result = read(p / 'result.json')
        need(result['all_reaped'], 'PRIOR_OWNERS_MUST_BE_REAPED')
        need(result['status'] != 'PASS', 'NO_REPEAT_COMPLETED_SERVICE')
        elapsed += result['elapsed_seconds']
    if prior:
        need(reconciliation is not None, 'DIAGNOSIS_AND_ORIGINAL_RECONCILIATION_REQUIRED')
        receipt = read(reconciliation)
        need(receipt['prior_result_sha256'] == digest(prior[-1] / 'result.json')
             and receipt['root_inode'] == ROOT.stat().st_ino
             and receipt['original_candidate_sha256'] == prepared['candidate_sha256']
             and receipt['safe_same_custody_continuation'] is True, 'EXACT_RECONCILIATION')
    need(elapsed < 2700, 'AGGREGATE_SERVICE_BOUND')
    selected = directory / f'{len(prior)+1:04d}'
    private_directory(selected)
    started = time.monotonic()
    allowance = min(900, 2700-elapsed)
    need(allowance > 120, 'CLEANUP_RESERVE')
    save(selected / 'selection.json', {'schema': 'cec-b07-invocation-v1', 'root': str(ROOT),
         'device': ROOT.stat().st_dev, 'inode': ROOT.stat().st_ino, 'build_id': build_id,
         'profile': prepared['profile'], 'context_sha256': prepared['context_sha256'],
         'candidate_sha256': prepared['candidate_sha256'], 'custody': custody_snapshot(),
         'financial_custody': [financial_custody(i) for i in range(4)],
         'started_monotonic': started, 'work_end_monotonic': started+allowance-120,
         'deadline_monotonic': started+allowance, 'prior_elapsed_seconds': elapsed,
         'prior_result_sha256': digest(prior[-1] / 'result.json') if prior else None,
         'reconciliation_sha256': digest(reconciliation) if reconciliation else None})
    return selected, started, started+allowance-120, started+allowance


def events(path):
    if not path.exists():
        return []
    need(path.stat().st_size < 8*1024*1024, 'BOUNDED_NODE_LOG')
    rows = []
    for line in path.read_bytes().splitlines():
        try:
            row = json.loads(line)
        except ValueError:
            continue
        if isinstance(row, dict):
            rows.append(row)
    return rows


def run(selection, review_path, reconciliation):
    store, build_id, build = preflight(selection)
    prepared, review = read(ROOT / 'prepared.json'), read(review_path)
    _, prepared_build = store.select(prepared['build_id'])
    need(all(build['roles'][role] == prepared_build['roles'][role]
             for role in build['roles'] if role != 'driver'), 'UNCHANGED_PREPARED_EXECUTABLE_ROLES')
    need(review['build_id'] == build_id
         and review['independent_review'] == review['focused_checks'] == 'PASS', 'REVIEWED_EXACT_BUILD')
    need(ROOT.stat().st_dev == prepared['root_device'] and ROOT.stat().st_ino == prepared['root_inode'],
         'ORIGINAL_DIRECTORY_IDENTITY')
    need(digest(ROOT / 'original.candidate') == prepared['candidate_sha256']
         and digest(ROOT / 'engine-genesis.json') == prepared['context_sha256']
         and custody_snapshot() == prepared['initial_custody'], 'ORIGINAL_CUSTODY_CONTEXT_CANDIDATE')
    need(not (ROOT / 'original-submission.json').exists(),
         'ORIGINAL_DISPATCH_REQUIRES_STOPPED_RECONCILIATION_NOT_ANOTHER_RUN')
    nodes = read(ROOT / 'network.json')['nodes']
    # Select before the first service or helper thread spawn; neither a retry nor
    # the planned restart can create a later deadline inside this invocation.
    output, started, work_end, deadline = invocation(prepared, build_id, reconciliation)
    owned = b01.Owned(output, environment(ROOT, store.object(build['roles']['fixture']['sha256'])))
    apps, engines, proxies = {}, {}, []
    generations = [0]*4
    result = {'schema': 'cec-b07-service-result-v1', 'status': 'FAIL', 'build_id': build_id,
              'stages': [], 'same_fixture': str(ROOT), 'candidate_submissions': 0}
    submit_thread = None

    def remaining(seconds=1):
        need(work_end-time.monotonic() >= seconds, 'ORIGINAL_SERVICE_WORK_DEADLINE')

    def mark(name, details):
        result['stages'].append({'stage': name, 'elapsed_seconds': time.monotonic()-started, **details})

    def wait(observe, label, seconds=45, actors=None):
        return s11.wait_until(min(work_end, time.monotonic()+seconds),
                             list(apps.values())+list(engines.values()) if actors is None else actors,
                             observe, label)

    def tip(indices=None):
        active = list(engines) if indices is None else indices
        return min(int(s11.bounded_rpc(nodes[i], '/status', min(work_end, time.monotonic()+5))[1]
                       ['sync_info']['latest_block_height']) for i in active)

    def capture(height, source=0):
        for h in range(1, height+1):
            for kind in ('block', 'commit', 'validators'):
                path = ROOT / f'history/{kind}-{h}.json'
                if not path.exists():
                    raw, _ = s11.bounded_rpc(nodes[source], f'/{kind}?height={h}&per_page=100', work_end)
                    put(path, raw)
        path = ROOT / f'history/validators-{height+1}.json'
        if not path.exists():
            raw, _ = s11.bounded_rpc(nodes[source], f'/validators?height={height+1}&per_page=100', work_end)
            put(path, raw)

    def healthy(i):
        reply = api(i, 'get_health')
        return reply.get('data') if reply.get('ok') else None

    def launch(indices):
        remaining(110)
        for i in indices:
            generations[i] += 1
            label = f'node-{i}-{generations[i]}'
            apps[i] = owned.spawn(label, [ROOT / 'bin/node', '--config', ROOT / f'v{i}/node.json'])
        def abci_listening():
            for i in indices:
                with socket.create_connection(address(nodes[i]['abci']), timeout=.2):
                    pass
            return True
        wait(abci_listening, 'OWNED_ABCI_BOUND', 90, list(apps.values()))
        for i in indices:
            engines[i] = owned.spawn(f'engine-create-{i}-{generations[i]}', original(ROOT, 'start', i))
        states = {}
        def ready():
            for i in indices:
                states[i] = healthy(i)
                if not states[i] or not states[i].get('consensus_ready'):
                    return False
            return True
        wait(ready, 'INDEPENDENT_NATIVE_READINESS', 110)
        mark('readiness', {'indices': list(indices), 'states': states})

    def quiesce(indices):
        remaining(45)
        for i in indices:
            os.kill(apps[i].pid, signal.SIGUSR1)
        barrier = {}
        def drained():
            for i in indices:
                path = output / f'node-{i}-{generations[i]}.stdout'
                found = [e for e in events(path) if e.get('event') == 'FINANCIAL_DRAIN_BARRIER']
                if not found:
                    return False
                barrier[i] = found[-1]
                need(found[-1]['active_workers'] == 0 and found[-1]['active_collectors'] == 0,
                     'ACTUAL_WORKERS_ZERO')
                need(found[-1]['native_signing_barrier'] is False, 'FINANCIAL_IS_NOT_NATIVE_BARRIER')
            return True
        wait(drained, 'FINANCIAL_DRAIN_BARRIER', 45)
        mark('financial_drain', {'indices': list(indices), 'barriers': barrier})

    def stop(indices, final=False):
        quiesce(indices)
        if final:
            for proxy in proxies:
                proxy.close()
        remaining(45)
        native = []
        end = min(work_end, time.monotonic()+45)
        for i in indices:
            process = engines.pop(i)
            os.kill(process.pid, signal.SIGTERM)
            code = process.wait(timeout=max(.01, end-time.monotonic()))
            need(code == 0 and all(p.poll() is None for p in apps.values()), 'NATIVE_CLEAN_EXIT_ABCI_ALIVE')
            native.append({'index': i, 'exit_code': code, 'private_cut': b01.cut(ROOT, i)})
        # Native signature authority has now actually closed. Observe the same
        # journal tail again after final application shutdown; no signal-time
        # atomicity is assumed for an earlier authorized critical section.
        mark('native_signing_barrier', {'native': native})
        application_receipts = []
        for i in indices:
            process = apps.pop(i)
            os.kill(process.pid, signal.SIGTERM)
            need(process.wait(timeout=max(.01, end-time.monotonic())) == 0, 'APPLICATION_CLEAN_EXIT')
            stopped_events = [e for e in events(output / f'node-{i}-{generations[i]}.stdout')
                              if e.get('event') == 'APPLICATION_STOPPED']
            need(len(stopped_events) == 1 and stopped_events[0]['application_signing_barrier']
                 and stopped_events[0]['abci_joined'] and stopped_events[0]['active_workers'] == 0
                 and stopped_events[0]['active_collectors'] == 0, 'APPLICATION_JOIN_ACK')
            application_receipts.append({'index': i, **stopped_events[0]})
        for row in native:
            need(b01.cut(ROOT, row['index']) == row['private_cut'], 'NO_POST_BARRIER_NATIVE_SIGNATURE')
        mark('applications_stopped', {'indices': list(indices), 'native_tails_unchanged': True,
                                     'writer_barriers': application_receipts})
        return native

    def handovers():
        """Maintain only actual due all-old/all-target cuts, retaining every call."""
        for _ in range(8):
            remaining(45)
            statuses = [api(i, 'dpos_p5_control', timeout=5, action={'kind': 'status'}) for i in range(4)]
            need(all(s.get('ok') for s in statuses), 'AUTHENTICATED_HANDOVER_STATUS')
            if all(s['data']['financial_ready'] for s in statuses):
                return
            mark('native_progress_financial_blocked', {'height': tip(), 'statuses': statuses,
                                                       'health': healthy(0)})
            views = [api(i, 'dpos_p5_control', timeout=5, action={'kind': 'transition'}) for i in range(4)]
            need(all(v.get('ok') for v in views), 'ACTUAL_SELECTED_TRANSITION')
            view = views[0]['data']
            need(all(v['data'] == view for v in views), 'ALL_OLD_SAME_TRANSITION')
            area = ROOT / 'collections'
            area.mkdir(mode=0o700, exist_ok=True)
            destination = area / ('handover-' + view['transition_id_hex'])
            if not destination.exists():
                private_directory(destination)
                save(destination / 'transition.json', view)
            else:
                need(read(destination / 'transition.json') == view, 'EXACT_RETAINED_TRANSITION')
            def call(i, label, action):
                request_path = destination / f'{label}-{i}-request.json'
                reply_path = destination / f'{label}-{i}.json'
                if reply_path.exists():
                    need(read(request_path) == action, 'EXACT_COMPLETED_ORIGINAL_REQUEST')
                    reply = read(reply_path)
                else:
                    need(not request_path.exists(), 'UNKNOWN_ORIGINAL_REQUIRES_RECONCILIATION')
                    save(request_path, action)
                    remaining(5)
                    reply = api(i, 'dpos_p5_control', timeout=min(30, work_end-time.monotonic()), action=action)
                    save(reply_path, reply)
                need(reply.get('ok'), 'HANDOVER_' + label)
                return reply['data']
            for i in range(4):
                call(i, 'report', {'kind': 'seal_transition', 'transition_b64': view['transition_b64']})
            if not (destination / 'manifest.bin').exists():
                remaining(16)
                phase(owned, ROOT, 'handover-manifest', min(300, work_end-time.monotonic()), destination)
            def upload(i, record):
                raw = (destination / (record + '.bin')).read_bytes()
                sha = hashlib.sha256(raw).hexdigest()
                for offset in range(0, len(raw), 64*1024):
                    chunk = raw[offset:offset+64*1024]
                    call(i, f'{record}-upload-{offset}', {'kind': 'upload', 'record': record,
                         'sha256_hex': sha, 'total_bytes': len(raw), 'offset': offset,
                         'chunk_b64': base64.b64encode(chunk).decode()})
                return sha
            for i in range(4):
                call(i, 'ack', {'kind': 'install', 'sha256_hex': upload(i, 'manifest')})
            if not (destination / 'completion.bin').exists():
                remaining(16)
                phase(owned, ROOT, 'handover-completion', min(300, work_end-time.monotonic()), destination)
            for i in range(4):
                call(i, 'release', {'kind': 'release', 'sha256_hex': upload(i, 'completion')})
            mark('necessary_handover_completed', {'transition_id': view['transition_id_hex'],
                                                 'original_receipts': str(destination.relative_to(ROOT))})
        raise ValueError('UNCHANGED_HANDOVER_CAPACITY_BOUND')

    try:
        for n in nodes:
            proxies.append(ByteProxy(address(n['financial_proxy']), address(n['financial']), deadline))
        launch(range(4))
        first = tip()
        wait(lambda: tip() >= max(2, first+1), 'ACTUAL_NATIVE_COMMITTED_PROGRESS', 60)
        initial = tip()
        capture(initial)
        mark('initial_native_progress', {'height': initial})
        # One planned absence doubles as actual disconnect and complete retained
        # restart. The three surviving powers were checked before any service.
        stopped = stop([3])
        financial_before = financial_custody(3)
        unavailable = False
        try:
            api(3, 'get_health')
        except OSError:
            unavailable = True
        need(unavailable, 'STOPPED_ENDPOINT_ACTUALLY_UNAVAILABLE')
        start_floor = tip([0, 1, 2])
        wait(lambda: tip([0, 1, 2]) >= start_floor+1, 'SURVIVOR_WEIGHTED_QUORUM_PROGRESS', 60)
        capture(tip([0, 1, 2]))
        mark('disconnect_observed', {'stopped': stopped, 'endpoint_unavailable': unavailable,
                                    'survivor_height': tip([0, 1, 2])})
        launch([3])
        restart_floor = tip()
        wait(lambda: tip() >= restart_floor+1, 'SAME_CUSTODY_NATIVE_REJOIN', 60)
        need(custody_snapshot() == prepared['initial_custody'], 'RESTART_SAME_KEYS_IDENTITIES_CONFIG')
        old = stopped[0]['private_cut']
        journal = ROOT / 'v3/guard/journal.bin'
        with journal.open('rb') as handle:
            need(hashlib.sha256(handle.read(old['journal_bytes'])).hexdigest() == old['journal_sha256'],
                 'COMPLETE_PRIVATE_SIGNING_PREFIX_RETAINED')
        financial_after = financial_custody(3)
        need(financial_after['key_sha256'] == financial_before['key_sha256']
             and financial_after['key_mode'] == financial_before['key_mode']
             and financial_after['journal_mode'] == financial_before['journal_mode'],
             'SAME_FINANCIAL_PRIVATE_KEY_AND_PERMISSIONS')
        with (ROOT / 'v3/writer/identity/cec-continuity.bin').open('rb') as handle:
            need(hashlib.sha256(handle.read(financial_before['journal_bytes'])).hexdigest()
                 == financial_before['journal_sha256'], 'COMPLETE_FINANCIAL_SIGNING_PREFIX_RETAINED')
        mark('same_custody_restart', {'old': old, 'private_prefix_unchanged': True, 'height': tip(),
             'financial_before': financial_before, 'financial_after': financial_after,
             'financial_private_prefix_unchanged': True})
        handovers()
        # An original request is recorded before dispatch. It may never be sent
        # again by a continuation merely because the caller lacks a response.
        need(not (ROOT / 'original-submission.json').exists(), 'NO_REPEAT_ORIGINAL_SUBMISSION')
        for proxy in proxies:
            proxy.hold(15)
        request = {'operation': 'submit_payment',
                   'payment_b64': base64.b64encode((ROOT / 'original.candidate').read_bytes()).decode()}
        save(ROOT / 'original-submission.json', {'candidate_sha256': prepared['candidate_sha256'],
             'request_sha256': hashlib.sha256(encoded(request)).hexdigest(), 'invocation': output.name,
             'selected_before_dispatch_monotonic': time.monotonic()})
        response = {}
        def submit():
            try:
                response['reply'] = api(0, 'submit_payment', timeout=35, payment_b64=request['payment_b64'])
            except (OSError, http.client.HTTPException) as error:
                response['status'] = 'UNKNOWN'
                response['transport_error'] = type(error).__name__
        submit_thread = threading.Thread(target=submit, daemon=False)
        submit_thread.start()
        result['candidate_submissions'] = 1
        active_state = {}
        def active():
            nonlocal active_state
            active_state = healthy(0) or {}
            service = active_state.get('operator_service', {})
            lifecycle = service.get('lifecycle', {})
            count = lifecycle.get('collectors_active') if isinstance(lifecycle, dict) else None
            return count is not None and count > 0 and sum(p.held_bytes for p in proxies) > 0
        wait(active, 'GENUINE_COLLECTOR_ACTIVE_WITH_HELD_TRANSPORT', 12)
        mark('active_collector', {'health': active_state, 'held_bytes': sum(p.held_bytes for p in proxies)})
        capture(tip())
        stop(list(range(4)), final=True)
        for proxy in proxies:
            proxy.release.set()
        submit_thread.join(40)
        need(not submit_thread.is_alive(), 'ORIGINAL_CALLER_JOINED')
        save(output / 'original-response.json', response)
        # Final F is authenticated by the actual following signed block. Do not
        # silently call the latest native private decision a committed floor.
        floors = [read(ROOT / f'v{i}/engine/config/cec-native-authority.json')['height'] for i in range(4)]
        need(len(set(floors)) == 1 and floors[0] >= 2, 'COMMON_FINAL_NATIVE_FLOOR')
        save(output / 'stopped-selection.json', {'final_height': floors[0]-1,
             'signed_following_height': floors[0], 'native_floor': floors[0]})
        mark('selected_final_cut', {'F': floors[0]-1, 'signed_F_plus_1': floors[0]})
        result['status'] = 'SERVICE_EXECUTED_STOPPED_VERIFICATION_REQUIRED'
    except BaseException as error:
        result['error'] = {'type': type(error).__name__, 'reason': str(error)}
        raise
    finally:
        result['proxy_close_errors'] = []
        for proxy in proxies:
            try:
                proxy.close()
            except BaseException as error:
                result['proxy_close_errors'].append(type(error).__name__)
        # Emergency cleanup is mandatory and honest: any extra signal/forced
        # reaping prevents clean-drain PASS and confers no restart permission.
        result['cleanup'] = b01.cleanup(owned, deadline)
        if submit_thread is not None:
            submit_thread.join(40)
        result['all_reaped'] = all(r['group_empty'] for r in result['cleanup'])
        result['clean_owned_exit'] = result['all_reaped'] and not result['proxy_close_errors'] and not any(
            r['forced'] or r['signalled_during_group_cleanup'] for r in result['cleanup'])
        if not result['clean_owned_exit']:
            result['status'] = 'FAIL_CLEANUP'
        result['elapsed_seconds'] = time.monotonic()-started
        if time.monotonic() > deadline:
            result['status'] = 'FAIL_DEADLINE'
        result['commands'] = owned.records
        save(output / 'result.json', result)


def collect(selection):
    """Fresh stopped outputs only: no native launch, proof, or financial call."""
    store, build_id, build = preflight(selection)
    invocations = sorted((AREA / 'invocations').iterdir())
    need(bool(invocations), 'ORIGINAL_INVOCATION_REQUIRED')
    selected = invocations[-1]
    result = read(selected / 'result.json')
    need(result['all_reaped'] and result['clean_owned_exit'], 'CLEAN_ORIGINAL_OWNERS_STOPPED')
    need(result['status'] == 'SERVICE_EXECUTED_STOPPED_VERIFICATION_REQUIRED', 'SELECTED_SERVICE_COMPLETED')
    collections = ROOT / 'collections'
    collections.mkdir(mode=0o700, exist_ok=True)
    sequence = 1
    while (collections / f'stopped-{sequence:04d}').exists():
        sequence += 1
    output = collections / f'stopped-{sequence:04d}'
    private_directory(output)
    save(output / 'stopped-selection.json', read(selected / 'stopped-selection.json'))
    captures = ROOT / 'captures'
    captures.mkdir(mode=0o700, exist_ok=True)
    capture = captures / f'stopped-{sequence:04d}'
    private_directory(capture)
    nodes, public = read(ROOT / 'network.json')['nodes'], read(ROOT / 'public.json')
    height = read(selected / 'stopped-selection.json')['native_floor']
    barriers = {row['index']: row for stage in result['stages']
                if stage['stage'] == 'applications_stopped' for row in stage['writer_barriers']}
    native_barriers = {row['index']: row['private_cut'] for stage in result['stages']
                       if stage['stage'] == 'native_signing_barrier' for row in stage['native']}
    need(set(barriers) == set(native_barriers) == set(range(4)), 'COMPLETE_OWNING_BARRIER_RECEIPTS')
    for i in range(4):
        need(b01.cut(ROOT, i) == native_barriers[i], 'RETAINED_NATIVE_TAIL_UNCHANGED')
    job = {'schema': 'cec-b07-stopped-public-history-job-v1', 'run': str(ROOT),
           'run_id': read(ROOT / 'network.json')['run_id'], 'config_hash': public['config_hash_hex'],
           'engine_genesis_sha256': digest(ROOT / 'engine-genesis.json'),
           'capture_binary_sha256': digest(ROOT / 'bin/inspector'), 'expected_height': height,
           'output_directory': str(capture), 'slots': [
               {'index': i, 'public_key_hex': nodes[i]['public_key_hex'],
                'native_config_sha256': digest(ROOT / f'v{i}/engine/config/config.toml'),
                'expected_height': height,
                'expected_app_hash': read(ROOT / f'v{i}/engine/config/cec-native-authority.json')['app_hash_hex']}
               for i in range(4)]}
    save(output / 'capture-job.json', job)
    owned = b01.Owned(output, {**environment(ROOT, store.object(build['roles']['fixture']['sha256'])),
                             'CEC_B07_HISTORY': str(capture / 'v0')})
    try:
        owned.finite('stopped-capture', [ROOT / 'bin/inspector', '-test.v',
             '-test.run=^TestB03F1StoppedPublicCaptureFromJob$', '-test.timeout=290s'], 300,
             {'CEC_B03_F1_CAPTURE_JOB': str(output / 'capture-job.json')})
        captured = read(capture / 'capture.json')
        need(captured['schema'] == 'cec-b07-stopped-public-history-capture-v1'
             and captured['sources_unchanged'], 'EXACT_STOPPED_CAPTURE')
        phase(owned, ROOT, 'stopped', 300, output)
        verified = read(output / 'stopped-verification.json')
        for row in verified['writers']:
            barrier = barriers[row['index']]
            need(row['durable_sequence'] == barrier['durable_sequence'], 'NO_POST_BARRIER_FINANCIAL_JOURNAL')
            need(row['active_verifications'] == row['queued_verifications'] == 0, 'NO_RETAINED_ACTIVE_WORK')
        closed = []
        for n in nodes:
            for field in ('abci', 'rpc', 'p2p', 'api', 'financial', 'financial_proxy'):
                with socket.socket() as probe:
                    probe.settimeout(.2)
                    need(probe.connect_ex(address(n[field])) != 0, 'OWNED_SOCKET_CLOSED_' + field)
                closed.append({'index': n['index'], 'role': field, 'closed': True})
        acceptance = {'status': 'PASS_SERVICE_PROCESS_BOUNDARIES', 'scope': 'selected-local-B07-operator-service',
             'original_result_sha256': digest(selected / 'result.json'), 'build_id': build_id,
             'no_post_barrier_native_signing': True, 'no_post_barrier_financial_journal': True,
             'owned_processes_reaped': True, 'all_24_tcp_endpoints_closed': closed,
             'native_store_guard_locks_released': captured['sources_unchanged'],
             'writer_locks_released': True, 'F': verified['final_height'],
             'signed_F_plus_1': verified['signed_follow_height'], 'original_status': verified['original_status'],
             'D04': 'OPEN', 'aggregate_B07_requires_separate_refusals_review_and_financial_blocked_evidence': True}
    finally:
        cleanup = b01.cleanup(owned)
        save(output / 'collection-cleanup.json', cleanup)
    need(all(row['group_empty'] and not row['forced'] and not row['signalled_during_group_cleanup']
             for row in cleanup), 'COLLECTOR_HELPERS_CLEANLY_REAPED')
    save(output / 'acceptance.json', acceptance)


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--phase', required=True, choices=('prepare', 'finish-prepare', 'run', 'collect'))
    parser.add_argument('--artifact-build', required=True)
    parser.add_argument('--review', type=Path)
    parser.add_argument('--reconciliation', type=Path)
    args = parser.parse_args()
    if args.phase == 'prepare':
        prepare(args.artifact_build)
    elif args.phase == 'finish-prepare':
        finish_prepare(args.artifact_build)
    elif args.phase == 'run':
        need(args.review is not None, 'EXPLICIT_INDEPENDENT_REVIEW')
        run(args.artifact_build, args.review, args.reconciliation)
    else:
        collect(args.artifact_build)


if __name__ == '__main__':
    main()
