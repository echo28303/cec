#!/usr/bin/env python3
"""B08 same-fixture owner. Offline preparation and stopped observation are separate.

Uses B07's owned process/reaper, byte relay, RPC and drain contracts. All service
calls use one absolute deadline; an uncertain original is never blindly repeated.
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
import time

CHECKOUT = Path(__file__).resolve().parents[1]
ROOT = CHECKOUT / '.local/dpos-b08/native-01'
AREA = ROOT.parent
SELECTOR = 'b08_native_tests::fixture_phase'
spec = importlib.util.spec_from_file_location('b08_b07_primitives', CHECKOUT / 'scripts/dpos-b07.py')
b07 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(b07)
b01, base, s11, s08 = b07.b01, b07.base, b07.s11, b07.s08
need, read, digest, encoded = b07.need, b07.read, b07.digest, b07.encoded
put, save, private_directory = b07.put, b07.save, b07.private_directory
artifacts, address, events, ports = b07.artifacts, b07.address, b07.events, b07.ports

class Owned(b01.Owned):
    """Use the existing reaper with the packet's proof-command cleanup reserve."""
    def finite(self, label, argv, seconds=300, extra=None):
        started = time.monotonic()
        process = self.spawn(label, argv, extra)
        reserve = 60 if seconds == 600 else 15
        try:
            need(process.wait(timeout=max(.01, seconds-reserve)) == 0,
                 'FINITE_COMMAND_FAILED_' + label)
        finally:
            row = b01.reaper.reap_owned_group(label, process, started+seconds)
            row.update(elapsed_seconds=time.monotonic()-started, budget_seconds=seconds,
                       cleanup_reserved_seconds=reserve)
            save(self.root / (label+'-finite.json'), row)
        need(row['group_empty'] and not row['forced'] and row['elapsed_seconds'] <= seconds,
             'FINITE_GROUP_CLEANUP')

def environment(root, fixture=None):
    return {**os.environ, 'CEC_B08_ROOT': str(root), 'CEC_B08_HELPER': str(root / 'bin/helper'),
            'CEC_B08_FIXTURE_BINARY': str(fixture or root / 'bin/fixture'),
            'GOMAXPROCS': '2', 'RAYON_NUM_THREADS': '2'}

def phase(owned, root, name, seconds=300, output=None):
    need(15 < seconds <= 600, 'FINITE_PHASE_WORK_AND_CLEANUP_BUDGET')
    extra = {'CEC_B08_PHASE': name}
    if output:
        extra['CEC_B08_OUTPUT'] = str(output)
    label = 'phase-' + name + ('-' + output.name if output else '')
    owned.finite(label, [owned.env['CEC_B08_FIXTURE_BINARY'], '--exact', SELECTOR, '--ignored',
                 '--nocapture', '--test-threads=1'], seconds, extra)
    raw = (owned.root / (label + '.stdout')).read_bytes()
    need(b'1 passed; 0 failed; 0 ignored' in raw, 'EXACT_NONZERO_FIXTURE_SELECTOR')

def preflight(selection):
    store = artifacts.Store(create=False)
    build_id, build = store.select(selection)
    need(set(build['roles']) == {'node', 'fixture', 'engine', 'guard', 'helper', 'inspector', 'driver'},
         'EXACT_B08_ROLES')
    need(build['roles']['driver']['sha256'] == digest(Path(__file__)), 'CURRENT_DRIVER')
    provenance = build['provenance']
    need(provenance['boundary'] == 'B08', 'B08_SELECTION')
    for path, expected in provenance['input_source_sha256'].items():
        need(digest(CHECKOUT / path) == expected, 'SOURCE_CHANGED_' + path)
    for role, filename, field in [('engine', 'abci-engine-lock.json', 'engine'),
                                  ('helper', 'abci-observer-b08-lock.json', None)]:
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

def prepare(selection):
    store, build_id, build = preflight(selection)
    need(not ROOT.exists(), 'ONE_FRESH_ROOT_NO_REPLACEMENT')
    private_directory(ROOT)
    for name in ('bin', 'history'):
        private_directory(ROOT / name)
    for role, row in build['roles'].items():
        store.materialize(row['sha256'], ROOT / 'bin' / role, row['bytes'])
    save(ROOT / 'artifact-build.json', {'build_id': build_id, 'build': build})
    owned = Owned(ROOT, environment(ROOT, store.object(build['roles']['fixture']['sha256'])))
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
        save(ROOT / 'network.json', {'schema': 'cec-b08-native-loopback-v1',
             'run_id': os.urandom(16).hex(), 'nodes': nodes, 'block_interval_ms': 12000,
             'epoch_blocks': 5, 'request_timeout_ms': 30000, 'proxy_hold_seconds': 15})
        phase(owned, ROOT, 'init', 300)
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
             'pub_key': n['pub_key'], 'power': str(powers[n['public_key_hex']]), 'name': f"b08-v{n['index']}"} for n in nodes]
        genesis['consensus_params']['block'].update(max_bytes='2097152', max_gas='-1')
        genesis['consensus_params']['evidence'].update(max_age_duration=str(6*86400*10**9),
                                                       max_age_num_blocks='4096', max_bytes='8192')
        genesis['consensus_params'].setdefault('version', {})['app'] = '0'
        genesis['consensus_params'].setdefault('abci', {})['vote_extensions_enable_height'] = '0'
        save(ROOT / 'engine-genesis.json', genesis)
        lab = base.module('b08_lab', CHECKOUT / 'scripts/cec-lab')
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
        save(ROOT / 'prepared.json', {'schema': 'cec-b08-prepared-v1', 'build_id': build_id,
             'root_device': ROOT.stat().st_dev, 'root_inode': ROOT.stat().st_ino,
             'profile': public['profile'], 'total_power': total, 'survivor_power': survivor,
             'candidates': public['candidates'],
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
    # These fixed original owner/opening/archive inputs are small immutable
    # preparation records, distinct from mutable native/financial journals.
    for path in sorted((ROOT / 'custody').rglob('*')):
        need(not path.is_symlink(), 'ORIGINAL_CUSTODY_NO_SYMLINK')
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

def native_signing_floor(index):
    """Observe retained private floors; the ordinary guard still owns its audit."""
    home = ROOT / f'v{index}/engine'
    rows, raw = s11.journal(ROOT / f'v{index}/guard/journal.bin')
    state = read(home / 'data/priv_validator_state.json')
    projection = read(home / 'config/cec-native-authority.json')
    commits = [r for r in rows if r['kind'] == 'COMMIT']
    if commits:
        states = [json.loads(bytes.fromhex(r['data']['native_state_hex'])) for r in commits]
        need(states[-1] == state, 'LAST_PRIVATE_NATIVE_DECISION')
        return {'kind': 'retained_committed_history', 'floor_height': projection['height'],
                'highest_private_height': max(int(s['height']) for s in states),
                'native_state': state, 'journal_sequence': rows[-1]['sequence'],
                'journal_bytes': len(raw), 'journal_sha256': hashlib.sha256(raw).hexdigest(),
                'native_state_sha256': digest(home / 'data/priv_validator_state.json'),
                'custody_sha256': digest(home / 'config/priv_validator_key.json'),
                'config_sha256': digest(home / 'config/config.toml')}
    need(int(state['height']) == 0 and int(state['round']) == 0 and int(state['step']) == 0,
         'FRESH_CUSTODY_WITHOUT_COMMIT_MUST_BE_ZERO')
    need(projection['height'] == 0, 'FRESH_APPLICATION_NATIVE_FLOOR_ZERO')
    return {'kind': 'fresh_no_commit', 'floor_height': 0, 'highest_private_height': 0,
            'native_state': state, 'native_state_sha256': digest(home / 'data/priv_validator_state.json'),
            'journal_sequence': rows[-1]['sequence'], 'journal_bytes': len(raw),
            'journal_sha256': hashlib.sha256(raw).hexdigest(),
            'source': 'observed_private_state_and_framed_journal; ordinary_guard_audit_required'}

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

def invocation(prepared, build_id, reconciliation, checked_custody):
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
             and receipt['candidates'] == prepared['candidates']
             and receipt['safe_same_custody_continuation'] is True, 'EXACT_RECONCILIATION')
    need(elapsed < 3600, 'AGGREGATE_SERVICE_BOUND')
    selected = directory / f'{len(prior)+1:04d}'
    private_directory(selected)
    started = time.monotonic()
    allowance = min(1200, 3600-elapsed)
    need(allowance > 180, 'CLEANUP_RESERVE')
    save(selected / 'selection.json', {'schema': 'cec-b08-invocation-v1', 'root': str(ROOT),
         'device': ROOT.stat().st_dev, 'inode': ROOT.stat().st_ino, 'build_id': build_id,
         'profile': prepared['profile'], 'context_sha256': prepared['context_sha256'],
         'candidates': prepared['candidates'], 'custody': checked_custody,
         'financial_custody': [financial_custody(i) for i in range(4)],
         'observed_native_signing': [native_signing_floor(i) for i in range(4)],
         'started_monotonic': started, 'work_end_monotonic': started+allowance-180,
         'deadline_monotonic': started+allowance, 'prior_elapsed_seconds': elapsed,
         'prior_result_sha256': digest(prior[-1] / 'result.json') if prior else None,
         'reconciliation_sha256': digest(reconciliation) if reconciliation else None})
    return selected, started, started+allowance-180, started+allowance

def run(selection, review_path, reconciliation):
    store, build_id, build = preflight(selection)
    prepared, review = read(ROOT / 'prepared.json'), read(review_path)
    continuation = read(reconciliation) if reconciliation else None
    _, prepared_build = store.select(prepared['build_id'])
    for role in build['roles']:
        if role == 'driver' or build['roles'][role] == prepared_build['roles'][role]:
            continue
        need(role == 'fixture' and continuation is not None
             and continuation['compatible_fixture_sha256'] == build['roles'][role]['sha256'],
             'ONLY_REVIEWED_READ_ONLY_FIXTURE_CORRECTION')
    need(review['build_id'] == build_id
         and review['independent_review'] == review['focused_checks'] == 'PASS', 'REVIEWED_EXACT_BUILD')
    need(ROOT.stat().st_dev == prepared['root_device'] and ROOT.stat().st_ino == prepared['root_inode'],
         'ORIGINAL_DIRECTORY_IDENTITY')
    checked_custody = custody_snapshot()
    need(all(digest(ROOT / f"tranche-{c['tranche']}.candidate") == c['sha256'] for c in prepared['candidates'])
         and digest(ROOT / 'engine-genesis.json') == prepared['context_sha256']
         and checked_custody == prepared['initial_custody'], 'ORIGINAL_CUSTODY_CONTEXT_CANDIDATE')
    need(not (ROOT / 'completed-native.json').exists(), 'NO_REPEAT_COMPLETED_NATIVE')
    if continuation:
        need(continuation['completed_tranches'] == [1]
             and continuation['remaining_original_tranches'] == [45]
             and read(ROOT / 'tranche-45-delivery-response.json') ==
                 {'code': 'NOT_READY', 'data': None, 'ok': False},
             'ONLY_RECONCILED_REMAINING_ORIGINAL_45')
    nodes = read(ROOT / 'network.json')['nodes']
    # Select before the first service or helper thread spawn; neither a retry nor
    # the planned restart can create a later deadline inside this invocation.
    output, started, work_end, deadline = invocation(prepared, build_id, reconciliation, checked_custody)
    owned = Owned(output, environment(ROOT, store.object(build['roles']['fixture']['sha256'])))
    apps, engines, proxies = {}, {}, []
    generations = [0]*4
    closing = False
    result = {'schema': 'cec-b08-service-result-v1', 'status': 'FAIL', 'build_id': build_id,
              'stages': [], 'same_fixture': str(ROOT), 'candidate_submissions': 0}

    def remaining(seconds=1):
        need((deadline if closing else work_end)-time.monotonic() >= seconds,
             'ORIGINAL_SERVICE_WORK_DEADLINE')

    def mark(name, details):
        result['stages'].append({'stage': name, 'elapsed_seconds': time.monotonic()-started, **details})
        save(output / f"stage-{len(result['stages']):04d}.json", result['stages'][-1])

    def wait(observe, label, seconds=45, actors=None):
        return s11.wait_until(min(deadline if closing else work_end, time.monotonic()+seconds),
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
        nonlocal closing
        closing = True
        quiesce(indices)
        if final:
            for proxy in proxies:
                proxy.close()
        remaining(45)
        native = []
        end = min(deadline, time.monotonic()+45)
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
        for _ in range(16):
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
        raise ValueError('FROZEN_B08_HANDOVER_CAPACITY_BOUND')

    def request_once(label, operation, **fields):
        path = ROOT / (label + '-request.json')
        reply_path = ROOT / (label + '-response.json')
        request = {'operation': operation, **fields}
        if reply_path.exists():
            need(read(path)['request'] == request, 'EXACT_RETAINED_ORIGINAL_REQUEST')
            return read(reply_path)
        need(not path.exists(), 'UNKNOWN_ORIGINAL_LOOKUP_FIRST_RECONCILIATION_REQUIRED')
        remaining(40)
        save(path, {'request': request, 'invocation': output.name,
                    'selected_before_dispatch_monotonic': time.monotonic()})
        try:
            reply = api(0, operation, timeout=min(35, work_end-time.monotonic()), **fields)
        except (OSError, http.client.HTTPException) as error:
            save(reply_path, {'transport_status': 'UNKNOWN', 'transport_error': type(error).__name__})
            raise
        save(reply_path, reply)
        return reply

    def status(candidate):
        return api(0, 'get_payment_status', tx_id_hex=candidate['tx_hex'])

    def delivered(candidate):
        reply = status(candidate)
        # This is a live progress observation. The independent stopped F/F+1
        # replay, inclusion and output accounting own the final result.
        return reply.get('ok') and reply.get('data', {}).get('status') == 'CHECKPOINTED'

    def await_admission(candidate):
        """Scheduling observation only; every node retains its use-time guards."""
        end = min(work_end, time.monotonic()+150)
        while time.monotonic() < end:
            handovers()
            states = [healthy(i) for i in range(4)]
            if all(s and s.get('ready') and s.get('consensus_ready')
                   and s.get('financial', {}).get('ready')
                   and s.get('operator_service', {}).get('sync', {}).get('state') == 'CONSISTENT'
                   and s.get('height', 0) >= candidate['eligible_height']
                   and s['height'] % 5 in (1, 2, 3) for s in states):
                need(max(s['height'] for s in states)+4 < 64,
                     'ORIGINAL_NATIVE_HORIZON_HEADROOM')
                mark('current_admission_observed', {'tranche': candidate['tranche'],
                     'heights': [s['height'] for s in states]})
                return
            remaining(45)
            time.sleep(.25)
        raise TimeoutError('CURRENT_NATIVE_AND_FINANCIAL_READINESS')

    def submit(candidate, label=None):
        tranche = candidate['tranche']
        raw = (ROOT / f'tranche-{tranche}.candidate').read_bytes()
        await_admission(candidate)
        reply = request_once(label or f'tranche-{tranche}-delivery', 'submit_payment',
                             payment_b64=base64.b64encode(raw).decode())
        result['candidate_submissions'] += 1
        need(reply.get('ok'), 'ORIGINAL_DELIVERY_ACCEPTED_' + str(tranche))
        mark('original_delivery_reply', {'tranche': tranche, 'height': tip(), 'reply': reply})
        end = min(work_end, time.monotonic()+90)
        while time.monotonic() < end:
            if delivered(candidate):
                mark('native_delivery_observed', {'tranche': tranche, 'height': tip(),
                                                  'status': status(candidate)})
                return
            handovers()
            time.sleep(.25)
        raise ValueError('ORIGINAL_DELIVERY_NOT_COMMITTED_' + str(tranche))

    try:
        for n in nodes:
            proxies.append(b07.ByteProxy(address(n['financial_proxy']), address(n['financial']), deadline))
        launch(range(4))
        # One running chain and existing checked native application serve all
        # progressive gates. No provider or advanced financial setup precedes them.
        candidates = {c['tranche']: c for c in prepared['candidates']}
        if continuation:
            need(delivered(candidates[1]), 'RECONCILED_FIRST_DELIVERY_RETAINED')
            mark('retained_original_completed', {'tranche': 1, 'status': status(candidates[1]),
                 'basic_gates_reused_from': 'invocations/0001 and signed stopped F44/H45'})
        else:
            for height, label in [(1, 'one_block'), (5, 'one_epoch'), (10, 'two_epochs')]:
                wait(lambda: tip() >= height, 'BASIC_' + label.upper(), 140)
                mark(label, {'committed_height': tip(), 'actual_epoch_blocks': 5})
            handovers()
            early = request_once('tranche-45-early', 'submit_payment',
                payment_b64=base64.b64encode((ROOT / 'tranche-45.candidate').read_bytes()).decode())
            need(early.get('ok') is False and early.get('code') == 'MALFORMED',
                 'GENUINE_EARLY_DELIVERY_REFUSED')
            mark('native_early_refusal', {'height': tip(), 'reply': early})
            submit(candidates[1])
        # Maintain only actual due cuts while this same genuine chain advances.
        while tip() < candidates[45]['eligible_height']:
            remaining(90)
            handovers()
            target = min(candidates[45]['eligible_height'], ((tip() // 5)+1)*5)
            wait(lambda: tip() >= target, 'NEXT_NATIVE_EPOCH', 85)
        handovers()
        submit(candidates[45], 'tranche-45-eligible-original' if continuation else None)
        # Same exact candidate returns the retained committed result rather than
        # creating another note or charge; a fresh duplicate is tested offline.
        await_admission(candidates[1])
        duplicate = request_once('tranche-1-exact-retry', 'submit_payment',
            payment_b64=base64.b64encode((ROOT / 'tranche-1.candidate').read_bytes()).decode())
        need(duplicate.get('ok') and duplicate.get('data', {}).get('status') == 'CHECKPOINTED',
             'EXACT_NATIVE_RETRY_RETAINS_RESULT')
        mark('exact_retry_retained_result', {'reply': duplicate})
        before = tip()
        wait(lambda: tip() >= before+1, 'SIGNED_FOLLOWING_BLOCK', 60)
        handovers()
        capture(tip())
        stop(list(range(4)), final=True)
        floors = [read(ROOT / f'v{i}/engine/config/cec-native-authority.json')['height'] for i in range(4)]
        need(len(set(floors)) == 1 and 47 <= floors[0] < 64, 'COMMON_FINAL_NATIVE_FLOOR')
        save(output / 'stopped-selection.json', {'final_height': floors[0]-1,
             'signed_following_height': floors[0], 'native_floor': floors[0]})
        mark('selected_final_cut', {'F': floors[0]-1, 'signed_F_plus_1': floors[0]})
        save(ROOT / 'completed-native.json', {'invocation': output.name,
             'candidates': prepared['candidates'], 'F': floors[0]-1})
        result['status'] = 'SERVICE_EXECUTED_STOPPED_VERIFICATION_REQUIRED'
    except BaseException as error:
        result['error'] = {'type': type(error).__name__, 'reason': str(error)}
        if apps and set(apps) == set(engines):
            try:
                stop(list(engines), final=True)
                result['error_clean_drain'] = True
            except BaseException as stop_error:
                result['error_drain_failure'] = type(stop_error).__name__
        raise
    finally:
        result['proxy_close_errors'] = []
        for proxy in proxies:
            try:
                proxy.close()
            except BaseException as error:
                result['proxy_close_errors'].append(type(error).__name__)
        result['cleanup'] = b01.cleanup(owned, deadline)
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


def collect(selection, initial_spendability=False):
    """Stopped observation; first collection may explicitly select one owning proof."""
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
    job = {'schema': 'cec-b08-stopped-public-history-job-v1', 'run': str(ROOT),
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
    owned = Owned(output, {**environment(ROOT, store.object(build['roles']['fixture']['sha256'])),
                             'CEC_B08_HISTORY': str(capture / 'v0')})
    try:
        owned.finite('stopped-capture', [ROOT / 'bin/inspector', '-test.v',
             '-test.run=^TestB08StoppedPublicCaptureFromJob$', '-test.timeout=290s'], 300,
             {'CEC_B08_CAPTURE_JOB': str(output / 'capture-job.json')})
        captured = read(capture / 'capture.json')
        need(captured['schema'] == 'cec-b08-stopped-public-history-capture-v1'
             and captured['sources_unchanged'], 'EXACT_STOPPED_CAPTURE')
        if initial_spendability:
            marker = ROOT / 'spendability-dispatch.json'
            need(not marker.exists(), 'ONE_ORIGINAL_SPENDABILITY_PROOF_PHASE')
            save(marker, {'F': read(output / 'stopped-selection.json')['final_height'],
                          'history': str(capture / 'v0'), 'selected_output': str(output)})
            phase(owned, ROOT, 'spendability', 300, output)
        else:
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
        acceptance = {'status': 'PASS_SERVICE_PROCESS_BOUNDARIES', 'scope': 'selected-local-B08-operator-service',
             'original_result_sha256': digest(selected / 'result.json'), 'build_id': build_id,
             'no_post_barrier_native_signing': True, 'no_post_barrier_financial_journal': True,
             'owned_processes_reaped': True, 'all_24_tcp_endpoints_closed': closed,
             'native_store_guard_locks_released': captured['sources_unchanged'],
             'writer_locks_released': True, 'F': verified['final_height'],
             'signed_F_plus_1': verified['signed_follow_height'], 'deliveries': verified['deliveries'],
             'D04': 'OPEN', 'aggregate_B08_requires_genesis_delivery_upgrade_and_refusal_evidence': True}
    finally:
        cleanup = b01.cleanup(owned)
        save(output / 'collection-cleanup.json', cleanup)
    need(all(row['group_empty'] and not row['forced'] and not row['signalled_during_group_cleanup']
             for row in cleanup), 'COLLECTOR_HELPERS_CLEANLY_REAPED')
    save(output / 'acceptance.json', acceptance)

def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--phase', required=True, choices=('prepare', 'run', 'collect'))
    parser.add_argument('--artifact-build', required=True)
    parser.add_argument('--review', type=Path)
    parser.add_argument('--reconciliation', type=Path)
    parser.add_argument('--initial-spendability', action='store_true',
                        help='once-only owning proof before first stopped verification')
    args = parser.parse_args()
    if args.phase == 'prepare':
        prepare(args.artifact_build)
    elif args.phase == 'run':
        need(args.review is not None, 'EXPLICIT_INDEPENDENT_REVIEW')
        run(args.artifact_build, args.review, args.reconciliation)
    else:
        collect(args.artifact_build, args.initial_spendability)


if __name__ == '__main__':
    main()
