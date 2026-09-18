#!/usr/bin/env python3
"""Bounded public sockets/process fixtures; NOT native R1 evidence.

Only start_exec's namespace/image entry is replaced with retained Python children.
Those children run actual gate/forwarder classes and actual contract parsing over
public loopback fixtures. Route socket endpoints are explicitly substituted in
this test target only. Native topology/identity, proofs, receipts, replay and
privacy qualification are NOT_RUN. Real S retain/pidfd/Line/reap/close_all remain.
"""
from __future__ import annotations

import copy
from dataclasses import replace
import importlib.util
import json
import os
from pathlib import Path
import signal
import socket
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


A = load('publication_delivery_tested', ROOT / 'scripts/cec-publication-delivery-adapter.py')
S = load('publication_retained_runtime', ROOT / 'scripts/ironwood-native-namespace-smoke.py')
G = load('publication_gate', ROOT / 'scripts/cec-net-delivery-gate.py')
F = load('publication_forwarder', ROOT / 'scripts/cec-net-forwarder.py')
R = load('publication_routes', ROOT / 'scripts/cec-net-routing.py')
E = load('publication_exec', ROOT / 'scripts/cec-net-exec.py')
CENSUS = []
BEFORE = RESOURCES = None


def resources():
    group = Path('/proc/self/cgroup').read_text().strip()[3:]
    base = Path('/sys/fs/cgroup') / group.lstrip('/')
    return {'cgroup': group, 'cpus': sorted(os.sched_getaffinity(0)),
            'memory_max_bytes': int((base / 'memory.max').read_text()),
            'tasks_max': int((base / 'pids.max').read_text())}


def setUpModule():
    global BEFORE, RESOURCES
    RESOURCES = resources()
    if RESOURCES['cpus'] != list(range(16, 20)) or RESOURCES['memory_max_bytes'] != 4 * 1024**3:
        raise RuntimeError('EXACT_PUBLIC_RAM_ONLY_BUDGET_REQUIRED')
    BEFORE = F.checked_resources(RESOURCES)
    if BEFORE != {'max_bytes': 0, 'current_bytes': 0, 'peak_bytes': 0, 'events': {'high': 0, 'max': 0, 'fail': 0}}:
        raise RuntimeError('ZERO_SWAP_REQUIRED')


def tearDownModule():
    if BEFORE is not None:
        assert BEFORE == F.checked_resources(RESOURCES)
        assert Path('/proc/self/task/' + str(os.getpid()) + '/children').read_text().strip() == ''
        output = {'schema': 'cec-publication-delivery-public-test-closeout-v1', 'scope': __doc__,
                  'children': CENSUS, 'swap_before': BEFORE, 'swap_after': F.checked_resources(RESOURCES),
                  'remaining_direct_children': [], 'cgroup': RESOURCES['cgroup']}
        print(json.dumps(output, sort_keys=True), flush=True)


def public_child(input_path, expected, behavior):
    """Actual gate IO with substituted loopback endpoints, no namespace claim."""
    raw = Path(input_path).read_bytes()
    value = S.parsed(raw)
    gate = value['schema'] == 'cec-fixed-cec-delivery-gate-input-v1'
    policy = None
    if gate:
        base, routes, policy = G.input_contract(raw, expected, F, R, time.monotonic_ns(), G.clock_identity())
    else:
        base, routes = F.input_contract(raw, expected, R)
    F.checked_resources(base['resources'])
    F.parent_identity(base['parent'])
    # Explicit test-only endpoint substitution; preserve route indexes/metadata.
    reservations = []
    local = []
    for route in routes:
        listener = socket.socket()
        listener.bind(('127.0.0.1', 0))
        reservations.append(listener)
        local.append(replace(route, listen=listener.getsockname(), target=('127.0.0.1', 9),
                             source_ip='127.0.0.1', allowed_peers=('127.0.0.1',)))
    for listener in reservations:
        listener.close()
    until = time.monotonic() + 10
    def released_event(gate_instance):
        row = G.release_record(gate_instance, expected, base)
        if behavior == 'missing-release':
            return
        if behavior == 'wrong-release-identity':
            row['process']['start_ticks'] += 1
        if behavior == 'wrong-release-route':
            row['route_indices'] = []
        if behavior == 'wrong-release-source':
            row['input_sha256'] = '00' * 32
        if behavior == 'late-release':
            row['actual_release_ns'] = policy.end_ns
        if behavior == 'wrong-release-time':
            row['actual_release_ns'] = policy.release_ns - 1
        if behavior == 'missing-live-route':
            row['blocked_connections'].pop()
        print(S.encoded(row).decode(), end='', flush=True)
        if behavior == 'duplicate-release':
            print(S.encoded(row).decode(), end='', flush=True)
    forwarder = (G.gate_class(F)(local, base['plan']['limits'], until, policy, drain_seconds=.05,
                                release_event=released_event)
                 if gate else F.Forwarder(local, base['plan']['limits'], until, drain_seconds=.05))
    stopping = False
    def stop(_sig, _frame):
        nonlocal stopping
        stopping = True
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    forwarder.start()
    if gate:
        for count, route in enumerate((r for r in local if r.index in policy.route_indices), 1):
            with socket.create_connection(route.listen, timeout=1) as peer:
                peer.sendall(b'PUBLIC_BLOCKED_PAYLOAD')
                for _ in range(20):
                    forwarder.step(.01)
                    if forwarder.blocked_accepts == count:
                        break
                assert forwarder.blocked_accepts == count
                assert forwarder.totals['read_bytes'] == forwarder.totals['connected'] == 0
    ready = A.ready_record(base, expected, os.getpid(), routes, policy)
    if behavior == 'bad-ready':
        ready['schema'] = 'cec-fixed-tcp-forwarder-ready-v1'
    if behavior == 'silent-ready':
        while not stopping:
            time.sleep(.01)
    else:
        print(S.encoded(ready).decode(), end='', flush=True)
    while True:
        if stopping:
            forwarder.request_stop()
            stopping = False
        if not forwarder.step(.01):
            break
    forwarder.close()
    result = forwarder.result()
    result.update(input_sha256=expected, participant=base['participant'], context=base['plan']['context'],
                  namespace=base['namespace'], swap_before=F.checked_resources(base['resources']),
                  swap_after=F.checked_resources(base['resources']), additional_signal_count=0,
                  external_process_closeout='CALLER_REQUIRED')
    if gate:
        result.update(forwarder_source_sha256=G.FORWARDER_SHA256, routing_source_sha256=G.ROUTING_SHA256)
    if gate and behavior == 'mismatched-final-release':
        result['gate']['actual_release_ns'] += 1
        result['gate']['events'][1]['observed_ns'] += 1
    if behavior == 'bad-result':
        result['context']['run_id'] = 'ff' * 16
    print(S.encoded(result).decode(), end='', flush=True)
    if behavior == 'extra-after-result':
        print(S.encoded({'extra': 'PUBLIC'}).decode(), end='', flush=True)
    return 0 if result['status'] == 'STOPPED' else 1


class Adapter(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='cec-delivery-public-')
        self.directory = Path(self.temp.name)
        self.directory.chmod(0o700)
        self.addCleanup(self.temp.cleanup)
        S.OWNED, S.STOP, S.CLEANING, S.AUXILIARY = [], False, False, False
        S.CLEANUP_UNTIL_NS = S.CALL_DEADLINE_NS = S.DRIVER_COMMON = None
        S.REPO, S.DIRECTORY = ROOT, self.directory
        S.MODULES = {'cec-net-exec.py': E, 'cec-net-forwarder.py': F, 'cec-net-routing.py': R}
        source = self.directory / 'source'
        source.mkdir(mode=0o700)
        for name in {*S.PINS, *A.SOURCES, A.NAME}:
            S.new_file(source / name, (ROOT / 'scripts' / name).read_bytes())
        context = {'run_id': '11' * 16, 'manifest_sha256': '22' * 32, 'generated_public_sha256': '33' * 32,
                   'config_sha256': '44' * 32, 'engine_genesis_sha256': '55' * 32, 'mode': 'cec'}
        roster = [{'operator_id': f'v{i:03}', 'engine_node_id': f'{i + 1:040x}',
                   'cec_peer_id': '12D3KooW' + 'A' * 30 + str(i + 1),
                   **{service: f'127.0.0.1:{22000 + i * 5 + j}' for j, service in enumerate(R.SERVICES)}} for i in range(4)]
        plan = R.build_route_plan(context, roster, {'live_pairs_per_forwarder': 4,
            'pending_bytes_per_direction': 1024, 'accept_attempts_per_forwarder': 128,
            'forwarded_bytes_per_forwarder': 512 * 1024})
        now = S.now_ns()
        S.PLAN = {'input': {'source_sha256': dict(S.PINS), 'tool_images': {'python': {
            'path': sys.executable, 'sha256': A.sha(Path(sys.executable).read_bytes())}}},
            'routes': plan, 'clock': S.clock(), 'resources': RESOURCES, 'plan_sha256': '66' * 32,
            'work_deadline_ns': now + 12 * 10**9, 'stop_deadline_ns': now + 20 * 10**9}
        self.adapter_sha = A.sha((ROOT / 'scripts' / A.NAME).read_bytes())
        self.value = {'schema': 'cec-publication-delivery-input-v1', 'sources': {**A.SOURCES, A.NAME: self.adapter_sha},
            'runtime_plan_sha256': S.PLAN['plan_sha256'], 'route_plan_sha256': G.digest(plan), 'context': context,
            'route_indices': [i for i, row in enumerate(plan['routes']) if row['namespace'] == 'v000'
                              and row['direction'] == 'egress' and row['service'] == 'cec_peer'],
            'clock': S.clock(), 'start_ns': now, 'ready_ns': now + 1500_000_000, 'release_ns': now + 2000_000_000,
            'end_ns': now + 10 * 10**9, 'max_connections': 32}
        links = {}
        for name, index in (('lo', 1), ('eth0', 2)):
            links[name] = {'identity': {'ifindex': index, 'name': name, 'kind': 'loopback' if name == 'lo' else 'veth',
                'link_type': 'loopback' if name == 'lo' else 'ether', 'mac': '00:00:00:00:00:00',
                'mtu': 1500, 'peer_ifindex': None if name == 'lo' else 7, 'master': None, 'alias': None},
                'counters': {k: 0 for k in R.COUNTERS}}
        self.before = {role: {'namespace': S.namespaces(), 'clock': S.clock(), 'start_ns': now, 'end_ns': now,
                             'links': copy.deepcopy(links)} for role in A.ROLES}
        self.netfd = os.open('/proc/self/ns/net', os.O_RDONLY | os.O_CLOEXEC)
        self.userfd = os.open('/proc/self/ns/user', os.O_RDONLY | os.O_CLOEXEC)
        self.addCleanup(os.close, self.netfd)
        self.addCleanup(os.close, self.userfd)
        self.addCleanup(self.close_children)
        self.behavior = 'normal'
        self.launched = []

    def close_children(self):
        S.begin_cleanup()
        rows = S.close_all()
        CENSUS.extend(rows)
        self.assertTrue(all(row['reaped'] and row['identity_absent'] and 'cleanup_error' not in row for row in rows), rows)
        self.assertTrue(all(item['pidfd'] is None and all(stream is None or stream.closed for stream in
            (item['stdout'], item['stderr'], item['child'].stdin, item['child'].stdout)) for item in S.OWNED))

    def session(self):
        raw = S.encoded(self.value)
        return A.DeliverySession(S, G, F, R, raw, A.sha(raw), self.adapter_sha, self.before,
                                 {role: self.netfd for role in A.ROLES}, self.userfd)

    def launch(self, label, netfd, userfd, argv, expected_sha, interactive=False):
        self.assertEqual((netfd, userfd, expected_sha, interactive),
                         (self.netfd, self.userfd, S.PLAN['input']['tool_images']['python']['sha256'], True))
        expected_name = 'cec-net-delivery-gate.py' if label == 'delivery-v000' else 'cec-net-forwarder.py'
        self.assertEqual(Path(argv[3]).name, expected_name)
        self.launched.append(label)
        item = S.retain(label, [sys.executable, '-I', '-B', str(Path(__file__).resolve()), '--public-child',
                               argv[5], argv[7], self.behavior if label == 'delivery-v000' else 'normal'], interactive=True)
        if self.behavior == 'launch-error':
            raise self.original
        return item

    def released(self):
        deadline = self.value['release_ns'] + 60_000_000
        while S.now_ns() < deadline:
            time.sleep(.01)

    def test_actual_gate_and_four_normal_children_close_successfully(self):
        with patch.object(S, 'start_exec', side_effect=self.launch):
            with self.session() as session:
                self.assertEqual(self.launched, ['delivery-' + role for role in A.ROLES])
                release = session.await_release()
                self.assertEqual(release['input_sha256'], session.input_sha)
                self.assertGreaterEqual(release['actual_release_ns'], self.value['release_ns'])
                self.assertEqual(release['evidence_sha256'], A.sha(session.release_evidence))
                session.live_children()
                self.assertEqual(session.results, {})
                self.assertFalse(session.stopped)
                self.assertEqual(session.require_post_readiness_failures(self.value['start_ns'])['route_indices'],
                                 self.value['route_indices'])
        self.assertTrue(session.stopped)
        self.assertEqual(len(session.census), 5)
        gate = S.parsed(session.results['v000'])
        self.assertEqual(gate['gate']['blocked_accepts'], 3)
        self.assertEqual(session.require_post_readiness_failures(self.value['start_ns'])['route_indices'], self.value['route_indices'])
        with self.assertRaisesRegex(A.Failure, 'DELIVERY_POST_READINESS_EACH_ROUTE_BLOCK_REQUIRED'):
            session.require_post_readiness_failures(self.value['release_ns'] - 1)
        self.assertEqual(gate['gate']['release_count'], 1)
        self.assertTrue(all(row['reaped'] and row['identity_absent'] for row in session.census))
        self.good = gate
        _, raw, base, routes, policy = session.inputs['v000']
        for mutate in ('schema', 'source', 'route', 'unclosed', 'release', 'paired', 'swap', 'extra', 'count', 'scope', 'bool', 'missing_route'):
            row = copy.deepcopy(gate)
            if mutate == 'schema': row['schema'] = 'cec-fixed-tcp-forwarder-result-v1'
            elif mutate == 'source': row['routing_source_sha256'] = '00' * 32
            elif mutate == 'route': row['routes'][0]['service'] = 'native_p2p'
            elif mutate == 'unclosed': row['gate']['connections'][0]['closed'] = False
            elif mutate == 'release': row['gate']['release_count'] = 2
            elif mutate == 'paired': row['gate']['connections'][0]['paired'] = True
            elif mutate == 'swap': row['swap_after']['events']['max'] = 1
            elif mutate == 'extra': row['unrecognized'] = 1
            elif mutate == 'scope': row['scope'] = 'PUBLIC_UNRECOGNIZED_SCOPE'
            elif mutate == 'bool': row['gate']['release_count'] = True
            elif mutate == 'missing_route': row['gate']['connections'][1]['route_index'] = row['gate']['connections'][0]['route_index']
            else: row['gate']['blocked_accepts'] = 2
            with self.subTest(mutate=mutate), self.assertRaises(A.Failure):
                A.validate_result(S, G, F, row, base, A.sha(raw), routes, policy)

    def reject_live_event(self, behavior):
        self.behavior = behavior
        with patch.object(S, 'start_exec', side_effect=self.launch), self.assertRaises(A.Failure):
            with self.session() as session:
                session.await_release()
        self.assertTrue(all(item['record']['reaped'] for item in S.OWNED))

    def test_live_event_wrong_release_identity(self):
        self.reject_live_event('wrong-release-identity')

    def test_live_event_wrong_release_route(self):
        self.reject_live_event('wrong-release-route')

    def test_live_event_wrong_release_source(self):
        self.reject_live_event('wrong-release-source')

    def test_live_event_late_release(self):
        self.reject_live_event('late-release')

    def test_live_event_wrong_release_time(self):
        self.reject_live_event('wrong-release-time')

    def test_live_event_missing_live_route(self):
        self.reject_live_event('missing-live-route')

    def test_duplicate_live_event_and_final_disagreement_reject(self):
        self.behavior = 'duplicate-release'
        with patch.object(S, 'start_exec', side_effect=self.launch), self.assertRaisesRegex(A.Failure, 'DELIVERY_RESULT_FIELDS'):
            with self.session() as session:
                session.await_release()

    def test_live_event_must_match_terminal_release(self):
        self.behavior = 'mismatched-final-release'
        with patch.object(S, 'start_exec', side_effect=self.launch), self.assertRaisesRegex(A.Failure, 'DELIVERY_RELEASE_RESULT_MISMATCH'):
            with self.session() as session:
                session.await_release()

    def test_extra_frame_after_terminal_result_rejects(self):
        self.behavior = 'extra-after-result'
        with patch.object(S, 'start_exec', side_effect=self.launch), self.assertRaisesRegex(A.Failure, 'DELIVERY_EXTRA_CONTROL_RECORD'):
            with self.session() as session:
                session.await_release()

    def test_missing_live_event_has_fixed_deadline_and_closes(self):
        self.behavior = 'missing-release'
        self.value['end_ns'] = self.value['release_ns'] + 500_000_000
        with patch.object(S, 'start_exec', side_effect=self.launch), self.assertRaises(S.Failure):
            with self.session() as session:
                session.await_release()
        self.assertTrue(all(item['record']['reaped'] for item in S.OWNED))

    def test_mutated_live_event_evidence_refuses(self):
        with patch.object(S, 'start_exec', side_effect=self.launch), self.assertRaisesRegex(A.Failure, 'DELIVERY_RELEASE_CHANGED'):
            with self.session() as session:
                session.await_release()
                path = S.DIRECTORY / 'delivery-v000-release.json'
                path.chmod(0o600)
                path.write_bytes(b'{}\n')

    def test_live_release_once_and_cleanup_preserves_original(self):
        with patch.object(S, 'start_exec', side_effect=self.launch), self.assertRaisesRegex(A.Failure, 'DELIVERY_RELEASE_ONCE'):
            with self.session() as session:
                session.await_release()
                session.await_release()

    def test_exact_route_context_source_and_deadline_negatives(self):
        original = copy.deepcopy(self.value)
        mutations = {
            'wrong_role': lambda v: v.update(route_indices=[19, 22, 25]),
            'wrong_service': lambda v: v.update(route_indices=[6, 9, 12]),
            'ingress': lambda v: v.update(route_indices=[0, 5, 8]),
            'count': lambda v: v.update(route_indices=v['route_indices'][:2]),
            'bool': lambda v: v.update(route_indices=[True, 8, 11]),
            'plan': lambda v: v.update(route_plan_sha256='00' * 32),
            'network': lambda v: v['context'].update(run_id='ff' * 16),
            'mode': lambda v: v['context'].update(mode='bft-control'),
            'source': lambda v: v['sources'].update({'cec-net-delivery-gate.py': '00' * 32}),
            'expired': lambda v: v.update(ready_ns=v['start_ns']),
            'order': lambda v: v.update(release_ns=v['ready_ns']),
            'end': lambda v: v.update(end_ns=S.PLAN['work_deadline_ns'] + 1),
            'runtime': lambda v: v.update(runtime_plan_sha256='00' * 32),
            'clock': lambda v: v['clock'].update(time_namespace=1),
            'extra': lambda v: v.update(extra=True),
        }
        for name, mutation in mutations.items():
            self.value = copy.deepcopy(original)
            mutation(self.value)
            with self.subTest(name=name), self.assertRaises((A.Failure, R.RoutingFailure)):
                self.session()
        self.assertEqual(S.OWNED, [])

    def test_non_n4_and_modified_plan_refuse(self):
        plan = S.PLAN['routes']
        S.PLAN['routes'] = R.build_route_plan(plan['context'], plan['roster'][:3], plan['limits'])
        self.value['route_plan_sha256'] = G.digest(S.PLAN['routes'])
        with self.assertRaisesRegex(A.Failure, 'DELIVERY_N4_ROSTER'):
            self.session()
        S.PLAN['routes'] = plan
        plan['routes'][5]['target'] = '127.0.0.1:9'
        self.value['route_plan_sha256'] = G.digest(plan)
        with self.assertRaisesRegex(R.RoutingFailure, 'ROUTE_CENSUS_OR_CONTEXT_CHANGED'):
            self.session()

    def test_input_hash_duplicates_and_mixed_module_pins_refuse(self):
        raw = S.encoded(self.value)
        with self.assertRaisesRegex(A.Failure, 'DELIVERY_INPUT_PIN'):
            A.declaration(S, G, F, R, raw, '00' * 32, self.adapter_sha)
        duplicate = b'{"schema":1,"schema":2}'
        with self.assertRaisesRegex(S.Failure, 'DUPLICATE_JSON_FIELD'):
            A.declaration(S, G, F, R, duplicate, A.sha(duplicate), self.adapter_sha)
        with patch.object(F, 'ROUTING_SHA256', '00' * 32), self.assertRaisesRegex(A.Failure, 'DELIVERY_TRANSITIVE_PINS'):
            self.session()

    def test_changed_frozen_source_refuses_before_children(self):
        path = self.directory / 'source/cec-net-delivery-gate.py'
        path.chmod(0o600)
        path.write_bytes(path.read_bytes() + b'\n')
        with self.assertRaisesRegex(A.Failure, 'DELIVERY_FROZEN_SOURCE_CHANGED'):
            self.session()
        self.assertEqual(S.OWNED, [])

    def test_failed_launch_after_real_retention_preserves_original_and_closes_all(self):
        self.original = OSError('PUBLIC_LAUNCH_FAILURE')
        self.behavior = 'launch-error'
        previous = S.retain('public-preexisting', [sys.executable, '-I', '-B', '-c', 'import time;time.sleep(10)'])
        with patch.object(S, 'start_exec', side_effect=self.launch):
            with self.assertRaises(OSError) as got:
                with self.session():
                    self.fail('body reached')
        self.assertIs(got.exception, self.original)
        self.assertTrue(previous['record']['reaped'])
        self.assertEqual(len(S.OWNED), 2)
        self.assertTrue(all(item['record']['reaped'] for item in S.OWNED))

    def test_wrong_gate_ready_schema_refuses_and_closes_actual_child(self):
        self.behavior = 'bad-ready'
        with patch.object(S, 'start_exec', side_effect=self.launch), self.assertRaisesRegex(A.Failure, 'DELIVERY_EXACT_READY'):
            with self.session():
                self.fail('body reached')
        self.assertEqual(len(S.OWNED), 1)
        self.assertTrue(S.OWNED[0]['record']['reaped'])

    def test_ready_deadline_closes_silent_actual_child(self):
        self.behavior = 'silent-ready'
        self.value['ready_ns'] = S.now_ns() + 200_000_000
        with patch.object(S, 'start_exec', side_effect=self.launch), self.assertRaisesRegex(S.Failure, 'DEADLINE'):
            with self.session():
                self.fail('body reached')
        self.assertTrue(S.OWNED[0]['record']['reaped'])

    def test_cancellation_preserves_original_and_complete_census(self):
        original = KeyboardInterrupt('PUBLIC_CANCEL')
        with patch.object(S, 'start_exec', side_effect=self.launch):
            with self.assertRaises(KeyboardInterrupt) as got:
                with self.session():
                    raise original
        self.assertIs(got.exception, original)
        self.assertEqual(len(S.OWNED), 5)
        self.assertTrue(all(item['record']['reaped'] for item in S.OWNED))

    def test_changed_ready_evidence_fails_without_replacement(self):
        with patch.object(S, 'start_exec', side_effect=self.launch), self.assertRaisesRegex(A.Failure, 'DELIVERY_READY_CHANGED'):
            with self.session():
                path = self.directory / 'delivery-v000-ready.json'
                path.chmod(0o600)
                path.write_text('{}\n')
        self.assertTrue(all(item['record']['reaped'] for item in S.OWNED))

    def test_changed_input_evidence_fails_without_replacement(self):
        with patch.object(S, 'start_exec', side_effect=self.launch), self.assertRaisesRegex(A.Failure, 'DELIVERY_CHILD_INPUT_CHANGED'):
            with self.session():
                path = self.directory / 'delivery-v000-input.json'
                path.chmod(0o600)
                path.write_text('{}\n')

    def test_wrong_result_context_closes_all_actual_children(self):
        self.behavior = 'bad-result'
        with patch.object(S, 'start_exec', side_effect=self.launch), self.assertRaisesRegex(A.Failure, 'DELIVERY_RESULT_CONTEXT'):
            with self.session():
                self.released()
        self.assertTrue(all(item['record']['reaped'] for item in S.OWNED))

    def test_real_signal_cancellation_closes_complete_census(self):
        previous = signal.getsignal(signal.SIGTERM)
        signal.signal(signal.SIGTERM, S.stopped_signal)
        self.addCleanup(signal.signal, signal.SIGTERM, previous)
        with patch.object(S, 'start_exec', side_effect=self.launch), self.assertRaisesRegex(S.Failure, 'OPERATOR_STOPPED'):
            with self.session():
                os.kill(os.getpid(), signal.SIGTERM)
        self.assertTrue(S.STOP)
        self.assertTrue(all(item['record']['reaped'] for item in S.OWNED))

    def test_changed_result_evidence_fails_after_actual_reap(self):
        original = S.new_file
        def changed(path, raw, *args, **kwargs):
            original(path, raw, *args, **kwargs)
            if path.name == 'delivery-v000-result.json':
                path.chmod(0o600)
                path.write_text('{}\n')
        with patch.object(S, 'start_exec', side_effect=self.launch), patch.object(S, 'new_file', side_effect=changed):
            with self.assertRaisesRegex(A.Failure, 'DELIVERY_RESULT_CHANGED'):
                with self.session():
                    self.released()
        self.assertTrue(all(item['record']['reaped'] for item in S.OWNED))

    def test_changed_runtime_pin_and_declaration_refuse(self):
        session = self.session()
        session.value['route_indices'] = [0, 5, 8]
        with self.assertRaisesRegex(A.Failure, 'DELIVERY_DECLARATION_CHANGED'):
            session.check_unchanged()
        session.value = S.parsed(session.raw)
        S.PLAN['input']['source_sha256']['cec-net-forwarder.py'] = '00' * 32
        with self.assertRaisesRegex(A.Failure, 'DELIVERY_RUNTIME_CHANGED'):
            session.check_unchanged()
        with self.assertRaisesRegex(A.Failure, 'DELIVERY_RUNTIME_SOURCE_CLOSURE'):
            self.session()

    def test_cleanup_secondary_does_not_replace_original(self):
        original = KeyboardInterrupt('PUBLIC_PRIMARY')
        secondary = OSError('PUBLIC_CLEANUP_SAVE')
        close = S.close_all
        def closes_then_fails():
            close()
            raise secondary
        with patch.object(S, 'start_exec', side_effect=self.launch), patch.object(S, 'close_all', side_effect=closes_then_fails):
            with self.assertRaises(KeyboardInterrupt) as got:
                with self.session():
                    raise original
        self.assertIs(got.exception, original)
        self.assertEqual(original.cec_secondary_errors, (secondary,))
        self.assertTrue(all(item['record']['reaped'] for item in S.OWNED))

    def test_early_stop_is_failure_and_cleanup(self):
        with patch.object(S, 'start_exec', side_effect=self.launch), self.assertRaisesRegex(A.Failure, 'DELIVERY_STOP_BEFORE_RELEASE'):
            with self.session():
                pass

    def test_no_retained_handle_substitution(self):
        with patch.object(S, 'start_exec', side_effect=self.launch), self.assertRaisesRegex(A.Failure, 'DELIVERY_LOST_RETAINED_HANDLE'):
            with self.session() as session:
                self.released()
                # Keep real handle in S for complete cleanup; reject session substitution.
                session.items['v001'] = dict(session.items['v001'])


if __name__ == '__main__':
    if len(sys.argv) == 5 and sys.argv[1] == '--public-child':
        raise SystemExit(public_child(*sys.argv[2:]))
    unittest.main(verbosity=2)
