"""Synthetic lifecycle oracles and bounded plain-TCP proxy tests; no CEC node."""
import importlib.util
from pathlib import Path
import selectors
import socket
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("native_proxy_under_test", HERE / "native_sync_proxy.py")
proxy = importlib.util.module_from_spec(spec)
spec.loader.exec_module(proxy)
spec = importlib.util.spec_from_file_location("native_sync_under_test", HERE / "native_sync.py")
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)


class OracleTests(unittest.TestCase):
    def test_fixed_cec_api_and_native_rpc_paths(self):
        self.assertEqual(runner.request_url('127.0.0.1:1234', False), 'http://127.0.0.1:1234/v0')
        self.assertEqual(runner.request_url('127.0.0.1:1234', True), 'http://127.0.0.1:1234/')
        for address in ['localhost:1234', '127.0.0.1:1234/v0', '0.0.0.0:1234']:
            with self.assertRaises(runner.SyncFailure):
                runner.request_url(address, False)

    def control(self):
        request = dict(schema='cec-native-sync-control-v0', run_id='11'*16, cec_config_hash='22'*32,
                       genesis_sha256='33'*32, node_id='44'*20, request_id='55'*16)
        return request, dict(**request, session_nonce='66'*32, control_epoch='1', native_height='4',
            block_id_hash='77'*32, app_hash='88'*32, block_sync=False, transition_pending=False, outcome='STATUS', code='OK')

    def test_status_binding_and_nonzero_epoch(self):
        request, reply = self.control()
        self.assertEqual(runner.validate_control(reply, request), reply)
        for key, value in [('request_id', '99'*16), ('control_epoch', '0'), ('control_epoch', '01'),
                           ('control_epoch', str(2**64)), ('native_height', '-1'), ('block_sync', 0),
                           ('session_nonce', 'private-output-is-not-hex'), ('code', 'LIFECYCLE_TICKET_QUEUED')]:
            with self.subTest(key=key, value=value), self.assertRaises(runner.SyncFailure):
                runner.validate_control(dict(reply, **{key: value}), request)
        with self.assertRaises(runner.SyncFailure):
            runner.validate_control(dict(reply, extra=True), request)

    def test_busy_response_has_no_verified_head_or_status_barrier(self):
        request, reply = self.control()
        busy = dict(reply, outcome='BUSY', code='VERIFIER_OCCUPIED', control_epoch='0',
                    native_height='0', block_id_hash='', app_hash='')
        self.assertEqual(runner.validate_control(busy, request), busy)
        self.assertEqual(runner.validate_control(dict(busy, control_epoch='7'), request)['outcome'], 'BUSY')
        for key, value in [('native_height', '4'), ('app_hash', '88' * 32),
                           ('block_id_hash', '77' * 32), ('block_sync', True),
                           ('transition_pending', True), ('code', 'STOPPING')]:
            with self.subTest(key=key), self.assertRaises(runner.SyncFailure):
                runner.validate_control(dict(busy, **{key: value}), request)

    def test_native_blocksync_requires_commit_before_first_nonzero_switch(self):
        accepted = {'_msg': 'CEC_NATIVE_SYNC_ACCEPTED'}
        commit = {'_msg': 'committed state', 'module': 'state', 'level': 'info', 'height': 5}
        switch = {'_msg': 'Time to switch to consensus reactor!', 'module': 'blocksync', 'level': 'info', 'height': 6}
        result = runner.native_catchup_events([accepted, commit, switch], 4)
        self.assertEqual([v['log_index'] for v in result['ordered_events']], [1, 2])
        for events in [[accepted, switch, commit], [accepted, dict(switch, height=5), commit],
                       [accepted, dict(commit, module='untrusted'), switch],
                       [accepted, dict(commit, height=6), switch],
                       [accepted, commit, dict(switch, height=5), switch],
                       [commit, accepted, switch], [accepted, commit, accepted, switch]]:
            with self.subTest(events=events), self.assertRaises(runner.SyncFailure):
                runner.native_catchup_events(events, 4)

    def test_trace_join_requires_exact_hint_and_native_claim(self):
        request = dict(event='ANCHOR_SYNC_REQUESTING', run_id='11'*16, request_id='22'*16,
                       expected_height='4', expected_control_epoch='7', commit_hint_sha256='33'*32)
        accepted = dict(run_id='11'*16, request_id='22'*16, native_height='4')
        self.assertIsNone(runner.join_trace([request], [], '11'*16, 4, ['33'*32]))
        self.assertIsNotNone(runner.join_trace([request], [accepted], '11'*16, 4, ['33'*32]))
        for wrong in [dict(request, commit_hint_sha256='44'*32), dict(request, expected_height='5'),
                      dict(request, expected_control_epoch='0'), dict(request, extra='body')]:
            with self.assertRaises(runner.SyncFailure):
                runner.join_trace([wrong], [accepted], '11'*16, 4, ['33'*32])
        with self.assertRaises(runner.SyncFailure):
            runner.join_trace([request], [accepted, accepted], '11'*16, 4, ['33'*32])

    def test_log_read_allocates_at_most_one_bounded_line(self):
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory(prefix='cec-public-synthetic-log-') as temp:
            root = Path(temp)
            (root / 'log').write_bytes(b'x' * (1024 * 1024 + 1) + b'\n')
            experiment = object.__new__(runner.Experiment)
            experiment.run = SimpleNamespace(path=root)
            with self.assertRaisesRegex(runner.SyncFailure, 'LOG_LINE_BOUND'):
                experiment.events({'log': 'log'})
            (root / 'log').write_bytes(b'{"event":"complete"}\n{"event":"partial"')
            self.assertEqual(experiment.events({'log': 'log'}), [{'event': 'complete'}])

    def test_whole_budget_and_service_limits_cannot_be_extended(self):
        now = [0.0]
        budget = runner.Budget(lambda: now[0])
        budget.enter(80)
        now[0] = 80
        with self.assertRaises(runner.SyncFailure):
            budget.remaining()
        now[0] = 530
        with self.assertRaises(runner.SyncFailure):
            budget.enter(30)
        properties = dict(Id='cec-native-sync-test.service', MainPID='123', ActiveState='active',
            ControlGroup='/user.slice/cec-native-sync-test.service', RuntimeMaxUSec='9min',
            TimeoutStopUSec='1min', KillMode='mixed', SendSIGKILL='yes')
        kernel = dict(cpu_max='1200000 100000', memory_max=str(32*1024**3), pids_max='256')
        runner.validate_service(properties, kernel, 123, properties['Id'], properties['ControlGroup'], list(range(12)))
        for key, value in [('TimeoutStopUSec', '40s'), ('RuntimeMaxUSec', 'infinity'), ('KillMode', 'process')]:
            with self.assertRaises(runner.SyncFailure):
                runner.validate_service(dict(properties, **{key: value}), kernel, 123, properties['Id'], properties['ControlGroup'], list(range(12)))


class ControlBusyTests(unittest.TestCase):
    def experiment(self, responses, *, phase_seconds=35):
        now = [0.0]
        experiment = object.__new__(runner.Experiment)
        experiment.budget = runner.Budget(lambda: now[0])
        experiment.budget.enter(phase_seconds)
        experiment.healthy_processes = Mock()
        experiment.control_observations = []
        request, status = OracleTests().control()
        busy = dict(status, outcome='BUSY', code='VERIFIER_OCCUPIED', control_epoch='0',
                    native_height='0', block_id_hash='', app_hash='')
        refused = dict(status, outcome='REFUSED', code='IDENTITY_OR_SESSION')
        values = {'BUSY': busy, 'STATUS': status, 'REFUSED': refused,
                  'BAD': dict(busy, native_height='4')}
        calls = []

        def exchange(nonce, until):
            self.assertEqual(nonce, '66' * 32)
            calls.append(until)
            key = responses[min(len(calls) - 1, len(responses) - 1)]
            return runner.validate_control(values[key], request)

        experiment.control_exchange = exchange
        return experiment, now, calls

    def poll(self, experiment, now):
        with patch.object(runner.time, 'monotonic', side_effect=lambda: now[0]), \
             patch.object(runner.time, 'sleep', side_effect=lambda seconds: now.__setitem__(0, now[0] + seconds)):
            return experiment.control('66' * 32)

    def test_busy_retries_keep_original_io_deadline_and_require_real_status(self):
        experiment, now, calls = self.experiment(['BUSY', 'BUSY', 'STATUS'])
        result = self.poll(experiment, now)
        self.assertEqual((result['outcome'], result['control_epoch']), ('STATUS', '1'))
        self.assertEqual(calls, [2, 2, 2])
        self.assertEqual([row['reply']['outcome'] for row in experiment.control_observations],
                         ['BUSY', 'BUSY', 'STATUS'])

    def test_persistent_busy_preserves_both_io_and_phase_deadlines(self):
        for phase in [35, 1]:
            with self.subTest(phase=phase):
                experiment, now, calls = self.experiment(['BUSY'], phase_seconds=phase)
                with self.assertRaisesRegex(runner.SyncFailure,
                        'CONTROL_IO_DEADLINE' if phase == 35 else 'NATIVE_SYNC_PHASE_DEADLINE'):
                    self.poll(experiment, now)
                self.assertEqual(now[0], min(2, phase))
                self.assertEqual(set(calls), {min(2, phase)})
                self.assertLessEqual(len(calls), 101)

    def test_malformed_busy_is_fatal_and_refusal_is_returned_without_retry(self):
        experiment, now, calls = self.experiment(['BAD', 'STATUS'])
        with self.assertRaisesRegex(runner.SyncFailure, 'CONTROL_BUSY_HAS_NO_NATIVE_STATE'):
            self.poll(experiment, now)
        self.assertEqual(calls, [2])
        experiment, now, calls = self.experiment(['REFUSED', 'STATUS'])
        self.assertEqual(self.poll(experiment, now)['outcome'], 'REFUSED')
        self.assertEqual(calls, [2])


class ReadinessTests(unittest.TestCase):
    """Exercise the actual partition poller against the observed commit race."""
    def experiment(self, *, persistent=False, halt=False):
        now = [0.0]
        experiment = object.__new__(runner.Experiment)
        experiment.budget = runner.Budget(lambda: now[0])
        experiment.budget.enter(35)
        experiment.operators = [{'operator_id': f'v{i:03}'} for i in range(4)]
        experiment.target, experiment.healthy = experiment.operators[3], experiment.operators[:3]
        experiment.run = SimpleNamespace(manifest={'config_hash_hex': '11' * 32, 'profile_id_hex': '22' * 32})
        experiment.observations = []
        experiment.healthy_processes = Mock()
        rounds = [0]

        def reply(operator, payload):
            self.assertEqual(payload, {'operation': 'get_health'})
            if operator == experiment.target:
                rounds[0] += 1
            index = rounds[0]
            target = operator == experiment.target
            height = 1 if target or index == 1 else 2 if index == 2 else 3
            ready = not (operator == experiment.healthy[0] and index >= 2 and (persistent or index <= 4))
            return {'config_hash_hex': '11' * 32, 'profile_id_hex': '22' * 32,
                    'signing_halted': halt and index >= 2, 'height': height, 'ready': ready,
                    'state_hash_hex': '33' * 32}

        experiment.api = reply
        return experiment, now, rounds

    def test_commit_alignment_transient_waits_for_ready_baseline(self):
        experiment, now, rounds = self.experiment()
        with patch.object(runner.time, 'sleep', side_effect=lambda seconds: now.__setitem__(0, now[0] + seconds)):
            target = experiment.wait_partition_baseline()
        self.assertEqual((target['height'], target['ready'], rounds[0]), (1, True, 5))
        self.assertEqual(sum(not row['health']['ready'] for row in experiment.observations), 3)
        self.assertTrue(all(row['health']['ready'] for row in experiment.observations[-4:]))
        self.assertLess(now[0], 35)

    def test_persistent_unready_never_extends_original_35_second_budget(self):
        experiment, now, _ = self.experiment(persistent=True)
        with patch.object(runner.time, 'sleep', side_effect=lambda seconds: now.__setitem__(0, now[0] + seconds)):
            with self.assertRaisesRegex(runner.SyncFailure, 'NATIVE_SYNC_PHASE_DEADLINE'):
                experiment.wait_partition_baseline()
        self.assertEqual(now[0], 35)
        self.assertTrue(any(not row['health']['ready'] for row in experiment.observations))

    def test_signing_halt_is_still_immediate_failure(self):
        experiment, now, rounds = self.experiment(halt=True)
        with patch.object(runner.time, 'sleep', side_effect=lambda seconds: now.__setitem__(0, now[0] + seconds)):
            with self.assertRaisesRegex(runner.SyncFailure, 'HEALTH_CONTEXT_OR_HALT'):
                experiment.wait_partition_baseline()
        self.assertEqual(rounds[0], 2)

    def test_unready_envelope_is_retained_before_strict_admission_failure(self):
        experiment, _, _ = self.experiment()
        # Enter the ordinary observed h2 transition, then ask the strict path.
        experiment.health(experiment.target)
        experiment.health(experiment.target)
        with self.assertRaisesRegex(runner.SyncFailure, 'UNEXPECTED_NODE_NOT_READY'):
            experiment.health(experiment.healthy[0])
        self.assertEqual(experiment.observations[-1]['operator'], 'v000')
        self.assertFalse(experiment.observations[-1]['health']['ready'])


class ProxyTests(unittest.TestCase):
    def test_loopback_canonical_endpoint_only(self):
        self.assertEqual(proxy.endpoint("127.0.0.1:1234"), ("127.0.0.1", 1234))
        for value in [None, 12, "localhost:1234", "0.0.0.0:1234", "127.0.0.1:0",
                      "127.0.0.1:0123", "127.0.0.1:65536", "127.0.0.1:１２"]:
            with self.subTest(value=value), self.assertRaises(proxy.ProxyFailure):
                proxy.endpoint(value)

    def test_exact_global_byte_limit_is_checked_before_send(self):
        network = object.__new__(proxy.ProxyNetwork)
        network.max_bytes, network.transferred, network.buffer_bytes = 2, 0, 64
        network.pairs = {1: (("v000", "v001"), ())}
        network.edges = {("v000", "v001"): {"bytes": 0}}
        sent = []
        stream = Mock()
        stream.send.side_effect = lambda raw: sent.append(bytes(raw)) or len(raw)
        end = proxy.End(stream, 1)
        end.peer = proxy.End(Mock(), 1)
        end.peer.peer = end
        end.pending.extend(b"abc")
        network._events = lambda _end: None
        network._transfer(end, selectors.EVENT_WRITE)
        self.assertEqual((network.transferred, sent, bytes(end.pending)), (2, [b"ab"], b"c"))
        with self.assertRaisesRegex(proxy.ProxyFailure, "PROXY_BYTE_BOUND"):
            network._transfer(end, selectors.EVENT_WRITE)
        self.assertEqual((network.transferred, sent), (2, [b"ab"]))

    def test_ordinary_bytes_half_close_and_isolation_restore(self):
        destination = socket.socket()
        destination.bind(("127.0.0.1", 0))
        destination.listen(4)
        destination.settimeout(2)
        self.addCleanup(destination.close)
        reservation = socket.socket()
        reservation.bind(("127.0.0.1", 0))
        listen = reservation.getsockname()
        reservation.close()
        target = destination.getsockname()
        routes = [{"source_operator": "v000", "target_operator": "v003",
                   "listen_address": f"{listen[0]}:{listen[1]}", "target_address": f"{target[0]}:{target[1]}"}]
        network = proxy.ProxyNetwork(routes, buffer_bytes=32)
        self.addCleanup(network.close)
        payload = b"public synthetic TCP bytes" * 32

        def exchange():
            errors = []
            def server():
                try:
                    connection, _ = destination.accept()
                    with connection:
                        connection.settimeout(2)
                        received = bytearray()
                        while True:
                            part = connection.recv(63)
                            if not part:
                                break
                            received.extend(part)
                        self.assertEqual(bytes(received), payload)
                        connection.sendall(received)
                except BaseException as error:
                    errors.append(error)
            worker = threading.Thread(target=server)
            worker.start()
            try:
                with socket.create_connection(listen, timeout=2) as connection:
                    connection.sendall(payload)
                    connection.shutdown(socket.SHUT_WR)
                    received = bytearray()
                    while True:
                        part = connection.recv(127)
                        if not part:
                            break
                        received.extend(part)
                    self.assertEqual(bytes(received), payload)
            finally:
                worker.join(3)
            self.assertFalse(worker.is_alive())
            if errors:
                raise errors[0]
            network.check()

        exchange()
        self.assertEqual(network.set_isolated("v003", True)["edges"], 1)
        with socket.create_connection(listen, timeout=2) as connection:
            self.assertEqual(connection.recv(1), b"")
        network.set_isolated("v003", False)
        exchange()
        result = network.snapshot()
        self.assertEqual(result["forwarded_bytes"], len(payload) * 4)
        self.assertEqual(result["edges"][0]["disabled_rejections"], 1)
        self.assertFalse(result["payload_recorded"])
        network.close()
        self.assertFalse(network.thread.is_alive())
        self.assertTrue(all(value.fileno() == -1 for value in network.listeners.values()))


if __name__ == "__main__":
    unittest.main()
