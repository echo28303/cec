"""Finite synthetic negative-runner regressions; no native engine or signer."""
import checkpoint_fixture as CF
from contextlib import contextmanager
import base64
import hashlib
import importlib.util
from pathlib import Path
import signal
import json
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('native_sync_negative_under_test', HERE / 'native_sync_negative.py')
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)


class RamOnlyTests(unittest.TestCase):
    def service(self):
        return {'properties': {'ControlGroup': '/user.slice/cec-native-sync-ram-test.service'}}

    def test_declared_and_effective_zero_swap_checked_before_action(self):
        service = self.service()
        zero = {'max_bytes': 0, 'current_bytes': 0, 'peak_bytes': 0,
                'events': {'high': 0, 'max': 0, 'fail': 0}}
        guard = SimpleNamespace(zero_swap_snapshot=Mock(return_value=zero))

        def read(path):
            return ('MemAvailable: 67108864 kB\n' if str(path) == '/proc/meminfo'
                    else '0::' + service['properties']['ControlGroup'] + '\n')

        with patch.object(runner.base, 'service_limits', return_value=service), \
             patch.object(runner.base, 'load', return_value=guard) as load, \
             patch.object(runner.base.subprocess, 'run', return_value=SimpleNamespace(returncode=0, stdout='MemorySwapMax=0\n')), \
             patch.object(runner.Path, 'read_text', autospec=True, side_effect=read), \
             patch.object(runner.os, 'sysconf', side_effect=lambda key: 33554432 if key == 'SC_PHYS_PAGES' else 4096):
            actual, selected = runner.ram_only_service('cec-native-sync-ram-test.service')
        self.assertIs(selected, guard)
        self.assertEqual(actual['properties']['MemorySwapMax'], '0')
        self.assertEqual(actual['ram_only']['before'], zero)
        self.assertIsNone(actual['ram_only']['after_cleanup'])
        self.assertEqual(actual['ram_only']['after_cleanup_status'], 'NOT_RUN')
        self.assertEqual(actual['ram_only']['headroom']['required_host_headroom_bytes'], 16 * 1024**3)
        guard.zero_swap_snapshot.assert_called_once_with(service['properties']['ControlGroup'])
        self.assertEqual(load.call_args.args[2], runner.RAM_GUARD)

    def test_missing_swap_property_refuses_main_before_experiment_or_cold_reader(self):
        service = self.service()
        argv = ['native_sync_negative.py', '--scenario', 'blocks-withheld', '--run', '/not-created',
                '--controller', '/not-created-controller', '--input', '/not-read',
                '--wallet-helper', '/not-launched', '--native-auditor', '/not-launched-auditor',
                '--service-unit', 'cec-native-sync-ram-test.service']
        for value in ['MemorySwapMax=infinity\n', 'MemorySwapMax=1\n', '']:
            with self.subTest(value=value), patch.object(runner.sys, 'argv', argv), \
                 patch.object(runner.base, 'service_limits', return_value=service), \
                 patch.object(runner.base, 'load', return_value=SimpleNamespace()) as load, \
                 patch.object(runner.base.subprocess, 'run', return_value=SimpleNamespace(returncode=0, stdout=value)), \
                 patch.object(runner, 'Experiment') as experiment, \
                 self.assertRaisesRegex(runner.Failure, 'CEC_SERVICE_MEMORY_SWAP_MAX_REQUIRED'):
                runner.main()
            experiment.assert_not_called()
            self.assertEqual(load.call_count, 1)  # Only the RAM guard source, no cold reader/run/action.

    def test_live_available_headroom_required_as_well_as_physical_ram(self):
        valid = 'MemAvailable: 50331648 kB\n'  # Exactly32GiB budget plus16GiB headroom.
        result = runner.validate_ram_headroom(valid, 128 * 1024**3)
        self.assertEqual(result['available_bytes_before'], 48 * 1024**3)
        for text, physical in [('MemAvailable: 50331647 kB\n', 128 * 1024**3),
                               (valid, 48 * 1024**3 - 1), ('', 128 * 1024**3),
                               (valid + valid, 128 * 1024**3)]:
            with self.subTest(text=text), self.assertRaises(runner.Failure):
                runner.validate_ram_headroom(text, physical)

    def test_reviewed_kernel_guard_rejects_actual_nonzero_synthetic_counters(self):
        guard = runner.base.load('synthetic_negative_ram_guard', runner.ROOT / 'scripts/cec-ram-only.py', runner.RAM_GUARD)
        with tempfile.TemporaryDirectory(prefix='cec-public-zero-swap-') as name:
            parent = Path(name)
            group = parent / 'case'
            group.mkdir()
            baseline = {'memory.swap.max': '0', 'memory.swap.current': '0', 'memory.swap.peak': '0',
                        'memory.swap.events': 'high 0\nmax 0\nfail 0\n'}
            for filename, value in baseline.items():
                (group / filename).write_text(value)
            self.assertEqual(guard.zero_swap_snapshot('/case', cgroups=parent)['peak_bytes'], 0)
            for filename, value in [('memory.swap.max', 'max'), ('memory.swap.current', '1'),
                                     ('memory.swap.peak', '1')]:
                (group / filename).write_text(value)
                with self.subTest(filename=filename), self.assertRaises(ValueError):
                    guard.zero_swap_snapshot('/case', cgroups=parent)
                (group / filename).write_text(baseline[filename])

    def test_changed_service_cgroup_cannot_report_old_groups_zero_swap(self):
        service = self.service()
        guard = SimpleNamespace(zero_swap_snapshot=Mock())
        with patch.object(runner.Path, 'read_text', return_value='0::/different.service\n'), \
             self.assertRaisesRegex(runner.Failure, 'CEC_RAM_SERVICE_CGROUP_CHANGED'):
            runner.service_swap_snapshot(service, guard)
        guard.zero_swap_snapshot.assert_not_called()

    def test_after_cleanup_observation_retained_for_existing_failure(self):
        service = self.service()
        service['ram_only'] = {'before': {'max_bytes': 0}, 'after_cleanup': None}
        result, errors = {'status': 'FAIL', 'error': 'ORIGINAL_EXPERIMENT_FAILURE'}, ['OWNED_STOP_FAILED']
        zero = {'max_bytes': 0, 'current_bytes': 0, 'peak_bytes': 0}
        with patch.object(runner, 'service_swap_snapshot', return_value=zero) as observed:
            runner.record_swap_after_cleanup(result, service, object(), errors)
        observed.assert_called_once()
        self.assertEqual(result['status'], 'FAIL')
        self.assertEqual(result['error'], 'ORIGINAL_EXPERIMENT_FAILURE')
        self.assertEqual(service['ram_only']['after_cleanup'], zero)
        self.assertEqual(service['ram_only']['after_cleanup_status'], 'PASS')
        self.assertEqual(errors, ['OWNED_STOP_FAILED'])

    def test_failed_after_cleanup_swap_read_is_fail_closed_without_raw_diagnostics(self):
        for status in ['PASS', 'FAIL']:
            service = self.service()
            service['ram_only'] = {'before': {'max_bytes': 0}, 'after_cleanup': None}
            result, errors = {'status': status}, []
            with patch.object(runner, 'service_swap_snapshot', side_effect=ValueError('untrusted diagnostic')):
                runner.record_swap_after_cleanup(result, service, object(), errors)
            self.assertEqual(result['status'], 'FAIL')
            self.assertEqual(service['ram_only']['before'], {'max_bytes': 0})
            self.assertIsNone(service['ram_only']['after_cleanup'])
            self.assertEqual(service['ram_only']['after_cleanup_error_type'], 'ValueError')
            self.assertEqual(service['ram_only']['after_cleanup_status'], 'FAIL')
            self.assertEqual(errors, ['CEC_ZERO_SWAP_AFTER_CLEANUP_FAILED'])
            self.assertNotIn('untrusted diagnostic', str(service))


class ReadObservationTests(unittest.TestCase):
    BUSY = {'ok': False, 'data': None, 'code': 'BUSY'}
    ABSENT = {'ok': False, 'data': None, 'code': 'NOT_FOUND'}

    def fixture(self, responses):
        now = [100.0]
        e = object.__new__(runner.Experiment)
        e.target, e.probe = {'operator_id': 'v003', 'api_address': '127.0.0.1:12345'}, {'tx_id_hex': '11' * 32}
        e.budget = runner.base.Budget(lambda: now[0])
        e.budget.enter(70)
        e.trigger_started = 100.0
        e.calls, e.call_bytes, e.read_observation_attempts = 0, 0, []
        e.observations, e.history_bytes, e.http_responses = [], 0, []
        e.directory = Path('/cec-public-synthetic-read')
        writes, requests = {}, []
        e.cold = SimpleNamespace(encoded=lambda value: json.dumps(value).encode(),
            write_new=lambda path, raw: writes.__setitem__(path.name, raw))
        sequence = iter(responses) if not callable(responses) else None

        def open_response(request, timeout):
            self.assertEqual(request.full_url, 'http://127.0.0.1:12345/v0')
            self.assertEqual(request.get_method(), 'POST')
            requests.append((json.loads(request.data), timeout))
            value = responses() if callable(responses) else next(sequence)
            response = Mock()
            response.__enter__ = Mock(return_value=response)
            response.__exit__ = Mock(return_value=False)
            operation = json.loads(request.data)
            if CF.cp.is_checkpoint(operation):
                response.headers = [('Content-Type', CF.cp.MEDIA_TYPE)]
                response.read.return_value = (value if type(value) is bytes else
                    CF.frame(operation, [value]) if isinstance(value, CF.cp.Checkpoint) else
                    CF.frame(operation, code=value['code']))
            else:
                response.read.return_value = json.dumps(value).encode()
            e.http_responses.append(response)
            return response

        e.run = SimpleNamespace(manifest={'mode': 'cec', 'config_hash_hex': '22' * 32, 'profile_id_hex': '33' * 32},
            lab=SimpleNamespace(checkpoints=CF.cp,OPENER=SimpleNamespace(open=Mock(side_effect=open_response))))
        return e, now, writes, requests

    @staticmethod
    def unknown():
        return {'ok': True, 'code': None, 'data': dict(tx_id_hex='11' * 32, status='UNKNOWN',
            receipt_b64=None, checkpoint_height=None, last_error=None)}

    @staticmethod
    def health_response(**changed):
        data = dict(config_hash_hex='22' * 32, profile_id_hex='33' * 32,
                    signing_halted=False, height=6, ready=True)
        return {'ok': True, 'code': None, 'data': dict(data, **changed)}

    @staticmethod
    def artifact_response(kind, raw=None, **changed):
        raw = b'public synthetic ' + kind.encode() if raw is None else raw
        data = dict(tx_id_hex='44' * 32, kind=kind, artifact_b64=base64.b64encode(raw).decode())
        return {'ok': True, 'code': None, 'data': dict(data, **changed)}

    @staticmethod
    def checkpoint_response(height=2):
        # These bytes test only bounded HTTP collection, not signed replay.
        return CF.checkpoint(height,b'{"public":"synthetic block"}',b'{"public":"synthetic commit"}',
                             CF.replay('5','6',4,'7'))

    @contextmanager
    def clock(self, now):
        with patch.object(runner.time, 'monotonic', side_effect=lambda: now[0]), \
             patch.object(runner.time, 'sleep', side_effect=lambda seconds: now.__setitem__(0, now[0] + seconds)):
            yield

    def test_actual_no_admission_waits_busy_then_requires_status_and_every_artifact(self):
        e, now, writes, requests = self.fixture([self.BUSY, self.unknown(), self.BUSY,
                                                self.ABSENT, self.ABSENT, self.ABSENT, self.ABSENT])
        with self.clock(now):
            result = e.no_admission()
        self.assertEqual(result['status'], 'UNKNOWN')
        self.assertEqual(len(requests), 7)
        self.assertEqual([request['kind'] for request, _ in requests if request['operation'] == 'get_artifact'],
                         ['payment', *runner.ARTIFACTS])
        self.assertTrue(all(request['operation'] in ('get_payment_status', 'get_artifact') for request, _ in requests))
        self.assertEqual(len(writes), 7)
        self.assertEqual(sum(row['busy'] for row in e.read_observation_attempts), 2)
        for row in e.read_observation_attempts:
            self.assertEqual(row['response_sha256'], hashlib.sha256(writes[f"http-{row['http_call']:04}.raw"]).hexdigest())
        self.assertEqual(e.trigger_started, 100.0)
        self.assertEqual(e.budget.phase_until, 170.0)
        self.assertEqual(e.budget.work_until, 635.0)

    def test_persistent_busy_exhausts_one_absolute_read_deadline(self):
        e, now, writes, requests = self.fixture(lambda: self.BUSY)
        with self.clock(now), self.assertRaisesRegex(runner.Failure, 'READ_ONLY_OBSERVATION_DEADLINE'):
            e.no_admission()
        self.assertLessEqual(now[0], 102.001)
        self.assertGreater(now[0], 101.99)
        self.assertTrue(all(row['busy'] for row in e.read_observation_attempts))
        self.assertEqual(len(requests), len(writes))
        self.assertTrue(all(request['operation'] == 'get_payment_status' for request, _ in requests))
        self.assertEqual(e.trigger_started, 100.0)
        self.assertEqual(e.budget.phase_until, 170.0)

    def test_other_error_malformed_busy_and_admitted_status_fail_immediately(self):
        pending = self.unknown()
        pending['data']['status'] = 'PENDING_UNKNOWN'
        for response in [dict(self.BUSY, ok=0), dict(self.BUSY, extra=None),
                         dict(self.BUSY, data={}), dict(self.BUSY, ok=True),
                         dict(self.BUSY, code='NOT_READY'), pending]:
            with self.subTest(response=response):
                e, now, writes, requests = self.fixture([response])
                with self.clock(now), self.assertRaises(runner.Failure):
                    e.no_admission()
                self.assertEqual(len(requests), 1)
                self.assertEqual(len(writes), 1)
                self.assertEqual(now[0], 100.0)

    def test_existing_artifact_fails_after_busy_without_skipping_other_oracles(self):
        e, now, _writes, requests = self.fixture([self.unknown(), self.BUSY,
            {'ok': True, 'code': None, 'data': {'artifact_b64': 'cHVibGlj'}}])
        with self.clock(now), self.assertRaisesRegex(runner.Failure, 'EXPECTED_API_REFUSAL'):
            e.no_admission()
        self.assertEqual(len(requests), 3)
        self.assertEqual(requests[-1][0]['kind'], 'payment')

    def test_submit_and_dry_run_cannot_enter_read_retry_path(self):
        for operation in ('submit_payment', 'dry_run', 'get_network', 'get_metrics', 'stream_checkpoints'):
            e, now, writes, requests = self.fixture([])
            with self.clock(now), self.assertRaisesRegex(runner.Failure, 'READ_ONLY_NEGATIVE_OBSERVATION_REQUIRED'):
                e.observation_api(e.target, {'operation': operation})
            self.assertFalse(requests)
            self.assertFalse(writes)
            self.assertEqual(e.calls, 0)

    def test_original_short_phase_and_http_count_still_bound_read_retries(self):
        e, now, _writes, _requests = self.fixture(lambda: self.BUSY)
        e.budget.phase_until = 100.1
        with self.clock(now), self.assertRaisesRegex(runner.Failure, 'NATIVE_SYNC_PHASE_DEADLINE|READ_ONLY_OBSERVATION_DEADLINE'):
            e.no_admission()
        self.assertEqual(e.budget.phase_until, 100.1)
        self.assertLessEqual(now[0], 100.101)
        e, now, _writes, requests = self.fixture([self.unknown()])
        e.calls = 1200
        with self.clock(now), self.assertRaisesRegex(runner.Failure, 'HTTP_CALL_BOUND'):
            e.no_admission()
        self.assertFalse(requests)

    def test_parent_phase_alarm_restored_at_its_old_absolute_time(self):
        e, now, _writes, _requests = self.fixture([self.BUSY, self.unknown()])
        original_handler = signal.getsignal(signal.SIGALRM)
        with self.clock(now), patch.object(runner.signal, 'getitimer', return_value=(70.0, 0.0)), \
             patch.object(runner.signal, 'setitimer') as timer:
            e.observation_api(e.target, {'operation': 'get_payment_status', 'tx_id_hex': '11' * 32})
        self.assertEqual(timer.call_args_list[0].args, (signal.ITIMER_REAL, 2.0))
        self.assertAlmostEqual(timer.call_args_list[-1].args[1], 69.98)
        self.assertEqual(signal.getsignal(signal.SIGALRM), original_handler)
        self.assertEqual(e.budget.phase_until, 170.0)

    def test_absolute_alarm_interrupts_stalled_io_and_restores_handler(self):
        e, _now, _writes, _requests = self.fixture([])
        e.budget = runner.base.Budget()
        e.budget.enter(70)
        e.run.lab.OPENER.open.side_effect = lambda *_args, **_kwargs: time.sleep(10)
        original_handler = signal.getsignal(signal.SIGALRM)
        started = time.monotonic()
        with self.assertRaisesRegex(runner.Failure, 'READ_ONLY_OBSERVATION_DEADLINE'):
            e.observation_api(e.target, {'operation': 'get_payment_status', 'tx_id_hex': '11' * 32})
        self.assertLess(time.monotonic() - started, 3)
        self.assertEqual(signal.getsignal(signal.SIGALRM), original_handler)
        self.assertEqual(signal.getitimer(signal.ITIMER_REAL), (0.0, 0.0))

    def test_inherited_health_observes_exact_busy_then_validates_response(self):
        e, now, writes, requests = self.fixture([self.BUSY, self.health_response()])
        with self.clock(now):
            value = e.health(e.target)
        self.assertTrue(value['ready'])
        self.assertEqual(len(e.observations), 1)
        self.assertEqual([request for request, _ in requests], [{'operation': 'get_health'}] * 2)
        self.assertEqual([row['busy'] for row in e.read_observation_attempts], [True, False])
        self.assertEqual(e.read_observation_attempts[0]['response_sha256'],
                         hashlib.sha256(writes['http-0001.raw']).hexdigest())
        self.assertEqual((e.trigger_started, e.budget.phase_until, e.budget.work_until), (100.0, 170.0, 635.0))

    def test_health_bad_context_halt_type_or_required_readiness_still_fails(self):
        for changes in [dict(config_hash_hex='88' * 32), dict(profile_id_hex='88' * 32),
                        dict(signing_halted=True), dict(height=True), dict(height=129),
                        dict(ready=1), dict(ready=False)]:
            with self.subTest(changes=changes):
                e, now, _writes, requests = self.fixture([self.BUSY, self.health_response(**changes)])
                with self.clock(now), self.assertRaisesRegex(runner.Failure, 'HEALTH_CONTEXT_OR_HALT|UNEXPECTED_NODE_NOT_READY'):
                    e.health(e.target)
                self.assertEqual(len(requests), 2)
        e, now, _writes, requests = self.fixture([self.BUSY, self.health_response(ready=False)])
        with self.clock(now):
            self.assertFalse(e.health(e.target, may_be_unready=True)['ready'])
        self.assertEqual(len(requests), 2)  # ready=false is returned, never retried.

    def test_positive_retained_artifacts_observe_busy_and_preserve_exact_bytes(self):
        replies = [value for kind in runner.ARTIFACTS for value in (self.BUSY, self.artifact_response(kind))]
        e, now, writes, requests = self.fixture(replies)
        e.first = {'tx_id_hex': '44' * 32}
        with self.clock(now):
            result = e.retained_artifacts('component')
        expected = {kind: hashlib.sha256(b'public synthetic ' + kind.encode()).hexdigest() for kind in runner.ARTIFACTS}
        self.assertEqual(result, expected)
        self.assertEqual(len(requests), 8)
        self.assertEqual(sum(row['busy'] for row in e.read_observation_attempts), 4)
        for kind in runner.ARTIFACTS:
            self.assertEqual(writes[f'target-{kind}-component.bin'], b'public synthetic ' + kind.encode())

    def test_positive_artifact_context_and_encoding_remain_required_after_busy(self):
        for changes in [dict(tx_id_hex='99' * 32), dict(kind='receipt'),
                        dict(artifact_b64='!invalid'), dict(artifact_b64='')]:
            with self.subTest(changes=changes):
                response = self.artifact_response('payment')
                response['data'].update(changes)
                e, now, writes, requests = self.fixture([self.BUSY, response])
                e.first = {'tx_id_hex': '44' * 32}
                with self.clock(now), self.assertRaises((runner.Failure, ValueError)):
                    e.retained_artifacts('component')
                self.assertEqual(len(requests), 2)
                self.assertNotIn('target-payment-component.bin', writes)

    def catchup_fixture(self, *, bad_checkpoint=False, changed_artifact=False):
        checkpoint = self.checkpoint_response()
        expected = checkpoint.replay
        if bad_checkpoint:
            checkpoint = checkpoint._replace(replay=checkpoint.replay._replace(root=bytes.fromhex('99'*32)))
        artifacts = [self.artifact_response(kind) for kind in runner.ARTIFACTS]
        if changed_artifact:
            artifacts[0] = self.artifact_response('payment', b'other public synthetic bytes')
        replies = [self.health_response(), self.BUSY, checkpoint,
                   {'ok': False, 'data': None, 'code': 'UNKNOWN_ANCHOR'},
                   self.unknown(), *([self.ABSENT] * 4), self.BUSY, *artifacts]
        e, now, writes, requests = self.fixture(replies)
        e.scenario, e.restored, e.probe_label = 'uncommitted-anchor-probe', False, 'uncommitted'
        e.proxies = SimpleNamespace(set_isolated=Mock(return_value={'edges': 6}))
        e.healthy_processes = Mock()
        e.first, e.first_checkpoint, e.first_checkpoint_height = {'tx_id_hex': '44' * 32}, expected, 2
        e.base_height, e.engine_offset, e.target_record = 1, 0, {}
        e.events = Mock(return_value=[{'_msg': 'CEC_NATIVE_SYNC_ACCEPTED'},
            {'_msg': 'committed state', 'module': 'state', 'level': 'info', 'height': 2},
            {'_msg': 'Time to switch to consensus reactor!', 'module': 'blocksync', 'level': 'info', 'height': 3}])
        e.payment_bytes = Mock(return_value='cHVibGlj')
        e.old_artifacts = {kind: hashlib.sha256(b'public synthetic ' + kind.encode()).hexdigest() for kind in runner.ARTIFACTS}
        return e, now, writes, requests

    def test_actual_catchup_still_requires_checkpoint_and_retained_artifact_equality(self):
        for bad_checkpoint, changed_artifact in [(False, False), (True, False), (False, True)]:
            with self.subTest(bad_checkpoint=bad_checkpoint, changed_artifact=changed_artifact):
                e, now, writes, requests = self.catchup_fixture(bad_checkpoint=bad_checkpoint,
                                                             changed_artifact=changed_artifact)
                with self.clock(now):
                    if bad_checkpoint or changed_artifact:
                        expected = 'ACTUAL_ABCI_COMMIT_ROOT_AND_HASH_CATCHUP' if bad_checkpoint else 'OLD_CEC_ARTIFACTS_CHANGED_AFTER_SYNC'
                        with self.assertRaisesRegex(runner.Failure, expected):
                            e.catchup(cleanup=False)
                        self.assertNotIn('probe-ordinary-catchup.json', writes)
                    else:
                        value = e.catchup(cleanup=False)
                        self.assertEqual(value['caught_up_checkpoint'], dict(state_hash_hex=e.first_checkpoint.state_hash.hex(),
                            root_hex=e.first_checkpoint.root.hex(),tree_size=e.first_checkpoint.tree_size,
                            engine_block_hash_hex=e.first_checkpoint.engine_block_hash.hex()))
                        self.assertIn('probe-ordinary-catchup.json', writes)
                        self.assertEqual(e.probe_retry['code'], 'UNKNOWN_ANCHOR')
                        self.assertLess(e.probe_retry['completion_after_trigger_seconds'], 60)
                dry_runs = [request for request, _ in requests if request['operation'] == 'dry_run']
                self.assertEqual(len(dry_runs), 0 if bad_checkpoint else 1)
                self.assertEqual((e.trigger_started, e.budget.phase_until, e.budget.work_until), (100.0, 170.0, 635.0))

    def test_actual_checkpoint_collection_observes_busy_with_original_size_bound(self):
        replies = [self.BUSY, self.checkpoint_response(1), self.BUSY, self.checkpoint_response(2)]
        e, now, writes, requests = self.fixture(replies)
        e.healthy_processes = Mock()
        with tempfile.TemporaryDirectory(prefix='cec-public-read-checkpoint-') as name:
            e.directory = Path(name)
            with self.clock(now):
                directory, last = e.collect_history(e.target, 2, 'component')
            self.assertEqual(directory, e.directory / 'history-component')
            self.assertEqual(last, self.checkpoint_response(2).replay)
        self.assertEqual(len(requests), 4)
        self.assertEqual([request['height'] for request, _ in requests], [1, 1, 2, 2])
        self.assertEqual(set(name for name in writes if not name.startswith('http-')),
                         {'block-1.json', 'commit-1.json', 'block-2.json', 'commit-2.json'})
        for response in e.http_responses:
            response.read.assert_called_once_with(16 * 1024 * 1024 + 1)
        self.assertEqual(e.history_bytes, sum(len(writes[name]) for name in writes if not name.startswith('http-')))

    def test_checkpoint_collection_wrong_height_or_encoding_is_not_retried(self):
        valid = CF.frame({'operation':'get_checkpoint'}, [self.checkpoint_response(1)])
        invalid = (CF.frame({'operation':'get_checkpoint'}, [self.checkpoint_response(3)]),
                   valid[:-1], valid+b'x',
                   CF.frame({'operation':'get_checkpoint'}, [self.checkpoint_response(1)._replace(commit=b'')]))
        for response in invalid:
            with self.subTest(length=len(response)):
                e, now, _writes, requests = self.fixture([self.BUSY, response])
                e.healthy_processes = Mock()
                with tempfile.TemporaryDirectory(prefix='cec-public-read-checkpoint-reject-') as name:
                    e.directory = Path(name)
                    with self.clock(now), self.assertRaises((runner.Failure, ValueError)):
                        e.collect_history(e.target, 1, 'component')
                self.assertEqual(len(requests), 2)

    def test_all_four_dispatch_routes_keep_original_response_limits(self):
        cases = [('get_health', {}, self.health_response(), 65536),
                 ('get_payment_status', {'tx_id_hex': '11' * 32}, self.unknown(), 65536),
                 ('get_artifact', {'tx_id_hex': '44' * 32, 'kind': 'payment'}, self.artifact_response('payment'), 65536),
                 ('get_checkpoint', {'height': 2}, self.checkpoint_response(), 16 * 1024 * 1024)]
        self.assertEqual(set(runner.READ_OBSERVATIONS), {case[0] for case in cases})
        for operation, fields, reply, limit in cases:
            with self.subTest(operation=operation):
                e, now, _writes, requests = self.fixture([self.BUSY, reply])
                with self.clock(now):
                    self.assertEqual(e.api(e.target, {'operation': operation, **fields}), reply if operation=='get_checkpoint' else reply['data'])
                self.assertEqual(len(requests), 2)
                for response in e.http_responses:
                    response.read.assert_called_once_with(limit + 1)

    def test_all_four_persistent_busy_dispatches_share_one_absolute_deadline(self):
        for operation in runner.READ_OBSERVATIONS:
            with self.subTest(operation=operation):
                e, now, _writes, requests = self.fixture(lambda: self.BUSY)
                payload = {'operation': operation}
                if operation in ('get_payment_status', 'get_artifact'):
                    payload['tx_id_hex'] = '11' * 32
                if operation == 'get_artifact':
                    payload['kind'] = 'payment'
                if operation == 'get_checkpoint':
                    payload['height'] = 2
                with self.clock(now), self.assertRaisesRegex(runner.Failure, 'READ_ONLY_OBSERVATION_DEADLINE'):
                    e.api(e.target, payload)
                self.assertLessEqual(now[0], 102.001)
                self.assertGreater(now[0], 101.99)
                self.assertTrue(all(row['busy'] for row in e.read_observation_attempts))
                self.assertEqual(len(e.read_observation_attempts), len(requests))
                self.assertEqual((e.trigger_started, e.budget.phase_until, e.budget.work_until), (100.0, 170.0, 635.0))

    def test_actual_dispatcher_keeps_submit_and_dry_run_busy_single_shot(self):
        for operation in ['submit_payment', 'dry_run']:
            for expected_error in [None, 'UNKNOWN_ANCHOR']:
                with self.subTest(operation=operation, expected_error=expected_error):
                    e, now, writes, requests = self.fixture([self.BUSY, self.unknown()])
                    with self.clock(now), self.assertRaisesRegex(runner.Failure, 'EXPECTED_API_REFUSAL|UNEXPECTED_API_REJECTION'):
                        e.api(e.target, {'operation': operation, 'payment_b64': 'cHVibGlj'}, expected_error)
                    self.assertEqual(len(requests), 1)
                    self.assertEqual(len(writes), 1)
                    self.assertFalse(e.read_observation_attempts)
                    self.assertEqual(now[0], 100.0)

    def test_read_dispatch_expected_errors_and_malformed_or_other_errors_stay_strict(self):
        for operation, expected in [('get_health', 'NOT_FOUND'), ('get_payment_status', 'NOT_FOUND'),
                                    ('get_checkpoint', 'NOT_FOUND'), ('get_artifact', 'NOT_READY')]:
            e, now, _writes, requests = self.fixture([])
            with self.subTest(operation=operation), self.clock(now), \
                 self.assertRaisesRegex(runner.Failure, 'READ_ONLY_NEGATIVE_OBSERVATION_REQUIRED'):
                e.api(e.target, {'operation': operation}, expected)
            self.assertFalse(requests)
        for reply in [dict(self.BUSY, ok=0), dict(self.BUSY, extra=None),
                      dict(self.BUSY, data={}), dict(self.BUSY, code='NOT_READY')]:
            e, now, _writes, requests = self.fixture([reply])
            with self.subTest(reply=reply), self.clock(now), self.assertRaises(runner.Failure):
                e.health(e.target)
            self.assertEqual(len(requests), 1)

    def test_read_dispatch_preserves_aggregate_http_bytes_and_count(self):
        for limit in ['bytes', 'count']:
            e, now, _writes, requests = self.fixture([self.health_response()])
            if limit == 'bytes':
                e.call_bytes = 128 * 1024 * 1024
            else:
                e.calls = 1200
            with self.subTest(limit=limit), self.clock(now), \
                 self.assertRaisesRegex(runner.Failure, 'HTTP_TOTAL_BYTE_BOUND|HTTP_CALL_BOUND'):
                e.health(e.target)
            self.assertEqual(len(requests), 1 if limit == 'bytes' else 0)


class OracleTests(unittest.TestCase):
    def test_exact_tx_domain_hash_and_anchor_only_mutation_against_public_vector(self):
        vectors = runner.ROOT / 'artifacts/native-vectors'
        payment = (vectors / 'payment.bin').read_bytes()
        self.assertEqual(runner.tx_id(payment), (vectors / 'transaction-id.bin').read_bytes().hex())
        expected = {'payment_bytes': len(payment), 'payment_sha256': hashlib.sha256(payment).hexdigest(),
                    'tx_id_hex': runner.tx_id(payment),
                    'anchor_hex': payment[runner.ANCHOR_OFFSET:runner.ANCHOR_OFFSET + 32].hex()}
        changed, result = runner.altered_anchor(payment, expected, '11' * 32)
        self.assertEqual(changed[:runner.ANCHOR_OFFSET], payment[:runner.ANCHOR_OFFSET])
        self.assertEqual(changed[runner.ANCHOR_OFFSET + 32:], payment[runner.ANCHOR_OFFSET + 32:])
        self.assertEqual(changed[runner.ANCHOR_OFFSET:runner.ANCHOR_OFFSET + 32], bytes(32))
        self.assertFalse(result['native_payment_verified'])
        self.assertNotEqual(result['tx_id_hex'], expected['tx_id_hex'])
        for key, value in [('payment_bytes', len(payment) + 1), ('payment_sha256', '22' * 32),
                           ('tx_id_hex', '22' * 32), ('anchor_hex', '22' * 32)]:
            with self.subTest(key=key), self.assertRaises(runner.Failure):
                runner.altered_anchor(payment, dict(expected, **{key: value}), '11' * 32)
        with self.assertRaisesRegex(runner.Failure, 'KNOWN_ROOTS'):
            runner.altered_anchor(payment, expected, '00' * 32)

    def test_only_production_stopping_reasons_for_each_case(self):
        valid = {'sources-unavailable': {'SourcesUnavailable'},
                 'blocks-withheld': {'Deadline', 'ObservationLimit'},
                 'uncommitted-anchor-probe': {'Deadline', 'ObservationLimit', 'ObservedHeightAdvance'}}
        for scenario in runner.SCENARIOS:
            for reason in runner.TERMINALS:
                with self.subTest(scenario=scenario, reason=reason):
                    if reason in valid[scenario]:
                        self.assertEqual(runner.terminal_allowed(scenario, reason), reason)
                    else:
                        with self.assertRaises(runner.Failure):
                            runner.terminal_allowed(scenario, reason)
        with self.assertRaises(runner.Failure):
            runner.terminal_allowed('invented', 'Deadline')

    def test_pending_unknown_is_admission_not_success(self):
        good = dict(tx_id_hex='11' * 32, status='UNKNOWN', receipt_b64=None, checkpoint_height=None, last_error=None)
        runner.exact_unknown(good, '11' * 32)
        for key, value in [('status', 'PENDING_UNKNOWN'), ('status', 'CHECKPOINTED'), ('receipt_b64', ''),
                           ('checkpoint_height', 0), ('last_error', 'UNKNOWN_ANCHOR'), ('tx_id_hex', '22' * 32)]:
            with self.subTest(key=key), self.assertRaises(runner.Failure):
                runner.exact_unknown(dict(good, **{key: value}), '11' * 32)
        with self.assertRaises(runner.Failure):
            runner.exact_unknown(dict(good, extra=None), '11' * 32)

    def test_withheld_must_not_apply_or_switch_even_after_one_accepted_ticket(self):
        accepted = {'_msg': 'CEC_NATIVE_SYNC_ACCEPTED'}
        runner.no_commit_or_switch([accepted, {'_msg': 'ordinary log'}], 3)
        for rows in [[], [accepted, accepted], [accepted, {'_msg': 'committed state', 'module': 'state', 'height': 4}],
                     [accepted, {'_msg': 'Time to switch to consensus reactor!', 'module': 'blocksync', 'height': 4}],
                     [accepted, {'_msg': 'committed state', 'module': 'state', 'height': '4'}]]:
            with self.subTest(rows=rows), self.assertRaises(runner.Failure):
                runner.no_commit_or_switch(rows, 3)

    def test_fixed_log_labels_and_bounded_partial_line(self):
        with tempfile.TemporaryDirectory(prefix='cec-public-negative-log-') as name:
            path = Path(name) / 'log'
            path.write_bytes(b'{"event":"unrelated"}\nANCHOR_SYNC_CYCLE_END Deadline\nANCHOR_SYNC_CYCLE_END Part')
            self.assertEqual([v['reason'] for v in runner.cycle_events(path)], ['Deadline'])
            path.write_bytes(b'ANCHOR_SYNC_CYCLE_END Unknown\n')
            with self.assertRaisesRegex(runner.Failure, 'UNKNOWN_CYCLE'):
                runner.cycle_events(path)
            path.write_bytes(b'x' * (1024 * 1024 + 1) + b'\n')
            with self.assertRaisesRegex(runner.Failure, 'LOG_LINE_BOUND'):
                runner.cycle_events(path)
            path.write_bytes(b'ANCHOR_SYNC_CYCLE_END Deadline\n' * 17)
            with self.assertRaisesRegex(runner.Failure, 'CYCLE_TRACE_BOUND'):
                runner.cycle_events(path)

    def test_post_catchup_probe_cannot_cross_original_cooldown(self):
        runner.before_cooldown(100, 157, needed=2)
        for now, needed in [(99, 0), (158, 2), (160, 0), (161, 0)]:
            with self.subTest(now=now), self.assertRaises(runner.Failure):
                runner.before_cooldown(100, now, needed)

    def test_cec_snapshot_excludes_native_journal_but_rejects_any_cec_change(self):
        before = dict(height=3, state_hash_hex='11' * 32, durable_sequence=5, reserve_count=1,
                      continuity_sha256='22' * 32, ready=True)
        runner.validate_snapshot(before, dict(before, ready=False))
        for field in [*runner.CEC_FIELDS, 'continuity_sha256']:
            changed = dict(before, **{field: 0})
            with self.subTest(field=field), self.assertRaises(runner.Failure):
                runner.validate_snapshot(before, changed)

    def test_expected_stop_requires_exact_child_reaped_zero_and_kernel_absence(self):
        record = dict(pid=345, terminal='OWNED_CHILD_REAPED', exit_code=0)
        process = SimpleNamespace(pid=345, poll=lambda: 0)
        runner.validate_stopped_child(process, record, lambda _row: False)
        for changed in [dict(record, pid=346), dict(record, exit_code=1), dict(record, terminal='OLD'),
                        dict(record, forced_kill=True)]:
            with self.subTest(changed=changed), self.assertRaises(runner.Failure):
                runner.validate_stopped_child(process, changed, lambda _row: False)
        with self.assertRaises(runner.Failure):
            runner.validate_stopped_child(process, record, lambda _row: True)

    def test_signal_latch_does_not_interrupt_cleanup_or_turn_failure_into_pass(self):
        result = {'status': 'PASS', 'deferred_cleanup_signals': []}
        latch = runner.Interruption(result)
        with self.assertRaises(runner.Failure):
            latch(signal.SIGTERM, None)
        latch.cleaning = True
        for _ in range(70):
            latch(signal.SIGINT, None)
        self.assertEqual(result['status'], 'FAIL')
        self.assertEqual(len(result['deferred_cleanup_signals']), 64)
        self.assertTrue(result['additional_cleanup_signals_coalesced'])


class RunnerTests(unittest.TestCase):
    def source_stopper(self):
        e = object.__new__(runner.Experiment)
        e.scenario, e.expected_stopped = 'sources-unavailable', set()
        e.healthy = [{'operator_id': f'v{i:03}', 'engine_node_id': f'{i+1:040x}',
                      'engine_rpc': f'127.0.0.1:{10001+i}'} for i in range(3)]
        e.target = {'node_config': 'config.json'}
        e.base_height = 1
        e.budget = SimpleNamespace(remaining=lambda: 25)
        e.cec_baseline = {k: 0 for k in (*runner.CEC_FIELDS, 'continuity_sha256')}
        e.target_snapshot = Mock(return_value=dict(e.cec_baseline))
        e.healthy_processes = Mock()
        sources = [{'node_id': v['engine_node_id'], 'rpc': v['engine_rpc']} for v in e.healthy]
        e.cold = SimpleNamespace(read=Mock(return_value=json.dumps({'anchor_sync': {'sources': sources}}).encode()))
        e.rpc = lambda op, method: ({'node_info': {'id': op['engine_node_id']},
            'sync_info': {'catching_up': False, 'latest_block_height': '4'}}, b'public synthetic status')
        alive = {400+i: True for i in range(3)}
        children = []
        for i in range(3):
            pid = 400+i
            process = SimpleNamespace(pid=pid, poll=lambda pid=pid: None if alive[pid] else 0,
                                      wait=lambda timeout: 0)
            children.append((process, {'operator': f'v{i:03}', 'kind': 'engine', 'pid': pid}))
        for i, (operator, kind) in enumerate([('v003', 'engine')] + [(f'v{n:03}', 'node') for n in range(4)]):
            pid = 500+i
            alive[pid] = True
            process = SimpleNamespace(pid=pid, poll=lambda pid=pid: None if alive[pid] else 0,
                                      wait=lambda timeout: 0)
            children.append((process, {'operator': operator, 'kind': kind, 'pid': pid}))
        e.owned = SimpleNamespace(children=children, records=[r for _, r in children])
        held = [False]

        @contextmanager
        def lock():
            self.assertFalse(held[0])
            held[0] = True
            try:
                yield
            finally:
                held[0] = False

        observed = []

        def guarded(record):
            self.assertTrue(held[0])
            self.assertFalse(alive[record['pid']])
            observed.append(record['operator'])

        e.run = SimpleNamespace(path=Path('/synthetic'), lock=lock,
            check_process=lambda row: alive.get(row['pid'], False), guard_stopped=guarded,
            save_processes=Mock(side_effect=lambda rows: self.assertTrue(held[0])))
        e.proxy_module = SimpleNamespace(endpoint=lambda value: (value.split(':')[0], int(value.split(':')[1])))
        return e, alive, observed, held

    def test_source_stop_signals_only_exact_retained_children_under_lock(self):
        e, alive, observed, held = self.source_stopper()
        signaled, descriptors = [], []

        def open_pid(pid):
            self.assertTrue(held[0])
            self.assertIn(pid, alive)
            self.assertTrue(alive[pid])
            descriptors.append(pid)
            return pid

        def send(pid, sig):
            self.assertTrue(held[0])
            self.assertEqual(sig, signal.SIGTERM)
            signaled.append(pid)
            alive[pid] = False

        connection = Mock()
        connection.__enter__ = Mock(return_value=connection)
        connection.__exit__ = Mock(return_value=False)
        connection.connect_ex.return_value = runner.errno.ECONNREFUSED
        with patch.object(runner.os, 'pidfd_open', side_effect=open_pid), \
             patch.object(runner.signal, 'pidfd_send_signal', side_effect=send), \
             patch.object(runner.os, 'close'), patch.object(runner.socket, 'socket', return_value=connection):
            result = e.stop_hint_sources()
        self.assertEqual(descriptors, [400, 401, 402])
        self.assertEqual(signaled, [400, 401, 402])
        self.assertEqual(observed, ['v000', 'v001', 'v002'])
        self.assertEqual(e.expected_stopped, {(f'v{i:03}', 'engine') for i in range(3)})
        self.assertEqual(connection.connect_ex.call_count, 3)
        self.assertTrue(all(alive[pid] for pid in range(500, 505)))
        self.assertFalse(result['source_engines_restarted'])
        self.assertFalse(held[0])

    def test_source_stop_identity_failure_never_opens_pidfd_or_sends_signal(self):
        e, _alive, _observed, _held = self.source_stopper()
        e.owned.children[0][1]['pid'] = 999
        with patch.object(runner.os, 'pidfd_open') as opened, \
             patch.object(runner.signal, 'pidfd_send_signal') as sent, \
             self.assertRaisesRegex(runner.Failure, 'SOURCE_STOP_EXACT_PROCESS_IDENTITY'):
            e.stop_hint_sources()
        opened.assert_not_called()
        sent.assert_not_called()
        e.run.save_processes.assert_not_called()
        self.assertFalse(e.expected_stopped)

    def test_expected_stopped_exception_does_not_allow_unrelated_child_exit(self):
        with tempfile.TemporaryDirectory(prefix='cec-public-negative-owned-') as name:
            directory = Path(name)
            (directory / 'log').write_bytes(b'')
            e = object.__new__(runner.Experiment)
            e.expected_stopped = {('v000', 'engine')}
            stopped = {'operator': 'v000', 'kind': 'engine', 'pid': 400,
                       'terminal': 'OWNED_CHILD_REAPED', 'exit_code': 0, 'log': 'log'}
            active = {'operator': 'v003', 'kind': 'node', 'pid': 500, 'log': 'log'}
            live = [True]
            e.owned = SimpleNamespace(children=[(SimpleNamespace(pid=400, poll=lambda: 0), stopped),
                (SimpleNamespace(pid=500, poll=lambda: None if live[0] else 0), active)])
            e.run = SimpleNamespace(path=directory, check_process=lambda row: row['pid'] == 500 and live[0])
            e.proxies = SimpleNamespace(check=Mock())
            e.healthy_processes()
            live[0] = False
            with self.assertRaisesRegex(runner.Failure, 'OWNED_PROCESS_EXITED'):
                e.healthy_processes()

    def test_source_stop_rechecks_identity_after_pidfd_open(self):
        e, _alive, _observed, _held = self.source_stopper()
        e.run.check_process = Mock(side_effect=[True, False])
        with patch.object(runner.os, 'pidfd_open', return_value=900), \
             patch.object(runner.os, 'close') as closed, \
             patch.object(runner.signal, 'pidfd_send_signal') as sent, \
             self.assertRaisesRegex(runner.Failure, 'SOURCE_STOP_EXACT_PROCESS_IDENTITY'):
            e.stop_hint_sources()
        sent.assert_not_called()
        closed.assert_called_once_with(900)
        self.assertFalse(e.expected_stopped)

    def test_no_admission_reads_exact_status_and_all_four_artifacts(self):
        experiment = object.__new__(runner.Experiment)
        experiment.target, experiment.probe = {}, {'tx_id_hex': '11' * 32}
        calls = []
        status = dict(tx_id_hex='11' * 32, status='UNKNOWN', receipt_b64=None, checkpoint_height=None, last_error=None)

        def api(_operator, request, expected_error=None):
            calls.append((request, expected_error))
            if request['operation'] == 'get_payment_status':
                return status
            self.assertEqual(expected_error, 'NOT_FOUND')
            return {'ok': False, 'data': None, 'code': 'NOT_FOUND'}

        experiment.observation_api = api
        experiment.no_admission()
        self.assertEqual(len(calls), 5)
        self.assertEqual([request['kind'] for request, _ in calls[1:]], list(runner.ARTIFACTS))
        status['status'] = 'PENDING_UNKNOWN'
        with self.assertRaises(runner.Failure):
            experiment.no_admission()

    def test_initial_trigger_is_exactly_one_submit_without_readiness_fallback(self):
        for code in ['UNKNOWN_ANCHOR', 'NOT_READY', 'BUSY']:
            with self.subTest(code=code):
                e = object.__new__(runner.Experiment)
                e.prepare_probe = Mock()
                e.healthy_processes = Mock()
                e.cec_baseline = {k: 0 for k in (*runner.CEC_FIELDS, 'continuity_sha256')}
                e.target_snapshot = Mock(return_value=dict(e.cec_baseline))
                e.events = Mock(return_value=[])
                e.target_record, e.target_node_record = {}, {'log': 'log'}
                e.run = SimpleNamespace(path=Path('/synthetic'))
                e.target, e.probe, e.probe_label = {}, {'tx_id_hex': '11' * 32}, 'second'
                e.payment_bytes = Mock(return_value='synthetic')
                e.save, e.no_admission = Mock(), Mock()
                calls = []

                def api(_target, request, expected_error):
                    calls.append(request)
                    runner.require(code == expected_error, 'EXPECTED_API_REFUSAL')
                    return {'ok': False, 'data': None, 'code': code}

                e.api = api
                with patch.object(runner, 'cycle_events', return_value=[]):
                    if code == 'UNKNOWN_ANCHOR':
                        self.assertEqual(e.trigger()['retries'], 0)
                    else:
                        with self.assertRaises(runner.Failure):
                            e.trigger()
                self.assertEqual([v['operation'] for v in calls], ['submit_payment'])
                e.target_snapshot.assert_called_once_with(ready=True)

    def observation(self, *, terminal_at=60, missing=False):
        now = [100.0]
        e = object.__new__(runner.Experiment)
        e.scenario = 'uncommitted-anchor-probe'
        e.budget = runner.base.Budget(lambda: now[0])
        e.budget.enter(70)
        e.trigger_started = 100.0
        e.healthy_processes, e.health = Mock(), Mock()
        e.traces = Mock(return_value=([{}], [{}], []))
        e.restored = True
        e.no_admission = Mock(return_value={})
        e.target = {}
        e.negative_observations = []
        e.terminal_observed = None

        def terminal():
            if not missing and now[0] >= 100 + terminal_at:
                e.terminal_observed = {'reason': 'Deadline'}
            return e.terminal_observed

        e.terminal = terminal
        e.old_artifacts = {}
        e.retained_artifacts, e.control, e.save = Mock(return_value={}), Mock(return_value={}), Mock()
        return e, now

    def test_terminal_observer_uses_original_trigger_and_waits_full_negative_window(self):
        e, now = self.observation(terminal_at=20)
        with patch.object(runner.time, 'monotonic', side_effect=lambda: now[0]), \
             patch.object(runner.time, 'sleep', side_effect=lambda seconds: now.__setitem__(0, now[0] + seconds)):
            result = e.observe_negative()
        self.assertEqual(result['observed_seconds'], 65)
        self.assertEqual(e.trigger_started, 100.0)
        self.assertTrue(e.negative_complete)

    def test_missing_terminal_does_not_extend_or_reset_phase(self):
        e, now = self.observation(missing=True)
        with patch.object(runner.time, 'monotonic', side_effect=lambda: now[0]), \
             patch.object(runner.time, 'sleep', side_effect=lambda seconds: now.__setitem__(0, now[0] + seconds)):
            with self.assertRaisesRegex(runner.Failure, 'NATIVE_SYNC_PHASE_DEADLINE|ORIGINAL_NEGATIVE'):
                e.observe_negative()
        self.assertLess(now[0], 170.11)
        self.assertEqual(e.trigger_started, 100.0)

    def test_cleanup_cannot_restore_routes_before_negative_success_and_65_seconds(self):
        for complete, elapsed in [(False, 65), (True, 64.99)]:
            e = object.__new__(runner.Experiment)
            e.scenario, e.negative_complete, e.trigger_started = 'blocks-withheld', complete, 100.0
            e.proxies = SimpleNamespace(set_isolated=Mock())
            with patch.object(runner.time, 'monotonic', return_value=100 + elapsed), \
                 self.assertRaisesRegex(runner.Failure, 'NEGATIVE_ORACLE_PRECEDES_CLEANUP'):
                e.catchup(cleanup=True)
            e.proxies.set_isolated.assert_not_called()

    def test_withheld_admission_change_fails_before_recovery(self):
        e, now = self.observation()
        e.scenario, e.base_height = 'blocks-withheld', 3
        accepted = {'_msg': 'CEC_NATIVE_SYNC_ACCEPTED'}
        e.traces = Mock(return_value=([{}], [accepted], [accepted]))
        e.cec_baseline = {k: 0 for k in (*runner.CEC_FIELDS, 'continuity_sha256')}
        e.target_snapshot = Mock(return_value=dict(e.cec_baseline, durable_sequence=1, ready=False))
        with self.assertRaisesRegex(runner.Failure, 'SETTLED_CEC_STATE_CHANGED'):
            e.observe_negative()
        self.assertFalse(getattr(e, 'negative_complete', False))


if __name__ == '__main__':
    unittest.main()
