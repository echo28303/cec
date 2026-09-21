"""Public mocked W07 lifecycle tests: no OS process, service, network or proof."""
import contextlib
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import types
import unittest

ROOT = Path(__file__).resolve().parents[3]
spec = importlib.util.spec_from_file_location('w07_outage', ROOT / 'scripts/cec-benchmark-outage.py')
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)


def encoded(value):
    return json.dumps(value, sort_keys=True).encode()


class Fixture:
    def __init__(self, mode='cec', *, defer_adapter=False):
        self.now = 1_000_000_000
        self.files = {}
        self.signals = []
        self.launches = []
        self.tags = []
        self.guards = []
        self.saved = []
        self.fail_save = None
        self.fail_stop = False
        self.preflight_height = 5
        self.head_requests = []
        self.run = types.SimpleNamespace(path=Path('/public/run'), manifest_hash='a' * 64,
            manifest={'mode': mode, 'run_id': 'public-w07',
                'validators': [{'operator_id': role} for role in M.ROLES],
                'resources': {'node_proof_threads': 1, 'engine_workers': 1}})
        self.items = [self.item(role + '-' + kind, 100 + i * 2 + j)
                      for i, role in enumerate(M.ROLES) for j, kind in enumerate(('node', 'engine'))]
        self.persisted = copy.deepcopy([i['native_record'] for i in self.items])
        self.S = types.SimpleNamespace(
            PLAN={'clock': {'boot_id': 'public-boot', 'clock_name': 'CLOCK_MONOTONIC'},
                  'work_deadline_ns': 1_000_000_000_000,
                  'input': {'binary_sha256': {'node': 'b' * 64, 'engine_guard': 'c' * 64},
                            'run': str(self.run.path), 'run_id': self.run.manifest['run_id'],
                            'manifest_sha256': self.run.manifest_hash}},
            RUN=self.run, CLEANING=False, OWNED=list(self.items), DIRECTORY=Path('/public/evidence'),
            encoded=encoded, now_ns=lambda: self.now, remaining=lambda *args: 60,
            deadline_scope=lambda deadline: contextlib.nullcontext(),
            persisted_owned=self.persisted_owned, check_logs=lambda: None,
            exit_observed=lambda item: item['record']['reaped'],
            owned_identity=lambda item, live: copy.deepcopy(item['record']),
            send_signal=self.send_signal, reap=self.reap, save=self.save,
            start_exec=self.start_exec, sha=lambda raw: hashlib.sha256(raw).hexdigest(),
            read=lambda path, maximum: self.files[str(path)])
        self.run.processes = lambda: copy.deepcopy(self.persisted)
        self.run.save_processes = self.save_processes
        self.run.check_process = lambda native: any(item['native_record'] is native and
            not item['record']['reaped'] for item in self.items)
        self.run.guard_stopped = self.guard_stopped
        self.run.native_preflight = lambda operator: {'height': self.preflight_height, 'round': 0, 'step': 0}
        self.run.launch_arguments = lambda operator, kind: ['/public/' + kind, '--retained-run', '/public/run']
        self.run.save_native_guard = lambda *args: self.guards.append(args)
        self.held = types.SimpleNamespace(assert_held=lambda run: self.assert_run(run))
        self.B = types.SimpleNamespace(NETWORK_CPUS=frozenset(range(8)), DRIVER_CPUS=frozenset(range(8, 12)),
            launch_affinity=lambda cpus, restore: contextlib.nullcontext())
        self.accounting = types.SimpleNamespace(tag=lambda *args: self.tags.append(args))
        # Exercise the real cleanup class and the actual adapter hooks together.
        # Only OS, persistent IO and cryptographic observations are public mocks.
        runtime_spec = importlib.util.spec_from_file_location('w07_composed_runtime',
            ROOT / 'scripts/ironwood-native-namespace-smoke.py')
        runtime = importlib.util.module_from_spec(runtime_spec)
        runtime_spec.loader.exec_module(runtime)
        vars(runtime).update(vars(self.S))
        runtime.parsed = lambda raw, maximum: json.loads(raw)
        runtime.failure_code = lambda error: (str(error) if type(error) is runtime.Failure
                                              else 'PUBLIC_FIXTURE_FAILURE')
        runtime.W07DaemonCleanup._fd_identity = staticmethod(lambda fd: None if fd is None else (fd,))
        self.S = runtime
        self.cleanup_capability = self.adapter = None
        if not defer_adapter:
            self.make_adapter()

    def make_adapter(self, *, event_observer=None, restart_observer=None):
        assert self.cleanup_capability is None and self.adapter is None
        self.cleanup_capability = self.S.W07DaemonCleanup(self.run, self.held, self.items)
        self.adapter = M.Outage(self.S, self.B, self.run, self.held, self.items,
            self.accounting, {'v003': 44}, 45, self.heads, cleanup=self.cleanup_capability,
            event_observer=event_observer, restart_observer=restart_observer)

    def item(self, label, pid):
        operator, kind = label.split('-')
        native = {'operator': operator, 'kind': kind, 'pid': pid, 'start_ticks': str(pid * 10),
                  'boot_id': 'public-boot', 'terminal': None}
        return {'record': {'label': label, 'pid': pid, 'start_ticks': pid * 10,
                          'boot_id': 'public-boot', 'reaped': False, 'signals': []},
                'native_record': native, 'pidfd': pid + 500,
                'child': types.SimpleNamespace(pid=pid, returncode=None),
                'stdout': types.SimpleNamespace(name='/public/run/logs/' + str(pid))}

    def assert_run(self, run):
        assert run is self.run

    def persisted_owned(self, run, items):
        assert self.persisted == [i['native_record'] for i in items]

    def save_processes(self, records):
        self.persisted = copy.deepcopy(records)
        self.saved.append(copy.deepcopy(records))

    def send_signal(self, item, number):
        self.signals.append((item['record']['label'], number))
        item['record']['signals'].append({'signal': number, 'at_ns': self.now})

    def reap(self, item, until):
        code = 9 if self.fail_stop else 0
        item['record'].update(reaped=True, identity_absent=True, exit_code=code)
        item['child'].returncode = code
        return code

    def guard_stopped(self, record):
        record['native_signing_state_after_stop'] = {'height': 5}

    def save(self, name, value):
        if self.fail_save is not None and value.get('event') == self.fail_save:
            raise OSError('public fixture simulated evidence write failure')
        path = '/public/evidence/' + name
        assert path not in self.files
        self.files[path] = encoded(value)

    def start_exec(self, label, *args, **kwargs):
        item = self.item(label, 200 + len(self.launches))
        self.S.OWNED.append(item)
        self.launches.append((label, args, kwargs))
        return item

    def heads(self, roles, deadline):
        self.head_requests.append(roles)
        return {role: {'height': 5, 'app_hash': 'd' * 64} for role in roles}

    def reference(self, name):
        raw = encoded({'public_fixture': name})
        self.files['/public/evidence/' + name] = raw
        return {'path': name, 'sha256': hashlib.sha256(raw).hexdigest()}

    def arm(self):
        return self.adapter.arm(self.reference('warmup.json'), self.now + 10_000_000_000)

    def close(self):
        self.now = self.adapter.cutoff_ns
        self.adapter.close_measurement(self.now, self.reference('census.json'), self.reference('resources.json'))


class W07Tests(unittest.TestCase):
    def test_actual_cleanup_hooks_persist_bound_mode_and_dispatch_once(self):
        for mode in ('cec', 'bft-control'):
            f = Fixture(mode)
            self.assertIs(type(f.adapter.cleanup), f.S.W07DaemonCleanup)
            f.arm()
            self.assertEqual(len(f.signals), 2)
            self.assertEqual(len(f.cleanup_capability.scheduled), 2)
            self.assertTrue(f.cleanup_capability.stop_started)
            keys = list(f.files)
            ordered = ['w07-fault-event-00.json', 'w07-scheduled-stop-binding.json',
                       'w07-scheduled-dispatch-00.json', 'w07-fault-event-01.json',
                       'w07-scheduled-dispatch-01.json', 'w07-fault-event-02.json']
            positions = [keys.index('/public/evidence/' + name) for name in ordered]
            self.assertEqual(positions, sorted(positions))
            self.assertTrue(all(event['mode'] == mode for event in f.adapter.events))
            f.close()
            self.assertFalse(f.cleanup_capability.authorized)
            f.adapter.restart(f.now + 1000)
            self.assertTrue(f.cleanup_capability.authorized)

    def test_event_and_restart_observers_receive_actual_durable_join_in_order(self):
        f = Fixture(defer_adapter=True)
        observations = []
        def event_observer(event, digest):
            path = '/public/evidence/w07-fault-event-' + str(event['sequence']).zfill(2) + '.json'
            self.assertEqual(hashlib.sha256(f.files[path]).hexdigest(), digest)
            self.assertEqual(json.loads(f.files[path]), event)
            observations.append(event['event'])
        def restart_observer(record, child):
            self.assertIs(f.items[-1]['native_record'], record)
            self.assertIs(f.items[-1]['child'], child)
            self.assertIs(f.tags[-1][0], child)
            observations.append('BOUND_' + record['kind'])
        f.make_adapter(event_observer=event_observer, restart_observer=restart_observer)
        f.arm()
        f.close()
        f.adapter.restart(f.now + 1000)
        self.assertEqual(observations, ['STOP_INTENT', 'PROCESS_STOPPED', 'PROCESS_STOPPED',
            'MEASUREMENT_READY', 'MEASURED_EVIDENCE_CLOSED', 'RESTART_INTENT', 'BOUND_node',
            'PROCESS_RESTARTED', 'BOUND_engine', 'PROCESS_RESTARTED', 'RESTART_READY'])

    def test_event_observer_failure_before_stop_never_dispatches(self):
        f = Fixture(defer_adapter=True)
        def refused(event, digest):
            raise ValueError('public event join refusal')
        f.make_adapter(event_observer=refused)
        with self.assertRaises(ValueError):
            f.arm()
        self.assertEqual(f.signals, [])
        self.assertFalse(f.cleanup_capability.stop_started)
        self.assertTrue(f.adapter.failed)
        self.assertIn('/public/evidence/w07-fault-event-00.json', f.files)

    def test_closed_evidence_observer_refusal_cannot_authorize_restart(self):
        f = Fixture(defer_adapter=True)
        def refused(event, digest):
            if event['event'] == 'MEASURED_EVIDENCE_CLOSED':
                raise ValueError('public closed evidence join refusal')
        f.make_adapter(event_observer=refused)
        f.arm()
        with self.assertRaises(ValueError):
            f.close()
        with self.assertRaisesRegex(M.Failure, 'RESTART_AFTER_EVIDENCE_ONLY'):
            f.adapter.restart(f.now + 1000)
        self.assertFalse(f.cleanup_capability.authorized)
        self.assertEqual(f.launches, [])

    def test_restart_observer_failure_retains_child_and_tags_for_cleanup(self):
        f = Fixture(defer_adapter=True)
        def refused(record, child):
            raise ValueError('public generation join refusal')
        f.make_adapter(restart_observer=refused)
        f.arm()
        f.close()
        with self.assertRaises(ValueError):
            f.adapter.restart(f.now + 1000)
        self.assertTrue(f.adapter.failed)
        self.assertEqual(len(f.items), 9)
        self.assertIs(f.items[-1], f.S.OWNED[-1])
        self.assertIs(f.tags[-1][0], f.items[-1]['child'])
        self.assertEqual(len(f.persisted), 8)
        f.S.CLEANING = True
        self.assertEqual(f.cleanup_capability.stop(f.items)['status'], 'INCOMPLETE')
        self.assertTrue(all(item['record']['reaped'] for item in f.S.OWNED))

    def test_event_observer_cannot_mutate_the_accepted_record(self):
        f = Fixture(defer_adapter=True)
        def changed(event, digest):
            event['mode'] = 'bft-control'
        f.make_adapter(event_observer=changed)
        with self.assertRaisesRegex(M.Failure, 'EVENT_OBSERVER_CHANGED_RECORD'):
            f.arm()
        self.assertTrue(f.adapter.failed)
        self.assertEqual(f.signals, [])

    def test_unrelated_cleanup_capability_is_refused_before_any_action(self):
        f = Fixture()
        with self.assertRaisesRegex(M.Failure, 'CLEANUP_CAPABILITY_REQUIRED'):
            M.Outage(f.S, f.B, f.run, f.held, f.items, f.accounting,
                     {'v003': 44}, 45, f.heads, cleanup=object())
        f.cleanup_capability.held = object()
        with self.assertRaisesRegex(M.Failure, 'CLEANUP_CONTEXT_REQUIRED'):
            M.Outage(f.S, f.B, f.run, f.held, f.items, f.accounting,
                     {'v003': 44}, 45, f.heads, cleanup=f.cleanup_capability)
        self.assertEqual(f.signals, [])

    def test_matched_lifecycle_retains_ten_records_and_closes_before_restart(self):
        outcomes = []
        for mode in ('cec', 'bft-control'):
            f = Fixture(mode)
            initial = tuple(f.items)
            boundary = f.arm()
            self.assertEqual(boundary['cutoff_ns'] - boundary['start_ns'], M.WINDOW_NS)
            self.assertEqual(f.adapter.continuity()['retained_records'], 8)
            self.assertEqual(len(f.adapter.continuity()['live_labels']), 6)
            self.assertEqual([label for label, _ in f.signals], list(M.VICTIMS))
            self.assertEqual(f.head_requests, [M.ROLES, M.ROLES[:3]])
            f.close()
            result = f.adapter.restart(f.now + 10_000_000_000)
            self.assertEqual(result['status'], 'COLLECTION_COMPLETE')
            self.assertIsNone(result['native_qualification'])
            self.assertEqual(result['retained_process_records'], 10)
            self.assertTrue(all(a is b for a, b in zip(f.items, initial)))
            self.assertEqual([label for label, *_ in f.launches], ['v003-node', 'v003-engine'])
            self.assertEqual(len(f.tags), 2)
            self.assertEqual(f.guards[0][3], 'before_owned_w07_restart')
            self.assertEqual(len(f.adapter.continuity()['live_labels']), 8)
            events = [row['event'] for row in result['events']]
            self.assertLess(events.index('MEASURED_EVIDENCE_CLOSED'), events.index('RESTART_INTENT'))
            outcomes.append(events)
        self.assertEqual(*outcomes)

    def test_no_restart_before_cutoff_or_close(self):
        f = Fixture()
        f.arm()
        with self.assertRaisesRegex(M.Failure, 'RESTART_AFTER_EVIDENCE_ONLY'):
            f.adapter.restart(f.now + 1000)
        self.assertEqual(f.launches, [])
        with self.assertRaisesRegex(M.Failure, 'FIXED_DRAIN_CUTOFF'):
            f.adapter.close_measurement(f.adapter.cutoff_ns, f.reference('census'), f.reference('resources'))
        self.assertTrue(f.adapter.failed)
        self.assertEqual(f.launches, [])

    def test_divergent_four_head_warmup_refuses_before_signal(self):
        f = Fixture()
        f.adapter.observe_heads = lambda roles, deadline: {role: {'height': 5 + i, 'app_hash': 'd' * 64}
                                                          for i, role in enumerate(roles)}
        with self.assertRaisesRegex(M.Failure, 'FOUR_HEAD_CONVERGENCE'):
            f.arm()
        self.assertEqual(f.signals, [])

    def test_stop_intent_write_failure_cannot_signal(self):
        f = Fixture()
        f.fail_save = 'STOP_INTENT'
        with self.assertRaises(OSError):
            f.arm()
        self.assertEqual(f.signals, [])
        self.assertTrue(f.adapter.failed)

    def test_nonzero_stop_retains_failure_without_restart(self):
        f = Fixture()
        f.fail_stop = True
        with self.assertRaisesRegex(M.Failure, 'VICTIM_TERMINAL_REQUIRED'):
            f.arm()
        self.assertEqual(len(f.signals), 1)
        self.assertEqual(f.persisted[-1]['exit_code'], 9)
        self.assertEqual(len(f.items), 8)
        self.assertTrue(f.adapter.failed)

    def test_survivor_exit_not_accepted_as_scheduled_outage(self):
        f = Fixture()
        f.arm()
        f.items[0]['record']['reaped'] = True
        with self.assertRaisesRegex(M.Failure, 'UNEXPECTED_EXIT'):
            f.adapter.continuity()

    def test_changed_retained_identity_refused(self):
        for mutation in ('manifest', 'handle', 'record'):
            f = Fixture()
            if mutation == 'manifest':
                f.run.manifest['mode'] = 'bft-control'
            elif mutation == 'handle':
                f.items[0]['child'] = types.SimpleNamespace(pid=100, returncode=None)
            else:
                f.items[0]['native_record']['pid'] = 999
                f.save_processes([i['native_record'] for i in f.items])
            with self.assertRaises(M.Failure):
                f.arm()
            self.assertEqual(f.signals, [])

    def test_wrong_evidence_digest_refuses_before_signal(self):
        f = Fixture()
        ref = f.reference('warmup')
        ref['sha256'] = '0' * 64
        with self.assertRaisesRegex(M.Failure, 'EVIDENCE_DIGEST'):
            f.adapter.arm(ref, f.now + 1000)
        self.assertEqual(f.signals, [])

    def test_missing_retained_history_never_relaunches_existing_key(self):
        f = Fixture()
        f.arm()
        f.close()
        f.preflight_height = 0
        with self.assertRaisesRegex(M.Failure, 'RETAINED_HISTORY_REQUIRED'):
            f.adapter.restart(f.now + 1000)
        self.assertEqual(f.launches, [])

    def test_closed_evidence_failure_retains_outage(self):
        f = Fixture()
        f.arm()
        f.fail_save = 'MEASURED_EVIDENCE_CLOSED'
        with self.assertRaises(OSError):
            f.close()
        self.assertEqual(f.launches, [])
        self.assertTrue(f.adapter.failed)

    def test_no_repeated_arm_or_restart(self):
        f = Fixture()
        f.arm()
        with self.assertRaisesRegex(M.Failure, 'ARM_ONCE'):
            f.arm()
        f.close()
        f.adapter.restart(f.now + 1000)
        with self.assertRaisesRegex(M.Failure, 'RESTART_AFTER_EVIDENCE_ONLY'):
            f.adapter.restart(f.now + 1000)
        self.assertEqual(len(f.launches), 2)

    def test_restart_handle_and_original_history_remain_bound(self):
        for mutation in ('restart', 'history', 'extra'):
            f = Fixture()
            f.arm()
            f.close()
            f.adapter.restart(f.now + 1000)
            if mutation == 'restart':
                f.items[-1]['child'] = types.SimpleNamespace(pid=201, returncode=None)
            elif mutation == 'history':
                f.items[7]['native_record']['native_signing_state_after_stop']['height'] = 0
                f.save_processes([i['native_record'] for i in f.items])
            else:
                f.S.OWNED.append(f.item('v003-node', 999))
            with self.assertRaises(M.Failure):
                f.adapter.continuity()
            self.assertTrue(f.adapter.failed)

    def test_restart_first_child_remains_owned_after_second_launch_failure(self):
        f = Fixture()
        f.arm()
        f.close()
        start = f.S.start_exec
        def fail_second(label, *args, **kwargs):
            if label == 'v003-engine':
                raise OSError('public fixture second launch failure')
            return start(label, *args, **kwargs)
        f.S.start_exec = fail_second
        with self.assertRaises(OSError):
            f.adapter.restart(f.now + 1000)
        self.assertEqual(len(f.items), 9)
        self.assertIs(f.items[-1], f.S.OWNED[-1])
        self.assertEqual(len(f.persisted), 9)
        self.assertEqual(len(f.tags), 1)
        self.assertTrue(f.adapter.failed)
        self.assertNotIn('/public/evidence/fault-events.json', f.files)

    def test_census_artifact_mutation_blocks_restart(self):
        f = Fixture()
        f.arm()
        f.now = f.adapter.cutoff_ns
        census = f.reference('census.json')
        resources = f.reference('resources.json')
        f.files['/public/evidence/census.json'] += b'changed'
        with self.assertRaisesRegex(M.Failure, 'EVIDENCE_DIGEST'):
            f.adapter.close_measurement(f.now, census, resources)
        self.assertTrue(f.adapter.failed)
        self.assertEqual(f.launches, [])


if __name__ == '__main__':
    unittest.main()
