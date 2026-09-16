"""Bounded operational regressions; these are not payment/benchmark acceptance.

Each fixture has a retained private sentinel. Only child processes created by
this test are signaled. There are no wallet, validator or network secrets.
"""
import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import uuid

ROOT = Path(__file__).resolve().parents[3]


def module(name, path):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    value = importlib.util.module_from_spec(spec)
    loader.exec_module(value)
    return value


bench = module('cec_bench_operational_test', ROOT / 'scripts/cec-bench-closed-loop.py')
lab = module('cec_lab_bench_operational_test', ROOT / 'scripts/cec-lab')


def wait_until(predicate, seconds=5):
    deadline = time.monotonic() + seconds
    while not predicate():
        if time.monotonic() >= deadline:
            raise AssertionError('bounded fixture did not reach its intended state')
        time.sleep(0.01)


class SupervisorTests(unittest.TestCase):
    def setUp(self):
        os.umask(0o077)
        self.path = ROOT / '.local' / ('bench-supervisor-test-' + uuid.uuid4().hex)
        lab.new_directory(self.path)
        lab.write_new(self.path / 'RUN-SENTINEL.json', lab.encoded({
            'schema': 'cec-operational-test-v0', 'canonical_path': str(self.path),
            'scope': 'synthetic supervisor test; no network keys'}))
        lab.new_directory(self.path / 'private')

    def test_immediate_body_failure_stops_child(self):
        with self.assertRaisesRegex(RuntimeError, 'fixture failure'):
            with bench.owned_child([sys.executable, '-c', 'import time; time.sleep(30)'],
                                   subprocess.DEVNULL, subprocess.DEVNULL) as child:
                raise RuntimeError('fixture failure')
        self.assertEqual(child.returncode, -signal.SIGKILL)
        self.assertEqual(child.cec_cleanup['live_members_after'], [])
        lab.atomic_json(self.path / 'cleanup.json', child.cec_cleanup)

    def test_exited_leader_live_helper_is_stopped_and_unrelated_child_survives(self):
        fixture = self.path / 'leader.py'
        fixture.write_text('import subprocess, sys\n'
                           'subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])\n')
        # The outside child is deliberately in a different private session.
        with bench.owned_child([sys.executable, '-c', 'import time; time.sleep(30)'],
                               subprocess.DEVNULL, subprocess.DEVNULL) as outside:
            with bench.owned_child([sys.executable, str(fixture)],
                                   subprocess.DEVNULL, subprocess.DEVNULL) as child:
                wait_until(lambda: bench.child_exited(child))
                members = bench.session_members(child.pid)
                self.assertTrue(members)
                self.assertNotIn(outside.pid, [r['pid'] for r in members])
                # WNOWAIT retained this PID, so the cleanup session cannot be
                # confused with a later process after leader exit.
                self.assertIsNone(child.returncode)
            self.assertEqual(child.returncode, 0)
            self.assertTrue(child.cec_cleanup['forced_termination'])
            self.assertEqual(child.cec_cleanup['live_members_after'], [])
            self.assertFalse(bench.child_exited(outside))
            lab.atomic_json(self.path / 'cleanup.json', child.cec_cleanup)

    def test_proc_failure_fallback_stops_owned_group_and_reports_failure(self):
        real = bench.session_members
        first = True

        def transient_error(session):
            nonlocal first
            if first:
                first = False
                raise PermissionError('synthetic proc observation failure')
            return real(session)

        with self.assertRaisesRegex(bench.Failure, 'DRIVER_SESSION_CLEANUP_ERROR'):
            with patch.object(bench, 'session_members', side_effect=transient_error):
                with bench.owned_child([sys.executable, '-c', 'import time; time.sleep(30)'],
                                       subprocess.DEVNULL, subprocess.DEVNULL) as child:
                    pass
        self.assertEqual(child.returncode, -signal.SIGKILL)
        self.assertEqual(child.cec_cleanup['live_members_after'], [])
        lab.atomic_json(self.path / 'cleanup.json', child.cec_cleanup)

    def test_first_process_record_write_failure_still_records_terminal_cleanup(self):
        fixture = self.path / 'driver.py'
        fixture.write_text('#!/usr/bin/python3\nimport time\ntime.sleep(30)\n')
        fixture.chmod(0o700)
        run = SimpleNamespace(path=self.path, manifest={'run_id': 'public-test', 'validators': []},
                              processes=lambda: [], check_process=lambda _: False)
        real_write = lab.write_new
        first = True

        def write(path, value):
            nonlocal first
            if first:
                first = False
                raise OSError('synthetic evidence failure')
            return real_write(path, value)

        with patch.object(bench, 'storage_snapshot', return_value=[]), \
                patch.object(bench, 'metrics_snapshot', return_value=[]), \
                patch.object(bench, 'cgroup_snapshot', return_value=None), \
                patch.object(lab, 'write_new', side_effect=write):
            with self.assertRaisesRegex(OSError, 'synthetic evidence failure'):
                bench.supervise(lab, run, self.path, fixture, self.path / 'unused-plan')
        value = json.loads((self.path / 'process.json').read_bytes())
        self.assertEqual(value['state'], 'TERMINAL')
        self.assertIsNotNone(value['exit_code'])
        self.assertEqual(value['cleanup']['live_members_after'], [])
        self.assertTrue((self.path / 'resources.json').is_file())

    def metric_run(self, checks):
        return SimpleNamespace(path=self.path,
            manifest={'validators': [{'operator_id': 'v000', 'api_address': '127.0.0.1:1'}],
                      'config_hash_hex': 'expected-config', 'profile_id_hex': 'expected-profile'},
            processes=lambda: [{}, {}], latest=lambda *args: {}, check_process=checks)

    def test_stopped_peer_receives_no_request_or_credential(self):
        with patch.object(lab, 'request', side_effect=AssertionError('must not contact stopped peer')), \
                patch.object(lab, 'private', side_effect=AssertionError('must not read token')):
            values = bench.metrics_snapshot(lab, self.metric_run(lambda _: False))
        self.assertIsNone(values[0]['metrics'])

    def test_wrong_context_peer_receives_only_unauthenticated_health(self):
        calls = []

        def health(address, operation, **kwargs):
            calls.append((operation, kwargs))
            self.assertNotIn('token', kwargs)
            return {'ready': True, 'config_hash_hex': 'other-config', 'profile_id_hex': 'expected-profile'}

        with patch.object(lab, 'request', side_effect=health), \
                patch.object(lab, 'private', side_effect=AssertionError('must not read token')):
            values = bench.metrics_snapshot(lab, self.metric_run(lambda _: True))
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0][0], {'operation': 'get_health'})
        self.assertIsNone(values[0]['metrics'])

    def test_peer_exit_between_health_and_metrics_does_not_forward_token(self):
        checks = iter([True, True, False])
        with patch.object(lab, 'request', return_value={
                'ready': True, 'config_hash_hex': 'expected-config', 'profile_id_hex': 'expected-profile'}) as request, \
                patch.object(lab, 'private', side_effect=AssertionError('must not read token')):
            values = bench.metrics_snapshot(lab, self.metric_run(lambda _: next(checks)))
        self.assertEqual(request.call_count, 1)
        self.assertIsNone(values[0]['metrics'])

    def test_cleanup_failure_retains_failed_terminal_result(self):
        def stop():
            raise lab.LabError('synthetic stopped-state validation failure')

        run = SimpleNamespace(stop=stop)
        result = {'status': 'PASS'}
        bench.finalize_run(lab, run, self.path, result)
        value = json.loads((self.path / 'result.json').read_bytes())
        self.assertEqual(value['status'], 'FAIL')
        self.assertEqual(value['cleanup_error'], 'LabError')
        self.assertNotIn('stopped', value)

    def test_first_outcome_write_failure_still_stops_and_cannot_report_pass(self):
        writes = 0
        stops = []
        real = lab.atomic_json

        def write(path, value):
            nonlocal writes
            writes += 1
            if writes == 1:
                raise OSError('synthetic first write failure')
            real(path, value)

        run = SimpleNamespace(stop=lambda: stops.append(True), processes=lambda: [])
        result = {'status': 'PASS'}
        with patch.object(lab, 'atomic_json', side_effect=write), \
                patch.object(bench, 'storage_snapshot', return_value=[]), \
                patch.object(bench, 'cgroup_snapshot', return_value=None):
            bench.finalize_run(lab, run, self.path, result)
        self.assertEqual(stops, [True])
        value = json.loads((self.path / 'result.json').read_bytes())
        self.assertEqual(value['status'], 'FAIL')
        self.assertEqual(value['evidence_error'], 'OSError')

    def test_termination_enters_cleanup_and_repeated_signal_does_not_interrupt_it(self):
        with patch.object(bench, 'TERMINATION_REQUESTED', None), patch.object(bench, 'CLEANUP_DEPTH', 0):
            with self.assertRaisesRegex(bench.Termination, 'EXTERNAL_TERMINATION'):
                bench.request_termination(signal.SIGTERM, None)
            self.assertEqual(bench.TERMINATION_REQUESTED, signal.SIGTERM)
            bench.request_termination(signal.SIGTERM, None)

    def test_termination_during_metrics_is_not_swallowed_as_unavailable(self):
        def terminate(*args, **kwargs):
            bench.request_termination(signal.SIGTERM, None)

        with patch.object(bench, 'TERMINATION_REQUESTED', None), \
                patch.object(bench, 'CLEANUP_DEPTH', 0), \
                patch.object(lab, 'request', side_effect=terminate) as request, \
                patch.object(lab, 'private', side_effect=AssertionError('must not read token')):
            with self.assertRaisesRegex(bench.Termination, 'EXTERNAL_TERMINATION'):
                bench.metrics_snapshot(lab, self.metric_run(lambda _: True))
        self.assertEqual(request.call_count, 1)

    def test_signal_during_run_cleanup_is_deferred_and_marks_result_failed(self):
        stops = []

        def stop():
            bench.request_termination(signal.SIGTERM, None)
            stops.append(True)
            return {'status': 'STOPPED'}

        run = SimpleNamespace(stop=stop, processes=lambda: [])
        with patch.object(bench, 'TERMINATION_REQUESTED', None), \
                patch.object(bench, 'storage_snapshot', return_value=[]), \
                patch.object(bench, 'cgroup_snapshot', return_value=None):
            bench.finalize_run(lab, run, self.path, {'status': 'PASS'})
        self.assertEqual(stops, [True])
        result = json.loads((self.path / 'result.json').read_bytes())
        self.assertEqual(result['status'], 'FAIL')
        self.assertEqual(result['termination_signal'], signal.SIGTERM)
        self.assertEqual(result['stopped'], {'status': 'STOPPED'})

    def test_finished_child_after_slow_observation_cannot_pass_deadline(self):
        fixture = self.path / 'driver.py'
        fixture.write_text('#!/usr/bin/python3\nraise SystemExit(0)\n')
        fixture.chmod(0o700)
        run = SimpleNamespace(path=self.path, manifest={'run_id': 'public-test', 'validators': []},
                              processes=lambda: [], check_process=lambda _: False)

        def metric(*args):
            time.sleep(0.03)
            return []

        with patch.object(bench, 'MAX_SECONDS', 0.01), \
                patch.object(bench, 'storage_snapshot', return_value=[]), \
                patch.object(bench, 'metrics_snapshot', side_effect=metric), \
                patch.object(bench, 'cgroup_snapshot', return_value=None):
            with self.assertRaisesRegex(bench.Failure, 'WHOLE_DRIVER_TIMEOUT'):
                bench.supervise(lab, run, self.path, fixture, self.path / 'unused-plan')
        result = json.loads((self.path / 'process.json').read_bytes())
        self.assertEqual(result['state'], 'TERMINAL')
        self.assertEqual(result['cleanup']['live_members_after'], [])

    def test_signal_during_child_cleanup_prevents_later_api_work(self):
        fixture = self.path / 'driver.py'
        fixture.write_text('#!/usr/bin/python3\nraise SystemExit(0)\n')
        fixture.chmod(0o700)
        run = SimpleNamespace(path=self.path, manifest={'run_id': 'public-test', 'validators': []},
                              processes=lambda: [], check_process=lambda _: False)
        cleanup = bench.cleanup_child

        @bench.cleanup_guard
        def terminate_during_cleanup(child, value):
            bench.request_termination(signal.SIGTERM, None)
            return cleanup(child, value)

        with patch.object(bench, 'TERMINATION_REQUESTED', None), \
                patch.object(bench, 'cleanup_child', side_effect=terminate_during_cleanup), \
                patch.object(bench, 'storage_snapshot', return_value=[]), \
                patch.object(bench, 'metrics_snapshot', return_value=[]) as metric, \
                patch.object(bench, 'cgroup_snapshot', return_value=None):
            with self.assertRaisesRegex(bench.Failure, 'EXTERNAL_TERMINATION'):
                bench.supervise(lab, run, self.path, fixture, self.path / 'unused-plan')
        self.assertEqual(metric.call_count, 1)
        result = json.loads((self.path / 'process.json').read_bytes())
        self.assertEqual(result['state'], 'TERMINAL')
        self.assertEqual(result['cleanup']['live_members_after'], [])


if __name__ == '__main__':
    unittest.main(verbosity=2)
