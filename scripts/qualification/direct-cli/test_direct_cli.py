"""Public synthetic subprocess lifecycle only; deliberately no native execution."""
import json
import os
import signal
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import direct_cli as D

HERE = Path(__file__).resolve().parent
# A caller-selected evidence base must already exist; otherwise use an isolated
# temporary base whose lifetime covers this module's public fixture tests.
_EVIDENCE_OVERRIDE = os.environ.get('CEC_DIRECT_CLI_TEST_EVIDENCE')
_EVIDENCE_TEMP = None
if _EVIDENCE_OVERRIDE is None:
    _EVIDENCE_TEMP = tempfile.TemporaryDirectory(prefix='cec-direct-cli-public-tests-')
    EVIDENCE = Path(_EVIDENCE_TEMP.name)
else:
    EVIDENCE = Path(_EVIDENCE_OVERRIDE)
    if not _EVIDENCE_OVERRIDE or not EVIDENCE.is_absolute() or not EVIDENCE.is_dir():
        raise ValueError('CEC_DIRECT_CLI_TEST_EVIDENCE must name a preexisting absolute directory')
    EVIDENCE = EVIDENCE.resolve(strict=True)


class FixtureController(D.Controller):
    def argv(self, command, extra):
        return ['/usr/bin/python3', '-B', str(HERE / 'fixture_cli.py'), self.plan['fixture_mode'], command, '--run-dir', self.plan['run_dir'], *extra]


class PublicLifecycleTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='PUBLIC-', dir=EVIDENCE)
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.run_path = self.root / 'run'
        self.run_path.mkdir()
        (self.run_path / 'PUBLIC-STATE.json').write_text(json.dumps({'active': False}))
        self.enclosure = D.Enclosure()
        self.addCleanup(self.enclosure.close_owned)
        self.plan = {'repository_root': str(self.root), 'run_dir': str(self.run_path), 'run_id': 'a' * 32, 'output_dir': str(self.root / 'records'), 'ready_report': str(self.root / 'ready'), 'stopped_report': str(self.root / 'stopped'), 'vertical': False, 'limits': {'live_seconds': 8, 'cleanup_seconds': 4, 'stage_seconds': 1, 'output_bytes': 65536}, 'resources': {'rayon_threads': 1, 'go_workers': 1}, 'fixture_mode': 'pass'}

    def run_fixture(self, mode='pass', bind=lambda _p: None):
        self.plan['fixture_mode'] = mode
        controller = FixtureController(self.plan, self.enclosure, bind)
        result = controller.run()
        self.assertEqual(result['closure']['live_owned'], [])
        for row in result['commands']:
            self.assertEqual(row['state'], 'TERMINAL')
            self.assertIsInstance(row['exit_code'], int)
            self.assertGreaterEqual(row['ended_monotonic_ns'], row['started_monotonic_ns'])
        return result

    def events(self):
        path = self.run_path / 'PUBLIC-EVENTS.txt'
        return path.read_text().splitlines() if path.exists() else []

    def test_exact_direct_cli_lifecycle_and_ready_before_stop(self):
        result = self.run_fixture()
        self.assertEqual(result['status'], 'PASS')
        self.assertEqual(self.events(), ['doctor', 'status', 'start', 'status', 'verify', 'report', 'stop', 'status', 'report'])
        self.assertTrue(json.loads((self.root / 'ready/status.json').read_text())['ready'])
        self.assertFalse(json.loads((self.root / 'stopped/status.json').read_text())['ready'])
        self.assertTrue(result['observed_process_identities'])

    def test_only_vertical_scenario_is_exposed(self):
        self.plan['vertical'] = True
        self.assertEqual(self.run_fixture()['status'], 'PASS')
        self.assertEqual(self.events()[4:6], ['scenario', 'verify'])

    def test_partial_start_failure_still_stops(self):
        result = self.run_fixture('fail_start')
        self.assertEqual(result['status'], 'FAIL')
        self.assertEqual(result['original_error']['code'], 'CLI_NONZERO_start')
        self.assertEqual(self.events(), ['doctor', 'status', 'start', 'stop', 'status', 'report'])
        row = next(x for x in result['commands'] if x['label'] == 'start')
        self.assertEqual(row['exit_code'], 9)
        self.assertIn('PUBLIC_PARTIAL_START', Path(row['stderr']['path']).read_text())

    def test_original_verify_failure_preserved_after_successful_cleanup(self):
        result = self.run_fixture('fail_verify')
        self.assertEqual(result['original_error']['code'], 'CLI_NONZERO_verify')
        self.assertEqual(result['cleanup_errors'], [])
        self.assertEqual(next(x for x in result['commands'] if x['label'] == 'verify')['exit_code'], 7)
        self.assertEqual(self.events()[-3:], ['stop', 'status', 'report'])

    def test_timeout_retains_actual_signal_exit_and_stops(self):
        self.plan['limits']['stage_seconds'] = 0.2
        result = self.run_fixture('hang_verify')
        row = next(x for x in result['commands'] if x['label'] == 'verify')
        self.assertEqual(row['failure'], 'CLI_TIMEOUT')
        self.assertLess(row['exit_code'], 0)
        self.assertEqual(self.events()[-3:], ['stop', 'status', 'report'])

    def test_term_interrupt_still_performs_owned_stop(self):
        self.plan['fixture_mode'] = 'interrupt_verify'
        controller = FixtureController(self.plan, self.enclosure, lambda _p: None)
        previous = signal.signal(signal.SIGTERM, lambda _n, _f: setattr(controller, 'interrupted', True))
        try:
            result = controller.run()
        finally:
            signal.signal(signal.SIGTERM, previous)
        self.assertEqual(result['original_error']['code'], 'CONTROLLER_INTERRUPTED')
        self.assertEqual(result['cleanup_errors'], [])
        self.assertEqual(result['closure']['live_owned'], [])
        self.assertEqual(self.events()[-3:], ['stop', 'status', 'report'])

    def test_stop_failure_closes_service_owned_daemon_and_fails(self):
        result = self.run_fixture('fail_stop')
        self.assertEqual(result['status'], 'FAIL')
        self.assertIsNone(result['original_error'])
        self.assertTrue(any(x['code'] == 'FORCED_OWNED_DESCENDANT_CLEANUP' for x in result['cleanup_errors']))
        self.assertEqual(next(x for x in result['commands'] if x['label'] == 'stop')['exit_code'], 11)

    def test_unexpected_detached_descendant_forces_cleanup_without_false_pass(self):
        result = self.run_fixture('orphan_verify')
        self.assertEqual(result['status'], 'FAIL')
        self.assertTrue(any(x['code'] == 'FORCED_OWNED_DESCENDANT_CLEANUP' for x in result['cleanup_errors']))

    def test_ready_report_failure_does_not_replace_original_error(self):
        result = self.run_fixture('fail_ready_report')
        self.assertEqual(result['original_error']['code'], 'CLI_NONZERO_ready_report')
        self.assertEqual(result['cleanup_errors'], [])
        self.assertFalse((self.root / 'ready').exists())
        self.assertTrue((self.root / 'stopped/report.json').exists())

    def test_output_bound_is_recorded_and_disk_capture_remains_bounded(self):
        self.plan['limits']['output_bytes'] = 1024
        result = self.run_fixture('flood_verify')
        row = next(x for x in result['commands'] if x['label'] == 'verify')
        self.assertEqual(row['failure'], 'CLI_OUTPUT_BOUND')
        self.assertLessEqual(Path(row['stdout']['path']).stat().st_size + Path(row['stderr']['path']).stat().st_size, 1024)

    def test_prestart_binding_rejection_never_calls_start_or_stop(self):
        def refuse(_plan):
            raise ValueError('PUBLIC_PIN_CHANGED')
        result = self.run_fixture(bind=refuse)
        self.assertEqual(result['status'], 'FAIL')
        self.assertFalse(result['owned_start_attempted'])
        self.assertEqual(result['commands'], [])
        self.assertEqual(self.events(), [])

    def test_create_only_controller_output_preserved(self):
        self.run_fixture()
        before = (self.root / 'records/RESULT.json').read_bytes()
        with self.assertRaises(FileExistsError):
            FixtureController(self.plan, self.enclosure, lambda _p: None)
        self.assertEqual(before, (self.root / 'records/RESULT.json').read_bytes())

    def test_duplicate_json_rejected(self):
        path = self.root / 'duplicate.json'
        path.write_text('{"status":"PASS","status":"FAIL"}')
        with self.assertRaisesRegex(ValueError, 'DUPLICATE_JSON'):
            D.parsed(path)


class PublicBindingTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='PUBLIC-BIND-', dir=EVIDENCE)
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.root = self.base / 'repo'
        self.run = self.root / '.local/fresh'
        (self.run / 'bin').mkdir(parents=True)
        self.run.chmod(0o700)
        self.evidence = self.base / 'cec-support/evidence'
        self.evidence.mkdir(parents=True)
        self.sources = {}
        for name in D.SOURCE_REQUIRED:
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text('PUBLIC SOURCE ONLY\n')
            self.sources[name] = D.digest(path)
        self.images = {}
        for role, name in [('generator', 'cec-lab'), ('driver', 'cec-lab-driver.py'), *[(x, x) for x in ['node', 'wallet', 'engine', 'helper', 'engine_guard']]]:
            path = self.run / 'bin' / name
            path.write_bytes((self.root / 'scripts/cec-lab').read_bytes() if role == 'driver' else b'\x7fELF PUBLIC NONEXECUTED METADATA FIXTURE')
            self.images[role] = {'file': 'bin/' + name, 'sha256': D.digest(path)}
        sentinel = {'schema': 'cec-lab-run-v0', 'run_id': 'a' * 32, 'canonical_path': str(self.run)}
        self.store(self.run / 'RUN-SENTINEL.json', sentinel)
        manifest = {'schema': 'cec-lab-manifest-v0', 'run_id': 'a' * 32, 'canonical_path': str(self.run), 'sentinel_sha256': D.digest(self.run / 'RUN-SENTINEL.json'), 'mode': 'cec', 'validators': [{}] * 4, 'binaries': self.images, 'driver_sha256': self.sources['scripts/cec-lab']}
        self.store(self.run / 'manifest.json', manifest)
        (self.run / 'manifest.sha256').write_text(D.digest(self.run / 'manifest.json') + '\n')
        self.store(self.run / 'processes.json', {'run_id': 'a' * 32, 'manifest_sha256': D.digest(self.run / 'manifest.json'), 'processes': []})
        init = {'status': 'INITIALIZED', 'run_id': 'a' * 32, 'run_directory': str(self.run)}
        self.store(self.evidence / 'init-result.json', init)
        (self.evidence / 'init.log').write_text(json.dumps(init) + '\n')
        command = [str(self.run / 'bin/cec-lab'), 'init', '--run-dir', str(self.run)]
        for flag, role in [('--generator', 'generator'), ('--node', 'node'), ('--wallet', 'wallet'), ('--engine', 'engine'), ('--helper', 'helper')]:
            command += [flag, str(self.run / self.images[role]['file'])]
        self.store(self.evidence / 'init.json', {'state': 'TERMINAL', 'exit_code': 0, 'timed_out': False, 'command': command, 'cwd': str(self.root), 'log_sha256': D.digest(self.evidence / 'init.log')})
        self.plan = {'schema': D.SCHEMA, 'controller_sha256': D.digest(HERE / 'direct_cli.py'), 'repository_root': str(self.root), 'source_commit': 'b' * 40, 'source_tree': 'c' * 40, 'source_files_sha256': self.sources, 'run_dir': str(self.run), 'run_id': 'a' * 32, 'manifest': self.ref(self.run / 'manifest.json'), 'sentinel': self.ref(self.run / 'RUN-SENTINEL.json'), 'initialization_result': self.ref(self.evidence / 'init-result.json'), 'initialization_record': self.ref(self.evidence / 'init.json'), 'images': self.images, 'driver_sha256': self.sources['scripts/cec-lab'], 'ready_report': str(self.evidence / 'ready'), 'stopped_report': str(self.evidence / 'stopped'), 'output_dir': str(self.evidence / 'records'), 'vertical': False, 'limits': {'live_seconds': 120, 'cleanup_seconds': 60, 'stage_seconds': 60, 'output_bytes': 65536}, 'resources': {'cpus': sorted(__import__('os').sched_getaffinity(0)), 'memory_bytes': 3 * 1024**3, 'rayon_threads': 1, 'go_workers': 1}}
        self.adopt()

    def store(self, path, value):
        path.write_text(json.dumps(value))

    def ref(self, path):
        return {'path': str(path), 'sha256': D.digest(path)}

    def adopt(self):
        self.store(self.evidence / 'review.json', {'schema': 'cec-direct-cli-run-review-v1', 'state': 'APPROVED_FOR_FRESH_CLI_LIFECYCLE', 'plan_body_sha256': D.plan_body_sha256(self.plan)})
        self.plan['review_adoption'] = self.ref(self.evidence / 'review.json')

    def load(self):
        path = self.evidence / 'plan.json'
        self.store(path, self.plan)
        with patch.object(D.subprocess, 'check_output', side_effect=lambda command, **_kw: ('b' if command[-1] == 'HEAD' else 'c') * 40 + '\n'):
            return D.load_plan(path, D.digest(path))

    def test_complete_reviewed_public_binding_without_native_execution(self):
        self.assertEqual(self.load(), self.plan)

    def test_changed_resources_require_new_exact_review(self):
        self.plan['resources']['rayon_threads'] = 2
        with self.assertRaisesRegex(ValueError, 'EXACT_REVIEWED_PLAN_BODY'):
            self.load()

    def test_changed_frozen_driver_rejected(self):
        (self.run / 'bin/cec-lab-driver.py').write_text('CHANGED PUBLIC SOURCE')
        with self.assertRaisesRegex(ValueError, 'IMAGE_PIN'):
            self.load()

    def test_initialization_result_must_be_actual_log_result(self):
        (self.evidence / 'init.log').write_text('{"status":"NOT_INITIALIZED"}\n')
        record = D.parsed(self.evidence / 'init.json')
        record['log_sha256'] = D.digest(self.evidence / 'init.log')
        self.store(self.evidence / 'init.json', record)
        self.plan['initialization_record'] = self.ref(self.evidence / 'init.json')
        self.adopt()
        with self.assertRaisesRegex(ValueError, 'INITIALIZATION_RESULT_LOG_JOIN'):
            self.load()

    def test_used_run_process_history_rejected(self):
        processes = D.parsed(self.run / 'processes.json')
        processes['processes'] = [{'public_previous_process': True}]
        self.store(self.run / 'processes.json', processes)
        with self.assertRaisesRegex(ValueError, 'NEW_RUN_NO_PROCESS_HISTORY'):
            self.load()

    def test_unrecognized_exec_surface_not_accepted(self):
        self.plan['command'] = ['/usr/bin/true']
        self.adopt()
        with self.assertRaisesRegex(ValueError, 'CLOSED_PLAN_SCHEMA'):
            self.load()


if __name__ == '__main__':
    unittest.main(verbosity=2)
