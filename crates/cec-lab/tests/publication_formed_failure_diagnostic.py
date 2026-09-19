#!/usr/bin/env python3
"""Public retained-failure regressions; no network or private runtime input."""
import contextlib
import importlib.util
import json
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[3]
SPEC = importlib.util.spec_from_file_location('formed_failure_diagnostic', ROOT/'scripts/ironwood-formed-withholding.py')
F = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(F)


@contextlib.contextmanager
def composed(error=None, *, late=False, save_error=None, close_error=None):
    runtime = SimpleNamespace(PLAN={'plan_sha256':'a'*64, 'resources':{},
        'input':{'run':'/public/run'}}, DIRECTORY=Path('/public'), OWNED=[],
        now_ns=lambda:100, new_file=mock.Mock(), begin_cleanup=mock.Mock(),
        close_all=mock.Mock(return_value=[]), closed_census=mock.Mock(return_value={}),
        mod=lambda _:SimpleNamespace(checked_resources=lambda _:{}), encoded=F.encoded,
        read=lambda *_:b'{}', RESULT_LIMIT=65536, save=mock.Mock(side_effect=save_error))
    phases = SimpleNamespace(close_failures=[])
    phase_context = mock.MagicMock()
    phase_context.__enter__.return_value = phases
    phase_context.close_failures = []
    coordinator = SimpleNamespace(client=None, stopped=True, forwarders={},
        times={'closed':99 if late else 101}, execute=mock.Mock(side_effect=error, return_value={'native':'public'}))
    with contextlib.ExitStack() as stack:
        stack.enter_context(mock.patch.object(F, 'S', runtime))
        stack.enter_context(mock.patch.object(F, 'FormedPhases', return_value=phase_context))
        stack.enter_context(mock.patch.object(F, 'NativeCoordinator', return_value=coordinator))
        if close_error is not None:
            runtime.close_all.side_effect = close_error
        yield runtime, lambda:F.compose_topology({'process':{},'clock':{},'cgroup':'public',
            'controller_sha256':'b'*64}, {}, {})


class FailureDiagnosticTests(unittest.TestCase):
    def test_former_failure_is_retained_and_original_exception_rethrown(self):
        original = F.Failure('F01_FORMER_DROPPED_CAPABILITIES')
        with composed(original) as (runtime, call):
            with self.assertRaises(F.Failure) as raised:call()
            self.assertIs(raised.exception, original)
            result = runtime.save.call_args.args[1]
            self.assertEqual(result['status'], 'FAIL')
            self.assertEqual(result['primary_failure']['code'], 'F01_FORMER_DROPPED_CAPABILITIES')
            self.assertEqual(result['primary_failure']['schema'], 'cec-formed-failure-diagnostic-v1')

    def test_secondary_cleanup_does_not_replace_primary(self):
        original = F.Failure('F01_FORMER_DROPPED_CAPABILITIES')
        with composed(original, close_error=OSError('PUBLIC_SECRET_SENTINEL')) as (runtime, call):
            with self.assertRaises(F.Failure) as raised:call()
            self.assertIs(raised.exception, original)
            result = runtime.save.call_args.args[1]
            self.assertEqual(result['primary_failure']['code'], 'F01_FORMER_DROPPED_CAPABILITIES')
            self.assertEqual(result['primary_failure']['secondary_count'], 1)
            self.assertNotIn('PUBLIC_SECRET_SENTINEL', json.dumps(result))

    def test_final_deadline_failure_is_retained_before_closeout(self):
        with composed(late=True) as (runtime, call):
            with self.assertRaisesRegex(F.Failure, '^F01_COORDINATOR_CLOSE_DEADLINE$'):call()
            result = runtime.save.call_args.args[1]
            self.assertEqual(result['status'], 'FAIL')
            self.assertEqual(result['primary_failure']['code'], 'F01_COORDINATOR_CLOSE_DEADLINE')

    def test_success_closeout_has_no_diagnostic_or_schema_change(self):
        with composed() as (runtime, call):
            result = call()
            self.assertEqual(result['native'], 'public')
            closeout = runtime.save.call_args.args[1]
            self.assertEqual(closeout['status'], 'CLOSED_NATIVE_COLLECTION')
            self.assertNotIn('primary_failure', closeout)
            self.assertEqual(closeout['schema'], 'cec-formed-entry-closeout-v1')

    def test_save_failure_preserves_original(self):
        original = F.Failure('F01_FORMER_DROPPED_CAPABILITIES')
        with composed(original, save_error=OSError('PUBLIC_SECRET_SENTINEL')) as (_, call):
            with self.assertRaises(F.Failure) as raised:call()
            self.assertIs(raised.exception, original)

    def test_diagnostic_construction_failure_preserves_original(self):
        original = F.Failure('F01_FORMER_DROPPED_CAPABILITIES')
        with composed(original) as (runtime, call), \
                mock.patch.object(F, 'failure_diagnostic', side_effect=OSError('PUBLIC_SECRET_SENTINEL')):
            with self.assertRaises(F.Failure) as raised:call()
            self.assertIs(raised.exception, original)
            row = runtime.save.call_args.args[1]
            self.assertEqual(row['primary_failure']['code'], 'F01_DIAGNOSTIC_UNAVAILABLE')
            self.assertIn('PRIMARY_DIAGNOSTIC_FAILED', row['secondary_failures'])
            self.assertNotIn('PUBLIC_SECRET_SENTINEL', json.dumps(row))

    def test_exception_property_trap_cannot_replace_primary(self):
        class Trap(OSError):
            def __getattribute__(self, name):
                if name == 'errno':raise ValueError('PUBLIC_SECRET_SENTINEL')
                return super().__getattribute__(name)
        original = Trap()
        with composed(original) as (runtime, call):
            with self.assertRaises(Trap) as raised:call()
            self.assertIs(raised.exception, original)
            self.assertEqual(runtime.save.call_args.args[1]['primary_failure']['code'],
                'F01_DIAGNOSTIC_UNAVAILABLE')

    def test_readonly_secondary_metadata_cannot_replace_primary(self):
        class Trap(Exception):
            def __setattr__(self, name, value):
                if name == 'cec_formed_secondary_failures':raise TypeError('PUBLIC_SECRET_SENTINEL')
                super().__setattr__(name, value)
        original = Trap()
        self.assertIs(F.secondary(original, OSError('PUBLIC_SECRET_SENTINEL')), original)

    def test_arbitrary_failure_messages_are_not_emitted(self):
        for error in (F.Failure('PUBLIC_SECRET_SENTINEL'), F.Failure('F01_UNLISTED_SECRET'),
                      F.Failure('F01_FORMER_DROPPED_CAPABILITIES', 'PUBLIC_SECRET_SENTINEL'),
                      ValueError('PUBLIC_SECRET_SENTINEL')):
            value = F.failure_diagnostic(error)
            encoded = json.dumps(value)
            self.assertNotIn('PUBLIC_SECRET_SENTINEL', encoded)
            self.assertNotIn('F01_UNLISTED_SECRET', encoded)
            self.assertIsNone(value['location'])

    def test_exception_string_conversion_never_runs(self):
        class Trap(Exception):
            def __str__(self):raise AssertionError('must not format an exception')
        self.assertEqual(F.failure_diagnostic(Trap())['code'], 'F01_INTERNAL_FAILURE')
        self.assertEqual(F.failure_diagnostic(KeyboardInterrupt())['code'], 'F01_INTERRUPTED')

    def test_errno_is_bounded_and_paths_are_absent(self):
        for number, expected in ((13,13), (-1,None), (4096,None), (True,None)):
            error = OSError(number, 'PUBLIC_SECRET_SENTINEL', '/public/secret-placeholder')
            row = F.failure_diagnostic(error)
            self.assertEqual(row['errno'], expected)
            self.assertNotIn('PUBLIC_SECRET_SENTINEL', json.dumps(row))
            self.assertNotIn('secret-placeholder', json.dumps(row))

    def test_location_uses_only_known_module_and_integer_line(self):
        try:F.coordinator_b64(None, 8)
        except F.Failure as error:row = F.failure_diagnostic(error)
        self.assertEqual(row['location']['module'], 'formed-controller')
        self.assertIs(type(row['location']['line']), int)
        self.assertGreater(row['location']['line'], 0)
        self.assertNotIn(str(ROOT), json.dumps(row))


if __name__ == '__main__':
    unittest.main()
