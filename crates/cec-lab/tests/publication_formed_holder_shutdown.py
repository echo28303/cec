#!/usr/bin/env python3
"""Actual ordinary helper processes; public coordinator data, no native network."""
import contextlib
import importlib.util
import json
import os
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[3]
spec = importlib.util.spec_from_file_location('holder_close_environment', ROOT / 'crates/cec-lab/tests/publication_formed_withholding_orchestration.py')
O = importlib.util.module_from_spec(spec)
spec.loader.exec_module(O)
F, S = O.F, O.S
CHILDREN = []

PROGRAM = '''import json,signal,sys
signal.signal(signal.SIGTERM,lambda *_:sys.exit(1))
print('{"ready":true}',flush=True)
for line in sys.stdin:
 request=json.loads(line)
 if request=={'op':'stop'}:
  print(json.dumps({'status':'WRONG' if sys.argv[1]=='bad-ack' else 'STOPPED'}),flush=True)
  sys.exit(1 if sys.argv[1]=='bad-exit' else 0)
 sys.exit(2)
'''


class HolderShutdownTests(unittest.TestCase):
    @contextlib.contextmanager
    def composed(self, mode='normal', *, primary=None, call_error=None):
        with O.environment() as (run, freeze, directory), contextlib.ExitStack() as stack:
            S.CONTRACT.child_limit = 16
            stack.enter_context(mock.patch.object(S, 'CLEANING', False))
            stack.enter_context(mock.patch.object(S, 'CLEANUP_UNTIL_NS', None))
            items, calls = [], []
            original_call = S.call
            def call(item, op, seconds):
                calls.append(item['record']['label'])
                if call_error is not None and len(calls) == 1:
                    raise call_error
                return original_call(item, op, seconds)
            stack.enter_context(mock.patch.object(S, 'call', side_effect=call))
            real_mod = S.mod
            stack.enter_context(mock.patch.object(S, 'mod', side_effect=lambda name:
                SimpleNamespace(checked_resources=lambda _: {}) if name == 'forwarder' else real_mod(name)))
            def constructor(freeze, phases, holders, descriptors):
                def execute():
                    for i, role in enumerate(S.ROLES):
                        item = S.retain('holder-' + role,
                                        [sys.executable, '-I', '-B', '-c', PROGRAM, mode if i == 0 else 'normal'],
                                        interactive=True)
                        items.append(item)
                        self.assertEqual(item['line'].receive(2), {'ready': True})
                        holders[role] = item
                    if primary is not None:
                        raise primary
                    return {'scope': 'PUBLIC_COORDINATOR_ONLY'}
                return SimpleNamespace(client=None, stopped=True, forwarders={}, items=[], run=run,
                                       times={'closed': S.now_ns() + 30 * F.NS}, execute=execute)
            phases = mock.MagicMock()
            phases.close_failures = []
            stack.enter_context(mock.patch.object(F, 'NativeCoordinator', side_effect=constructor))
            stack.enter_context(mock.patch.object(F, 'FormedPhases', return_value=phases))
            invoke = lambda: F.compose_topology({'process': {}, 'clock': {}, 'cgroup': 'public',
                                                 'controller_sha256': O.H(2)}, {}, freeze)
            try:
                yield invoke, items, calls, directory
            finally:
                S.close_all()
                for item in items:
                    row = item['record']
                    self.assertTrue(row['reaped'] and row['identity_absent'])
                    self.assertFalse(Path('/proc', str(row['pid'])).exists())
                    CHILDREN.append({k: row[k] for k in ('pid', 'start_ticks', 'exit_code', 'reaped', 'identity_absent', 'signals')})

    def test_success_stops_all_five_holders_by_protocol_without_signals(self):
        with self.composed() as (invoke, items, calls, directory):
            self.assertEqual(invoke()['scope'], 'PUBLIC_COORDINATOR_ONLY')
            self.assertEqual([i['record']['exit_code'] for i in items], [0] * 5)
            self.assertEqual(calls, ['holder-' + role for role in S.ROLES])
            self.assertTrue(all(i['record']['signals'] == [] for i in items))
            final = json.loads((directory / 'formed-entry-closeout-private.json').read_bytes())
            self.assertEqual(final['status'], 'CLOSED_NATIVE_COLLECTION')

    def test_wrong_ack_refuses_success_but_other_holders_still_stop(self):
        with self.composed('bad-ack') as (invoke, items, calls, directory):
            with self.assertRaisesRegex(F.Failure, '^F01_ENTRY_HOLDER_STOP$'):
                invoke()
            self.assertEqual(len(calls), 5)
            self.assertTrue(all(i['record']['exit_code'] == 0 for i in items[1:]))
            final = json.loads((directory / 'formed-entry-closeout-private.json').read_bytes())
            self.assertEqual(final['status'], 'FAIL')
            self.assertIn('HOLDER_CLOSEOUT_FAILED', final['secondary_failures'])

    def test_ack_cannot_hide_a_nonzero_terminal_exit(self):
        with self.composed('bad-exit') as (invoke, items, calls, directory):
            with self.assertRaisesRegex(F.Failure, '^F01_ORDINARY_OWNED_EXIT$'):
                invoke()
            self.assertEqual(len(calls), 5)
            self.assertEqual([i['record']['exit_code'] for i in items], [1, 0, 0, 0, 0])
            self.assertEqual(json.loads((directory / 'formed-entry-closeout-private.json').read_bytes())['status'], 'FAIL')

    def test_call_error_does_not_skip_other_holders_or_generic_cleanup(self):
        original = OSError('PUBLIC_CALL_FAILURE')
        with self.composed(call_error=original) as (invoke, items, calls, directory):
            with self.assertRaises(OSError) as caught:
                invoke()
            self.assertIs(caught.exception, original)
            self.assertEqual(len(calls), 5)
            self.assertEqual([i['record']['exit_code'] for i in items], [1, 0, 0, 0, 0])
            self.assertTrue(all(i['record']['reaped'] for i in items))

    def test_failed_execution_keeps_original_and_uses_existing_owned_cleanup(self):
        original = F.Failure('PUBLIC_INCOMPLETE_NATIVE')
        with self.composed(primary=original) as (invoke, items, calls, directory):
            with self.assertRaises(F.Failure) as caught:
                invoke()
            self.assertIs(caught.exception, original)
            self.assertEqual(calls, [])
            self.assertEqual([i['record']['exit_code'] for i in items], [1] * 5)
            self.assertEqual(json.loads((directory / 'formed-entry-closeout-private.json').read_bytes())['status'], 'FAIL')


if __name__ == '__main__':
    assert os.sched_getaffinity(0) == set(range(16, 20))
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(HolderShutdownTests)
    assert suite.countTestCases() == 5
    if sys.argv[1:] == ['counterexample']:
        suite = unittest.TestSuite([HolderShutdownTests('test_success_stops_all_five_holders_by_protocol_without_signals')])
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    print(json.dumps({'schema': 'cec-public-holder-closeout-tests-v1', 'tests': result.testsRun, 'children': CHILDREN}, sort_keys=True))
    raise SystemExit(0 if result.wasSuccessful() and not result.skipped else 1)
