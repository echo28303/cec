"""Public coordinator ownership joins and late lease failure regressions.

No native image, key, network workload or private run is used. Structural
negative cases complement the real public-child export regression in the
retained independent review. Run under the canonical RAM-only recorder.
"""
import contextlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]
spec = importlib.util.spec_from_file_location('closeout_review', Path(__file__).with_name('namespace_coordinator_review.py'))
R = importlib.util.module_from_spec(spec)
spec.loader.exec_module(R)
K = R.K


def fixture():
    child = SimpleNamespace(pid=700, returncode=0, cec_accounting_index=0)
    item = {'child': child,
            'native_record': {'pid': 700, 'start_ticks': '400', 'kind': 'node',
                              'terminal': 'EXIT_OBSERVED', 'exit_code': 0},
            'record': {'pid': 700, 'start_ticks': 400, 'reaped': True,
                       'identity_absent': True, 'exit_code': 0}}
    row = {'pid': 700, 'start_ticks': 400, 'role': 'node', 'terminal': 'WAIT4_REAPED', 'exit_code': 0}
    accounting = SimpleNamespace(rows=[row], handles={0: child})
    return item, row, accounting, K.OwnedRun(None, None, [item], accounting)


def lease_worker(directory, fault='lease'):
    original_join = R.F.PublicJoin
    events = []
    def instrumented(path):
        join = original_join(path)
        original_lease, original_finish = join.S.lease, join.A.LifecycleAccounting.finish
        @contextlib.contextmanager
        def lease(run):
            with original_lease(run) as held:
                yield held
            events.append('lease-released')
            if fault == 'lease':
                raise K.Refused('PUBLIC_LATE_LEASE_FAILURE')
        def finish(accounting):
            events.append('accounting-finished')
            if 'lease-released' not in events:
                raise AssertionError('ACCOUNTING_BEFORE_LEASE_RELEASE')
            return original_finish(accounting)
        join.S.lease = lease
        join.A.LifecycleAccounting.finish = finish
        if fault == 'swap':
            def missing_swap(*args):
                raise ValueError('PUBLIC_FINAL_SWAP_UNAVAILABLE')
            join.A.load_ram_only = lambda: SimpleNamespace(zero_swap_snapshot=missing_swap)
        return join
    with patch.object(R.F, 'PublicJoin', instrumented):
        value = R.cleanup_worker(directory, 'cleanup-control')
    value['lease_events'] = events
    return value


class CoordinatorCloseout(unittest.TestCase):
    def reject(self, mutate, code):
        item, row, accounting, owner = fixture()
        state = SimpleNamespace(OWNED=[item])
        mutate(item, row, accounting, state)
        with patch.object(K, 'S', state), self.assertRaisesRegex(K.Refused, '^' + code + '$'):
            owner.observations()

    def test_structural_terminal_join(self):
        item, row, accounting, owner = fixture()
        with patch.object(K, 'S', SimpleNamespace(OWNED=[item])):
            self.assertEqual(owner.observations(), [{'pid': 700, 'start_ticks': '400', 'kind': 'node',
                                                    'terminal': 'OWNED_CHILD_REAPED', 'exit_code': 0}])

    def test_unretained_child_refused(self):
        self.reject(lambda i, r, a, s: s.OWNED.clear(), 'RETAINED_NATIVE_HANDLE')

    def test_wrong_accounting_handle_refused(self):
        self.reject(lambda i, r, a, s: a.handles.update({0: object()}), 'NATIVE_ACCOUNTING_HANDLE')

    def test_wrong_start_identity_refused(self):
        self.reject(lambda i, r, a, s: r.update(start_ticks=401), 'NATIVE_ACCOUNTING_IDENTITY')

    def test_wrong_role_refused(self):
        self.reject(lambda i, r, a, s: r.update(role='engine'), 'NATIVE_ACCOUNTING_IDENTITY')

    def test_conflicting_exit_refused(self):
        self.reject(lambda i, r, a, s: r.update(exit_code=7), 'NATIVE_ACCOUNTING_TERMINAL')

    def test_unreaped_runtime_refused(self):
        self.reject(lambda i, r, a, s: i['record'].update(reaped=False), 'NATIVE_ACCOUNTING_TERMINAL')

    def test_missing_wait_refused(self):
        self.reject(lambda i, r, a, s: r.update(terminal='MISSING_WAIT'), 'NATIVE_ACCOUNTING_TERMINAL')

    def test_missing_native_terminal_refused(self):
        self.reject(lambda i, r, a, s: i['native_record'].pop('terminal'), 'NATIVE_ACCOUNTING_TERMINAL')

    def test_late_lease_failure_is_persisted_after_cleanup_without_masking_body(self):
        with tempfile.TemporaryDirectory(prefix='public-late-lease-', dir=ROOT / '.local') as directory:
            result = subprocess.run([sys.executable, '-I', '-B', str(Path(__file__).resolve()),
                                     '--worker', directory], capture_output=True, timeout=15)
            self.assertEqual(result.returncode, 0, result.stderr.decode())
            value = json.loads(result.stdout.splitlines()[-1])
            print('PUBLIC_LATE_LEASE_OBSERVATION ' + json.dumps(value), flush=True)
            self.assertEqual(value['execute_exit'], 1)
            persisted = value['persisted']
            self.assertEqual(persisted['status'], 'FAIL')
            self.assertEqual(persisted['failure_code'], 'PUBLIC_BODY_FAILURE')
            self.assertIn('PUBLIC_LATE_LEASE_FAILURE', persisted['cleanup_failure_codes'])
            self.assertFalse(persisted['namespace_lease_released'])
            self.assertEqual(persisted['swap_after'], {'max_bytes': 0, 'current_bytes': 0, 'peak_bytes': 0,
                                                      'events': {'high': 0, 'max': 0, 'fail': 0}})
            self.assertEqual(value['lease_events'][0], 'lease-released')
            self.assertEqual(value['pre_rescue']['remaining_children'], [])
            self.assertEqual(value['pre_rescue']['descriptors_open'], [])
            self.assertTrue(value['pre_rescue']['accounting_complete'])

    def test_missing_final_swap_evidence_stays_failed_after_other_cleanup(self):
        with tempfile.TemporaryDirectory(prefix='public-final-swap-', dir=ROOT / '.local') as directory:
            result = subprocess.run([sys.executable, '-I', '-B', str(Path(__file__).resolve()),
                                     '--swap-worker', directory], capture_output=True, timeout=15)
            self.assertEqual(result.returncode, 0, result.stderr.decode())
            value = json.loads(result.stdout.splitlines()[-1])
            persisted = value['persisted']
            self.assertEqual(value['execute_exit'], 1)
            self.assertEqual(persisted['status'], 'FAIL')
            self.assertEqual(persisted['failure_code'], 'PUBLIC_BODY_FAILURE')
            self.assertIn('RAM_ONLY_FINAL_OBSERVATION_FAILED', persisted['cleanup_failure_codes'])
            self.assertIsNone(persisted['swap_after'])
            self.assertEqual(value['pre_rescue']['remaining_children'], [])
            self.assertEqual(value['pre_rescue']['descriptors_open'], [])


if __name__ == '__main__':
    if len(sys.argv) == 3 and sys.argv[1] == '--worker':
        print(json.dumps(lease_worker(Path(sys.argv[2]))), flush=True)
    elif len(sys.argv) == 3 and sys.argv[1] == '--swap-worker':
        print(json.dumps(lease_worker(Path(sys.argv[2]), 'swap')), flush=True)
    else:
        unittest.main(verbosity=2)
