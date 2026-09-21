"""Ordinary W07 accounting components using actual public Python children/wait4.

No native daemon, namespace, signing or benchmark qualification. The clock is
advanced by 150 seconds only in this fixture so finite-event ordering can be
checked without pretending that a real measured W07 interval has elapsed.
Run through this checkout's cec-ram-only.py wrapper.
"""
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]
spec = importlib.util.spec_from_file_location('w07_accounting', ROOT / 'scripts/cec-bench-concurrent.py')
B = importlib.util.module_from_spec(spec)
spec.loader.exec_module(B)


SWAP_OBSERVATIONS = []


def observe_swap(children, phase):
    observed = []
    for pid in [os.getpid()] + [child.pid for child in children if child.returncode is None]:
        status = Path(f'/proc/{pid}/status').read_text()
        values = [int(line.split()[1]) for line in status.splitlines() if line.startswith('VmSwap:')]
        # A not-yet-reaped terminal child has no address space and no VmSwap
        # field; the accounting terminal census still retains its real usage.
        if not values:
            assert any(line.startswith('State:') and 'Z (zombie)' in line for line in status.splitlines())
        else:
            assert values == [0], (pid, values)
            observed.extend(values)
    SWAP_OBSERVATIONS.append({'phase': phase, 'address_spaces_observed': len(observed),
                              'swap_kib': observed})


class Fixture:
    def __init__(self, test, mode='cec'):
        self.mode, self.children, self.original, self.offset = mode, [], [], 0
        self.temp = tempfile.TemporaryDirectory()
        test.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name)
        real_clock = time.monotonic_ns
        self.clock = lambda: real_clock() + self.offset
        self.patched = patch.object(B.time, 'monotonic_ns', self.clock)
        self.patched.start()
        test.addCleanup(self.patched.stop)
        self.account = B.LifecycleAccounting().__enter__()
        test.addCleanup(self.cleanup)
        for kind in ('node', 'engine'):
            for index in range(4):
                self.original.append(self.spawn(kind, index))
        self.cap = B.W07ExpectedGenerations(self.account, run_id='public-w07', mode=mode,
            workload='W07', plan_version='cec-concurrent-load-plan-v3', original=self.original,
            event_directory=self.directory)
        self.driver = self.spawn('driver', None)
        observe_swap(self.children, 'before')

    def spawn(self, kind, index):
        child = subprocess.Popen([sys.executable, '-I', '-B', '-c',
            'import signal,sys;signal.alarm(10);sys.stdin.buffer.read()'],
            stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.children.append(child)
        self.account.tag(child, kind, index)
        row = self.account.rows[child.cec_accounting_index]
        record = {'operator': None if index is None else f'v{index:03d}', 'kind': kind,
            'pid': child.pid, 'start_ticks': str(row['start_ticks']), 'terminal': None}
        return record, child

    def stop(self, pair):
        record, child = pair
        if child.stdin is not None and not child.stdin.closed:
            child.stdin.close()
        code = child.wait(timeout=4)
        record.update(terminal='EXIT_OBSERVED', exit_code=code)
        return code

    def cleanup(self):
        try:
            observe_swap(self.children, 'before_cleanup')
            for child in self.children:
                if child.stdin is not None and not child.stdin.closed:
                    child.stdin.close()
            for child in self.children:
                child.wait(timeout=4)
        finally:
            self.account.__exit__(None, None, None)
            observe_swap([], 'after')

    def event(self, name, **fields):
        event = {'sequence': len(self.cap.events), 'event': name, 'run_id': 'public-w07',
            'mode': self.mode, 'at_ns': self.clock(), **fields}
        return self.publish(event)

    def publish(self, event, digest=None):
        raw = json.dumps(event, sort_keys=True).encode()
        path = self.directory / f"w07-fault-event-{event['sequence']:02d}.json"
        path.write_bytes(raw)
        path.chmod(0o600)
        self.cap.accept_event(event, digest or hashlib.sha256(raw).hexdigest())
        return event

    def measure(self):
        self.event('STOP_INTENT', victim_operator='v003', affected_processes=['engine', 'node'])
        for kind in ('engine', 'node'):
            pair = next(p for p in self.original if p[0]['operator'] == 'v003' and p[0]['kind'] == kind)
            assert self.stop(pair) == 0
            self.event('PROCESS_STOPPED', label='v003-' + kind, exit_code=0)
        start = self.clock()
        self.event('MEASUREMENT_READY', start_ns=start, cutoff_ns=start + 150_000_000_000)

    def closed(self):
        self.measure()
        self.offset += 150_000_000_000
        self.event('MEASURED_EVIDENCE_CLOSED', cutoff_ns=self.cap.cutoff_ns,
            census={'path': 'census.json', 'sha256': 'ab' * 32},
            terminal_resources={'path': 'resources.json', 'sha256': 'cd' * 32})
        self.event('RESTART_INTENT', excluded_from_measurement=True)

    def restart(self):
        self.closed()
        for kind in ('node', 'engine'):
            pair = self.spawn(kind, 3)
            self.cap.bind_restart(*pair)
            self.event('PROCESS_RESTARTED', label='v003-' + kind, excluded_from_measurement=True)
        self.event('RESTART_READY', excluded_from_measurement=True)

    def census(self):
        def alive(record):
            return self.account.rows[next(c.cec_accounting_index for c in self.children
                if c.pid == record['pid'])]['terminal'] == 'LIVE'
        return self.cap.measurement_census([p[0] for p in self.original], alive)


class Accounting(unittest.TestCase):
    def test_original_diagnostic_default_rejects_restart_roles(self):
        f = Fixture(self)
        f.account.require_primary_roles()
        self.assertEqual(f.account.issues, set())
        f.restart()
        f.account.require_primary_roles()
        self.assertEqual(f.account.issues, {'ACCOUNTING_PRIMARY_ROLE_CENSUS_INCOMPLETE'})

    def test_both_modes_exact_generation_census_and_actual_wait4(self):
        # Independent contexts restore Popen/subreaper before the next mode.
        for mode in ('cec', 'bft-control'):
            with self.subTest(mode=mode):
                f = Fixture(self, mode)
                f.restart()
                f.account.require_primary_roles(w07=f.cap)
                self.assertEqual(f.account.issues, set())
                frozen = copy.deepcopy(f.cap.stopped)
                for pair in f.original:
                    f.stop(pair)
                for binding in f.cap.restarts:
                    f.stop((binding['record'], binding['child']))
                f.stop(f.driver)
                rows = [b['record'] for b in f.cap.original + f.cap.restarts]
                result = {'owned_network_children': rows, 'run_id': 'public-w07', 'mode': mode, 'status': 'PASS'}
                identities, missing = B.network_closeout_identities(rows, result, w07=f.cap)
                self.assertEqual(len(identities), 10)
                self.assertEqual(missing, [])
                self.assertEqual(f.cap.stopped, frozen)
                final = f.account.finish()
                self.assertTrue(final['complete'], final['reason_codes'])
                self.assertEqual(len(final['direct_children']), 11)
                self.assertTrue(all(r['rusage'] is not None for r in final['direct_children']))
                self.assertGreater(sum(r['rusage']['user_cpu_usec'] + r['rusage']['system_cpu_usec']
                                       for r in final['direct_children']), 0)
                self.doCleanups()

    def test_measurement_six_live_two_retained_terminal_null_samples_both_modes(self):
        for mode in ('cec', 'bft-control'):
            with self.subTest(mode=mode):
                f = Fixture(self, mode)
                f.measure()
                observed = f.census()
                self.assertEqual(len(observed['live_records']), 6)
                self.assertEqual(len(observed['terminal_records']), 2)
                self.assertEqual(len(f.original), 8)
                for row in observed['terminal_records']:
                    self.assertIsNone(row['sample'])
                    self.assertEqual(row['lifecycle']['terminal'], 'WAIT4_REAPED')
                    self.assertIsNotNone(row['lifecycle']['rusage'])
                    self.assertEqual(row['unavailable_reason'], 'INTENTIONALLY_TERMINAL_WAIT4_REAPED')
                self.doCleanups()

    def test_ordinary_closeout_bound_remains_eight(self):
        rows = [{'pid': i + 1, 'start_ticks': '1', 'kind': 'node'} for i in range(9)]
        with self.assertRaisesRegex(B.Failure, '^CLOSEOUT_OWNED_HANDLE_BOUND$'):
            B.network_closeout_identities(rows, {'owned_network_children': rows})

    def test_boolean_is_not_an_accounting_capability(self):
        f = Fixture(self)
        with self.assertRaisesRegex(B.Failure, '^W07_ACCOUNTING_CAPABILITY$'):
            f.account.require_primary_roles(w07=True)

    def test_old_plan_cannot_mint_w07_capability(self):
        f = Fixture(self)
        for plan in ('cec-concurrent-load-plan-v1', 'cec-concurrent-load-plan-v2'):
            with self.assertRaisesRegex(B.Failure, '^W07_PLAN_REQUIRED$'):
                B.W07ExpectedGenerations(f.account, run_id='public-w07', mode='cec', workload='W07',
                    plan_version=plan, original=f.original, event_directory=f.directory)

    def test_failed_authentication_poisoned_and_original_rows_retained(self):
        f = Fixture(self)
        event = {'sequence': 0, 'event': 'STOP_INTENT', 'run_id': 'public-w07', 'mode': 'cec',
            'at_ns': f.clock(), 'victim_operator': 'v003', 'affected_processes': ['engine', 'node']}
        with self.assertRaisesRegex(B.Failure, '^W07_FAULT_EVENT_AUTHENTICATION$'):
            f.publish(event, 'ff' * 32)
        self.assertEqual(len(f.account.rows), 9)
        with self.assertRaisesRegex(B.Failure, '^W07_ACCOUNTING_POISONED$'):
            f.cap.accept_event(event, 'ff' * 32)

    def test_event_mode_run_and_sequence_mismatch(self):
        for key, value in (('mode', 'bft-control'), ('run_id', 'other'), ('sequence', 1)):
            with self.subTest(key=key):
                f = Fixture(self)
                event = {'sequence': 0, 'event': 'STOP_INTENT', 'run_id': 'public-w07', 'mode': 'cec',
                    'at_ns': f.clock(), 'victim_operator': 'v003', 'affected_processes': ['engine', 'node']}
                event[key] = value
                with self.assertRaisesRegex(B.Failure, '^W07_FAULT_EVENT_IDENTITY$'):
                    f.publish(event)
                self.doCleanups()

    def test_stop_event_requires_actual_wait4(self):
        f = Fixture(self)
        f.event('STOP_INTENT', victim_operator='v003', affected_processes=['engine', 'node'])
        with self.assertRaisesRegex(B.Failure, '^W07_WAIT4_TERMINAL_REQUIRED$'):
            f.event('PROCESS_STOPPED', label='v003-engine', exit_code=0)

    def test_missing_usage_or_changed_wait4_cannot_be_terminal_sample(self):
        for change, code in (('missing', 'W07_WAIT4_TERMINAL_REQUIRED'),
                             ('changed', 'W07_STOPPED_ACCOUNTING_CHANGED')):
            with self.subTest(change=change):
                f = Fixture(self)
                f.measure()
                victim = next(b for b in f.cap.original if b['kind'] == 'engine' and b['validator_index'] == 3)
                row = f.account.rows[victim['index']]
                saved = copy.deepcopy(row)
                try:
                    if change == 'missing':
                        row['rusage'] = None
                    else:
                        row['rusage']['user_cpu_usec'] += 1
                    with self.assertRaisesRegex(B.Failure, '^' + code + '$'):
                        f.census()
                finally:
                    row.update(saved)
                self.doCleanups()

    def test_original_identity_and_survivor_exit_fail(self):
        for change, code in (('identity', 'W07_ORIGINAL_RECORD_CHANGED'),
                             ('exit', 'W07_UNEXPECTED_SURVIVOR_EXIT')):
            with self.subTest(change=change):
                f = Fixture(self)
                f.measure()
                if change == 'identity':
                    f.original[0][0]['start_ticks'] = '1'
                else:
                    f.stop(f.original[0])
                with self.assertRaisesRegex(B.Failure, '^' + code + '$'):
                    f.census()
                self.doCleanups()

    def test_extra_generation_is_not_ignored(self):
        f = Fixture(self)
        f.measure()
        f.spawn('node', 2)
        with self.assertRaisesRegex(B.Failure, '^W07_UNEXPECTED_GENERATION$'):
            f.census()

    def test_restart_before_closure_keeps_owned_child_but_refuses_binding(self):
        f = Fixture(self)
        f.measure()
        pair = f.spawn('node', 3)
        with self.assertRaisesRegex(B.Failure, '^W07_RESTART_AFTER_CLOSURE$'):
            f.cap.bind_restart(*pair)
        self.assertIs(f.account.handles[pair[1].cec_accounting_index], pair[1])
        self.assertEqual(len(f.account.rows), 10)

    def test_restart_wrong_validator_or_engine_first_rejected(self):
        for kind, index in (('node', 2), ('engine', 3)):
            with self.subTest(kind=kind, index=index):
                f = Fixture(self)
                f.closed()
                pair = f.spawn(kind, index)
                with self.assertRaisesRegex(B.Failure, '^W07_RESTART_ROLE_ORDER$'):
                    f.cap.bind_restart(*pair)
                self.doCleanups()

    def test_partial_restart_or_missing_event_stays_incomplete(self):
        f = Fixture(self)
        f.closed()
        pair = f.spawn('node', 3)
        f.cap.bind_restart(*pair)
        with self.assertRaisesRegex(B.Failure, '^W07_GENERATION_CENSUS_INCOMPLETE$'):
            f.account.require_primary_roles(w07=f.cap)
        self.assertEqual(len(f.account.rows), 10)

    def test_ten_closeout_rows_require_exact_generations_and_terminal_wait4(self):
        f = Fixture(self)
        f.restart()
        rows = [b['record'] for b in f.cap.original + f.cap.restarts]
        result = {'run_id': 'public-w07', 'mode': 'cec', 'owned_network_children': rows, 'status': 'PASS'}
        with self.assertRaisesRegex(B.Failure, '^W07_CLOSEOUT_WAIT4_REQUIRED$'):
            B.network_closeout_identities(rows, result, w07=f.cap)
        with self.assertRaisesRegex(B.Failure, '^W07_CLOSEOUT_GENERATION_CENSUS$'):
            B.network_closeout_identities(rows[:-1] + [rows[0]], result, w07=f.cap)


    def test_finish_cannot_silently_skip_incomplete_w07_generation_check(self):
        f = Fixture(self)
        f.closed()
        pair = f.spawn('node', 3)
        f.cap.bind_restart(*pair)
        for child in f.children:
            if not child.stdin.closed:
                child.stdin.close()
        for child in f.children:
            child.wait(timeout=4)
        final = f.account.finish()
        self.assertFalse(final['complete'])
        self.assertIn('ACCOUNTING_W07_GENERATION_CENSUS_INCOMPLETE', final['reason_codes'])
        self.assertEqual(len(final['direct_children']), 10)
        self.assertTrue(all(row['rusage'] is not None for row in final['direct_children']))

    def test_missing_event_publication_poisoned_without_releasing_authority(self):
        f = Fixture(self)
        event = {'sequence': 0, 'event': 'STOP_INTENT', 'run_id': 'public-w07', 'mode': 'cec',
            'at_ns': f.clock(), 'victim_operator': 'v003', 'affected_processes': ['engine', 'node']}
        with self.assertRaises(FileNotFoundError):
            f.cap.accept_event(event, 'ab' * 32)
        self.assertTrue(f.cap.failed)
        self.assertEqual(len(f.account.handles), 9)

    def test_stop_order_is_exact_engine_then_node(self):
        f = Fixture(self)
        f.event('STOP_INTENT', victim_operator='v003', affected_processes=['engine', 'node'])
        with self.assertRaisesRegex(B.Failure, '^W07_STOP_ORDER$'):
            f.event('PROCESS_STOPPED', label='v003-node', exit_code=0)

    def test_early_closure_cannot_authorize_restart(self):
        f = Fixture(self)
        f.measure()
        with self.assertRaisesRegex(B.Failure, '^W07_MEASUREMENT_CLOSURE$'):
            f.event('MEASURED_EVIDENCE_CLOSED', cutoff_ns=f.cap.cutoff_ns,
                census={'path': 'census.json', 'sha256': 'ab' * 32},
                terminal_resources={'path': 'resources.json', 'sha256': 'cd' * 32})
        self.assertTrue(f.cap.failed)

    def test_rebinding_original_as_restart_is_rejected(self):
        f = Fixture(self)
        f.closed()
        pair = next(p for p in f.original if p[0]['operator'] == 'v003' and p[0]['kind'] == 'node')
        with self.assertRaisesRegex(B.Failure, '^W07_DUPLICATE_GENERATION$'):
            f.cap.bind_restart(*pair)

    def test_closeout_mode_and_boolean_are_rejected(self):
        f = Fixture(self)
        result = {'run_id': 'public-w07', 'mode': 'bft-control', 'owned_network_children': []}
        with self.assertRaisesRegex(B.Failure, '^W07_CLOSEOUT_CAPABILITY$'):
            B.network_closeout_identities([], result, w07=f.cap)
        with self.assertRaisesRegex(B.Failure, '^W07_CLOSEOUT_CAPABILITY$'):
            B.network_closeout_identities([], result, w07=True)


if __name__ == '__main__':
    try:
        unittest.main(verbosity=2)
    finally:
        print(json.dumps({'schema': 'public-w07-owned-process-swap-v1',
                          'observations': SWAP_OBSERVATIONS}), flush=True)
