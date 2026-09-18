"""Public-process lifecycle join review; no native CEC or namespace creation.

Run only via the primary RAM-only wrapper. Each scenario is a separate Python
process so Popen specialization, subreaper and signal policy cannot contaminate
the unittest runner. RequiredJoin tests deliberately assert the required behavior
and remain FAIL while the fixed-base counterexamples are unresolved. Injection
wraps real operations; it never fabricates successful kernel ownership.
"""
from __future__ import annotations

import contextlib
import importlib.util
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[3]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


def until(check, seconds=3):
    deadline = time.monotonic() + seconds
    while not check():
        if time.monotonic() >= deadline:
            raise AssertionError('PUBLIC_FIXTURE_WAIT_TIMEOUT')
        time.sleep(.002)


class PublicJoin:
    def __init__(self, directory):
        self.directory = directory
        self.A = load('join_accounting', ROOT / 'scripts/cec-bench-concurrent.py')
        self.S = load('join_namespace', ROOT / 'scripts/ironwood-native-namespace-smoke.py')
        self.E = load('join_exec', ROOT / 'scripts/cec-net-exec.py')
        source = directory / 'source'
        source.mkdir(mode=0o700)
        common = source / 'cec-bench-closed-loop.py'
        raw = (ROOT / 'scripts/cec-bench-closed-loop.py').read_bytes()
        with common.open('xb') as stream:
            stream.write(raw)
        self.C = load('join_frozen_common', common)
        # Fixture-only source census: the one module actually used by the
        # signal policy is copied byte-for-byte and bound to its real digest.
        extras = {name: 'ab' * 32 for name in self.S.RuntimeContract.CONCURRENT_SOURCES}
        extras[common.name] = self.S.sha(raw)
        self.S.CONTRACT = self.S.RuntimeContract('concurrent', extra_sources=extras)
        self.S.REPO, self.S.DIRECTORY = ROOT, directory
        self.S.MODULES = {'cec-net-exec.py': self.E}
        deadline = time.monotonic_ns() + 20 * 10**9
        self.S.PLAN = {'clock': self.S.clock(), 'resources': {'cgroup': self.E.cgroup()},
                       'work_deadline_ns': deadline, 'stop_deadline_ns': deadline + 10 * 10**9}
        self.S.install_signals()
        self.serial = 0

    def child(self, label='helper', code=None):
        self.serial += 1
        release = self.directory / ('release-' + str(self.serial))
        if code is None:
            code = ('import time;from pathlib import Path;'
                    f'p=Path({str(release)!r});end=time.monotonic()+5\n'
                    'while not p.exists() and time.monotonic()<end:time.sleep(.002)\n'
                    'raise SystemExit(7)')
        item = self.S.retain(label, [sys.executable, '-I', '-B', '-c', code])
        return item, release

    def finish(self, item, release):
        release.touch()
        until(lambda: self.S.exit_observed(item))
        return self.S.reap(item, time.monotonic() + 3)

    def cleanup(self):
        self.S.begin_cleanup()
        return self.S.close_all()

    def run(self, case):
        original = subprocess.Popen
        result = {}
        with self.A.LifecycleAccounting() as accounting:
            try:
                getattr(self, 'case_' + case)(accounting, result)
            finally:
                result['cleanup_rows'] = self.cleanup()
                # Sole accounting reaper may observe terminal adopted branches,
                # but never gains signaling authority over them.
                deadline = time.monotonic() + 4
                while self.A.direct_children() and time.monotonic() < deadline:
                    accounting.inspect_adopted()
                    time.sleep(.002)
                result['accounting'] = accounting.finish()
        result['popen_restored'] = subprocess.Popen is original
        result['subreaper_restored'] = self.A.subreaper() == 0
        result['remaining_children'] = sorted(self.A.direct_children())
        result['descriptors_closed'] = all(
            item['pidfd'] is None and all(stream is None or stream.closed for stream in
                (item['stdout'], item['stderr'], item['child'].stdin, item['child'].stdout))
            for item in self.S.OWNED)
        result['scope'] = 'public Python processes; no native topology or acceptance coverage'
        return result

    def case_census(self, accounting, result):
        # The names/roles represent a public census, not native-image proof.
        children = [self.child('holder-' + name) for name in self.S.ROLES]
        for index in range(2):
            output = self.directory / ('public-helper-write-' + str(index))
            writer = ('import os;'
                      f'fd=os.open({str(output)!r},os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600);'
                      'assert os.write(fd,b"P"*65536)==65536;os.fsync(fd);os.close(fd);raise SystemExit(7)')
            children.append(self.child('forwarder-' + str(index), writer))
        for kind in ('node', 'engine'):
            for index in range(4):
                item, release = self.child('v%03d-%s' % (index, kind))
                accounting.tag(item['child'], kind, index)
                children.append((item, release))
        for _, release in children:
            release.touch()
        for item, release in children:
            self.finish(item, release)
        result['helper_roles'] = [row['role'] for row in accounting.rows[:7]]
        result['exact_accounting_handles'] = all(
            accounting.handles[item['child'].cec_accounting_index] is item['child'] for item, _ in children)
        # A separate real private-session driver joins the actual hook suite's
        # public Producer fixture, not a dummy successful hook outcome.
        self.driver(accounting, result)
        accounting.require_primary_roles()

    def driver(self, accounting, result):
        F = load('join_hook_fixtures', ROOT / 'crates/cec-lab/tests/network_producer_hook.py')
        fixture = F.Hook()
        fixture.setUp()
        try:
            producer, hook = fixture.make()
            hook.before_driver()
            consumer = fixture.fixture.begin(producer)
            with fixture.child(7) as child:
                accounting.tag(child, 'driver')
                start = fixture.retained(producer, hook, child)
            finish = fixture.clock()
            hook.after_driver(child, start, finish)
            result['network_status'] = F.A.finish(consumer, producer.private, start, finish)['status']
            result['driver_exit_code'] = child.returncode
            result['driver_accounting_index'] = child.cec_accounting_index
            result['driver_cleanup'] = child.cec_cleanup
        finally:
            fixture.doCleanups()

    def signal_create(self, accounting, result, number):
        register = accounting.register
        def interrupted_register(child, started):
            # Real child created; signal before first accounting identity read.
            os.kill(os.getpid(), number)
            register(child, started)
        try:
            with self.S.driver_signal_policy(self.C), patch.object(accounting, 'register', side_effect=interrupted_register):
                self.child('creation-signal')
        except self.C.Termination as error:
            result['original'] = str(error)
        result['both_retained'] = (len(self.S.OWNED) == len(accounting.rows) == 1 and
            self.S.OWNED[0]['child'] is accounting.handles[0])
        result['namespace_start_unobserved'] = self.S.OWNED[0]['record']['start_ticks'] is None
        result['signal_recorded'] = self.C.TERMINATION_REQUESTED == number
        result['stop_restored'] = self.S.STOP and self.S.DRIVER_COMMON is None and all(
            signal.getsignal(sig) is self.S.stopped_signal for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGALRM))

    def case_create_term(self, accounting, result):
        self.signal_create(accounting, result, signal.SIGTERM)

    def case_create_int(self, accounting, result):
        self.signal_create(accounting, result, signal.SIGINT)

    def case_first_identity(self, accounting, result):
        original = OSError('PUBLIC_NAMESPACE_FIRST_IDENTITY')
        try:
            with patch.object(self.S, 'process', side_effect=original):
                self.child('identity-failure')
        except OSError as error:
            result['original_preserved'] = error is original
        result['both_retained'] = self.S.OWNED[0]['child'] is accounting.handles[0]
        result['namespace_start_unobserved'] = self.S.OWNED[0]['record']['start_ticks'] is None

    def case_publication(self, accounting, result):
        original = OSError('PUBLIC_NAMESPACE_PUBLICATION_FAILURE')
        try:
            with patch.object(self.S, 'save', side_effect=original):
                self.child('publication-failure')
        except OSError as error:
            result['original_preserved'] = error is original
        result['both_retained'] = self.S.OWNED[0]['child'] is accounting.handles[0]
        result['start_agrees'] = self.S.OWNED[0]['record']['start_ticks'] == accounting.rows[0]['start_ticks']

    def case_forced(self, accounting, result):
        ready = self.directory / 'public-ignore-term-ready'
        code = ('import signal,time;from pathlib import Path;'
                'signal.signal(signal.SIGTERM,signal.SIG_IGN);'
                f'Path({str(ready)!r}).touch();time.sleep(5)')
        item, _ = self.child('requires-kill', code)
        until(ready.exists)
        result['cleanup_first_pass'] = self.cleanup()
        result['signals'] = [row['signal'] for row in item['record']['signals']]

    def case_observations(self, accounting, result):
        item, release = self.child()
        result['live'] = not self.S.exit_observed(item) and self.S.owned_identity(item, True)['state'] != 'Z'
        try:
            with patch.object(self.S, 'process', side_effect=OSError('PUBLIC_OBSERVATION_UNAVAILABLE')):
                self.S.owned_identity(item)
        except OSError:
            result['observation_failure_distinct'] = True
        release.touch()
        until(lambda: self.S.exit_observed(item))
        result['zombie_retained'] = (item['child'].returncode is None and
                                    self.S.owned_identity(item)['state'] == 'Z')
        result['code'] = self.S.reap(item, time.monotonic() + 3)
        result['repeat_code'] = self.S.reap(item, time.monotonic() + 3)
        result['proc_absent'] = not Path('/proc', str(item['child'].pid)).exists()
        try:
            self.S.owned_identity(item)
        except self.S.Failure as error:
            result['reaped_observation'] = str(error)

    def signal_reap(self, accounting, result, guarded):
        item, release = self.child('reap-signal')
        release.touch()
        until(lambda: self.S.exit_observed(item))
        wait4 = os.wait4
        def interrupted_wait4(pid, flags):
            observed = wait4(pid, flags)
            if observed[0] == item['child'].pid:
                result['actual_kernel_exit_code'] = os.waitstatus_to_exitcode(observed[1])
                os.kill(os.getpid(), signal.SIGTERM)
            return observed
        try:
            with self.S.driver_signal_policy(self.C), patch.object(os, 'wait4', side_effect=interrupted_wait4):
                operation = self.C.cleanup_guard(self.S.reap) if guarded else self.S.reap
                operation(item, time.monotonic() + 3)
                # A guard defers the signal only through the terminal commit;
                # normal work must still honor the recorded cancellation.
                self.S.remaining()
        except (self.C.Termination, self.S.Failure) as error:
            result['original'] = str(error)
        result['signal_recorded'] = self.C.TERMINATION_REQUESTED == signal.SIGTERM
        result['recorded_before_cleanup'] = accounting.rows[0]['terminal']

    def case_reap_signal(self, accounting, result):
        self.signal_reap(accounting, result, False)

    def case_guarded_reap(self, accounting, result):
        self.signal_reap(accounting, result, True)

    def case_close_failure(self, accounting, result):
        first, _ = self.child('earlier-child')
        last, _ = self.child('later-child')
        stream = last['stdout']
        original = OSError('PUBLIC_DESCRIPTOR_CLOSE_FAILURE')
        class CloseFailure:
            def __getattr__(self, name):
                return getattr(stream, name)
            def close(self):
                stream.close()  # Actual descriptor is closed, then injected error.
                raise original
        last['stdout'] = CloseFailure()
        self.S.begin_cleanup()
        try:
            self.S.close_all()
        except OSError as error:
            result['close_error_escaped'] = error is original
        finally:
            last['stdout'] = stream
        result['earlier_reaped_on_first_pass'] = first['record']['reaped']
        result['earlier_still_live_on_first_pass'] = not self.S.exit_observed(first)
        # run() performs a second explicit cleanup after removing the injected
        # failure; this rescues only these actual retained test children.

    def case_adopted(self, accounting, result):
        code = ('import os,time,signal;signal.alarm(3)\n'
                'if os.fork():os._exit(0)\n'
                'time.sleep(.1);os._exit(9)')
        item, release = self.child('orphan-parent', code)
        result['parent_code'] = self.finish(item, release)
        until(lambda: (accounting.inspect_adopted() is None and not self.A.direct_children()))
        result['adopted_signal_authority'] = False  # No signal was issued in this case.


class Cases(unittest.TestCase):
    def observe(self, case):
        with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
            child = subprocess.Popen([sys.executable, '-I', '-B', str(Path(__file__).resolve()), '--worker', case],
                stdin=subprocess.DEVNULL, stdout=out, stderr=err, start_new_session=True)
            try:
                code = child.wait(timeout=25)
            except BaseException:
                if child.returncode is None:
                    os.killpg(child.pid, signal.SIGKILL)  # Only this owned fixture session.
                    child.wait(timeout=3)
                raise
            out.seek(0); err.seek(0)
            raw, errors = out.read(256 * 1024 + 1), err.read(64 * 1024 + 1)
        self.assertLessEqual(len(raw), 256 * 1024)
        self.assertLessEqual(len(errors), 64 * 1024)
        self.assertEqual(code, 0, errors.decode(errors='replace'))
        self.assertEqual(errors, b'')
        value = json.loads(raw)
        print('CASE_RESULT ' + json.dumps({'case': case, **value}, sort_keys=True), flush=True)
        self.assertTrue(value['popen_restored'] and value['subreaper_restored'] and value['descriptors_closed'])
        self.assertEqual(value['remaining_children'], [])
        return value


class Compatibility(Cases):
    def test_full_public_census_actual_hook_and_no_double_count(self):
        value = self.observe('census')
        account = value['accounting']
        self.assertTrue(account['complete'], account['reason_codes'])
        self.assertEqual(len(account['direct_children']), 16)
        self.assertEqual(account['adopted_children'], [])
        self.assertEqual(value['helper_roles'], ['supervisor_child'] * 7)
        self.assertTrue(value['exact_accounting_handles'])
        self.assertEqual(value['network_status'], 'COMPLETE')
        self.assertEqual(value['driver_exit_code'], 7)
        self.assertEqual(value['driver_cleanup']['live_members_after'], [])
        self.assertTrue(all(row['exit_code'] == 7 and row['rusage'] is not None for row in account['direct_children']))
        for row in account['direct_children'][5:7]:
            self.assertGreaterEqual(row['rusage']['output_512b_units'] * 512, 65536)
        for field in ('input_512b_units', 'output_512b_units'):
            self.assertEqual(account['wait4_sum'][field], account['accounted_deltas']['children'][field])

    def test_sigterm_before_first_identity_retains_in_both_owners(self):
        self.creation('create_term')

    def test_sigint_before_first_identity_retains_in_both_owners(self):
        self.creation('create_int')

    def creation(self, case):
        value = self.observe(case)
        self.assertTrue(all(value[key] for key in ('both_retained', 'namespace_start_unobserved', 'signal_recorded', 'stop_restored')))
        self.assertEqual(value['original'], 'EXTERNAL_TERMINATION')
        self.assertTrue(value['accounting']['complete'], value['accounting']['reason_codes'])
        self.assertEqual(value['accounting']['direct_children'][0]['exit_code'], -signal.SIGTERM)

    def test_first_namespace_identity_failure_keeps_accounted_child(self):
        value = self.observe('first_identity')
        self.assertTrue(value['original_preserved'] and value['both_retained'] and value['namespace_start_unobserved'])
        self.assertTrue(value['accounting']['complete'], value['accounting']['reason_codes'])

    def test_partial_startup_publication_failure_keeps_exact_handle(self):
        value = self.observe('publication')
        self.assertTrue(value['original_preserved'] and value['both_retained'] and value['start_agrees'])
        self.assertTrue(value['accounting']['complete'], value['accounting']['reason_codes'])

    def test_forced_closeout_keeps_real_negative_exit_and_accounting(self):
        value = self.observe('forced')
        self.assertEqual(value['signals'], [signal.SIGTERM, signal.SIGKILL])
        self.assertEqual(value['accounting']['direct_children'][0]['exit_code'], -signal.SIGKILL)
        self.assertTrue(value['accounting']['complete'], value['accounting']['reason_codes'])

    def test_live_zombie_reaped_and_failed_observation_stay_distinct(self):
        value = self.observe('observations')
        self.assertTrue(all(value[key] for key in ('live', 'zombie_retained', 'proc_absent', 'observation_failure_distinct')))
        self.assertEqual((value['code'], value['repeat_code']), (7, 7))
        self.assertEqual(value['reaped_observation'], 'CHILD_ALREADY_REAPED')
        self.assertEqual(len(value['accounting']['direct_children']), 1)
        self.assertTrue(value['accounting']['complete'])

    def test_existing_guard_protects_terminal_transaction_without_ignoring_stop(self):
        value = self.observe('guarded_reap')
        self.assertEqual(value['original'], 'OPERATOR_STOPPED')
        self.assertTrue(value['signal_recorded'])
        self.assertEqual(value['recorded_before_cleanup'], 'WAIT4_REAPED')
        self.assertEqual(value['accounting']['direct_children'][0]['exit_code'], 7)
        self.assertTrue(value['accounting']['complete'], value['accounting']['reason_codes'])

    def test_orphan_is_exactly_reaped_but_never_complete_or_assumed_zero(self):
        value = self.observe('adopted')
        account = value['accounting']
        self.assertEqual(value['parent_code'], 0)
        self.assertFalse(account['complete'])
        self.assertIn('ACCOUNTING_UNKNOWN_ADOPTED_CHILD', account['reason_codes'])
        self.assertEqual(len(account['adopted_children']), 1)
        self.assertEqual(account['adopted_children'][0]['exit_code'], 9)
        self.assertIsNone(account['whole_execution_rusage'])


class RequiredJoin(Cases):
    def test_signal_cannot_erase_exact_wait4_status_and_usage(self):
        value = self.observe('reap_signal')
        self.assertEqual(value['original'], 'EXTERNAL_TERMINATION')
        self.assertEqual(value['actual_kernel_exit_code'], 7)
        self.assertTrue(value['accounting']['coverage']['known_child_wait4_census_complete'],
                        'COUNTEREXAMPLE: signal erased the already-consumed wait4 status/rusage')
        self.assertEqual(value['accounting']['direct_children'][0]['exit_code'], 7)

    def test_one_descriptor_close_failure_cannot_abort_remaining_child_cleanup(self):
        value = self.observe('close_failure')
        self.assertFalse(value.get('close_error_escaped', False),
                         'COUNTEREXAMPLE: descriptor close escaped close_all before remaining child cleanup')
        self.assertTrue(value['earlier_reaped_on_first_pass'])


if __name__ == '__main__':
    if len(sys.argv) == 3 and sys.argv[1] == '--worker':
        (ROOT / '.local').mkdir(mode=0o700, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix='public-lifecycle-join-', dir=ROOT / '.local') as temporary:
            print(json.dumps(PublicJoin(Path(temporary)).run(sys.argv[2]), sort_keys=True))
    else:
        unittest.main(verbosity=2)
