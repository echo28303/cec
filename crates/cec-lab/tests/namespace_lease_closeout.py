"""Real public flock/FD close faults; no native runs, keys or second reaper.

Run via the canonical RAM-only recorder. Each case uses one bounded public
Python worker. Fault observations are printed before exact fixture FD rescue.
The parent waits for that worker and independently checks its PID/start absence.
"""
import contextlib
import fcntl
import importlib.util
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]


def load(path=ROOT / 'scripts/ironwood-native-namespace-smoke.py'):
    spec = importlib.util.spec_from_file_location(
        'lease_closeout_' + path.stem.replace('-', '_'), path)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


def start_ticks(pid):
    try:
        return int(Path(f'/proc/{pid}/stat').read_text().rsplit(')', 1)[1].split()[19])
    except FileNotFoundError:
        return None


def fd_identity(fd):
    try:
        info = os.fstat(fd)
        return (info.st_dev, info.st_ino, info.st_mode)
    except OSError:
        return None


def worker(case, directory):
    S = load()
    run = directory / 'public-run'
    run.mkdir(mode=0o700)
    manifest = {'run_id': '31' * 16}
    raw = S.encoded(manifest)
    (run / 'manifest.json').write_bytes(raw)
    (run / 'manifest.json').chmod(0o600)
    (run / 'operation.lock').touch(mode=0o600)
    held = S.HeldRunLease(run, manifest['run_id'], S.sha(raw), S.now_ns() + 10**10)
    context = SimpleNamespace(path=run, manifest_hash=S.sha(raw), manifest=manifest)
    original_open, original_close = os.open, os.close
    owned, replacements, attempts, detached = {}, {}, [], []
    injected, escaped, body = [], None, None
    if 'body' in case:
        body = KeyboardInterrupt('PUBLIC_BODY_CANCEL') if 'cancel-body' in case else ValueError('PUBLIC_BODY')
    validation = 'validation' in case
    entry = case.startswith('entry-')
    both = 'both' in case
    before = 'before' in case
    fault = case not in ('control', 'body', 'duplicate', 'borrow', 'validation') and 'guard' not in case
    armed = False
    common, delivered = None, False

    def signal_between_statements(frame, event, arg):
        nonlocal delivered
        if (not delivered and event == 'line' and frame.f_code.co_name == '_close_retained'
                and frame.f_locals.get('self') is held and held.fd is None and held.parent_fd is None):
            delivered = True
            os.kill(os.getpid(), signal.SIGTERM)
        return signal_between_statements

    def opened(path, flags, *args, **kwargs):
        fd = original_open(path, flags, *args, **kwargs)
        name = 'parent_fd' if path == run else 'fd' if path == 'operation.lock' else None
        if name is not None:
            owned[name] = (fd, fd_identity(fd))
        return fd

    def closed(fd):
        names = [name for name, value in owned.items() if value[0] == fd]
        if not armed or not names:
            return original_close(fd)
        name = names[0]
        attempts.append(name)
        detached.append(held.fd is None and held.parent_fd is None)
        failing = fault and (name == 'fd' or both)
        if not failing or not before:
            original_close(fd)
        if failing:
            if not before:
                # Force immediate real reuse, then check it survives cleanup.
                replacement = original_open('/dev/null', os.O_RDONLY | os.O_CLOEXEC)
                assert replacement == fd, 'PUBLIC_FIXTURE_FD_REUSE'
                replacements[fd] = fd_identity(fd)
            if 'signal' in case:
                try:
                    os.kill(os.getpid(), signal.SIGINT)
                except KeyboardInterrupt as error:
                    injected.append(error)
                    raise
            error = (KeyboardInterrupt('PUBLIC_CLOSE_CANCEL') if 'interrupt' in case else
                     SystemExit(23) if 'systemexit' in case else OSError('PUBLIC_CLOSE_' + name.upper()))
            injected.append(error)
            raise error

    borrow = None
    result = None
    try:
        with contextlib.ExitStack() as stack:
            if 'guard' in case:
                source = directory / 'source'
                source.mkdir(mode=0o700)
                frozen = source / 'cec-bench-closed-loop.py'
                frozen.write_bytes((ROOT / 'scripts/cec-bench-closed-loop.py').read_bytes())
                frozen.chmod(0o600)
                common = load(frozen)
                extras = {name: 'ab' * 32 for name in S.RuntimeContract.CONCURRENT_SOURCES}
                extras[frozen.name] = S.sha(frozen.read_bytes())
                S.CONTRACT = S.RuntimeContract('concurrent', extra_sources=extras)
                S.DIRECTORY = directory
                S.install_signals()
                stack.enter_context(S.driver_signal_policy(common))
                sys.settrace(signal_between_statements)
                stack.callback(sys.settrace, None)
            stack.enter_context(patch.object(os, 'open', opened))
            stack.enter_context(patch.object(os, 'close', closed))
            try:
                if entry:
                    # Actual manifest validation fails after both opens/flock.
                    (run / 'manifest.json').write_bytes(raw + b' ')
                    armed = True
                    held.__enter__()
                else:
                    held.__enter__()
                    # Real independent open cannot acquire this actual flock.
                    competing = original_open(run / 'operation.lock', os.O_RDONLY | os.O_CLOEXEC)
                    try:
                        try:
                            fcntl.flock(competing, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        except BlockingIOError:
                            pass
                        else:
                            raise AssertionError('PUBLIC_FLOCK_NOT_HELD')
                    finally:
                        original_close(competing)
                    if validation:
                        (run / 'manifest.json').write_bytes(raw + b' ')
                    if case == 'borrow':
                        borrow = held.borrow(context)
                        borrow.__enter__()
                    if case == 'duplicate':
                        original_close(held.parent_fd)
                        held.parent_fd = held.fd  # Deliberate alias, only for direct cleanup.
                    armed = True
                    if case == 'duplicate':
                        held._close()
                    elif body is not None:
                        try:
                            raise body
                        except BaseException:
                            held.__exit__(*sys.exc_info())
                            raise
                    else:
                        held.__exit__(None, None, None)
            except BaseException as error:
                escaped = error
            secondary = getattr(escaped, 'cec_lease_close_errors', ())
            result = {
                'case': case, 'pid': os.getpid(), 'start_ticks': start_ticks(os.getpid()),
                'attempts': list(attempts), 'detached_before_every_attempt': all(detached),
                'fields_detached': held.fd is None and held.parent_fd is None,
                'escaped_type': None if escaped is None else type(escaped).__name__,
                'escaped_code': None if escaped is None else str(escaped),
                'body_preserved': body is not None and escaped is body,
                'first_close_primary': bool(injected) and escaped is injected[0],
                'secondary_codes': [str(error) for error in secondary],
                'all_close_errors_retained': all(error is escaped or any(error is x for x in secondary)
                                                  for error in injected),
                'close_uncertain': list(held.close_uncertain),
                'close_error_count': len(held.close_errors),
                'owned_still_open': [name for name, (fd, ident) in owned.items() if fd_identity(fd) == ident],
                'replacements_survive': all(fd_identity(fd) == ident for fd, ident in replacements.items()),
                'between_statement_signal': delivered,
                'termination_signal': None if common is None else common.TERMINATION_REQUESTED,
                'cleanup_depth': None if common is None else common.CLEANUP_DEPTH,
            }
            count = len(attempts)
            for _ in range(3):
                held._close()
            result['repeat_attempts'] = len(attempts) - count
            result['repeat_uncertainty'] = list(held.close_uncertain)
            result['replacements_survive_repeat'] = all(fd_identity(fd) == ident
                                                         for fd, ident in replacements.items())
            print('PUBLIC_LEASE_PRE_RESCUE ' + json.dumps(result), flush=True)
    finally:
        # No retry is delegated to product cleanup. Rescue only fixture-owned
        # descriptors whose independently retained current identity still joins.
        if borrow is not None:
            borrow.__exit__(ValueError, ValueError('PUBLIC_FIXTURE_RESCUE'), None)
        rescue = {fd: ident for fd, ident in owned.values()}
        rescue.update(replacements)
        for fd, ident in rescue.items():
            if fd_identity(fd) == ident:
                original_close(fd)
        assert all(fd_identity(fd) != ident for fd, ident in rescue.items())
    result['fixture_rescue_complete'] = True
    print(json.dumps(result), flush=True)


class LeaseCloseout(unittest.TestCase):
    def case(self, name):
        with tempfile.TemporaryDirectory(prefix='lease-closeout-public-', dir=ROOT / '.local') as tmp:
            with subprocess.Popen([sys.executable, '-I', '-B', str(Path(__file__).resolve()),
                    '--worker', name, tmp], stdout=subprocess.PIPE, stderr=subprocess.PIPE) as child:
                try:
                    out, err = child.communicate(timeout=15)
                except BaseException:
                    child.kill()
                    child.communicate(timeout=5)
                    raise
            self.assertEqual(child.returncode, 0, err.decode())
            lines = out.decode().splitlines()
            self.assertEqual(len(lines), 2, lines)
            print(lines[0], flush=True)
            value = json.loads(lines[-1])
            self.assertEqual(child.pid, value['pid'])
            self.assertNotEqual(start_ticks(child.pid), value['start_ticks'])
            print('PUBLIC_LEASE_WORKER_ABSENT ' + json.dumps({
                'pid': child.pid, 'start_ticks': value['start_ticks'], 'absent': True}), flush=True)
            self.assertTrue(value['fixture_rescue_complete'])
            self.assertTrue(value['fields_detached'])
            self.assertTrue(value['detached_before_every_attempt'])
            self.assertEqual(value['repeat_attempts'], 0)
            self.assertEqual(value['repeat_uncertainty'], value['close_uncertain'])
            self.assertTrue(value['replacements_survive'])
            self.assertTrue(value['replacements_survive_repeat'])
            self.assertTrue(value['all_close_errors_retained'])
            self.assertLessEqual(len(value['secondary_codes']), 3)
            self.assertEqual(value['attempts'], ['fd'] if name == 'duplicate' else ['fd', 'parent_fd'])
            self.assertEqual(value['owned_still_open'], ['fd'] if 'before' in name else [])
            return value

    def test_normal_exit_and_repeat(self):
        value = self.case('control')
        self.assertIsNone(value['escaped_type'])
        self.assertEqual(value['close_uncertain'], [])

    def test_body_preserved_without_fault(self):
        self.assertTrue(self.case('body')['body_preserved'])

    def test_consumed_close_preserves_body(self):
        value = self.case('consumed-body')
        self.assertTrue(value['body_preserved'])
        self.assertEqual(value['secondary_codes'], ['PUBLIC_CLOSE_FD'])

    def test_consumed_close_without_primary_surfaces(self):
        self.assertTrue(self.case('consumed')['first_close_primary'])

    def test_before_consumption_preserves_body_but_stays_uncertain(self):
        value = self.case('before-body')
        self.assertTrue(value['body_preserved'])
        self.assertEqual(value['close_uncertain'], ['fd'])

    def test_before_consumption_without_primary_fails(self):
        value = self.case('before')
        self.assertTrue(value['first_close_primary'])
        self.assertEqual(value['close_uncertain'], ['fd'])

    def test_both_consumed_failures_are_secondary_to_body(self):
        value = self.case('both-body')
        self.assertTrue(value['body_preserved'])
        self.assertEqual(value['secondary_codes'], ['PUBLIC_CLOSE_FD', 'PUBLIC_CLOSE_PARENT_FD'])
        self.assertEqual(value['close_uncertain'], ['fd', 'parent_fd'])

    def test_both_failures_without_primary_preserve_first(self):
        value = self.case('both')
        self.assertTrue(value['first_close_primary'])
        self.assertEqual(value['secondary_codes'], ['PUBLIC_CLOSE_PARENT_FD'])

    def test_failed_entry_preserves_real_manifest_rejection(self):
        value = self.case('entry-consumed')
        self.assertEqual(value['escaped_code'], 'OPERATION_MANIFEST_CHANGED')
        self.assertEqual(value['secondary_codes'], ['PUBLIC_CLOSE_FD'])

    def test_failed_entry_before_consumption_is_uncertain(self):
        value = self.case('entry-before')
        self.assertEqual(value['escaped_code'], 'OPERATION_MANIFEST_CHANGED')
        self.assertEqual(value['close_uncertain'], ['fd'])

    def test_failed_entry_retains_both_close_errors(self):
        value = self.case('entry-both')
        self.assertEqual(value['escaped_code'], 'OPERATION_MANIFEST_CHANGED')
        self.assertEqual(len(value['secondary_codes']), 2)

    def test_exit_validation_without_close_fault(self):
        self.assertEqual(self.case('validation')['escaped_code'], 'OPERATION_MANIFEST_CHANGED')

    def test_exit_validation_primary_survives_close_faults(self):
        value = self.case('validation-both')
        self.assertEqual(value['escaped_code'], 'OPERATION_MANIFEST_CHANGED')
        self.assertEqual(len(value['secondary_codes']), 2)

    def test_body_then_validation_then_two_close_failures(self):
        value = self.case('validation-both-body')
        self.assertTrue(value['body_preserved'])
        self.assertEqual(value['secondary_codes'], [
            'OPERATION_MANIFEST_CHANGED', 'PUBLIC_CLOSE_FD', 'PUBLIC_CLOSE_PARENT_FD'])

    def test_duplicate_descriptor_attempted_once(self):
        self.assertIsNone(self.case('duplicate')['escaped_type'])

    def test_active_borrow_validation_is_preserved(self):
        self.assertEqual(self.case('borrow')['escaped_code'], 'OPERATION_BORROW_STILL_ACTIVE')

    def test_close_keyboard_interrupt_still_attempts_parent(self):
        value = self.case('interrupt')
        self.assertEqual(value['escaped_type'], 'KeyboardInterrupt')
        self.assertTrue(value['first_close_primary'])

    def test_close_systemexit_before_consumption_is_uncertain(self):
        value = self.case('systemexit-before')
        self.assertEqual(value['escaped_type'], 'SystemExit')
        self.assertEqual(value['close_uncertain'], ['fd'])

    def test_real_sigint_during_close_preserves_body(self):
        value = self.case('signal-body')
        self.assertTrue(value['body_preserved'])
        self.assertEqual(value['close_error_count'], 1)

    def test_body_cancellation_remains_primary(self):
        value = self.case('cancel-body-both')
        self.assertTrue(value['body_preserved'])
        self.assertEqual(value['escaped_type'], 'KeyboardInterrupt')

    def guarded(self, name):
        value = self.case(name)
        self.assertTrue(value['between_statement_signal'])
        self.assertEqual(value['termination_signal'], signal.SIGTERM)
        self.assertEqual(value['cleanup_depth'], 0)
        self.assertEqual(value['close_uncertain'], [])
        return value

    def test_real_driver_sigterm_after_detach_still_closes_both(self):
        self.assertEqual(self.guarded('guard')['escaped_type'], 'Termination')

    def test_real_driver_sigterm_after_detach_preserves_body(self):
        self.assertTrue(self.guarded('guard-body')['body_preserved'])

    def test_failed_entry_defers_real_sigterm_through_close(self):
        self.assertEqual(self.guarded('entry-guard')['escaped_code'], 'OPERATION_MANIFEST_CHANGED')


if __name__ == '__main__':
    if len(sys.argv) == 4 and sys.argv[1] == '--worker':
        worker(sys.argv[2], Path(sys.argv[3]))
    else:
        unittest.main(verbosity=2)
