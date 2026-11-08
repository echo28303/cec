"""Admission and actual device-loss isolation checks; no chain or identities."""
import importlib.util
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('w03_s07', Path(__file__).with_name('wallet-w03-s07.py'))
s07 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(s07)


class S07Bounds(unittest.TestCase):
    def test_retained_continuation_keeps_exact_window_context_and_cleanup(self):
        root = s07.ROOTS[1]
        original = {'started_monotonic_ns': 10**9, 'deadline_monotonic_ns': 10801 * 10**9}
        start = 12000 * 10**9
        value = dict(schema=s07.CONTINUATION_SCHEMA, root=str(root),
                     original_deadline_sha256='11' * 32, original_runtime_sha256='22' * 32,
                     native_manifest_sha256='33' * 32, original_admission_deadline_ns=10201 * 10**9,
                     started_monotonic_ns=start, deadline_monotonic_ns=start + 3600 * 10**9,
                     admission_deadline_monotonic_ns=start + 3000 * 10**9,
                     retained_fence_sha256='44' * 32, incoming_candidate_sha256='55' * 32)
        self.assertEqual(s07.continuation_window(value, original, root, start + 1),
                         value['admission_deadline_monotonic_ns'])
        for name, replacement in (
                ('schema', 'other'), ('root', str(s07.ROOTS[0])),
                ('original_admission_deadline_ns', 10202 * 10**9),
                ('started_monotonic_ns', start + 1),
                ('deadline_monotonic_ns', start + 3601 * 10**9),
                ('admission_deadline_monotonic_ns', start + 3001 * 10**9),
                ('incoming_candidate_sha256', 'not-a-digest')):
            with self.subTest(field=name), self.assertRaises(RuntimeError):
                s07.continuation_window({**value, name: replacement}, original, root, start + 1)
        for now in (start - 1, value['admission_deadline_monotonic_ns'], value['deadline_monotonic_ns']):
            with self.subTest(now=now), self.assertRaises(RuntimeError):
                s07.continuation_window(value, original, root, now)
        with self.assertRaises(RuntimeError):
            s07.continuation_window({**value, 'extra': True}, original, root, start + 1)

    def test_expired_original_record_stays_unchanged_and_does_not_self_authorize(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(s07, 'PARENT', Path(directory)):
            first = s07.original_deadline(create=True, now=10**9, boot='test-boot')
            path = Path(directory) / 'live-deadline.json'
            original = path.read_bytes()
            now = first['deadline_monotonic_ns'] + 10**9
            self.assertEqual(s07.original_deadline(now=now, boot='test-boot', require_live=False), first)
            with self.assertRaises(RuntimeError):
                s07.original_deadline(now=now, boot='test-boot')
            self.assertEqual(path.read_bytes(), original)

    def test_repeated_forecast_keeps_history_and_uses_remaining_original_budget(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'captures').mkdir()
            end = 10_000 * 10**9
            with patch.object(s07, 'original_deadline', return_value={'deadline_monotonic_ns': end}):
                with patch.object(s07.time, 'monotonic_ns', return_value=1000 * 10**9):
                    s07.forecast(root, 'same-original', 3000)
                first = next(root.glob('forecast-*.json'))
                original = first.read_bytes()
                with patch.object(s07.time, 'monotonic_ns', return_value=end - 3600 * 10**9):
                    with self.assertRaisesRegex(RuntimeError, 'S07_REMAINING_ORIGINAL_BUDGET_INSUFFICIENT'):
                        s07.forecast(root, 'same-original', 3000)
            self.assertEqual(first.read_bytes(), original)
            records = [s07.read(path) for path in root.glob('forecast-*.json')]
            self.assertEqual(len(records), 2)
            self.assertEqual(sorted(row['admitted'] for row in records), [False, True])

    def test_os_entropy_is_readable_inside_denied_filesystem(self):
        reader = Path('/usr/bin/dd')
        command = s07._sandbox(
            [reader, 'if=/dev/urandom', 'of=/dev/null', 'bs=1', 'count=1', 'status=none'],
            s07._program_files([reader]), [])
        result = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, close_fds=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr.decode())

    def test_owner_service_readiness_sends_complete_nonfinancial_probe(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'p').mkdir(mode=0o700)
            received = []
            with socket.socket(socket.AF_UNIX) as listener:
                listener.bind(str(root / 'p/c.sock'))
                listener.listen(1)
                listener.settimeout(3)
                expected = b'PNDR-NATIVE-COORD-v1\n' + b'\x19' + bytes(8)
                def server():
                    with listener.accept()[0] as connection:
                        connection.settimeout(3)
                        raw = bytearray()
                        while len(raw) < len(expected):
                            chunk = connection.recv(len(expected) - len(raw))
                            if not chunk:
                                break
                            raw.extend(chunk)
                        received.append(bytes(raw))
                        if raw == expected:
                            connection.sendall(b'PNDR-NATIVE-COORD-RESULT-v1\n' + b'\x06' + bytes(8))
                thread = threading.Thread(target=server, daemon=True)
                thread.start()
                journey = s07.Journey.__new__(s07.Journey)
                journey.roles = {'archive': {'path': '/unused-worker', 'sha256_hex': 'ab' * 32}}
                journey.coordinator = {'path': '/unused-coordinator'}
                process = SimpleNamespace(poll=lambda: None)
                journey.capture = SimpleNamespace(spawn=lambda *_args: (process, root))
                journey.until = lambda probe, predicate, *_args, **_kwargs: self.assertTrue(predicate(probe()))
                with patch.object(s07.base, 'ROOT', root):
                    journey.services(1, (0,))
                thread.join(3)
                self.assertFalse(thread.is_alive())
                self.assertEqual(received, [expected])

    def test_successive_phases_retain_separate_timing_records(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            class Capture:
                deadline_ns = time.monotonic_ns() + 60 * 10**9
                def call(self, label, *_args, **_kwargs):
                    folder = root / 'captures' / label
                    folder.mkdir(parents=True)
                    (folder / 'stdout').write_bytes(b'1 passed; 0 failed; 0 ignored W03_S07_PHASE_PASS')
                    return folder
            capture = Capture()
            with patch.object(s07.base, 'ROOT', root), patch.object(
                    s07, 'admission_deadline', return_value=capture.deadline_ns):
                s07.phase(capture, {'wallet_test': {'path': '/unused'}}, 'first')
                s07.phase(capture, {'wallet_test': {'path': '/unused'}}, 'second')
            records = [s07.read(path) for path in (root / 'captures').glob('*/phase-time.json')]
            self.assertEqual({row['phase'] for row in records}, {'first', 'second'})
            self.assertTrue(all(row['elapsed_seconds'] >= 0 for row in records))

    def test_original_parent_cannot_renew_and_cleanup_is_not_admission(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(s07, 'PARENT', Path(directory)):
            start = 100_000_000_000
            first = s07.original_deadline(create=True, now=start, boot='test-boot')
            second = s07.original_deadline(create=True, now=start + 50_000_000_000, boot='test-boot')
            self.assertEqual(first, second)
            end = first['deadline_monotonic_ns']
            with self.assertRaises(Exception):
                s07.original_deadline(create=True, now=end, boot='test-boot')
            with self.assertRaises(Exception):
                s07.original_deadline(now=start + 1, boot='changed-boot')
            with patch.object(s07, 'original_deadline', return_value=first):
                with patch.object(s07.time, 'monotonic_ns', return_value=end - 601 * 10**9):
                    self.assertEqual(s07.admission_deadline(), end - 600 * 10**9)
                with patch.object(s07.time, 'monotonic_ns', return_value=end - 600 * 10**9):
                    with self.assertRaises(Exception):
                        s07.admission_deadline()

    def test_empty_filesystem_keeps_selected_files_and_denies_host_aliases(self):
        with tempfile.TemporaryDirectory(prefix='cec-w03-s07-denial-') as directory:
            root = Path(directory)
            (root / 'sentinel').write_text('disposable')
            device = root / 'device'
            device.mkdir(mode=0o700)
            private = root / 'original-secret'
            private.write_text('not a real secret')
            shell = Path('/usr/bin/dash')
            code = ('test -f /probe/sentinel && test ! -e "$1" && test ! -e "$2/AGENTS.md" && '
                    'test ! -e "/proc/$3/root$2" && printf success > /device/result && '
                    'for fd in /proc/self/fd/*; do case "$fd" in */0|*/1|*/2|*/3) ;; *) exit 1;; esac; done')
            command = s07._sandbox([shell, '-c', code, 's07-test', private, s07.C, os.getpid()],
                s07._program_files([shell]) + [(root / 'sentinel', Path('/probe/sentinel'))],
                [(device, Path('/device'))])
            result = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                    stderr=subprocess.PIPE, close_fds=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stderr.decode())
            self.assertEqual((device / 'result').read_text(), 'success')
            self.assertEqual(private.read_text(), 'not a real secret')


if __name__ == '__main__':
    unittest.main()
