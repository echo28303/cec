#!/usr/bin/env python3
"""Public, synthetic contract tests for native-validation/export.py."""
import importlib.util
import json
import os
from pathlib import Path
import signal
import sys
import threading
import time
import tempfile
import unittest
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location('native_validation_export_tests', HERE / 'export.py')
X = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(X)


class ExportContractTests(unittest.TestCase):
    def setUp(self):
        self.exporter = SimpleNamespace(
            w07_wallet_scan_groups=lambda roster, population:
                X.need(type(roster) is list and len(roster) == 14 and population == 6,
                       'FIXTURE_W07_ROSTER') or [14],
            export_payloads=lambda execution, w07=False:
                {'identity.json', 'trace.json'} if w07 else {'identity.json', 'trace.json', 'resources.json'})

    def test_w07_uses_complete_single_declared_wallet_group(self):
        roster = [f's{i:02}' for i in range(7)] + [f'r{i:02}' for i in range(7)]
        identity = {'schema': 'cec-w07-experiment-identity-v1',
                    'required_wallet_scan_groups': [14]}
        self.assertEqual(X.public_wallet_groups(identity, roster, self.exporter), [('all', roster)])

    def test_w08_splits_sender_and_recipient_groups_from_public_roster(self):
        roster = [name for i in range(7) for name in (f's{i:02}', f'r{i:02}')]
        identity = {'schema': 'cec-w08-experiment-identity-v1',
                    'required_wallet_scan_groups': [7, 7]}
        groups = X.public_wallet_groups(identity, roster, self.exporter)
        self.assertEqual([label for label, _ in groups], ['senders', 'recipients'])
        self.assertEqual([len(names) for _, names in groups], [7, 7])
        self.assertEqual(set(groups[0][1]), {f's{i:02}' for i in range(7)})
        self.assertEqual(set(groups[1][1]), {f'r{i:02}' for i in range(7)})

    def test_wallet_group_contract_rejects_missing_duplicate_or_misdeclared_wallets(self):
        identity = {'schema': 'cec-w08-experiment-identity-v1',
                    'required_wallet_scan_groups': [7, 7]}
        duplicate = [f's{i:02}' for i in range(7)] + [f'r{i:02}' for i in range(6)] + ['r05']
        with self.assertRaises(X.Refused):
            X.public_wallet_groups(identity, duplicate, self.exporter)
        with self.assertRaises(X.Refused):
            X.public_wallet_groups({**identity, 'required_wallet_scan_groups': [6, 8]},
                                   [f's{i:02}' for i in range(7)] + [f'r{i:02}' for i in range(7)],
                                   self.exporter)

    def test_cargo_record_requires_exact_scanner_entry_to_remain_ignored(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / 'target'
            image = target / 'release' / 'deps' / 'cec_wallet-0123456789abcdef'
            image.parent.mkdir(parents=True)
            image.write_bytes(b'fake-test-image')
            image.chmod(0o700)
            cargo_row = {'reason': 'compiler-artifact', 'target': {
                'name': 'cec_wallet', 'kind': ['lib'], 'src_path': str(X.ROOT / 'crates/cec-wallet/src/lib.rs')},
                'profile': {'test': True, 'opt_level': '3'}, 'features': [],
                'manifest_path': str(X.ROOT / 'crates/cec-wallet/Cargo.toml'),
                'executable': str(image), 'fresh': True}
            log = ('Running unittests src/lib.rs (' + str(image) + ')\n'
                'test privacy_scan_tests::actual_stopped_synthetic_run_wallet_privacy_scan ... ignored, explicit plan required\n'
                'test public::case ... ok\n'
                'test result: ok. 1 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 0.01s\n'
                + json.dumps(cargo_row) + '\n').encode()
            parsed, counts = X.parse_test_evidence(log, {'source_sha256': {}}, target)
            self.assertIs(parsed['fresh'], True)
            self.assertEqual(counts, (1, 0, 1, 0, 0))
            self.assertEqual(parsed['image_sha256'], X.sha(b'fake-test-image'))
            unsafe_log = log.replace(b'... ignored, explicit plan required', b'... ok')
            with self.assertRaises(X.Refused):
                X.parse_test_evidence(unsafe_log, {'source_sha256': {}}, target)

    def test_cargo_record_rejects_same_basename_from_a_different_target(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / 'target'
            selected = target / 'release' / 'deps' / 'cec_wallet-samehash'
            selected.parent.mkdir(parents=True)
            selected.write_bytes(b'fake-test-image')
            selected.chmod(0o700)
            other = root / 'other-target' / 'release' / 'deps' / selected.name
            other.parent.mkdir(parents=True)
            other.write_bytes(b'other-test-image')
            other.chmod(0o700)
            cargo_row = {'reason': 'compiler-artifact', 'target': {
                'name': 'cec_wallet', 'kind': ['lib'], 'src_path': str(X.ROOT / 'crates/cec-wallet/src/lib.rs')},
                'profile': {'test': True, 'opt_level': '3'}, 'features': [],
                'manifest_path': str(X.ROOT / 'crates/cec-wallet/Cargo.toml'),
                'executable': str(selected), 'fresh': False}
            log = ('Running unittests src/lib.rs (' + str(other) + ')\n'
                'test privacy_scan_tests::actual_stopped_synthetic_run_wallet_privacy_scan ... ignored\n'
                'test public::case ... ok\n'
                'test result: ok. 1 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 0.01s\n'
                + json.dumps(cargo_row) + '\n').encode()
            with self.assertRaisesRegex(X.Refused, 'SCANNER_EXECUTED_IMAGE_JOIN'):
                X.parse_test_evidence(log, {'source_sha256': {}}, target)

    def test_bounded_scanner_runner_catches_cancellation_and_reaps_child(self):
        dev = X.ROOT / 'scripts/cec-dev.py'
        expected = X.sha(dev.read_bytes())
        bounded, runner = X.pinned_bounded_command({'source_sha256': {'scripts/cec-dev.py': expected}})
        self.assertEqual(runner['record_schema'], 'cec-dev-bounded-command-record-v1')
        with tempfile.TemporaryDirectory(dir=X.ROOT / '.local', prefix='export-cancel-') as tmp:
            output = Path(tmp)
            pid_path = output / 'child.pid'
            code = ("import pathlib,subprocess,sys,time; "
                "p=subprocess.Popen([sys.executable,'-c','import time;time.sleep(30)']); "
                "pathlib.Path(sys.argv[1]).write_text(str(p.pid)); time.sleep(30)")
            timer = threading.Thread(target=lambda: (time.sleep(0.35), os.kill(os.getpid(), signal.SIGTERM)))
            timer.start()
            row = X.run_bounded(bounded, [sys.executable, '-c', code, str(pid_path)],
                X.ROOT, output, 'cancel', 10, os.environ.copy())
            timer.join(timeout=5)
            self.assertFalse(timer.is_alive())
            self.assertEqual(row['result'], 'FAIL')
            self.assertTrue(row['timed_out_or_interrupted'])
            receipt = json.loads((output / 'cancel.json').read_text())
            self.assertEqual(receipt, row)
            child = int(pid_path.read_text())
            for _ in range(100):
                if not Path(f'/proc/{child}').exists():
                    break
                time.sleep(0.01)
            else:
                self.fail('owned child remains after cancellation')

    def test_scanner_result_requires_signed_replay_and_unchanged_histories(self):
        result = {'schema': 'cec-wallet-privacy-scan-result-v1', 'status': 'PASS',
            'run_id': 'a' * 32, 'export_report_sha256': 'b' * 64, 'scanned_files': 9,
            'scanned_bytes': 1234, 'failed_public_file_index': None, 'matched': False,
            'history_kind': 'native_signed_history', 'verified_height': 8,
            'wallet_histories_unchanged': True,
            'coverage_counts': {'wallet_zip32_seed': 2, 'native_spending_key': 2,
                'native_full_viewing_key': 2, 'native_incoming_viewing_key': 4},
            'unique_matchers': 4}
        self.assertTrue(X.scan_result_valid(result, run_id='a' * 32,
            report_sha256='b' * 64, height=8, scanned_files=9, scanned_bytes=1234,
            wallet_count=2))
        for field, value in [('history_kind', 'trusted_genesis_only'),
                             ('wallet_histories_unchanged', False),
                             ('verified_height', 7), ('matched', True),
                             ('unique_matchers', 0), ('coverage_counts', None),
                             ('coverage_counts', {'native_spending_key': 2,
                                'native_full_viewing_key': 2, 'native_incoming_viewing_key': 4}),
                             ('coverage_counts', {'wallet_zip32_seed': 0, 'native_spending_key': 2,
                                'native_full_viewing_key': 2, 'native_incoming_viewing_key': 4}),
                             ('coverage_counts', {'wallet_zip32_seed': 1, 'native_spending_key': 2,
                                'native_full_viewing_key': 2, 'native_incoming_viewing_key': 4}),
                             ('coverage_counts', {'wallet_zip32_seed': 2, 'native_spending_key': 2,
                                'native_full_viewing_key': 2, 'native_incoming_viewing_key': 3})]:
            with self.subTest(field=field):
                self.assertFalse(X.scan_result_valid({**result, field: value}, run_id='a' * 32,
                    report_sha256='b' * 64, height=8, scanned_files=9, scanned_bytes=1234,
                    wallet_count=2))

    def test_allowlist_paths_reject_traversal_and_absolute_names(self):
        self.assertEqual(str(X.checked_relative('verified-history/result.json')),
                         'verified-history/result.json')
        for path in ('../secret', '/absolute', 'verified-history/../wallet.age', 'a//b'):
            with self.subTest(path=path), self.assertRaises(X.Refused):
                X.checked_relative(path)

    def test_stopped_run_manifest_must_match_the_reviewed_source_commit(self):
        source_commit = 'a' * 40
        run_id = 'b' * 32

        def read_manifest(code_commit_marker):
            with tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                manifest = {'schema': 'cec-lab-manifest-v0', 'run_id': run_id,
                    'mode': 'cec'}
                if code_commit_marker is not None:
                    manifest['code_commit'] = code_commit_marker
                raw = X.encoded(manifest)
                manifest_path = root / 'manifest.json'
                manifest_path.write_bytes(raw)
                manifest_path.chmod(0o600)
                run = SimpleNamespace(path=root, manifest_hash=X.sha(raw),
                    manifest={'run_id': run_id})
                return X.read_bound_run_manifest(run, {'source_commit': source_commit})

        manifest, raw = read_manifest(source_commit)
        self.assertEqual(manifest['code_commit'], source_commit)
        self.assertEqual(X.sha(raw), X.sha(X.encoded(manifest)))
        for code_commit_marker in ('c' * 40, None):
            with self.subTest(code_commit=code_commit_marker):
                with self.assertRaisesRegex(X.Refused, '^RUN_MANIFEST_IDENTITY$'):
                    read_manifest(code_commit_marker)


if __name__ == '__main__':
    unittest.main()
