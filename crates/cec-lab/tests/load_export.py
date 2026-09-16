"""Finite-load export contracts and private synthetic failure retention.

These tests exercise the export tool, not consensus or cryptography. They never
read real wallet/validator secrets and retain their bounded fixtures under .local.
"""
import contextlib
import copy
import importlib.util
import io
import json
import os
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import uuid

ROOT = Path(__file__).resolve().parents[3]
spec = importlib.util.spec_from_file_location('cec_load_export_test', ROOT / 'scripts/cec-load-export.py')
export = importlib.util.module_from_spec(spec)
spec.loader.exec_module(export)


class LoadExportTests(unittest.TestCase):
    def setUp(self):
        os.umask(0o077)
        self.path = ROOT / '.local' / ('load-export-test-' + uuid.uuid4().hex)
        self.path.mkdir(mode=0o700)
        (self.path / 'RUN-SENTINEL.json').write_bytes(export.encoded({
            'schema': 'cec-operational-export-test-v0', 'canonical_path': str(self.path),
            'scope': 'private synthetic export test; no real network identity'}))

    def context_fixture(self, kind='real_wallet', mode='cec', status='PASS'):
        manifest = {'run_id': uuid.uuid4().hex, 'mode': mode, 'config_hash_hex': 'a' * 64,
                    'profile_id_hex': 'b' * 64, 'engine_genesis_sha256': 'c' * 64,
                    'resources': {'scope': 'synthetic'},
                    'validators': [{'operator_id': f'v{i:03d}'} for i in range(4)]}
        manifest_hash = 'd' * 64
        supervisor = {'schema': 'cec-load-supervisor-v1', 'run_id': manifest['run_id'],
                      'mode': mode, 'kind': kind, 'status': status,
                      'manifest_sha256': manifest_hash, 'driver_sha256': 'e' * 64,
                      'supervisor_sha256': 'f' * 64, 'workload_sha256': '1' * 64,
                      'schedule_sha256': '2' * 64, 'lifecycle_helper_sha256': '3' * 64,
                      'validated_resource_settings': manifest['resources']}
        supervisor_hash = '4' * 64
        identity = {'schema': 'cec-finite-load-identity-v1', **manifest, 'kind': kind,
                    'input_sha256': {'run_manifest': manifest_hash, 'supervisor_result': supervisor_hash},
                    'privacy_export_status': 'NOT_SCANNED_PRIVATE_STAGING',
                    'driver_binary_sha256': supervisor['driver_sha256'],
                    **{key: supervisor[key] for key in ('supervisor_sha256', 'workload_sha256',
                       'schedule_sha256', 'lifecycle_helper_sha256', 'validated_resource_settings')}}
        companion = {'schema': 'cec-finite-load-summary-v1', **manifest, 'kind': kind, 'status': status,
                     'privacy_export_status': 'NOT_SCANNED_PRIVATE_STAGING'}
        summary = {'run_id': manifest['run_id'], 'mode': mode, 'status': status,
                   'config_hash_hex': manifest['config_hash_hex']}
        return summary, companion, identity, manifest, manifest_hash, supervisor, supervisor_hash

    def test_both_classes_modes_and_terminal_outcomes_keep_their_context(self):
        for kind in ['real_wallet', 'consensus_only']:
            for mode in ['cec', 'bft-control']:
                for status in ['PASS', 'FAIL']:
                    with self.subTest(kind=kind, mode=mode, status=status):
                        export.validate_load_context(*self.context_fixture(kind, mode, status))

    def test_mixed_classes_identities_execution_or_status_are_rejected(self):
        mutations = [
            (1, 'schema', 'cec-closed-loop-summary-v0', 'FINITE_LOAD_SCHEMA_REQUIRED'),
            (2, 'schema', 'cec-closed-loop-identity-v0', 'FINITE_LOAD_SCHEMA_REQUIRED'),
            (1, 'kind', 'consensus_only', 'FINITE_LOAD_CLASS_REQUIRED'),
            (5, 'kind', 'consensus_only', 'SUPERVISOR_CONTEXT'),
            (0, 'status', 'FAIL', 'TERMINAL_OBSERVATION_CONTEXT'),
            (5, 'status', 'RUNNING', 'TERMINAL_OBSERVATION_CONTEXT'),
            (1, 'privacy_export_status', 'PASS', 'PRIVATE_CANDIDATE_REQUIRED'),
            (1, 'mode', 'bft-control', 'CANDIDATE_RUN_CONTEXT'),
            (2, 'run_id', '5' * 32, 'CANDIDATE_RUN_CONTEXT'),
            (1, 'profile_id_hex', '5' * 64, 'CANDIDATE_IMMUTABLE_CONTEXT'),
            (1, 'engine_genesis_sha256', '5' * 64, 'CANDIDATE_IMMUTABLE_CONTEXT'),
            (2, 'config_hash_hex', '5' * 64, 'CANDIDATE_IMMUTABLE_CONTEXT'),
            (0, 'config_hash_hex', '5' * 64, 'BENCHMARK_CONTEXT'),
            (2, 'driver_binary_sha256', '5' * 64, 'CANDIDATE_EXECUTION_CONTEXT'),
            (2, 'schedule_sha256', '5' * 64, 'CANDIDATE_EXECUTION_CONTEXT'),
            (2, 'validated_resource_settings', {}, 'CANDIDATE_RESOURCE_CONTEXT'),
        ]
        for index, field, value, code in mutations:
            with self.subTest(index=index, field=field):
                args = list(copy.deepcopy(self.context_fixture()))
                args[index][field] = value
                with self.assertRaisesRegex(export.Failure, '^' + code + '$'):
                    export.validate_load_context(*args)
        for field in ['run_manifest', 'supervisor_result']:
            args = list(self.context_fixture())
            args[2]['input_sha256'][field] = '0' * 64
            with self.assertRaisesRegex(export.Failure, '^CANDIDATE_INPUT_CONTEXT$'):
                export.validate_load_context(*args)

    def test_failed_setup_may_lack_schedule_but_never_execution_identity(self):
        args = list(self.context_fixture(status='FAIL'))
        args[2]['schedule_sha256'] = args[5]['schedule_sha256'] = None
        export.validate_load_context(*args)
        args[2]['driver_binary_sha256'] = args[5]['driver_sha256'] = None
        with self.assertRaisesRegex(export.Failure, '^CANDIDATE_EXECUTION_CONTEXT$'):
            export.validate_load_context(*args)

    def test_changed_helper_is_rejected_before_its_code_can_execute(self):
        scripts = self.path / 'scripts'
        scripts.mkdir(mode=0o700)
        helper = scripts / 'cec-benchmark-export.py'
        marker = self.path / 'UNEXPECTED-EXECUTION'
        helper.write_text('from pathlib import Path\nPath(' + repr(str(marker)) + ').touch()\n')
        with patch.object(export, 'ROOT', self.path):
            with self.assertRaisesRegex(ValueError, '^REVIEWED_EXPORT_HELPER_CHANGED$'):
                export.checked_helper()
        self.assertFalse(marker.exists())

    def lifecycle_fixture(self):
        summary, companion, identity, manifest, manifest_hash, supervisor, _ = self.context_fixture()
        support = self.path / 'synthetic-support'
        base = support / 'evidence/lab' / manifest['run_id'] / 'baseline'
        base.mkdir(parents=True, mode=0o700)
        (base / 'public.json').write_bytes(b'{"scope":"synthetic export lifecycle only"}\n')
        history = base / 'verified-history'
        history.mkdir(mode=0o700)
        verified = {'status': 'VERIFIED_SIGNED_FULL_REPLAY', 'height': 2,
                    'scope': 'synthetic structural fixture, no native crypto claim'}
        replay = {'status': 'PASS', 'height': 2, 'validators': 4, 'verified': verified,
                  'evidence': 'evidence/verify-synthetic', 'commands': []}
        for node in manifest['validators']:
            operator = node['operator_id']
            (history / operator).mkdir(mode=0o700)
            for current in range(1, 3):
                for kind in ['block', 'commit']:
                    (history / operator / f'{kind}-{current}.json').write_bytes(b'{"synthetic":true}\n')
            log = history / (operator + '-observer.log')
            log.write_bytes(export.encoded(verified))
            replay['commands'].append({'exit_code': 0, 'log_sha256': export.digest(log)})
        (history / 'result.json').write_bytes(export.encoded(replay))
        supervisor['verified_replay'] = replay
        core_files = {str(p.relative_to(base)): export.digest(p) for p in base.rglob('*') if p.is_file()}
        (base / 'report.json').write_bytes(export.encoded({
            'status': 'PASS', 'private_key_scan': 'PASS', 'run_id': manifest['run_id'],
            'output': str(base), 'files_sha256': core_files}))
        experiment = self.path / 'evidence/finite-load-test'
        candidate = experiment / 'candidate-summary-test'
        candidate.mkdir(parents=True, mode=0o700)
        (experiment / 'result.json').write_bytes(export.encoded(supervisor))
        identity['input_sha256']['supervisor_result'] = export.digest(experiment / 'result.json')
        for name, value in [('benchmark-result.json', summary), ('companion.json', companion), ('identity.json', identity)]:
            (candidate / name).write_bytes(export.encoded(value))
        (candidate / 'experiment-report.md').write_text('Synthetic export lifecycle fixture only.\n')
        (candidate / 'files-sha256.json').write_bytes(export.encoded({
            'schema': 'cec-private-summary-files-v0', 'privacy_export_status': 'NOT_SCANNED_PRIVATE_STAGING',
            'files_sha256': {name: export.digest(candidate / name) for name in export.CANDIDATE_FILES}}))
        run = SimpleNamespace(path=self.path, manifest=manifest, manifest_hash=manifest_hash,
                              processes=lambda: [], check_process=lambda _: False,
                              lock=lambda *args: contextlib.nullcontext())
        def write_new(path, raw):
            with path.open('xb') as stream:
                stream.write(raw)
        lab = SimpleNamespace(Run=lambda _: run, new_directory=lambda p: p.mkdir(mode=0o700),
                              write_new=write_new, atomic_json=lambda p, v: p.write_bytes(export.encoded(v)))
        argv = ['cec-load-export.py', '--run-dir', str(self.path), '--name', 'test',
                '--candidate-name', 'test', '--base-report', str(base)]
        return support, base, candidate, lab, argv

    def patches(self, support, lab, argv, canary):
        stack = contextlib.ExitStack()
        stack.enter_context(patch.object(export, 'SUPPORT', support))
        stack.enter_context(patch.object(export, 'load_lab', return_value=lab))
        stack.enter_context(patch.object(export, 'actual_patterns', return_value=export.helper.patterns_for([canary])))
        stack.enter_context(patch('sys.argv', argv))
        stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
        return stack

    def test_success_exports_only_fixed_files_with_wallet_scan_explicitly_pending(self):
        support, base, candidate, lab, argv = self.lifecycle_fixture()
        with self.patches(support, lab, argv, os.urandom(32)):
            export.main()
        placed = [p for p in base.parent.iterdir() if p != base]
        self.assertEqual(len(placed), 1)
        report = export.read_json(placed[0] / 'report.json')
        self.assertEqual(report['kind'], 'real_wallet')
        self.assertEqual(report['wallet_derived_scan'], 'NOT_RUN_FOR_THIS_EXPORT')
        self.assertEqual(report['replay_binding'], 'EXACT_SUPERVISOR_REPLAY_AND_COMPLETE_HISTORY_ALLOWLIST')
        expected = set(export.read_json(base / 'report.json')['files_sha256']) | {
            'benchmarks/test/' + n for n in export.CANDIDATE_FILES | {'files-sha256.json'}}
        self.assertEqual(set(report['files_sha256']), expected)
        for name, expected_hash in report['files_sha256'].items():
            self.assertEqual(export.digest(placed[0] / name), expected_hash)

    def test_same_run_stale_core_and_missing_history_cannot_create_export(self):
        for failure in ['stale_core', 'missing_block', 'wrong_observer_hash']:
            with self.subTest(failure=failure):
                if failure != 'stale_core':
                    self.setUp()
                support, base, candidate, lab, argv = self.lifecycle_fixture()
                core = export.read_json(base / 'report.json')
                if failure == 'stale_core':
                    # A separately hash-valid older result from the same run.
                    path = base / 'verified-history/result.json'
                    old = export.read_json(path)
                    old['height'] = old['verified']['height'] = 1
                    path.write_bytes(export.encoded(old))
                    core['files_sha256']['verified-history/result.json'] = export.digest(path)
                    code = 'BASE_SUPERVISOR_REPLAY_MISMATCH'
                elif failure == 'missing_block':
                    del core['files_sha256']['verified-history/v003/block-1.json']
                    code = 'BASE_REPLAY_COVERAGE'
                else:
                    core['files_sha256']['verified-history/v003-observer.log'] = '0' * 64
                    code = 'REPLAY_OBSERVER_LOG'
                (base / 'report.json').write_bytes(export.encoded(core))
                with self.patches(support, lab, argv, os.urandom(32)):
                    with self.assertRaisesRegex(export.Failure, '^' + code + '$'):
                        export.main()
                self.assertEqual(list(base.parent.iterdir()), [base])
                self.assertFalse(list((self.path / 'evidence').glob('benchmark-export-staging-*')))

    def test_no_replay_is_explicit_failed_observation_only(self):
        values = self.context_fixture(status='FAIL')
        outcome = export.validate_replay_bundle(self.path, {}, values[5], values[3])
        self.assertEqual(outcome, 'NO_SUPERVISOR_REPLAY_FAILED_OBSERVATION')
        values[5]['status'] = 'PASS'
        with self.assertRaisesRegex(export.Failure, '^PASS_REPLAY_REQUIRED$'):
            export.validate_replay_bundle(self.path, {}, values[5], values[3])

    def test_canary_rejection_and_failed_final_readback_leave_no_public_pass(self):
        for failure in ['canary', 'readback']:
            with self.subTest(failure=failure):
                # Keep each isolated fixture intact to retain failure evidence.
                if failure == 'readback':
                    self.setUp()
                support, base, candidate, lab, argv = self.lifecycle_fixture()
                canary = os.urandom(32)
                if failure == 'canary':
                    (base / 'public.json').write_bytes(canary)
                    core = export.read_json(base / 'report.json')
                    core['files_sha256']['public.json'] = export.digest(base / 'public.json')
                    (base / 'report.json').write_bytes(export.encoded(core))
                original_core = (base / 'report.json').read_bytes()
                original_candidate = (candidate / 'files-sha256.json').read_bytes()
                real_digest = export.digest
                def fail_readback(path):
                    if failure == 'readback' and path.name == 'public.json' and '-benchmark-' in path.parent.name:
                        return '0' * 64
                    return real_digest(path)
                code = 'PRIVATE_EXPORT_SCAN_FAILED' if failure == 'canary' else 'EXPORTED_HASH_MISMATCH'
                with self.patches(support, lab, argv, canary), patch.object(export, 'digest', side_effect=fail_readback):
                    with self.assertRaisesRegex(export.Failure, '^' + code + '$'):
                        export.main()
                self.assertEqual(list(base.parent.iterdir()), [base])
                stages = list((self.path / 'evidence').glob('benchmark-export-staging-*'))
                self.assertEqual(len(stages), 1)
                self.assertTrue((stages[0] / 'EXPORT-FAILED.json').is_file())
                if (stages[0] / 'report.json').exists():
                    self.assertEqual(export.read_json(stages[0] / 'report.json')['status'], 'FAIL')
                self.assertEqual((base / 'report.json').read_bytes(), original_core)
                self.assertEqual((candidate / 'files-sha256.json').read_bytes(), original_candidate)


if __name__ == '__main__':
    unittest.main(verbosity=2)
