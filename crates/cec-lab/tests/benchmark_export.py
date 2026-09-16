"""Bounded export-matcher regressions, with only private synthetic canaries."""
import base64
import contextlib
import importlib.machinery
import importlib.util
import os
import json
from pathlib import Path
import unittest
from types import SimpleNamespace
from unittest.mock import patch
import uuid

ROOT = Path(__file__).resolve().parents[3]
loader = importlib.machinery.SourceFileLoader('cec_benchmark_export_test', str(ROOT / 'scripts/cec-benchmark-export.py'))
spec = importlib.util.spec_from_loader(loader.name, loader)
export = importlib.util.module_from_spec(spec)
loader.exec_module(export)


class ExportTests(unittest.TestCase):
    def setUp(self):
        os.umask(0o077)
        self.path = ROOT / '.local' / ('benchmark-export-test-' + uuid.uuid4().hex)
        self.path.mkdir(mode=0o700)
        (self.path / 'RUN-SENTINEL.json').write_bytes(export.encoded({
            'schema': 'cec-operational-export-test-v0', 'canonical_path': str(self.path),
            'scope': 'private synthetic export canary test, no real network identity'}))

    def test_isolated_raw_hex_and_base64_encodings_reject(self):
        canary = os.urandom(32)
        patterns = export.patterns_for([canary])
        samples = [canary, canary.hex().encode(), canary.hex().upper().encode()]
        for encoder in [base64.b64encode, base64.urlsafe_b64encode]:
            samples.extend([encoder(canary), encoder(canary).rstrip(b'=')])
        for index, value in enumerate(samples):
            path = self.path / f'private-canary-{index}'
            path.write_bytes(b'prefix:' + value + b':suffix')
            with self.assertRaisesRegex(export.Failure, '^PRIVATE_EXPORT_SCAN_FAILED$'):
                export.scan(path, patterns)

    def test_embedded_base64_all_alignments_and_stream_boundary_reject(self):
        for length in [32, 64, 96]:
            canary = os.urandom(length)
            patterns = export.patterns_for([canary])
            for alignment in range(3):
                for index, encoder in enumerate([base64.b64encode, base64.urlsafe_b64encode]):
                    # The complete canary is embedded in a larger object before
                    # encoding; this differs from encoding the canary alone.
                    raw = os.urandom(18 + alignment) + canary + os.urandom(7)
                    encoded = encoder(raw)
                    path = self.path / f'private-object-{length}-{alignment}-{index}'
                    path.write_bytes(b'.' * (65536 - 44) + encoded + b':end')
                    with self.assertRaisesRegex(export.Failure, '^PRIVATE_EXPORT_SCAN_FAILED$'):
                        export.scan(path, patterns)

    def test_unrelated_bytes_pass_and_size_bound_is_enforced(self):
        patterns = export.patterns_for([os.urandom(32)])
        path = self.path / 'public-candidate'
        path.write_bytes(b'{"status":"PASS","samples":5}\n')
        self.assertEqual(export.scan(path, patterns), path.stat().st_size)
        with patch.object(export, 'MAX_FILE', 8):
            with self.assertRaisesRegex(export.Failure, '^SCAN_FILE_BOUND$'):
                export.scan(path, patterns)

    def test_path_escape_symlink_and_duplicate_metadata_are_rejected(self):
        path = self.path / 'metadata.json'
        path.write_text('{"run_id":"a","run_id":"b"}')
        with self.assertRaisesRegex(export.Failure, '^DUPLICATE_JSON_FIELD$'):
            export.read_json(path)
        with self.assertRaisesRegex(export.Failure, '^FILE_PATH_BOUND$'):
            export.source_file(self.path, '../metadata.json')
        link = self.path / 'metadata-link'
        link.symlink_to(path)
        with self.assertRaisesRegex(export.Failure, '^FILE_OWNERSHIP$'):
            export.source_file(self.path, 'metadata-link')

    def lifecycle_fixture(self):
        # Synthetic metadata isolates export lifecycle behavior. It is not a
        # cryptographic or network fixture, and every output stays under .local.
        run_id = uuid.uuid4().hex
        manifest = {'run_id': run_id, 'mode': 'cec', 'config_hash_hex': 'a' * 64,
                    'profile_id_hex': 'b' * 64, 'engine_genesis_sha256': 'c' * 64}
        manifest_hash = 'd' * 64
        support = self.path / 'synthetic-support'
        base = support / 'evidence/lab' / run_id / 'baseline'
        base.mkdir(parents=True, mode=0o700)
        (base / 'public.json').write_bytes(b'{"scope":"synthetic export lifecycle only"}\n')
        (base / 'report.json').write_bytes(export.encoded({
            'status': 'PASS', 'private_key_scan': 'PASS', 'run_id': run_id,
            'output': str(base), 'files_sha256': {'public.json': export.digest(base / 'public.json')}}))
        candidate = self.path / 'evidence/closed-loop-test/candidate-summary-test'
        candidate.mkdir(parents=True, mode=0o700)
        minimal = {'run_id': run_id, 'mode': 'cec', 'config_hash_hex': 'a' * 64}
        identity = {**manifest, 'input_sha256': {'run_manifest': manifest_hash}}
        for name, value in [('benchmark-result.json', minimal), ('companion.json', minimal), ('identity.json', identity)]:
            (candidate / name).write_bytes(export.encoded(value))
        (candidate / 'experiment-report.md').write_text('Synthetic export lifecycle fixture only.\n')
        (candidate / 'files-sha256.json').write_bytes(export.encoded({
            'schema': 'cec-private-summary-files-v0', 'privacy_export_status': 'NOT_SCANNED_PRIVATE_STAGING',
            'files_sha256': {name: export.digest(candidate / name) for name in export.CANDIDATE_FILES}}))
        run = SimpleNamespace(path=self.path, manifest=manifest, manifest_hash=manifest_hash,
                              processes=lambda: [], check_process=lambda _: False,
                              lock=lambda *args: contextlib.nullcontext())

        def new_directory(path):
            path.mkdir(mode=0o700)

        def write_new(path, raw):
            with path.open('xb') as stream:
                stream.write(raw)

        lab = SimpleNamespace(Run=lambda _: run, new_directory=new_directory, write_new=write_new,
                              atomic_json=lambda path, value: path.write_bytes(export.encoded(value)))
        argv = ['cec-benchmark-export.py', '--run-dir', str(self.path), '--name', 'test',
                '--candidate-name', 'test', '--base-report', str(base)]
        return support, base, candidate, lab, argv

    def test_failed_final_readback_returns_export_to_private_staging(self):
        support, base, candidate, lab, argv = self.lifecycle_fixture()
        original_core = (base / 'report.json').read_bytes()
        original_candidate = (candidate / 'files-sha256.json').read_bytes()
        real_digest = export.digest

        def fail_final(path):
            if path.name == 'public.json' and '-benchmark-' in path.parent.name:
                return '0' * 64
            return real_digest(path)

        with patch.object(export, 'SUPPORT', support), patch.object(export, 'load_lab', return_value=lab), \
                patch.object(export, 'actual_patterns', return_value=export.patterns_for([os.urandom(32)])), \
                patch.object(export, 'digest', side_effect=fail_final), patch('sys.argv', argv):
            with self.assertRaisesRegex(export.Failure, '^EXPORTED_HASH_MISMATCH$'):
                export.main()
        self.assertEqual(sorted(path.name for path in base.parent.iterdir()), ['baseline'])
        stages = list((self.path / 'evidence').glob('benchmark-export-staging-*'))
        self.assertEqual(len(stages), 1)
        self.assertTrue((stages[0] / 'EXPORT-FAILED.json').is_file())
        self.assertEqual(json.loads((stages[0] / 'report.json').read_bytes())['status'], 'FAIL')
        self.assertEqual((base / 'report.json').read_bytes(), original_core)
        self.assertEqual((candidate / 'files-sha256.json').read_bytes(), original_candidate)

    def test_mismatched_candidate_identity_cannot_create_export(self):
        support, base, candidate, lab, argv = self.lifecycle_fixture()
        identity = json.loads((candidate / 'identity.json').read_bytes())
        identity['profile_id_hex'] = 'e' * 64
        (candidate / 'identity.json').write_bytes(export.encoded(identity))
        with patch.object(export, 'SUPPORT', support), patch.object(export, 'load_lab', return_value=lab), \
                patch('sys.argv', argv):
            with self.assertRaisesRegex(export.Failure, '^CANDIDATE_IMMUTABLE_CONTEXT$'):
                export.main()
        self.assertEqual(sorted(path.name for path in base.parent.iterdir()), ['baseline'])
        self.assertFalse(list((self.path / 'evidence').glob('benchmark-export-staging-*')))


if __name__ == '__main__':
    unittest.main(verbosity=2)
