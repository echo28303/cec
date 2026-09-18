"""Independent bounded exporter identity/rollback checks; public fixtures only.

Runs the 96 existing exporter methods plus this file's boundary methods. No
native process, private run, proof, wallet secret, or actual evidence is used.
"""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]
spec = importlib.util.spec_from_file_location('identity_boundary_review', ROOT / 'crates/cec-lab/tests/sequential_export_review.py')
R = importlib.util.module_from_spec(spec)
spec.loader.exec_module(R)
X = R.X


class ExportIdentityBoundary(unittest.TestCase):
    setUp = R.SequentialExportReview.setUp
    context = R.SequentialExportReview.context
    cli = R.SequentialExportReview.cli
    prepared = R.SequentialExportReview.prepared

    def path_for(self, c, name):
        return c.base / 'report.json' if name == 'core' else c.directory / (name + '.json')

    def fail_metadata(self, c, name):
        path = self.path_for(c, name)
        body = X.H.parse(path.read_bytes())
        body['status'] = 'FAIL'
        if name == 'core':
            body['private_key_scan'] = 'FAIL'
        elif name == 'closeout':
            body['supervisor_result_status'] = 'FAIL'
        else:
            body['failure_code'] = 'PUBLIC_BOUNDARY_FAILURE'
        self.fixture.f.put(path, body)

    def private_failure(self, c, report=True):
        self.assertEqual(list(c.base.parent.iterdir()), [c.base])
        failures = list((c.run.path / 'evidence').glob('sequential-export-staging-*/EXPORT-FAILED.json'))
        self.assertEqual(len(failures), 1)
        stage = failures[0].parent
        self.assertEqual(stage.stat().st_mode & 0o077, 0)
        self.assertEqual(X.H.parse(failures[0].read_bytes()), {'status': 'FAIL', 'retained_privately': True})
        if report:
            self.assertEqual(X.H.parse((stage / 'report.json').read_bytes())['status'], 'FAIL')

    def test_failed_metadata_during_first_copy_rejected_privately(self):
        for name in ('result', 'closeout', 'core'):
            with self.subTest(name=name):
                self.setUp()
                c, changed, original = self.prepared(), [], X.shutil.copyfile
                def copyfile(source, target):
                    value = original(source, target)
                    if not changed:
                        self.fail_metadata(c, name)
                        changed.append(name)
                    return value
                with patch.object(X.shutil, 'copyfile', side_effect=copyfile):
                    with self.assertRaisesRegex(X.Failure, 'EXPORT_INPUT_CHANGED'):
                        self.cli(c)
                self.assertEqual(changed, [name])
                self.private_failure(c)

    def test_failed_metadata_after_final_rename_rejected_privately(self):
        for name in ('result', 'closeout', 'core'):
            with self.subTest(name=name):
                self.setUp()
                c, changed, original = self.prepared(), [], X.os.rename
                def rename(source, target):
                    value = original(source, target)
                    if Path(target).parent == c.base.parent and not changed:
                        self.fail_metadata(c, name)
                        changed.append(name)
                    return value
                with patch.object(X.os, 'rename', side_effect=rename):
                    with self.assertRaisesRegex(X.Failure, 'EXPORT_INPUT_CHANGED'):
                        self.cli(c)
                self.assertEqual(changed, [name])
                self.private_failure(c)

    def test_missing_metadata_after_final_rename_rejected_privately(self):
        for name in ('result', 'closeout', 'core'):
            with self.subTest(name=name):
                self.setUp()
                c, changed, original = self.prepared(), [], X.os.rename
                def rename(source, target):
                    value = original(source, target)
                    if Path(target).parent == c.base.parent and not changed:
                        self.path_for(c, name).unlink()
                        changed.append(name)
                    return value
                with patch.object(X.os, 'rename', side_effect=rename):
                    with self.assertRaisesRegex(X.Failure, 'EXPORT_INPUT_READ'):
                        self.cli(c)
                self.assertEqual(changed, [name])
                self.private_failure(c)

    def test_placement_exception_before_or_after_rename_rolls_back(self):
        for after in (False, True):
            with self.subTest(after=after):
                self.setUp()
                c, changed, original = self.prepared(), [], X.os.rename
                def rename(source, target):
                    if Path(target).parent == c.base.parent and not changed:
                        changed.append(True)
                        if after:
                            original(source, target)
                        raise OSError('PUBLIC_PLACEMENT_FAILURE')
                    return original(source, target)
                with patch.object(X.os, 'rename', side_effect=rename):
                    with self.assertRaisesRegex(OSError, 'PUBLIC_PLACEMENT_FAILURE'):
                        self.cli(c)
                self.assertEqual(changed, [True])
                self.private_failure(c)

    def test_prepare_projection_drift_leaves_no_candidate(self):
        for name in ('result', 'closeout'):
            with self.subTest(name=name):
                self.setUp()
                c, original = self.context(), X.resource_projection
                def project(*args, **kwargs):
                    value = original(*args, **kwargs)
                    self.fail_metadata(c, name)
                    return value
                with patch.object(X, 'resource_projection', side_effect=project):
                    with self.assertRaisesRegex(X.Failure, 'EXPORT_INPUT_CHANGED'):
                        self.cli(c)
                self.assertFalse((c.directory / 'candidate-summary-independent-review').exists())
                self.assertEqual(list(c.base.parent.iterdir()), [c.base])

    def test_prepare_final_drift_keeps_only_unscanned_private_candidate(self):
        c, original = self.context(), X.write_candidate
        def write(*args, **kwargs):
            value = original(*args, **kwargs)
            self.fail_metadata(c, 'closeout')
            return value
        with patch.object(X, 'write_candidate', side_effect=write):
            with self.assertRaisesRegex(X.Failure, 'EXPORT_INPUT_CHANGED'):
                self.cli(c)
        candidate = c.directory / 'candidate-summary-independent-review'
        self.assertEqual(candidate.stat().st_mode & 0o077, 0)
        self.assertEqual(X.H.parse((candidate / 'files-sha256.json').read_bytes())['privacy_export_status'], 'NOT_SCANNED_PRIVATE_STAGING')
        self.assertEqual(list(c.base.parent.iterdir()), [c.base])

    def test_initial_failed_status_schema_and_failure_fields_rejected(self):
        cases = [('result', 'status', 'FAIL'), ('result', 'schema', 'wrong'),
                 ('result', 'driver_exit_code', True), ('result', 'failure_code', 'PUBLIC_FAILURE'),
                 ('result', 'cleanup_error', 'PUBLIC_FAILURE'), ('result', 'termination_signal', 15),
                 ('closeout', 'status', 'FAIL'), ('closeout', 'schema', 'wrong'),
                 ('closeout', 'supervisor_result_status', 'FAIL'),
                 ('closeout', 'lifecycle_accounting_complete', 1),
                 ('closeout', 'result_sha256', 'ff' * 32), ('core', 'private_key_scan', 'FAIL')]
        for name, field, value in cases:
            with self.subTest(name=name, field=field):
                self.setUp()
                c = self.prepared()
                path = self.path_for(c, name)
                body = X.H.parse(path.read_bytes())
                body[field] = value
                self.fixture.f.put(path, body)
                with self.assertRaises(X.Failure):
                    self.cli(c)
                self.assertEqual(list(c.base.parent.iterdir()), [c.base])

    def test_missing_and_wrong_json_container_fail_closed(self):
        for name in ('result', 'closeout', 'core'):
            for raw in (None, b'[]', b'null', b'"PASS"', b'{}', b'[' * 2000 + b']' * 2000):
                with self.subTest(name=name, raw=raw):
                    self.setUp()
                    c = self.prepared()
                    path = self.path_for(c, name)
                    if raw is None:
                        path.unlink()
                    else:
                        self.fixture.f.put(path, raw)
                    with self.assertRaises((X.Failure, KeyError, TypeError, FileNotFoundError)):
                        self.cli(c)
                    self.assertEqual(list(c.base.parent.iterdir()), [c.base])

    def test_snapshot_rejects_file_types_permissions_and_bounds(self):
        root = Path(self.fixture.f.tmp.name)
        for kind in ('symlink', 'fifo', 'directory', 'public-mode', 'empty', 'oversize'):
            with self.subTest(kind=kind):
                path = root / ('snapshot-' + kind)
                if kind == 'symlink':
                    target = self.fixture.f.put(root / 'snapshot-target', {})
                    path.symlink_to(target)
                elif kind == 'fifo':
                    os.mkfifo(path, 0o600)
                elif kind == 'directory':
                    path.mkdir(mode=0o700)
                else:
                    self.fixture.f.put(path, b'' if kind == 'empty' else b'{}')
                    if kind == 'public-mode':
                        path.chmod(0o644)
                    if kind == 'oversize':
                        with path.open('r+b') as stream:
                            stream.truncate(X.S.MAX_PUBLIC_JSON + 1)
                with self.assertRaisesRegex(X.Failure, 'EXPORT_INPUT_(READ|FILE|BOUND)'):
                    X.ExportInputs().read(path)

    def test_snapshot_parser_rejects_duplicate_nonfinite_and_invalid_utf8(self):
        root = Path(self.fixture.f.tmp.name)
        for index, raw in enumerate((b'{"status":"FAIL","status":"PASS"}', b'{"n":NaN}', b'\xff')):
            with self.subTest(index=index):
                path = self.fixture.f.put(root / ('malformed-' + str(index)), raw)
                with self.assertRaises(X.H.Invalid):
                    X.ExportInputs().read(path)

    def test_snapshot_value_and_hash_derive_from_same_opened_bytes(self):
        root = Path(self.fixture.f.tmp.name)
        raw = b'{ "status" : "PASS" }\n'
        path = self.fixture.f.put(root / 'held-bytes', raw)
        original = X.H.parse
        def parse(data):
            value = original(data)
            self.fixture.f.put(path, {'status': 'FAIL'})
            return value
        inputs = X.ExportInputs()
        with patch.object(X.H, 'parse', side_effect=parse):
            value, digest = inputs.read(path)
        self.assertEqual(value, {'status': 'PASS'})
        self.assertEqual(digest, hashlib.sha256(raw).hexdigest())
        with self.assertRaisesRegex(X.Failure, 'EXPORT_INPUT_CHANGED'):
            inputs.check()


if __name__ == '__main__':
    for relative in ('scripts/cec-concurrent-export.py', 'crates/cec-lab/tests/export_identity_boundary.py',
                     'crates/cec-lab/tests/sequential_export_review.py', 'crates/cec-lab/tests/sequential_namespace_export.py',
                     'crates/cec-lab/tests/concurrent_export.py'):
        print('REVIEW_SOURCE ' + json.dumps({'path': relative, 'sha256': hashlib.sha256((ROOT / relative).read_bytes()).hexdigest()}), flush=True)
    suite = unittest.TestSuite(unittest.defaultTestLoader.loadTestsFromTestCase(cls)
        for cls in (ExportIdentityBoundary, R.SequentialExportReview, R.F.SequentialExport, R.F.F.ConcurrentExport))
    outcome = unittest.TextTestRunner(verbosity=2).run(suite)
    print('REVIEW_COUNTS ' + json.dumps({'tests': outcome.testsRun, 'failures': len(outcome.failures),
        'errors': len(outcome.errors), 'skipped': len(outcome.skipped)}), flush=True)
    raise SystemExit(not outcome.wasSuccessful())
