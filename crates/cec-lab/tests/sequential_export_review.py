"""Independent public sequential exporter review at exact source 6e27b33.

No processes, namespaces, native tools, wallet secrets or amounts are read.
Existing public structural fixtures supply run/freezes/service and scanner
contexts; actual CLI dispatch, projection, readbacks, combine and file placement
execute. Counterexamples retain the expected fail-closed assertion.
"""
import contextlib
import copy
import hashlib
import importlib.util
import io
import json
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]


def module(name, relative):
    spec = importlib.util.spec_from_file_location(name, ROOT / relative)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


F = module('independent_sequential_export_fixtures', 'crates/cec-lab/tests/sequential_namespace_export.py')
X = F.X


class SequentialExportReview(unittest.TestCase):
    def setUp(self):
        self.fixture = F.SequentialExport(methodName='runTest')
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)

    def context(self):
        support, lab, run, directory, _, _, base = self.fixture.export_fixture()
        run.lock = lambda _: contextlib.nullcontext()
        supervisor = X.S.read_json(directory / 'result.json', private=True)
        self.assertEqual(supervisor['schema'], 'cec-sequential-namespace-supervisor-v1')
        # Actual K stopped shape: it deliberately has no old closed-loop run_id.
        self.assertEqual(set(supervisor['stopped']),
            {'status', 'history_preserved', 'already_stopped', 'process_records'})
        supervisor.update(namespace_lease_released=True, namespace_fds_closed=True)
        freezes = supervisor['freezes']
        descriptor = self.fixture.f.put(support / 'evidence/sequential-build.json',
            {'binaries': {'driver': {'path': '/public-fixture-driver'}}})
        network = self.fixture.f.put(support / 'evidence/sequential-network.json', {'public_fixture': True})
        freezes.update(driver_freeze_sha256=X.S.sha(descriptor), network_freeze_sha256=X.S.sha(network))
        supervisor['supervisor_sha256'] = X.PINS['supervisor'][1]
        supervisor['resource_contract_before']['unit'] = 'cec-public-nonexistent.service'
        resources = X.S.read_json(directory / 'resources.json', X.S.MAX_RESOURCE_JSON, True)
        resources['network_accounting']['binding']['freeze_sha256'] = X.A.digest(freezes)
        self.fixture.f.put(directory / 'resources.json', resources)
        self.fixture.f.put(directory / 'result.json', supervisor)
        closeout = {'schema': 'cec-sequential-closeout-v1', 'status': 'PASS',
            'supervisor_result_status': 'PASS', 'run_id': run.manifest['run_id'], 'cgroup_io_mode': 'required',
            'lifecycle_accounting_complete': True, 'resource_accounting_disposition': 'MATCHING_LIFECYCLE_ACCOUNTING',
            'result_sha256': X.S.sha(directory / 'result.json')}
        self.fixture.f.put(directory / 'closeout.json', closeout)
        args = SimpleNamespace(action='prepare', execution='sequential', run_dir=run.path,
            driver_freeze=descriptor, network_freeze=network, name='public',
            candidate_name='independent-review', base_report=None)
        return SimpleNamespace(support=support, lab=lab, run=run, directory=directory,
            base=base, args=args, freezes=freezes)

    def cli(self, context):
        c = context
        with contextlib.ExitStack() as patches:
            for obj, name, replacement in (
                (X.argparse.ArgumentParser, 'parse_args', lambda _: c.args),
                (X, 'SUPPORT', c.support),
                (X.S, 'load_lifecycle', lambda: None),
                (X.S, 'load_reviewed_run', lambda *a: (c.lab, c.run)),
                (X.S, 'systemd_properties', lambda *a: {}),
                (X.S, 'stopped_unit', lambda *a: {'scope': 'PUBLIC_SERVICE_FIXTURE_ONLY'}),
                (X.V, 'validate_driver_build', lambda *a: None),
                (X.V, 'load_freezes', lambda *a: (Path('/public-fixture-driver'), c.freezes)),
                (X.E.helper, 'actual_patterns', lambda *a: X.E.helper.patterns_for([F.F.CANARY])),
            ):
                patches.enter_context(patch.object(obj, name, replacement))
            with contextlib.redirect_stdout(io.StringIO()) as output:
                code = X.main()
            return code, json.loads(output.getvalue())

    def prepared(self):
        c = self.context()
        code, out = self.cli(c)
        self.assertEqual((code, out['status']), (0, 'PRIVATE_CANDIDATE_WRITTEN'))
        c.args.action, c.args.base_report = 'combine', c.base
        return c

    def observe(self, c, result, change):
        candidates = [p for p in c.base.parent.iterdir() if p != c.base]
        value = {'case': change, 'cli_result': result, 'export_count': len(candidates),
            'supervisor_status': X.S.read_json(c.directory / 'result.json', private=True)['status'],
            'closeout_status': X.S.read_json(c.directory / 'closeout.json', private=True)['supervisor_result_status'],
            'core_report_status': X.S.read_json(c.base / 'report.json')['status']}
        if result is not None and result[0] == 0 and 'output' in result[1]:
            export = Path(result[1]['output'])
            report = X.S.read_json(export / 'report.json')
            prefix = 'benchmarks/' + c.directory.name + '/'
            identity = X.S.read_json(export / prefix / 'identity.json')
            value.update(export_status=report['status'], input_hashes=identity['input_sha256'],
                actual_result_sha256=X.S.sha(c.directory / 'result.json'),
                actual_closeout_sha256=X.S.sha(c.directory / 'closeout.json'),
                source_core_report_sha256=report['source_core_report_sha256'],
                actual_core_report_sha256=X.S.sha(c.base / 'report.json'),
                wallet_scan=report['wallet_derived_scan'])
        print('PUBLIC_SEQUENTIAL_EXPORT_REVIEW ' + json.dumps(value, sort_keys=True), flush=True)

    def mutate_during_projection(self, change):
        c = self.prepared()
        original, mutated = X.resource_projection, []
        def project(*args, **kwargs):
            value = original(*args, **kwargs)
            path = c.directory / ('result.json' if change == 'result' else 'closeout.json')
            raw = X.S.read_json(path, private=True)
            if change == 'result':
                raw.update(status='FAIL', failure_code='PUBLIC_LATE_RECORDED_FAILURE')
            else:
                raw.update(status='FAIL', supervisor_result_status='FAIL')
            self.fixture.f.put(path, raw)
            mutated.append(path.name)
            return value
        out, error = None, None
        with patch.object(X, 'resource_projection', side_effect=project):
            try:
                out = self.cli(c)
            except (X.Failure, X.S.Failure, X.V.Failure) as caught:
                error = caught
        self.observe(c, out, change)
        self.assertEqual(mutated, ['result.json' if change == 'result' else 'closeout.json'])
        self.assertIsNotNone(error, 'CHANGED_RECORDED_' + change.upper() + '_WAS_PUBLICLY_EXPORTED')
        self.assertEqual(list(c.base.parent.iterdir()), [c.base])

    def test_positive_cli_prepare_and_combine_uses_actual_namespace_result(self):
        c = self.prepared()
        out = self.cli(c)
        self.observe(c, out, 'positive-control')
        self.assertEqual(out[0], 0)
        self.assertEqual(out[1]['status'], 'PASS')
        self.assertEqual(out[1]['wallet_derived_scan'], 'NOT_RUN_FOR_THIS_EXPORT')

    def test_late_supervisor_failure_refuses_public_export(self):
        self.mutate_during_projection('result')

    def test_late_stopped_closeout_failure_refuses_public_export(self):
        self.mutate_during_projection('closeout')

    def test_changed_core_scan_result_refuses_public_export(self):
        c = self.prepared()
        original, changed = X.combine, []
        def combine(*args, **kwargs):
            original_copy = X.shutil.copyfile
            def copyfile(src, dst):
                if not changed:
                    report = X.S.read_json(c.base / 'report.json')
                    report.update(status='FAIL', private_key_scan='FAIL')
                    self.fixture.f.put(c.base / 'report.json', report)
                    changed.append(True)
                return original_copy(src, dst)
            with patch.object(X.shutil, 'copyfile', side_effect=copyfile):
                return original(*args, **kwargs)
        out, error = None, None
        with patch.object(X, 'combine', side_effect=combine):
            try:
                out = self.cli(c)
            except (X.Failure, X.S.Failure, X.V.Failure) as caught:
                error = caught
        self.observe(c, out, 'core-report')
        self.assertEqual(changed, [True])
        self.assertIsNotNone(error, 'CHANGED_FAILED_CORE_REPORT_WAS_PUBLICLY_EXPORTED')
        self.assertEqual(list(c.base.parent.iterdir()), [c.base])

    def test_core_scan_failure_already_recorded_before_combine_is_rejected(self):
        c = self.prepared()
        report = X.S.read_json(c.base / 'report.json')
        report.update(status='FAIL', private_key_scan='FAIL')
        self.fixture.f.put(c.base / 'report.json', report)
        with self.assertRaisesRegex(X.Failure, 'BASE_CONTEXT') as caught:
            self.cli(c)
        print('PUBLIC_REVIEW_REJECTION ' + str(caught.exception), flush=True)
        self.assertEqual(list(c.base.parent.iterdir()), [c.base])

    def test_late_resource_bytes_change_is_rejected_through_cli(self):
        c = self.prepared()
        original, changed = X.resource_projection, []
        def project(*args, **kwargs):
            value = original(*args, **kwargs)
            raw = X.S.read_json(c.directory / 'resources.json', X.S.MAX_RESOURCE_JSON, True)
            raw['public_review_late_change'] = True
            self.fixture.f.put(c.directory / 'resources.json', raw)
            changed.append(True)
            return value
        with patch.object(X, 'resource_projection', side_effect=project):
            with self.assertRaisesRegex(X.Failure, 'SEQUENTIAL_TRACE_READBACK_CHANGED') as caught:
                self.cli(c)
        print('PUBLIC_REVIEW_REJECTION ' + str(caught.exception), flush=True)
        self.assertEqual(changed, [True])
        self.assertEqual(list(c.base.parent.iterdir()), [c.base])

    def test_late_same_height_replay_identity_change_is_rejected(self):
        c = self.prepared()
        original, changed = X.resource_projection, []
        def project(*args, **kwargs):
            value = original(*args, **kwargs)
            raw = X.S.read_json(c.directory / 'result.json', private=True)
            before = copy.deepcopy(raw['verified_replay'])
            old_tip = before['verified']['native_tip_hex']
            raw['verified_replay']['verified']['native_tip_hex'] = ('cd' if old_tip != 'cd' * 32 else 'ef') * 32
            self.assertEqual(raw['verified_replay']['height'], before['height'])
            self.fixture.f.put(c.directory / 'result.json', raw)
            changed.append(True)
            return value
        with patch.object(X, 'resource_projection', side_effect=project):
            # Exact opened result-byte binding now rejects this change before
            # the later core/replay join. The original failing-source evidence
            # retains its BASE_SUPERVISOR_REPLAY_MISMATCH enforcement point.
            with self.assertRaisesRegex(X.Failure, 'EXPORT_INPUT_CHANGED') as caught:
                self.cli(c)
        print('PUBLIC_REVIEW_REJECTION ' + str(caught.exception), flush=True)
        self.assertEqual(changed, [True])
        self.assertEqual(list(c.base.parent.iterdir()), [c.base])

    def test_post_placement_context_drift_rolls_back_every_public_destination(self):
        for name in ('result', 'closeout', 'core', 'candidate', 'driver_freeze', 'plan'):
            with self.subTest(changed=name):
                self.setUp()  # Each mutation owns fresh public fixture paths.
                c = self.prepared()
                path = {'result': c.directory / 'result.json', 'closeout': c.directory / 'closeout.json',
                    'core': c.base / 'report.json', 'driver_freeze': c.args.driver_freeze,
                    'plan': c.directory / 'private/driver-plan.json',
                    'candidate': c.directory / 'candidate-summary-independent-review/files-sha256.json'}[name]
                original, changes = X.os.rename, []
                def rename(source, target):
                    value = original(source, target)
                    if Path(target).parent == c.base.parent and not changes:
                        body = X.H.parse(path.read_bytes())
                        body['public_review_mutation'] = True
                        self.fixture.f.put(path, body)
                        changes.append(True)
                    return value
                with patch.object(X.os, 'rename', side_effect=rename):
                    with self.assertRaisesRegex(X.Failure, 'EXPORT_INPUT_CHANGED'):
                        self.cli(c)
                self.assertEqual(changes, [True])
                self.assertEqual(list(c.base.parent.iterdir()), [c.base])
                failures = list((c.run.path / 'evidence').glob('sequential-export-staging-*/EXPORT-FAILED.json'))
                self.assertEqual(len(failures), 1)
                self.assertEqual(X.H.parse(failures[0].read_bytes())['status'], 'FAIL')
                self.assertEqual(X.H.parse((failures[0].parent / 'report.json').read_bytes())['status'], 'FAIL')

    def test_combine_rejects_stale_candidate_collection_identity(self):
        c = self.prepared()
        path = c.directory / 'result.json'
        value = X.H.parse(path.read_bytes())
        value['public_review_mutation'] = True
        self.fixture.f.put(path, value)
        closeout = X.H.parse((c.directory / 'closeout.json').read_bytes())
        closeout['result_sha256'] = X.S.sha(path)
        self.fixture.f.put(c.directory / 'closeout.json', closeout)
        with self.assertRaisesRegex(X.Failure, 'CANDIDATE_PROJECTION_CHANGED'):
            self.cli(c)
        self.assertEqual(list(c.base.parent.iterdir()), [c.base])


if __name__ == '__main__':
    print('PUBLIC_REVIEW_SOURCE_SHA256 ' + hashlib.sha256(Path(__file__).read_bytes()).hexdigest(), flush=True)
    unittest.main()
