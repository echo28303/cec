"""Task-bound F2 reuse checks; no fixture preparation, services or native signing."""
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('b03_f2_entry_test', Path(__file__).with_name('dpos-b03-f2.py'))
entry = importlib.util.module_from_spec(spec)
spec.loader.exec_module(entry)
f2 = entry.controller


class F2Controller(unittest.TestCase):
    def review(self):
        build = {'provenance': {'profile': '2'*64, 'source_revision': '1'*40}}
        review = {'build_id': '3'*64, **build['provenance'], 'controller_sha256': f2.digest(f2.DRIVER),
                  'focused_checks': 'PASS', 'independent_review': 'PASS',
                  'signed_offline_finalization': 'PASS', 'schedule': f2.SCHEDULE}
        return review, build

    def test_entry_has_one_fixed_case_and_separate_selector(self):
        self.assertEqual(f2.TASK, 'B03-F2')
        self.assertEqual(f2.ROOT, f2.CHECKOUT/'.local/dpos-b03-f2/native-01')
        self.assertEqual(f2.MARKER, f2.ROOT.parent/'native-use.json')
        self.assertFalse(f2.MARKER.is_relative_to(f2.ROOT))
        self.assertEqual(f2.SELECTOR, 'b03_native_tests::followup_f2_phase')
        self.assertEqual(f2.DRIVER, Path(__file__).with_name('dpos-b03-f2.py').resolve())
        with self.assertRaisesRegex(ValueError, 'F2_SINGLE_EXACT_TASK_SELECTION'):
            f2.select_f2()

    def test_stopped_capture_schema_requires_exact_task_root_pair(self):
        self.assertEqual(f2.stopped_capture_schema(f2.ROOT), 'cec-b03-f2-stopped-public-history-job-v1')
        first = f2.CHECKOUT / '.local/dpos-b03-f1/native-01'
        with self.assertRaisesRegex(ValueError, 'EXACT_TASK_STOPPED_CAPTURE_PAIR'):
            f2.stopped_capture_schema(first)
        with patch.multiple(f2, TASK='B03-F1', ROOT=first):
            self.assertEqual(f2.stopped_capture_schema(first), 'cec-b03-f1-stopped-public-history-job-v1')
            with self.assertRaisesRegex(ValueError, 'EXACT_TASK_STOPPED_CAPTURE_PAIR'):
                f2.stopped_capture_schema(first.parent / 'replacement')
        with patch.object(f2, 'ROOT', first):
            with self.assertRaisesRegex(ValueError, 'EXACT_TASK_STOPPED_CAPTURE_PAIR'):
                f2.stopped_capture_schema(first)

    def test_review_requires_finalization_and_exact_selected_source_schedule(self):
        review, build = self.review()
        f2.review_selection(review, '3'*64, build)
        for key, value in [('signed_offline_finalization', 'NOT_RUN'), ('independent_review', 'NOT_RUN'),
                           ('profile', '4'*64), ('controller_sha256', '5'*64), ('schedule', {})]:
            with self.subTest(key=key), self.assertRaises(ValueError):
                f2.review_selection({**review, key: value}, '3'*64, build)

    def test_prepare_refuses_before_creating_unreviewed_case(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)/'native-01'
            with patch.multiple(f2, ROOT=root, MARKER=root.parent/'native-use.json'):
                with self.assertRaisesRegex(ValueError, 'F2_REVIEW_BEFORE_LIVE_FIXTURE_BINDING'):
                    f2.prepare(root, None, '3'*64, {})
            self.assertFalse(root.exists())

    def test_marker_binds_both_consumed_failures_preflight_review_and_candidates(self):
        with tempfile.TemporaryDirectory() as directory:
            parent = Path(directory)
            root, old = parent/'native-01', parent/'old'
            root.mkdir(mode=0o700); old.mkdir(mode=0o700)
            marker = parent/'native-use.json'
            prepared = {'source_revision': '1'*40, 'profile': '2'*64,
                        'candidate_sha256': {'original': '3'*64}, 'schedule': f2.SCHEDULE,
                        'handler_preflight_sha256': '4'*64, 'review_sha256': '5'*64}
            (root/'prepared.json').write_text(json.dumps(prepared))
            prior = {'B03': {'marker_sha256': '6'*64}, 'B03-F1': {'marker_sha256': '7'*64}}
            with patch.multiple(f2, ROOT=root, OLD_ROOT=old, MARKER=marker), \
                 patch.object(f2, 'prior_cases', return_value=prior):
                binding = f2.consume_allowance(root, prepared, '8'*64, 10)
                self.assertEqual(binding['schema'], 'cec-dpos-b03-f2-native-use-v1')
                self.assertEqual(binding['prior_cases'], prior)
                self.assertEqual(binding['accepted_baselines'], f2.ACCEPTED_BASELINES)
                self.assertEqual(binding['handler_preflight_sha256'], '4'*64)
                self.assertEqual(binding['review_sha256'], '5'*64)
                self.assertEqual(binding['candidate_sha256'], prepared['candidate_sha256'])
                self.assertEqual(binding['deadline_monotonic'], 910)
                self.assertEqual(binding['work_end_monotonic'], 790)
                with self.assertRaises(FileExistsError):
                    f2.consume_allowance(root, prepared, '8'*64, 20)
                with self.assertRaisesRegex(ValueError, 'EXACT_TASK_ALLOWANCE_TARGET'):
                    f2.consume_allowance(old, prepared, '8'*64, 20)

    def test_prior_case_binding_checks_consumed_markers_and_original_failed_context(self):
        with tempfile.TemporaryDirectory() as directory:
            parent = Path(directory)
            old, f1 = parent/'old', parent/'f1/native-01'
            for root, expected in [(old, f2.OLD_FAILURE), (f1, f2.F1_FAILURE)]:
                root.mkdir(mode=0o700, parents=True)
                (root/'prepared.json').write_text(json.dumps({'source_revision': expected['executed_source'],
                    'profile': expected['profile'], 'build_id': expected['build']}))
                (root/'result.json').write_text(json.dumps({'status': 'FAIL', 'all_reaped': True, 'within_900s': True}))
                (root/'artifact-build.json').write_text('{}')
            (old/'native-deadline.json').write_text('{}')
            marker = f1.parent/'native-use.json'; marker.write_text('{}')
            paths = list(parent.rglob('*.json'))
            before = {p: p.read_bytes() for p in paths}
            with patch.multiple(f2, OLD_ROOT=old, F1_ROOT=f1):
                bound = f2.prior_cases()
                self.assertEqual(set(bound), {'B03', 'B03-F1'})
                self.assertEqual(bound['B03-F1']['root']['inode'], f1.stat().st_ino)
                self.assertEqual(before, {p: p.read_bytes() for p in paths})
                marker.unlink()
                with self.assertRaises(FileNotFoundError):
                    f2.prior_cases()

    def test_actual_commit_milestone_is_required_before_dependent_operations(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root/'register.entry').write_bytes(b'exact-certified-registration')
            state = {'height': 1, 'state_hash': 'ab'*32, 'config_hash': 'cd'*32}
            with patch.object(f2, 'checked_application', return_value=state) as checked:
                f2.committed_registration(root, [{'abci': '127.0.0.1:1'}], [0], {'config_hash_hex': 'cd'*32}, 1, 10)
                self.assertEqual(checked.call_count, 1)
            result = json.loads((root/'first-committed-registration.json').read_text())
            self.assertEqual(result['registration_inclusion'], 1)
            self.assertEqual(result['application_states']['0']['height'], 1)
            with patch.object(f2, 'checked_application', return_value={**state, 'height': 0}):
                with self.assertRaisesRegex(ValueError, 'F2_ACTUAL_COMMITTED_REGISTRATION_HEAD'):
                    f2.committed_registration(root, [{'abci': ''}], [0], {'config_hash_hex': 'cd'*32}, 1, 10)


if __name__ == '__main__':
    unittest.main()
