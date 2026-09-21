#!/usr/bin/env python3
"""Public metadata fixtures only; never native validity or live acceptance."""
import base64
import copy
import importlib.util
import json
import os
from pathlib import Path
import struct
import tempfile
import unittest

import create_api_plan as producer

TASK = Path(__file__).resolve().parent
ROOT = Path('/media/echo/WD4TB1/privacy_coin/cec')
SUPPORT = ROOT.parent / 'cec-support'
HARNESS = ROOT.parent / 'cec_subagents/a4-api-ordinary-harness-astra-20260920/scripts/cec-api-ordinary.py'
HARNESS_SHA256 = '8874f22178dd8d17e47668d8beb8a2bfa78ff1745b34c3acab7708d639022cc8'
h = producer.load_harness((str(HARNESS), HARNESS_SHA256))
common = h.load_module('cec_api_builder_public_common', ROOT / 'scripts/cec-api-matrix.py')


def dump(path, value):
    path.write_bytes(h.encoded(value))
    return h.digest(path)


def frame(parts):
    return b''.join(struct.pack('<I', len(part)) + part for part in parts)


class PublicMetadataTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='PUBLIC-FIXTURE-', dir=TASK)
        self.report = Path(self.temp.name)
        (self.report / 'verified-history/v000').mkdir(parents=True)

    def tearDown(self):
        self.temp.cleanup()

    def history(self, payments=(), height=1):
        files = {}
        files['verified-history/result.json'] = dump(self.report / 'verified-history/result.json', {'height': height})
        for number in range(1, height + 1):
            transactions = [base64.b64encode(frame([frame([p, b'public-rc', b'public-pc'])])).decode()
                            for p in payments] if number == 1 else []
            for kind, value in [('block', {'result': {'block': {'data': {'txs': transactions}}}}),
                                ('commit', {'PUBLIC_SYNTHETIC_FIXTURE_ONLY': True})]:
                name = f'verified-history/v000/{kind}-{number}.json'
                files[name] = dump(self.report / name, value)
        return {'files_sha256': files}

    def test_empty_positive_height_baseline(self):
        base = producer.baseline(h, common, self.report, self.history(height=2), h.MAX_HISTORY)
        self.assertEqual(base, {'history_height': 2, 'tx_ids': []})

    def test_public_framed_ids_derived_sorted(self):
        payments = [b'A' * 9257, b'B' * 9257]
        base = producer.baseline(h, common, self.report, self.history(payments), h.MAX_HISTORY)
        self.assertEqual(base['tx_ids'], sorted(common.tx_id(p) for p in payments))

    def test_duplicate_ids_rejected(self):
        with self.assertRaises(h.OrdinaryError):
            producer.baseline(h, common, self.report, self.history([b'A' * 9257] * 2), h.MAX_HISTORY)

    def test_report_history_pin_mismatch_rejected(self):
        summary = self.history()
        summary['files_sha256']['verified-history/v000/commit-1.json'] = '0' * 64
        with self.assertRaises(h.OrdinaryError):
            producer.baseline(h, common, self.report, summary, h.MAX_HISTORY)

    def test_history_byte_bound(self):
        with self.assertRaises(h.OrdinaryError):
            producer.baseline(h, common, self.report, self.history(), 1)

    def test_create_only_and_owner_mode(self):
        target = self.report / 'plan.json'
        data = {'PUBLIC_SYNTHETIC_FIXTURE_ONLY': True}
        checksum = producer.write_plan(h, str(target), data)
        self.assertEqual(checksum, h.digest(target))
        self.assertEqual(target.stat().st_mode & 0o777, 0o600)
        before = target.read_bytes()
        with self.assertRaises(FileExistsError):
            producer.write_plan(h, str(target), {'replacement': True})
        self.assertEqual(target.read_bytes(), before)

    def test_no_duplicate_fields(self):
        with self.assertRaises(h.OrdinaryError):
            h.decode(b'{"x":1,"x":2}')

    def test_explicit_harness_pin(self):
        with self.assertRaises(ValueError):
            producer.load_harness((str(HARNESS), '0' * 64))

    def test_helper_pending_cannot_be_promoted(self):
        helper = dict.fromkeys(producer.HELPER_FIELDS)
        helper.update(schema='cec-api-native-helper-build-v1', state='BUILT_LOCAL_PENDING_REVIEW')
        path = self.report / 'helper.json'
        pin = dump(path, helper)
        before = path.read_bytes()
        with self.assertRaises(h.OrdinaryError):
            producer.helper_metadata(h, (str(path), pin), ('/PUBLIC-NOT-AN-IMAGE', '0' * 64))
        self.assertEqual(path.read_bytes(), before)

    def test_exact_plan_fields_and_request_floor(self):
        # This is shape-only public fixture metadata, not a runnable plan.
        x = 'a' * 64
        reference = {'path': '/PUBLIC-FIXTURE', 'sha256': x}
        plan = dict(schema='cec-api-ordinary-plan-v1', repository_root='/PUBLIC-FIXTURE',
            source_commit='b' * 40, source_tree='c' * 40, source_files_sha256={'Cargo.lock': x},
            support_files_sha256={'scripts/cec-api-matrix.py': x, 'scripts/cec-ram-only.py': x},
            qualified_artifacts={f'/PUBLIC/{i}': x for i in range(4)},
            run_dir='/PUBLIC-FIXTURE/.local/run', run_id='d' * 32, manifest_sha256=x,
            sentinel_sha256=x, profile_id_hex=x,
            run_binaries_sha256={role: x for role in ['node', 'generator', 'driver', 'helper', 'engine']},
            public_report='/PUBLIC-REPORT', public_report_sha256=x, harness=reference,
            native_verifier={**reference, 'build_manifest': reference},
            payment={**reference, 'tx_id_hex': x}, baseline={'history_height': 1, 'tx_ids': []},
            output_dir='/PUBLIC-FIXTURE/.local/run/evidence/api',
            bounds={'max_height': 64, 'max_history_bytes': h.MAX_HISTORY, 'max_requests': 0, 'timeout_seconds': 600})
        plan['bounds']['max_requests'] = h.request_floor(plan)
        self.assertEqual(plan['bounds']['max_requests'], 217)
        h.validate_plan_shape(plan)
        expanded = copy.deepcopy(plan)
        expanded['bounds']['max_requests'] -= 1
        with self.assertRaises(h.OrdinaryError):
            h.validate_plan_shape(expanded)
        expanded = copy.deepcopy(plan)
        expanded['unapproved_extra_field'] = True
        with self.assertRaises(h.OrdinaryError):
            h.validate_plan_shape(expanded)
        expanded = copy.deepcopy(plan)
        expanded['baseline']['tx_ids'] = [f'{i:064x}' for i in range(5)]
        expanded['bounds']['max_requests'] = h.request_floor(expanded)
        self.assertGreater(expanded['bounds']['max_requests'], 384)
        with self.assertRaises(h.OrdinaryError):
            h.validate_plan_shape(expanded)

    def test_actual_adopted_public500_graph_read_only(self):
        graph = json.loads((SUPPORT / 'evidence/a4-api-ordinary-harness-astra-20260920/actual-graph-plan.json').read_bytes())
        before = {name: h.digest(name) for name in graph['qualified_artifacts']}
        derived = producer.source_identity(h, ROOT, list(graph['qualified_artifacts'].items()))
        # Optional scenario role comes from the future run manifest, not the
        # network freeze. The public graph fixture includes that extra role.
        for name in set(graph) - {'run_binaries_sha256'}:
            self.assertEqual(derived[name], graph[name])
        for name, checksum in derived['run_binaries_sha256'].items():
            self.assertEqual(checksum, graph['run_binaries_sha256'][name])
        self.assertEqual(len(derived['source_files_sha256']), 500)
        self.assertEqual({name: h.digest(name) for name in before}, before)


if __name__ == '__main__':
    unittest.main(verbosity=2)
