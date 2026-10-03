"""Public ordinary API harness contracts. Native/HTTP doubles claim no live acceptance."""
import argparse
import base64
import contextlib
import copy
import importlib.util
import io
import json
from pathlib import Path
import sys
import tempfile
import time
import types
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]

def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    value = importlib.util.module_from_spec(spec)
    sys.modules[name] = value
    spec.loader.exec_module(value)
    return value

A = module('cec_api_ordinary_public', ROOT / 'scripts/cec-api-ordinary.py')
C = module('cec_api_ordinary_common_public', ROOT / 'scripts/cec-api-matrix.py')
F = module('cec_api_ordinary_metrics_public', ROOT / 'crates/cec-lab/tests/api_metrics_shape.py')
O = A.ordinary_class(C)


def plan():
    h = 'a' * 64
    return {'schema': 'cec-api-ordinary-plan-v1', 'repository_root': '/PUBLIC',
        'source_commit': '1' * 40, 'source_tree': '2' * 40, 'source_files_sha256': {'PUBLIC': h},
        'harness': {'path': '/PUBLIC/.local/harness.py', 'sha256': h},
        'support_files_sha256': {'scripts/cec-api-matrix.py': h, 'scripts/cec-ram-only.py': h},
        'qualified_artifacts': {f'/PUBLIC/provenance-{i}.json': h for i in range(4)},
        'run_dir': '/PUBLIC/.local/run', 'run_id': '3' * 32, 'manifest_sha256': h, 'sentinel_sha256': h,
        'profile_id_hex': h, 'run_binaries_sha256': {k: h for k in ['node', 'generator', 'driver', 'helper', 'engine']},
        'public_report': '/PUBLIC/cec-support/evidence/lab/report', 'public_report_sha256': h,
        'native_verifier': {'path': '/PUBLIC/.local/helper', 'sha256': h,
                            'build_manifest': {'path': '/PUBLIC/build.json', 'sha256': h}},
        'payment': {'path': '/PUBLIC/.local/run/payment.bin', 'sha256': h, 'tx_id_hex': '4' * 64},
        'baseline': {'history_height': 1, 'tx_ids': []}, 'output_dir': '/PUBLIC/.local/run/evidence/ordinary',
        'bounds': {'max_height': 32, 'max_history_bytes': 268435456, 'max_requests': 384, 'timeout_seconds': 600}}


def result(p, phase='preflight', height=1, present=0):
    return {'schema': 'cec-api-ordinary-native-result-v1', 'status': 'PASS', 'phase': phase,
        'plan_sha256': '5' * 64, 'input_sha256': '6' * 64, 'run_id': p['run_id'],
        'history_height': height, 'state_hash_hex': '7' * 64, 'root_hex': '8' * 64,
        'tree_size': 2, 'spent_count': 2, 'issued_atomic': '100', 'burned_atomic': '0',
        'native_tip_hex': '9' * 64,
        'tx_ids': p['baseline']['tx_ids'] if phase == 'preflight' else sorted(p['baseline']['tx_ids'] + [p['payment']['tx_id_hex']]),
        'verified_artifacts': present, 'payment_tx_id_hex': p['payment']['tx_id_hex'],
        'payment_validation': 'VALID_UNSPENT' if phase == 'preflight' else 'CHECKPOINTED'}


def checkpoint(height):
    return {'height': height,
        'block_json_b64': base64.b64encode(A.encoded({'result': {'block': {'header': {'height': str(height)}}}})).decode(),
        'commit_json_b64': base64.b64encode(A.encoded({'result': {'signed_header': {'header': {'height': str(height)}}}})).decode(),
        'replay': {'state_hash_hex': '7' * 64, 'root_hex': '8' * 64, 'tree_size': 2, 'engine_block_hash_hex': '9' * 64}}


def payment_backlog(state='complete'):
    value = {'schema': 'cec-local-payment-backlog-v1', 'scope': 'local_retained_cec_payments',
        'state': state, 'pending_total': 0, 'final_total': 0, 'pending_observed': 0,
        'final_observed': 0, 'examined': 0, 'limit': 64, 'unavailable_reason': None}
    if state == 'truncated':
        value.update(pending_total=None, final_total=None, examined=64)
    elif state in ('unavailable', 'not_applicable'):
        value.update(pending_total=None, final_total=None, pending_observed=None, final_observed=None,
            examined=None if state == 'unavailable' else 0,
            unavailable_reason='STORAGE_FAILURE' if state == 'unavailable' else 'BFT_CONTROL_NO_CEC_FAST_PATH')
    return value


def ready_baseline():
    p = plan()
    for name in ('Cargo.lock', 'artifacts/crypto-lock.json', 'artifacts/crypto-profile.json', 'artifacts/abci-observer-lock.json'):
        p['source_files_sha256'][name] = 'a' * 64
    manifest = {'config_hash_hex': 'b' * 64, 'validators': [{'operator_id': f'v{i:03}'} for i in range(4)]}
    hashes = {key: 'a' * 64 for key in ('node_binary_sha256', 'cargo_lock_sha256', 'crypto_lock_sha256',
              'crypto_profile_sha256', 'native_observer_lock_sha256')}
    hashes['version'] = '0.1.0'
    health = {'ready': True, 'height': 1, 'state_hash_hex': '7' * 64, 'config_hash_hex': manifest['config_hash_hex'],
        'profile_id_hex': p['profile_id_hex'], 'signing_halted': False, 'reserve_count': 0, 'reserve_budget': 100,
        'durable_sequence': 2, 'backlog': 0, 'verification_active': 0, 'verification_queued': 0,
        'version': '0.1.0', 'version_hashes': hashes, 'disk': {'status': 'AVAILABLE'}, 'minimum_free_disk_bytes': 1,
        'payment_backlog': payment_backlog()}
    status = {'schema': 'cec-lab-status-v0', 'run_id': p['run_id'], 'config_hash_hex': manifest['config_hash_hex'],
        'ready': True, 'nodes': [{'operator_id': row['operator_id'], 'processes': {'node': True, 'engine': True},
                               'health': copy.deepcopy(health)} for row in manifest['validators']]}
    return p, manifest, status


class PublicContracts(unittest.TestCase):
    def test_payment_backlog_complete_counts_are_exact_local_observations(self):
        for pending, final, examined in ((0, 0, 0), (2, 1, 7), (31, 33, 64)):
            with self.subTest(pending=pending, final=final, examined=examined):
                value = payment_backlog()
                value.update(pending_total=pending, pending_observed=pending,
                             final_total=final, final_observed=final, examined=examined)
                self.assertIs(A.validate_payment_backlog(value), value)

    def test_payment_backlog_truncation_preserves_unknown_totals(self):
        for pending, final in ((0, 0), (7, 2), (64, 0)):
            value = payment_backlog('truncated')
            value.update(pending_observed=pending, final_observed=final)
            before = copy.deepcopy(value)
            self.assertIs(A.validate_payment_backlog(value), value)
            self.assertEqual(value, before)
            self.assertIsNone(value['pending_total'])
            self.assertIsNone(value['final_total'])

    def test_payment_backlog_unavailable_has_no_partial_counts(self):
        for reason in ('SIGNING_HALTED', 'STORAGE_FAILURE', 'STORE_INTEGRITY_FAILURE'):
            value = payment_backlog('unavailable'); value['unavailable_reason'] = reason
            self.assertIs(A.validate_payment_backlog(value), value)
            self.assertTrue(all(value[name] is None for name in
                ('pending_total', 'final_total', 'pending_observed', 'final_observed', 'examined')))

    def test_payment_backlog_bft_shape_is_not_cec_finality(self):
        value = payment_backlog('not_applicable')
        self.assertIs(A.validate_payment_backlog(value, mode='bft-control'), value)
        with self.assertRaisesRegex(A.OrdinaryError, '^PAYMENT_BACKLOG_NOT_APPLICABLE$'):
            A.validate_payment_backlog(value)
        with self.assertRaisesRegex(A.OrdinaryError, '^PAYMENT_BACKLOG_OBSERVATION$'):
            A.validate_payment_backlog(payment_backlog(), mode='bft-control')

    def test_payment_backlog_requires_every_closed_field(self):
        for name in payment_backlog():
            value = payment_backlog(); value.pop(name)
            with self.subTest(missing=name), self.assertRaisesRegex(A.OrdinaryError, '^PAYMENT_BACKLOG_FIELDS$'):
                A.validate_payment_backlog(value)
        value = payment_backlog(); value['extra_count'] = 0
        with self.assertRaisesRegex(A.OrdinaryError, '^PAYMENT_BACKLOG_FIELDS$'):
            A.validate_payment_backlog(value)

    def test_payment_backlog_counts_require_integers_and_fixed_limit(self):
        for name in ('pending_total', 'final_total', 'pending_observed', 'final_observed', 'examined', 'limit'):
            for bad in (False, True, 0.0, '0', -1, 65):
                value = payment_backlog(); value[name] = bad
                with self.subTest(field=name, value=bad), self.assertRaises(A.OrdinaryError):
                    A.validate_payment_backlog(value)
        value = payment_backlog(); value['limit'] = 63
        with self.assertRaisesRegex(A.OrdinaryError, '^PAYMENT_BACKLOG_LIMIT$'):
            A.validate_payment_backlog(value)

    def test_payment_backlog_complete_requires_matching_totals_and_population(self):
        for updates, code in (({'pending_total': None}, 'PAYMENT_BACKLOG_EXACT_TOTALS'),
                              ({'final_total': 1}, 'PAYMENT_BACKLOG_EXACT_TOTALS'),
                              ({'pending_observed': None}, 'PAYMENT_BACKLOG_OBSERVATION'),
                              ({'examined': None}, 'PAYMENT_BACKLOG_OBSERVATION'),
                              ({'pending_total': 2, 'pending_observed': 2, 'examined': 1}, 'PAYMENT_BACKLOG_POPULATION')):
            value = payment_backlog(); value.update(updates)
            with self.subTest(updates=updates), self.assertRaisesRegex(A.OrdinaryError, '^' + code + '$'):
                A.validate_payment_backlog(value)

    def test_payment_backlog_truncated_does_not_claim_zero_total_or_short_scan(self):
        for updates in ({'pending_total': 0}, {'final_total': 0}, {'examined': 63}):
            value = payment_backlog('truncated'); value.update(updates)
            with self.subTest(updates=updates), self.assertRaisesRegex(A.OrdinaryError, '^PAYMENT_BACKLOG_TRUNCATED_TOTALS$'):
                A.validate_payment_backlog(value)
        value = payment_backlog('truncated'); value.update(pending_observed=64, final_observed=1)
        with self.assertRaisesRegex(A.OrdinaryError, '^PAYMENT_BACKLOG_POPULATION$'):
            A.validate_payment_backlog(value)

    def test_payment_backlog_unavailable_and_not_applicable_null_relationships(self):
        for state in ('unavailable', 'not_applicable'):
            for name in ('pending_total', 'final_total', 'pending_observed', 'final_observed'):
                value = payment_backlog(state); value[name] = 0
                with self.subTest(state=state, field=name), self.assertRaises(A.OrdinaryError):
                    A.validate_payment_backlog(value, mode='bft-control' if state == 'not_applicable' else 'cec')
        value = payment_backlog('unavailable'); value['examined'] = 0
        with self.assertRaisesRegex(A.OrdinaryError, '^PAYMENT_BACKLOG_UNAVAILABLE$'):
            A.validate_payment_backlog(value)
        value = payment_backlog('not_applicable'); value['examined'] = None
        with self.assertRaisesRegex(A.OrdinaryError, '^PAYMENT_BACKLOG_NOT_APPLICABLE$'):
            A.validate_payment_backlog(value, mode='bft-control')

    def test_payment_backlog_requires_fixed_context_state_and_reason(self):
        for field, bad in (('schema', 'legacy'), ('scope', 'all_network_payments'), ('state', 'estimated')):
            value = payment_backlog(); value[field] = bad
            with self.subTest(field=field), self.assertRaises(A.OrdinaryError):
                A.validate_payment_backlog(value)
        for state, reason in (('complete', 'STORAGE_FAILURE'), ('truncated', 'STORAGE_FAILURE'),
                              ('unavailable', None), ('unavailable', 'OTHER'),
                              ('not_applicable', 'STORAGE_FAILURE')):
            value = payment_backlog(state); value['unavailable_reason'] = reason
            with self.subTest(state=state, reason=reason), self.assertRaises(A.OrdinaryError):
                A.validate_payment_backlog(value, mode='bft-control' if state == 'not_applicable' else 'cec')

    def test_captured_health_accepts_unknown_census_without_zero_substitution(self):
        for state in ('truncated', 'unavailable'):
            p, manifest, status = ready_baseline()
            status['nodes'][0]['health']['payment_backlog'] = payment_backlog(state)
            before = copy.deepcopy(status)
            A.validate_baseline_status(status, manifest, p)
            self.assertEqual(status, before)

    def test_captured_health_requires_census_and_integer_collector_backlog(self):
        p, manifest, status = ready_baseline()
        status['nodes'][0]['health'].pop('payment_backlog')
        with self.assertRaisesRegex(A.OrdinaryError, '^BASELINE_HEALTH_FIELDS$'):
            A.validate_baseline_status(status, manifest, p)
        p, manifest, status = ready_baseline(); status['nodes'][0]['health']['backlog'] = False
        with self.assertRaisesRegex(A.OrdinaryError, '^COLLECTOR_BACKLOG_COUNT$'):
            A.validate_baseline_status(status, manifest, p)

    def test_health_census_halt_reason_matches_writer_flag(self):
        _, _, status = ready_baseline(); health = status['nodes'][0]['health']
        health['payment_backlog'] = payment_backlog('unavailable')
        health['payment_backlog']['unavailable_reason'] = 'SIGNING_HALTED'
        with self.assertRaisesRegex(A.OrdinaryError, '^PAYMENT_BACKLOG_HALT_JOIN$'):
            A.validate_health_backlogs(health)
        health['signing_halted'] = True
        A.validate_health_backlogs(health)

    def test_live_health_validates_census_and_keeps_collector_count_separate(self):
        p, manifest, status = ready_baseline()
        o = object.__new__(O); o.plan = p; o.run = types.SimpleNamespace(manifest=manifest)
        o.saved_status = copy.deepcopy(status)
        metrics = F.aggregate(); o.metric_contexts = [copy.deepcopy(metrics['storage']['context']) for _ in range(4)]
        health = status['nodes'][0]['health']
        health['payment_backlog'].update(pending_total=2, pending_observed=2, final_total=1, final_observed=1, examined=3)
        o.success = lambda index, operation: copy.deepcopy(health if operation == 'get_health' else metrics)
        values, _ = o.observations()
        self.assertEqual(values[0]['backlog'], 0)
        self.assertEqual(values[0]['payment_backlog']['pending_total'], 2)
        health['payment_backlog']['pending_total'] = None
        with self.assertRaisesRegex(A.OrdinaryError, '^PAYMENT_BACKLOG_EXACT_TOTALS$'):
            o.observations()

    def test_captured_ready_baseline_validates_before_execution(self):
        p, manifest, status = ready_baseline()
        self.assertIs(A.validate_baseline_status(status, manifest, p), status)

    def test_stopped_report_null_health_rejected_with_typed_code(self):
        p, manifest, status = ready_baseline()
        status['ready'] = False
        for row in status['nodes']:
            row['processes'] = {'node': False, 'engine': False}; row['health'] = None
        with self.assertRaisesRegex(A.OrdinaryError, '^BASELINE_CAPTURED_READY_REQUIRED$'):
            A.validate_baseline_status(status, manifest, p)

    def test_ready_summary_requires_nonnull_node_health(self):
        p, manifest, status = ready_baseline(); status['nodes'][2]['health'] = None
        with self.assertRaisesRegex(A.OrdinaryError, '^BASELINE_CAPTURED_HEALTH_REQUIRED$'):
            A.validate_baseline_status(status, manifest, p)

    def test_captured_baseline_requires_exact_provenance_shape(self):
        p, manifest, status = ready_baseline()
        status['nodes'][0]['health']['version_hashes'].pop('native_observer_lock_sha256')
        with self.assertRaisesRegex(A.OrdinaryError, '^BASELINE_VERSION_HASH_FIELDS$'):
            A.validate_baseline_status(status, manifest, p)

    def test_main_stopped_report_rejects_before_frozen_import(self):
        p, manifest, status = ready_baseline(); status['ready'] = False
        def inputs(_plan):
            A.validate_baseline_status(status, manifest, _plan)
            self.fail('stopped baseline must not proceed')
        with patch.object(sys, 'argv', ['cec-api-ordinary.py', '--plan', '/PUBLIC/plan.json', '--plan-sha256', 'a'*64, '--execute']), \
             patch.object(A, 'load_plan', return_value=p), patch.object(A, 'validate_inputs', side_effect=inputs), \
             patch.object(A, 'load_module') as imported, contextlib.redirect_stdout(io.StringIO()) as stdout:
            self.assertEqual(A.main(), 1)
            imported.assert_not_called()
        self.assertEqual(json.loads(stdout.getvalue()), {'status':'FAIL', 'error':'BASELINE_CAPTURED_READY_REQUIRED'})

    def test_empty_baseline_positive_plan(self):
        A.validate_plan_shape(plan())

    def test_all_nine_operations_exact(self):
        self.assertEqual(len(A.OPERATIONS), 9)
        self.assertIn('dry_run', A.OPERATIONS)

    def test_lower_declared_bounds_fit_reserved_request_budget(self):
        p = plan(); p['bounds']['max_height'] = 2
        p['bounds']['max_requests'] = A.request_floor(p)
        A.validate_plan_shape(p)

    def test_unfunded_request_budget_fails_before_any_io(self):
        p = plan(); p['bounds']['max_requests'] = A.request_floor(p) - 1
        with self.assertRaisesRegex(A.OrdinaryError, '^INSUFFICIENT_REQUEST_BUDGET$'):
            A.validate_plan_shape(p)

    def test_plan_has_separate_helper_build_and_harness_reference(self):
        p = plan(); A.validate_plan_shape(p)
        self.assertEqual(set(p['harness']), {'path', 'sha256'})
        self.assertEqual(set(p['native_verifier']['build_manifest']), {'path', 'sha256'})
        self.assertNotIn('harness_sha256', p)

    def test_final_id_set_is_exact_baseline_plus_one(self):
        p = plan(); p['baseline']['tx_ids'] = ['0' * 64]
        v = result(p, 'final', 2, 32)
        self.assertEqual(A.native_result(v, p, '5' * 64, '6' * 64, 'final', 2, 32)['tx_ids'],
                         ['0' * 64, '4' * 64])

    def test_preflight_cannot_be_used_as_final_receipt(self):
        p = plan()
        with self.assertRaisesRegex(A.OrdinaryError, '^NATIVE_RESULT_JOIN$'):
            A.native_result(result(p), p, '5' * 64, '6' * 64, 'final', 1, 0)

    def test_preflight_native_result_requires_exact_input_hash(self):
        p = plan()
        with self.assertRaisesRegex(A.OrdinaryError, '^NATIVE_RESULT_JOIN$'):
            A.native_result(result(p), p, '5' * 64, '0' * 64, 'preflight', 1, 0)

    def test_plan_hash_checked_before_source_graph(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'plan.json'; path.write_bytes(A.encoded(plan()))
            with patch.object(A, 'source_graph') as graph:
                with self.assertRaisesRegex(A.OrdinaryError, '^PLAN_HASH$'):
                    A.load_plan(path, '0' * 64)
                graph.assert_not_called()

    def test_evidence_creation_is_create_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'evidence.json'
            A.new_file(path, {'public': True})
            before = path.read_bytes()
            with self.assertRaises(FileExistsError):
                A.new_file(path, {'public': False})
            self.assertEqual(path.read_bytes(), before)

    def test_maintained_json_and_checkpoint_envelope_boundaries(self):
        self.assertEqual(A.MAX_JSON, 64 * 1024**2)
        self.assertEqual(A.MAX_HISTORY, 1024 * 1024**2)
        self.assertEqual(A.MAX_HEIGHT, 512)  # Explicit ordinary diagnostic scope.
        raw = b'{}' + b' ' * (A.MAX_JSON - 2)
        self.assertEqual(A.decode(raw), {})
        with self.assertRaisesRegex(A.OrdinaryError, '^JSON_BOUND$'):
            A.decode(raw + b' ')
        del raw
        value = checkpoint(1)
        commit = base64.b64decode(value['commit_json_b64'])
        block = base64.b64decode(value['block_json_b64'])
        block += b' ' * (A.MAX_CHECKPOINT_JSON - len(commit) - len(block))
        value['block_json_b64'] = base64.b64encode(block).decode()
        observed = O.checkpoint_shape(object.__new__(O), value, 1)
        self.assertEqual(sum(map(len, observed)), A.MAX_CHECKPOINT_JSON)
        value['block_json_b64'] = base64.b64encode(block + b' ').decode()
        with self.assertRaisesRegex(A.OrdinaryError, '^CHECKPOINT_COMBINED_BOUND$'):
            O.checkpoint_shape(object.__new__(O), value, 1)

    def test_maintained_http_reader_uses_larger_bound_and_closes_connection(self):
        o = object.__new__(O)
        o.plan = plan(); o.request_count = 0; o.tokens = []; o.events = []
        o.owned = lambda _: {'api_address': '127.0.0.1:12345'}
        o.remaining = lambda maximum: maximum
        raw = A.encoded({'ok': True, 'code': None, 'data': {}}) + b' ' * (33 * 1024**2)
        from unittest.mock import Mock
        response = Mock(status=200); response.read.return_value = raw
        connection = Mock(); connection.getresponse.return_value = response
        with patch.object(A.http.client, 'HTTPConnection', return_value=connection):
            self.assertEqual(o.raw_request(0, 'public', b'{}'), {'ok': True, 'code': None, 'data': {}})
        response.read.assert_called_once_with(A.MAX_JSON + 1)
        connection.close.assert_called_once()
        response.read.return_value = b' ' * (A.MAX_JSON + 1)
        with patch.object(A.http.client, 'HTTPConnection', return_value=connection):
            with self.assertRaisesRegex(A.OrdinaryError, '^API_RESPONSE_BOUND$'):
                o.raw_request(0, 'public-over', b'{}')
        self.assertEqual(connection.close.call_count, 2)

    def test_history_digest_map_is_complete_contiguous(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            for height in [1, 2]:
                for kind in ['block', 'commit']:
                    (folder / f'{kind}-{height}.json').write_bytes(b'PUBLIC-SYNTHETIC')
            values = A.history_hashes(folder, 2, 1024)
            self.assertEqual(set(values), {'block-1.json', 'commit-1.json', 'block-2.json', 'commit-2.json'})
            self.assertEqual(set(values.values()), {A.sha(b'PUBLIC-SYNTHETIC')})

    def test_historical_runner_entrypoints_not_inherited(self):
        self.assertNotIn(C.Matrix, O.__mro__)
        self.assertIsNot(O.execute, C.Matrix.execute)
        self.assertIsNot(O.matrix, C.Matrix.matrix)
        self.assertFalse(hasattr(O, 'prepare'))

    def test_current_metrics_shape_helper_reused(self):
        O.metrics_shape(object.__new__(O), F.aggregate())

    def test_checkpoint_paging_ordinary_one_then_sixteen(self):
        with tempfile.TemporaryDirectory() as tmp:
            o = object.__new__(O); o.plan = plan(); o.directory = Path(tmp); o.plan['baseline']['history_height'] = 1
            calls = []
            def success(index, op, **kw):
                calls.append((index, op, kw))
                if op == 'get_health': return {'height': 18}
                if op == 'get_checkpoint': return checkpoint(kw['height'])
                self.assertEqual(op, 'stream_checkpoints')
                heights = range(kw['from_height'], min(19, kw['from_height'] + kw['limit']))
                return {'checkpoints': [checkpoint(h) for h in heights], 'next_height': heights.stop, 'tip_height': 18}
            o.success = success
            folder, height, metadata = o.history(2)
            self.assertEqual(height, 18)
            self.assertEqual(len(list(folder.iterdir())), 36)
            pages = [kw for _, op, kw in calls if op == 'stream_checkpoints']
            self.assertEqual(pages, [{'from_height': 1, 'limit': 1}, {'from_height': 2, 'limit': 16}, {'from_height': 18, 'limit': 1}])
            self.assertEqual(metadata, checkpoint(18)['replay'])

    def test_normal_submit_then_exact_checkpointed_retry_bytes(self):
        o = object.__new__(O); o.plan = plan(); o.payment = b'PUBLIC-SYNTHETIC-PAYMENT'
        o.result, o.checks = {}, []; seen = []
        expected = {'status': 'CHECKPOINTED', 'tx_id_hex': o.plan['payment']['tx_id_hex'],
                    'checkpoint_height': 2, 'receipt_b64': base64.b64encode(b'PUBLIC-RECEIPT').decode(), 'last_error': None}
        def success(index, op, **kw):
            seen.append((op, kw))
            if op == 'get_payment_status': return copy.deepcopy(expected)
            return {'tx_id_hex': o.plan['payment']['tx_id_hex'], 'status': 'PENDING_UNKNOWN'} if len(seen) == 1 else copy.deepcopy(expected)
        o.success = success
        self.assertEqual(o.submit_and_wait(), 2)
        submissions = [kw['payment_b64'] for op, kw in seen if op == 'submit_payment']
        self.assertEqual(submissions, [base64.b64encode(o.payment).decode()] * 2)

    def test_dry_run_observes_no_durable_or_signing_change(self):
        o = object.__new__(O); o.plan = plan(); o.payment = b'PUBLIC-SYNTHETIC'; o.result = {}
        h = {'height': 1, 'state_hash_hex': '7' * 64, 'durable_sequence': 2, 'reserve_count': 0, 'reserve_budget': 100}
        m = F.aggregate(); o.observations = lambda: ([copy.deepcopy(h) for _ in range(4)], [copy.deepcopy(m) for _ in range(4)])
        def success(index, op, **kw):
            if op == 'dry_run': return {'tx_id_hex': o.plan['payment']['tx_id_hex'], 'status': 'VALID_NOT_RESERVED'}
            return {'tx_id_hex': o.plan['payment']['tx_id_hex'], 'status': 'UNKNOWN',
                    'receipt_b64': None, 'checkpoint_height': None, 'last_error': None}
        o.success = success; o.dry_run()
        self.assertEqual(o.result['dry_run']['status'], 'PASS')

    def test_checkpoint_advance_during_dry_run_does_not_claim_no_write(self):
        o = object.__new__(O); o.plan = plan(); o.payment = b'PUBLIC-SYNTHETIC'; o.result = {}
        h = {'height': 1, 'state_hash_hex': '7' * 64, 'durable_sequence': 2, 'reserve_count': 0, 'reserve_budget': 100}
        m = F.aggregate(); calls = []
        def observations():
            calls.append(1); current = dict(h, height=len(calls))
            return [current for _ in range(4)], [copy.deepcopy(m) for _ in range(4)]
        o.observations = observations
        o.success = lambda i,op,**kw: ({'tx_id_hex': o.plan['payment']['tx_id_hex'], 'status': 'VALID_NOT_RESERVED'} if op == 'dry_run' else
            {'tx_id_hex': o.plan['payment']['tx_id_hex'], 'status': 'UNKNOWN', 'receipt_b64': None, 'checkpoint_height': None, 'last_error': None})
        with self.assertRaisesRegex(A.OrdinaryError, '^DRY_RUN_NO_DURABLE_CHANGE_STABLE_HEIGHT$'):
            o.dry_run()
        self.assertNotIn('dry_run', o.result)

    def test_native_job_and_result_hash_join_with_explicit_stub(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp); o = object.__new__(O); o.plan = plan(); o.plan_sha = '5' * 64; o.result = {'native_results': {}}
            o.directory = folder; o.plan_path = folder / 'plan.json'
            o.plan_path.write_bytes(b'PUBLIC-PLAN'); o.plan_sha = A.digest(o.plan_path)
            helper = folder / 'helper'; helper.write_bytes(b'PUBLIC-NOT-EXECUTABLE'); helper.chmod(0o600)
            o.plan['native_verifier']['path'] = str(helper); o.plan['native_verifier']['sha256'] = A.digest(helper)
            history = folder / 'history'; history.mkdir()
            for kind in ['block', 'commit']: (history / f'{kind}-1.json').write_bytes(b'PUBLIC-UNSIGNED')
            calls = []
            def child(name, argv, maximum):
                calls.append(argv)
                job = Path(argv[-3]); v = result(o.plan); v['plan_sha256'] = o.plan_sha; v['input_sha256'] = A.digest(job)
                return v
            o.child = child
            v = o.native('preflight', history, 1, [])
            self.assertEqual(v['payment_validation'], 'VALID_UNSPENT')
            self.assertEqual(calls[0][1::2], ['--plan', '--plan-sha256', '--input', '--input-sha256'])
            self.assertEqual(json.loads((folder / 'native-preflight-input.json').read_text())['artifacts'], [])

    def test_preflight_rejection_starts_no_native_service(self):
        calls = []
        run = types.SimpleNamespace(lock=contextlib.nullcontext, processes=lambda: [], check_process=lambda _:False,
            start=lambda: calls.append('start'), stop=lambda: calls.append('stop'))
        o = object.__new__(O); o.run = run; o.plan = plan(); o.report = Path('/PUBLIC'); o.started_owned = False
        o.native = lambda *args: A.need(False, 'NATIVE_PREFLIGHT_TEST_REJECTION')
        with self.assertRaisesRegex(A.OrdinaryError, '^NATIVE_PREFLIGHT_TEST_REJECTION$'): o.execute()
        self.assertEqual(calls, [])

    def test_started_matrix_failure_stops_owned_run(self):
        calls = []
        run = types.SimpleNamespace(lock=contextlib.nullcontext, processes=lambda: [], check_process=lambda _:False,
            start=lambda: {'ready':True}, stop=lambda: calls.append('stop') or {'status':'STOPPED'})
        o = object.__new__(O); o.run = run; o.plan = plan(); o.report = Path('/PUBLIC'); o.started_owned = False; o.result = {}
        o.native = lambda *args: calls.append('preflight')
        o.matrix = lambda: A.need(False, 'PUBLIC_MATRIX_FAILURE')
        o.lab = types.SimpleNamespace(report=lambda *args: calls.append('report') or {'status':'PASS'})
        with self.assertRaisesRegex(A.OrdinaryError, '^PUBLIC_MATRIX_FAILURE$'): o.execute()
        self.assertEqual(calls, ['preflight', 'stop', 'report'])

    def test_cleanup_failure_retains_original_operation_failure(self):
        run = types.SimpleNamespace(lock=contextlib.nullcontext, processes=lambda: [], check_process=lambda _:False,
            start=lambda: {'ready':True}, stop=lambda: A.need(False, 'PUBLIC_STOP_FAILURE'))
        o = object.__new__(O); o.run = run; o.plan = plan(); o.report = Path('/PUBLIC'); o.started_owned = False; o.result = {}
        o.native = lambda *args: None
        o.matrix = lambda: A.need(False, 'PUBLIC_MATRIX_FAILURE')
        with self.assertRaisesRegex(A.OrdinaryError, '^PUBLIC_STOP_FAILURE$'): o.execute()
        self.assertEqual(o.result['operation_failure'], 'PUBLIC_MATRIX_FAILURE')
        self.assertEqual(o.result['cleanup_failure'], 'OrdinaryError')
        self.assertNotIn('stopped', o.result)

    def test_current_request_passes_token_only_for_metrics(self):
        o = object.__new__(O); o.plan = plan(); o.request_count = 0; o.auth = ['PUBLIC-TOKEN'] * 4; o.operations = set()
        calls = []
        def raw_request(self, index, name, body, token=None):
            calls.append((json.loads(body), token)); self.request_count += 1
            return {'ok':True, 'code':None, 'data':{}}
        with patch.object(O, 'raw_request', raw_request):
            o.success(0, 'get_metrics'); o.success(0, 'get_health')
        self.assertEqual(calls, [({'operation':'get_metrics'}, 'PUBLIC-TOKEN'), ({'operation':'get_health'}, None)])

    def test_request_budget_stops_before_http_double(self):
        o = object.__new__(O); o.plan = plan(); o.request_count = o.plan['bounds']['max_requests']
        with patch.object(O, 'raw_request') as raw_request:
            with self.assertRaisesRegex(A.OrdinaryError, '^PLAN_REQUEST_BOUND$'): o.request(0, 'get_health')
            raw_request.assert_not_called()

    def test_artifact_census_retains_all_four_kinds_on_four_nodes(self):
        o = object.__new__(O); o.plan = plan(); o.payment = b'PUBLIC-PAYMENT'
        receipt = base64.b64encode(b'PUBLIC-receipt').decode()
        o.result = {'checkpointed_statuses':[{'receipt_b64':receipt} for _ in range(4)]}
        def request(i, op, **kw):
            data = o.payment if kw['kind'] == 'payment' else b'PUBLIC-' + kw['kind'].encode()
            return {'ok': True, 'code': None, 'data': {**kw, 'artifact_b64':base64.b64encode(data).decode()}}
        o.request = request
        rows, hashes = o.artifacts()
        self.assertEqual(len(rows), 16); self.assertEqual(len(hashes), 16)
        self.assertEqual(set(r['kind'] for r in rows), set(A.KINDS))
        self.assertEqual(set(r['node_index'] for r in rows), {0,1,2,3})


class ActualGraph(unittest.TestCase):
    path = None
    def test_actual_reviewed_operational_and_compiled_graph(self):
        p = json.loads(self.path.read_text())
        schemas = A.source_graph(p)
        self.assertIn('cec-concurrent-network-freeze-v2', schemas)
        op = schemas['cec-ordinary-operational-source-census-v1']
        self.assertEqual(op['document_delta'], A.OWNER_DELTA)
        self.assertEqual(len(op['operational_source_sha256']), 500)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--actual-graph', type=Path)
    parser.add_argument('--result', type=Path)
    args = parser.parse_args()
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(PublicContracts)
    if args.actual_graph:
        ActualGraph.path = args.actual_graph
        suite.addTests(unittest.defaultTestLoader.loadTestsFromTestCase(ActualGraph))
    result_ = unittest.TextTestRunner(verbosity=2).run(suite)
    if args.result:
        A.new_file(args.result, {'schema':'cec-api-ordinary-public-tests-v1', 'status':'PASS' if result_.wasSuccessful() else 'FAIL',
            'tests_run':result_.testsRun, 'failures':len(result_.failures), 'errors':len(result_.errors), 'skipped':len(result_.skipped),
            'harness_sha256':A.digest(ROOT/'scripts/cec-api-ordinary.py'), 'test_sha256':A.digest(Path(__file__)),
            'actual_graph':None if args.actual_graph is None else {'path':str(args.actual_graph), 'sha256':A.digest(args.actual_graph)},
            'native_execution':'NOT_RUN', 'live_http_operations':0, 'gate_acceptance':'NONE'})
    raise SystemExit(not result_.wasSuccessful())
