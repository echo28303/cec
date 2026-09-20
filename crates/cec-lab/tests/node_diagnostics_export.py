"""Public telemetry contract tests; no native network, wallet or proof work."""
import copy
import importlib.util
import json
import os
from pathlib import Path
import re
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


B = module('diagnostic_sampler_public', 'crates/cec-lab/tests/bench_storage.py')
E = module('diagnostic_export_public', 'crates/cec-lab/tests/concurrent_export.py')
S, M, X = B.S, B.F.M, E.X


def project(value):
    return S.project_diagnostics(value, B.F.storage(), M)


def rounds(values):
    return [{'nodes': [{'validator_index': 0, 'metrics': {'diagnostics': project(value)},
                       'metrics_unavailable_reason': None}]} for value in values]


class DiagnosticContract(unittest.TestCase):
    def test_fixed_enums_match_selected_producer_sources(self):
        source = (ROOT / 'crates/cec-node/src/metrics.rs').read_text()
        def variants(name):
            body = re.search(r'enum ' + name + r' \{([^}]+)\}', source).group(1)
            return {re.sub(r'(?<!^)(?=[A-Z])', '_', name).upper()
                    for name in re.findall(r'\b([A-Z][A-Za-z]+),', body)}
        self.assertEqual(variants('Stage'), S.DIAGNOSTIC_STAGES)
        self.assertEqual(variants('Origin'), S.DIAGNOSTIC_ORIGINS)
        self.assertEqual(variants('Outcome'), S.DIAGNOSTIC_OUTCOMES)
        api = (ROOT / 'crates/cec-api/src/lib.rs').read_text().split('pub enum Code {', 1)[1].split('\n}', 1)[0]
        self.assertEqual(set(re.findall(r'#\[error\("([A-Z_]+)"\)\]', api)), S.DIAGNOSTIC_CODES)
        self.assertIn('const DIAGNOSTIC_CAPACITY: usize = 128;', source)

    def test_empty_and_rolling_snapshot_preserve_actual_census(self):
        for count in (0, 1, 128, 130):
            with self.subTest(count=count):
                value = B.diagnostics(last=count)
                self.assertEqual(project(value), value)
                self.assertEqual(len(project(value)['events']), min(count, 128))

    def test_unavailable_retains_context_without_invented_counters(self):
        value = project(B.diagnostics(available=False))
        self.assertFalse(value['available'])
        self.assertEqual(value['unavailable_reason'], 'LOCK_POISONED')
        self.assertNotIn('events', value)
        self.assertNotIn('last_sequence', value)

    def test_optional_counts_and_attempted_hash_remain_nullable(self):
        value = B.diagnostics(last=1)
        value['events'][0].update(tx_id_hex=None, outcome='ERROR', origin='DECODE', code='MALFORMED')
        self.assertEqual(project(value)['events'][0], value['events'][0])

    def test_context_and_open_epoch_must_match_same_storage_response(self):
        for name in ('run_id', 'mode', 'network_id_hex', 'config_hash_hex', 'profile_id_hex',
                     'transport_peer_id', 'native_engine_node_id', 'db_open_epoch_hex'):
            value = B.diagnostics()
            target = value if name == 'db_open_epoch_hex' else value['context']
            original = target[name]
            target[name] = 'bft-control' if name == 'mode' else ('f' if name != 'transport_peer_id' else '1') * len(original)
            with self.subTest(name=name), self.assertRaisesRegex(S.Invalid, 'DIAGNOSTIC_CONTEXT'):
                project(value)

    def test_snapshot_requires_complete_canonical_ring_and_offsets(self):
        changes = [lambda v: v['events'].pop(),
            lambda v: v.update(last_sequence='0130'), lambda v: v.update(evicted='0'),
            lambda v: v.update(capacity=True), lambda v: v.update(sequence_exhausted=True),
            lambda v: v['events'][1].update(sequence=v['events'][0]['sequence']),
            lambda v: v['events'][1].update(elapsed_ns='0')]
        for change in changes:
            value = B.diagnostics(last=130); change(value)
            with self.subTest(change=change), self.assertRaises(ValueError):
                project(value)

    def test_fixed_codes_fields_and_nullable_integer_bounds(self):
        changes = [lambda e: e.update(origin='ARBITRARY_TEXT'), lambda e: e.update(code='ARBITRARY_TEXT'),
            lambda e: e.update(attempt=3), lambda e: e.update(peer_index=4),
            lambda e: e.update(verified_votes=True), lambda e: e.update(quorum=2),
            lambda e: e.update(outcome='ERROR', code=None),
            lambda e: e.update(outcome='SUCCESS', code='BUSY'), lambda e: e.update(extra='PUBLIC_FIXTURE')]
        for change in changes:
            value = B.diagnostics(last=1); change(value['events'][0])
            with self.subTest(change=change), self.assertRaises(ValueError):
                project(value)

    def test_history_deduplicates_repeated_snapshots_without_copying_events(self):
        history = X.diagnostic_history(rounds([B.diagnostics(last=2), B.diagnostics(last=3), B.diagnostics(last=3)]), True)
        stream = history['streams'][0]
        self.assertEqual(stream['observed_unique_event_count'], 3)
        self.assertEqual(stream['event_ranges'], [
            {'sample_index': 0, 'first_event_index': 0, 'event_count': 2},
            {'sample_index': 1, 'first_event_index': 2, 'event_count': 1}])
        self.assertEqual(history['schema'], 'cec-node-diagnostic-history-v2')
        self.assertFalse(history['complete_recording_established'])

    def test_history_records_evicted_unsampled_ranges_and_losses(self):
        one, two = B.diagnostics(last=130), B.diagnostics(last=300)
        two['lock_losses'] = '2'
        stream = X.diagnostic_history(rounds([one, two]), True)['streams'][0]
        self.assertEqual(stream['unobserved_sequence_ranges'], [
            {'first': '1', 'last': '2', 'first_observed_sample_index': 0},
            {'first': '131', 'last': '172', 'first_observed_sample_index': 1}])
        self.assertEqual(stream['lock_losses_max'], '2')

    def test_history_refuses_changed_duplicates_and_same_epoch_rewinds(self):
        first = B.diagnostics(last=2)
        changed = copy.deepcopy(first); changed['events'][0]['origin'] = 'READINESS_FLAG'
        for values in ([first, changed], [first, B.diagnostics(last=1)]):
            with self.assertRaises(X.Failure):
                X.diagnostic_history(rounds(values), True)

    def test_history_keeps_unavailable_samples_and_new_epoch_separate(self):
        values = rounds([B.diagnostics(last=2), B.diagnostics(available=False), B.diagnostics(last=1)])
        values[2]['nodes'][0]['metrics']['diagnostics']['db_open_epoch_hex'] = 'f' * 32
        values.append({'nodes': [{'validator_index': 0, 'metrics': None, 'metrics_unavailable_reason': 'API_BUSY'}]})
        history = X.diagnostic_history(values, True)
        self.assertEqual(len(history['streams']), 2)
        self.assertEqual([x['reason'] for x in history['unavailable_samples']], ['LOCK_POISONED', 'API_BUSY'])

    def test_history_latches_exhaustion_only_within_same_epoch(self):
        value = B.diagnostics(last=(1 << 64) - 1)
        for event in value['events']:
            event['elapsed_ns'] = event['sequence']
        exhausted = copy.deepcopy(value); exhausted['sequence_exhausted'] = True
        forward = X.diagnostic_history(rounds([value, exhausted]), True)
        self.assertTrue(forward['streams'][0]['sequence_exhausted_observed'])
        with self.assertRaisesRegex(X.Failure, '^DIAGNOSTIC_SNAPSHOT_REGRESSION$'):
            X.diagnostic_history(rounds([exhausted, value]), True)
        restart = rounds([exhausted, B.diagnostics(last=1)])
        restart[1]['nodes'][0]['metrics']['diagnostics']['db_open_epoch_hex'] = 'f' * 32
        history = X.diagnostic_history(restart, True)
        self.assertEqual([item['sequence_exhausted_observed'] for item in history['streams']], [True, False])

    def test_historical_resources_explicitly_have_no_diagnostic_evidence(self):
        history = X.diagnostic_history([], False)
        self.assertEqual(history['status'], 'NOT_RECORDED')
        self.assertEqual(history['streams'], [])
        self.assertFalse(history['complete_recording_established'])

    def test_full_declared_metric_population_fits_existing_resource_budget(self):
        u64 = (1 << 64) - 1
        nodes = []
        for index in range(4):
            storage = B.F.storage(index, u64 - 1, u64 - 1)
            storage['context']['transport_peer_id'] = '1' * 96
            diag = B.diagnostics(index, last=u64)
            diag.update(context=storage['context'], sequence_exhausted=True, lock_losses=str(u64))
            for event in diag['events']:
                event.update(elapsed_ns=str(u64), stage='RETAINED_RESERVATION', origin='VERIFICATION_PERMIT',
                    outcome='ERROR', code='INVALID_AUTHORIZATION', attempt=2, peer_index=3, verified_votes=4, quorum=3)
            nodes.append({'operator_id': f'v{index:03}', 'health': None, 'health_unavailable_reason': 'API_BUSY',
                'metrics_unavailable_reason': None, 'metrics': {**dict.fromkeys(S.METRIC_COUNTERS, u64),
                    'transport': dict.fromkeys(S.TRANSPORT_COUNTERS, u64), 'storage': storage,
                    'diagnostics': S.project_diagnostics(diag, storage, M)}})
        value = {'schema': 'cec-concurrent-resource-observations-v7', 'node_metric_observations': [
            {'elapsed_ns': u64-1, 'sample_finished_elapsed_ns': u64, 'nodes': nodes} for _ in range(S.MAX_SAMPLES)]}
        raw = X.S.resource_bytes(value)
        # Reserve 16MiB of the unchanged 64MiB limit for other telemetry.
        self.assertLess(len(raw), X.S.MAX_RESOURCE_JSON - 16 * 1024**2)
        self.assertEqual(X.resource_encoding(value), raw)
        self.assertEqual(json.loads(raw), value)

    def test_atomic_resource_uses_compact_bytes_and_preserves_prior_on_replace_failure(self):
        with tempfile.TemporaryDirectory(prefix='cec-public-diagnostic-resource-', dir=ROOT / '.local') as base:
            path = Path(base) / 'resources.json'
            value = {'schema': 'cec-concurrent-resource-observations-v7', 'public': ['retained', 'values']}
            def write_new(target, raw):
                with target.open('xb') as output:
                    output.write(raw); output.flush(); os.fsync(output.fileno())
            lab = SimpleNamespace(write_new=write_new)
            X.S.atomic_resource(lab, path, value, 'RESOURCE_OUTPUT_BOUND')
            self.assertEqual(path.read_bytes(), X.S.resource_bytes(value))
            prior = path.read_bytes()
            with patch.object(X.S.os, 'replace', side_effect=OSError('PUBLIC_SYNTHETIC_RENAME_ERROR')):
                with self.assertRaises(OSError):
                    X.S.atomic_resource(lab, path, {'schema': value['schema'], 'public': 'new'}, 'RESOURCE_OUTPUT_BOUND')
            self.assertEqual(path.read_bytes(), prior)
            with patch.object(X.S, 'MAX_RESOURCE_JSON', 1):
                with self.assertRaisesRegex(X.S.Failure, '^RESOURCE_OUTPUT_BOUND$'):
                    X.S.atomic_resource(lab, path, value, 'RESOURCE_OUTPUT_BOUND')
            self.assertEqual(path.read_bytes(), prior)


class SamplerJoin(unittest.TestCase):
    def setUp(self):
        self.fixture = B.SamplerTests(); self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)

    def test_real_sampler_projection_retains_all_four_contexts(self):
        sample, failed = self.fixture.sampler.sample('before_driver')
        self.assertFalse(failed)
        for index, node in enumerate(sample['nodes']):
            self.assertEqual(node['metrics']['diagnostics'], B.diagnostics(index))

    def test_sampler_does_not_silently_drop_missing_or_invalid_diagnostics(self):
        original = self.fixture.response
        def missing(address, operation, **kwargs):
            value, reason = original(address, operation, **kwargs)
            if operation == 'get_metrics':
                value.pop('diagnostics')
            return value, reason
        self.fixture.query.side_effect = missing
        sample, failed = self.fixture.sampler.sample('before_driver')
        self.assertTrue(failed)
        self.assertIsNone(sample['nodes'][0]['metrics'])


class ExportJoin(unittest.TestCase):
    def setUp(self):
        self.fixture = E.ConcurrentExport(); self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)

    def values(self, mode='cec'):
        fixture = self.fixture.fixture(mode=mode)
        resources, supervisor = copy.deepcopy(fixture[6]), copy.deepcopy(fixture[2])
        manifest = fixture[0].manifest
        supervisor['manifest_sha256'], supervisor['freezes'] = fixture[0].manifest_hash, copy.deepcopy(fixture[3])
        binding = {'run_id': manifest['run_id'], 'mode': manifest['mode'],
            'manifest_sha256': fixture[0].manifest_hash,
            'generated_public_sha256': manifest['immutable_files_sha256']['generated-public.json'],
            'config_sha256': manifest['config_hash_hex'], 'profile_id_hex': manifest['profile_id_hex'],
            'engine_genesis_sha256': manifest['engine_genesis_sha256'], 'freeze_sha256': X.A.digest(supervisor['freezes'])}
        resources.update(schema='cec-concurrent-resource-observations-v7',
            network_accounting=X.A.incomplete(binding, 'NETWORK_ACCOUNTING_REQUEST_ABSENT'))
        for sample_index, sample in enumerate(resources['node_metric_observations']):
            for index, item in enumerate(sample['nodes']):
                value = B.diagnostics(index, last=sample_index + 1)
                value['context'] = copy.deepcopy(item['metrics']['storage']['context'])
                item['metrics']['diagnostics'] = value
        return fixture, resources, supervisor

    def test_complete_resource_projector_retains_diagnostics_in_both_modes(self):
        for mode in ('cec', 'bft-control'):
            with self.subTest(mode=mode):
                fixture, resources, supervisor = self.values(mode)
                result = self.fixture.project(fixture, resources, supervisor)
                self.assertEqual(result['schema'], 'cec-concurrent-sanitized-resources-v7')
                history = result['node_diagnostic_history']
                self.assertEqual(len(history['streams']), 4)
                self.assertTrue(all(item['context']['mode'] == mode for item in history['streams']))
                self.assertEqual(sum(item['observed_unique_event_count'] for item in history['streams']), 12)
                self.assertFalse(history['complete_recording_established'])

    def test_v7_does_not_accept_metrics_without_new_contract(self):
        fixture, resources, supervisor = self.values()
        resources['node_metric_observations'][0]['nodes'][0]['metrics'].pop('diagnostics')
        with self.assertRaises(X.Failure):
            self.fixture.project(fixture, resources, supervisor)


if __name__ == '__main__':
    unittest.main()
