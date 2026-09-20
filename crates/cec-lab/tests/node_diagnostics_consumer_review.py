"""Public-only bounded review cases; no native process/network/private state."""
import copy
import importlib.util
import json
from pathlib import Path
import unittest
ROOT = Path(__file__).resolve().parents[3]
spec = importlib.util.spec_from_file_location("review_diag_fixtures", ROOT / "crates/cec-lab/tests/node_diagnostics_export.py")
D = importlib.util.module_from_spec(spec)
spec.loader.exec_module(D)
X, NS = D.X, 10**9

class Review(unittest.TestCase):
    def test_full_export_population_size(self):
        self.full_export_population('cec')

    def test_full_export_population_control_size(self):
        self.full_export_population('bft-control')

    def full_export_population(self, mode):
        helper = D.ExportJoin(); helper.setUp()
        self.addCleanup(helper.doCleanups)
        fixture, resource, supervisor = helper.values(mode)
        # Extend only supervisor-lifecycle end timestamps; local native image
        # offsets stay independent. All input still passes the real projector.
        for lifecycle in [supervisor['lifecycle_task_io'], resource['lifecycle_task_io']]:
            for endpoint in ['before', 'after']:
                for name in ['started_ns', 'finished_ns']:
                    if lifecycle[endpoint][name] >= 50 * NS:
                        lifecycle[endpoint][name] += 900 * NS
            for row in lifecycle['direct_children']:
                for name in ['launch_started_ns', 'launch_observed_ns', 'terminal_observed_ns', 'wait_finished_ns']:
                    if row[name] >= 50 * NS: row[name] += 900 * NS
        storage = resource['storage_observations']
        native = resource['native_storage_observations']
        storage['driver_finished_ns'] = native['driver_finished_ns'] = str(949 * NS)
        for stream in [storage, native]:
            sweep = stream['samples'][-1]
            for name in ['started_ns', 'finished_ns']: sweep[name] = str(int(sweep[name]) + 900 * NS)
            for wrapper in sweep['endpoints']:
                endpoint = wrapper if stream is storage else wrapper['endpoint']
                for name in ['request_started_ns', 'request_finished_ns'] + ([] if stream is storage else ['request_deadline_ns']):
                    endpoint[name] = str(int(endpoint[name]) + 900 * NS)
        original_rounds = resource['node_metric_observations']
        after = original_rounds[-1]
        for name in ['elapsed_ns', 'sample_finished_elapsed_ns']: after[name] += 900 * NS
        new_sweeps, new_rounds = [storage['samples'][0]], [original_rounds[0]]
        for index in range(182):
            start = 7 * NS + index * 5_200_000_000
            sweep = copy.deepcopy(storage['samples'][1]); sample = copy.deepcopy(original_rounds[1])
            delta = start - 7 * NS
            for name in ['started_ns', 'finished_ns']: sweep[name] = str(int(sweep[name]) + delta)
            for endpoint in sweep['endpoints']:
                for name in ['request_started_ns', 'request_finished_ns']: endpoint[name] = str(int(endpoint[name]) + delta)
            for name in ['elapsed_ns', 'sample_finished_elapsed_ns']: sample[name] += delta
            new_sweeps.append(sweep); new_rounds.append(sample)
        new_sweeps.append(storage['samples'][-1]); new_rounds.append(after)
        storage['samples'], resource['node_metric_observations'] = new_sweeps, new_rounds
        maximum = (1 << 64) - 1
        for sample_index, sample in enumerate(new_rounds):
            for node_index, row in enumerate(sample['nodes']):
                diag = D.B.diagnostics(node_index, last=maximum - (len(new_rounds)-sample_index-1)*128)
                diag['context'] = row['metrics']['storage']['context']
                for event in diag['events']:
                    event.update(elapsed_ns=event['sequence'], stage='RETAINED_RESERVATION', origin='LOCAL',
                        outcome='SUCCESS', code=None, attempt=None, peer_index=None, verified_votes=None, quorum=None)
                row['metrics']['diagnostics'] = diag
        template = resource['process_observations'][0]
        # Bound the synthetic process population to eight nodes/engines and
        # 249 total listed threads, below the existing TasksMax256 contract.
        for node in template['nodes']:
            node['threads'] = 31
            node['cpu_ticks'] = maximum
            for name in node['io']: node['io'][name] = maximum
        template['affinity_observations'] = [{'pid': node['pid'], 'start_ticks': node['start_ticks'],
            'threads': [{'tid': 2_000_000_000 + index*32 + n, 'allowed': list(range(12))} for n in range(31)]}
            for index, node in enumerate(template['nodes'])]
        samples = []
        for i in range(947):
            sample = copy.deepcopy(template)
            sample.update(elapsed_ns=(i+2)*NS, sample_finished_elapsed_ns=(i+2)*NS+1)
            samples.append(sample)
        resource['process_observations'] = samples
        projected = helper.fixture.project(fixture, resource, supervisor)
        # Every range must recover exactly the retained observations, without
        # losing or duplicating an event to meet the unchanged file limit.
        for stream in projected['node_diagnostic_history']['streams']:
            member = stream['validator_index']
            expected = {event['sequence']: event for sample in projected['node_metric_samples']
                for row in sample['nodes'] if row['validator_index'] == member
                for event in row['metrics']['diagnostics']['events']}
            recovered = {}
            for span in stream['event_ranges']:
                row = next(row for row in projected['node_metric_samples'][span['sample_index']]['nodes']
                    if row['validator_index'] == member)
                begin, count = span['first_event_index'], span['event_count']
                events = row['metrics']['diagnostics']['events'][begin:begin + count]
                self.assertEqual(len(events), count)
                for event in events:
                    self.assertNotIn(event['sequence'], recovered)
                    recovered[event['sequence']] = event
            self.assertEqual(recovered, expected)
            self.assertEqual(len(recovered), stream['observed_unique_event_count'])
        raw = X.S.resource_bytes(resource); exported = X.resource_encoding(projected)
        result = {'case':'complete_resource_projection', 'mode':mode, 'metric_samples':len(new_rounds),
            'process_samples':len(samples), 'unique_events':sum(s['observed_unique_event_count'] for s in projected['node_diagnostic_history']['streams']),
            'raw_resource_bytes':len(raw), 'export_resource_bytes':len(exported), 'existing_raw_bound':X.S.MAX_RESOURCE_JSON,
            'existing_export_file_bound':X.MAX_FILE, 'raw_within_bound':len(raw)<=X.S.MAX_RESOURCE_JSON,
            'export_within_bound':len(exported)<=X.MAX_FILE}
        print('PUBLIC_REVIEW_RESULT '+json.dumps(result,sort_keys=True), flush=True)
        self.assertLessEqual(len(raw),X.S.MAX_RESOURCE_JSON)
        self.assertLessEqual(len(exported),X.MAX_FILE)

    def test_historical_complete_projector_both_modes(self):
        for mode in ['cec', 'bft-control']:
            helper = D.ExportJoin(); helper.setUp()
            self.addCleanup(helper.doCleanups)
            fixture, current, supervisor = helper.values(mode)
            old_v5 = copy.deepcopy(fixture[6])
            old_v6 = copy.deepcopy(current)
            old_v6['schema'] = 'cec-concurrent-resource-observations-v6'
            for sample in old_v6['node_metric_observations']:
                for row in sample['nodes']: row['metrics'].pop('diagnostics')
            for value in [old_v5, old_v6]:
                result = helper.fixture.project(fixture, value, supervisor)
                history = result['node_diagnostic_history']
                self.assertEqual(history['status'], 'NOT_RECORDED')
                self.assertEqual(history['streams'], [])
                self.assertFalse(history['complete_recording_established'])
                self.assertTrue(all('diagnostics' not in row['metrics']
                    for sample in result['node_metric_samples'] for row in sample['nodes']))

    def test_same_epoch_exhaustion_flag_never_rewinds(self):
        maximum = (1 << 64) - 1
        first = D.B.diagnostics(last=maximum); first['sequence_exhausted'] = True
        for event in first['events']: event['elapsed_ns'] = event['sequence']
        second = copy.deepcopy(first); second['sequence_exhausted'] = False
        with self.assertRaises(X.Failure):
            X.diagnostic_history(D.rounds([first,second]),True)

if __name__ == '__main__': unittest.main()
