"""Public candidate assembly only; no key reads, scans, native work or finality proof."""
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]

def module(name, path):
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    value = importlib.util.module_from_spec(spec); spec.loader.exec_module(value)
    return value

D = module('candidate_diagnostic_fixtures', 'crates/cec-lab/tests/node_diagnostics_export.py')
Q = module('candidate_sequential_fixtures', 'crates/cec-lab/tests/sequential_namespace_export.py')
X, NS = D.X, 10**9
LOCAL = {'checkpoint_interval_ms':15000,'proof_workers':2,'verification_workers':1,'node_proof_threads':1,
    'collector_workers':1,'max_pending':4,'max_per_peer':4,'request_timeout_ms':2000,'engine_workers':1}
RECIPE = {'schema':'cec-concurrent-workload-v1','schedule':{'arrival_interval_ms':100,'drain_seconds':120},
    'actions':[{'sample':'warmup' if i==0 else 'measured','sender':f's{i:02}','recipient':f'r{i:02}',
        'amount':40,'depends_on':None} for i in range(16)]}
RESULTS = []

def expand(resource, supervisor):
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


def diagnostics(resource, transactions):
    rounds = resource['node_metric_observations']
    maximum = (1 << 64) - 1
    for sample_index, sample in enumerate(rounds):
        for member, row in enumerate(sample['nodes']):
            # Fresh full rings with explicit inter-sample gaps. Values and clocks
            # are public serialization fixtures, not native campaign measurements.
            last = maximum - (len(rounds) - sample_index) * 256
            diag = D.B.diagnostics(member, last=last)
            diag['context'] = copy.deepcopy(row['metrics']['storage']['context'])
            for i, event in enumerate(diag['events']):
                event.update(elapsed_ns=event['sequence'], tx_id_hex=transactions[i % len(transactions)],
                    stage='RETAINED_RESERVATION', origin='LOCAL', outcome='SUCCESS', code=None,
                    attempt=None, peer_index=None, verified_votes=None, quorum=None)
                if i % 8 == 0:
                    event.update(stage='ADMISSION', origin='DECODE', outcome='ERROR', code='MALFORMED', tx_id_hex=None)
                elif i % 8 == 1:
                    event.update(stage='PUBLICATION_RELAY', origin='LOCAL', verified_votes=2, quorum=3)
            row['metrics']['diagnostics'] = diag
    # An unavailable snapshot preserves context but has no fabricated counters.
    row = rounds[1]['nodes'][3]
    unavailable = D.B.diagnostics(3, available=False)
    unavailable['context'] = copy.deepcopy(row['metrics']['storage']['context'])
    row['metrics']['diagnostics'] = unavailable
    # A repeated snapshot contributes no duplicate events or index range.
    rounds[2]['nodes'][2]['metrics']['diagnostics'] = copy.deepcopy(rounds[1]['nodes'][2]['metrics']['diagnostics'])


def upgrade(fixture):
    run, directory, supervisor, freezes, _, _, resources = fixture
    supervisor['manifest_sha256'], supervisor['freezes'] = run.manifest_hash, copy.deepcopy(freezes)
    binding = {key: run.manifest[key] for key in ('run_id','mode','profile_id_hex','engine_genesis_sha256')}
    binding.update(manifest_sha256=run.manifest_hash, config_sha256=run.manifest['config_hash_hex'],
        generated_public_sha256=run.manifest['immutable_files_sha256']['generated-public.json'],
        freeze_sha256=X.A.digest(freezes))
    resources.update(schema='cec-concurrent-resource-observations-v7',
        network_accounting=X.A.incomplete(binding, 'NETWORK_ACCOUNTING_REQUEST_ABSENT'))


class CandidateBundles(unittest.TestCase):
    @classmethod
    def tearDownClass(cls):
        if RESULTS:
            print('PUBLIC_CANDIDATE_COMBINED '+json.dumps({'cases':len(RESULTS),
                'sum_all_candidate_payload_bytes':sum(x['candidate_total_bytes'] for x in RESULTS),
                'scope':'Arithmetic sum of separate public candidate payload sets; no combined-export or scan claim.'},sort_keys=True),flush=True)

    def assemble(self, owner, fixture, execution, large):
        run, directory, supervisor, freezes, trace, _, resource = fixture
        upgrade(fixture)
        if large:
            expand(resource, supervisor)
        diagnostics(resource, [a['tx_id_hex'] for a in trace['actions'] if a['tx_id_hex'] is not None])
        raw = X.S.resource_bytes(resource)
        self.assertLessEqual(len(raw), X.S.MAX_RESOURCE_JSON)
        writer = owner if execution == 'concurrent' else owner.f
        writer.put(directory / 'resources.json', raw)
        writer.put(directory / 'result.json', supervisor)
        # Fail closed if candidate assembly unexpectedly enters a real secret
        # reader or scanner. We do not call combine(), CLI, or wallet tools.
        engine = X if execution == 'concurrent' else Q.X
        with patch.object(engine.E.helper, 'actual_patterns', side_effect=AssertionError('PUBLIC_FIXTURE_NO_KEY_READ')) as keys, \
             patch.object(engine.E.helper, 'scan', side_effect=AssertionError('PUBLIC_FIXTURE_NO_SCAN')) as scan:
            bundle = owner.bundle(fixture)
            keys.assert_not_called(); scan.assert_not_called()
        expected = engine.PAYLOADS if execution == 'concurrent' else engine.SEQUENTIAL_PAYLOADS
        self.assertEqual(set(bundle), expected)
        result = engine.H.parse(bundle['benchmark-result.json'])
        identity = engine.H.parse(bundle['identity.json'])
        self.assertLessEqual(len(bundle['resources.json']), engine.MAX_FILE)
        projected = json.loads(bundle['resources.json'])
        detail = engine.H.parse(bundle['companion.json'])
        history = projected['node_diagnostic_history']
        self.assertEqual(projected['schema'], 'cec-concurrent-sanitized-resources-v7')
        self.assertEqual(history['schema'], 'cec-node-diagnostic-history-v2')
        self.assertFalse(history['complete_recording_established'])
        self.assertIn('not payment finality', history['scope'])
        self.assertEqual(history['unavailable_samples'], [{'sample_index':1,'validator_index':3,'reason':'LOCK_POISONED'}])
        self.assertEqual(projected['network_accounting']['status'], 'INCOMPLETE')
        self.assertIsNone(projected['network_accounting']['whole_participant_veth'])
        self.assertIsNone(result['resources']['wire_bytes'])
        self.assertEqual(identity['privacy_export_status'], 'NOT_SCANNED_PRIVATE_STAGING')
        self.assertEqual(identity['input_sha256']['resources'], hashlib.sha256(raw).hexdigest())
        all_events = []
        for stream in history['streams']:
            member, epoch = stream['validator_index'], stream['db_open_epoch_hex']
            self.assertTrue(stream['unobserved_sequence_ranges'])
            expected_events = {}
            for sample in projected['node_metric_samples']:
                row = next(n for n in sample['nodes'] if n['validator_index'] == member)
                diag = row['metrics']['diagnostics']
                if diag['available'] and diag['db_open_epoch_hex'] == epoch:
                    expected_events.update((e['sequence'], e) for e in diag['events'])
            recovered = {}
            for span in stream['event_ranges']:
                row = next(n for n in projected['node_metric_samples'][span['sample_index']]['nodes'] if n['validator_index']==member)
                begin, count = span['first_event_index'], span['event_count']
                events = row['metrics']['diagnostics']['events'][begin:begin+count]
                self.assertEqual(len(events), count)
                for event in events:
                    self.assertNotIn(event['sequence'], recovered); recovered[event['sequence']] = event
            self.assertEqual(recovered, expected_events)
            self.assertEqual(len(recovered), stream['observed_unique_event_count'])
            all_events.extend(recovered.values())
        self.assertTrue(any(e['tx_id_hex'] is None and e['code']=='MALFORMED' for e in all_events))
        self.assertTrue(any(e['verified_votes']==2 and e['quorum']==3 for e in all_events))
        # Every input diagnostic snapshot survives byte-for-value projection.
        self.assertEqual(len(resource['node_metric_observations']), len(projected['node_metric_samples']))
        for source, target in zip(resource['node_metric_observations'], projected['node_metric_samples']):
            self.assertEqual(len(source['nodes']), len(target['nodes']))
            for before, after in zip(source['nodes'], target['nodes']):
                self.assertEqual(before['metrics']['diagnostics'], after['metrics']['diagnostics'])
        if execution == 'concurrent':
            self.assertEqual(identity['required_wallet_scan_groups'], [16,16])
            self.assertEqual(identity['validated_resource_settings'], LOCAL)
            self.assertEqual(len(trace['actions']), 15)
            self.assertEqual(result['counts']['final'], 15)
            self.assertEqual(trace['actions'][-1]['scheduled_ns']-trace['actions'][0]['scheduled_ns'], 1400000000)
            for role in engine.ROLES:
                self.assertEqual(len(bundle[role+'.jsonl'].splitlines()), len((directory/'driver'/ (role+'.jsonl')).read_bytes().splitlines()))
        else:
            self.assertEqual(identity['required_wallet_scan_groups'], [5])
            self.assertEqual([a['depends_on'] for a in engine.H.parse(bundle['trace.json'])['actions']], [None,None,1])
            self.assertEqual(result['counts']['final'],2)
            self.assertEqual(result['latencies']['dependent_respend']['samples'],1)
            self.assertIsNone(detail['backlog_growth'])
        file_sizes = {name:len(value) for name,value in sorted(bundle.items())}
        self.assertTrue(all(n <= engine.MAX_FILE for n in file_sizes.values()))
        self.assertLessEqual(sum(file_sizes.values()), engine.MAX_TOTAL)
        evidence = {'execution':execution,'mode':run.manifest['mode'],'raw_resource_bytes':len(raw),
            'candidate_file_bytes':file_sizes,'candidate_total_bytes':sum(file_sizes.values()),
            'candidate_file_sha256':{name:hashlib.sha256(value).hexdigest() for name,value in sorted(bundle.items())},
            'file_limit_bytes':engine.MAX_FILE,'bundle_limit_bytes':engine.MAX_TOTAL,
            'metric_samples':len(projected['node_metric_samples']),'process_samples':len(resource['process_observations']),
            'unique_events':len(all_events),'event_ranges':sum(len(s['event_ranges']) for s in history['streams']),
            'gap_ranges':sum(len(s['unobserved_sequence_ranges']) for s in history['streams']),
            'unavailable_samples':len(history['unavailable_samples']),
            'privacy_status':identity['privacy_export_status'],'fixture_money_counts_not_native_verified':True}
        RESULTS.append(evidence)
        print('PUBLIC_CANDIDATE_BUNDLE '+json.dumps(evidence,sort_keys=True),flush=True)

    def concurrent(self, mode):
        owner = D.E.ConcurrentExport(); owner.setUp(); self.addCleanup(owner.doCleanups)
        fixture = owner.fixture(mode=mode, bounded=(15,100,120))
        run, _, supervisor, _, _, _, _ = fixture
        run.manifest['resources'] = copy.deepcopy(LOCAL)
        run.manifest['fixed_fee_atomic'] = '1'
        supervisor['workload_sha256'] = hashlib.sha256(X.resource_encoding(RECIPE)).hexdigest()
        generated_path = run.path/'generated-public.json'
        generated = X.S.read_json(generated_path, private=True)
        generated['wallet_names'] = [a[k] for a in RECIPE['actions'] for k in ('sender','recipient')]
        owner.put(generated_path,generated)
        run.manifest['immutable_files_sha256']['generated-public.json'] = X.S.sha(generated_path)
        self.assemble(owner,fixture,'concurrent',True)

    def sequential(self, mode):
        owner = Q.SequentialExport(); owner.setUp(); self.addCleanup(owner.doCleanups)
        self.assemble(owner,owner.fixture(mode),'sequential',False)

    def test_concurrent_cec_selected_bundle(self): self.concurrent('cec')
    def test_concurrent_control_selected_bundle(self): self.concurrent('bft-control')
    def test_sequential_cec_dependent_bundle(self): self.sequential('cec')
    def test_sequential_control_dependent_bundle(self): self.sequential('bft-control')

if __name__ == '__main__': unittest.main()
