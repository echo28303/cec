#!/usr/bin/env python3
"""Synthetic accounting regressions; no cryptographic/native acceptance claim."""
import copy
import importlib.machinery
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[3]
loader = importlib.machinery.SourceFileLoader('nsr_accounting',str(ROOT/'scripts/cec-nsr-accounting.py'))
spec = importlib.util.spec_from_loader(loader.name,loader)
nsr = importlib.util.module_from_spec(spec); loader.exec_module(nsr)


def action(index=1, outcome='PASS', finish=70):
    return dict(index=index, scheduled_ns=10, deadline_ns=100, offered_ns=12, dequeued_ns=13,
        finished_ns=finish, outcome=outcome, tx_id_hex=f'{index:064x}', command_in_flight=False,
        checkpoint={'height':8},
        direct_http_intents={}, http={'0':dict(attempt=0,started_ns=20,finished_ns=25,
            admitted=True,code=None,invalid_evidence=False)}, marks=dict(admission_reported=25,
            final_verified=50,checkpoint_inclusion_verified=60,target_notes_spendable=70))


def concurrent(rows):
    return dict(schema='cec-concurrent-load-trace-v5', clock='single-process-Instant-origin-nanoseconds',
        mode='cec', bounds={'measured_actions':len(rows)}, arrival_start_ns=10,
        arrival_window_end_ns=40,global_drain_deadline_ns=100,actions=rows)


def sequential(rows):
    values = []
    for row in rows:
        row = copy.deepcopy(row)
        row['sample'] = 'measured'; row['started_ns'] = row.pop('scheduled_ns')
        row['offsets_ns'] = row.pop('marks'); row['depends_on'] = None
        row['commands'] = [dict(command='send',offsets_ns={'submit_request_started':20,'submit_request_complete':25})]
        row['in_flight_command'] = None; row['attempted'] = True
        values.append(row)
    return dict(schema='cec-wallet-end-to-end-trace-v2',clock='single-process-Instant-origin-nanoseconds',
        mode='cec',actions=values)


def serial_drain(trace):
    trace.update(state='PASS',run_id='c'*32,run_manifest_sha256='d'*64,
        bounds=dict(plan_schema='cec-wallet-end-to-end-plan-v4',plan_sha256='a'*64,
            declared_drain_seconds=240,drain_max_seconds=900))
    start = max(row['finished_ns'] for row in trace['actions'])+10
    cutoff = start+240*10**9
    rows = [dict(index=index,sample=row['sample'],original_outcome=row['outcome'],
        original_deadline_ns=row['deadline_ns'],tx_id_hex=row['tx_id_hex'],submitted=True,
        disposition='COMPLETE_BEFORE_DRAIN',failure_code=None,checks=[],resolved_at_ns=None)
        for index,row in enumerate(trace['actions'])]
    populations = []
    for sample in ('warmup','measured'):
        count = sum(row['sample'] == sample for row in rows)
        populations.append(dict(sample=sample,started_ns=start,planned=count,submitted=count,
            excluded_not_submitted=0,invalid_original=0,pending_at_start=0,unresolved_at_cutoff=0,
            disposition='DRAINED_AT_START' if count else 'EMPTY_SUBMITTED_POPULATION',
            first_observed_drained_ns=start if count else None))
    return dict(schema='cec-wallet-end-to-end-drain-v2',state='COLLECTION_COMPLETE',
        clock=trace['clock'],run_id=trace['run_id'],run_manifest_sha256=trace['run_manifest_sha256'],mode=trace['mode'],
        original_trace_sha256='b'*64,original_plan_sha256='a'*64,original_trace_state=trace['state'],
        measurement_finished_ns=max(row['finished_ns'] for row in trace['actions'] if row['sample']=='measured'),
        started_ns=start,cutoff_ns=cutoff,finished_ns=cutoff+5,dispatch_bound_seconds=240,overrun_ns=5,
        pending_at_start=0,unresolved_at_cutoff=0,populations=populations,actions=rows)


def dependent_trace():
    trace = sequential([action(1),action(2)])
    row = trace['actions'][1]
    row.update(depends_on=0,started_ns=80,deadline_ns=180,finished_ns=140)
    row['checkpoint']['height'] = 9
    row['commands'][0]['offsets_ns'].update(submit_request_started=90,submit_request_complete=95)
    row['offsets_ns'].update(admission_reported=95,final_verified=120,
        checkpoint_inclusion_verified=130,target_notes_spendable=140,
        dependent_input_consumption_verified=110)
    return trace


def within_bound_drain():
    trace = sequential([action(outcome='TIMED_OUT')])
    trace['actions'][0]['offsets_ns'].update(checkpoint_inclusion_verified=None,target_notes_spendable=None)
    drain = serial_drain(trace)
    trace['state'] = drain['original_trace_state'] = 'INCOMPLETE'
    resolved = drain['started_ns']+20
    drain['actions'][0].update(disposition='COMPLETE_DURING_DRAIN',resolved_at_ns=resolved)
    drain['pending_at_start'] = 1
    drain['populations'][1].update(pending_at_start=1,disposition='DRAINED_WITHIN_BOUND',
        first_observed_drained_ns=resolved)
    return trace,drain


class PopulationTests(unittest.TestCase):
    def test_dependent_consumption_rejects_pre_dispatch_and_pre_witness_clocks(self):
        trace = dependent_trace()
        trace['actions'][1]['offsets_ns']['dependent_input_consumption_verified'] = 89
        with self.assertRaisesRegex(nsr.Refused,'DEPENDENT_CONSUMPTION_BEFORE_DISPATCH'):
            nsr.action_population(trace,2)
        trace = dependent_trace()
        trace['actions'][1]['commands'][0]['offsets_ns']['submit_request_started'] = 50
        trace['actions'][1]['offsets_ns']['dependent_input_consumption_verified'] = 60
        with self.assertRaisesRegex(nsr.Refused,'DEPENDENT_CONSUMPTION_BEFORE_WITNESS'):
            nsr.action_population(trace,2)

    def test_dependent_checkpoint_must_strictly_follow_parent_and_cutoff_stays_censored(self):
        for height in (7,8):
            trace = dependent_trace(); trace['actions'][1]['checkpoint']['height'] = height
            with self.assertRaisesRegex(nsr.Refused,'DEPENDENT_CHECKPOINT_NOT_LATER'):
                nsr.action_population(trace,2)
        trace = dependent_trace()
        trace['actions'][1]['offsets_ns']['dependent_input_consumption_verified'] = 181
        result = nsr.action_population(trace,2)
        self.assertEqual(result['completed_unique'],1)
        self.assertEqual(result['terminal_populations']['LATE'],1)
        self.assertEqual(result['actions'][1]['original_outcome'],'PASS')
        self.assertTrue(result['actions'][1]['right_censored'])

    def test_dependent_missing_parent_or_child_checkpoint_never_passes(self):
        for index in (0,1):
            trace = dependent_trace(); trace['actions'][index]['checkpoint'] = None
            result = nsr.action_population(trace,2)
            self.assertFalse(result['actions'][1]['timely_complete'])
            self.assertEqual(result['actions'][1]['original_outcome'],'PASS')

    def test_lateness_uses_first_actual_http_attempt_all_outcomes_and_explicit_missing_population(self):
        rows = [action(1,outcome='TIMED_OUT'),action(2,outcome='NOT_STARTED')]
        rows[0]['http']['1'] = dict(attempt=1,started_ns=31,finished_ns=35,admitted=True,
            code=None,invalid_evidence=False)
        rows[1].update(http={},marks={},tx_id_hex=None,offered_ns=None)
        result = nsr.public_population(nsr.action_population(concurrent(rows),2))
        for name,ns in [('schedule_to_offer',2),('schedule_to_first_http_dispatch',10)]:
            value = result['lateness'][name]
            self.assertEqual((value['denominator'],value['samples'],value['missing']),(2,1,1))
            self.assertEqual((value['min_ns'],value['max_ns'],value['median_ns']),(ns,ns,ns))
        self.assertEqual(result['terminal_populations']['TIMED_OUT'],1)
        self.assertEqual(result['http_attempts'],2)

    def test_serial_lateness_is_not_applicable_and_missing_dispatch_is_not_zero(self):
        result = nsr.public_population(nsr.action_population(sequential([action()]),1))
        for value in result['lateness'].values():
            self.assertEqual((value['samples'],value['missing'],value['not_applicable']),(0,0,1))
            self.assertIsNone(value['median_ns'])
            self.assertEqual(value['missing_reason'],'SERIAL_NO_INDEPENDENT_SCHEDULE')
        row = action(outcome='NOT_STARTED'); row.update(http={},marks={},tx_id_hex=None,offered_ns=None)
        result = nsr.public_population(nsr.action_population(concurrent([row]),1))
        for value in result['lateness'].values():
            self.assertEqual((value['samples'],value['missing'],value['not_applicable']),(0,1,0))
            self.assertIsNone(value['min_ns']); self.assertIsNone(value['max_ns'])

    def test_observed_zero_lateness_is_a_sample_and_public_counts_reconcile(self):
        row = action(); row['offered_ns'] = 10; row['http']['0']['started_ns'] = 10
        result = nsr.action_population(concurrent([row]),1)
        public = nsr.public_population(result)
        for value in public['lateness'].values():
            self.assertEqual((value['samples'],value['missing'],value['median_ns']),(1,0,0))
        result['lateness']['schedule_to_offer']['missing'] = 1
        with self.assertRaisesRegex(nsr.Refused,'PUBLIC_LATENESS_POPULATION'):
            nsr.public_population(result)

    def test_first_authenticated_receipt_and_recipient_final_receipt_are_distinct(self):
        row = action(); row['marks']['pc_strictly_verified'] = 35
        result = nsr.public_population(nsr.action_population(concurrent([row]),1))
        self.assertEqual(result['latency']['dispatch_to_first_authenticated_receipt']['median_ns'],15)
        self.assertEqual(result['latency']['first_authenticated_receipt_to_checkpoint']['median_ns'],25)
        self.assertEqual(result['latency']['recipient_final_to_checkpoint']['median_ns'],10)
        self.assertEqual(result['latency']['receipt_to_checkpoint'],result['latency']['recipient_final_to_checkpoint'])
        row['marks']['pc_strictly_verified'] = None
        value = nsr.public_population(nsr.action_population(concurrent([row]),1))['latency']['first_authenticated_receipt_to_checkpoint']
        self.assertEqual((value['denominator'],value['samples'],value['censored'],value['clock_missing']),(1,0,1,1))
        self.assertIsNone(value['median_ns'])

    def test_negative_receipt_observation_order_stays_unknown_and_never_zero(self):
        row = action(); row['marks'].update(pc_strictly_verified=35,final_verified=70,target_notes_spendable=75)
        result = nsr.action_population(concurrent([row]),1)
        self.assertEqual(result['completed_unique'],1)
        for name in ('receipt_to_checkpoint','recipient_final_to_checkpoint'):
            self.assertEqual(result['actions'][0]['latencies'][name]['reason'],'OBSERVATION_ORDER')
            value = nsr.public_population(result)['latency'][name]
            self.assertEqual((value['denominator'],value['samples'],value['censored'],value['observation_order']),(1,0,1,1))
            self.assertIsNone(value['median_ns'])
        self.assertEqual(result['latency']['first_authenticated_receipt_to_checkpoint']['median_ns'],25)

    def test_all_receipt_latency_metrics_are_not_applicable_to_native_bft_aliases(self):
        for mode in ('bft-control','bft'):
            trace = concurrent([action()]); trace['mode'] = mode
            result = nsr.public_population(nsr.action_population(trace,1))
            for name in nsr.RECEIPT_LATENCIES:
                value = result['latency'][name]
                self.assertEqual((value['denominator'],value['samples'],value['censored']),(0,0,0))
                self.assertEqual(value['missing_reason'],'BFT_CONTROL_NO_CEC_RECEIPT')
                self.assertIsNone(value['median_ns'])

    def test_within_bound_drain_requires_zero_unresolved_and_nonnull_timely_last_resolution(self):
        trace,drain = within_bound_drain()
        result = nsr.public_population(nsr.action_population(trace,1,drain,'b'*64))
        self.assertEqual(result['drain']['population_status'],'DRAINED_WITHIN_BOUND')
        self.assertEqual(result['drain']['unresolved_at_cutoff'],0)
        self.assertEqual(result['completed_unique'],0)
        self.assertEqual(result['terminal_populations']['TIMED_OUT'],1)
        for change in ('missing_observed','before_resolution','after_cutoff','unresolved','unknown_cutoff'):
            trace,drain = within_bound_drain(); population = drain['populations'][1]
            if change == 'missing_observed': population['first_observed_drained_ns'] = None
            elif change == 'before_resolution': population['first_observed_drained_ns'] = drain['started_ns']
            elif change == 'after_cutoff': population['first_observed_drained_ns'] = drain['cutoff_ns']+1
            elif change == 'unresolved':
                drain['actions'][0]['disposition'] = 'PENDING'
                drain['unresolved_at_cutoff'] = population['unresolved_at_cutoff'] = 1
            else:
                drain.update(state='RUNNING',finished_ns=None,overrun_ns=None,unresolved_at_cutoff=None)
                for value in drain['populations']: value['unresolved_at_cutoff'] = None
            with self.subTest(change=change), self.assertRaises(nsr.Refused):
                nsr.action_population(trace,1,drain,'b'*64)

    def test_public_within_bound_drain_rejects_invented_quiet_result(self):
        trace,drain = within_bound_drain()
        result = nsr.action_population(trace,1,drain,'b'*64)
        result['drain']['remaining_population'] = 1
        with self.assertRaisesRegex(nsr.Refused,'PUBLIC_DRAINED_WITHIN_BOUND_CENSUS'):
            nsr.public_population(result)

    def test_public_lateness_and_latency_cannot_invent_different_denominators_or_scheduling(self):
        result = nsr.action_population(concurrent([action()]),1)
        result['latency']['final_verified'].update(denominator=2,censored=1)
        with self.assertRaisesRegex(nsr.Refused,'PUBLIC_LATENCY_POPULATION'):
            nsr.public_population(result)
        result = nsr.action_population(concurrent([action()]),1)
        serial = nsr.action_population(sequential([action()]),1)
        result['lateness'] = serial['lateness']
        with self.assertRaisesRegex(nsr.Refused,'PUBLIC_LATENESS_SCHEDULING'):
            nsr.public_population(result)

    def test_one_unique_payment_with_three_http_attempts(self):
        row = action()
        row['http']['0'].update(admitted=False,code='BUSY')
        row['http']['1'] = dict(attempt=1,started_ns=26,finished_ns=30,admitted=False,code='BUSY',invalid_evidence=False)
        row['http']['2'] = dict(attempt=2,started_ns=31,finished_ns=35,admitted=True,code=None,invalid_evidence=False)
        row['marks']['admission_reported'] = 35
        value = nsr.action_population(concurrent([row]),1)
        self.assertEqual((value['completed_unique'],value['http_attempts'],value['exact_retry_attempts']),(1,3,2))
        self.assertEqual(value['known_distinct_ids'],1)

    def test_duplicate_ids_across_actions_refused(self):
        rows = [action(1),action(2)]; rows[1]['tx_id_hex'] = rows[0]['tx_id_hex']
        with self.assertRaisesRegex(nsr.Refused,'UNIQUE_LOGICAL_PAYMENTS'):
            nsr.action_population(concurrent(rows),2)

    def test_smaller_individual_or_global_cutoff_wins(self):
        trace = concurrent([action()]); trace['global_drain_deadline_ns'] = 65
        value = nsr.action_population(trace,1)
        self.assertEqual(value['completed_unique'],0); self.assertEqual(value['late_completed_unique'],1)
        self.assertEqual(value['terminal_populations']['LATE'],1)
        trace['global_drain_deadline_ns'] = 100; trace['actions'][0]['deadline_ns'] = 65
        value = nsr.action_population(trace,1)
        self.assertEqual(value['actions'][0]['clocks']['effective_cutoff_ns'],65)
        self.assertEqual(value['completed_unique'],0)

    def test_exact_cutoff_is_allowed_one_over_is_censored(self):
        row = action(); row['marks']['target_notes_spendable'] = 100
        self.assertEqual(nsr.action_population(concurrent([row]),1)['completed_unique'],1)
        row['marks']['target_notes_spendable'] = 101
        self.assertEqual(nsr.action_population(concurrent([row]),1)['completed_unique'],0)

    def test_timeout_and_rejection_never_upgrade_from_later_marks_or_replay(self):
        for outcome,terminal in [('TIMED_OUT','TIMED_OUT'),('LOCAL_REJECTED','REJECTED')]:
            trace = concurrent([action(outcome=outcome)])
            trace['replay'] = {'actions':[{'outcome':'PASS'}]}
            result = nsr.action_population(trace,1)
            self.assertEqual(result['completed_unique'],0)
            self.assertEqual(result['terminal_populations'][terminal],1)
        row = action(outcome='TIMED_OUT'); row['marks']['target_notes_spendable'] = 120
        result = nsr.action_population(concurrent([row]),1)
        self.assertEqual(result['late_completed_unique'],1)
        self.assertEqual(result['terminal_populations']['TIMED_OUT'],1)

    def test_missing_final_clock_is_null_tail_with_reason(self):
        row = action(); row['marks'].pop('final_verified')
        value = nsr.action_population(concurrent([row]),1)
        self.assertEqual(value['completed_unique'],0)
        self.assertIsNone(value['actions'][0]['marks']['final_verified'])
        self.assertEqual(value['latency']['final_verified']['samples'],0)
        self.assertIsNone(value['latency']['final_verified']['p99_ns'])
        self.assertEqual(value['latency']['final_verified']['censored'],1)
        self.assertEqual(value['late_completion_unknown'],1)
        self.assertIsNone(value['actions'][0]['late_complete'])

    def test_boolean_clock_does_not_become_zero(self):
        row = action(); row['marks']['target_notes_spendable'] = False
        with self.assertRaisesRegex(nsr.Refused,'CLOCK_BOUND'):
            nsr.action_population(concurrent([row]),1)

    def test_claimed_checkpoint_mark_without_height_evidence_is_incomplete(self):
        row = action(); row['checkpoint'] = None
        result = nsr.action_population(concurrent([row]),1)
        self.assertEqual(result['completed_unique'],0)
        self.assertEqual(result['actions'][0]['completion_missing_reason'],'CHECKPOINT_EVIDENCE_MISSING')
        self.assertIsNone(result['actions'][0]['checkpoint_height'])

    def test_missing_dispatch_and_admission_remain_unknown(self):
        row = action(outcome='INTERRUPTED_UNKNOWN')
        row.pop('http'); row['marks'] = {}; row['tx_id_hex'] = None
        result = nsr.action_population(concurrent([row]),1)
        self.assertEqual(result['dispatched_unknown'],1)
        self.assertEqual(result['admitted_unknown'],1)
        self.assertIsNone(result['actions'][0]['clocks']['dispatch_ns'])

    def test_all_terminal_partitions_reconcile(self):
        rows = [action(i+1,outcome=name) for i,name in enumerate(
            ('PASS','TIMED_OUT','LOCAL_REJECTED','NOT_STARTED','ACTION_FAILED','INVALID_EVIDENCE','INTERRUPTED_UNKNOWN','RUNNING'))]
        rows[3].update(http={},tx_id_hex=None,marks={},offered_ns=None)
        rows[7]['marks'] = {}
        result = nsr.action_population(concurrent(rows),len(rows))
        self.assertEqual(sum(result['terminal_populations'].values()),len(rows))
        self.assertEqual(result['terminal_populations']['NOT_DISPATCHED'],1)
        self.assertEqual(result['terminal_populations']['BACKLOG'],1)
        self.assertEqual(result['completed_unique'],1)

    def test_standalone_uses_actual_command_dispatch_and_preserves_retries(self):
        trace = sequential([action()]); row = trace['actions'][0]
        row['commands'].append(dict(command='retry',offsets_ns={'submit_request_started':30,'submit_request_complete':35}))
        result = nsr.action_population(trace,1)
        self.assertEqual(result['completed_unique'],1)
        self.assertEqual(result['http_attempts'],2)
        self.assertEqual(result['exact_retry_attempts'],1)
        self.assertIsNone(result['drain_inclusive_completed_per_second'])
        self.assertEqual(result['scheduling'],'SERIAL_CLOSED_LOOP')
        self.assertIsNone(result['actions'][0]['clocks']['offered_ns'])
        self.assertEqual(result['offered_unknown'],1)

    def test_standalone_wallet_journal_is_not_dispatch(self):
        trace = sequential([action(outcome='LOCAL_REJECTED')]); row = trace['actions'][0]
        row['commands'][0]['offsets_ns'] = {'wallet_journal_sync_complete':20}
        row['offsets_ns'] = {'pending_journal_complete':20}
        result = nsr.action_population(trace,1)
        self.assertEqual(result['dispatched_false'],1)
        self.assertEqual(result['completed_unique'],0)

    def test_standalone_first_observed_retry_remains_retry(self):
        trace = sequential([action()]); row = trace['actions'][0]
        row['commands'][0]['offsets_ns'] = {'wallet_journal_sync_complete':15}
        row['commands'].append(dict(command='retry',offsets_ns={'submit_request_started':20,'submit_request_complete':25}))
        result = nsr.action_population(trace,1)
        self.assertEqual(result['http_attempts'],1)
        self.assertEqual(result['exact_retry_attempts'],1)
        self.assertEqual(result['known_distinct_ids'],1)

    def test_dependent_missing_consumption_never_passes(self):
        trace = sequential([action(1),action(2)])
        row = trace['actions'][1]; row['depends_on'] = 0; row['checkpoint']['height'] = 9
        row['started_ns'] = 80; row['deadline_ns'] = 180
        row['commands'][0]['offsets_ns'].update(submit_request_started=90,submit_request_complete=95)
        row['offsets_ns'].update(final_verified=120,checkpoint_inclusion_verified=130,target_notes_spendable=140,
            admission_reported=95)
        result = nsr.action_population(trace,2)
        self.assertEqual(result['completed_unique'],1)
        row['offsets_ns']['dependent_input_consumption_verified'] = 110
        result = nsr.action_population(trace,2)
        self.assertEqual(result['completed_unique'],2)
        row['offsets_ns']['dependent_input_consumption_verified'] = False
        with self.assertRaisesRegex(nsr.Refused,'CLOCK_BOUND'):
            nsr.action_population(trace,2)

    def test_dependent_parent_failure_remains_failure(self):
        trace = sequential([action(1,outcome='TIMED_OUT'),action(2)])
        row = trace['actions'][1]; row['depends_on'] = 0
        row['checkpoint']['height'] = 9
        row.update(started_ns=80,deadline_ns=180,finished_ns=140)
        row['commands'][0]['offsets_ns'].update(submit_request_started=90,submit_request_complete=95)
        row['offsets_ns'].update(dependent_input_consumption_verified=110, final_verified=120,
            checkpoint_inclusion_verified=130,target_notes_spendable=140)
        result = nsr.action_population(trace,2)
        self.assertEqual(result['completed_unique'],0)

    def test_standalone_warmup_is_excluded_but_retained_privately(self):
        trace = sequential([action(1),action(2)])
        trace['actions'][0]['sample'] = 'warmup'
        result = nsr.action_population(trace,1)
        self.assertEqual(result['excluded_warmup_count'],1)
        self.assertEqual(len(result['excluded_warmup']),1)
        self.assertEqual(result['known_distinct_ids'],1)

    def test_public_projection_drops_all_action_identity_and_arbitrary_nested_data(self):
        result = nsr.action_population(concurrent([action()]),1)
        result['secret'] = '/private/recipient/wallet'; result['actions'][0]['alias'] = 'sender-private'
        public = json.dumps(nsr.public_population(result),sort_keys=True)
        self.assertNotIn('tx_id',public); self.assertNotIn('sender-private',public); self.assertNotIn('/private/',public)
        self.assertEqual(json.loads(public)['completed_unique'],1)

    def test_public_projection_refuses_strings_in_numeric_allowlist_fields(self):
        result = nsr.action_population(concurrent([action()]),1)
        result['terminal_populations']['COMPLETED'] = 'private wallet path'
        with self.assertRaisesRegex(nsr.Refused,'PUBLIC_TERMINAL_COUNT'):
            nsr.public_population(result)
        result = nsr.action_population(concurrent([action()]),1)
        result['latency']['final_verified']['p99_ns'] = 'private recipient alias'
        with self.assertRaisesRegex(nsr.Refused,'PUBLIC_LATENCY'):
            nsr.public_population(result)

    def test_offered_window_and_drain_completion_counts_are_separate(self):
        rows = [action(1),action(2)]
        rows[0]['marks'].update(final_verified=30,checkpoint_inclusion_verified=35,target_notes_spendable=40)
        result = nsr.action_population(concurrent(rows),2)
        self.assertEqual((result['completed_within_offered_window'],result['completed_during_drain']),(1,1))

    def test_bft_finality_is_not_cec_receipt_latency(self):
        for mode in ('bft-control','bft'):
            trace = concurrent([action()]); trace['mode'] = mode
            trace['actions'][0]['marks']['final_verified'] = 60
            result = nsr.action_population(trace,1)
            receipt = result['latency']['receipt_to_checkpoint']
            self.assertEqual(receipt['applicability'],'NOT_APPLICABLE')
            self.assertEqual((receipt['samples'],receipt['censored']),(0,0))
            self.assertEqual(receipt['missing_reason'],'BFT_CONTROL_NO_CEC_RECEIPT')
            self.assertTrue(all(receipt[field] is None for field in ('median_ns','p95_ns','p99_ns')))
            native = result['latency']['native_finality_to_witness']
            self.assertEqual((native['samples'],native['median_ns']),(1,10))
            public = nsr.public_population(result)
            self.assertEqual(public['latency']['receipt_to_checkpoint']['missing_reason'],'BFT_CONTROL_NO_CEC_RECEIPT')
            self.assertIsNone(public['latency']['receipt_to_checkpoint']['median_ns'])
            self.assertEqual(public['latency']['checkpoint_inclusion_verified']['median_ns'],40)

    def test_cec_receipt_and_native_witness_clocks_remain_distinct(self):
        result = nsr.action_population(concurrent([action()]),1)
        self.assertEqual(result['latency']['receipt_to_checkpoint']['median_ns'],10)
        self.assertEqual(result['latency']['native_finality_to_witness']['median_ns'],10)
        self.assertIsNone(result['latency']['receipt_to_checkpoint']['missing_reason'])

    def test_no_dependency_is_not_a_zero_latency_sample(self):
        result = nsr.public_population(nsr.action_population(concurrent([action()]),1))
        self.assertEqual(result['dependent_actions'],0)
        for name in nsr.DEPENDENT_LATENCIES:
            self.assertEqual(result['latency'][name]['samples'],0)
            self.assertEqual(result['latency'][name]['censored'],0)
            self.assertIsNone(result['latency'][name]['median_ns'])
            self.assertEqual(result['latency'][name]['missing_reason'],'NO_DEPENDENT_ACTIONS')

    def test_dependent_latency_denominator_and_authentic_consumption_clock(self):
        trace = sequential([action(1),action(2)])
        row = trace['actions'][1]; row.update(depends_on=0,started_ns=80,deadline_ns=180)
        row['checkpoint']['height'] = 9
        row['commands'][0]['offsets_ns'].update(submit_request_started=90,submit_request_complete=95)
        row['offsets_ns'].update(admission_reported=95,final_verified=120,
            checkpoint_inclusion_verified=130,target_notes_spendable=140,dependent_input_consumption_verified=110)
        result = nsr.action_population(trace,2)
        self.assertEqual(result['dependent_actions'],1)
        self.assertEqual(result['actions'][1]['dependency_clocks']['prior_witness_ready_ns'],70)
        self.assertEqual(result['latency'][nsr.DEPENDENT_LATENCIES[0]]['median_ns'],20)
        self.assertEqual(result['latency'][nsr.DEPENDENT_LATENCIES[1]]['median_ns'],40)
        row['offsets_ns']['dependent_input_consumption_verified'] = None
        result = nsr.action_population(trace,2)
        self.assertIsNone(result['latency'][nsr.DEPENDENT_LATENCIES[1]]['median_ns'])
        self.assertEqual(result['latency'][nsr.DEPENDENT_LATENCIES[1]]['censored'],1)

    def test_serial_drain_exact_bound_counts_and_public_projection(self):
        trace = sequential([action(1),action(2)]); drain = serial_drain(trace)
        result = nsr.action_population(trace,2,drain,'b'*64)
        public = nsr.public_population(result)
        self.assertEqual(public['drain']['population_status'],'DRAINED_AT_START')
        self.assertEqual(public['drain']['pending_at_start'],0)
        self.assertEqual(public['drain']['remaining_population'],0)
        self.assertEqual(public['drain']['observation_interval_ns'],240*10**9)
        self.assertEqual(public['drain']['actual_elapsed_ns'],240*10**9+5)
        self.assertIsNone(public['arrival_start_ns']); self.assertIsNone(public['global_drain_deadline_ns'])
        encoded = json.dumps(public)
        self.assertNotIn('tx_id_hex',encoded); self.assertNotIn('original_plan_sha256',encoded)
        self.assertNotIn('run_manifest_sha256',encoded)

    def test_missing_serial_drain_stays_null_with_declared_bound_and_reason(self):
        trace = sequential([action()]); serial_drain(trace)
        result = nsr.public_population(nsr.action_population(trace,1))
        self.assertFalse(result['drain']['available'])
        self.assertEqual(result['drain']['declared_seconds'],240)
        self.assertIsNone(result['drain']['unresolved_at_cutoff'])
        self.assertEqual(result['drain']['missing_reason'],'DRAIN_NOT_RECORDED')

    def test_serial_drain_rejects_wrong_hash_schema_clock_and_counts(self):
        for field,value,code in [('original_plan_sha256','e'*64,'DRAIN_PLAN_BINDING'),
                ('original_trace_sha256','e'*64,'DRAIN_ORIGINAL_TRACE_BINDING'),
                ('schema','cec-wallet-end-to-end-drain-v1','DRAIN_SCHEMA'),
                ('cutoff_ns',100,'DRAIN_CLOCK'),('pending_at_start',1,'DRAIN_TOTAL_RECONCILIATION')]:
            trace = sequential([action()]); drain = serial_drain(trace); drain[field] = value
            with self.assertRaisesRegex(nsr.Refused,code):
                nsr.action_population(trace,1,drain,'b'*64)
        trace = sequential([action()]); drain = serial_drain(trace)
        with self.assertRaisesRegex(nsr.Refused,'DRAIN_ORIGINAL_TRACE_BINDING'):
            nsr.action_population(trace,1,drain)

    def test_serial_drain_never_upgrades_original_timeout(self):
        trace = sequential([action(outcome='TIMED_OUT')]); drain = serial_drain(trace)
        result = nsr.action_population(trace,1,drain,'b'*64)
        self.assertEqual(result['completed_unique'],0)
        self.assertEqual(result['terminal_populations']['TIMED_OUT'],1)
        self.assertEqual(result['drain']['unresolved_at_cutoff'],0)

    def test_incomplete_drain_census_is_unknown_not_zero(self):
        trace = sequential([action()]); drain = serial_drain(trace)
        drain.update(state='RUNNING',finished_ns=None,overrun_ns=None,unresolved_at_cutoff=None)
        for population in drain['populations']:
            population['unresolved_at_cutoff'] = None
        result = nsr.public_population(nsr.action_population(trace,1,drain,'b'*64))
        self.assertIsNone(result['drain']['remaining_population'])
        self.assertIsNone(result['drain']['actual_elapsed_ns'])
        self.assertEqual(result['drain']['missing_reason'],'DRAIN_CAPTURE_INCOMPLETE')

    def test_malformed_scope_refused_before_accounting(self):
        for expected in (True,0,4097):
            with self.assertRaises(nsr.Refused):
                nsr.action_population(concurrent([action()]),expected)
        trace = concurrent([action()]); trace['clock'] = 'wall-clock'
        with self.assertRaisesRegex(nsr.Refused,'TRACE_CLOCK'):
            nsr.action_population(trace,1)


def endpoints():
    rows = [dict(operator_index=index, generation=dict(boot_id='12345678-1234-1234-1234-123456789abc',
        pid=100+index,start_ticks=17),health={'height':8},metrics={'verification':{'proof_checks':1}},
        processes=[dict(kind='node',counters={'pid':100+index,'start_ticks':17}),
            dict(kind='engine',counters={'pid':200+index,'start_ticks':17})]) for index in range(9)]
    before = dict(nodes=rows,started_ns=10,finished_ns=20); after = copy.deepcopy(before)
    after.update(started_ns=30,finished_ns=40)
    for row in after['nodes']:
        row['metrics']['verification']['proof_checks'] = 3
    return before,after


class CounterTests(unittest.TestCase):
    def test_actual_owner_and_aliases_are_counted_once(self):
        before,after = endpoints()
        result = nsr.endpoint_counter_deltas(before,after,('verification.proof_checks',
            'verification_service.proof_checks','admission_verification.proof_checks'),8)
        self.assertTrue(result['complete']); self.assertFalse(result['aliases_summed'])
        self.assertEqual(len(result['aggregate']),1)
        self.assertEqual(result['aggregate']['verification.proof_checks']['delta'],18)

    def test_every_generation_component_prevents_cross_reset_subtraction(self):
        for field,value in [('boot_id','abcdefab-1234-1234-1234-123456789abc'),('pid',999),('start_ticks',18)]:
            before,after = endpoints(); after['nodes'][0]['generation'][field] = value
            result = nsr.endpoint_counter_deltas(before,after,('verification.proof_checks',),8)
            self.assertFalse(result['complete'])
            total = result['aggregate']['verification.proof_checks']
            self.assertIsNone(total['delta']); self.assertEqual(total['available_nodes'],8)
            self.assertEqual(result['nodes'][0]['counters']['verification.proof_checks']['missing_reason'],'GENERATION_CHANGED')

    def test_missing_final_height_cannot_cover_last_counted_checkpoint(self):
        before,after = endpoints(); after['nodes'][8]['health']['height'] = 7
        result = nsr.endpoint_counter_deltas(before,after,('verification.proof_checks',),8)
        self.assertFalse(result['complete'])
        self.assertEqual(result['nodes'][8]['endpoint_missing_reason'],'FINAL_HEIGHT_NOT_COVERED')

    def test_missing_or_reset_counter_is_null_not_zero(self):
        for replacement in ({}, {'proof_checks':0}):
            before,after = endpoints(); after['nodes'][0]['metrics']['verification'] = replacement
            result = nsr.endpoint_counter_deltas(before,after,('verification.proof_checks',),8)
            self.assertIsNone(result['aggregate']['verification.proof_checks']['delta'])
            self.assertIsNone(result['nodes'][0]['counters']['verification.proof_checks']['delta'])

    def test_endpoint_clocks_and_owned_engine_generation_are_required(self):
        before,after = endpoints(); after['started_ns'] = 19
        result = nsr.endpoint_counter_deltas(before,after,('verification.proof_checks',),8)
        self.assertFalse(result['complete'])
        self.assertEqual(result['nodes'][0]['endpoint_missing_reason'],'ENDPOINT_CLOCK_ORDER')
        before,after = endpoints(); after['nodes'][0]['processes'][1]['counters']['start_ticks'] = 18
        result = nsr.endpoint_counter_deltas(before,after,('verification.proof_checks',),8)
        self.assertFalse(result['complete'])
        self.assertEqual(result['nodes'][0]['endpoint_missing_reason'],'PROCESS_GENERATION_CHANGED')

    def test_storage_uses_actual_nested_decimal_values_and_original_db_epoch(self):
        before,after = endpoints()
        for row in before['nodes']:
            row['metrics']['storage'] = dict(statistics_available=True,db_open_epoch_hex='a'*32,
                counters={'flush_file_write_bytes':{'value':'10','unavailable_reason':None}})
        for row in after['nodes']:
            row['metrics']['storage'] = dict(statistics_available=True,db_open_epoch_hex='a'*32,
                counters={'flush_file_write_bytes':{'value':'13','unavailable_reason':None}})
        selector = 'storage.counters.flush_file_write_bytes'
        result = nsr.endpoint_counter_deltas(before,after,(selector,),8)
        self.assertEqual(result['aggregate'][selector]['delta'],27)
        after['nodes'][0]['metrics']['storage']['db_open_epoch_hex'] = 'b'*32
        result = nsr.endpoint_counter_deltas(before,after,(selector,),8)
        self.assertIsNone(result['aggregate'][selector]['delta'])
        self.assertEqual(result['nodes'][0]['counters'][selector]['missing_reason'],'STORAGE_EPOCH_CHANGED')
        before['nodes'][0]['metrics']['storage']['db_open_epoch_hex'] = 'b'*64
        after['nodes'][0]['metrics']['storage']['db_open_epoch_hex'] = 'b'*64
        result = nsr.endpoint_counter_deltas(before,after,(selector,),8)
        self.assertIsNone(result['aggregate'][selector]['delta'])
        self.assertEqual(result['nodes'][0]['counters'][selector]['missing_reason'],'STORAGE_EPOCH_CHANGED')

    def test_unknown_fields_and_gauges_are_not_cumulative_counters(self):
        before,after = endpoints()
        for selector in ('verification.active','verification.cache_bytes','private.wallet_alias','abci.calls.commit.max_ns'):
            with self.assertRaisesRegex(nsr.Refused,'COUNTER_SELECTOR'):
                nsr.endpoint_counter_deltas(before,after,(selector,),8)

    def test_incomplete_roster_and_duplicate_operator_refused(self):
        before,after = endpoints(); after['nodes'].pop()
        with self.assertRaisesRegex(nsr.Refused,'ENDPOINT_ROSTER'):
            nsr.endpoint_counter_deltas(before,after,('verification.proof_checks',),8)
        before,after = endpoints(); after['nodes'][8]['operator_index'] = 0
        with self.assertRaisesRegex(nsr.Refused,'ENDPOINT_OPERATOR'):
            nsr.endpoint_counter_deltas(before,after,('verification.proof_checks',),8)


def pressure_fixture(outcomes=('PASS', 'TIMED_OUT'), mode='cec'):
    second = 10**9
    rows = [action(index+1, outcome) for index, outcome in enumerate(outcomes)]
    trace = concurrent(rows)
    trace.update(mode=mode, arrival_start_ns=10, arrival_window_end_ns=10+120*second,
        global_drain_deadline_ns=10+360*second)
    for row in rows:
        row['deadline_ns'] = trace['global_drain_deadline_ns']
    population = nsr.action_population(trace,len(rows))
    origin = 1000*second
    bridge = dict(schema='cec-nsr-clock-bridge-v1',driver_origin_ns=10,
        host_lower_ns=origin,host_upper_ns=origin,evidence_sha256='a'*64)
    samples = []
    for offset,queue in ((-1,0),(10,2),(110,3),(130,1),(350,0),(361,0)):
        nodes = []
        for index in range(9):
            backlog = dict(schema='cec-local-payment-backlog-v2',scope='local_retained_cec_payments',
                observation='durable_aggregate',state='complete',unavailable_reason=None,
                pending_total=queue,final_total=0,retained_total=100)
            if mode != 'cec':
                backlog.update(state='not_applicable',unavailable_reason='BFT_CONTROL_NO_CEC_FAST_PATH',
                    pending_total=None,final_total=None,retained_total=None)
            nodes.append(dict(operator_index=index,generation=dict(boot_id='a'*8+'-'+
                'a'*4+'-'+'a'*4+'-'+'a'*4+'-'+'a'*12,pid=100+index,start_ticks=123),errors=[],
                health=dict(backlog=queue if mode == 'cec' else 0,verification_queued=0,payment_backlog=backlog),
                native_mempool=dict(state='AVAILABLE',count=queue)))
        samples.append(dict(complete=True,started_ns=origin+offset*second,
            finished_ns=origin+offset*second+1,nodes=nodes))
    started = origin+362*second
    evidence = dict(schema='cec-nsr-post-cutoff-observations-v1',completed=True,mode=mode,population='PP',
        planned=len(rows),original_trace_sha256='b'*64,run_manifest_sha256='c'*64,plan_sha256='d'*64,
        started_ns=started,deadline_ns=started+240*second,finished_ns=started+second,
        deadline_seconds=240,safety_oracle=dict(status='PASS',evidence_sha256='e'*64),observations=[])
    for detail in population['actions']:
        row = {key:detail[key] for key in ('index','tx_id_hex','original_outcome')}
        row['effective_cutoff_ns'] = detail['clocks']['effective_cutoff_ns']
        for stage in nsr.PRESSURE_STAGES:
            row[stage] = dict(state='PRESENT',observed_ns=started+1,evidence_sha256='f'*64,reason=None)
        row['checkpoint']['height'] = 8
        if mode != 'cec':
            row['receipt'].update(state='NOT_APPLICABLE',reason='BFT_CONTROL_NO_CEC_RECEIPT')
        evidence['observations'].append(row)
    arguments = dict(original_trace_sha256='b'*64,run_manifest_sha256='c'*64,
        plan_sha256='d'*64,clock_bridge=bridge)
    return population,evidence,samples,arguments


class PressureTests(unittest.TestCase):
    def test_later_completion_preserves_original_timeout_and_timely_counts(self):
        population,evidence,samples,arguments = pressure_fixture()
        before = copy.deepcopy(population)
        value = nsr.pressure_accounting(population,evidence,samples,**arguments)
        self.assertEqual(population,before)
        self.assertEqual(value['original_completed_unique'],1)
        self.assertEqual(value['original_terminal_populations']['TIMED_OUT'],1)
        self.assertEqual(value['current']['remaining']['complete'],2)
        self.assertTrue(value['actions'][1]['original_timely_complete'] is False)
        public = nsr.public_pressure_accounting(value)
        self.assertEqual(public['original_completed_unique'],1)
        self.assertEqual(public['census']['exact_retry_attempts'],0)
        self.assertEqual(public['backlog']['nodes'][0]['growth']['pending'],3)
        self.assertTrue(public['backlog']['nodes'][0]['drained_within_bound'])

    def test_explicit_failed_bounded_queries_retain_unknown_never_zero(self):
        population,evidence,samples,arguments = pressure_fixture(('TIMED_OUT',))
        for stage in nsr.PRESSURE_STAGES:
            evidence['observations'][0][stage].update(state='UNKNOWN',reason='QUERY_UNAVAILABLE')
        public = nsr.public_pressure_accounting(nsr.pressure_accounting(population,evidence,samples,**arguments))
        self.assertEqual(public['current']['remaining'],dict(complete=0,remaining=0,unknown=1,not_dispatched=0))
        for stage in nsr.PRESSURE_STAGES:
            self.assertEqual(public['current'][stage]['unknown'],1)
        self.assertEqual(public['original_completed_unique'],0)

    def test_rejected_payment_remains_rejected_even_after_later_checkpoint(self):
        population,evidence,samples,arguments = pressure_fixture(('LOCAL_REJECTED',))
        row = population['actions'][0]
        row['admitted'] = False
        population.update(admitted=0,admitted_false=1)
        value = nsr.pressure_accounting(population,evidence,samples,**arguments)
        self.assertEqual(value['original_terminal_populations']['REJECTED'],1)
        self.assertEqual(value['original_completed_unique'],0)
        self.assertEqual(value['census']['rejected'],1)

    def test_bft_receipts_are_not_applicable_and_native_queue_is_genuine(self):
        population,evidence,samples,arguments = pressure_fixture(mode='bft-control')
        public = nsr.public_pressure_accounting(nsr.pressure_accounting(population,evidence,samples,**arguments))
        self.assertEqual(public['current']['receipt']['not_applicable'],2)
        self.assertIsNone(public['backlog']['nodes'][0]['growth']['pending'])
        self.assertEqual(public['backlog']['nodes'][0]['growth']['native_mempool'],3)
        for sample in samples:
            for row in sample['nodes']:
                row.pop('native_mempool')
        with self.assertRaisesRegex(nsr.Refused,'NO_OBSERVED_BACKLOG_GROWTH'):
            nsr.pressure_accounting(population,evidence,samples,**arguments)

    def test_missing_identity_and_not_dispatched_are_explicit_separate_populations(self):
        population,evidence,samples,arguments = pressure_fixture(('NOT_STARTED',))
        detail = population['actions'][0]
        detail.update(tx_id_hex=None,dispatched=False,admitted=None,http_attempt_count=0,exact_retry_count=0)
        population.update(known_distinct_ids=0,dispatched=0,dispatched_false=1,
            admitted=0,admitted_unknown=1,http_attempts=0)
        row = evidence['observations'][0]; row['tx_id_hex'] = None
        for stage in nsr.PRESSURE_STAGES:
            row[stage].update(state='UNKNOWN',reason='PAYMENT_ID_UNAVAILABLE')
        value = nsr.pressure_accounting(population,evidence,samples,**arguments)
        self.assertEqual(value['current']['remaining']['not_dispatched'],1)
        self.assertEqual(value['current']['receipt']['unknown'],1)
        self.assertEqual(value['census']['not_dispatched'],1)
        row['checkpoint'].update(state='ABSENT',reason='NOT_DISPATCHED')
        with self.assertRaisesRegex(nsr.Refused,'UNKNOWN_PAYMENT_ID'):
            nsr.pressure_accounting(population,evidence,samples,**arguments)

    def test_exact_retries_are_attempts_and_not_extra_reconciliation_payments(self):
        population,evidence,samples,arguments = pressure_fixture(('TIMED_OUT',))
        population.update(http_attempts=3,exact_retry_attempts=2)
        population['actions'][0].update(http_attempt_count=3,exact_retry_count=2)
        value = nsr.pressure_accounting(population,evidence,samples,**arguments)
        public = nsr.public_pressure_accounting(value)
        self.assertEqual(public['planned'],1)
        self.assertEqual(public['postcutoff_observed_actions'],1)
        self.assertEqual(public['census']['http_attempts'],3)
        self.assertEqual(public['census']['exact_retry_attempts'],2)
        self.assertEqual(public['current']['remaining']['complete'],1)

    def test_missing_or_contradictory_mandatory_evidence_refuses(self):
        changes = (
            ('schema',lambda p,e,s,a:e.update(population='CP')),
            ('missing_oracle',lambda p,e,s,a:e.pop('safety_oracle')),
            ('unknown_oracle',lambda p,e,s,a:e['safety_oracle'].update(status='UNKNOWN')),
            ('incomplete',lambda p,e,s,a:e.update(completed=False)),
            ('wrong_trace',lambda p,e,s,a:e.update(original_trace_sha256='0'*64)),
            ('missing_row',lambda p,e,s,a:e['observations'].pop()),
            ('duplicate_index',lambda p,e,s,a:e['observations'][1].update(index=0)),
            ('wrong_outcome',lambda p,e,s,a:e['observations'][1].update(original_outcome='PASS')),
            ('wrong_cutoff',lambda p,e,s,a:e['observations'][0].update(effective_cutoff_ns=1)),
            ('missing_stage',lambda p,e,s,a:e['observations'][0].pop('receipt')),
            ('missing_digest',lambda p,e,s,a:e['observations'][0]['receipt'].pop('evidence_sha256')),
            ('unknown_no_reason',lambda p,e,s,a:e['observations'][1]['receipt'].update(state='UNKNOWN')),
            ('observed_before_cutoff',lambda p,e,s,a:e['observations'][1]['receipt'].update(observed_ns=1)),
            ('witness_without_cp',lambda p,e,s,a:e['observations'][1]['checkpoint'].update(state='ABSENT')),
            ('success_lost',lambda p,e,s,a:e['observations'][0]['spendability'].update(state='UNKNOWN',reason='QUERY_FAILED')),
            ('wrong_mode',lambda p,e,s,a:e.update(mode='bft-control')),
            ('wrong_window',lambda p,e,s,a:p.update(global_drain_deadline_ns=p['global_drain_deadline_ns']+1)),
            ('wrong_origin',lambda p,e,s,a:a['clock_bridge'].update(driver_origin_ns=99)),
            ('wrong_bridge_width',lambda p,e,s,a:a['clock_bridge'].update(host_upper_ns=a['clock_bridge']['host_lower_ns']+61*10**9)),
            ('missing_phase',lambda p,e,s,a:s.pop(1)),
            ('missing_node',lambda p,e,s,a:s[1]['nodes'].pop()),
            ('generation_change',lambda p,e,s,a:s[1]['nodes'][0]['generation'].update(pid=200)),
            ('missing_queue',lambda p,e,s,a:s[1]['nodes'][0]['health'].pop('backlog')),
            ('bad_local_census',lambda p,e,s,a:s[1]['nodes'][0]['health']['payment_backlog'].update(retained_total=0)),
            ('contradictory_original_census',lambda p,e,s,a:p.update(admitted=0,admitted_false=2)),
            ('float_census',lambda p,e,s,a:p.update(offered=float(p['offered']))),
            ('bool_census',lambda p,e,s,a:e.update(planned=True)),
            ('wrong_unknown_identity',lambda p,e,s,a:e['observations'][1]['receipt'].update(state='UNKNOWN',reason='PAYMENT_ID_UNAVAILABLE')),
            ('too_many_samples',lambda p,e,s,a:s.extend([copy.deepcopy(s[-1])]*nsr.MAX_PRESSURE_SAMPLES)),
        )
        for name,change in changes:
            with self.subTest(name=name):
                population,evidence,samples,arguments = pressure_fixture()
                change(population,evidence,samples,arguments)
                with self.assertRaises(nsr.Refused):
                    nsr.pressure_accounting(population,evidence,samples,**arguments)

    def test_no_growth_and_after_cutoff_quiet_do_not_claim_pressure_or_timed_recovery(self):
        population,evidence,samples,arguments = pressure_fixture()
        samples[4]['nodes'] = copy.deepcopy(samples[3]['nodes'])
        value = nsr.pressure_accounting(population,evidence,samples,**arguments)
        self.assertIsNone(value['backlog']['nodes'][0]['drained_within_bound'])
        self.assertIsNone(value['backlog']['nodes'][0]['first_observed_quiet_ns'])
        self.assertEqual(value['backlog']['nodes'][0]['postdrain']['pending'],0)
        for sample in samples:
            for row in sample['nodes']:
                row['health'].update(backlog=0)
                row['health']['payment_backlog'].update(pending_total=0)
                row['native_mempool']['count'] = 0
        with self.assertRaisesRegex(nsr.Refused,'NO_OBSERVED_BACKLOG_GROWTH'):
            nsr.pressure_accounting(population,evidence,samples,**arguments)

    def test_public_pressure_reconstructs_allowlists_and_rejects_tampered_counts(self):
        population,evidence,samples,arguments = pressure_fixture()
        evidence['observations'][0]['private_wallet_path'] = '/private/example'
        value = nsr.pressure_accounting(population,evidence,samples,**arguments)
        self.assertNotIn('/private/example',json.dumps(nsr.public_pressure_accounting(value)))
        for change in (
                lambda v:v['census'].update(dispatched=3),
                lambda v:v['current']['receipt'].update(present=3),
                lambda v:v['backlog']['nodes'][0]['growth'].update(pending=100),
                lambda v:v['backlog']['nodes'][0].update(first_observed_quiet_ns=2),
                lambda v:v.update(original_completed_unique=2)):
            wrong = copy.deepcopy(value); change(wrong)
            with self.assertRaises(nsr.Refused):
                nsr.public_pressure_accounting(wrong)


class SerialMeasurementProposal(unittest.TestCase):
    def whole(self, trace):
        epoch=10;stop=10+100*10**9
        bridge=dict(clock_name='CLOCK_MONOTONIC',boot_id='12345678-1234-1234-1234-123456789abc',
            time_namespace_inode=1,rust_relative_marker_ns=epoch,monotonic_before_ns=1000,
            monotonic_after_ns=1002,bracket_width_ns=2)
        serial=dict(schema='cec-nsr-serial-measurement-v1',epoch_ns=epoch,completion_cutoff_ns=stop,
            completion_bound_seconds=100,clock_bridge=bridge,measurement_finished_ns=150,
            generation=dict(pid=1,start_ticks=2,boot_id=bridge['boot_id']))
        for row in trace['actions']:
            row['deadline_ns']=min(row['started_ns']+100*10**9,stop)
        trace.update(bounds={'serial_measurement':serial,'action_deadlines_seconds':[100]*len(trace['actions'])},clock_bridge=bridge,
            arrival_start_ns=epoch,arrival_window_end_ns=stop,global_drain_deadline_ns=stop)
        return trace
    def dependent(self):
        trace=sequential([action(1),action(2)])
        row=trace['actions'][1];row.update(depends_on=0,started_ns=80,deadline_ns=180,finished_ns=141)
        row['checkpoint']['height']=9
        row['commands'][0]['offsets_ns'].update(submit_request_started=90,submit_request_complete=95)
        row['offsets_ns'].update(rc_strictly_verified=99,pc_strictly_verified=105,admission_reported=95,
            final_verified=120,checkpoint_inclusion_verified=130,target_notes_spendable=140,
            dependent_input_consumption_verified=110)
        return trace
    def test_serial_proposal_exports_whole_clock_without_open_loop_rate(self):
        result=nsr.action_population(self.whole(self.dependent()),2)
        public=nsr.public_population(result)
        self.assertEqual(public['completed_unique'],2)
        self.assertEqual(public['arrival_start_ns'],10)
        self.assertIsNone(public['drain_inclusive_completed_per_second'])
        self.assertEqual(public['serial_measurement_finished_ns'],150)
        self.assertEqual(public['serial_observed_interval_ns'],140)
        self.assertIsNone(public['completed_within_offered_window'])
        self.assertIsNone(public['completed_during_drain'])
        self.assertEqual(public['lateness']['schedule_to_offer']['not_applicable'],2)
    def test_serial_proposal_cap_retains_late_outcome_and_unstarted_row(self):
        trace=self.whole(self.dependent());stop=trace['global_drain_deadline_ns']
        row=trace['actions'][1];row['deadline_ns']=stop
        row['offsets_ns']['target_notes_spendable']=stop+1
        row['finished_ns']=stop+2
        trace['bounds']['serial_measurement']['measurement_finished_ns']=stop+3
        result=nsr.action_population(trace,2)
        self.assertEqual(result['completed_unique'],1)
        self.assertEqual(result['terminal_populations']['LATE'],1)
        row.update(outcome='NOT_STARTED',started_ns=None,deadline_ns=None,finished_ns=None,
            tx_id_hex=None,commands=[],attempted=False,checkpoint=None)
        row['offsets_ns']={}
        result=nsr.action_population(trace,2)
        self.assertEqual(result['planned'],2)
        self.assertEqual(result['dispatched_false'],1)
        self.assertEqual(result['terminal_populations']['NOT_DISPATCHED'],1)
    def test_serial_proposal_refuses_forged_whole_clock_bridge_and_deadline(self):
        good=self.whole(self.dependent())
        changes=[lambda t:t.update(global_drain_deadline_ns=t['global_drain_deadline_ns']+1),
            lambda t:t['bounds']['serial_measurement'].update(completion_bound_seconds=True),
            lambda t:t['clock_bridge'].update(bracket_width_ns=1),
            lambda t:t['bounds']['serial_measurement']['generation'].update(start_ticks=True),
            lambda t:t['actions'][1].update(deadline_ns=t['global_drain_deadline_ns']+1),
            lambda t:t['bounds']['action_deadlines_seconds'].__setitem__(1,True),
            lambda t:t['bounds']['serial_measurement'].update(measurement_finished_ns=79)]
        for change in changes:
            wrong=copy.deepcopy(good);change(wrong)
            with self.assertRaises(nsr.Refused):nsr.action_population(wrong,2)
    def test_serial_proposal_successor_receipt_is_pc_not_rc_or_recipient(self):
        result=nsr.action_population(self.dependent(),2)
        self.assertEqual(result['latency']['prior_witness_to_dependent_authenticated_receipt']['median_ns'],35)
        self.assertEqual(result['latency']['prior_witness_to_dependent_checkpoint']['median_ns'],60)
        self.assertEqual(result['latency']['prior_witness_to_dependent_spendable']['median_ns'],70)
    def test_serial_proposal_missing_receipt_observation_is_censored(self):
        trace=self.dependent();trace['actions'][1]['offsets_ns']['pc_strictly_verified']=None
        result=nsr.action_population(trace,2)
        value=result['latency']['prior_witness_to_dependent_authenticated_receipt']
        self.assertEqual((value['denominator'],value['samples'],value['censored'],value['clock_missing']),(1,0,1,1))
        trace['actions'][1]['offsets_ns']['pc_strictly_verified']=69
        value=nsr.action_population(trace,2)['latency']['prior_witness_to_dependent_authenticated_receipt']
        self.assertEqual(value['observation_order'],1)
    def test_serial_proposal_bft_receipt_na_keeps_checkpoint_dependency(self):
        trace=self.dependent();trace['mode']='bft-control'
        result=nsr.public_population(nsr.action_population(trace,2))
        value=result['latency']['prior_witness_to_dependent_authenticated_receipt']
        self.assertEqual((value['denominator'],value['samples'],value['censored']),(0,0,0))
        self.assertEqual(value['missing_reason'],'BFT_CONTROL_NO_CEC_RECEIPT')
        self.assertEqual(result['dependent_actions'],1)
        self.assertEqual(result['latency']['prior_witness_to_dependent_checkpoint']['denominator'],1)

if __name__ == '__main__':
    unittest.main()
