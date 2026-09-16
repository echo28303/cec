"""Fixed public synthetic accounting fixtures, not native benchmark evidence."""
import copy
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[3]
spec = importlib.util.spec_from_file_location('cec_load_summary_test', ROOT/'scripts/cec-load-summary.py')
S = importlib.util.module_from_spec(spec)
spec.loader.exec_module(S)
HASH, RUN, NS = 'a'*64, 'b'*32, 10**9


def command(name, base, tx):
    offsets = dict.fromkeys(S.H.COMMAND_STAGES)
    if name == 'send':
        order = {'command_started': 0, 'wallet_open_started': 1, 'wallet_open_complete': 2,
                 'bootstrap_started': 3, 'bootstrap_complete': 5, 'verified_history_sync_started': 6,
                 'verified_history_sync_complete': 8, 'wallet_prepare_started': 10,
                 'wallet_inputs_and_witnesses_ready': 11, 'native_build_started': 12,
                 'native_unsigned_started': 13, 'native_unsigned_complete': 14, 'native_proof_started': 15,
                 'native_proof_complete': 25, 'native_authorization_started': 26, 'native_authorization_complete': 27,
                 'native_build_complete': 28, 'wallet_native_build_returned': 29, 'wallet_local_verification_started': 30,
                 'wallet_local_verification_complete': 32, 'wallet_journal_sync_started': 33,
                 'wallet_journal_sync_complete': 34, 'wallet_pending_inputs_installed': 35, 'wallet_prepare_complete': 36,
                 'submit_request_started': 37, 'submit_request_complete': 40, 'command_finished': 41}
    elif name == 'receive':
        order = {'command_started': 42, 'recipient_verification_started': 44, 'recipient_verification_complete': 47, 'command_finished': 50}
    else:
        order = {'command_started': 52, 'command_finished': 60}
    offsets.update({k: base+v for k, v in order.items()})
    return dict(schema='cec-wallet-command-timings-v1', clock='shared-process-monotonic-offsets',
                command=name, succeeded=True, error_code=None, tx_id_hex=tx if name != 'scan' else None, offsets_ns=offsets)


def action(index, mode='cec', kind='real_wallet', fallback=False):
    start = 1_000_000 if index == 0 else 10*NS+(index-1)*250_000_000+5
    deadline = start+120*NS if index == 0 else 133*NS
    observed = start+100 if index == 0 else 13*NS+index*1000
    tx = f'{index+1:064x}'
    send = command('send', start+10, tx)
    receiver, scan = command('receive', observed, tx), command('scan', observed, tx)
    commands = [send, receiver, scan]
    if fallback:
        commands.remove(receiver)
    if kind == 'consensus_only' and index:
        commands.remove(send)
    offsets = dict.fromkeys(S.H.OBS)
    offsets.update(pending_journal_complete=send['offsets_ns']['wallet_journal_sync_complete'] if send in commands else None,
                   admission_reported=start+50, native_recipient_verified=observed+70 if fallback else observed+47,
                   final_verified=observed+61 if fallback else observed+47,
                   checkpoint_inclusion_verified=observed+61, target_notes_spendable=observed+70)
    sizes = dict(payment=9257, reserve_certificate=None, publish_certificate=None, receipt=None)
    hashes = {'payment': HASH}
    if mode == 'cec':
        offsets.update(rc_strictly_verified=observed+1, pc_strictly_verified=observed+2)
        sizes.update(reserve_certificate=234, publish_certificate=234, receipt=9737)
        hashes.update(reserve_certificate=HASH, publish_certificate=HASH, receipt=HASH)
    return dict(sample='warmup' if index == 0 else 'measured', depends_on=None, started_ns=start, deadline_ns=deadline,
                finished_ns=observed+100, outcome='PASS', failure_code=None, tx_id_hex=tx, attempted=True, exact_retries=0,
                poll_count=1, in_flight_command=None, offsets_ns=offsets, commands=commands, polls=[],
                artifact_bytes=sizes, artifact_sha256=hashes,
                checkpoint=dict(height=index+1, entry_index=0, verified_tip_height=index+1,
                                native_block_hash_hex=HASH, block_file_sha256=HASH, commit_file_sha256=HASH, state_hash_hex=HASH))


def fixture(mode='cec', kind='real_wallet', fallback=False):
    manifest = dict(schema='cec-lab-manifest-v0', run_id=RUN, mode=mode, config_hash_hex=HASH, profile_id_hex=HASH,
                    engine_genesis_sha256=HASH, code_commit='c'*40, resources=dict(S.RESOURCES),
                    validators=[{'operator_id': f'v{i:03}'} for i in range(4)],
                    binaries={name: {'sha256': HASH} for name in ('node', 'wallet', 'generator', 'engine', 'helper')})
    build = dict(schema='cec-finite-load-frozen-build-v1', compiler_sha256=HASH,
                 binaries={**manifest['binaries'], 'driver': {'sha256': HASH}},
                 source_sha256={S.source_name(name): HASH for name in S.H.SOURCE_NAMES})
    build['source_sha256'].update({'scripts/cec-bench-load.py': HASH, 'scripts/cec-bench-closed-loop.py': S.LIFECYCLE_SHA,
        'crates/cec-wallet/examples/load_driver/mod.rs': HASH, 'crates/cec-wallet/examples/open_loop.rs': HASH,
        'artifacts/verification-key.bin': HASH, 'artifacts/crypto-provenance.json': HASH})
    build['profile'] = {name: HASH for name in ('Cargo.lock', 'crypto-profile.json', 'crypto-lock.json', 'crypto-provenance.json')}
    schedule = dict(schema='cec-finite-arrival-plan-v1', kind=kind, measured_actions=12, arrival_interval_ms=250, drain_seconds=120, retry_rounds=2)
    supervisor = dict(schema='cec-load-supervisor-v1', status='PASS', run_id=RUN, mode=mode, kind=kind,
                      manifest_sha256=HASH, driver_sha256=HASH, supervisor_sha256=HASH, lifecycle_helper_sha256=S.LIFECYCLE_SHA,
                      workload_sha256=S.WORKLOAD_SHA, schedule_sha256=HASH, validated_resource_settings=dict(S.RESOURCES),
                      planned_actions=13, warmup_actions=1, measured_actions=12, driver_exit_code=0, driver_state='PASS',
                      all_measured_complete=True, stopped=dict(status='STOPPED', run_id=RUN, history_preserved=True, process_records=8),
                      verified_replay=dict(status='PASS', validators=4, height=14,
                          verified=dict(status='VERIFIED_SIGNED_FULL_REPLAY', height=14, state_hash_hex=HASH,
                              root_hex=HASH, native_tip_hex=HASH, tree_size=52, spent_count=26, verified_blocks=14)))
    bounds = dict(kind=kind, measured_actions=12, arrival_interval_ms=250, drain_seconds=120, client_queue_slots=12,
                  wallet_client_workers=1, library_proof_threads=2, retry_rounds=2, poll_interval_ms=250,
                  max_polls_per_action=120, artifact_timeout_ms=2000, max_history_height=4096,
                  max_history_bytes=256*1024**2, production_cli_http_timeout_seconds=90,
                  declared_resources={k: S.RESOURCES[k] for k in S.H.TRACE_RESOURCE_NAMES},
                  deadline_semantics='dispatch and observation boundary; late completion remains censored; no wallet unlock',
                  observation_schedule='all strict certificates, recipient and eligibility observations serialized in drain; no observation work between first submissions in either mode',
                  scope='untrusted diagnostic omitted')
    trace = dict(schema='cec-wallet-load-trace-v1', state='PASS', clock='single-process-Instant-origin-nanoseconds',
                 run_id=RUN, mode=mode, run_manifest_sha256=HASH, bounds=bounds,
                 provenance=dict(executing_binary_sha256=HASH, embedded_source_sha256={n: HASH for n in S.H.SOURCE_NAMES},
                                 compiler_and_features='recorded_by_external_locked_build_manifest', load_module_sha256=HASH, load_entry_sha256=HASH),
                 setup_commands=[], initial_empty_wallet_checks=list(range(13)), actions=[action(i, mode, kind, fallback) for i in range(13)],
                 summary={'scope': 'finite arrival experiment; see load.json counts and censoring; no closed-loop throughput formula'})
    log, dequeued, submissions = [], [], []
    for index, a in enumerate(trace['actions'][1:], 1):
        arrival = dict(index=index, scheduled_ns=10*NS+(index-1)*250_000_000, offered_ns=a['started_ns'])
        log += [dict(event='OFFERED', arrival=arrival),
                dict(event='ENQUEUED', index=index, enqueue_started_ns=a['started_ns']+1, enqueue_finished_ns=a['started_ns']+2, scope='private discarded')]
        dequeued.append(dict(arrival=arrival, dequeued_ns=a['started_ns']+3))
        event = dict(index=index, started_ns=a['started_ns']+47, finished_ns=a['started_ns']+50,
                     admission_reported=True, code=None, invalid_evidence=False)
        if kind == 'real_wallet':
            event['command_succeeded'] = True
        else:
            event.update(tx_id_hex=a['tx_id_hex'], scope='discarded')
        submissions.append(event)
    last_offer = trace['actions'][-1]['started_ns']
    log.append(dict(event='ARRIVALS_ENDED', observed_ns=last_offer+3))
    raw = b''.join(S.encode(v).replace(b'\n', b'')+b'\n' for v in log)
    count = dict(planned=12, logical_client_actions_attempted=12, wallet_send_commands=12 if kind == 'real_wallet' else 0,
                 logical_payments_actually_submitted=12, http_submit_attempts=12, http_retry_attempts=0,
                 submission_response_codes={}, payment_prepared=12, native_id_without_durable_readback=0,
                 admission_reported=12, strict_rc=12 if mode == 'cec' else 0, strict_pc=12 if mode == 'cec' else 0,
                 final=12, checkpointed=12, spendable=12, uncompleted_prepared=0, locally_rejected=0, invalid_evidence=0,
                 other_action_failures=0, interrupted_unknown=0, stalled=0, timed_out=0, no_client_attempt=0, not_actually_submitted=0,
                 scope='invalid_evidence identifies rejected verification, not proof that an honest node caused it')
    census = dict(scheduled=12, actually_offered=12, enqueued=12, client_queue_full=0, client_stopped=0,
                  enqueue_disposition_unknown=0, first_actual_offer_ns=10*NS+5, last_actual_offer_ns=last_offer,
                  actual_offer_span_ns=2_750_000_000, max_offer_lateness_ns=5, offered_within_scheduled_window=12,
                  offered_at_or_after_window_end=0, enqueue_bracket_started_at_or_after_window_end=0,
                  enqueue_bracket_straddled_window_end=0, arrivals_ended_ns=last_offer+3, complete=True,
                  scope='actual scheduled/offered/enqueue observations; raw enqueue brackets do not claim a single exact dispatch instant')
    drain = dict(selected_backlog='actually submitted logical payments without timely independently verified checkpoint inclusion',
                 actually_submitted=12, unresolved_submitted=0, prepared_not_submitted=0, observed_drain_ns=12061,
                 drain_is_censored=False, scope='local rejections and never-submitted prepared bytes are reported separately; no wallet lock is released')
    load = dict(schema='cec-finite-arrival-events-v1', state='OBSERVATION_COMPLETE', kind=kind, run_id=RUN,
                schedule_sha256=HASH, arrival_start_ns=10*NS, arrival_window_end_ns=13*NS, drain_deadline_ns=133*NS,
                arrivals=dequeued, submissions=submissions, retry_submissions=[], backlog_observations=[], limitations=['private discarded'],
                scheduler_outcome=dict(completed=True, failure_code=None), actual_arrivals=census,
                submission_processing_end_ns=13*NS, finished_ns=13*NS+20000, all_measured_complete=True, counts=count, drain=drain)
    resources = dict(schema='cec-closed-loop-resource-observations-v0', run_id=RUN, scope='discarded', clock_ticks_per_second=100,
                     nominal_sample_period_seconds=1, process_observations=[], node_metric_observations=[], storage_before=None,
                     dedicated_cgroup=None, limitations=[])
    preparation = None
    if kind == 'consensus_only':
        records = []
        for i, a in enumerate(trace['actions'][1:], 1):
            clocks = command('send', 2_000_000+i*1000, a['tx_id_hex'])['offsets_ns']
            p = dict(schema='cec-wallet-preparation-timings-v1', clock='shared-process-monotonic-offsets', tx_id_hex=a['tx_id_hex'],
                     offsets_ns={k: clocks[k] for k in S.WALLET_STAGES})
            records.append(dict(index=i, preparation=p, scope='discarded'))
        preparation = dict(schema='cec-load-preparation-v1', records=records, started_ns=2_000_000,
                           deadline_ns=2_000_000+300*NS, latest_completed_ns=3_000_000, distinct_native_nullifiers_verified=24, scope='discarded')
    return [manifest, HASH, supervisor, trace, load, resources, build, schedule, raw, preparation]


class LoadSummary(unittest.TestCase):
    def test_real_wallet_counts_and_denominators_are_not_closed_loop(self):
        result, detail = S.aggregate(*fixture())
        S.H.validate_original(result)
        self.assertEqual(result['counts']['attempted'], 12)
        self.assertEqual(detail['populations']['warmup']['counts']['attempted'], 1)
        self.assertEqual(result['measurement_seconds'], 3.000020)
        rates = detail['rates_and_drain']
        self.assertEqual(rates['planned_arrivals_per_second'], 4)
        self.assertEqual(rates['completion_rates']['final']['during_scheduled_window'], 0)
        self.assertEqual(rates['completion_rates']['final']['during_eligible_observation'], 12)
        self.assertAlmostEqual(rates['completion_rates']['final']['per_eligible_observation_second'], 12/3.000020, places=14)
        self.assertNotIn('closed_loop_checkpointed_per_second', json.dumps(detail))
        self.assertEqual(rates['drain']['observed_drain_ns'], 12061)

    def test_control_fallback_finality_and_nullable_recipient_primitive(self):
        result, detail = S.aggregate(*fixture('bft-control', fallback=True))
        self.assertEqual(result['counts']['final'], 12)
        self.assertEqual(result['counts']['receiver_verified'], 12)
        self.assertEqual(result['latencies']['receiver_verification'], {'samples': 0, 'median_ms': None, 'p95_ms': None, 'p99_ms': None})
        self.assertEqual(detail['populations']['measured']['recipient_verified_without_recorded_primitive_start'], 12)
        self.assertEqual(result['latencies']['checkpoint_lag']['median_ms'], 0)
        values = fixture('bft-control', fallback=True)
        values[3]['actions'][1]['offsets_ns']['final_verified'] += 1
        with self.assertRaises(S.Invalid):
            S.aggregate(*values)

    def test_consensus_only_pregeneration_is_separate(self):
        result, detail = S.aggregate(*fixture(kind='consensus_only'))
        self.assertEqual(result['latencies']['proof']['samples'], 0)
        self.assertIsNone(result['latencies']['proof']['median_ms'])
        self.assertEqual(detail['pre_generation']['latencies']['native_proof']['samples'], 12)
        self.assertEqual(detail['pre_generation']['latencies']['native_proof']['median_ns'], 10)
        self.assertEqual(detail['populations']['warmup']['latencies']['native_proof']['samples'], 1)
        values = fixture(kind='consensus_only'); values[9] = None
        with self.assertRaises(S.Invalid): S.aggregate(*values)

    def test_recorded_counts_arrival_census_drain_disagreement_reject(self):
        for field in ['counts', 'actual_arrivals', 'drain']:
            values = fixture()
            key = {'counts': 'http_submit_attempts', 'actual_arrivals': 'actually_offered', 'drain': 'unresolved_submitted'}[field]
            values[4][field][key] += 1
            with self.subTest(field=field), self.assertRaises(S.Invalid): S.aggregate(*values)

    def test_missing_trace_failure_has_unknown_not_zero_counts_and_build_binding(self):
        values = fixture(); values[2].update(status='FAIL', driver_exit_code=1, driver_state='FAIL')
        values[3] = values[4] = values[8] = None
        result, detail = S.aggregate(*values)
        self.assertIsNone(result['counts']['attempted'])
        self.assertIsNone(result['measurement_seconds'])
        self.assertEqual(detail['populations']['measured']['counts']['planned'], 12)
        values[6]['binaries']['driver']['sha256'] = 'd'*64
        with self.assertRaises(S.Invalid): S.aggregate(*values)

    def test_pass_requires_recorded_signed_replay_and_preserved_history(self):
        for field in ['verified_replay', 'stopped']:
            values = fixture(); del values[2][field]
            with self.subTest(field=field), self.assertRaises(S.Invalid): S.aggregate(*values)

    def test_source_class_profile_population_and_lock_mismatch_reject(self):
        for field in ['Cargo.lock', 'crates/cec-wallet/examples/load_driver/mod.rs', 'scripts/cec-bench-load.py']:
            values = fixture(); values[6]['source_sha256'][field] = 'd'*64
            with self.subTest(field=field), self.assertRaises(S.Invalid): S.aggregate(*values)
        values = fixture(); values[7]['kind'] = 'consensus_only'
        with self.assertRaises(S.Invalid): S.aggregate(*values)

    def test_privacy_projection_omits_diagnostics_and_unknown_fields_reject(self):
        values = fixture()
        canary = 'SYNTHETIC_PRIVATE_DIAGNOSTIC_NEVER_COPY'
        values[3]['bounds']['scope'] = canary
        values[4]['limitations'] = [canary]
        result, detail = S.aggregate(*values)
        self.assertNotIn(canary, json.dumps(detail))
        self.assertNotIn(canary, S.report(result, detail, {} ).decode())
        values[3]['actions'][1]['offsets_ns']['private_amount'] = 123
        with self.assertRaises(S.Invalid): S.aggregate(*values)

    def test_encoding_fixed_limits_and_boolean_clocks(self):
        for raw in [b'{"x":1,"x":2}', b'{"x":NaN}', b'{"x":1e999}', b'{"x":1234567890123456789012}']:
            with self.subTest(raw=raw), self.assertRaises(S.Invalid): S.parse(raw)
        values = fixture(); values[4]['arrival_start_ns'] = True
        with self.assertRaises(S.Invalid): S.aggregate(*values)

    def test_arrival_unknown_disposition_and_late_offer_are_preserved(self):
        raw = (b'{"event":"OFFERED","arrival":{"index":1,"scheduled_ns":0,"offered_ns":4000000000}}\n')
        census, events, _, _ = S.arrivals_check(raw, 12, 0, 250_000_000)
        self.assertEqual(census['enqueue_disposition_unknown'], 1)
        self.assertEqual(census['offered_at_or_after_window_end'], 1)
        self.assertFalse(census['complete'])
        self.assertEqual(events[0]['arrival']['offered_ns'], 4*NS)

    def test_nearest_rank_uses_raw_values_and_empty_stays_null(self):
        self.assertEqual(S.quantiles([9, 1, 5, 3])['median_ns'], 3)
        self.assertEqual(S.quantiles([9, 1, 5, 3])['p99_ns'], 9)
        self.assertIsNone(S.quantiles([])['p95_ns'])

    def test_owner_only_candidate_cannot_overwrite_and_hashes_read_back(self):
        with tempfile.TemporaryDirectory() as parent:
            path = Path(parent)/'candidate'
            bundle = {name: b'PUBLIC_SYNTHETIC' for name in ('benchmark-result.json', 'companion.json', 'identity.json', 'experiment-report.md')}
            S.write_candidate(path, bundle)
            self.assertEqual(path.stat().st_mode & 0o777, 0o700)
            for file in path.iterdir(): self.assertEqual(file.stat().st_mode & 0o777, 0o600)
            self.assertEqual(S.parse((path/'files-sha256.json').read_bytes())['files_sha256'], {k: S.sha(v) for k, v in bundle.items()})
            with self.assertRaises(FileExistsError): S.write_candidate(path, bundle)

    def test_late_work_remains_raw_censored_and_drain_unknown(self):
        values = fixture()
        a = values[3]['actions'][-1]
        old = a['commands'][1]['offsets_ns']['command_started']-42
        late = a['deadline_ns']+1
        for cmd in a['commands'][1:]:
            cmd['offsets_ns'] = {k: v-old+late if v is not None else None for k, v in cmd['offsets_ns'].items()}
        for key in ['rc_strictly_verified', 'pc_strictly_verified', 'native_recipient_verified', 'final_verified', 'checkpoint_inclusion_verified', 'target_notes_spendable']:
            a['offsets_ns'][key] += late-old
        a.update(outcome='TIMED_OUT', finished_ns=late+100)
        values[2]['all_measured_complete'] = False
        load = values[4]
        load.update(all_measured_complete=False, finished_ns=late+200)
        load['counts'].update(strict_rc=11, strict_pc=11, final=11, checkpointed=11, spendable=11, uncompleted_prepared=1, timed_out=1)
        load['drain'].update(unresolved_submitted=1, observed_drain_ns=None, drain_is_censored=True)
        result, detail = S.aggregate(*values)
        self.assertEqual(result['status'], 'PASS')  # Finite observation, not all-success.
        self.assertEqual(result['counts']['final'], 11)
        self.assertEqual(result['counts']['timed_out'], 1)
        self.assertEqual(result['measurement_seconds'], 123)
        self.assertEqual(detail['rates_and_drain']['late_terminal_work_ns'], 201)
        self.assertIsNone(detail['rates_and_drain']['drain']['observed_drain_ns'])
        self.assertEqual(detail['rates_and_drain']['drain']['right_censor_observed_bound_ns'], 120*NS)
        self.assertIn('target_notes_spendable', detail['actions'][-1]['censored_stages'])
        self.assertEqual(detail['actions'][-1]['offsets_ns']['target_notes_spendable'], late+70)
        self.assertEqual(result['latencies']['proof']['samples'], 12)
        self.assertEqual(result['latencies']['receiver_verification']['samples'], 11)

    def test_known_readback_failure_keeps_actual_http_without_prepared_claim(self):
        values = fixture()
        a = values[3]['actions'][-1]
        a.update(outcome='ACTION_FAILED', failure_code='EXACT_JOURNAL_BYTES_UNAVAILABLE')
        a['commands'] = a['commands'][:1]
        for key in list(a['offsets_ns']):
            if key not in ['pending_journal_complete', 'admission_reported']: a['offsets_ns'][key] = None
        a['artifact_bytes'] = dict.fromkeys(a['artifact_bytes'])
        a['artifact_sha256'] = {}; a['checkpoint'] = None
        values[3]['state'] = 'FAIL'; values[3]['summary'] = None
        values[2].update(status='FAIL', driver_state='FAIL', driver_exit_code=1, all_measured_complete=False)
        load = values[4]; load.update(state='FAIL', all_measured_complete=False, failure_observed_ns=load['finished_ns'], failure_code='PRIVATE_DIAGNOSTIC')
        load['counts'].update(payment_prepared=11, native_id_without_durable_readback=1, strict_rc=11, strict_pc=11,
                              final=11, checkpointed=11, spendable=11, other_action_failures=1)
        load['drain'].update(unresolved_submitted=1, observed_drain_ns=None, drain_is_censored=True)
        result, detail = S.aggregate(*values)
        self.assertEqual(result['status'], 'FAIL')
        counts = detail['arrivals_and_load']['recorded_driver_counts']
        self.assertEqual(counts['http_submit_attempts'], 12)
        self.assertEqual(counts['logical_payments_actually_submitted'], 12)
        self.assertEqual(counts['payment_prepared'], 11)
        self.assertEqual(counts['native_id_without_durable_readback'], 1)
        self.assertEqual(detail['arrivals_and_load']['recorded_driver_drain']['unresolved_submitted'], 1)
        self.assertIsNone(detail['rates_and_drain']['drain']['unresolved_submitted'])
        self.assertNotIn('PRIVATE_DIAGNOSTIC', json.dumps(detail))

    def test_exact_retry_is_an_http_attempt_not_another_payment(self):
        values = fixture()
        load, a = values[4], values[3]['actions'][1]
        event = load['submissions'][0]
        event.update(admission_reported=False, code='BUSY', command_succeeded=False)
        send = a['commands'][0]; send.update(succeeded=False, error_code='BUSY')
        retry = dict(index=1, started_ns=13*NS+10, finished_ns=13*NS+20, admission_reported=True,
                     code=None, invalid_evidence=False, tx_id_hex=a['tx_id_hex'], scope='discarded')
        load['retry_submissions'] = [dict(round=0, submission=retry)]
        a['exact_retries'] = 1; a['offsets_ns']['admission_reported'] = retry['finished_ns']
        load['counts'].update(http_submit_attempts=13, http_retry_attempts=1, submission_response_codes={'BUSY': 1})
        result, detail = S.aggregate(*values)
        count = detail['arrivals_and_load']['recorded_driver_counts']
        self.assertEqual(count['logical_payments_actually_submitted'], 12)
        self.assertEqual(count['http_submit_attempts'], 13)
        self.assertEqual(count['http_retry_attempts'], 1)
        self.assertEqual(result['counts']['attempted'], 12)
        retry['tx_id_hex'] = 'f'*64
        with self.assertRaises(S.Invalid): S.aggregate(*values)

    def test_individual_native_milestones_and_witness_required_for_action_pass(self):
        for key in ['final_verified', 'native_recipient_verified', 'checkpoint_inclusion_verified', 'target_notes_spendable']:
            values = fixture(); values[3]['actions'][2]['offsets_ns'][key] = None
            with self.subTest(stage=key), self.assertRaises(S.Invalid): S.aggregate(*values)

    def test_unavailable_physical_resources_are_never_zero(self):
        result, detail = S.aggregate(*fixture())
        self.assertTrue(all(v is None for v in result['resources'].values()))
        self.assertIsNone(detail['resources']['physical_wire_bytes'])
        self.assertIsNone(detail['resources']['device_io'])
        self.assertIsNone(detail['rates_and_drain']['sustained_throughput'])

    def test_private_path_symlinks_and_shared_mode_rejected(self):
        with tempfile.TemporaryDirectory() as parent:
            root = Path(parent).resolve(); path = root/'input.json'
            path.write_bytes(b'{}'); path.chmod(0o600)
            S.H.private_path(root, path)
            link = root/'link.json'; link.symlink_to(path)
            with self.assertRaises(S.Invalid): S.H.private_path(root, link)
            path.chmod(0o644)
            with self.assertRaises(S.Invalid): S.H.private_path(root, path)

    def test_boolean_counters_do_not_equal_integer_zero_or_one(self):
        for family, key in [('counts', 'http_retry_attempts'), ('actual_arrivals', 'client_queue_full'), ('drain', 'unresolved_submitted')]:
            values = fixture(); values[4][family][key] = False
            with self.subTest(family=family), self.assertRaises(S.Invalid): S.aggregate(*values)
        values = fixture(); values[2]['validated_resource_settings']['verification_workers'] = True
        with self.assertRaises(S.Invalid): S.aggregate(*values)

    def test_empty_network_backlog_does_not_complete_unsent_preparation(self):
        actions = fixture(kind='consensus_only')[3]['actions']
        value = S.drain_counts(actions, set(), 13*NS)
        self.assertEqual(value['actually_submitted'], 0)
        self.assertEqual(value['unresolved_submitted'], 0)
        self.assertEqual(value['prepared_not_submitted'], 12)
        self.assertEqual(value['observed_drain_ns'], 0)

    def test_dequeue_and_retry_phase_inversions_reject(self):
        values = fixture(); values[4]['arrivals'][0]['dequeued_ns'] -= 3
        with self.assertRaises(S.Invalid): S.aggregate(*values)
        values = fixture(); values[4]['submission_processing_end_ns'] = 10*NS
        with self.assertRaises(S.Invalid): S.aggregate(*values)

    def test_incomplete_scheduled_window_has_no_three_second_rate_claim(self):
        values = fixture(); detail = dict(arrival_start_ns=10*NS, arrival_window_end_ns=13*NS,
            eligible_observation_end_ns=11*NS, drain_deadline_ns=133*NS, terminal_observed_ns=11*NS,
            first_submissions=[], retry_submissions=[], recorded_driver_drain=S.drain_counts(values[3]['actions'], set(), 13*NS))
        result = S.load_rates([], detail, set())
        self.assertFalse(result['scheduled_window_fully_observed'])
        self.assertIsNone(result['first_submission_rate_over_scheduled_seconds'])
        self.assertIsNone(result['completion_rates']['final']['per_scheduled_second'])

    def test_control_fast_path_and_missing_native_artifact_reject(self):
        values = fixture('bft-control', fallback=True)
        values[3]['actions'][1]['offsets_ns']['rc_strictly_verified'] = 12*NS
        with self.assertRaises(S.Invalid): S.aggregate(*values)
        values = fixture(); values[3]['actions'][1]['artifact_bytes']['payment'] = 0
        with self.assertRaises(S.Invalid): S.aggregate(*values)

    def test_incomplete_empty_saved_set_never_means_network_drained(self):
        values = fixture()
        detail = dict(arrival_start_ns=10*NS, arrival_window_end_ns=13*NS, eligible_observation_end_ns=14*NS,
                      drain_deadline_ns=133*NS, terminal_observed_ns=14*NS, first_submissions=[], retry_submissions=[],
                      recorded_driver_drain=S.drain_counts(values[3]['actions'], set(), 13*NS), submission_event_census_complete=False)
        value = S.load_rates(values[3]['actions'], detail, set())
        self.assertEqual(value['recorded_first_submissions'], 0)
        self.assertIsNone(value['actual_first_submissions'])
        self.assertIsNone(value['first_submission_shortfall_during_scheduled_window'])
        self.assertIsNone(value['first_submission_rate_over_scheduled_seconds'])
        self.assertEqual(value['drain']['population_status'], 'UNKNOWN_SUBMISSION_POPULATION')
        for key in ['observed_drain_ns', 'all_submitted_checkpointed', 'backlog_empty_selection', 'actually_submitted']:
            self.assertIsNone(value['drain'][key])
        self.assertEqual(detail['recorded_driver_drain']['observed_drain_ns'], 0)

    def test_completed_send_missing_load_event_is_retained_unknown_on_failure(self):
        values = fixture()
        a = values[3]['actions'][-1]
        a.update(outcome='INTERRUPTED_UNKNOWN', failure_code='PRIVATE_DIAGNOSTIC', finished_ns=None, in_flight_command='send')
        a['commands'] = a['commands'][:1]
        for key in list(a['offsets_ns']):
            if key not in ['pending_journal_complete', 'admission_reported']: a['offsets_ns'][key] = None
        a['artifact_bytes'] = dict.fromkeys(a['artifact_bytes']); a['artifact_sha256'] = {}; a['checkpoint'] = None
        values[3]['state'] = 'FAIL'; values[3]['summary'] = None
        values[2].update(status='FAIL', driver_state='FAIL', driver_exit_code=1, all_measured_complete=False)
        load = values[4]
        load.update(state='FAIL', all_measured_complete=False, failure_observed_ns=load['finished_ns'], failure_code='PRIVATE_DIAGNOSTIC')
        load['submissions'].pop()
        load['counts'].update(logical_payments_actually_submitted=11, http_submit_attempts=11,
                              payment_prepared=11, native_id_without_durable_readback=1, strict_rc=11, strict_pc=11,
                              final=11, checkpointed=11, spendable=11, interrupted_unknown=1, not_actually_submitted=1)
        load['drain'].update(actually_submitted=11, observed_drain_ns=11061)
        result, detail = S.aggregate(*values)
        self.assertEqual(result['status'], 'FAIL')
        self.assertEqual(detail['populations']['measured']['counts']['in_flight_unknown'], 1)
        self.assertFalse(detail['populations']['measured']['trace_action_census_complete'])
        self.assertIn('recorded', detail['populations']['measured']['count_scope'])
        unmatched = detail['arrivals_and_load']['completed_send_commands_without_saved_load_event']
        self.assertEqual(len(unmatched), 1); self.assertEqual(unmatched[0]['index'], 12)
        self.assertEqual(detail['rates_and_drain']['recorded_first_submissions'], 11)
        self.assertIsNone(detail['rates_and_drain']['actual_first_submissions'])
        self.assertIsNone(detail['rates_and_drain']['drain']['observed_drain_ns'])
        self.assertIsNone(detail['rates_and_drain']['drain']['all_submitted_checkpointed'])


if __name__ == '__main__':
    unittest.main()
