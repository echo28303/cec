"""Public inert W07 consumer contract fixtures, never native qualification.

Exercises actual consumer functions with synthetic PID/wait/resource evidence.
The separate namespace_outage_accounting suite covers real public child wait4.
No daemon, namespace, native cryptography, trusted pin change or network request.
"""
import copy
import importlib.util
import json
import os
from pathlib import Path
import subprocess
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]
spec = importlib.util.spec_from_file_location('w07_ordinary_fixtures', ROOT / 'crates/cec-lab/tests/concurrent_supervisor.py')
F = importlib.util.module_from_spec(spec)
spec.loader.exec_module(F)
load, PUBLIC_HASH, ROLES = F.load, F.PUBLIC_HASH, F.ROLES
NS = 10**9


def barrier():
    return dict(schema='cec-w07-driver-barrier-v1', socket_path='/public/w07.sock',
        supervisor_pid=901, supervisor_start_ticks=902, supervisor_executable_sha256=PUBLIC_HASH,
        hold_timeout_seconds=300)


class Consumer(F.Fixtures):
    trace = F.TraceAndCleanup.trace

    def test_w07_rust_producer_to_supervisor_recipient_phase_handoff(self):
        # Run the real Rust serializer and pass its bytes into the real
        # supervisor validator. Reuse the caller's selected Cargo target.
        output = self.base / 'rust-w07-setup.json'
        target = Path(os.environ.get('CARGO_TARGET_DIR',
            ROOT / 'target')).resolve()
        environment = {
            **os.environ,
            'CEC_W07_HANDOFF_FIXTURE': str(output),
            'CARGO_TARGET_DIR': str(target),
            'CARGO_BUILD_JOBS': '4',
            'RAYON_NUM_THREADS': '2',
        }
        command = [
            'cargo', 'test', '--release', '--locked', '--offline', '-p', 'cec-wallet', '--example', 'concurrent_load',
            'reference::concurrent_driver::tests::w07_setup_serializer_preserves_recorded_recipient_phases_for_consumer_handoff',
            '--', '--exact',
        ]
        completed = subprocess.run(command, cwd=ROOT, env=environment, check=False,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=1800)
        self.assertEqual(completed.returncode, 0, completed.stdout[-4000:])
        producer = json.loads(output.read_text())
        produced_checks = producer['recipient_empty_checks']
        self.assertEqual(len(produced_checks), 13)

        args = self.selected_trace()
        directory = args[0]
        plan_path = directory / 'private/concurrent-plan.json'
        plan = load.read_json(plan_path, private=True)
        schedule = load.validate_concurrent_plan(plan)
        setup_path = directory / 'driver/setup/trace.json'
        setup = load.read_json(setup_path, private=True)
        setup['recipient_empty_checks'] = produced_checks
        self.put('result/driver/setup/trace.json', setup)
        checked = load.validate_v3_inputs(directory, plan, schedule, args[1], args[2], args[3], args[6])
        self.assertEqual(checked['reference_sha256'], load.sha(directory / 'private/reference-plan.json'))

        old_position_contract = copy.deepcopy(setup)
        old_position_contract['recipient_empty_checks'] = [
            {'phase': 'before_warmup' if index < 2 else 'after_warmup',
             'representative_index': row['representative_index']}
            for index, row in enumerate(produced_checks)
        ]
        self.put('result/driver/setup/trace.json', old_position_contract)
        with self.assertRaisesRegex(load.Failure, '^CONCURRENT_SETUP_V2$'):
            load.validate_v3_inputs(directory, plan, schedule, args[1], args[2], args[3], args[6])

    def selected_trace(self):
        args, trace, summary = self.trace(bounded=(6, 5000, 120))
        directory = self.base / 'result'
        plan_path = directory / 'private/concurrent-plan.json'
        plan = load.read_json(plan_path, private=True)
        plan.update(schema='cec-concurrent-load-plan-v3', offered_interval_ms=30000, w07_barrier=barrier())
        run_directory = self.base / 'run-directory'
        reference_actions = []
        for index in range(7):
            sender = self.put(f'run-directory/wallet-configs/s{index:02}.json', {'public': True})
            recipient = self.put('run-directory/wallet-configs/' + f'r{index:02}.json',
                                 {'public': True})
            request = self.put(f'result/private/request-{index}.json', {'address': f'PUBLIC-{index}', 'amount': 40})
            reference_actions.append({'sample': 'warmup' if index == 0 else 'measured',
                'sender_config': str(sender), 'recipient_config': str(recipient), 'request_file': str(request),
                'deadline_seconds': 120, 'depends_on': None})
        reference = {'schema': 'cec-wallet-end-to-end-plan-v3', 'run_directory': str(run_directory),
            'run_id': 'public-run', 'run_manifest_sha256': PUBLIC_HASH,
            'output_directory': str(directory / 'driver'), 'poll_interval_ms': 1000,
            'max_polls_per_action': 120, 'artifact_timeout_ms': 2000, 'max_exact_retries': 2,
            'drain_seconds': 120, 'actions': reference_actions}
        self.put('result/private/reference-plan.json', reference)
        self.put('result/private/concurrent-plan.json', plan)
        plan_hash = load.sha(plan_path)
        provenance = {'executing_binary_sha256': PUBLIC_HASH, 'embedded_source_sha256': {},
            'compiler_and_features': 'public', **{'concurrent_' + name + '_sha256': PUBLIC_HASH for name in ('entry', 'module', 'records', 'workers', 'barrier')}}
        setup = {'schema': 'cec-concurrent-load-setup-v2', 'state': 'PASS',
            'clock': 'single-process-Instant-origin-nanoseconds', 'run_id': 'public-run',
            'run_manifest_sha256': PUBLIC_HASH, 'mode': 'cec',
            'provenance': {key: provenance[key] for key in
                ('executing_binary_sha256', 'embedded_source_sha256', 'compiler_and_features')},
            'bounds': {'warmup': 1, 'measured': 6, 'setup_is_measured': False}, 'setup_commands': [{'kind': 'genuine_pregeneration', 'action': i} for i in range(1, 7)],
            'recipient_empty_checks': ([{'phase': 'before_warmup', 'representative_index': i} for i in range(7)] +
                [{'phase': 'after_warmup', 'representative_index': i} for i in range(1, 7)]),
            'actions': F.setup_actions(6),
            'summary': None}
        self.put('result/driver/setup/trace.json', setup)
        records = {role: [json.loads(raw) for raw in
            (directory / f'driver/{role}.jsonl').read_text().splitlines()] for role in ROLES}
        for action in trace['actions']:
            at = action['scheduled_ns'] + 5
            records['issuer'].extend([
                {'role': 'issuer', 'sequence': 0, 'recorded_ns': at,
                 'event': {'event': 'observation_queue_intent', 'index': action['index'],
                     'tx_id_hex': action['tx_id_hex']}},
                {'role': 'issuer', 'sequence': 0, 'recorded_ns': at,
                 'event': {'event': 'observation_enqueued', 'index': action['index'],
                     'tx_id_hex': action['tx_id_hex'], 'started_ns': at, 'finished_ns': at,
                     'accepted': True}}])
            records['recipient'].append({'role': 'recipient', 'sequence': 0, 'recorded_ns': at,
                'event': {'event': 'observation_dequeued', 'index': action['index'],
                    'tx_id_hex': action['tx_id_hex']}})
            action.update(observation_queue_intent_ns=at, observation_enqueue_bracket=[at, at, True],
                observation_dequeued_ns=at, observer_turns=[], next_observer_due_ns=None,
                phases=[{'role': 'recipient', 'kind': kind, 'started_ns': at, 'finished_ns': at,
                    'code': 'VERIFIED'} for kind in ('strict_receipt_certificates_and_exact_bytes',
                        'native_receipt_verify_and_encrypted_sync')],
                artifacts={name: {'bytes': 1, 'sha256': PUBLIC_HASH} for name in
                    ('receipt', 'receipt_reserve_certificate', 'receipt_publish_certificate')},
                checkpoint=None)
        for owner in range(6):
            records['recipient'].extend([
                {'role': 'recipient', 'sequence': 0, 'recorded_ns': trace['arrival_start_ns'] - 10,
                 'event': {'event': 'recipient_owner_opened', 'owner': owner, 'representative_index': owner + 1}},
                {'role': 'recipient', 'sequence': 0, 'recorded_ns': trace['arrival_start_ns'] - 9,
                 'event': {'event': 'recipient_snapshot_applied', 'owner': owner, 'height': 1,
                     'verified_ns': trace['arrival_start_ns'] - 20}},
                {'role': 'recipient', 'sequence': 0, 'recorded_ns': trace['finished_ns'] - 3,
                 'event': {'event': 'recipient_owner_closed', 'owner': owner,
                     'activated_indices': [owner + 1], 'receipts_retained': [owner + 1]}}])
        deliveries = []
        for role in ROLES:
            records[role].sort(key=lambda value: value['recorded_ns'])
            for sequence, record in enumerate(records[role], 1):
                record['sequence'] = sequence
                deliveries.append({key: value for key, value in record.items() if key != 'event'} |
                    {'persisted_ns': record['recorded_ns'] + 1,
                     'reducer_received_ns': record['recorded_ns'] + 2})
            self.put(f'result/driver/{role}.jsonl', ''.join(json.dumps(record) + '\n' for record in records[role]))
        deliveries.sort(key=lambda value: value['reducer_received_ns'])
        census = {'assigned_indices': [1, 2, 3, 4, 5, 6], 'scheduler_rejected': [],
            'issuer_terminal_without_task': [], 'task_received_indices': [1, 2, 3, 4, 5, 6],
            'task_received_late_nonactivated': [], 'activated_indices': [1, 2, 3, 4, 5, 6],
            'task_received_activated_terminal': [1, 2, 3, 4, 5, 6]}
        trace.update(schema='cec-concurrent-load-trace-v3', plan_sha256=plan_hash, provenance=provenance,
            journal_deliveries=deliveries, journal_event_count=len(deliveries),
            role_sequences={role: len(records[role]) for role in ROLES},
            role_recorded_ns={role: records[role][-1]['recorded_ns'] for role in ROLES},
            producer_recipient_census=census,
            clock_bridge={'clock_name': 'CLOCK_MONOTONIC', 'boot_id': 'public-boot',
                'time_namespace_inode': 7, 'rust_relative_marker_ns': 100,
                'monotonic_before_ns': 1000, 'monotonic_after_ns': 1002, 'bracket_width_ns': 2})
        trace['arrival_window_end_ns'] -= 2
        trace['global_drain_deadline_ns'] -= 2
        trace['bounds']['issuer_census_deadline_ns'] -= 2
        trace['bounds'].update(observer_roles=2, issuer_roles=1, arrival_roles=1, reducer_roles=1,
            rayon_threads=2, history_helpers_from_history_role=1, native_helper_go_threads=2,
            whole_descendant_cpu_enforcement='public fixture', max_polls_per_action=120,
            max_history_polls=240, artifact_poll_interval_ms=1000, history_poll_interval_ms=1000,
            max_retained_snapshots=2, event_queue=8, role_journal_max_bytes=4 * 1024**2,
            event_max_bytes=65536, trace_max_bytes=8 * 1024**2, history_max_height=1000,
            history_max_bytes=1024, status_is_finality=False, capacity_or_steady_state_claim=False,
            artifact_timeout_ms=2000, initial_shared_history={'height': 1})
        summary.update(schema='cec-concurrent-load-summary-v3', producer_recipient_census=census)
        resource = {'schema': 'cec-concurrent-resource-observations-v8', 'cgroup_io_mode': 'required',
            'run_id': 'public-run', 'scope': 'public', 'process_observations': [],
            'node_metric_observations': [
                {'elapsed_ns': 10, 'nodes': [], 'sample_finished_elapsed_ns': 20},
                {'elapsed_ns': 30, 'nodes': [], 'sample_finished_elapsed_ns': 40,
                 'sequence': 1, 'scheduled_elapsed_ns': 25},
                {'elapsed_ns': 50, 'nodes': [], 'sample_finished_elapsed_ns': 60}],
            'storage_observations': {}, 'native_storage_observations': {}, 'network_accounting': None,
            'clock_ticks_per_second': 100, 'storage_before': [], 'limitations': [],
            'boot_id': 'public-boot', 'time_namespace_inode': 7, 'monotonic_origin_ns': 500}
        self.put('result/resources.json', resource)
        self.put('result/driver/trace.json', trace)
        self.put('result/driver/summary.json', summary)
        return [directory, 'public-run', PUBLIC_HASH, 'cec', 'consensus_only', plan_hash, provenance]

    def fixture(self, mode='cec', kind='consensus_only'):
        args = self.selected_trace()
        directory = args[0]
        plan = load.read_json(directory / 'private/concurrent-plan.json', private=True)
        trace = load.read_json(directory / 'driver/trace.json', private=True)
        summary = load.read_json(directory / 'driver/summary.json', private=True)
        setup = load.read_json(directory / 'driver/setup/trace.json', private=True)
        if kind != plan['kind']:
            plan['kind']=trace['kind']=summary['kind']=args[4]=kind
            self.put('result/private/concurrent-plan.json',plan)
            trace['plan_sha256']=args[5]=load.sha(directory/'private/concurrent-plan.json')
            setup['setup_commands']=[]
            self.put('result/driver/setup/trace.json',setup)
        if mode != 'cec':
            trace['mode'] = setup['mode'] = args[3] = mode
            for action in trace['actions']:
                action['artifacts'] = {}; action['phases'] = []
            rows = [json.loads(line) for line in (directory / 'driver/recipient.jsonl').read_text().splitlines()]
            for row in rows:
                if row['event']['event'] == 'recipient_owner_closed':
                    row['event']['receipts_retained'] = []
            self.put('result/driver/recipient.jsonl', ''.join(json.dumps(row)+'\n' for row in rows))
            self.put('result/driver/setup/trace.json', setup)
        bridge = trace['clock_bridge']
        ready = dict(schema='cec-w07-driver-ready-v1', state='HELD', run_id='public-run',
            run_manifest_sha256=PUBLIC_HASH, concurrent_plan_sha256=args[5], kind=plan['kind'], mode=mode,
            driver=dict(pid=999, uid=1000, start_ticks=88, executable_sha256=PUBLIC_HASH,
                pid_namespace_inode=8, time_namespace_inode=7), clock_bridge=bridge,
            setup_trace_sha256=load.sha(directory/'driver/setup/trace.json'),
            setup_trace_bytes=(directory/'driver/setup/trace.json').stat().st_size,
            warmup_outcome='PASS', prepared_count=6 if kind=='consensus_only' else 0, measured_admissions=0,
            initial_signed_history=dict(height=1, verified_ns=30, state_hash_hex=PUBLIC_HASH, native_tip_hex=PUBLIC_HASH),
            source_sha256=dict.fromkeys(('entry','module','records','workers','barrier'),PUBLIC_HASH),
            held_at_relative_ns=101, hold_deadline_relative_ns=300*NS,
            offered_interval_ns=30*NS, drain_ns=120*NS, cutoff_offset_ns=150*NS)
        ready_path = self.put('result/driver/warmup-terminal.json', ready)
        release = dict(schema='cec-w07-driver-release-v1', ready_sha256=load.sha(ready_path),
            start_monotonic_ns=1900, arrival_end_monotonic_ns=1900+30*NS, cutoff_monotonic_ns=1900+150*NS,
            received_monotonic_ns=1905, received_relative_ns=1006, release_lag_ns=5,
            mapped_start_earliest_ns=998, mapped_start_latest_ns=1000,
            mapped_arrival_end_earliest_ns=998+30*NS, mapped_cutoff_earliest_ns=998+150*NS,
            clock_bracket_width_ns=2)
        self.put('result/driver/w07-release.json', release)
        trace['bounds']['initial_shared_history']=copy.deepcopy(ready['initial_signed_history'])
        trace['w07_release'] = summary['w07_release'] = release
        self.put('result/driver/trace.json', trace); self.put('result/driver/summary.json', summary)
        account = load.LifecycleAccounting()
        def child(kind, index, start=100, observed=101):
            ordinal = len(account.rows)
            handle = SimpleNamespace(pid=100+ordinal, cec_accounting_index=ordinal, returncode=None)
            row = dict(index=ordinal, pid=handle.pid, start_ticks=200+ordinal, role=kind, validator_index=index,
                launch_started_ns=start, launch_observed_ns=observed, terminal='LIVE', exit_code=None,
                terminal_observed_ns=None, wait_finished_ns=None, rusage=None,
                io_at_exit=None, io_at_exit_unavailable_reason='NOT_OBSERVED')
            account.rows.append(row); account.handles[ordinal] = handle
            record = dict(pid=handle.pid, start_ticks=str(row['start_ticks']), kind=kind,
                operator=None if index is None else f'v{index:03}', terminal=None)
            return record, handle
        def stop(pair, at):
            record, handle = pair
            row = account.rows[handle.cec_accounting_index]
            handle.returncode=0
            row.update(terminal='WAIT4_REAPED', exit_code=0, terminal_observed_ns=at, wait_finished_ns=at+1,
                rusage={name:3 for name in load.USAGE_NAMES}, io_at_exit_unavailable_reason='PROCESS_GONE')
            record.update(terminal='EXIT_OBSERVED',exit_code=0)
        originals = [child(kind,index) for kind in ('node','engine') for index in range(4)]
        cap = load.W07ExpectedGenerations(account,run_id='public-run',mode=mode,workload='W07',
            plan_version=plan['schema'],original=originals,event_directory=directory)
        driver = child('driver',None)
        def event(at, **fields):
            i = len(cap.events)
            value = dict(sequence=i,event=cap.EVENTS[i],at_ns=at,run_id=cap.run_id,mode=mode,**fields)
            p=self.put(f'result/w07-fault-event-{i:02}.json',value)
            cap.accept_event(value,load.sha(p))
        event(1200,victim_operator='v003',affected_processes=['engine','node'],
            warmup=dict(path='driver/warmup-terminal.json',sha256=load.sha(ready_path)))
        stop(originals[7],1300);event(1350,label='v003-engine',exit_code=0)
        stop(originals[3],1400);event(1450,label='v003-node',exit_code=0)
        event(1900,start_ns=1900,cutoff_ns=1900+150*NS)
        dispatch=dict(schema='cec-w07-dispatch-v1',run_id=cap.run_id,mode=mode,
            ready_sha256=load.sha(ready_path),plan_sha256=args[5],driver=ready['driver'],
            retained_parent=dict(pid=driver[1].pid,start_ticks=account.rows[8]['start_ticks'],lifecycle_index=8),
            supervisor=dict(pid=901,start_ticks=902,executable_sha256=PUBLIC_HASH),
            ancestry=[dict(pid=999,start_ticks=88,parent_pid=driver[1].pid),
                dict(pid=driver[1].pid,start_ticks=account.rows[8]['start_ticks'],parent_pid=901)],
            command=dict(schema='cec-w07-driver-barrier-v1',command='release',ready_sha256=load.sha(ready_path),start_monotonic_ns=1900),
            sent_monotonic_ns=1901,finished_monotonic_ns=1907)
        self.put('result/w07-dispatch.json',dispatch)
        resource=load.read_json(directory/'resources.json',private=True)
        resource.update(schema=load.W07_RESOURCE_SCHEMA,network_accounting={'status':'COMPLETE'})
        sample=dict(elapsed_ns=1500,sample_finished_elapsed_ns=1600,
            nodes=[dict(pid=b['pid'],start_ticks=b['start_ticks'],kind=b['kind'],operator_id=f"v{b['validator_index']:03}",recorded_primary=True)
                for b in cap.original if b['validator_index']!=3],driver_processes=[],
            terminal_generations=[load.w07_terminal(cap,k) for k in ('node','engine')])
        cutoff_sample=copy.deepcopy(sample)
        cutoff_sample.update(elapsed_ns=cap.cutoff_ns-resource['monotonic_origin_ns'],
            sample_finished_elapsed_ns=cap.cutoff_ns-resource['monotonic_origin_ns']+1)
        resource['process_observations']=[sample,cutoff_sample]
        times=[('before_driver',10,20),('periodic',1500,1600),('after_driver',150*NS+3000,150*NS+3010)]
        for key,kind,schema in [('storage_observations','node',load.W07_STORAGE_SCHEMA),
                ('native_storage_observations','engine',load.W07_NATIVE_STORAGE_SCHEMA)]:
            members=[dict(validator_id=f'v{i:03}',expected_process=dict(pid=b['pid'],start_ticks=b['start_ticks']))
                for i,b in enumerate([b for b in cap.original if b['kind']==kind])]
            samples=[]
            for i,(phase,start,end) in enumerate(times):
                endpoints=[{'public_observed':True} for _ in range(4)]
                if i:
                    endpoints[-1]=dict(endpoint=None,unavailable_reason=load.W07_TERMINAL,terminal_generation=load.w07_terminal(cap,kind))
                samples.append(dict(phase=phase,started_ns=str(start),finished_ns=str(end),endpoints=endpoints))
            resource[key]=dict(schema=schema,failure_codes=[],members=members,samples=samples,
                clock={'origin_monotonic_ns':'500','process':{'boot_id':'public-boot'}})
        metrics=[]
        for i,(_,start,end) in enumerate(times):
            nodes=[dict(operator_id=f'v{j:03}',health={'public':True},metrics={'public':True}) for j in range(4)]
            if i:
                nodes[-1].update(health=None,metrics=None,health_unavailable_reason=load.W07_TERMINAL,
                    metrics_unavailable_reason=load.W07_TERMINAL,terminal_generation=load.w07_terminal(cap,'node'))
            row=dict(elapsed_ns=start,sample_finished_elapsed_ns=end,nodes=nodes)
            if i==1:row.update(sequence=1,scheduled_elapsed_ns=1400)
            metrics.append(row)
        resource['node_metric_observations']=metrics
        self.put('result/resources.json',resource)
        return SimpleNamespace(args=args,cap=cap,account=account,originals=originals,child=child,stop=stop,event=event,
            driver=driver,resource=resource,trace=trace,summary=summary,ready=ready,release=release,plan=plan,dispatch=dispatch)

    def close(self,f):
        directory=f.args[0]
        validation=load.validate_trace(*f.args,w07=f.cap)
        measured=self.put('result/w07-measured-resources.json',f.resource)
        census=dict(schema='cec-w07-measured-census-v1',run_id=f.cap.run_id,mode=f.cap.mode,
            measurement_cutoff_ns=f.cap.cutoff_ns,validation=validation,
            trace_sha256=load.sha(directory/'driver/trace.json'),summary_sha256=load.sha(directory/'driver/summary.json'),
            resources_sha256=load.sha(measured))
        census_path=self.put('result/w07-measured-census.json',census)
        at=150*NS+5000
        f.event(at,cutoff_ns=f.cap.cutoff_ns,census=dict(path=census_path.name,sha256=load.sha(census_path)),
            terminal_resources=dict(path=measured.name,sha256=load.sha(measured)))
        f.event(at+1000,excluded_from_measurement=True)
        restarts=[]
        for kind in ('node','engine'):
            pair=f.child(kind,3,start=at+1001,observed=at+1002)
            f.cap.bind_restart(*pair);restarts.append(pair)
            f.event(at+1003,label='v003-'+kind,excluded_from_measurement=True)
        f.event(at+1004,excluded_from_measurement=True)
        for pair in f.originals+restarts+[f.driver]:
            if pair[1].returncode is None:f.stop(pair,at+2000)
        projection=load.w07_generation_projection(f.cap)
        lifecycle=dict(schema='cec-lifecycle-task-io-v1',complete=True,direct_children=copy.deepcopy(f.account.rows),
            adopted_children=[],remaining_direct_children=[],reason_codes=[])
        retained=[dict(r,terminal='OWNED_CHILD_REAPED') for r,_ in f.originals+restarts]
        self.put('result/resources.json',{**f.resource,'lifecycle_task_io':lifecycle})
        ctx=load.validate_w07_generations(projection,run_id=f.cap.run_id,mode=f.cap.mode,
            lifecycle=lifecycle,retained=retained,event_directory=directory)
        return ctx,validation,retained

    def test_live_and_offline_full_consumer_both_modes(self):
        for mode in ('cec','bft-control'):
            with self.subTest(mode=mode):
                f=self.fixture(mode)
                live=load.validate_trace(*f.args,w07=f.cap)
                self.assertTrue(live['all_measured_complete'])
                self.assertEqual(live['v3']['producer_recipient_counts']['activated_indices'],6)
                ctx,expected,retained=self.close(f)
                self.assertEqual(load.validate_trace(*f.args,w07=ctx),expected)
                identities,_=load.network_closeout_identities(retained,
                    dict(run_id=ctx.run_id,mode=ctx.mode,owned_network_children=retained,lifecycle_task_io=ctx.lifecycle),w07=ctx)
                self.assertEqual(len(identities),10)
                with self.assertRaisesRegex(load.Failure,'CLOSEOUT_OWNED_HANDLE_BOUND'):
                    load.network_closeout_identities(retained,dict(owned_network_children=retained))

    def test_selected_plan_and_context_fail_closed(self):
        f=self.fixture()
        for value in (None,True):
            with self.subTest(context=value),self.assertRaises(load.Failure):load.validate_trace(*f.args,w07=value)
        for field,value in [('measured_actions',60),('arrival_interval_ms',500),('unexpected',True)]:
            p=copy.deepcopy(f.plan);p[field]=value
            with self.subTest(field=field),self.assertRaises(load.Failure):load.validate_concurrent_plan(p)
        for field,value in [('supervisor_pid',True),('socket_path','/public/../socket'),('allow_extra',True)]:
            p=copy.deepcopy(f.plan);p['w07_barrier'][field]=value
            with self.subTest(field=field),self.assertRaises(load.Failure):load.validate_concurrent_plan(p)

    def test_complete_payments_cannot_replace_fixed_cutoff_resource_coverage(self):
        f=self.fixture()
        self.assertTrue(load.validate_trace(*f.args,w07=f.cap)['all_measured_complete'])
        f.resource['process_observations']=f.resource['process_observations'][:1]
        self.put('result/resources.json',f.resource)
        with self.assertRaisesRegex(load.Failure,'^W07_FIXED_DRAIN_CUTOFF$'):
            load.validate_trace(*f.args,w07=f.cap)

    def test_ready_setup_preparation_and_source_joins(self):
        f=self.fixture()
        method=lambda:load.validate_w07_ready(f.args[0],f.plan,*f.args[1:4],f.args[6])
        self.assertEqual(method()[0],f.ready)
        for field,value in [('prepared_count',0),('measured_admissions',1),('mode','bft-control'),('setup_trace_bytes',1)]:
            changed=copy.deepcopy(f.ready);changed[field]=value;self.put('result/driver/warmup-terminal.json',changed)
            with self.subTest(field=field),self.assertRaises(load.Failure):method()
        changed=copy.deepcopy(f.ready);changed['source_sha256']['barrier']='2'*64
        self.put('result/driver/warmup-terminal.json',changed)
        with self.assertRaisesRegex(load.Failure,'W07_READY_SOURCES'):method()

    def test_release_mapping_and_dispatch_parent_are_exact(self):
        f=self.fixture()
        for field in ('release_lag_ns','mapped_start_latest_ns','mapped_cutoff_earliest_ns','arrival_end_monotonic_ns'):
            changed=copy.deepcopy(f.release);changed[field]+=1
            with self.subTest(field=field),self.assertRaisesRegex(load.Failure,'W07_RELEASE_MAPPING'):
                load.validate_w07_release(changed,f.trace['clock_bridge'],f.release['ready_sha256'])
        for key in ('command','ancestry','retained_parent'):
            changed=copy.deepcopy(f.dispatch)
            if key=='command':changed[key]['start_monotonic_ns']+=1
            elif key=='ancestry':changed[key][0]['parent_pid']+=1
            else:changed[key]['lifecycle_index']=0
            self.put('result/w07-dispatch.json',changed)
            with self.subTest(key=key),self.assertRaises(load.Failure):load.validate_trace(*f.args,w07=f.cap)

    def test_offline_closure_recomputed_not_hash_only(self):
        f=self.fixture();ctx,validation,_=self.close(f)
        census=load.read_json(f.args[0]/'w07-measured-census.json',private=True)
        census['validation']['counts']['offers_recorded']=5
        self.put('result/w07-measured-census.json',census)
        with self.assertRaisesRegex(load.Failure,'W07_CLOSURE_VALIDATION'):
            load.validate_trace(*f.args,w07=ctx)

    def test_final_resource_cannot_replace_measurement_or_terminal_usage(self):
        f=self.fixture();ctx,_,_=self.close(f)
        resource=load.read_json(f.args[0]/'resources.json',private=True)
        changed=copy.deepcopy(resource);changed['network_accounting']['status']='INCOMPLETE'
        self.put('result/resources.json',changed)
        with self.assertRaisesRegex(load.Failure,'W07_MEASURED_NETWORK_INCOMPLETE'):
            load.validate_trace(*f.args,w07=ctx)
        changed=copy.deepcopy(resource)
        changed['process_observations'][0]['terminal_generations'][0]['lifecycle']['rusage']['user_cpu_usec']=0
        self.put('result/resources.json',changed)
        with self.assertRaisesRegex(load.Failure,'W07_TERMINAL_JOIN'):load.validate_trace(*f.args,w07=ctx)

    def test_recipient_owner_singleton_and_original_census(self):
        f=self.fixture()
        records=[json.loads(line) for line in (f.args[0]/'driver/recipient.jsonl').read_text().splitlines()]
        closed=[r['event'] for r in records if r['event']['event']=='recipient_owner_closed']
        closed[0]['activated_indices'],closed[1]['activated_indices']=[2],[1]
        self.put('result/driver/recipient.jsonl',''.join(json.dumps(row)+'\n' for row in records))
        with self.assertRaisesRegex(load.Failure,'RECIPIENT_OWNER_CENSUS'):load.validate_trace(*f.args,w07=f.cap)

    def test_actual_sampler_methods_collect_only_three_retained_survivors(self):
        spec=importlib.util.spec_from_file_location('w07_real_sampler',ROOT/'scripts/cec-bench-storage.py')
        C=importlib.util.module_from_spec(spec);spec.loader.exec_module(C)
        for native in (False,True):
            f=self.fixture()
            sampler=object.__new__(C.NativeSampler if native else C.Sampler)
            key,kind=('native_storage_observations','engine') if native else ('storage_observations','node')
            sampler.value=copy.deepcopy(f.resource[key]);sampler.value['samples']=sampler.value['samples'][:1]
            for member in sampler.value['members']:
                member.update(expected_context={},index_enabled=False)
            sampler.origin=500;sampler.clock={'process':{'public':'observer'}}
            sampler.handles=[(child,record) for record,child in f.originals if record['kind']==kind]
            sampler.run=SimpleNamespace(path=self.base,check_process=lambda record:record['operator']!='v003')
            sampler.errors=(ValueError,);offsets=iter(('1500','1600'));sampler.offset=lambda:next(offsets)
            seen=[]
            def collect(index,deadline):
                seen.append(index)
                return ({'operator_id':f'v{index:03}','health':{'observed':True},'metrics':{'observed':True}},
                        {'observed':index})
            sampler.collect=collect
            if native:
                sampler.observe=lambda index:seen.append(index)
                endpoint=dict(observer_process=sampler.clock['process'],request_started_ns='2000',
                    request_finished_ns='2100',request_deadline_ns=str(10*NS),unavailable_reason=None,response=None)
                sampler.N=SimpleNamespace(number=int,read_endpoint=lambda *args:endpoint,
                    project_endpoint=lambda value,*args:value)
            original_members=sampler.value['members']
            with patch.object(C.time,'monotonic_ns',return_value=3000):
                result=load.w07_sample(sampler,'after_driver' if native else 'periodic',10*NS,f.cap,native=native)
            self.assertIs(sampler.value['members'],original_members)
            self.assertEqual(set(seen),{0,1,2})
            self.assertEqual(len(sampler.handles),4)
            terminal=sampler.value['samples'][-1]['endpoints'][-1]
            self.assertIsNone(terminal['endpoint'])
            self.assertEqual(terminal['terminal_generation']['lifecycle']['rusage']['user_cpu_usec'],3)
            self.assertFalse(result if native else result[1])
            if not native:self.assertIsNone(result[0]['nodes'][-1]['metrics'])

    def test_generation_records_and_actual_wait_fields_fail_closed_both_modes(self):
        for mode in ('cec','bft-control'):
            f=self.fixture(mode);ctx,_,retained=self.close(f)
            for field,value in [('pid',999999),('generation',1),('lifecycle_index',8)]:
                changed=copy.deepcopy(ctx.value);changed['generations'][0][field]=value
                with self.subTest(mode=mode,field=field),self.assertRaises(load.Failure):
                    load.validate_w07_generations(changed,run_id=ctx.run_id,mode=mode,
                        lifecycle=ctx.lifecycle,retained=retained,event_directory=ctx.event_directory)
            changed=copy.deepcopy(ctx.lifecycle)
            changed['direct_children'][0]['terminal_observed_ns']=1000
            changed['direct_children'][0]['wait_finished_ns']=1001
            with self.assertRaisesRegex(load.Failure,'W07_OFFLINE_SURVIVOR_LIFETIME'):
                load.validate_w07_generations(ctx.value,run_id=ctx.run_id,mode=mode,
                    lifecycle=changed,retained=retained,event_directory=ctx.event_directory)

    def test_w07_resource_lifecycle_persistence_accepts_only_explicit_schema(self):
        f=self.fixture();ctx,_,_=self.close(f)
        self.put('result/resources.json',f.resource)
        result={'status':'PASS'}
        lab=SimpleNamespace(encoded=load.resource_bytes,atomic_json=lambda path,value:self.put(path,value),
            write_new=lambda path,raw:self.put(path,raw.decode('ascii')))
        load.persist_final_accounting(lab,f.args[0],result,ctx.lifecycle)
        self.assertEqual(result['status'],'PASS')
        self.assertEqual(load.read_json(f.args[0]/'resources.json',private=True)['lifecycle_task_io'],ctx.lifecycle)

    def test_real_wallet_ready_and_trace_without_consensus_preparation(self):
        for mode in ('cec','bft-control'):
            f=self.fixture(mode,kind='real_wallet')
            self.assertEqual(f.ready['prepared_count'],0)
            ctx,validation,_=self.close(f)
            self.assertEqual(load.validate_trace(*f.args,w07=ctx),validation)

    def test_selected_schema_and_runtime_preserve_no_barrier_defaults(self):
        from jsonschema import Draft202012Validator
        f=self.fixture()
        schema=json.loads((ROOT/'crates/cec-wallet/examples/concurrent_driver/plan-v3.schema.json').read_text())
        validator=Draft202012Validator(schema)
        validator.validate(f.plan)
        ordinary={k:v for k,v in f.plan.items() if k!='w07_barrier'}
        ordinary.update(measured_actions=60,arrival_interval_ms=500)
        validator.validate(ordinary);load.validate_concurrent_plan(ordinary)
        for key,value in [('measured_actions',60),('arrival_interval_ms',500),('offered_interval_ms',1),('drain_seconds',1)]:
            changed=copy.deepcopy(f.plan);changed[key]=value
            self.assertFalse(validator.is_valid(changed))
            with self.assertRaises(load.Failure):load.validate_concurrent_plan(changed)
        changed=copy.deepcopy(f.plan);changed['w07_barrier']['extra']=True
        self.assertFalse(validator.is_valid(changed))

    def test_provenance_barrier_source_requires_selected_validated_plan(self):
        f=self.fixture()
        # Public frozen-map fixtures use one digest per path and no executable.
        paths=['Cargo.lock','Cargo.toml','crates/cec-wallet/Cargo.toml','artifacts/crypto-profile.json',
            'artifacts/crypto-lock.json','crates/cec-wallet/examples/end_to_end.rs']
        paths += ['crates/'+name for name in ['cec-wallet/src/lib.rs','cec-wallet/src/cli.rs','cec-wallet/src/timings.rs',
            'cec-wallet/src/secret_store.rs','cec-crypto/src/lib.rs','cec-crypto/src/timings.rs',
            'cec-ledger/src/lib.rs','cec-core/src/certificate.rs','cec-abci/src/genesis.rs',
            'cec-abci/src/observer.rs','cec-api/src/http.rs']]
        paths += ['crates/cec-wallet/examples/'+name for name in ['concurrent_load.rs',
            'concurrent_driver/mod.rs','concurrent_driver/records.rs','concurrent_driver/workers.rs',
            'concurrent_driver/plan-v3.schema.json','concurrent_driver/barrier.rs']]
        freeze=dict(source_sha256=dict.fromkeys(paths,PUBLIC_HASH),profile={},binaries={'driver':{'sha256':PUBLIC_HASH}})
        ordinary=load.expected_provenance(freeze,freeze,f.plan['schema'])
        selected=load.expected_provenance(freeze,freeze,f.plan['schema'],concurrent_plan=f.plan)
        self.assertEqual(set(selected)-set(ordinary),{'concurrent_barrier_sha256'})
        self.assertEqual(selected['concurrent_barrier_sha256'],PUBLIC_HASH)
        with self.assertRaises(load.Failure):load.expected_provenance(freeze,freeze,f.plan['schema'],concurrent_plan=True)
        bad=copy.deepcopy(freeze);bad['source_sha256'][paths[-1]]='2'*64
        with self.assertRaisesRegex(load.Failure,'TRACE_SOURCE_FREEZE_MISMATCH'):
            load.expected_provenance(freeze,bad,f.plan['schema'],concurrent_plan=f.plan)


if __name__=='__main__':
    unittest.main(verbosity=2)
