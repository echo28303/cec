"""Public inert AST component checks; NOT source-pin/bootstrap or native qualification.

Loads the actual implementation functions while omitting only the exporter
bootstrap import assignment and its fixed-source read loop. No trusted pin is
changed. The normal CLI must still be qualified with reviewed matching pins.
"""
import ast
import copy
import contextlib
import os
import importlib.util
import json
import sys
from pathlib import Path
from types import ModuleType, SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]


def load(name, relative):
    spec = importlib.util.spec_from_file_location(name, ROOT / relative)
    value = importlib.util.module_from_spec(spec)
    sys.modules[name] = value
    spec.loader.exec_module(value)
    return value


def component():
    path = ROOT / 'scripts/cec-concurrent-export.py'
    tree = ast.parse(path.read_text(), filename=str(path))
    kept = []
    for node in tree.body:
        if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Tuple):
            if [item.id for item in node.targets[0].elts] == ['S', 'A', 'H', 'L', 'E', 'M', 'C', 'N', 'V', 'D']:
                continue
        if isinstance(node, ast.For) and 'FIXED_CODE_SOURCE_PINS' in ast.unparse(node.iter):
            continue
        kept.append(node)
    value = ModuleType('w07_export_component')
    value.__file__ = str(path)
    for alias, name in zip(('S', 'A', 'H', 'L', 'E', 'M', 'C', 'N', 'V', 'D'),
            ('bench-concurrent', 'bench-network', 'benchmark-summary', 'load-summary', 'load-export',
             'storage-metrics', 'bench-storage', 'native-storage-metrics', 'bench-sequential', 'sequential-drain')):
        value.__dict__[alias] = load('w07_component_' + alias, 'scripts/cec-' + name + '.py')
    exec(compile(ast.Module(body=kept, type_ignores=[]), str(path), 'exec'), value.__dict__)
    return value


X = component()
path = ROOT / 'crates/cec-lab/tests/concurrent_export.py'
tree = ast.parse(path.read_text(), filename=str(path))
tree.body = [node for node in tree.body if not (isinstance(node, ast.Assign)
    and isinstance(node.targets[0], ast.Name) and node.targets[0].id == 'X')]
legacy = ModuleType('w07_legacy_public_fixtures')
legacy.__file__, legacy.X = str(path), X
exec(compile(tree, str(path), 'exec'), legacy.__dict__)
NS, RUN_ID = 10**9, 'a' * 32


class W07ExportContract(legacy.ConcurrentExport):
    def setUp(self):
        (ROOT / ".local").mkdir(mode=0o700, exist_ok=True)
        super().setUp()

    # These explicitly named public fixture checks also retain ordinary behavior.
    def generation_fixture(self):
        lifecycle = self.accounting()
        rows = lifecycle['direct_children']
        for row in rows:
            for key in ('launch_started_ns', 'launch_observed_ns', 'terminal_observed_ns', 'wait_finished_ns'):
                row[key] *= NS
        for snapshot in (lifecycle['before'], lifecycle['after']):
            snapshot['started_ns'] *= NS; snapshot['finished_ns'] *= NS
        for row in rows:
            if row['role'] == 'driver':
                row.update(terminal_observed_ns=649*NS, wait_finished_ns=649*NS+1)
            elif row['role'] == 'supervisor_child':
                row.update(launch_started_ns=800*NS, launch_observed_ns=801*NS,
                    terminal_observed_ns=900*NS, wait_finished_ns=901*NS)
        start, cutoff = 500 * NS, 650 * NS
        for kind in ('node', 'engine'):
            victim = next(r for r in rows if r['role'] == kind and r['validator_index'] == 3)
            victim.update(terminal_observed_ns=450 * NS, wait_finished_ns=451 * NS)
            new = copy.deepcopy(victim)
            new.update(index=len(rows), pid=800+len(rows), start_ticks=200+len(rows),
                launch_started_ns=700*NS, launch_observed_ns=701*NS,
                terminal_observed_ns=1000*NS, wait_finished_ns=1001*NS)
            rows.append(new)
        summed = {key: sum(r['rusage'][key] for r in rows) for key in X.S.USAGE_NAMES}
        lifecycle['wait4_sum'] = dict(summed)
        lifecycle['accounted_deltas']['children'] = dict(summed)
        lifecycle['after']['children'] = dict(summed)
        lifecycle['whole_execution_rusage'] = {key: lifecycle['accounted_deltas']['self'][key] + summed[key]
            for key in X.S.USAGE_NAMES}
        lifecycle['cpu_sum_rounding_allowance_usec'] = len(rows)
        self.assertEqual(X.lifecycle_projection(lifecycle), lifecycle)
        generations = [{'generation': int(i >= 10), 'kind': r['role'], 'validator_index': r['validator_index'],
            'lifecycle_index': i, 'pid': r['pid'], 'start_ticks': r['start_ticks']}
            for i, r in enumerate(rows) if r['role'] in ('node', 'engine')]
        retained = [{'pid': r['pid'], 'start_ticks': str(r['start_ticks']), 'kind': r['role'],
            'terminal': 'OWNED_CHILD_REAPED', 'exit_code': 0} for r in rows if r['role'] in ('node', 'engine')]
        head = lambda n: {f'v{i:03}': {'height': 1, 'app_hash': 'b'*64} for i in range(n)}
        refs = {}
        for name in ('warmup', 'census', 'terminal_resources'):
            p = self.put(name+'.json', {'schema': 'public-component-reference-v1'})
            refs[name] = {'path': p.name, 'sha256': X.S.sha(p)}
        extra = [dict(warmup=refs['warmup'], converged_heads=head(4), victim_operator='v003', affected_processes=['engine','node']),
            dict(label='v003-engine', exit_code=0), dict(label='v003-node', exit_code=0),
            dict(start_ns=start, cutoff_ns=cutoff, survivor_heads=head(3)),
            dict(cutoff_ns=cutoff, census=refs['census'], terminal_resources=refs['terminal_resources']),
            dict(excluded_from_measurement=True), dict(label='v003-node', excluded_from_measurement=True),
            dict(label='v003-engine', excluded_from_measurement=True), dict(converged_heads=head(4), excluded_from_measurement=True)]
        events = []
        for i, (name, at) in enumerate(zip(X.S.W07ExpectedGenerations.EVENTS, (400,452,453,500,650,700,702,703,704))):
            event = dict(sequence=i, event=name, at_ns=at*NS, run_id=RUN_ID, mode='cec', **extra[i])
            path = self.put(f'w07-fault-event-{i:02}.json', event)
            events.append({'event': event, 'sha256': X.S.sha(path)})
        value = dict(schema='cec-w07-generations-v1', run_id=RUN_ID, mode='cec', measurement_start_ns=start,
            measurement_cutoff_ns=cutoff, events=events, generations=generations)
        return value, lifecycle, retained

    def context(self, value, lifecycle, retained):
        return X.S.validate_w07_generations(value, run_id=RUN_ID, mode='cec', lifecycle=lifecycle,
            retained=retained, event_directory=self.base)

    def test_w07_storage_process_drain_uses_cutoff_after_driver(self):
        value, lifecycle, retained = self.generation_fixture()
        driver = next(row for row in lifecycle['direct_children'] if row['role'] == 'driver')
        # Public C06 timing deltas only, translated to a synthetic 500s W07 start.
        # The real final sample begins 27,382ns after cutoff and ends 11,622,069ns after it.
        driver.update(terminal_observed_ns=540_502_783_028, wait_finished_ns=540_502_783_029)
        closed = value['events'][4]['event']
        closed['at_ns'] = 650 * NS + 20_000_000
        event_path = self.put('w07-fault-event-04.json', closed)
        value['events'][4]['sha256'] = X.S.sha(event_path)
        cap = self.context(value, lifecycle, retained)

        origin = 300 * NS
        samples = [
            {'elapsed_ns': 200 * NS + 442_687_262, 'sample_finished_elapsed_ns': 200 * NS + 455_275_232},
            {'elapsed_ns': 200 * NS + 40_478_600_843, 'sample_finished_elapsed_ns': 200 * NS + 40_490_411_954},
            {'elapsed_ns': 350 * NS + 27_382, 'sample_finished_elapsed_ns': 350 * NS + 11_622_069},
        ]
        X.storage_process_observation_binding(samples, driver, origin, lifecycle, w07=cap)
        # More than one observation may finish after cutoff before closure.
        extended = samples + [{'elapsed_ns': 350 * NS + 12_000_000,
            'sample_finished_elapsed_ns': 350 * NS + 13_000_000}]
        X.storage_process_observation_binding(extended, driver, origin, lifecycle, w07=cap)
        with self.assertRaisesRegex(X.Failure, '^STORAGE_PROCESS_ORIGIN_BINDING$'):
            X.storage_process_observation_binding(samples, driver, origin, lifecycle)
        with self.assertRaisesRegex(X.Failure, '^STORAGE_W07_PROCESS_ORIGIN_BINDING$'):
            X.storage_process_observation_binding(samples, driver, origin - NS, lifecycle, w07=cap)

        truncated = copy.deepcopy(samples)
        truncated[-1] = {'elapsed_ns': 350 * NS - 1_000_000,
            'sample_finished_elapsed_ns': 350 * NS - 1}
        with self.assertRaisesRegex(X.Failure, '^STORAGE_W07_FIXED_CUTOFF$'):
            X.storage_process_observation_binding(truncated, driver, origin, lifecycle, w07=cap)

        early = copy.deepcopy(value)
        early['events'][4]['event']['at_ns'] = 650 * NS + 10_000_000
        event_path = self.put('w07-fault-event-04.json', early['events'][4]['event'])
        early['events'][4]['sha256'] = X.S.sha(event_path)
        early_cap = self.context(early, lifecycle, retained)
        with self.assertRaisesRegex(X.Failure, '^STORAGE_W07_PROCESS_ORIGIN_BINDING$'):
            X.storage_process_observation_binding(samples, driver, origin, lifecycle, w07=early_cap)

    def test_w07_authentic_generations_select_originals_and_include_restart_cost(self):
        value, lifecycle, retained = self.generation_fixture()
        cap = self.context(value, lifecycle, retained)
        self.assertEqual([r['pid'] for r in X.w07_original_rows(cap, lifecycle, 'node')], [700,701,702,703])
        result = X.task_io_scopes(lifecycle, dict(status='PASS', driver_exit_code=0, owned_network_children=retained), w07=cap)
        self.assertEqual(result['schema'], 'cec-w07-task-io-scope-totals-v1')
        self.assertEqual(result['per_validator'][3]['node_rusage']['user_cpu_usec'], 8)
        self.assertIn('post-measurement restart', result['scope'])
        with self.assertRaisesRegex(X.Failure, 'ACCOUNTING_PRIMARY_BRANCH_CENSUS'):
            X.task_io_scopes(lifecycle, dict(status='PASS', driver_exit_code=0, owned_network_children=retained))

    def test_w07_requires_validated_context_and_unchanged_lifecycle(self):
        value, lifecycle, retained = self.generation_fixture()
        cap = self.context(value, lifecycle, retained)
        with self.assertRaisesRegex(X.Failure, 'W07_EXPORT_CONTEXT'):
            X.w07_context(True)
        changed = copy.deepcopy(lifecycle); changed['direct_children'][0]['pid'] += 1
        with self.assertRaisesRegex(X.Failure, 'W07_EXPORT_LIFECYCLE_CHANGED'):
            X.w07_context(cap, changed)

    def test_w07_raw_event_and_generation_tampering_refused(self):
        value, lifecycle, retained = self.generation_fixture()
        for field, replacement in (('pid', 99999), ('generation', 1), ('lifecycle_index', 1)):
            changed = copy.deepcopy(value); changed['generations'][0][field] = replacement
            with self.subTest(field=field), self.assertRaises(X.S.Failure):
                self.context(changed, lifecycle, retained)
        self.put('w07-fault-event-00.json', {'changed': True})
        with self.assertRaisesRegex(X.S.Failure, 'W07_OFFLINE_EVENT_HASH'):
            self.context(value, lifecycle, retained)

    def test_w07_public_event_projection_rejects_private_and_restart_claims(self):
        value, _, _ = self.generation_fixture()
        result = X.w07_event_projection(value['events'][0]['event'])
        self.assertEqual(set(result['warmup']), {'sha256'})
        changed = copy.deepcopy(value['events'][0]['event']); changed['private_path'] = 'never-export'
        with self.assertRaises(X.Failure): X.w07_event_projection(changed)
        changed = copy.deepcopy(value['events'][5]['event']); changed['excluded_from_measurement'] = False
        with self.assertRaises(X.Failure): X.w07_event_projection(changed)

    def test_w07_terminal_wait_join_never_zero_fills(self):
        value, lifecycle, retained = self.generation_fixture()
        cap = self.context(value, lifecycle, retained)
        terminal = X.S.w07_terminal(cap, 'node')
        self.assertIsNone(terminal['sample'])
        self.assertEqual(X.S.validate_w07_terminal(terminal, cap, 'node', 500*NS), terminal)
        changed = copy.deepcopy(terminal); changed['pid'] += 1
        with self.assertRaises(X.S.Failure): X.S.validate_w07_terminal(changed, cap, 'node', 500*NS)
        with self.assertRaises(X.S.Failure): X.S.validate_w07_terminal(terminal, cap, 'node', 450*NS)

    def test_w07_main_passes_exact_validated_plan_to_shared_freeze_loader(self):
        # Execute the real main call path, stopping at the freeze boundary.
        # External run/service adapters are inert; plan read, digest and
        # validate_concurrent_plan execute unchanged. This is not bootstrap or
        # a real frozen-binary qualification.
        for mode in ('cec', 'bft-control'):
            for kind in ('real_wallet', 'consensus_only'):
                run, directory, supervisor, freezes, *_ = self.fixture(mode=mode, kind=kind, bounded=(6, 5000, 120))
                run.lock = lambda _: contextlib.nullcontext()
                wrapper_path = directory / 'private/concurrent-plan.json'
                wrapper = X.S.read_json(wrapper_path, private=True)
                wrapper.update(schema='cec-concurrent-load-plan-v3', offered_interval_ms=30000,
                    w07_barrier=dict(schema='cec-w07-driver-barrier-v1', socket_path='/public-w07/held.sock',
                        supervisor_pid=110, supervisor_start_ticks=100,
                        supervisor_executable_sha256='f'*64, hold_timeout_seconds=60))
                self.put(wrapper_path, wrapper)
                supervisor['plans']['wrapper_sha256'] = X.S.sha(wrapper_path)
                descriptor = self.put('driver-public.json', {'schema': 'PUBLIC_DRIVER_FREEZE'})
                network = self.put('network-public.json', {'schema': 'PUBLIC_NETWORK_FREEZE'})
                compiled_path = self.base / 'PUBLIC_COMPILED_DRIVER_NEVER_EXECUTED'
                freezes.update(driver_freeze_sha256=X.S.sha(descriptor), network_freeze_sha256=X.S.sha(network))
                supervisor.update(run_id=RUN_ID, manifest_sha256=legacy.HASH, mode=mode, freezes=freezes)
                supervisor['resource_contract_before']['unit'] = 'cec-public-nonexistent.service'
                self.put(directory / 'result.json', supervisor)
                self.put(directory / 'closeout.json', dict(schema='cec-concurrent-closeout-v1', status='PASS',
                    supervisor_result_status='PASS', run_id=RUN_ID, cgroup_io_mode='required',
                    lifecycle_accounting_complete=True, resource_accounting_disposition='MATCHING_LIFECYCLE_ACCOUNTING',
                    result_sha256=X.S.sha(directory / 'result.json')))
                args = SimpleNamespace(action='prepare', run_dir=run.path, driver_freeze=descriptor,
                    network_freeze=network, name='public', candidate_name='public', base_report=None,
                    execution='concurrent', recovery_authority=None, privacy_authority=None)
                def freeze_boundary(received, same_run, schema, **kwargs):
                    self.assertIs(received, args); self.assertIs(same_run, run)
                    self.assertEqual(schema, 'cec-concurrent-load-plan-v3')
                    self.assertEqual(kwargs, {'concurrent_plan': wrapper})
                    self.assertEqual(received.driver, compiled_path)
                    raise X.Failure('PUBLIC_STOP_AT_W07_FREEZE_BOUNDARY')
                with patch.object(X.argparse.ArgumentParser, 'parse_args', return_value=args), \
                     patch.object(X.S, 'load_lifecycle', return_value=None), \
                     patch.object(X.S, 'load_reviewed_run', return_value=(None, run)), \
                     patch.object(X.S, 'systemd_properties', return_value={}), \
                     patch.object(X.S, 'stopped_unit'), \
                     patch.object(X.S, 'resolve_driver_freeze', return_value=(
                         {'binaries': {'driver': {'path': str(compiled_path)}}}, {}, {})), \
                     patch.object(X.S, 'validate_concurrent_plan', wraps=X.S.validate_concurrent_plan) as plan_check, \
                     patch.object(X.S, 'load_freezes', side_effect=freeze_boundary) as loader:
                    previous_umask = os.umask(0o077)
                    try:
                        with self.assertRaisesRegex(X.Failure, '^PUBLIC_STOP_AT_W07_FREEZE_BOUNDARY$'):
                            X.main()
                        plan_check.assert_called_once_with(wrapper)
                        loader.assert_called_once_with(args, run, wrapper['schema'], concurrent_plan=wrapper)
                        loader.reset_mock()
                        changed = copy.deepcopy(wrapper); changed['measured_actions'] = 60
                        self.put(wrapper_path, changed)
                        with self.assertRaisesRegex(X.S.Failure, '^W07_BARRIER_SCHEDULE$'): X.main()
                        loader.assert_not_called()
                        changed = copy.deepcopy(wrapper); changed['w07_barrier']['hold_timeout_seconds'] = 61
                        self.put(wrapper_path, changed)
                        with self.assertRaisesRegex(X.Failure, '^PRIVATE_PLAN_CHANGED$'): X.main()
                        loader.assert_not_called()
                    finally:
                        os.umask(previous_umask)

    def test_w07_setup_requires_all_thirteen_distinct_recipient_checks(self):
        value, lifecycle, retained = self.generation_fixture()
        cap = self.context(value, lifecycle, retained)
        checks = ([{'phase': 'before_warmup', 'representative_index': i} for i in range(7)]
            + [{'phase': 'after_warmup', 'representative_index': i} for i in range(1, 7)])
        for kind in ('real_wallet', 'consensus_only'):
            fixture = self.fixture(kind=kind, bounded=(6, 5000, 120))
            trace, setup = copy.deepcopy(fixture[4]), copy.deepcopy(fixture[5])
            trace['schema'] = 'cec-concurrent-load-trace-v3'
            setup['schema'] = 'cec-concurrent-load-setup-v2'
            del setup['initial_empty_wallet_checks']
            setup['recipient_empty_checks'] = checks
            projected = X.setup_projection(setup, trace, w07=cap)
            self.assertEqual(projected['recipient_empty_checks'], checks)
            self.assertEqual(len(projected['consensus_only_preparation']), 6 if kind == 'consensus_only' else 0)
            with self.assertRaises(X.Failure): X.setup_projection(setup, trace)
            changed = copy.deepcopy(setup); changed['recipient_empty_checks'].pop()
            with self.assertRaises(X.Failure): X.setup_projection(changed, trace, w07=cap)

    def test_w07_shared_dispatch_joins_ancestry_identity_and_arm_clock(self):
        value, lifecycle, retained = self.generation_fixture()
        cap = self.context(value, lifecycle, retained)
        ready = dict(concurrent_plan_sha256='d'*64, driver={'pid': 850, 'start_ticks': 300},
            clock_bridge={'rust_relative_marker_ns': 0, 'monotonic_after_ns': 0})
        release = dict(ready_sha256='e'*64, received_monotonic_ns=501*NS)
        barrier = dict(supervisor_pid=110, supervisor_start_ticks=100, supervisor_executable_sha256='f'*64)
        dispatch = dict(schema='cec-w07-dispatch-v1', run_id=RUN_ID, mode='cec',
            ready_sha256='e'*64, plan_sha256='d'*64, driver=ready['driver'],
            retained_parent=dict(pid=708, start_ticks=108, lifecycle_index=8),
            supervisor=dict(pid=110, start_ticks=100, executable_sha256='f'*64),
            ancestry=[dict(pid=850, start_ticks=300, parent_pid=708), dict(pid=708, start_ticks=108, parent_pid=110)],
            command=dict(schema='cec-w07-driver-barrier-v1', command='release', ready_sha256='e'*64, start_monotonic_ns=500*NS),
            sent_monotonic_ns=500*NS+1, finished_monotonic_ns=500*NS+2)
        path = self.put('w07-dispatch.json', dispatch)
        def validate():
            return X.S.validate_w07_dispatch(self.base, {'w07_barrier': barrier}, ready, release,
                {'finished_ns': 649*NS}, cap)
        self.assertEqual(validate(), X.S.sha(path))
        for mutation in ('ancestry', 'identity', 'clock', 'cutoff'):
            changed = copy.deepcopy(dispatch)
            if mutation == 'ancestry': changed['ancestry'][0]['parent_pid'] = 999
            if mutation == 'identity': changed['retained_parent']['start_ticks'] = 999
            if mutation == 'clock': changed['sent_monotonic_ns'] = 499*NS
            if mutation == 'cutoff': changed['command']['start_monotonic_ns'] += NS
            self.put('w07-dispatch.json', changed)
            with self.subTest(mutation=mutation), self.assertRaises(X.S.Failure): validate()

    def test_w07_shared_closure_recomputes_validation_and_fixed_cutoff(self):
        value, lifecycle, retained = self.generation_fixture()
        validation = dict(trace_sha256='b'*64, summary_sha256='c'*64,
            v3={'resources_sha256': value['events'][4]['event']['terminal_resources']['sha256']})
        census = dict(schema='cec-w07-measured-census-v1', run_id=RUN_ID, mode='cec',
            measurement_cutoff_ns=650*NS, trace_sha256='b'*64, summary_sha256='c'*64,
            resources_sha256=validation['v3']['resources_sha256'], validation=validation)
        census_path = self.put('census.json', census)
        value['events'][4]['event']['census']['sha256'] = X.S.sha(census_path)
        event_path = self.put('w07-fault-event-04.json', value['events'][4]['event'])
        value['events'][4]['sha256'] = X.S.sha(event_path)
        self.put('driver/trace.json', dict(clock_bridge={'monotonic_before_ns': 0,
            'rust_relative_marker_ns': 0}, finished_ns=649*NS))
        cap = self.context(value, lifecycle, retained)
        self.assertEqual(X.S.validate_w07_closure(self.base, validation, cap), census)
        for key in ('measurement_cutoff_ns', 'trace_sha256', 'validation'):
            changed = copy.deepcopy(census)
            changed[key] = 651*NS if key == 'measurement_cutoff_ns' else 'd'*64 if key == 'trace_sha256' else {}
            self.put('census.json', changed)
            with self.subTest(key=key), self.assertRaises(X.S.Failure):
                X.S.validate_w07_closure(self.base, validation, cap)

    def test_w07_summary_keeps_release_lag_null_cost_and_censored_http(self):
        value, lifecycle, retained = self.generation_fixture()
        cap = self.context(value, lifecycle, retained)
        trace, resources, _, _ = self.v3_projection_fixture()
        trace['actions'] = trace['actions'][:6]
        trace.update(kind='real_wallet', finished_ns=trace['global_drain_deadline_ns'] + NS,
            role_phases=[], w07_release={'release_lag_ns': 2000000})
        resources.update(lifecycle_task_io=lifecycle, whole_service_cpu_seconds_delta=123)
        for row in trace['actions']:
            row.update(commands=[], observer_turns=[], phases=[])
        # A scheduled row never offered, a rejected queue row, and a censored
        # HTTP remain distinct observations rather than successful zeroes.
        trace['actions'][0].update(offered_ns=None, enqueue_bracket=None, dequeued_ns=None, http={}, marks={}, outcome='TIMED_OUT')
        trace['actions'][1].update(dequeued_ns=None, http={}, marks={}, outcome='CLIENT_QUEUE_FULL')
        trace['actions'][1]['enqueue_bracket'][2] = False
        trace['actions'][2]['http']['0'].update(finished_ns=None, admitted=None)
        trace['actions'][2].update(marks={}, outcome='TIMED_OUT')
        manifest = dict(run_id=RUN_ID, mode='cec', config_hash_hex='a'*64,
            profile_id_hex='b'*64, engine_genesis_sha256='c'*64)
        result, companion = X.aggregate(trace, {'consensus_only_preparation': []}, resources, manifest, w07=cap)
        self.assertEqual(companion['schema'], 'cec-w07-experiment-summary-v1')
        self.assertIsNone(result['resources']['cpu_seconds'])
        self.assertIsNone(companion['measured_resource_cost'])
        self.assertIsNone(companion['sampled_saturation'])
        self.assertEqual(companion['w07_release']['release_lag_ns'], 2000000)
        self.assertEqual(companion['arrivals']['accepted_enqueues'], 4)
        self.assertEqual(companion['drain']['unresolved'], 1)
        self.assertEqual(companion['client_backlog_observations'][-1]['offered_not_dequeued'], 0)
        self.assertEqual(companion['intervals']['eligible_observation_end_ns'], trace['global_drain_deadline_ns'])
        self.assertEqual(set(result['evidence_paths']), X.W07_PAYLOADS - {'benchmark-result.json'})

    def test_w07_scan_population_and_explicit_payload_set(self):
        names = [f'{role}{i:02}' for i in range(7) for role in ('s','r')]
        self.assertEqual(X.w07_wallet_scan_groups(names, 6), [14])
        self.assertEqual(X.export_payloads('concurrent', w07=True), X.PAYLOADS | {'w07.json'})
        self.assertEqual(X.export_payloads('concurrent'), X.PAYLOADS)
        with self.assertRaises(X.Failure): X.w07_wallet_scan_groups(names[:-1], 6)


def suite():
    names = [name for name in W07ExportContract.__dict__ if name.startswith('test_w07_')]
    names += ['test_cli_resolves_compiled_parent_before_projecting_reused_driver',
        'test_v3_interval_populations_partition_censored_and_late_responses',
        'test_v3_censored_http_cannot_claim_admission',
        'test_v3_common_clock_saturation_and_boundary_ambiguity_are_distinct',
        'test_v3_pressure_requires_tx_join_and_drain_endpoints_stay_separate',
        'test_lifecycle_parent_total_and_disjoint_branch_scopes_are_not_added_twice',
        'test_lifecycle_mutated_counters_units_terminals_and_double_counted_total_reject',
        'test_native_v5_keeps_sixteen_intervals_and_separate_recomputed_counts',
        'test_native_retained_engine_argv_history_handle_and_lifetime_joins',
        'test_native_unknown_fields_and_untrusted_strings_never_enter_projection',
        'test_v6_network_accounting_is_sanitized_and_context_bound',
        'test_ram_only_property_and_each_kernel_snapshot_are_mandatory']
    return unittest.TestSuite(W07ExportContract(name) for name in names)


if __name__ == '__main__':
    result = unittest.TextTestRunner(verbosity=2).run(suite())
    raise SystemExit(not result.wasSuccessful())
