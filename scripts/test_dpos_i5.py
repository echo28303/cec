#!/usr/bin/env python3
"""Cheap deterministic I5 preflight checks; no proof or native execution."""
import importlib.util
import ast
from pathlib import Path
import tempfile
import unittest
from unittest import mock
import contextlib
import io
import sys

spec = importlib.util.spec_from_file_location('dpos_i5', Path(__file__).with_name('dpos-i5.py'))
driver = importlib.util.module_from_spec(spec)
spec.loader.exec_module(driver)


class PlanTests(unittest.TestCase):
    def test_cold_node_observation_requires_stopped_prefix_and_real_abci_before_engine(self):
        class Run:
            manifest={'validators':[{'abci_address':'127.0.0.1:12345'}]}
            def __init__(self, active=False): self.calls=[];self.active=active
            def lock(self): return contextlib.nullcontext()
            def require_reference_signing(self): self.calls.append('signing-check')
            def processes(self): return [{'existing':True}] if self.active else []
            def check_process(self, record): return True
            def enforce_workload_envelope(self): self.calls.append('cpu-envelope')
            def _prepare_s28_node(self, records): self.calls.append('prepare-original-node')
            def native_preflight(self, operator): self.calls.append('native-guard')
            def spawn(self, operator, kind, records):
                self.calls.append('spawn-'+kind)
                return {'pid':12345,'start_ticks':'42'}
        previous=driver.ROOT
        try:
            with tempfile.TemporaryDirectory() as temporary:
                driver.ROOT=Path(temporary).resolve()
                run=Run()
                with mock.patch.object(driver,'cold_node_sample',return_value={'cpu_ticks':1}), mock.patch.object(driver.socket,'create_connection',return_value=contextlib.nullcontext()) as port:
                    driver.observe_retained_cold_node(run)
                self.assertEqual(run.calls,['signing-check','cpu-envelope','prepare-original-node','native-guard','spawn-node'])
                port.assert_called_once()
                result=driver.read_json(driver.ROOT/'native-coldstart-observation-result-01.json')
                self.assertEqual(result['status'],'ORIGINAL_ABCI_SOCKET_OPEN')
                self.assertEqual(result['watchdog_seconds'],300)
                self.assertFalse(result['engine_started_during_observation'])
                self.assertFalse(result['financial_service_proof_height_limits_changed'])
                active=Run(active=True)
                with self.assertRaisesRegex(driver.Refused,'COLD_NODE_REQUIRES_STOPPED_PREFIX'):
                    driver.observe_retained_cold_node(active)
                self.assertEqual(active.calls,['signing-check'])
        finally: driver.ROOT=previous

    def test_recovered_action_reaches_only_its_distinct_dispatch(self):
        args = ['dpos-i5.py', 'resume-r1-recovered', '--artifact-build', 'component-test']
        with mock.patch.object(sys, 'argv', args), mock.patch.object(driver, 'continue_r1_recovered', return_value={'component': True}) as action, contextlib.redirect_stdout(io.StringIO()):
            driver.main()
        action.assert_called_once()
        with mock.patch.object(sys, 'argv', ['dpos-i5.py', 'resume-r1-unsealed', '--artifact-build', 'component-test']), mock.patch.object(driver, 'continue_r1_unsealed', return_value={'component': True}) as unsealed, contextlib.redirect_stdout(io.StringIO()):
            driver.main()
        unsealed.assert_called_once()
        with mock.patch.object(sys, 'argv', ['dpos-i5.py', 'resume-r1-coldstart', '--artifact-build', 'component-test']), mock.patch.object(driver, 'continue_r1_unsealed', return_value={'component': True}) as cold, contextlib.redirect_stdout(io.StringIO()):
            driver.main()
        self.assertTrue(cold.call_args.kwargs['coldstart'])
        with mock.patch.object(sys, 'argv', ['dpos-i5.py', 'resume-r1-terminal', '--artifact-build', 'component-test']), mock.patch.object(driver, 'continue_r1_unsealed', return_value={'component': True}) as terminal, contextlib.redirect_stdout(io.StringIO()):
            driver.main()
        self.assertTrue(terminal.call_args.kwargs['coldstart'])
        self.assertTrue(terminal.call_args.kwargs['terminal'])
        with mock.patch.object(sys, 'argv', ['dpos-i5.py', 'resume-r1-wallet-boundary', '--artifact-build', 'component-test']), mock.patch.object(driver, 'continue_r1_wallet_boundary', return_value={'component': True}) as diagnostic, contextlib.redirect_stdout(io.StringIO()):
            driver.main()
        diagnostic.assert_called_once()

    def test_reused_restored_snapshot_prefetches_same_height_with_corrected_owner(self):
        class Capture:
            def __init__(self):
                self.calls = []
            def call(self, label, argv, timeout):
                self.calls.append((label, argv))
                if label == 'owner-status':
                    driver.save(argv[-1], {'status': 'component-only'})
                return {'height': 459} if label == 'claim-sync' else {}
        previous = driver.ROOT
        try:
            with tempfile.TemporaryDirectory() as temporary:
                driver.ROOT = Path(temporary).resolve()
                (driver.ROOT/'captures').mkdir()
                capture = Capture()
                journey = driver.Journey(capture, None, None,
                    {'wallet': {'path': '/unchanged-journey'}, 'provider': {'path': '/unchanged-client'}}, claim_wallet={'path': '/corrected-owner'})
                journey.restored_config = driver.ROOT/'restored-config.json'
                journey.counter = 19
                journey.phase('status', restored=True, height=459)
                self.assertEqual([row[0] for row in capture.calls], ['claim-sync', 'owner-status'])
                self.assertEqual([row[1][0] for row in capture.calls], ['/corrected-owner', '/unchanged-journey'])
                self.assertEqual(driver.read_json(driver.ROOT/'captures/claim-input-020.json'), {'op': 'sync', 'height': 459})
                self.assertEqual(driver.read_json(driver.ROOT/'captures/journey-input-021.json')['height'], 459)
                journey.restored_config = None
                with self.assertRaisesRegex(driver.Refused, 'R1_RESTORED_CONFIG_BEFORE_SNAPSHOT'):
                    journey.phase('send', restored=True, height=460)
                self.assertEqual(len(capture.calls), 2)
        finally:
            driver.ROOT = previous

    def test_recovered_provider_label_is_exact_and_resume_only(self):
        # A diagnosed missing allowlist entry must fail before native startup.
        # No service is opened: only the controller's actual plan/label seam runs.
        class Capture:
            def __init__(self):
                self.labels = []
            def spawn(self, label, argv):
                self.labels.append(label)
                return None
        previous = driver.ROOT
        try:
            with tempfile.TemporaryDirectory() as temporary:
                driver.ROOT = Path(temporary).resolve()
                capture = Capture()
                roles = {'wallet': {'path': '/unused-wallet'},
                         'provider': {'path': '/unused-provider'},
                         'archive': {'path': '/unused-archive', 'sha256_hex': '01'*32}}
                journey = driver.Journey(capture, None, None, roles)
                journey.until = lambda *args: None
                journey.providers()
                (driver.ROOT/'provider-setup-plan').write_bytes((driver.ROOT/'provider-plan').read_bytes())
                journey.providers(resume=True, label='providers-r1-recovered')
                journey.provider_server = {'path': '/corrected-server'}
                journey.providers(resume=True, label='providers-r1-unsealed')
                journey.providers(resume=True, label='providers-r1-coldstart')
                journey.providers(resume=True, label='providers-r1-terminal')
                journey.providers(resume=True, label='providers-r1-wallet-boundary')
                self.assertEqual(capture.labels, ['providers', 'providers-r1-recovered', 'providers-r1-unsealed', 'providers-r1-coldstart', 'providers-r1-terminal', 'providers-r1-wallet-boundary'])
                with self.assertRaisesRegex(driver.Refused, 'EXACT_PROVIDER_CAPTURE_LABEL'):
                    journey.providers(resume=True, label='providers-r1-unreviewed')
                self.assertEqual(len(capture.labels), 6)
        finally:
            driver.ROOT = previous

    def test_wallet_boundary_keeps_closed049_and_stopped21_guard(self):
        labels = {f'{i:03}-older' for i in range(1, 46)} | {
            '046-owner-config', '047-claim-sync', '048-claim-confirm', '049-claim-sync',
            'providers', 'providers-r1-successor', 'providers-r1-startup', 'providers-r1-entry',
            'providers-r1-history', 'providers-r1-published', 'providers-r1-recovered',
            'providers-r1-coldstart', 'providers-r1-terminal'}
        outcome = {'automatic_retry_authorized': False, 'cleanup_errors': [],
            'error': 'PHASE_FAILED_SEE_PRIVATE_CAPTURE', 'native_stop': {'history_preserved': True,
            'process_records': 21, 'run_id': 'c722be6738b24f25ab61583bb9d8d6f1', 'status': 'STOPPED'},
            'owned_children': [{'exit_code': 0, 'pid': 3225311}], 'real_clock_error': None,
            'retained_same_journey': True, 'success': False}
        driver._validate_wallet_boundary_prefix(labels, outcome)
        for wrong in [labels | {'050-owner-config'}, labels-{'048-claim-confirm'},
                      labels | {'providers-r1-unreviewed'}]:
            with self.assertRaises(driver.Refused): driver._validate_wallet_boundary_prefix(wrong, outcome)
        for wrong in [{**outcome, 'cleanup_errors': ['uncertain']},
                      {**outcome, 'native_stop': {**outcome['native_stop'], 'process_records': 22}},
                      {**outcome, 'native_stop': {**outcome['native_stop'], 'status': 'RUNNING'}}]:
            with self.assertRaises(driver.Refused): driver._validate_wallet_boundary_prefix(labels, wrong)
        with self.assertRaisesRegex(driver.Refused, 'EXACT_OBSERVED_STARTUP_SLOT'):
            driver.observe_retained_cold_node(None, observation='03')
        with self.assertRaisesRegex(driver.Refused, 'EXACT_OBSERVED_STARTUP_SLOT'):
            driver.observe_retained_cold_node(None, observation='04', wallet_boundary=True)

    def test_wallet_boundary_runs_two_syncs_then_stops_without_financial_commands(self):
        class Run:
            def enforce_workload_envelope(self): pass
            def start(self): pass
        class Journey:
            fail = False
            def __init__(self, *args, **kwargs): self.calls=[]; instances.append(self)
            def height(self): return 1385
            def until(self, action, predicate, code): self.assertion = predicate(action())
            def clock(self, **kwargs): self.clock_options = kwargs
            def providers(self, **kwargs): self.provider_options = kwargs
            def phase(self, stage, **kwargs):
                self.calls.append((stage, kwargs)); return {}, driver.ROOT/'config'
            def owner(self, config, command):
                self.calls.append(dict(command))
                if self.fail and command['height'] == 1766: raise driver.Refused('COMPONENT_BOUNDARY_FAILURE')
                return {'height': command['height']}
        previous = driver.ROOT
        try:
            for fail in [False, True]:
                with tempfile.TemporaryDirectory() as temporary:
                    driver.ROOT=Path(temporary).resolve(); instances=[]; Journey.fail=fail
                    selection={'run_id':'component','journey_roles':{},'claim_wallet':{},'provider_server':{}}
                    with mock.patch.object(driver,'prepare_r1_wallet_boundary',return_value=(selection,None,Run())), mock.patch.object(driver,'Journey',Journey), mock.patch.object(driver,'observe_retained_cold_node') as observed, mock.patch.object(driver,'stop_owned_journey') as stopped:
                        if fail:
                            with self.assertRaisesRegex(driver.Refused,'COMPONENT_BOUNDARY_FAILURE'):
                                driver.continue_r1_wallet_boundary(None)
                        else:
                            self.assertFalse(driver.continue_r1_wallet_boundary(None)['native_acceptance_claimed'])
                        observed.assert_called_once_with(mock.ANY, observation='03', wallet_boundary=True)
                        self.assertEqual(stopped.call_args.args[2], not fail)
                        self.assertEqual(instances[0].calls, [('config', {'restored':True,'height':1385}),
                            {'op':'sync','height':1385}, {'op':'sync','height':1766}])
                        self.assertEqual(instances[0].provider_options, {'resume':True,'label':'providers-r1-wallet-boundary'})
                        with self.assertRaises(FileExistsError): driver.continue_r1_wallet_boundary(None)
        finally: driver.ROOT=previous

    def test_real_partition_and_fractional_request(self):
        plan = driver.journey_plan()
        amounts = plan['genesis_atoms']
        self.assertEqual(sum(amounts[name] for name in
                             ('liquid', 'operator_self_bond', 'delegator_bond', 'locked')),
                         amounts['issued'])
        self.assertEqual(amounts['issued']+amounts['future_unissued'], 10**15)
        self.assertEqual(int(plan['exit']['requested_units']),
                         amounts['delegator_bond']*4096//2+1)
        self.assertEqual(plan['native']['epoch_blocks'], 240)
        self.assertEqual(plan['onward']['fee_atoms'], 7)
        self.assertEqual(plan['native']['maximum_height'], 4096)

    def test_window_order_ratio_and_production_ceiling(self):
        for scale in (1, 600, 86400):
            timing = driver.windows(scale)
            self.assertEqual(list(timing.values()), [5*scale, 6*scale, 7*scale])
        for invalid in (False, 0, -1, 86401, 1.0, '600'):
            with self.assertRaises(driver.Refused):
                driver.windows(invalid)

    def test_read_input_refuses_duplicate_fields_and_symlink(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            path = root/'input.json'
            path.write_text('{"x":1,"x":2}')
            with self.assertRaisesRegex(driver.Refused, 'DUPLICATE_JSON_FIELD'):
                driver.read_json(path)
            path.write_text('{"x":1}')
            alias = root/'alias.json'
            alias.symlink_to(path)
            with self.assertRaisesRegex(driver.Refused, 'CANONICAL_INPUT_REQUIRED'):
                driver.read_json(alias)

    def test_existing_journey_refuses_before_artifact_access(self):
        previous = driver.ROOT
        try:
            with tempfile.TemporaryDirectory() as temporary:
                driver.ROOT = Path(temporary)
                with self.assertRaisesRegex(driver.Refused, 'ONE_FRESH_JOURNEY_ROOT_REQUIRED'):
                    driver.preflight('irrelevant')
        finally:
            driver.ROOT = previous

    def test_r1_consumed_allowance_refuses_before_artifact_access(self):
        previous_root, previous_consumed = driver.ROOT, driver.R1_CONSUMED
        try:
            with tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary).resolve()
                driver.ROOT = root/'absent-fresh-fixture'
                driver.R1_CONSUMED = root/'consumed'
                driver.R1_CONSUMED.write_text('{}')
                with self.assertRaisesRegex(driver.Refused, 'ONE_R1_FIXTURE_ALLOWANCE_ALREADY_CONSUMED'):
                    driver.preflight('irrelevant')
        finally:
            driver.ROOT, driver.R1_CONSUMED = previous_root, previous_consumed

    def test_r1_has_one_distinct_exact_root(self):
        self.assertEqual(driver.ROOT.name, 'run-r1-01')
        self.assertEqual(driver.ROOT.parent, driver.CHECKOUT/'.local/CEC-DPoS/S04-I5')
        self.assertEqual(driver.journey_plan()['native']['maximum_height'], 4096)

    def test_r1_pristine_completion_refuses_foreign_or_entered_prefix(self):
        lab = driver.load_lab()
        sentinel = {'schema': 'cec-lab-run-v0', 'run_id': lab._R1_PRISTINE_RUN_ID,
                    'canonical_path': str(driver.ROOT/'native')}
        names = {name.split('/', 1)[0] for name in lab._R1_PRISTINE_HASHES} | lab._R1_PRISTINE_DIRS
        empty = {'validators', 'metrics', 'evidence', 'native-signing-guards'}
        lab._validate_r1_pristine_shape(sentinel, names, empty)
        for altered in [names | {'FINANCIAL-INITIALIZATION-ENTERED.json'}, names-{'INIT-FAILED.json'}]:
            with self.assertRaises(lab.LabError):
                lab._validate_r1_pristine_shape(sentinel, altered, empty)
        with self.assertRaises(lab.LabError):
            lab._validate_r1_pristine_shape(sentinel, names, empty-{'validators'})
        with self.assertRaises(lab.LabError):
            lab._validate_r1_pristine_shape({**sentinel, 'run_id': 'foreign'}, names, empty)

    def test_all_live_i5_initializer_guards_name_the_current_root(self):
        tree = ast.parse((driver.CHECKOUT/'scripts/cec-lab').read_text())
        functions = [node for node in tree.body if isinstance(node, ast.FunctionDef)
                     and node.name in ('initialize', '_initialize_remaining')]
        self.assertEqual(len(functions), 2)
        for function in functions:
            paths = {node.value for node in ast.walk(function) if isinstance(node, ast.Constant)
                     and isinstance(node.value, str) and '/CEC-DPoS/S04-I5/' in node.value}
            self.assertEqual(paths, {'.local/CEC-DPoS/S04-I5/run-r1-01/native'})

    def test_r1_postfence_continuation_refuses_later_or_uncertain_publication(self):
        labels = {'providers'} | {f'{n:03}-{label}' for n, label in enumerate((
            'identities', 'compiled-profile', 'initialize', 'r1-preprovision-completion', 'owner-create',
            'owner-protect', 'owner-contacts', 'owner-config', 'claim-adopt', 'claim-prove', 'claim-submit',
            'claim-sync', 'claim-confirm', 'claim-request', 'claim-prove', 'claim-submit', 'owner-inventory',
            'owner-restore'), 1)}
        pending = driver._R1_PENDING_NAMES
        driver._validate_r1_postfence_shape(labels, pending, [True]*8)
        for changed in (labels | {'019-owner-resume-restore-r1'}, labels-{'018-owner-restore'}):
            with self.assertRaises(driver.Refused):
                driver._validate_r1_postfence_shape(changed, pending, [True]*8)
        for changed in (pending | {'statement'}, pending | {'committed'}, pending | {'request-0-00'}, pending-{'writer-1'}):
            with self.assertRaises(driver.Refused):
                driver._validate_r1_postfence_shape(labels, changed, [True]*8)
        with self.assertRaises(driver.Refused):
            driver._validate_r1_postfence_shape(labels, pending, [True, False])
        driver._validate_r1_postfence_shape(labels | {'providers-r1-successor'}, pending,
                                          [True]*8, startup_repair=True)
        for changed in (labels, labels | {'providers-r1-successor', 'providers-r1-startup'}):
            with self.assertRaises(driver.Refused):
                driver._validate_r1_postfence_shape(changed, pending, [True]*8, startup_repair=True)
        self.assertNotEqual(driver._r1_continuation_names(False), driver._r1_continuation_names(True))
        driver._validate_r1_postfence_shape(labels | {'providers-r1-successor', 'providers-r1-startup'}, pending,
                                          [True]*8, startup_repair=True, entry_repair=True)
        self.assertNotEqual(driver._r1_continuation_names(True), driver._r1_continuation_names(True, True))
        with self.assertRaises(driver.Refused):
            driver._validate_r1_postfence_shape(labels | {'providers-r1-successor'}, pending,
                                              [True]*8, startup_repair=True, entry_repair=True)
        history_labels = labels | {'providers-r1-successor', 'providers-r1-startup',
                                   'providers-r1-entry', '019-owner-resume-restore-r1'}
        driver._validate_r1_postfence_shape(history_labels, pending, [True]*8,
                                          startup_repair=True, entry_repair=True, history_repair=True)
        with self.assertRaises(driver.Refused):
            driver._validate_r1_postfence_shape(history_labels-{'019-owner-resume-restore-r1'}, pending,
                [True]*8, startup_repair=True, entry_repair=True, history_repair=True)
        self.assertNotEqual(driver._r1_continuation_names(True, True), driver._r1_continuation_names(True, True, True))
        published_labels = history_labels | {'providers-r1-history', '020-owner-resume-restore-r1-history'}
        driver._validate_r1_postfence_shape(published_labels, None, [True]*8,
            startup_repair=True, entry_repair=True, history_repair=True, published_repair=True)
        with self.assertRaises(driver.Refused):
            driver._validate_r1_postfence_shape(published_labels, pending, [True]*8,
                startup_repair=True, entry_repair=True, history_repair=True, published_repair=True)

    def test_r1_clock_keeps_its_original_interval_and_refuses_rewind_or_expiry(self):
        origin = {'unix_seconds': 1793238372, 'source': 'actual system UTC seconds'}
        previous, end = driver._validate_r1_clock(origin, 1793239040, 1793238391, 1793239041)
        self.assertEqual(previous, 1793239040)
        self.assertEqual(end, origin['unix_seconds']+604800-1)
        self.assertLess(end, 1793238391+604800)
        for old, now in [(1793239039, 1793239041), (1793239040, 1793239039),
                         (1793239040, end), (1793239040, end+1)]:
            with self.assertRaises(driver.Refused):
                driver._validate_r1_clock(origin, old, 1793238391, now)
        for changed in ({**origin, 'unix_seconds': 1793209284}, {**origin, 'source': 'reset'}):
            with self.assertRaises(driver.Refused):
                driver._validate_r1_clock(changed, 1793239040, 1793238391, 1793239041)
        with self.assertRaises(driver.Refused):
            driver._validate_r1_clock(origin, 1793239040, 1793238392, 1793239041)
        self.assertEqual(driver._validate_r1_clock(origin, 1793241124, 1793238391, 1793241125,
                                                  startup_repair=True), (1793241124, end))
        with self.assertRaises(driver.Refused):
            driver._validate_r1_clock(origin, 1793241123, 1793238391, 1793241125, startup_repair=True)
        self.assertEqual(driver._validate_r1_clock(origin, 1793253020, 1793238391, 1793253021,
                         startup_repair=True, entry_repair=True), (1793253020, end))
        with self.assertRaises(driver.Refused):
            driver._validate_r1_clock(origin, 1793253019, 1793238391, 1793253021,
                                      startup_repair=True, entry_repair=True)
        self.assertEqual(driver._validate_r1_clock(origin, 1793253929, 1793238391, 1793253930,
            startup_repair=True, entry_repair=True, history_repair=True), (1793253929, end))
        with self.assertRaises(driver.Refused):
            driver._validate_r1_clock(origin, 1793253928, 1793238391, 1793253930,
                startup_repair=True, entry_repair=True, history_repair=True)
        self.assertEqual(driver._validate_r1_clock(origin, 1793255405, 1793238391, 1793255406,
            startup_repair=True, entry_repair=True, history_repair=True, published_repair=True), (1793255405, end))
        with self.assertRaises(driver.Refused):
            driver._validate_r1_clock(origin, 1793255404, 1793238391, 1793255406,
                startup_repair=True, entry_repair=True, history_repair=True, published_repair=True)


if __name__ == '__main__':
    unittest.main()
