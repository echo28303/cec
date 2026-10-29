#!/usr/bin/env python3
"""Focused current I5 controller checks; no identity, proof or native execution."""
import ast
import contextlib
import hashlib
import importlib.util
import io
from pathlib import Path
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock

spec = importlib.util.spec_from_file_location('dpos_i5', Path(__file__).with_name('dpos-i5.py'))
driver = importlib.util.module_from_spec(spec)
spec.loader.exec_module(driver)


class CurrentJourneyTests(unittest.TestCase):
    def test_real_partition_fractional_request_and_unchanged_limits(self):
        plan = driver.journey_plan()
        amounts = plan['genesis_atoms']
        self.assertEqual(sum(amounts[name] for name in
            ('liquid', 'operator_self_bond', 'delegator_bond', 'locked')), amounts['issued'])
        self.assertEqual(amounts['issued']+amounts['future_unissued'], 10**15)
        self.assertEqual(int(plan['exit']['requested_units']), amounts['delegator_bond']*4096//2+1)
        self.assertEqual(plan['native']['epoch_blocks'], 240)
        self.assertEqual(plan['native']['maximum_height'], 4096)
        self.assertEqual(plan['onward'], {'recipient_atoms': 100, 'fee_atoms': 7})
        self.assertEqual(driver.windows(60), {'trust_seconds': 300, 'evidence_seconds': 360, 'unbonding_seconds': 420})
        self.assertEqual(driver.ROOT.name, 'run-r2-01')
        for scale in (False, 0, 1, 59, 61, 86400, 60.0, '60'):
            with self.assertRaisesRegex(driver.Refused, 'OWNER_AUTHORIZED_TIME_WINDOWS'):
                driver.journey_plan(scale)

    def test_current_dispatch_has_no_historical_continuations(self):
        with mock.patch.object(sys, 'argv', ['dpos-i5.py', 'run']), mock.patch.object(driver, 'execute', return_value={}) as run, contextlib.redirect_stdout(io.StringIO()):
            driver.main()
        run.assert_called_once()
        with mock.patch.object(sys, 'argv', ['dpos-i5.py', 'preflight']), mock.patch.object(driver, 'preflight', return_value=({}, None, None, None, None)) as preflight, contextlib.redirect_stdout(io.StringIO()):
            driver.main()
        preflight.assert_called_once()
        with mock.patch.object(sys, 'argv', ['dpos-i5.py', 'resume-r1-terminal']), contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                driver.main()

    def test_json_and_exclusive_input_checks(self):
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
            with self.assertRaises(FileExistsError):
                driver.put(path, b'overwrite')
            self.assertEqual(path.read_text(), '{"x":1}')

    def test_existing_root_or_consumption_refuses_before_artifact_access(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            with mock.patch.object(driver, 'ROOT', root), mock.patch.object(driver, 'artifact_module') as artifacts:
                with self.assertRaisesRegex(driver.Refused, 'ONE_FRESH_JOURNEY_ROOT_REQUIRED'):
                    driver.preflight('runtime', 'workers', Path('/unused'))
                artifacts.assert_not_called()
            marker = root/'consumed'
            marker.write_bytes(b'{}')
            with mock.patch.object(driver, 'ROOT', root/'absent'), mock.patch.object(driver, 'CONSUMED', marker), mock.patch.object(driver, 'artifact_module') as artifacts:
                with self.assertRaisesRegex(driver.Refused, 'ONE_R2_FIXTURE_ALLOWANCE_ALREADY_CONSUMED'):
                    driver.preflight('runtime', 'workers', Path('/unused'))
                artifacts.assert_not_called()

    def test_owner_decision_is_exact_and_has_one_fresh_scope(self):
        decision = {'schema': 'cec-dpos-i5-r2-owner-decision-v1', 'fixture_root': str(driver.ROOT),
            'authorized_fresh_fixtures': 1, 'fixture_allowance_consumed': False, 'fresh_fixture_created': False,
            'repaired_verifier_from_first_enrollment': True, 'loopback_synthetic_only': True,
            'same_profile_quotas_and_native_height_limits': True,
            'time_windows_seconds': {'trust': 300, 'evidence': 360, 'unbonding': 420}}
        with mock.patch.object(driver, 'retained_sha', return_value=driver.OWNER_DECISION_SHA256), mock.patch.object(driver, 'read_json', return_value=decision):
            self.assertEqual(driver.owner_decision(), decision)
            for key, value in [('authorized_fresh_fixtures', 2), ('fresh_fixture_created', True),
                               ('repaired_verifier_from_first_enrollment', False), ('fixture_root', '/old-root')]:
                with mock.patch.object(driver, 'read_json', return_value={**decision, key: value}):
                    with self.assertRaisesRegex(driver.Refused, 'R2_OWNER_DECISION_SCOPE'):
                        driver.owner_decision()
        with mock.patch.object(driver, 'retained_sha', return_value='00'*32), mock.patch.object(driver, 'read_json') as read:
            with self.assertRaisesRegex(driver.Refused, 'EXACT_R2_OWNER_DECISION'):
                driver.owner_decision()
            read.assert_not_called()

    def test_primary_worker_entrypoints_and_actual_provider_probe(self):
        names = {name: name for name in driver.WORKER_ROLES}
        exact = {'provider': 's17-coordinator', 'archive': 's17-archive-owner', 'verifier': 'pndr-archive-verifier'}
        names.update(exact)
        driver.check_entrypoints({'provenance': {'entrypoints': names}}, driver.WORKER_ROLES, exact)
        for changed in [{**names, 'provider': 's12h-coordinator'}, {**names, 'verifier': 'supplemental'},
                        {key: value for key, value in names.items() if key != 'verifier'}]:
            with self.assertRaisesRegex(driver.Refused, 'EXACT_BUILD_ENTRYPOINTS'):
                driver.check_entrypoints({'provenance': {'entrypoints': changed}}, driver.WORKER_ROLES, exact)
        for code, stdout, stderr in [(1, b'', b'S17_MAILBOX_DRIVER FAIL 2\n'),
                                    (1, b'', b'S12H_COORDINATOR FAIL 2\n'), (0, b'', b''),
                                    (1, b'output', b'S17_MAILBOX_DRIVER FAIL 2\n')]:
            with mock.patch.object(driver.subprocess, 'run', return_value=types.SimpleNamespace(returncode=code, stdout=stdout, stderr=stderr)) as probe:
                if stderr == b'S17_MAILBOX_DRIVER FAIL 2\n' and not stdout:
                    driver.check_provider_entrypoint('/immutable/provider')
                else:
                    with self.assertRaisesRegex(driver.Refused, 'CURRENT_PROVIDER_ENTRYPOINT_PROBE'):
                        driver.check_provider_entrypoint('/immutable/provider')
                self.assertEqual(probe.call_args.args[0], ['/immutable/provider'])
                self.assertEqual(probe.call_args.kwargs['stdin'], subprocess.DEVNULL)

    def test_preflight_validates_both_current_builds_before_consumption(self):
        revision = 'ab'*20
        runtime = {'roles': {name: {'sha256': name} for name in driver.RUNTIME_ROLES},
                   'provenance': {'source_revision': revision, 'source_dirty': False,
                                  'entrypoints': {name: name for name in driver.RUNTIME_ROLES}}}
        runtime['provenance']['entrypoints']['wallet'] = 'cec-wallet'
        for role, source in [('driver', driver.CHECKOUT/'scripts/cec-lab'), ('artifact_helper', driver.CHECKOUT/'scripts/cec_artifacts.py')]:
            runtime['roles'][role]['sha256'] = hashlib.sha256(source.read_bytes()).hexdigest()
        workers = {'roles': {name: {'sha256': name} for name in driver.WORKER_ROLES},
                   'provenance': {'source_revision': revision, 'source_dirty': False,
                                  'entrypoints': {name: name for name in driver.WORKER_ROLES}}}
        workers['provenance']['entrypoints'].update(provider='s17-coordinator', archive='s17-archive-owner', verifier='pndr-archive-verifier')
        store = types.SimpleNamespace(root=Path('/media/echo/WD4TB1/privacy_coin/cec/.local/artifact-store'),
            select=mock.Mock(side_effect=[('rt', runtime), ('wk', workers)]), object=lambda sha: Path('/objects')/sha)
        lab = types.SimpleNamespace(reference_guard_candidate=mock.Mock(return_value=(None, {'binary_sha256': 'engine_guard'})))
        with tempfile.TemporaryDirectory() as temporary, contextlib.ExitStack() as held:
            root = Path(temporary).resolve()
            held.enter_context(mock.patch.object(driver, 'ROOT', root/'absent'))
            held.enter_context(mock.patch.object(driver, 'CONSUMED', root/'consumed'))
            held.enter_context(mock.patch.object(driver, 'owner_decision', return_value={'source_baseline': 'base'}))
            held.enter_context(mock.patch.object(driver, 'check_fresh_ancestors'))
            held.enter_context(mock.patch.object(driver.subprocess, 'check_output', side_effect=[b'', revision+'\n']))
            held.enter_context(mock.patch.object(driver.subprocess, 'run', return_value=types.SimpleNamespace(returncode=0)))
            held.enter_context(mock.patch.object(driver, 'artifact_module', return_value=types.SimpleNamespace(Store=lambda create: store)))
            held.enter_context(mock.patch.object(driver, 'load_lab', return_value=lab))
            configuration = held.enter_context(mock.patch.object(driver, 'prospective_configuration', return_value=({}, {'checked': True})))
            probe = held.enter_context(mock.patch.object(driver, 'check_provider_entrypoint'))
            result, *_ = driver.preflight('runtime', 'workers', Path('/guard'))
            self.assertEqual(store.select.call_args_list, [mock.call('runtime'), mock.call('workers')])
            configuration.assert_called_once()
            probe.assert_called_once_with(Path('/objects/provider'))
            self.assertFalse(result['native_started'])
            self.assertEqual(result['proofs_generated'], 0)
            self.assertFalse((root/'absent').exists())
            self.assertFalse((root/'consumed').exists())
            workers['provenance']['source_revision'] = 'foreign'
            store.select.side_effect = [('rt', runtime), ('wk', workers)]
            driver.subprocess.check_output.side_effect = [b'', revision+'\n']
            configuration.reset_mock(); probe.reset_mock()
            with self.assertRaisesRegex(driver.Refused, 'COHERENT_CLEAN_BUILD_SOURCE'):
                driver.preflight('runtime', 'workers', Path('/guard'))
            configuration.assert_not_called(); probe.assert_not_called()

    def test_prospective_plan_uses_compiled_validator_capacity_and_no_identities(self):
        profile = {'dpos_i5_local_profile_hex': '11'*32}
        calls = []
        def validated(generator, sha, path, raw):
            calls.append('validate')
            self.assertEqual(path.read_bytes(), raw)
            value = driver.read_json(path)
            self.assertEqual(len(value['nam_owners']), 4)
            self.assertEqual(value['local']['initializer_proof_threads'], 2)
            self.assertEqual(value['consensus_limits']['max_checkpoint_bytes'], 1048576)
            return value, {}
        lab = types.SimpleNamespace(reference_profile_identity=lambda *args: (profile, {'binary_sha256': 'generator'}, b''),
            validated_local_plan=validated, capacity_report=lambda plan: {'finite': True})
        store = types.SimpleNamespace(object=lambda sha: Path('/objects')/sha)
        import cec_resource_policy
        with mock.patch.object(cec_resource_policy, 'load_policy', return_value={'config_sha256': 'policy'}), mock.patch.object(cec_resource_policy, 'select_threads') as selected, mock.patch.object(cec_resource_policy, 'cpu_envelope', return_value={'selected_cpus': [0, 1]}):
            _, configuration = driver.prospective_configuration(lab, store, {'roles': {'generator': {'sha256': 'generator'}}}, driver.journey_plan())
        self.assertEqual(calls, ['validate'])
        self.assertTrue(configuration['public_placeholder_owners_only'])
        self.assertEqual(configuration['capacity'], {'finite': True})
        selected.assert_called_once_with({'config_sha256': 'policy'}, 'initializer_proof_threads', 2)

    def test_exclusive_decision_bound_consumption_and_gate_refusals(self):
        with tempfile.TemporaryDirectory() as temporary, contextlib.ExitStack() as held:
            checkout = Path(temporary).resolve()
            (checkout/'.local').mkdir()
            root = checkout/'.local/run-r2-01'
            consumed = checkout/'.local/consumed'
            gate_path = checkout/'.local/review'
            held.enter_context(mock.patch.object(driver, 'CHECKOUT', checkout))
            held.enter_context(mock.patch.object(driver, 'ROOT', root))
            held.enter_context(mock.patch.object(driver, 'CONSUMED', consumed))
            held.enter_context(mock.patch.object(driver, 'REVIEW_GATE', gate_path))
            held.enter_context(mock.patch.object(driver, 'owner_decision', return_value={}))
            result = {'source_revision': 'source', 'runtime_build': 'rt', 'worker_build': 'wk',
                      'configuration': {'normalized_template_sha256': 'normalized'}}
            gate = {'schema': 'cec-dpos-i5-r2-reviewed-v1', 'review': 'PASS', 'focused_checks': 'PASS',
                'source_revision': 'source', 'runtime_build': 'rt', 'worker_build': 'wk', 'fixture_root': str(root),
                'owner_decision_sha256': driver.OWNER_DECISION_SHA256,
                'controller_sha256': hashlib.sha256(Path(driver.__file__).read_bytes()).hexdigest(),
                'normalized_template_sha256': 'normalized'}
            for key in ('worker_build', 'owner_decision_sha256', 'controller_sha256', 'normalized_template_sha256'):
                gate_path.write_bytes(driver.encoded({**gate, key: 'foreign'}))
                with self.assertRaisesRegex(driver.Refused, 'FOCUSED_REVIEW_AND_ARTIFACT_GATE'):
                    driver.consume_fixture(result)
                self.assertFalse(consumed.exists())
            gate_path.write_bytes(driver.encoded(gate))
            driver.consume_fixture(result)
            self.assertFalse(root.exists())
            marker = driver.read_json(consumed)
            self.assertEqual(marker['owner_decision_sha256'], driver.OWNER_DECISION_SHA256)
            self.assertEqual(marker['fresh_fixture_allowance_consumed'], 1)
            with self.assertRaises(FileExistsError):
                driver.consume_fixture(result)
            self.assertEqual(driver.read_json(consumed), marker)

    def test_execute_consumes_before_identity_and_always_cleans_owned_processes(self):
        for failed in (False, True):
            with self.subTest(failed=failed), tempfile.TemporaryDirectory() as temporary, contextlib.ExitStack() as held:
                checkout = Path(temporary).resolve(); (checkout/'.local').mkdir()
                root = checkout/'.local/CEC-DPoS/S04-I5/run-r2-01'
                marker = checkout/'.local/consumed'
                held.enter_context(mock.patch.object(driver, 'CHECKOUT', checkout))
                held.enter_context(mock.patch.object(driver, 'ROOT', root))
                calls = []
                class Capture:
                    def call(self, label, argv, timeout):
                        self.assert_marker = marker.exists()
                        if not self.assert_marker: raise AssertionError('identity before consumption')
                        calls.append(label)
                        if label == 'identities': driver.save(root/'identities.json', {})
                    def stop(self): calls.append('children-stopped'); return []
                run = types.SimpleNamespace(enforce_workload_envelope=lambda: calls.append('envelope'),
                    stop=lambda: calls.append('native-stopped') or {'status': 'STOPPED'})
                class Journey:
                    def __init__(self, capture, lab, owned, roles):
                        self.run = owned; self.stop_clock = mock.Mock(); self.clock_thread = None; self.clock_error = None
                    def execute(self):
                        calls.append('execute')
                        if failed: raise driver.Refused('COMPONENT_FAILURE')
                        return {'status': 'COMPONENT_ONLY', 'replay': {'height': 10}}
                result = {'runtime_build': 'rt', 'worker_build': 'wk', 'plan': {}, 'profile': {}}
                roles = {'roles': {'wallet': {'sha256': 'wallet'}}}
                store = types.SimpleNamespace(object=lambda sha: Path('/objects')/sha)
                lab = types.SimpleNamespace(Run=lambda path: run)
                held.enter_context(mock.patch.object(driver, 'preflight', return_value=(result, store, roles, {'roles': {}}, lab)))
                held.enter_context(mock.patch.object(driver, 'consume_fixture', side_effect=lambda selected: driver.put(marker, b'consumed')))
                held.enter_context(mock.patch.object(driver, 'Capture', Capture))
                held.enter_context(mock.patch.object(driver, 'Journey', Journey))
                held.enter_context(mock.patch.object(driver, 'initialization_plan', return_value={}))
                args = types.SimpleNamespace(artifact_build='rt', worker_build='wk', engine_guard_candidate=Path('/guard'), window_scale_seconds=60)
                if failed:
                    with self.assertRaisesRegex(driver.Refused, 'COMPONENT_FAILURE'): driver.execute(args)
                else:
                    driver.execute(args)
                self.assertEqual(calls, ['identities', 'initialize', 'envelope', 'execute', 'native-stopped', 'children-stopped'])
                outcome = driver.read_json(root/'execution-outcome.json')
                self.assertEqual(outcome['success'], not failed)
                self.assertFalse(outcome['automatic_retry_authorized'])

    def test_fresh_clock_ticks_across_restart_and_refuses_rewind_expiry_or_reset(self):
        with tempfile.TemporaryDirectory() as temporary, mock.patch.object(driver, 'ROOT', Path(temporary).resolve()), mock.patch.object(driver.threading, 'Thread'):
            journey = driver.Journey(None, None, None, {})
            with mock.patch.object(driver.time, 'time', return_value=1000): journey.clock()
            origin = (driver.ROOT/'service-origin.json').read_bytes()
            with mock.patch.object(driver.time, 'time', return_value=1005):
                self.assertEqual(journey.advance_clock(1000), 1005)
                journey.check_clock()
            driver.put(driver.ROOT/'funding-origin', (1002).to_bytes(8, 'big'))
            journey.check_funding_origin()
            for now, code in [(1004, 'REAL_CLOCK_REWIND'), (1000+driver.FUNDED_SECONDS-1, 'ORIGINAL_SERVICE_FUNDING_EXPIRED')]:
                with mock.patch.object(driver.time, 'time', return_value=now):
                    with self.assertRaisesRegex(driver.Refused, code): journey.advance_clock(1005)
            self.assertEqual((driver.ROOT/'service-origin.json').read_bytes(), origin)
            self.assertEqual(int.from_bytes((driver.ROOT/'clock').read_bytes(), 'big'), 1005)
            (driver.ROOT/'funding-origin').write_bytes((1006).to_bytes(8, 'big'))
            with self.assertRaisesRegex(driver.Refused, 'ORIGINAL_SERVICE_AND_FUNDING_HORIZONS'): journey.check_funding_origin()
            driver.put(driver.ROOT/'clock-next', b'uncertain')
            with mock.patch.object(driver.time, 'time', return_value=1006):
                with self.assertRaises(FileExistsError): journey.advance_clock(1005)
            self.assertEqual((driver.ROOT/'clock-next').read_bytes(), b'uncertain')
            journey.capture = mock.Mock()
            with mock.patch.object(driver.time, 'time', return_value=1000+driver.FUNDED_SECONDS-1):
                with self.assertRaisesRegex(driver.Refused, 'ORIGINAL_SERVICE_FUNDING_EXPIRED'):
                    journey.owner('/unused', {'op': 'redeem'})
            journey.capture.call.assert_not_called()
            (driver.ROOT/'service-origin.json').write_bytes(driver.encoded({'unix_seconds': 1001, 'source': 'actual system UTC seconds'}))
            with self.assertRaisesRegex(driver.Refused, 'ORIGINAL_SERVICE_ORIGIN_CHANGED'):
                journey.phase('send', height=10, restored=True)
            journey.capture.call.assert_not_called()

    def test_capture_owns_child_before_record_write_and_attempts_all_cleanup(self):
        with tempfile.TemporaryDirectory() as temporary, mock.patch.object(driver, 'ROOT', Path(temporary).resolve()):
            (driver.ROOT/'captures').mkdir(mode=0o700)
            capture = driver.Capture()
            process = types.SimpleNamespace(pid=123, returncode=-15)
            with mock.patch.object(driver.subprocess, 'Popen', return_value=process), mock.patch.object(driver, 'save', side_effect=driver.Refused('CAPTURE_RECORD_FAILURE')), mock.patch.object(capture, 'terminate') as terminate:
                with self.assertRaisesRegex(driver.Refused, 'CAPTURE_RECORD_FAILURE'):
                    capture.call('component', ['/unused'])
                self.assertIs(capture.processes[0][0], process)
                terminate.assert_called_once_with(process, 10)
            other = types.SimpleNamespace(pid=124, returncode=None)
            capture.processes.append((other, io.StringIO(), io.StringIO()))
            with mock.patch.object(capture, 'terminate', side_effect=[OSError('component'), None]) as terminate:
                with self.assertRaisesRegex(driver.Refused, 'OWNED_CAPTURE_STOP_INCOMPLETE'):
                    capture.stop()
                self.assertEqual(terminate.call_args_list, [mock.call(other, 30), mock.call(process, 30)])
            self.assertTrue(all(stdout.closed and stderr.closed for _, stdout, stderr in capture.processes))

    def test_fresh_ancestor_refuses_alias_before_identity_or_consumption(self):
        with tempfile.TemporaryDirectory() as temporary, contextlib.ExitStack() as held:
            checkout = Path(temporary).resolve()
            (checkout/'.local').mkdir()
            target = checkout/'.local/target'; target.mkdir(mode=0o700)
            (checkout/'.local/CEC-DPoS').symlink_to(target)
            held.enter_context(mock.patch.object(driver, 'CHECKOUT', checkout))
            held.enter_context(mock.patch.object(driver, 'ROOT', checkout/'.local/CEC-DPoS/S04-I5/run-r2-01'))
            with self.assertRaisesRegex(driver.Refused, 'CANONICAL_OWNED_LOCAL_ANCESTOR'):
                driver.check_fresh_ancestors()

    def test_all_three_live_initializer_guards_have_exact_r2_root(self):
        tree = ast.parse(Path(__file__).with_name('cec-lab').read_text())
        observed = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and len(node.args) > 1 and isinstance(node.args[1], ast.Constant) and node.args[1].value == 'DPOS_I5_EXACT_FRESH_ROOT_REQUIRED':
                paths = {item.value for item in ast.walk(node.args[0]) if isinstance(item, ast.Constant) and isinstance(item.value, str) and 'CEC-DPoS/' in item.value}
                observed.append(paths)
        self.assertEqual(observed, [{'.local/CEC-DPoS/S04-I5/run-r2-01/native'}]*3)
        names = {node.name for node in ast.walk(tree) if isinstance(node, ast.FunctionDef)}
        self.assertNotIn('complete_dpos_i5_r1_preprovision', names)
        self.assertNotIn('complete_dpos_i5_bound_initialization', names)

    def test_dpos_only_300_second_actual_start_path_and_abci_before_engine(self):
        lab = driver.load_lab()
        for dpos, clock, allowed in [(True, [0, 80, 81, 82], True), (False, [0, 80], False), (True, [0, 301], False)]:
            with self.subTest(dpos=dpos, clock=clock):
                calls = []
                class Run:
                    _dpos_i5 = dpos
                    path = Path('/unused')
                    manifest = {'validators': [{'operator_id': 'v000', 'abci_address': '127.0.0.1:1'}]}
                    def __init__(self): self.rows = []
                    def lock(self): return contextlib.nullcontext()
                    def require_reference_signing(self): calls.append('signing')
                    def enforce_workload_envelope(self): calls.append('envelope')
                    def processes(self): return self.rows
                    def _prepare_s28_node(self, rows): calls.append('prepare')
                    def check_process(self, row): return True
                    def latest(self, rows, owner, kind): return next((row for row in rows if row['kind'] == kind), None)
                    def native_preflight(self, operator): calls.append('guard')
                    def spawn(self, operator, kind, rows):
                        calls.append(kind); row = {'pid': len(rows)+1, 'kind': kind}; rows.append(row); return row
                    def status(self): return {'ready': True}
                    def terminate(self, row): calls.append('terminate-'+row['kind'])
                    def save_processes(self, rows): pass
                with mock.patch.object(lab, 'read_json', return_value={'selected_cpus': [0]}), mock.patch.object(lab, 'atomic_json'), mock.patch.object(lab.time, 'monotonic', side_effect=clock), mock.patch.object(lab.time, 'sleep'), mock.patch.object(lab.socket, 'create_connection', return_value=contextlib.nullcontext()) as port:
                    if allowed:
                        self.assertTrue(lab.Run.start(Run())['ready'])
                        self.assertEqual(calls, ['signing', 'envelope', 'prepare', 'guard', 'node', 'engine'])
                        port.assert_called_once()
                    else:
                        with self.assertRaisesRegex(lab.LabError, 'ABCI_STARTUP_TIMEOUT'): lab.Run.start(Run())
                        self.assertNotIn('engine', calls)
                        self.assertIn('terminate-node', calls)
                        port.assert_not_called()


if __name__ == '__main__':
    unittest.main()
