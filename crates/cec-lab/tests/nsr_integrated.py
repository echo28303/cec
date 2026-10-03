#!/usr/bin/env python3
"""Pure regressions for maintained NSR orchestration and evidence consumers.

All packets, votes, histories, addresses, and endpoint data are synthetic public
placeholders. These tests assert contract handling; they do not authenticate
native cryptography, execute validators, open wallets, or read databases.
The optional root override selects actual source for explicit private testing.
"""
import ast
import copy
import hashlib
import importlib.util
import json
import os
import pathlib
import struct
import sys
import tempfile
import threading
import time
import types
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[3]
if "CEC_NSR_INTEGRATED_TEST_ROOT" in os.environ:
    ROOT = Path(os.environ["CEC_NSR_INTEGRATED_TEST_ROOT"]).resolve(strict=True)


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


HARNESS = load("nsr_integrated_harness", ROOT / "scripts/cec-nsr.py")
FAULTS = load("nsr_integrated_faults", ROOT / "scripts/cec-nsr-faults.py")
EXPORTER = load("nsr_integrated_exporter", ROOT / "scripts/cec-nsr-export.py")
ACCOUNTING = load("nsr_integrated_accounting", ROOT / "scripts/cec-nsr-accounting.py")
SOURCE = ast.parse((ROOT / "scripts/cec-nsr.py").read_text())
hex32 = lambda number: format(number, "064x")
worker = next(node for node in SOURCE.body
              if isinstance(node, ast.FunctionDef) and node.name == "worker")
PHASES = tuple(node.args[0].value for node in ast.walk(worker)
               if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
               and node.func.attr == "capture" and isinstance(node.func.value, ast.Name)
               and node.func.value.id == "metrics" and node.args
               and isinstance(node.args[0], ast.Constant)
               and node.args[0].value in ("preoffer_before_attack", "post_duplicate_final"))


def plan(**updates):
    value = dict(schema='cec-nsr-run-plan-v1', stage='reliability', logical_id='genuine-worker', mode='cec', population='E2E', count=4, arrival_interval_ms=1000, offered_interval_ms=4000, drain_seconds=240, action_deadline_seconds=180, preparation_deadline_seconds=900, initialization_deadline_seconds=1200, issuer_workers=2, preparation_workers=2, cell=None, repetition=None, faults=['N02'], resource_profile='production')
    value.update(updates)
    return value

def run(root):
    return types.SimpleNamespace(path=root, manifest_hash='d' * 64, manifest=dict(run_id='a' * 32, validators=[dict(operator_id='v%03d' % i, api_address='127.0.0.1:%d' % (1000 + i), node_config='v%03d.json' % i) for i in range(9)], binaries=dict(node=dict(sha256='b' * 64))), processes=Mock(return_value=[]), check_process=Mock(return_value=False))

class WorkerOrchestration(unittest.TestCase):

    def test_population_separates_peer_sessions_and_funding(self):
        value = HARNESS.n02_population_plan(plan())
        self.assertEqual((value['ordinary_measured'], value['expected_total_unique'], value['expected_total_fees_atomic'], value['expected_issued_atomic']), (4, 6, 6, 606))
        self.assertEqual((value['malformed_session_peer_offers'], value['duplicate_direct_peer_offers'], value['total_scenario_peer_offers'], value['hostile_http_offers']), (156, 2, 158, 320))
        combined = HARNESS.n02_population_plan(plan(faults=['N02', 'RESTART', 'COLLECTOR_LOSS', 'CONFLICT']))
        self.assertEqual((combined['expected_total_unique'], combined['expected_issued_atomic']), (8, 907))
        varied = HARNESS.n02_population_plan(plan(count=2, offered_interval_ms=2000))
        self.assertEqual((varied['expected_total_unique'], varied['expected_issued_atomic']), (4, 404))

    def test_ready_deadline_is_actual_monotonic300_and_expires(self):
        now = HARNESS.time.monotonic_ns()
        ready = dict(wait_limit_seconds=300, clock_monotonic_ns=now, clock_bridge=dict(boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(), time_namespace_inode=os.stat('/proc/self/ns/time').st_ino))
        self.assertEqual(HARNESS.n02_ready_deadline(ready), now + 300 * HARNESS.SECOND)
        with patch.object(HARNESS.time, 'monotonic_ns', return_value=now + 300 * HARNESS.SECOND):
            with self.assertRaises(HARNESS.Refused):
                HARNESS.n02_remaining(now + 300 * HARNESS.SECOND, 20)
        for mutate in (dict(wait_limit_seconds=600), dict(clock_monotonic_ns=True), dict(clock_bridge={})):
            with self.assertRaises(HARNESS.Refused):
                HARNESS.n02_ready_deadline({**ready, **mutate})

    def test_worker_hooks_use_processing_baseline_before_attack_and_stop_before_final_census(self):
        tree = ast.parse((ROOT / 'scripts/cec-nsr.py').read_text())
        worker = next((node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == 'worker'))
        calls = [node for node in ast.walk(worker) if isinstance(node, ast.Call)]
        named = lambda name: [node for node in calls if isinstance(node.func, ast.Name) and node.func.id == name]
        self.assertLess(named('n02_prepare')[0].lineno, named('n02_duplicate_history')[0].lineno)
        driver = next((node for node in calls if isinstance(node.func, ast.Attribute) and node.func.attr == 'launch'))
        self.assertLess(named('n02_duplicate_history')[0].lineno, driver.lineno)
        preoffer = next((node for node in calls if isinstance(node.func, ast.Attribute) and node.func.attr == 'capture' and node.args and isinstance(node.args[0], ast.Constant) and (node.args[0].value == 'preoffer_before_attack')))
        begin = next((node for node in calls if isinstance(node.func, ast.Attribute) and node.func.attr == 'begin_pressure'))
        self.assertLess(preoffer.lineno, begin.lineno)
        self.assertIn('peer_probe_inputs', [kw.arg for kw in begin.keywords])
        stop = max((node.lineno for node in calls if isinstance(node.func, ast.Attribute) and node.func.attr == 'stop' and isinstance(node.func.value, ast.Name) and (node.func.value.id == 'run') and (node.lineno < named('n02_final_censuses')[0].lineno)))
        self.assertLess(stop, named('n02_final_censuses')[0].lineno)

    def test_prepare_passes_qualified_action_and_holds_exact_packet(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            evidence = HARNESS.private_directory(root / 'evidence', create=True)
            r = run(root)
            packet = b'private synthetic packet'
            invocation = dict(raw_reference=dict(path='raw', sha256='e' * 64))
            reference = dict(path=str(root / 'payment.bin'), sha256=hashlib.sha256(packet).hexdigest())
            original_request = dict(path=str(root / 'original-request.json'), sha256='a' * 64)
            prepared = dict(payment=reference, original_request=original_request, tx_id_hex='f' * 64)
            faults = types.SimpleNamespace(invoke_fixture=Mock(return_value=invocation), assess_pressure_prepared=Mock(return_value=prepared), read_bytes=Mock(return_value=packet))
            qualified = dict(nsr_reliability_fixture=dict(sha256='1' * 64, source_sha256='2' * 64))
            state = HARNESS.n02_prepare(None, r, evidence, plan=plan(), faults=faults, qualified=qualified, repository=root, store=None, auxiliary_commands=[])
            self.assertEqual(state['payment'], packet)
            self.assertEqual(state['original_request'], original_request)
            self.assertEqual(faults.invoke_fixture.call_args.kwargs['action'], 'pressure_prepare')
            self.assertEqual(faults.invoke_fixture.call_args.kwargs['fields'], dict(sender_wallet='pressure-s', recipient_wallet='pressure-r', allocation_atomic=101, amount_atomic=100))
            self.assertEqual(faults.read_bytes.call_args.args[1], 10000)

    def test_pending_snapshot_requires_stop_and_readonly_unchanged_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            evidence = HARNESS.private_directory(root / 'evidence', create=True)
            r = run(root)
            state = dict(payment_reference=dict(path='payment', sha256='e' * 64), pending_source_binding=dict(path='source', sha256='f' * 64))
            fingerprints = [dict(files=dict(a='b')), dict(files=dict(a='changed'))]
            faults = types.SimpleNamespace(fingerprint=Mock(side_effect=fingerprints), invoke_fixture=Mock(return_value={}), assess_pending_fixture=Mock(return_value=dict(retention_verified=True)))
            with self.assertRaises(HARNESS.Refused):
                HARNESS.n02_pending_census(None, r, evidence, state=state, faults=faults, qualified={}, repository=root, store=None, auxiliary_commands=[], stage='after_repeat', target='v000', verified=dict(evidence='history', height=7), floors={'v%03d' % i: 2 for i in range(9)}, first_response=dict(path='first', sha256='1' * 64), audit_before=dict(path='before', sha256='2' * 64))
            fields = faults.invoke_fixture.call_args.kwargs['fields']
            self.assertEqual(fields['pending_stage'], 'after_repeat')
            self.assertEqual(fields['height'], 7)
            self.assertIn('audit_before', fields)
            self.assertIn('first_response', fields)

    def history_case(self, root, retained, wrong_vote=False):
        evidence = HARNESS.private_directory(root / 'evidence', create=True)
        r = run(root)
        events = []
        r.stop = Mock(side_effect=lambda: events.append('stop') or dict(status='STOPPED'))
        r.start = Mock(side_effect=lambda: events.append('restart') or dict(ready=True))
        state = dict(payment_reference=dict(path='payment', sha256='b' * 64), tx_id_hex='f' * 64)

        class FakeMetrics:

            def __init__(self, lab, run, helper, path, sampler):
                self.path = path
                path.write_bytes(b'synthetic metrics')

            def start(self):
                events.append('metrics-start')

            def capture(self, phase):
                events.append('live-final')
                return dict(complete=True)

            def stop(self):
                events.append('metrics-stop')
        helper = types.SimpleNamespace(verify_after_measurement=Mock(side_effect=AssertionError('live verify must not be used')))

        def snapshot(*args, **kwargs):
            stage = kwargs['stage']
            events.append(stage)
            if stage == 'after_repeat':
                self.assertEqual(kwargs['audit_before'], dict(path='after_first-RAW', sha256='d' * 64))
            return dict(invocation=dict(raw_reference=dict(path=stage + '-RAW', sha256='d' * 64)), oracle=dict(retention_verified=retained if stage == 'after_repeat' else False, data=dict(tx_id_hex='f' * 64, payment_sha256='b' * 64, first_response_sha256='e' * 64, first_vote_sha256=('9' if wrong_vote else '8') * 64, target_operator='v000', operators=[dict(operator_id='v000', signer_index=0)])))

        def direct(*args, **kwargs):
            phase = kwargs['phase']
            events.append(phase)
            if phase == 'repeat':
                self.assertEqual(kwargs['first_response'], dict(path='first-result', sha256='e' * 64))
            return dict(result_reference=dict(path=phase + '-result', sha256='e' * 64))
        faults = types.SimpleNamespace(assess_direct_duplicate_pair=Mock(return_value=dict(rows=['first', 'repeat'], tx_id_hex='f' * 64, vote_sha256='8' * 64, signer_index=0)))
        qualified = dict(n02_pressure=dict(source_sha256='1' * 64, sha256='2' * 64, bundle_id='3' * 64))
        with patch.object(HARNESS, 'Metrics', FakeMetrics), patch.object(HARNESS, 'n02_direct_plan', return_value=({}, None, 'v000')), patch.object(HARNESS, 'durable_floors', return_value={'v%03d' % i: 2 for i in range(9)}), patch.object(HARNESS, 'n02_stopped_history', side_effect=lambda *a, **k: events.append('stopped-capture-and-nine-replays') or dict(evidence='history', height=3, result_reference=dict(path='synthetic-stopped-replay-'+k['stage'],sha256='7'*64))), patch.object(HARNESS, 'n02_pending_census', side_effect=snapshot), patch.object(HARNESS, 'n02_direct_job', side_effect=direct):
            if retained and (not wrong_vote):
                HARNESS.n02_duplicate_history(None, r, evidence, state=state, faults=faults, reliability=None, helper=helper, qualified=qualified, repository=root, store=None, auxiliary_commands=[], resource_sampler=None, commands=Mock())
            else:
                with self.assertRaises(HARNESS.Refused):
                    HARNESS.n02_duplicate_history(None, r, evidence, state=state, faults=faults, reliability=None, helper=helper, qualified=qualified, repository=root, store=None, auxiliary_commands=[], resource_sampler=None, commands=Mock())
        return (state, events)

    def test_precheckpoint_sequence_preserves_history_before_warmup_driver(self):
        with tempfile.TemporaryDirectory() as tmp:
            state, events = self.history_case(Path(tmp), True)
            self.assertEqual([event for event in events if event in ('before_first', 'first', 'after_first', 'repeat', 'after_repeat')], ['before_first', 'first', 'after_first', 'repeat', 'after_repeat'])
            self.assertEqual(events.count('stop'), 3)
            self.assertEqual(events.count('restart'), 3)
            self.assertEqual(events.count('stopped-capture-and-nine-replays'), 3)
            for stage in ('before_first', 'after_first', 'after_repeat'):
                index = events.index(stage)
                self.assertEqual(events[index-4:index+1], ['live-final', 'metrics-stop', 'stop', 'stopped-capture-and-nine-replays', stage])
            self.assertEqual(state['duplicate_history_status'], 'PASS_PRECHECKPOINT_DUPLICATE_HISTORY_PRESERVED')
            self.assertEqual(set(state['duplicate_pair_envelope']), {'first_invocation', 'repeat_invocation', 'fields'})

    def test_missing_native_retention_proof_cannot_upgrade_pair(self):
        with tempfile.TemporaryDirectory() as tmp:
            state, _ = self.history_case(Path(tmp), False)
            self.assertNotIn('duplicate_history_status', state)

    def test_warm_original_restart_restores_optin_environment_on_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            evidence = HARNESS.private_directory(root / 'evidence', create=True)
            r = run(root)
            r.stop = Mock(return_value=dict(status='STOPPED'))
            r.spawn = Mock()
            r.start = Mock(side_effect=RuntimeError('synthetic restart failure'))
            r.manifest['binaries']['node']['sha256'] = 'b' * 64
            metrics = types.SimpleNamespace(path=evidence / 'setup-metrics.jsonl', capture=Mock(return_value=dict(complete=True)), stop=Mock())
            metrics.path.write_bytes(b'private synthetic metrics')
            receipt = b'receipt'
            payment = b'payment'
            state = dict(tx_id_hex='e' * 64, prepared={}, prepared_fields={})
            fault = types.SimpleNamespace(fetch_receipt=Mock(return_value=(receipt, payment)), write_loss_proof_bytes=Mock(return_value='f' * 64), default_plan=Mock(return_value=dict(target_index=0)), genuine_pressure_inputs=Mock(return_value=dict(peer_probe_inputs={'valid_duplicate': {}, 'invalid_receipt': {}}, mutation={})))
            ready = dict(wait_limit_seconds=300, clock_monotonic_ns=time.monotonic_ns(), clock_bridge=dict(boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(), time_namespace_inode=os.stat('/proc/self/ns/time').st_ino))
            baseline = dict(invocation=dict(raw_reference=dict(path=str(root / 'evidence/nsr-warm-before/RAW.json'))), fields={})
            with patch.object(HARNESS, 'warmup_payment', return_value=payment), patch.object(HARNESS, 'durable_floors', return_value={}), patch.object(HARNESS, 'n02_stopped_history', return_value=dict(result_reference=dict(path='synthetic-stopped-replay',sha256='7'*64))), patch.object(HARNESS, 'n02_stopped_valid', return_value=baseline), patch.dict(os.environ, {'CEC_NSR_NODE_EVENTS_DIRECTORY': 'prior-private-selection'}):
                with self.assertRaises(RuntimeError):
                    HARNESS.n02_warm_baseline(None, r, evidence, state=state, faults=fault, reliability=types.SimpleNamespace(transaction_id=lambda _: 'a' * 64), helper=types.SimpleNamespace(verify_after_measurement=lambda *_: {}), metrics=metrics, ready=ready, qualified=dict(nsr_reliability_fixture=dict(sha256='c' * 64, source_sha256='d' * 64)), repository=root, store=None, auxiliary_commands=[], driver_alive=lambda: True, commands=Mock())
                self.assertEqual(os.environ['CEC_NSR_NODE_EVENTS_DIRECTORY'], 'prior-private-selection')
                metrics.stop.assert_called_once()
                r.stop.assert_called_once()

    def test_completion_requires_precheckpoint_proof_and_original_qualified_pair(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            evidence = HARNESS.private_directory(root / 'evidence', create=True)
            r = run(root)
            fault = types.SimpleNamespace(assess_direct_duplicate_pair=Mock(), complete_prepared_payment=Mock())
            with self.assertRaises(HARNESS.Refused):
                HARNESS.n02_complete_auxiliary(None, r, evidence, state=dict(duplicate_history_status='NOT_RUN'), faults=fault, reliability=None, commands=None, helper=None)
            fault.complete_prepared_payment.assert_not_called()

    def test_events_use_unchanged_maintained_start_for_all_nodes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            r = run(root)
            observed = []
            original_spawn = Mock()
            r.spawn = original_spawn

            def start():
                observed.append(os.environ.get('CEC_NSR_NODE_EVENTS_DIRECTORY'))
                self.assertIs(r.spawn, original_spawn)
                return dict(ready=True)
            r.start = start
            with patch.dict(os.environ, {'CEC_NSR_NODE_EVENTS_DIRECTORY': 'prior-private'}):
                self.assertTrue(HARNESS.n02_start_events(r, root / 'events')['ready'])
                self.assertEqual(os.environ['CEC_NSR_NODE_EVENTS_DIRECTORY'], 'prior-private')
            self.assertEqual(observed, [str(root / 'events')])
            self.assertIs(r.spawn, original_spawn)

    def test_same_pair_requires_native_producer_vote_hash_join(self):
        with tempfile.TemporaryDirectory() as tmp:
            state, _ = self.history_case(Path(tmp), True, wrong_vote=True)
            self.assertNotIn('duplicate_history_status', state)

    def test_direct_plan_keeps_descriptor_order_and_rejects_roster_drift(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            r = run(root)
            public = []
            for i, row in enumerate(r.manifest['validators']):
                public.append(dict(operator_id=row['operator_id'], cec_public_key_hex='%064x' % (90 - i), libp2p_peer_id='peer-%d' % i, api_listen_address=row['api_address'], listen_multiaddress='/ip4/127.0.0.1/tcp/%d' % (2000 + i)))
            transport = root / 'validators/v008/transport-key.bin'
            transport.parent.mkdir(parents=True)
            transport.write_bytes(b'private test')
            transport.chmod(384)
            descriptor = dict(roster=[dict(cec_public_key_hex=row['cec_public_key_hex']) for row in public])

            def pinned(run, path):
                if path == 'generated-public.json':
                    return dict(validators=public)
                if path == 'network-descriptor.json':
                    return descriptor
                return dict(routes=[dict(peer_id='peer-8', address='/ip4/127.0.0.1/tcp/2008')])
            fault = types.SimpleNamespace(default_plan=lambda _: dict(sender_index=8, target_index=0), pinned_json=pinned, context=lambda *_: dict(network_hex='1' * 64, config_hex='2' * 64, profile_hex='3' * 64, anchor_hex='4' * 64, fee=1))
            state = dict(payment=b'payment', payment_reference=dict(path='payment', sha256='5' * 64))
            value, _, target = HARNESS.n02_direct_plan(r, state, fault, None, phase='first')
            self.assertEqual(value['direct_duplicate']['input']['public_keys_hex'], [row['cec_public_key_hex'] for row in public])
            self.assertEqual(value['direct_duplicate']['input']['target_signer_index'], 0)
            self.assertEqual((value['request_timeout_ms'], value['overall_deadline_ms'], value['drain_timeout_ms']), (15000, 30000, 1000))
            descriptor['roster'].reverse()
            with self.assertRaises(HARNESS.Refused):
                HARNESS.n02_direct_plan(r, state, fault, None, phase='first')

    def test_direct_emitter_pins_held_actual_output_and_root_bracket(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            evidence = HARNESS.private_directory(root / 'evidence', create=True)
            r = run(root)
            generation = dict(operator='v000', kind='node', boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(), pid=1234, start_ticks='5678')
            r.processes.return_value = [generation]
            r.check_process.return_value = True
            child = types.SimpleNamespace(wait=Mock(return_value=0), returncode=0)
            record = dict(started_ns=1)
            image = root / 'held-image'
            image.write_bytes(b'qualification test only')
            fd = os.open(image, os.O_RDONLY)

            def spawn(fd, argv, directory, label, commands):
                plan_pin = argv[argv.index('--expected-plan-sha256') + 1]
                output = dict(schema='cec-nsr-peer-duplicate-single-result-v1', run_id=r.manifest['run_id'], status='completed', plan_sha256=plan_pin)
                HARNESS.write(Path(argv[argv.index('--output') + 1]), output)
                return (child, record)
            fault = types.SimpleNamespace(image_fd=Mock(return_value=fd), spawn=Mock(side_effect=spawn), read_bytes=lambda p, maximum, private: p.read_bytes(), terminate_owned=Mock())
            qualified = dict(n02_pressure=dict(sha256='1' * 64, source_sha256='2' * 64, bundle_id='3' * 64))
            with patch.object(HARNESS, 'n02_direct_plan', return_value=(dict(schema='test-plan'), root / 'transport', 'v000')):
                invocation = HARNESS.n02_direct_job(None, r, evidence, state={}, faults=fault, reliability=None, qualified=qualified, repository=root, store=None, auxiliary_commands=[], phase='first')
            self.assertEqual(invocation['clock_kind'], 'CLOCK_MONOTONIC')
            self.assertEqual(invocation['spawn_lower_ns'], 1)
            self.assertGreater(invocation['reaped_upper_ns'], invocation['spawn_lower_ns'])
            self.assertEqual(invocation['receiver_generation']['start_ticks'], 5678)
            self.assertEqual(invocation['result_reference']['sha256'], HARNESS.sha(Path(invocation['result_reference']['path'])))
            self.assertEqual(invocation['sender_source_sha256'], qualified['n02_pressure']['source_sha256'])
            self.assertTrue(record['reaped'])
            fault.terminate_owned.assert_called_once_with(child)
            with self.assertRaises(OSError):
                os.fstat(fd)

class PendingConsumerTests(unittest.TestCase):

    def setUp(self):
        self.names = ['v' + str(i) for i in range(9)]
        self.run = SimpleNamespace(path=Path('/synthetic-private'), manifest_hash=hex32(1), manifest={'mode': 'cec', 'run_id': '11' * 16, 'validators': [dict(operator_id=n) for n in self.names], 'binaries': {'node': {'sha256': hex32(2)}}, 'network_id_hex': hex32(3), 'config_hash_hex': hex32(4), 'profile_id_hex': hex32(5), 'engine_genesis_sha256': hex32(6)})
        self.bytes = {}
        self.index = 0
        self.binding = dict(schema='cec-nsr-qualified-producer-binding-v1', run_id=self.run.manifest['run_id'], manifest_sha256=hex32(1), helper_sha256=hex32(7), node_image_sha256=hex32(2), helper_source_sha256=hex32(8))
        self.payment = self.pin(b'opaque-valid-payment-placeholder')
        self.source = self.pin(self.binding)
        self.first = self.pin({'synthetic': 'first-result-placeholder'})

    def pin(self, obj):
        raw = obj if isinstance(obj, bytes) else json.dumps(obj, sort_keys=True).encode()
        self.index += 1
        path = '/synthetic-private/' + str(self.index)
        self.bytes[path] = raw
        return dict(path=path, sha256=hashlib.sha256(raw).hexdigest())

    def fixture(self, stage='after_first', previous=None, height=1):
        fields = dict(operators=self.names, payments=[self.payment], history_directory='/synthetic-private/history', height=height, minimum_durable_sequences={n: 10 for n in self.names}, source_binding=self.source, pending_stage=stage, target_operator='v1')
        if stage != 'before_first':
            fields['first_response'] = self.first
        if stage == 'after_repeat':
            fields['audit_before'] = previous
        data = {**self.binding, **{k: self.run.manifest[k] for k in ('network_id_hex', 'config_hash_hex', 'profile_id_hex', 'engine_genesis_sha256')}, 'schema': 'cec-nsr-pending-valid-tx-census-v1', 'pending_stage': stage, 'target_operator': 'v1', 'tx_id_hex': hex32(9), 'payment_sha256': self.payment['sha256'], 'complete': True, 'signed_replay_verified': True, 'source_binding_sha256': self.source['sha256'], 'genesis_hash_hex': hex32(10), 'first_response_sha256': None if stage == 'before_first' else self.first['sha256'], 'first_vote_sha256': None if stage == 'before_first' else hex32(11), 'operators': []}
        for i, n in enumerate(self.names):
            positive = stage != 'before_first' and n == 'v1'
            data['operators'].append(dict(operator_id=n, signer_index=i, complete_families=sorted(FAULTS.FORENSIC_FAMILIES), original_guard_history_verified=True, original_files_unchanged=True, all_inputs_unspent=True, target_original_vote_present=positive, trusted_minimum_durable_sequence=10, verified_durable_sequence=12, guard_journal_sha256=hex32(80), guard_journal_bytes=200, prior_guard_prefix_verified=stage == 'after_repeat', prior_guard_prefix_bytes=200 if stage == 'after_repeat' else None, prior_guard_prefix_sha256=hex32(80) if stage == 'after_repeat' else None, verified_height=height, native_inclusions=0, applications=0, exact_receipt_count=0, state_hash_hex=hex32(12), monetary_state_sha256=hex32(13), selected_files_before_sha256=hex32(14), selected_files_after_sha256=hex32(14), selected_files_count=7, signed_history_files={'block-1.json': hex32(15), 'commit-1.json': hex32(16)}, rows={hex32(17): hex32(18)} if positive else {}, immutable_rows={hex32(17): hex32(18)} if positive else {}, signing_intents={hex32(19): hex32(20), hex32(21): hex32(22)} if positive else {}, outbox_authorizations={hex32(23): hex32(11)} if positive else {}))
        summary = {k: 0 for k in FAULTS.FIXTURE_SUMMARY}
        summary.update(schema='cec-nsr-reliability-fixture-summary-v1', state='PASS', action='stopped_pending_valid', operators_examined=9, signed_replays=9, genuine_payment_count=1, cf_rows_examined=100, original_validator_state_unchanged=True, restart_comparison=stage == 'after_repeat')
        invocation = dict(schema='cec-nsr-fixture-invocation-v1', status='EXECUTED_QUALIFIED_REQUIRES_ACTION_ORACLE', action='stopped_pending_valid', run_id=self.run.manifest['run_id'], manifest_sha256=hex32(1), helper_sha256=hex32(7), job_sha256=hex32(24), summary=summary, data=data)
        self.refresh(invocation)
        return (invocation, fields)

    def refresh(self, invocation):
        raw = {k: invocation[k] for k in ('action', 'run_id', 'manifest_sha256', 'helper_sha256', 'job_sha256', 'data')}
        raw['schema'] = 'cec-nsr-reliability-fixture-raw-v1'
        invocation['raw_reference'] = self.pin(raw)

    def assess(self, invocation, fields):
        with patch.object(FAULTS, 'pending_pin', side_effect=lambda run, reference, maximum: self.bytes[reference['path']]):
            return FAULTS.assess_pending_fixture(invocation, self.run, fields)

    def test_before_first_requires_real_empty_target_population(self):
        invocation, fields = self.fixture('before_first')
        self.assertFalse(self.assess(invocation, fields)['retention_verified'])
        invocation['data']['operators'][1]['immutable_rows'] = {hex32(17): hex32(18)}
        self.refresh(invocation)
        with self.assertRaises(FAULTS.Failure):
            self.assess(invocation, fields)

    def test_pending_same_state_restart_allows_empty_checkpoint_head_advance(self):
        first, _ = self.fixture(height=1)
        repeat, fields = self.fixture('after_repeat', first['raw_reference'], height=2)
        for row in repeat['data']['operators']:
            row['state_hash_hex'] = hex32(30)
            row['signed_history_files'].update({'block-2.json': hex32(31), 'commit-2.json': hex32(32)})
            row['guard_journal_bytes'] = 300
            row['guard_journal_sha256'] = hex32(81)
        self.refresh(repeat)
        self.assertTrue(self.assess(repeat, fields)['retention_verified'])

    def test_missing_monetary_or_genesis_pin_is_never_missing_equals_missing(self):
        first, _ = self.fixture()
        for row in first['data']['operators']:
            del row['monetary_state_sha256']
        self.refresh(first)
        repeat, fields = self.fixture('after_repeat', first['raw_reference'])
        for row in repeat['data']['operators']:
            del row['monetary_state_sha256']
        self.refresh(repeat)
        with self.assertRaises(FAULTS.Failure):
            self.assess(repeat, fields)
        first, _ = self.fixture()
        del first['data']['genesis_hash_hex']
        self.refresh(first)
        repeat, fields = self.fixture('after_repeat', first['raw_reference'])
        del repeat['data']['genesis_hash_hex']
        self.refresh(repeat)
        with self.assertRaises(FAULTS.Failure):
            self.assess(repeat, fields)

    def test_repeat_cannot_change_original_lock_intent_vote_or_signed_prefix(self):
        for field in ('immutable_rows', 'signing_intents', 'outbox_authorizations', 'signed_history_files'):
            with self.subTest(field=field):
                first, _ = self.fixture()
                repeat, fields = self.fixture('after_repeat', first['raw_reference'])
                value = repeat['data']['operators'][1][field]
                value[next(iter(value))] = hex32(40)
                self.refresh(repeat)
                with self.assertRaises(FAULTS.Failure):
                    self.assess(repeat, fields)

    def test_missing_original_intent_or_readonly_changed_file_fails(self):
        for field, value in (('signing_intents', {}), ('selected_files_after_sha256', hex32(50)), ('native_inclusions', 1)):
            with self.subTest(field=field):
                invocation, fields = self.fixture()
                invocation['data']['operators'][1][field] = value
                self.refresh(invocation)
                with self.assertRaises(FAULTS.Failure):
                    self.assess(invocation, fields)

    def test_complete_original_private_history_prefix_must_survive(self):
        first, _ = self.fixture()
        repeat, fields = self.fixture('after_repeat', first['raw_reference'])
        repeat['data']['operators'][4]['prior_guard_prefix_sha256'] = hex32(90)
        self.refresh(repeat)
        with self.assertRaises(FAULTS.Failure):
            self.assess(repeat, fields)

class DirectPairConsumerTests(unittest.TestCase):
    setUp = PendingConsumerTests.setUp
    pin = PendingConsumerTests.pin

    def pair(self):
        packet = bytearray(193)
        packet[2:34] = bytes.fromhex(hex32(3))
        packet[34:66] = bytes.fromhex(hex32(4))
        packet[66:98] = bytes.fromhex(hex32(5))
        packet[106:114] = 1 .to_bytes(8, 'little')
        packet[124:156] = bytes.fromhex(hex32(60))
        payment = self.pin(bytes(packet))
        tx = FAULTS.pending_transaction_id(bytes(packet))
        vote = b'\x01' + bytes.fromhex(tx) + 1 .to_bytes(4, 'little') + bytes(64)
        public = {'validators': [dict(operator_id=n, cec_public_key_hex=hex32(i + 100), libp2p_peer_id='peer' + str(i)) for i, n in enumerate(self.names)]}
        fields = dict(payments=[payment], target_operator='v1', sender_source_sha256=hex32(61), sender_image_sha256=hex32(62), bundle_id=hex32(63))
        invocations = []
        for phase, start, end in (('first', 1000, 2000), ('repeat', 3000, 4000)):
            direct = dict(phase=phase, input=dict(payment=payment, public_keys_hex=[r['cec_public_key_hex'] for r in public['validators']], target_signer_index=1), accepted_root_hex=hex32(60), fee_atomic=1)
            if phase == 'repeat':
                direct['first_response'] = invocations[0]['result_reference']
            plan = dict(schema='cec-nsr-peer-duplicate-single-plan-v1', run_id=self.run.manifest['run_id'], sender_peer_id='peer8', target_peer_id='peer1', target={'scope': 'loopback_fixture', 'address': '/ip4/127.0.0.1/tcp/1'}, context=dict(network_hex=hex32(3), config_hex=hex32(4), profile_hex=hex32(5)), direct_duplicate=direct, named_cases=[], incomplete_prefix=dict(count=0, hold_ms=0, rounds=0), request_timeout_ms=15000, overall_deadline_ms=30000, drain_timeout_ms=1000)
            ref = self.pin(plan)
            observation = dict(response_type=2, tx_id_hex=tx, signer_index=1, vote_sha256=hashlib.sha256(vote).hexdigest(), signature_strictly_verified=True, raw_vote_hex=vote.hex())
            row = dict(case='valid_duplicate_' + phase, offered=True, written=True, terminal='completed', code='VALID_DUPLICATE_VOTE', duplicate_observation=observation, sender_offer_elapsed_ns=10, local_write_flush_elapsed_ns=20, sender_terminal_elapsed_ns=900 if phase == 'first' else 30)
            result = dict(schema='cec-nsr-peer-duplicate-single-result-v1', status='completed', run_id=self.run.manifest['run_id'], plan_sha256=ref['sha256'], sender_peer_id='peer8', target_peer_id='peer1', outcomes=[row], counts=dict(planned=1, offered=1, written=1, completed=1, refused=0, timed_out=0, cancelled=0))
            invocations.append(dict(schema='cec-nsr-direct-peer-duplicate-invocation-v1', status='EXECUTED_QUALIFIED_REQUIRES_PAIR_ORACLE', phase=phase, run_id=self.run.manifest['run_id'], manifest_sha256=hex32(1), sender_source_sha256=hex32(61), sender_image_sha256=hex32(62), bundle_id=hex32(63), plan_reference=ref, plan_sha256=ref['sha256'], result_reference=self.pin(result), result=result, clock_kind='CLOCK_MONOTONIC', spawn_lower_ns=start, reaped_upper_ns=end, receiver_generation=dict(operator_id='v1', boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(), pid=123, start_ticks=456)))
        return (invocations, fields, public)

    def assess_pair(self, invocations, fields, public):
        with patch.object(FAULTS, 'pending_pin', side_effect=lambda run, reference, maximum: self.bytes[reference['path']]), patch.object(FAULTS, 'pinned_json', return_value=public):
            return FAULTS.assess_direct_duplicate_pair(invocations[0], invocations[1], self.run, fields)

    def test_actual_root_job_brackets_preserve_distinct_child_elapsed_clocks(self):
        invocations, fields, public = self.pair()
        result = self.assess_pair(invocations, fields, public)
        self.assertEqual(result['declared_offers'], 2)
        self.assertEqual(result['rows'][0]['sender_terminal_elapsed_ns'], 900)
        self.assertEqual(result['rows'][1]['sender_offer_elapsed_ns'], 10)
        invocations[1]['spawn_lower_ns'] = 1500
        with self.assertRaises(FAULTS.Failure):
            self.assess_pair(invocations, fields, public)

    def test_wrong_generation_or_extra_offer_cannot_satisfy_pair(self):
        for variant in ('boot', 'count', 'tx'):
            with self.subTest(variant=variant):
                invocations, fields, public = self.pair()
                if variant == 'boot':
                    invocations[1]['receiver_generation']['boot_id'] = 'wrong'
                elif variant == 'count':
                    invocations[1]['result']['counts']['planned'] = 2
                    invocations[1]['result_reference'] = self.pin(invocations[1]['result'])
                else:
                    for invocation in invocations:
                        value = invocation['result']['outcomes'][0]['duplicate_observation']
                        raw = bytes.fromhex(value['raw_vote_hex'])
                        raw = raw[:1] + bytes.fromhex(hex32(70)) + raw[33:]
                        value.update(tx_id_hex=hex32(70), raw_vote_hex=raw.hex(), vote_sha256=hashlib.sha256(raw).hexdigest())
                        invocation['result_reference'] = self.pin(invocation['result'])
                with self.assertRaises(FAULTS.Failure):
                    self.assess_pair(invocations, fields, public)

class ActualWorkerPhases(unittest.TestCase):

    def captures(self, path, unknown=False):
        self.assertEqual(set(PHASES), {'preoffer_before_attack', 'post_duplicate_final'})
        metric = object.__new__(HARNESS.Metrics)
        metric.lock = threading.Lock()
        metric.path = path / 'metrics.jsonl'
        metric.endpoints = []
        metric.resource_sampler = None
        metric.run = types.SimpleNamespace(processes=lambda: [], manifest={'validators': [{} for _ in range(9)]})

        def one(index, validator, records):
            return dict(operator_index=index, generation=dict(pid=index + 1, start_ticks=10, boot_id='01234567-0123-0123-0123-0123456789ab'), metrics={'submitted': 1, 'private_wallet_link': 'synthetic-private-marker'}, health={'height': 2, 'private_alias': 'synthetic-private-marker'}, processes=[dict(kind=kind, counters=dict(pid=index + 1, start_ticks=10, io=None, io_unavailable_reason='KERNEL_PROCESS_IO_UNAVAILABLE')) for kind in ('node', 'engine')], native_mempool=dict(state='UNKNOWN' if unknown else 'AVAILABLE', count=None if unknown else 7), errors=['METRIC_ENDPOINT_UNAVAILABLE'] if unknown else [])
        metric.one = one
        with patch.object(HARNESS, 'host', return_value={}), patch.object(HARNESS, 'loopback_counters', return_value=None):
            for phase in PHASES:
                metric.capture(phase)
        return metric

    def test_actual_worker_capture_preserves_accepted_phases_and_private_projection(self):
        with tempfile.TemporaryDirectory() as temp:
            metric = self.captures(pathlib.Path(temp))
            self.assertEqual([x['phase'] for x in metric.endpoints], list(PHASES))
            for endpoint in metric.endpoints:
                result = EXPORTER.endpoint_projection(endpoint)
                self.assertEqual(result['phase'], endpoint['phase'])
                self.assertTrue(result['complete'])
                self.assertEqual(len(result['nodes']), 9)
                self.assertTrue(all((x['native_mempool'] == dict(state='AVAILABLE', count=7) for x in result['nodes'])))
                self.assertNotIn(b'synthetic-private-marker', EXPORTER.encoded(result))

    def test_prepare_export_traverses_actual_final_worker_endpoints(self):
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp)
            metric = self.captures(root)
            evidence = root / 'evidence'
            evidence.mkdir(mode=448)
            candidate = EXPORTER.prepare_export(types.SimpleNamespace(path=root), {'status': 'PASS'}, None, metric, None, evidence)
            result = EXPORTER.read_json(pathlib.Path(candidate['candidate_directory']) / 'metrics.json')
            self.assertEqual([x['phase'] for x in result['endpoints']], list(PHASES))
            self.assertTrue(result['available'])
            self.assertTrue(all((x['complete'] for x in result['endpoints'])))
            self.assertNotIn(b'synthetic-private-marker', EXPORTER.encoded(result))
            self.assertEqual({x['file'] for x in candidate['candidate_files']}, {'result.json', 'population.json', 'metrics.json', 'occupancy.json'})

    def test_actual_capture_unknown_is_not_zero_and_unreviewed_phase_still_refused(self):
        with tempfile.TemporaryDirectory() as temp:
            metric = self.captures(pathlib.Path(temp), unknown=True)
            for endpoint in metric.endpoints:
                result = EXPORTER.endpoint_projection(endpoint)
                self.assertFalse(result['complete'])
                self.assertFalse(result['reported_complete'])
                self.assertTrue(all((x['native_mempool'] == dict(state='UNKNOWN', count=None) for x in result['nodes'])))
                self.assertTrue(all((x['errors'] == ['METRIC_ENDPOINT_UNAVAILABLE'] for x in result['nodes'])))
            changed = copy.deepcopy(metric.endpoints[0])
            changed['phase'] = 'unreviewed-private-phase'
            with self.assertRaisesRegex(EXPORTER.Refused, 'NSR_EXPORT_PHASE'):
                EXPORTER.endpoint_projection(changed)

def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

def pure_function(name, env):
    node = next((x for x in SOURCE.body if isinstance(x, ast.FunctionDef) and x.name == name))
    exec(compile(ast.Module(body=[node], type_ignores=[]), name, 'exec'), env)
    return env[name]

class SerialConsumers(unittest.TestCase):

    def plan(self, count=32):
        return dict(population='CHAIN', count=count, action_deadline_seconds=300, preparation_deadline_seconds=7200, drain_seconds=240, arrival_interval_ms=1, offered_interval_ms=count, mode='cec', faults=[])

    def test_network_inventory_has_four_funded_heads_and36distinct_wallets(self):
        plan = self.plan()
        env = dict(validate_plan=lambda p: None, resources_for=lambda p: {}, LIMITS={})
        result = pure_function('network_plan', env)(plan)
        self.assertEqual(len(result['wallets']), 36)
        self.assertEqual(len({r['name'] for r in result['wallets']}), 36)
        self.assertEqual(sum((bool(r['allocations_atomic']) for r in result['wallets'])), 4)
        self.assertTrue(all((r['allocations_atomic'] in ([], ['101']) for r in result['wallets'])))
        self.assertEqual(result['fixed_fee_atomic'], '1')

    def test_actual_reference_binds32genuine_chain_actions_to9600second_budget(self):
        self.workload(32, 4, 8)

    def test_small_pilot_reference_stays_two_measured_actions(self):
        self.workload(2, 1, 2)

    def workload(self, count, chains, hops):
        with tempfile.TemporaryDirectory(prefix='synthetic-workload-') as td:
            root = pathlib.Path(td)
            run = types.SimpleNamespace(path=root, manifest={'run_id': '0' * 32}, manifest_hash='1' * 64, binary=lambda role: root / 'synthetic-wallet')

            def private(path, create=False):
                if create:
                    path.mkdir(mode=448)
                return path

            def write(path, value):
                path.write_text(json.dumps(value))
            commands = types.SimpleNamespace(run=lambda *a: {'exit_code': 0, 'value': {'address': 'public-synthetic-address'}})
            env = dict(private_directory=private, write=write, need=lambda ok, code: None if ok else (_ for _ in ()).throw(ValueError(code)))
            role, path = pure_function('workload_plan', env)(run, self.plan(count), root, commands)
            ref = json.loads(path.read_bytes())
            self.assertEqual(role, 'nsr_sequential')
            self.assertEqual(ref['serial_completion_seconds'], count * 300)
            self.assertEqual(len(ref['actions']), count)
            self.assertTrue(all((x['sample'] == 'measured' for x in ref['actions'])))
            self.assertEqual(sum((x['depends_on'] is not None for x in ref['actions'])), chains * (hops - 1))
            for index, row in enumerate(ref['actions']):
                self.assertEqual(row['depends_on'], None if index % hops == 0 else index - 1)
                self.assertEqual(json.loads(pathlib.Path(row['request_file']).read_bytes())['amount'], 100 - index % hops)

    def test_pipeline_watchdog_includes_separate_declared240drain(self):
        node = next((x for x in ast.walk(SOURCE) if isinstance(x, ast.Assign) and any((isinstance(t, ast.Name) and t.id == 'processing_deadline' for t in x.targets))))
        expr = ast.Expression(node.value)
        result = eval(compile(expr, 'watchdog', 'eval'), dict(time=types.SimpleNamespace(monotonic=lambda: 0), plan=self.plan()))
        self.assertEqual(result, 9600 + 240 + 120)

    def test_outer_runtime_includes_separate_drain_without_changing_serial_cap(self):
        main = next(node for node in SOURCE.body if isinstance(node, ast.FunctionDef) and node.name == 'main')
        node = next((x for x in ast.walk(main) if isinstance(x, ast.Assign) and any((isinstance(t, ast.Name) and t.id == 'runtime' for t in x.targets))))
        result = eval(compile(ast.Expression(node.value), 'outer-runtime', 'eval'), dict(plan=self.plan()))
        self.assertEqual(result, 9600 + 240)

    def chain(self, mode):
        rows = []
        for i in range(32):
            start = 10 + i * 1000
            dep = None if i % 8 == 0 else i - 1
            row = dict(sample='measured', depends_on=dep, started_ns=start, deadline_ns=start + 300 * 10 ** 9, finished_ns=start + 600, outcome='PASS', tx_id_hex=f'{i + 1:064x}', attempted=True, in_flight_command=None, checkpoint={'height': i + 1}, commands=[dict(command='send', offsets_ns=dict(submit_request_started=start + 100, submit_request_complete=start + 120))], offsets_ns=dict(admission_reported=start + 120, rc_strictly_verified=start + 150, pc_strictly_verified=start + 200, final_verified=start + 300, checkpoint_inclusion_verified=start + 400, target_notes_spendable=start + 500, dependent_input_consumption_verified=None if dep is None else start + 130))
            rows.append(row)
        bridge = dict(clock_name='CLOCK_MONOTONIC', boot_id='12345678-1234-1234-1234-123456789abc', time_namespace_inode=1, rust_relative_marker_ns=10, monotonic_before_ns=1000, monotonic_after_ns=1002, bracket_width_ns=2)
        serial = dict(schema='cec-nsr-serial-measurement-v1', epoch_ns=10, completion_cutoff_ns=10 + 9600 * 10 ** 9, completion_bound_seconds=9600, measurement_finished_ns=31610, clock_bridge=bridge, generation=dict(pid=1, start_ticks=2, boot_id=bridge['boot_id']))
        return dict(schema='cec-wallet-end-to-end-trace-v2', mode=mode, clock='single-process-Instant-origin-nanoseconds', actions=rows, bounds=dict(serial_measurement=serial, action_deadlines_seconds=[300] * 32), clock_bridge=bridge, arrival_start_ns=10, arrival_window_end_ns=serial['completion_cutoff_ns'], global_drain_deadline_ns=serial['completion_cutoff_ns'])

    def test_actual32sample_projection_keeps28edges_fourheads_and_no_fake_offer_rate(self):
        value = EXPORTER.population_projection(ACCOUNTING.action_population(self.chain('cec'), 32), ACCOUNTING)
        self.assertEqual(value['planned'], 32)
        self.assertEqual(value['completed_unique'], 32)
        self.assertEqual(value['dependent_actions'], 28)
        for name in ACCOUNTING.DEPENDENT_LATENCIES:
            self.assertEqual(value['latency'][name]['denominator'], 28)
        self.assertIsNone(value['completed_within_offered_window'])
        self.assertIsNone(value['drain_inclusive_completed_per_second'])
        self.assertEqual(value['serial_observed_interval_ns'], 31600)

    def test_bft_projection_has_zero_applicable_receipt_with28known_na_edges(self):
        value = EXPORTER.population_projection(ACCOUNTING.action_population(self.chain('bft-control'), 32), ACCOUNTING)
        self.assertEqual(value['dependent_actions'], 28)
        receipt = value['latency']['prior_witness_to_dependent_authenticated_receipt']
        self.assertEqual(receipt['denominator'], 0)
        self.assertEqual(receipt['missing_reason'], 'BFT_CONTROL_NO_CEC_RECEIPT')
        self.assertEqual(value['latency']['prior_witness_to_dependent_checkpoint']['denominator'], 28)

    def test_projection_preserves_negative_independent_receipt_checkpoint_order(self):
        trace = self.chain('cec')
        trace['actions'][1]['offsets_ns']['pc_strictly_verified'] = trace['actions'][1]['offsets_ns']['checkpoint_inclusion_verified'] + 1
        value = EXPORTER.population_projection(ACCOUNTING.action_population(trace, 32), ACCOUNTING)
        self.assertEqual(value['completed_unique'], 32)
        self.assertEqual(value['latency']['first_authenticated_receipt_to_checkpoint']['observation_order'], 1)
        self.assertEqual(value['latency']['first_authenticated_receipt_to_checkpoint']['censored'], 1)

    def test_concurrent_workload_preserves_explicit_schedule_and_no_serial_cap(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            run = types.SimpleNamespace(path=root, manifest={'run_id': '0' * 32}, manifest_hash='1' * 64, binary=lambda role: root / 'synthetic-wallet')
            commands = types.SimpleNamespace(run=Mock(return_value={'exit_code': 0, 'value': {'address': 'public-synthetic-address'}}))
            selected = self.plan(2)
            selected.update(population='E2E', preparation_workers=2, issuer_workers=2)
            role, path = HARNESS.workload_plan(run, selected, root, commands)
            schedule = json.loads(path.read_bytes())
            reference = json.loads(Path(schedule['reference_plan_file']).read_bytes())
            self.assertEqual(role, 'nsr_concurrent')
            self.assertEqual(schedule['schema'], 'cec-concurrent-load-plan-v5')
            self.assertEqual((schedule['measured_actions'], schedule['issuer_workers'], schedule['offered_interval_ms']), (2, 2, 2))
            self.assertNotIn('serial_completion_seconds', reference)
            self.assertEqual([row['sample'] for row in reference['actions']], ['warmup', 'measured', 'measured'])
            self.assertTrue(all((row['depends_on'] is None for row in reference['actions'])))
            self.assertEqual(reference['drain_seconds'], 240)



class StoppedHistoryContract(unittest.TestCase):
    """Synthetic protocol/binding checks only; no native or cryptographic qualification."""

    def history(self, root, height=3, floor=2):
        r = run(root)
        output = HARNESS.private_directory(root/'capture', create=True)
        job = dict(run_id=r.manifest['run_id'], manifest_sha256=r.manifest_hash,
            capture_binary_sha256='b'*64, engine_genesis_sha256='c'*64, minimum_head=floor)
        receipt = dict(schema='cec-nsr-stopped-history-capture-v1',
            status='CAPTURED_PUBLIC_HISTORY_NOT_REPLAY_VERIFIED', **job,
            captured_height=height, operators=[], output_bytes=0,
            blockstore_read_only_unchanged=True, scope=HARNESS.STOPPED_CAPTURE_SCOPE)
        fp = dict(sha256=hashlib.sha256(b'').hexdigest(), bytes=0, mode=0o700,
                  uid=os.getuid(), device=1, inode=2, mtime_ns=3, ctime_ns=4, links=1)
        for operator in r.manifest['validators']:
            name = operator['operator_id'];HARNESS.private_directory(output/name, create=True)
            row = dict(operator_id=name, native_height=height, blockstore_files={'.':fp, 'LOCK':fp}, files=[])
            for number in range(1, height+1):
                for kind in ('block', 'commit'):
                    path = name+'/'+kind+'-'+str(number)+'.json'
                    data = HARNESS.encoded(dict(jsonrpc='2.0', id=-1, result={}))
                    target = output/path;target.write_bytes(data);target.chmod(0o600)
                    row['files'].append(dict(path=path, sha256=hashlib.sha256(data).hexdigest(), bytes=len(data)))
                    receipt['output_bytes'] += len(data)
            receipt['operators'].append(row)
        HARNESS.write(output/'capture.json', receipt)
        return r, output, job, receipt

    def test_discovered_stopped_head_may_exceed_live_floor(self):
        with tempfile.TemporaryDirectory() as tmp:
            r, output, job, receipt = self.history(Path(tmp))
            self.assertEqual(HARNESS.n02_assess_stopped_capture(r, output, job, receipt, FAULTS), 3)
            self.assertEqual(receipt['minimum_head'], 2)

    def test_divergence_missing_latest_commit_and_false_readonly_refuse(self):
        mutations = [lambda x: x['operators'][8].update(native_height=2),
                     lambda x: x['operators'][8]['files'].pop(),
                     lambda x: x.update(blockstore_read_only_unchanged=False),
                     lambda x: x.update(captured_height=1),
                     lambda x: x.update(status='PASS'),
                     lambda x: x.update(manifest_sha256='f'*64)]
        for mutation in mutations:
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as tmp:
                r, output, job, receipt = self.history(Path(tmp));mutation(receipt)
                with self.assertRaises(HARNESS.Refused):
                    HARNESS.n02_assess_stopped_capture(r, output, job, receipt, FAULTS)

    def test_capture_file_replacement_extra_file_and_traversal_refuse(self):
        for kind in ('replacement', 'extra', 'traversal'):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as tmp:
                r, output, job, receipt = self.history(Path(tmp))
                if kind == 'replacement':
                    (output/'v008/commit-3.json').write_bytes(b'{}')
                elif kind == 'extra':
                    (output/'extra').write_bytes(b'public placeholder')
                else:
                    receipt['operators'][0]['files'][0]['path']='../outside'
                with self.assertRaises(HARNESS.Refused):
                    HARNESS.n02_assess_stopped_capture(r, output, job, receipt, FAULTS)

    def test_minimum_head_requires_complete_original_generation_endpoint(self):
        with tempfile.TemporaryDirectory() as tmp:
            r=run(Path(tmp))
            endpoint=dict(complete=True,nodes=[dict(operator_index=i,generation={},errors=[],
                health=dict(height=2+i%2,durable_sequence=10))for i in range(9)])
            self.assertEqual(HARNESS.n02_stopped_minimum_head(r,endpoint),3)
            for invalid in (None,False,0,4097):
                bad=copy.deepcopy(endpoint);bad['nodes'][8]['health']['height']=invalid
                with self.assertRaises(HARNESS.Refused):HARNESS.n02_stopped_minimum_head(r,bad)
            endpoint['nodes'][8]['generation']=None
            with self.assertRaises(HARNESS.Refused):HARNESS.n02_stopped_minimum_head(r,endpoint)

    def test_auxiliary_role_set_is_finite_and_n02_requires_capture(self):
        base = HARNESS.AUXILIARY_ROLES
        self.assertTrue(HARNESS.auxiliary_roles_valid(base, []))
        self.assertFalse(HARNESS.auxiliary_roles_valid(base|{'nsr_stopped_history'}, []))
        self.assertFalse(HARNESS.auxiliary_roles_valid(base|{'nsr_reliability_fixture'}, ['N02']))
        valid=base|{'nsr_reliability_fixture', 'nsr_stopped_history'}
        self.assertTrue(HARNESS.auxiliary_roles_valid(valid, ['N02']))
        self.assertTrue(HARNESS.auxiliary_roles_valid(valid, ['CONFLICT']))
        self.assertFalse(HARNESS.auxiliary_roles_valid(base|{'nsr_reliability_fixture'}, ['CONFLICT']))
        self.assertFalse(HARNESS.auxiliary_roles_valid(valid|{'unexpected'}, ['N02']))
        self.assertFalse(HARNESS.auxiliary_roles_valid(valid-{'nsr_faults'}, ['N02']))

    def capture_source_fixture(self, root, image=None):
        # Mirror actual layout: local named Go files; the module is in cec-support.
        directory=root/'tools/engine-guard';directory.mkdir(parents=True,exist_ok=True)
        names=('files.go','journal.go','guard.go','provider.go','main.go','sync_protocol.go',
            'sync_control.go','sync_socket.go','sync_lifecycle.go','sync_native.go','native_storage.go',
            'native_storage_protocol.go','nsr_stopped_history_capture_test.go','sync_native_test.go')
        pins={}
        for name in names:
            path=directory/name;path.write_bytes(b'public synthetic Go source')
            pins[str(path.relative_to(root))]=HARNESS.sha(path)
        builder=root/'scripts/engine-guard-build.py';builder.parent.mkdir(parents=True,exist_ok=True)
        builder.write_bytes(b'public synthetic builder');pins[str(builder.relative_to(root))]=HARNESS.sha(builder)
        sdk=root.parent/'cec-support/upstream/cometbft-v0.38.26-cec-reference';sdk.mkdir(parents=True,exist_ok=True)
        for name in ('go.mod','go.sum'):(sdk/name).write_bytes(b'public synthetic pinned SDK module')
        go=root/'.local/toolchains/go-test/go/bin/go';go.parent.mkdir(parents=True,exist_ok=True);go.write_bytes(b'public synthetic Go compiler')
        lock=dict(schema='cec-abci-engine-lock-v0',engine=dict(commit='1'*40,
            go_mod_sha256=HARNESS.sha(sdk/'go.mod'),go_sum_sha256=HARNESS.sha(sdk/'go.sum'),go_source_changes=['go.mod','go.sum']),
            go_toolchain=dict(version='go-test',bin_go_sha256=HARNESS.sha(go)))
        lockpath=root/'artifacts/abci-engine-lock.json';lockpath.parent.mkdir(parents=True,exist_ok=True);HARNESS.write(lockpath,lock)
        pins[str(lockpath.relative_to(root))]=HARNESS.sha(lockpath)
        if image is None:
            image=root/'capture-image';image.write_bytes(b'public synthetic compiler image');image.chmod(0o500)
        role=dict(path=str(image),sha256=HARNESS.sha(image),bytes=image.stat().st_size,
            source_sha256=pins[HARNESS.FAULT_SOURCES['nsr_stopped_history']],source_files_sha256=pins)
        compiled={str(root/name):pin for name,pin in pins.items() if name.endswith('.go') and
            (not name.endswith('_test.go') or name==HARNESS.FAULT_SOURCES['nsr_stopped_history'])}
        sources=dict(compiled)
        sources.update({str(root/name):pins[name]for name in ('scripts/engine-guard-build.py','artifacts/abci-engine-lock.json')})
        sources.update({str(sdk/'go.mod'):lock['engine']['go_mod_sha256'],str(sdk/'go.sum'):lock['engine']['go_sum_sha256'],str(go):lock['go_toolchain']['bin_go_sha256']})
        command=dict(schema='cec-nsr-stopped-history-go-build-command-v1',source_manifest=sources,cwd=str(sdk),
            upstream_head=lock['engine']['commit'],upstream_dirty_files=['go.mod','go.sum'],compiler_source_files=len(compiled),native_initializers=0,
            argv=[str(go),'test','-c','-mod=readonly','-p','2','-o',str(image),*compiled],
            selected_environment=dict(GOTOOLCHAIN='local',GOWORK='off',GOENV='off',GOFLAGS='',GOPROXY='off',GOMAXPROCS='2'))
        result=dict(schema='cec-nsr-stopped-history-go-build-result-v1',exit_code=0,source_pins_unchanged=True,native_initializers=0,timed_out=False,
            compiler_artifact=dict(path=str(image),sha256=role['sha256'],bytes=role['bytes'],target='linux_amd64',profile='pinned-go-test-mod-readonly-p2'))
        records=root/'qualification';records.mkdir()
        def ref(name,value):
            path=records/name;HARNESS.write(path,value);return dict(path=str(path),sha256=HARNESS.sha(path))
        compile_pair=dict(command=ref('compile-command.json',command),result=ref('compile-result.json',result))
        test_command=dict(schema='cec-nsr-stopped-history-go-synthetic-command-v1',native_initializers=0,
            build_result_sha256=compile_pair['result']['sha256'],image_sha256=role['sha256'],source_sha256=role['source_sha256'],
            argv=[str(image),'-test.run','^TestNSRStoppedHistorySynthetic','-test.parallel','1','-test.count','1','-test.timeout','90s','-test.v'])
        test=dict(schema='cec-nsr-stopped-history-go-synthetic-result-v1',exit_code=0,image_unchanged=True,source_unchanged=True,native_initializers=0,timed_out=False,top_level_tests=['TestNSRStoppedHistorySyntheticSignedCapture', 'TestNSRStoppedHistorySyntheticReadOnlyAndLocks', 'TestNSRStoppedHistorySyntheticMissingCorruptCommitAndBounds', 'TestNSRStoppedHistorySyntheticHeadConvergence', 'TestNSRStoppedHistorySyntheticMetadataRestoreRefused', 'TestNSRStoppedHistorySyntheticCanonicalRunBinding'])
        role['compiler_binding']=dict(schema='cec-nsr-stopped-history-compiler-binding-v1',compile=compile_pair,
            synthetic=dict(command=ref('synthetic-command.json',test_command),result=ref('synthetic-result.json',test)))
        return role

    def test_source_census_requires_every_go_source_builder_lock_and_unchanged_pins(self):
        for mode in ('valid','missing-helper','missing-builder','missing-lock','missing-source','extra-module','drift','new-source'):
            with self.subTest(mode=mode),tempfile.TemporaryDirectory() as tmp:
                root=Path(tmp)/'repo';root.mkdir();role=self.capture_source_fixture(root);pins=role['source_files_sha256']
                if mode.startswith('missing-'):
                    name={'missing-helper':HARNESS.FAULT_SOURCES['nsr_stopped_history'],'missing-builder':'scripts/engine-guard-build.py',
                        'missing-lock':'artifacts/abci-engine-lock.json','missing-source':'tools/engine-guard/sync_native.go'}[mode]
                    del pins[name]
                elif mode=='extra-module':pins['tools/engine-guard/go.mod']='a'*64
                elif mode=='drift':(root/'tools/engine-guard/sync_native.go').write_bytes(b'changed public source')
                elif mode=='new-source':(root/'tools/engine-guard/new_source.go').write_bytes(b'unpinned public source')
                if mode=='valid':self.assertEqual(HARNESS.n02_capture_source_pins(root,role),pins)
                else:
                    with self.assertRaises(HARNESS.Refused):HARNESS.n02_capture_source_pins(root,role)

    def test_compiler_receipt_module_toolchain_head_and_pass_join_are_required(self):
        for mode in ('absent-binding','receipt-drift','missing-module','module-drift','toolchain-drift','head','image','compile-fail','synthetic-fail','synthetic-count','source-omission','argv','wrong-profile','wrong-target','list-duplicate','list-missing','list-unknown','list-untyped','compile-timeout','synthetic-timeout','bool-exit','bool-native','record-list','artifact-extra','artifact-relative'):
            with self.subTest(mode=mode),tempfile.TemporaryDirectory() as tmp:
                root=Path(tmp)/'repo';root.mkdir();role=self.capture_source_fixture(root);chain=role['compiler_binding']
                if mode=='absent-binding':del role['compiler_binding']
                elif mode=='receipt-drift':Path(chain['compile']['command']['path']).write_bytes(b'{}')
                elif mode=='missing-module':(root.parent/'cec-support/upstream/cometbft-v0.38.26-cec-reference/go.mod').unlink()
                elif mode=='module-drift':(root.parent/'cec-support/upstream/cometbft-v0.38.26-cec-reference/go.sum').write_bytes(b'changed module')
                elif mode=='toolchain-drift':(root/'.local/toolchains/go-test/go/bin/go').write_bytes(b'changed compiler')
                else:
                    phase,kind=('synthetic','result') if mode.startswith(('synthetic-','list-')) else ('compile','result') if mode in ('image','compile-fail','wrong-profile','wrong-target','compile-timeout','bool-exit','bool-native','record-list','artifact-extra','artifact-relative') else ('compile','command')
                    ref=chain[phase][kind];path=Path(ref['path']);value=HARNESS.read(path)
                    if mode=='head':value['upstream_head']='2'*40
                    elif mode=='image':value['compiler_artifact']['sha256']='f'*64
                    elif mode in ('compile-fail','synthetic-fail'):value['exit_code']=1
                    elif mode=='synthetic-count':value['top_level_tests']=6
                    elif mode=='wrong-profile':value['compiler_artifact']['profile']='Go test-c pinned native SDK'
                    elif mode=='wrong-target':value['compiler_artifact']['target']='NSRStoppedHistoryCaptureTestBinary'
                    elif mode=='list-duplicate':value['top_level_tests'][-1]=value['top_level_tests'][0]
                    elif mode=='list-missing':value['top_level_tests'].pop()
                    elif mode=='list-unknown':value['top_level_tests'][-1]='TestUnqualified'
                    elif mode=='list-untyped':value['top_level_tests'][-1]=[]
                    elif mode in ('compile-timeout','synthetic-timeout'):value['timed_out']=True
                    elif mode=='bool-exit':value['exit_code']=False
                    elif mode=='bool-native':value['native_initializers']=False
                    elif mode=='record-list':value=[]
                    elif mode=='artifact-extra':value['compiler_artifact']['unqualified']=True
                    elif mode=='artifact-relative':value['compiler_artifact']['path']='relative/image'
                    elif mode=='source-omission':del value['source_manifest'][str(root/'tools/engine-guard/sync_native.go')]
                    elif mode=='argv':value['argv'].remove('-mod=readonly')
                    HARNESS.write(path,value,replace=True);ref['sha256']=HARNESS.sha(path)
                with self.assertRaises((HARNESS.Refused,FileNotFoundError)):HARNESS.n02_capture_source_pins(root,role)

    def test_actual_local_capture_census_has_no_fictional_module_files(self):
        names={str(path.relative_to(ROOT))for path in (ROOT/'tools/engine-guard').glob('*.go')}
        names|={'scripts/engine-guard-build.py','artifacts/abci-engine-lock.json'}
        self.assertIn(HARNESS.FAULT_SOURCES['nsr_stopped_history'],names)
        self.assertNotIn('tools/engine-guard/go.mod',names)
        self.assertTrue(all((ROOT/name).is_file()for name in names))

    def test_materialized_capture_joins_immutable_producer_and_actual_source_census(self):
        for mode in ('valid','missing-producer','wrong-image'):
            with self.subTest(mode=mode),tempfile.TemporaryDirectory() as tmp:
                root=Path(tmp)/'repo';root.mkdir();capture=self.capture_source_fixture(root)
                pins=dict(capture['source_files_sha256'])
                for role,name in HARNESS.FAULT_SOURCES.items():
                    if role=='nsr_stopped_history':continue
                    path=root/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(b'public synthetic role source')
                    pins[name]=HARNESS.sha(path)
                roles=HARNESS.AUXILIARY_ROLES|{'nsr_reliability_fixture','nsr_stopped_history'}
                rows={role:dict(sha256=pins.get(HARNESS.FAULT_SOURCES.get(role,''),'a'*64),bytes=1)for role in roles}
                rows['nsr_stopped_history']=dict(sha256=capture['sha256'],bytes=capture['bytes'])
                producer=dict(rows['nsr_stopped_history'],producer='GO_TEST_ONLY_STOPPED_CAPTURE',compiler_binding=capture['compiler_binding'])
                if mode=='wrong-image':producer['sha256']='f'*64
                producers={}if mode=='missing-producer'else{'nsr_stopped_history':producer}
                auxiliary=dict(roles=rows,provenance=dict(source_manifest=pins,role_producers=dict(auxiliary=producers)))
                args=(root,Mock(),dict(provenance={}),auxiliary,root/'evidence','b'*64,['N02'])
                if mode=='valid':
                    _,qualified=HARNESS.materialize_auxiliary(*args)
                    self.assertEqual(qualified['nsr_stopped_history']['compiler_binding'],capture['compiler_binding'])
                    self.assertEqual(qualified['nsr_stopped_history']['source_files_sha256'],capture['source_files_sha256'])
                    self.assertEqual(HARNESS.n02_capture_source_pins(root,qualified['nsr_stopped_history']),capture['source_files_sha256'])
                else:
                    with self.assertRaisesRegex(HARNESS.Refused,'IMMUTABLE_PRODUCER_JOIN'):HARNESS.materialize_auxiliary(*args)

    def invocation(self, root, *, stage="before_first", change_manifest=False, replay_failure=False, change_job=False, change_image=False):
        repository=root/'repo';repository.mkdir(mode=0o700)
        sources=repository/'tools/engine-guard';sources.mkdir(parents=True,mode=0o700)
        runpath=HARNESS.private_directory(root/'run', create=True)
        r=run(runpath);r.manifest['canonical_path']=str(runpath);HARNESS.private_directory(runpath/'evidence',create=True)
        evidence=HARNESS.private_directory(runpath/'evidence/nsr',create=True)
        image=repository/'capture-image';image.write_bytes(b'not an executable');image.chmod(0o500)
        role=self.capture_source_fixture(repository,image)
        for name in ('generator','helper'):
            path=runpath/name;path.write_bytes(b'not an executable');path.chmod(0o500)
            r.manifest['binaries'][name]=dict(file=name,sha256=HARNESS.sha(path))
        r.binary=lambda name:str(runpath/name)
        genesis=runpath/'engine-genesis.json';genesis.write_bytes(b'{}');genesis.chmod(0o600)
        r.manifest['engine_genesis_sha256']=HARNESS.sha(genesis)
        HARNESS.write(runpath/'manifest.json',r.manifest);r.manifest_hash=HARNESS.sha(runpath/'manifest.json')
        endpoint=dict(complete=True,nodes=[dict(operator_index=i,generation={},errors=[],
            health=dict(height=2,durable_sequence=10))for i in range(9)])
        commands=Mock();store=Mock();store.verify.return_value=image
        faults=SimpleNamespace(digest=FAULTS.digest,read_json=FAULTS.read_json,read_bytes=FAULTS.read_bytes,
            fingerprint=Mock(return_value=dict(files={'original-key-and-history':'synthetic-unchanged'})))
        def capture(label,argv,seconds,environment):
            self.assertEqual(argv,[str(image),'-test.run=^TestNSRStoppedHistoryCapture$','-test.count=1'])
            self.assertTrue(type(seconds) is int and 1 <= seconds <= 300)
            jobpath=Path(environment['CEC_NSR_STOPPED_HISTORY_JOB']);job=FAULTS.read_json(jobpath)
            self.assertEqual(job['minimum_head'],2);self.assertEqual(job['manifest_sha256'],r.manifest_hash)
            output=Path(job['output_directory'])
            # Build a synthetic public capture in a separate temporary child, then
            # move its public files into the helper's pre-created empty output.
            fixture_root=HARNESS.private_directory(root/'public-fixture',create=True)
            _, generated, _, receipt=self.history(fixture_root)
            for item in generated.iterdir():item.rename(output/item.name)
            receipt.update({k:job[k]for k in ('run_id','manifest_sha256','capture_binary_sha256','engine_genesis_sha256','minimum_head')})
            HARNESS.write(output/'capture.json',receipt,replace=True)
            if change_manifest:(runpath/'manifest.json').write_bytes(b'{}')
            if change_job:jobpath.write_bytes(b'{}')
            if change_image:
                image.chmod(0o600);image.write_bytes(b'changed public synthetic image');image.chmod(0o500)
            return dict(pid=11,start_ticks=22,exit_code=0,timed_out=False,argv=argv,finished_ns=33)
        commands.run.side_effect=capture
        def replay(label,argv,seconds,images):
            self.assertEqual(argv,[r.binary('generator'),'__replay',str(runpath),
                str(runpath/('evidence/nsr-stopped-history-'+stage)/label[-4:]),'3'])
            return dict(exit_code=1 if replay_failure else 0,timed_out=False,failure_code=None,
                cleanup='REAPED_COMPLETE_OWNED_SESSION',subreaper_restoration='RESTORED_PRIOR',
                value=dict(height=3,native_tip_hex='a'*64,root_hex='b'*64))
        commands.run_replay.side_effect=replay
        kwargs=dict(stage=stage,endpoint=endpoint,qualified={'nsr_stopped_history':role},
            repository=repository,store=store,faults=faults,commands=commands)
        return r,evidence,commands,kwargs

    def test_capture_command_job_image_and_all_nine_strict_replays_are_bound(self):
        with tempfile.TemporaryDirectory() as tmp:
            r,evidence,commands,kwargs=self.invocation(Path(tmp))
            result=HARNESS.n02_stopped_history(None,r,evidence,**kwargs)
            self.assertEqual(result['height'],3);self.assertEqual(result['validators'],9)
            self.assertEqual(commands.run.call_count,1);self.assertEqual(commands.run_replay.call_count,9)
            jobref=result['capture_job'];self.assertEqual(HARNESS.sha(Path(jobref['path'])),jobref['sha256'])
            self.assertEqual(result['capture_command']['argv'][1],'-test.run=^TestNSRStoppedHistoryCapture$')
            self.assertEqual(kwargs['faults'].fingerprint.call_count,2)

    def authenticated_invocation(self, root):
        r,evidence,commands,kwargs=self.invocation(root,stage='post_fault')
        commands.directory=HARNESS.private_directory(evidence/'commands',create=True)
        owner=kwargs['repository']/'harness-image';owner.write_bytes(b'public synthetic historical harness');owner.chmod(0o500)
        kwargs['qualified']['nsr_harness']=dict(path=str(owner),sha256=HARNESS.sha(owner),bytes=owner.stat().st_size)
        capture=kwargs['qualified']['nsr_stopped_history'];capture['bytes']=Path(capture['path']).stat().st_size
        images={capture['sha256']:Path(capture['path']),HARNESS.sha(owner):owner}
        kwargs['store'].verify.side_effect=lambda pin,size:images[pin]
        kwargs['store'].object.side_effect=lambda pin:images[pin]
        # Retain actual producer API shapes, including command.json written
        # before the restoration field and the explicit final sidecar.
        original=commands.run.side_effect
        def capture_record(label,argv,seconds,environment):
            record=original(label,argv,seconds,environment)
            record.update(label=label,started_ns=10,finished_ns=33)
            folder=HARNESS.private_directory(commands.directory/label,create=True)
            HARNESS.write(folder/'command.json',record)
            return record
        commands.run.side_effect=capture_record
        def replay_record(label,argv,seconds,roles):
            folder=HARNESS.private_directory(commands.directory/label,create=True)
            summary=dict(status='VERIFIED_SIGNED_FULL_REPLAY',height=3,verified_blocks=3,
                         native_tip_hex='a'*64,root_hex='b'*64,state_hash_hex='c'*64,tree_size=2,
                         spent_count=1,issued_atomic='10',burned_atomic='1',
                         engine_genesis_sha256=r.manifest['engine_genesis_sha256'])
            HARNESS.write(folder/'stdout',summary);(folder/'stderr').write_bytes(b'');(folder/'stderr').chmod(0o600)
            record=dict(label=label,argv=argv,image_roles=roles,owner_source_sha256=HARNESS.sha(owner),
                image_inodes={name:[Path(item['path']).stat().st_dev,Path(item['path']).stat().st_ino]for name,item in roles.items()},
                exit_code=0,timed_out=False,failure_code=None,cleanup='REAPED_COMPLETE_OWNED_SESSION',value=summary)
            for stream in ('stdout','stderr'):
                record[stream+'_bytes']=(folder/stream).stat().st_size;record[stream+'_sha256']=HARNESS.sha(folder/stream)
            HARNESS.write(folder/'command.json',record)
            HARNESS.write(folder/'subreaper-restoration.json',dict(status='RESTORED_PRIOR',prior=0))
            record['subreaper_restoration']='RESTORED_PRIOR'
            return record
        commands.run_replay.side_effect=replay_record
        kwargs['faults']=FAULTS
        return r,evidence,commands,kwargs

    def test_stopped_producer_result_reauthenticates_actual_augmented_disk_layout(self):
        with tempfile.TemporaryDirectory()as tmp:
            r,evidence,commands,kwargs=self.authenticated_invocation(Path(tmp))
            with patch.object(FAULTS,'fingerprint',return_value=dict(files={'original':'synthetic-unchanged'})):
                verified=HARNESS.n02_stopped_history(None,r,evidence,**kwargs)
            stored=HARNESS.read(Path(verified['result_reference']['path']))
            self.assertNotIn('result_reference',stored)
            auth=dict(qualified=kwargs['qualified'],repository=kwargs['repository'],store=kwargs['store'],faults=FAULTS,commands=commands,owner_role=kwargs['qualified']['nsr_harness'])
            self.assertIs(HARNESS.n02_reauthenticate_stopped_history(r,verified,**auth),verified)
            self.assertFalse((r.path/verified['evidence']/'result.json').exists())
            self.assertFalse(any((r.path/verified['evidence']).glob('*-observer.log')))
            self.assertNotEqual(verified['commands'][0]['owner_source_sha256'],HARNESS.sha(Path(HARNESS.__file__)))
            self.assertEqual(commands.run_replay.call_count,9)  # Reader starts no extra observer.

    def test_stopped_reauthenticator_refuses_mutated_projection_paths_roles_streams_and_context(self):
        for mode in ('result','missing-reference','path','job','capture','file','source','context','owner',
                     'argv','role','command','stdout','summary','restoration','missing-context'):
            with self.subTest(mode=mode),tempfile.TemporaryDirectory()as tmp:
                r,evidence,commands,kwargs=self.authenticated_invocation(Path(tmp))
                with patch.object(FAULTS,'fingerprint',return_value=dict(files={'original':'synthetic-unchanged'})):
                    verified=HARNESS.n02_stopped_history(None,r,evidence,**kwargs)
                auth=dict(qualified=kwargs['qualified'],repository=kwargs['repository'],store=kwargs['store'],faults=FAULTS,commands=commands,owner_role=kwargs['qualified']['nsr_harness'])
                resultpath=Path(verified['result_reference']['path'])
                folder=commands.directory/'stopped-history-post_fault-v000'
                if mode=='result':verified['verified']['height']=2
                elif mode=='missing-reference':verified.pop('result_reference')
                elif mode=='path':verified['result_reference']['path']=str(resultpath.parent/'../strict-replay-result.json')
                elif mode=='job':Path(verified['capture_job']['path']).write_bytes(b'{}')
                elif mode=='capture':Path(verified['capture_reference']['path']).write_bytes(b'{}')
                elif mode=='file':(r.path/verified['evidence']/'v000/block-1.json').write_bytes(b'{}')
                elif mode=='source':verified['source_files_sha256']['scripts/engine-guard-build.py']='0'*64
                elif mode=='context':r.manifest['run_id']='0'*32
                elif mode=='owner':verified['commands'][0]['owner_source_sha256']='0'*64
                elif mode=='argv':verified['commands'][0]['argv'][-1]='2'
                elif mode=='role':verified['commands'][0]['image_roles']['helper']['sha256']='0'*64
                elif mode=='command':(folder/'command.json').write_bytes(b'{}')
                elif mode=='stdout':(folder/'stdout').write_bytes(b'{}')
                elif mode=='summary':verified['commands'][0]['value']['status']='UNVERIFIED'
                elif mode=='restoration':HARNESS.write(folder/'subreaper-restoration.json',dict(status='FAIL_RETAINED',prior=0),replace=True)
                elif mode=='missing-context':auth['owner_role']=None
                # Changed in-memory roles/commands cannot rely only on original
                # result projection failing: refresh that synthetic result pin
                # so the reader must reject their actual independently bound IO.
                if mode in ('owner','argv','role','summary'):
                    HARNESS.write(resultpath,{k:v for k,v in verified.items()if k!='result_reference'},replace=True)
                    verified['result_reference']['sha256']=HARNESS.sha(resultpath)
                with self.assertRaises((HARNESS.Refused,FAULTS.Failure,OSError)):
                    HARNESS.n02_reauthenticate_stopped_history(r,verified,**auth)

    def test_worker_passes_explicit_stopped_replay_authenticator_to_invalid_census(self):
        calls=[node for node in ast.walk(worker)if isinstance(node,ast.Call)
               and isinstance(node.func,ast.Attribute)and node.func.attr=='stopped_invalid']
        self.assertEqual(len(calls),1)
        callback=next(arg.value for arg in calls[0].keywords if arg.arg=='stopped_replay_authenticator')
        self.assertIsInstance(callback,ast.Lambda)
        self.assertEqual(callback.body.func.id,'n02_reauthenticate_stopped_history')
        owner=next(arg.value for arg in callback.body.keywords if arg.arg=='owner_role')
        self.assertEqual(ast.unparse(owner),"auxiliary['roles']['nsr_harness']")

    def test_mutated_original_manifest_and_failed_observer_do_not_upgrade(self):
        for mode in ('manifest','job','image','observer','original-history'):
            with self.subTest(mode=mode),tempfile.TemporaryDirectory() as tmp:
                r,evidence,commands,kwargs=self.invocation(Path(tmp),change_manifest=mode=='manifest',
                    replay_failure=mode=='observer',change_job=mode=='job',change_image=mode=='image')
                if mode == 'original-history':kwargs['faults'].fingerprint.side_effect=[dict(files={'original':'retained'}),dict(files={'original':'changed'})]
                with self.assertRaises(HARNESS.Refused):HARNESS.n02_stopped_history(None,r,evidence,**kwargs)
                self.assertFalse((evidence/'stopped-history-job-before_first/strict-replay-result.json').exists())
                self.assertEqual(commands.run_replay.call_count,0 if mode in ('manifest','job','image') else 1 if mode=='observer' else 9)

    def test_warm_baseline_uses_stopped_head_and_same_deadline_before_restart(self):
        for failed_capture in (False,True):
            with self.subTest(failed_capture=failed_capture),tempfile.TemporaryDirectory() as tmp:
                root=Path(tmp);r=run(root);evidence=HARNESS.private_directory(root/'evidence',create=True)
                events=[];r.stop=Mock(side_effect=lambda:events.append('stop') or dict(status='STOPPED'))
                r.start=Mock(side_effect=lambda:events.append('restart') or dict(ready=True))
                metrics=SimpleNamespace(path=evidence/'metrics.jsonl',
                    capture=Mock(side_effect=lambda _:events.append('endpoint') or dict(complete=True)),
                    stop=Mock(side_effect=lambda:events.append('metrics-stop')))
                metrics.path.write_bytes(b'synthetic metrics')
                packet=b'synthetic payment';receipt=b'synthetic receipt'
                faults=SimpleNamespace(fetch_receipt=Mock(return_value=(receipt,packet)),
                    write_loss_proof_bytes=Mock(return_value='f'*64),default_plan=Mock(return_value={}),
                    genuine_pressure_inputs=Mock(return_value=dict(peer_probe_inputs={'valid_duplicate':{}},mutation={})))
                helper=SimpleNamespace(verify_after_measurement=Mock(side_effect=AssertionError('live verification must not be used')))
                ready=dict(wait_limit_seconds=300,clock_monotonic_ns=time.monotonic_ns(),
                    clock_bridge=dict(boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
                    time_namespace_inode=os.stat('/proc/self/ns/time').st_ino))
                expected_deadline=ready['clock_monotonic_ns']+300*HARNESS.SECOND
                captured=dict(height=3,result_reference=dict(path='synthetic-stopped-replay',sha256='7'*64))
                def capture(*args,**kwargs):
                    events.append('capture')
                    self.assertEqual(kwargs['stage'],'warm_before')
                    self.assertEqual(kwargs['deadline_ns'],expected_deadline)
                    if failed_capture:raise HARNESS.Refused('STOPPED_CAPTURE_COMMAND_FAILED')
                    return captured
                def census(*args,**kwargs):
                    events.append('census');self.assertIs(kwargs['verified'],captured)
                    self.assertEqual(kwargs['deadline_ns'],expected_deadline)
                    return dict(invocation=dict(raw_reference=dict(path=str(evidence/'RAW.json'))),fields={})
                state=dict(tx_id_hex='e'*64,prepared={},prepared_fields={})
                with patch.object(HARNESS,'warmup_payment',return_value=packet),patch.object(HARNESS,'durable_floors',return_value={}),patch.object(HARNESS,'n02_stopped_history',side_effect=capture),patch.object(HARNESS,'n02_stopped_valid',side_effect=census)as oracle:
                    arguments=dict(state=state,faults=faults,reliability=SimpleNamespace(transaction_id=lambda _:'a'*64),
                        helper=helper,metrics=metrics,ready=ready,qualified={'nsr_reliability_fixture':dict(sha256='c'*64,source_sha256='d'*64)},
                        repository=root,store=None,auxiliary_commands=[],driver_alive=lambda:True,commands=Mock())
                    if failed_capture:
                        with self.assertRaises(HARNESS.Refused):HARNESS.n02_warm_baseline(None,r,evidence,**arguments)
                        oracle.assert_not_called();r.start.assert_not_called();self.assertNotIn('warm_before',state)
                    else:
                        HARNESS.n02_warm_baseline(None,r,evidence,**arguments)
                        self.assertEqual(events,['endpoint','metrics-stop','stop','capture','census','restart'])
                        self.assertEqual(state['warm_stopped_replay_reference'],captured['result_reference'])
                        self.assertEqual(state['ready_deadline_ns'],expected_deadline)

    def test_every_stopped_stage_uses_discovered_head_and_strict_nine_replays(self):
        for stage in ('before_first','after_first','after_repeat','warm_before','restart_before','post_fault'):
            with self.subTest(stage=stage),tempfile.TemporaryDirectory() as tmp:
                r,evidence,commands,kwargs=self.invocation(Path(tmp),stage=stage)
                verified=HARNESS.n02_stopped_history(None,r,evidence,**kwargs)
                self.assertEqual(verified['height'],3)
                self.assertEqual(commands.run.call_count,1);self.assertEqual(commands.run_replay.call_count,9)
                self.assertIs(HARNESS.require_stopped_capture(r,verified,kwargs['faults']),verified)

    def test_ready_deadline_is_not_extended_or_retried(self):
        with tempfile.TemporaryDirectory() as tmp:
            r,evidence,commands,kwargs=self.invocation(Path(tmp),stage='warm_before')
            kwargs['deadline_ns']=time.monotonic_ns()-1
            with self.assertRaisesRegex(HARNESS.Refused,'N02_READY_BARRIER_EXPIRED'):
                HARNESS.n02_stopped_history(None,r,evidence,**kwargs)
            commands.run.assert_not_called();commands.run_replay.assert_not_called()

    def test_capture_and_replay_share_original_ready_deadline_budget(self):
        with tempfile.TemporaryDirectory() as tmp:
            r,evidence,commands,kwargs=self.invocation(Path(tmp),stage='warm_before')
            kwargs['deadline_ns']=time.monotonic_ns()+10*HARNESS.SECOND
            verified=HARNESS.n02_stopped_history(None,r,evidence,**kwargs)
            self.assertEqual(verified['height'],3)
            self.assertLessEqual(commands.run.call_args.args[2],10)
            self.assertTrue(all(1 <= call.args[2] <= 10 for call in commands.run_replay.call_args_list))

    def test_exact_head_consumers_refuse_live_only_verified_prefix(self):
        with tempfile.TemporaryDirectory() as tmp:
            r=run(Path(tmp));verified=dict(status='PASS',validators=9,height=2,evidence='live-history')
            with self.assertRaisesRegex(HARNESS.Refused,'STOPPED_ORACLE_CAPTURE_REQUIRED'):
                HARNESS.n02_stopped_valid(None,r,Path(tmp),faults=FAULTS,qualified={},repository=Path(tmp),
                    store=None,auxiliary_commands=[],tag='warm-before',payment_ref={},original_receipts=[],
                    rejected_receipts=[],verified=verified,floors={},source_binding={})
            with self.assertRaisesRegex(HARNESS.Refused,'STOPPED_ORACLE_CAPTURE_REQUIRED'):
                HARNESS.run_conflict_audit(None,r,Path(tmp),faults=FAULTS,qualified={},repository=Path(tmp),
                    store=None,auxiliary_commands=[],seeded_reference={},verified=verified,floors={})

    def test_capture_failure_never_restarts_or_offers_peer_job(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);r=run(root);r.stop=Mock(return_value=dict(status='STOPPED'));r.start=Mock()
            evidence=HARNESS.private_directory(root/'evidence',create=True)
            class Metrics:
                def __init__(self,*args):self.path=args[3];self.path.write_bytes(b'synthetic metrics')
                def start(self):pass
                def capture(self,*args):return dict(complete=True)
                def stop(self):pass
            with patch.object(HARNESS,'Metrics',Metrics),patch.object(HARNESS,'n02_direct_plan',return_value=({},None,'v000')),patch.object(HARNESS,'durable_floors',return_value={}),patch.object(HARNESS,'n02_stopped_history',side_effect=HARNESS.Refused('STOPPED_CAPTURE_COMMAND_FAILED')),patch.object(HARNESS,'n02_pending_census')as census,patch.object(HARNESS,'n02_direct_job')as offer:
                with self.assertRaises(HARNESS.Refused):
                    HARNESS.n02_duplicate_history(None,r,evidence,state={},faults=None,reliability=None,
                        helper=None,qualified={},repository=root,store=None,auxiliary_commands=[],resource_sampler=None,commands=Mock())
                r.start.assert_not_called();census.assert_not_called();offer.assert_not_called()


if __name__ == "__main__":
    unittest.main(verbosity=2)
