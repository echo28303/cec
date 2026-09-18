#!/usr/bin/env python3
"""Public component integration only; no native/R1/A4 acceptance.

Real retained S children run the real delivery gate and forwarder classes with
explicit public loopback endpoint substitution from the existing fixture. The
observer executes the held original code with synthetic artifacts and clock.
Post observations below are deliberately AFTER forwarding stop: they qualify
terminal-record plumbing only, never live recovery or native propagation.
The live-release seam check records that limitation explicitly.
"""
from __future__ import annotations

import copy
import importlib.util
import json
import os
from pathlib import Path
import shutil
import sys
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]
EVIDENCE = Path(sys.argv[1]).resolve()


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


D = load('join_delivery_fixture', ROOT / 'crates/cec-lab/tests/publication_delivery_adapter.py')
O = load('join_observer_fixture', ROOT / 'crates/cec-lab/tests/publication_recovery_observer.py')
A, S, M = D.A, D.S, O.M
METRICS = {'live_recovery_qualification': 'NOT_RUN', 'native_runs': 0, 'tests': []}


class Join(unittest.TestCase):
    session = D.Adapter.session
    launch = D.Adapter.launch
    released = D.Adapter.released

    def setUp(self):
        D.Adapter.setUp(self)
        self.output = EVIDENCE / self._testMethodName
        self.addCleanup(self.save_after_close)
        self.observers = []
        self.value['end_ns'] = self.value['start_ns'] + 80 * M.NS
        S.PLAN['work_deadline_ns'] = self.value['start_ns'] + 90 * M.NS
        S.PLAN['stop_deadline_ns'] = self.value['start_ns'] + 110 * M.NS

    def close_children(self):
        D.Adapter.close_children(self)

    def save_after_close(self):
        for fixture in self.observers:
            fixture.observer.close()
        # Actual retained lifecycle close first, preserve every public artifact next.
        self.close_children()
        shutil.copytree(self.directory, self.output)
        rows = [dict(item['record']) for item in S.OWNED]
        (self.output / 'joined-owned-closeout.json').write_bytes(M.encoded(rows))
        METRICS['tests'].append({'name': self._testMethodName, 'children': rows,
            'original_invocations': sum(scope.name == 'original' for fixture in self.observers
                                        for scope in fixture.observer.scopes),
            'request_calls': sum(len(fixture.calls) for fixture in self.observers)})

    def observer(self, delay_ns=0):
        context = {key: 'public-synthetic-' + key for key in M.CONTEXT_FIELDS}
        context.update(run_id=self.value['context']['run_id'],
            config_hash=self.value['context']['config_sha256'],
            manifest_sha256=self.value['context']['manifest_sha256'],
            profile_id='CEC-IRONWOOD-V3', runtime_plan_sha256=self.value['runtime_plan_sha256'],
            route_plan_sha256=self.value['route_plan_sha256'],
            boot_id=self.value['clock']['boot_id'],
            time_namespace=str(self.value['clock']['time_namespace']))
        def declaration(value):
            value.update(context=context, pre_deadline_ns=self.value['release_ns'] - 100_000_000,
                release_ns=self.value['release_ns'], work_deadline_ns=S.PLAN['work_deadline_ns'])
        def expected(value):
            value.clear()
            value.update(context)
        fixture = O.Fixture(self.directory, declaration_edit=declaration, context_edit=expected)
        fixture.context = context
        fixture.release = self.value['release_ns']
        fixture.ready_at = fixture.release + delay_ns
        fixture.clock.now = self.value['start_ns']
        self.observers.append(fixture)
        return fixture

    def terminal_release(self, delivery, fixture):
        self.assertTrue(delivery.stopped)
        readiness = delivery.require_post_readiness_failures(self.value['start_ns'])
        self.assertEqual(readiness['route_indices'], self.value['route_indices'])
        raw = delivery.results['v000']
        result = S.parsed(raw)
        self.assertEqual(result['context'], self.value['context'])
        gate = result['gate']
        self.assertEqual(gate['clock'], self.value['clock'])
        self.assertEqual(gate['release_ns'], fixture.value['release_ns'])
        self.assertEqual(gate['plan_sha256'], fixture.context['route_plan_sha256'])
        self.assertEqual(fixture.context['runtime_plan_sha256'], self.value['runtime_plan_sha256'])
        self.assertEqual(gate['release_count'], 1)
        fixture.clock.now = gate['actual_release_ns']
        # Request/clock synthetic, release timing and evidence hash actually retained.
        fixture.ready_at += gate['actual_release_ns'] - fixture.release
        return {'input_sha256': M.sha(fixture.raw), 'context': fixture.context,
            'scheduled_release_ns': gate['release_ns'], 'actual_release_ns': gate['actual_release_ns'],
            'evidence_sha256': M.sha(raw)}

    def stopped_fixture(self, delay_ns=0):
        fixture = self.observer(delay_ns)
        with patch.object(S, 'start_exec', side_effect=self.launch):
            with self.session() as delivery:
                self.assertEqual(fixture.observer.pre_release()['artifacts'], 5)
                self.assertLess(S.now_ns(), self.value['release_ns'])
                self.released()
        return delivery, fixture, self.terminal_release(delivery, fixture)

    def test_terminal_release_and_pre_post_census_component_only(self):
        delivery, fixture, release = self.stopped_fixture()
        result = fixture.observer.post_release(release)
        self.assertEqual(result['original']['status'], 'PASS')
        self.assertEqual(result['recovery']['status'], 'PASS')
        self.assertEqual(result['recovery']['artifacts'], 12)
        self.assertNotIn('status', result)
        self.assertEqual(len(fixture.calls), 48)
        self.assertTrue(all(row['identity_absent'] for row in delivery.census))
        self.assertEqual(json.loads((fixture.observer.directory / 'authenticated-release.json').read_bytes()), release)

    def test_literal_original_fail_separate_from_later_recovery_pass(self):
        _, fixture, release = self.stopped_fixture(32 * M.NS)
        result = fixture.observer.post_release(release)
        literal_path = fixture.observer.directory / 'original/result.json'
        literal = literal_path.read_bytes()
        self.assertEqual(result['original']['status'], 'FAIL')
        self.assertEqual(result['original']['code'], 'PUBLICATION_PROPAGATION_POLL_LIMIT')
        self.assertEqual(result['original']['calls'], 480)
        self.assertEqual(result['recovery']['status'], 'PASS')
        self.assertEqual(result['recovery']['observed_ns'], release['actual_release_ns'] + 32 * M.NS)
        with self.assertRaises(fixture.observer.original.PublicationFailure) as got:
            fixture.observer.require_original_pass()
        self.assertIs(got.exception, fixture.observer.original_error)
        self.assertEqual(literal_path.read_bytes(), literal)
        self.assertEqual(json.loads(literal), result['original'])

    def test_live_release_evidence_seam_is_not_available(self):
        fixture = self.observer()
        with patch.object(S, 'start_exec', side_effect=self.launch):
            with self.session() as delivery:
                fixture.observer.pre_release()
                self.released()
                self.assertTrue(all(S.owned_identity(item, True) is not False for item in delivery.items.values()))
                # Positive check of the actual unsupported seam, not a claim that
                # a scheduled deadline authenticates the gate's release event.
                self.assertEqual(delivery.results, {})
                self.assertTrue(all('actual_release_ns' not in S.parsed(raw) for raw in delivery.ready.values()))
                self.assertEqual(list(self.directory.glob('delivery-*-result.json')), [])
                (self.directory / 'live-release-seam.json').write_bytes(M.encoded({
                    'status': 'BLOCKED', 'code': 'NO_RETAINED_LIVE_RELEASE_EVENT',
                    'retained_children_live': 5, 'observer_state': fixture.observer.state,
                    'scheduled_release_ns': self.value['release_ns'],
                    'native_recovery': 'NOT_RUN', 'post_release_called': False}))
        self.assertEqual(fixture.observer.state, 'PRE_DONE')

    def test_request_cancellation_aborts_all_retained_children(self):
        fixture = self.observer()
        original = KeyboardInterrupt('PUBLIC_COMPONENT_CANCEL')
        fixture.raise_error = original
        with self.assertRaises(KeyboardInterrupt) as got, patch.object(S, 'start_exec', side_effect=self.launch):
            with self.session(), fixture.observer:
                fixture.observer.pre_release()
        self.assertIs(got.exception, original)
        self.assertEqual(len(S.OWNED), 5)
        self.assertTrue(all(item['record']['reaped'] and item['record']['identity_absent'] for item in S.OWNED))
        self.assertTrue(all(scope.sink.fd is None for scope in fixture.observer.scopes))

    def test_request_error_after_evidence_close_preserves_primary_and_closes_children(self):
        fixture = self.observer()
        original = RuntimeError('PUBLIC_COMPONENT_REQUEST_ERROR')
        def closed_sink_error(*args, **kwargs):
            fixture.observer.scopes[0].sink.close()
            raise original
        fixture.observer.request = closed_sink_error
        with self.assertRaises(RuntimeError) as got, patch.object(S, 'start_exec', side_effect=self.launch):
            with self.session(), fixture.observer:
                fixture.observer.pre_release()
        self.assertIs(got.exception, original)
        fixture.observer.best_effort(fixture.observer.sink, 'failure.json', {'code': 'PUBLIC_CLOSED'})
        with self.assertRaisesRegex(M.Failure, 'EVIDENCE_CLOSED'):
            fixture.observer.sink.write('closed.json', b'PUBLIC')
        self.assertFalse((ROOT / 'failure.json').exists())
        self.assertFalse((ROOT / 'closed.json').exists())
        self.assertFalse((fixture.observer.directory / 'closed.json').exists())
        self.assertTrue(all(item['record']['reaped'] for item in S.OWNED))

    def test_context_time_and_release_mismatch_reject_before_post_request(self):
        _, fixture, release = self.stopped_fixture()
        for mode in ('context', 'clock_context', 'scheduled', 'actual_past', 'actual_future', 'input'):
            bad = copy.deepcopy(release)
            if mode == 'context': bad['context']['route_plan_sha256'] = '00' * 32
            elif mode == 'clock_context': bad['context']['time_namespace'] = 'different'
            elif mode == 'scheduled': bad['scheduled_release_ns'] += 1
            elif mode == 'actual_past': bad['actual_release_ns'] = fixture.release - 1
            elif mode == 'actual_future': bad['actual_release_ns'] = fixture.clock() + 1
            else: bad['input_sha256'] = '00' * 32
            calls = len(fixture.calls)
            with self.subTest(mode=mode), self.assertRaisesRegex(M.Failure, 'AUTHENTICATED_RELEASE_(JOIN|TIME)'):
                fixture.observer.post_release(bad)
            self.assertEqual(len(fixture.calls), calls)
        result = fixture.observer.post_release(release)
        self.assertEqual(result['recovery']['status'], 'PASS')

    def test_counterexample_closed_observer_must_reject_before_new_request(self):
        fixture = self.observer()
        with patch.object(S, 'start_exec', side_effect=self.launch):
            with self.session():
                fixture.observer.close()
                with self.assertRaisesRegex(M.Failure, 'EVIDENCE_CLOSED'):
                    fixture.observer.pre_release()
                self.assertEqual(len(fixture.calls), 0,
                    'Closed observer must fail before creating a scope or issuing requests')


if __name__ == '__main__':
    EVIDENCE.mkdir(mode=0o700)
    D.RESOURCES = D.resources()
    assert D.RESOURCES['cpus'] == list(range(20, 24))
    assert D.RESOURCES['memory_max_bytes'] == 4 * 1024**3
    before = D.F.checked_resources(D.RESOURCES)
    zero = {'max_bytes': 0, 'current_bytes': 0, 'peak_bytes': 0, 'events': {'high': 0, 'max': 0, 'fail': 0}}
    assert before == zero
    result = unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(Join))
    after = D.F.checked_resources(D.RESOURCES)
    children = Path(f'/proc/self/task/{os.getpid()}/children').read_text().strip()
    report = {'schema': 'cec-publication-delivery-observer-join-tests-v1', 'scope': __doc__,
        'tests_run': result.testsRun, 'failures': len(result.failures), 'errors': len(result.errors),
        'metrics': METRICS, 'synthetic_request_calls': O.TEST_METRICS['request_calls'],
        'original_invocations': sum(row['original_invocations'] for row in METRICS['tests']),
        'retained_child_count': sum(len(row['children']) for row in METRICS['tests']),
        'swap_before': before, 'swap_after': after,
        'direct_children': children, 'pid': os.getpid(), 'start_ticks': S.process(os.getpid())['start_ticks'],
        'resources': D.RESOURCES,
        'sources': {str(path.relative_to(ROOT)): M.sha(path.read_bytes()) for path in
            [Path(__file__), ROOT / 'scripts/cec-publication-delivery-adapter.py',
             ROOT / 'scripts/cec-publication-recovery-observer.py',
             ROOT / 'crates/cec-lab/tests/publication_delivery_adapter.py',
             ROOT / 'crates/cec-lab/tests/publication_recovery_observer.py']}}
    (EVIDENCE / 'closeout.json').write_bytes(M.encoded(report))
    print(json.dumps(report, sort_keys=True), flush=True)
    raise SystemExit(0 if result.wasSuccessful() and result.testsRun and before == after == zero and not children else 1)
