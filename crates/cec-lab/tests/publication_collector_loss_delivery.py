#!/usr/bin/env python3
"""Public route and retained-child fixtures only; no native collector-loss credit.

Reuse the existing loopback child fixture, real G/F/R contracts and S retained
process/closeout APIs. Only namespace/image launch and socket endpoints are
substituted. This suite owns its explicit20–23/4GiB budget; the original suite's
16–19 budget and all original files remain unchanged.
"""
from __future__ import annotations
import copy
import importlib.util
import json
import os
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]
path = ROOT / 'crates/cec-lab/tests/publication_delivery_adapter.py'
spec = importlib.util.spec_from_file_location('collector_loss_public_fixture', path)
D = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = D
spec.loader.exec_module(D)
A, S, G, F, R = D.A, D.S, D.G, D.F, D.R


def setUpModule():
    D.RESOURCES = D.resources()
    if D.RESOURCES['cpus'] != list(range(20, 24)) or D.RESOURCES['memory_max_bytes'] != 4 * 1024**3:
        raise RuntimeError('EXACT_COLLECTOR_LOSS_PUBLIC_RAM_BUDGET_REQUIRED')
    D.BEFORE = F.checked_resources(D.RESOURCES)
    if D.BEFORE != {'max_bytes': 0, 'current_bytes': 0, 'peak_bytes': 0,
                    'events': {'high': 0, 'max': 0, 'fail': 0}}:
        raise RuntimeError('ZERO_SWAP_REQUIRED')


def tearDownModule():
    if D.BEFORE is not None:
        D.tearDownModule()


class Delivery(unittest.TestCase):
    close_children = D.Adapter.close_children

    def setUp(self):
        D.Adapter.setUp(self)
        self.r1 = copy.deepcopy(self.value)
        self.value['schema'] = 'cec-collector-loss-delivery-input-v1'
        self.value['route_indices'] = [i for i, row in enumerate(S.PLAN['routes']['routes'])
            if row['namespace'] == 'v001' and row['service'] == 'cec_peer'
            and row['direction'] in ('ingress', 'egress')]
        self.session_type = A.CollectorLossDeliverySession

    def session(self):
        raw = S.encoded(self.value)
        return self.session_type(S, G, F, R, raw, A.sha(raw), self.adapter_sha, self.before,
                                 {role: self.netfd for role in A.ROLES}, self.userfd)

    def launch(self, label, netfd, userfd, argv, expected_sha, interactive=False):
        self.assertEqual((netfd, userfd, expected_sha, interactive),
            (self.netfd, self.userfd, S.PLAN['input']['tool_images']['python']['sha256'], True))
        victim = self.session_type._gate_role
        prefix = self.session_type._prefix
        gated = label == prefix + '-' + victim
        self.assertEqual(Path(argv[3]).name, 'cec-net-delivery-gate.py' if gated else 'cec-net-forwarder.py')
        self.launched.append(label)
        item = S.retain(label, [sys.executable, '-I', '-B', str(path), '--public-child',
            argv[5], argv[7], self.behavior if gated else 'normal'], interactive=True)
        if self.behavior == 'launch-error':
            raise self.original
        return item

    def test_exact_real_route_projection_and_unchanged_other_lanes(self):
        session = self.session()
        rows = [S.PLAN['routes']['routes'][i] for i in self.value['route_indices']]
        self.assertEqual(len(rows), 4)
        self.assertEqual({(v['namespace'], v['direction'], v['service'], v['target_operator']) for v in rows},
            {('v001', 'egress', 'cec_peer', r) for r in ('v000', 'v002', 'v003')}
            | {('v001', 'ingress', 'cec_peer', 'v001')})
        self.assertEqual(session._gate_role, 'v001')
        self.assertEqual(S.OWNED, [])

    def test_both_entrypoints_refuse_other_case_before_launch(self):
        for session_type, value in [(A.DeliverySession, self.value), (A.CollectorLossDeliverySession, self.r1)]:
            self.session_type, self.value = session_type, value
            with self.subTest(session=session_type.__name__), self.assertRaisesRegex(A.Failure, 'DELIVERY_INPUT_FIELDS'):
                self.session()
        self.assertEqual(S.OWNED, [])

    def test_missing_extra_duplicate_order_bool_wrong_role_and_lane_refused(self):
        original = copy.deepcopy(self.value)
        routes = S.PLAN['routes']['routes']
        other_role = [i for i,r in enumerate(routes) if r['namespace']=='v000' and r['service']=='cec_peer']
        native = next(i for i,r in enumerate(routes) if r['namespace']=='v001' and r['service']=='native_p2p')
        api = next(i for i,r in enumerate(routes) if r['namespace']=='v001' and r['service']=='api')
        indexes = original['route_indices']
        invalid = [indexes[1:], indexes[:-1], indexes+[native], indexes+[api], indexes+[indexes[-1]],
                   indexes[::-1], [True,*indexes[1:]], other_role, [native,*indexes[1:]], [api,*indexes[1:]]]
        for value in invalid:
            self.value = copy.deepcopy(original); self.value['route_indices'] = value
            with self.subTest(indexes=value), self.assertRaisesRegex(A.Failure, 'COLLECTOR_LOSS_EXACT_FOUR_V001_CEC_ROUTES'):
                self.session()
        self.assertEqual(S.OWNED, [])

    def test_changed_plan_even_with_recomputed_hash_is_rejected(self):
        S.PLAN['routes']['routes'][self.value['route_indices'][0]]['target'] = '127.0.0.1:9'
        self.value['route_plan_sha256'] = G.digest(S.PLAN['routes'])
        with self.assertRaisesRegex(R.RoutingFailure, 'ROUTE_CENSUS_OR_CONTEXT_CHANGED'):
            self.session()

    def test_non_n4_and_wrong_context_source_deadline_rejected(self):
        original = copy.deepcopy(self.value)
        for key, value in [('runtime_plan_sha256','00'*32), ('route_plan_sha256','00'*32),
                           ('ready_ns',self.value['start_ns']), ('max_connections',257)]:
            self.value = copy.deepcopy(original); self.value[key] = value
            with self.subTest(key=key), self.assertRaises(A.Failure): self.session()
        self.value = copy.deepcopy(original); self.value['victim'] = 'v002'
        with self.assertRaisesRegex(A.Failure, 'DELIVERY_INPUT_FIELDS'): self.session()
        self.value = copy.deepcopy(original); self.value['sources'][A.NAME] = '00'*32
        with self.assertRaisesRegex(A.Failure, 'DELIVERY_SOURCE_PINS'): self.session()
        self.value = copy.deepcopy(original)
        plan = S.PLAN['routes']; S.PLAN['routes'] = R.build_route_plan(plan['context'],plan['roster'][:3],plan['limits'])
        self.value['route_plan_sha256'] = G.digest(S.PLAN['routes'])
        with self.assertRaisesRegex(A.Failure, 'DELIVERY_N4_ROSTER'): self.session()

    def test_frozen_case_and_runtime_cannot_change(self):
        session = self.session()
        session._gate_role = 'v000'
        with self.assertRaisesRegex(A.Failure, 'DELIVERY_CASE_CHANGED'): session.check_unchanged()
        session._gate_role = 'v001'; S.PLAN['routes']['limits']['live_pairs_per_forwarder'] += 1
        with self.assertRaisesRegex(A.Failure, 'DELIVERY_RUNTIME_CHANGED'): session.check_unchanged()

    def test_before_snapshot_is_copied_per_case(self):
        session = self.session()
        prior = copy.deepcopy(session.before)
        self.before['v001']['links']['eth0']['counters'][R.COUNTERS[0]] += 1
        self.assertEqual(session.before, prior)
        self.assertNotEqual(session.before, self.before)

    def live(self):
        with patch.object(S, 'start_exec', side_effect=self.launch):
            with self.session() as session:
                release = session.await_release()
                self.assertEqual(release['input_sha256'], session.input_sha)
                self.assertEqual(release['evidence_sha256'], A.sha(session.release_evidence))
                session.live_children()
                self.assertEqual(session.require_post_readiness_failures(self.value['start_ns'])['route_indices'],
                                 self.value['route_indices'])
        return session

    def test_actual_four_route_gate_release_and_all_five_children_close(self):
        session = self.live()
        self.assertEqual(self.launched, ['collector-loss-delivery-'+r for r in A.ROLES])
        self.assertTrue(session.stopped); self.assertEqual(len(session.census),5)
        final = S.parsed(session.results['v001'])
        self.assertEqual(final['gate']['blocked_accepts'],4)
        self.assertEqual(final['gate']['route_indices'],self.value['route_indices'])
        self.assertEqual(S.parsed(session.release_evidence)['schema'],'cec-collector-loss-delivery-release-evidence-v1')
        self.assertTrue((self.directory/'collector-loss-delivery-v001-release.json').is_file())
        self.assertTrue((self.directory/'collector-loss-delivery-census.json').is_file())
        self.assertFalse(list(self.directory.glob('delivery-*')))
        self.assertTrue(all(r['reaped'] and r['identity_absent'] for r in session.census))
        with self.assertRaisesRegex(A.Failure,'DELIVERY_POST_READINESS_EACH_ROUTE_BLOCK_REQUIRED'):
            session.require_post_readiness_failures(self.value['release_ns']-1)

    def test_original_r1_three_route_behavior_and_filenames_unchanged(self):
        self.session_type,self.value = A.DeliverySession,self.r1
        session = self.live()
        self.assertEqual(self.launched,['delivery-'+r for r in A.ROLES])
        self.assertEqual(S.parsed(session.results['v000'])['gate']['blocked_accepts'],3)
        self.assertEqual(S.parsed(session.release_evidence)['schema'],'cec-publication-delivery-release-evidence-v1')
        self.assertTrue((self.directory/'delivery-v000-release.json').is_file())
        self.assertTrue((self.directory/'delivery-census.json').is_file())
        self.assertFalse(list(self.directory.glob('collector-loss-delivery-*')))

    def reject(self, behavior):
        self.behavior = behavior
        with patch.object(S,'start_exec',side_effect=self.launch), self.assertRaises(A.Failure):
            with self.session() as session: session.await_release()
        self.assertTrue(all(item['record']['reaped'] and item['record']['identity_absent'] for item in S.OWNED))

    def test_wrong_victim_release_identity_refused(self): self.reject('wrong-release-identity')
    def test_missing_ingress_or_other_route_release_record_refused(self): self.reject('missing-live-route')
    def test_final_release_disagreement_refused(self): self.reject('mismatched-final-release')

    def test_changed_new_case_release_file_refuses(self):
        with patch.object(S,'start_exec',side_effect=self.launch), self.assertRaisesRegex(A.Failure,'DELIVERY_RELEASE_CHANGED'):
            with self.session() as session:
                session.await_release()
                record=self.directory/'collector-loss-delivery-v001-release.json'
                record.chmod(0o600);record.write_bytes(b'{}\n')

    def test_failed_launch_preserves_original_and_closes_retained_handle(self):
        self.behavior='launch-error';self.original=OSError('PUBLIC_ONLY')
        with patch.object(S,'start_exec',side_effect=self.launch), self.assertRaises(OSError) as caught:
            with self.session(): self.fail('body reached')
        self.assertIs(caught.exception,self.original)
        self.assertTrue(all(item['record']['reaped'] and item['record']['identity_absent'] for item in S.OWNED))


if __name__=='__main__':
    unittest.main(verbosity=2)
