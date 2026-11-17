#!/usr/bin/env python3
"""Bounded pending-cut controller routing; no services, private state or signing."""
import base64
import copy
import importlib.util
from pathlib import Path
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock

SCRIPTS = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('s18_pending_readiness', SCRIPTS / 'swaps-s06.py')
readiness = importlib.util.module_from_spec(spec)
spec.loader.exec_module(readiness)


def tag(height, identity):
    return height.to_bytes(8, 'little').hex() + f'{identity:02x}' * 32


class PendingHandover(unittest.TestCase):
    def fixture(self):
        nodes = [dict(operator_id=f'v{n:03}') for n in range(4)]
        keys = [f'{n+1:02x}' * 32 for n in range(4)]
        old, target, current, successor = tag(7, 7), tag(12, 12), tag(22, 22), tag(27, 27)
        transition_id = 'da' * 32
        encoded = base64.b64encode(b'original retained transition').decode()
        views = dict(transition_id_hex=transition_id, transition_b64=encoded, pending=True,
            old_authority_hex=old, target_authority_hex=target,
            old_members=[dict(signer=n, key_hex=key, power=10+n) for n, key in enumerate(keys)],
            target_members=[dict(signer=n, key_hex=key, power=9+n) for n, key in enumerate(keys)],
            old_signers=list(range(4)), target_signers=list(range(4)))
        def status(authority=current, pending=False, ready=False):
            return dict(consensus_ready=True, financial_ready=ready, sealed=pending,
                pending_transition_id_hex=transition_id if pending else None,
                pending_transition_b64=encoded if pending else None, effective_authority_hex=authority)
        rows = [status(pending=True) for _ in nodes]
        end = time.monotonic_ns() + 300 * 10**9
        journey = SimpleNamespace(run=SimpleNamespace(_swaps_s18=True, manifest=dict(validators=nodes)),
            native_directory=readiness.C / '.local/CEC-SWAPS/S18-P2/r3/native',
            capture=SimpleNamespace(deadline_ns=end), recovery_deadline_ns=end,
            financial_member_keys=lambda: set(keys), native_height_bounds=lambda: (4096, 4095),
            fee_record=Mock(), history=Mock(), height=lambda: 22, fee_handover=Mock())
        events, assemblies = [], []
        manifest = dict(manifest_hex=b'original manifest'.hex(), root_hex='ab' * 32)
        for side in ('old', 'target'):
            raw = bytes.fromhex(views[side + '_authority_hex'])
            manifest[side + '_authority'] = dict(effective_height=int.from_bytes(raw[:8], 'little'), identity=list(raw[8:]))
            manifest[side + '_members'] = [dict(cec_key_hex=row['key_hex'], power=row['power']) for row in views[side + '_members']]
        def control(node, kind, **fields):
            n = nodes.index(node)
            events.append((kind, n, fields))
            if kind == 'transition':
                return copy.deepcopy(views)
            if kind == 'seal_transition':
                self.assertEqual(fields, dict(transition_b64=encoded))
                return dict(report_b64=base64.b64encode(f'old-report-{n}'.encode()).decode())
            if kind == 'install':
                self.assertEqual(fields, dict(sha256_hex='manifest-upload'))
                return dict(ack_b64=base64.b64encode(f'target-ack-{n}'.encode()).decode(), installed_root_hex=manifest['root_hex'])
            if kind == 'release':
                self.assertEqual(fields, dict(sha256_hex='completion-upload'))
                return dict(released=True)
            self.fail(kind)
        def assemble(request):
            assemblies.append(copy.deepcopy(request))
            self.assertEqual(journey.fee_height, 11)
            if request['operation'] == 'manifest':
                self.assertEqual(request['reports_hex'], [f'old-report-{n}'.encode().hex() for n in range(4)])
                return copy.deepcopy(manifest)
            self.assertEqual(request, dict(operation='completion', manifest_hex=manifest['manifest_hex'],
                acks_hex=[f'target-ack-{n}'.encode().hex() for n in range(4)]))
            return dict(completion_hex=b'original completion'.hex())
        def upload(node, kind, raw):
            self.assertEqual(raw, b'original manifest' if kind == 'manifest' else b'original completion')
            events.append(('upload-' + kind, nodes.index(node), {}))
            return kind + '-upload'
        journey.fee_control, journey.fee_assemble, journey.fee_upload = control, assemble, upload
        return SimpleNamespace(journey=journey, nodes=nodes, rows=rows, views=views, events=events,
            assemblies=assemblies, status=status, current=current, successor=successor)

    def test_exact_pending_cut_uses_all_original_reports_and_target_acks(self):
        f = self.fixture()
        self.assertTrue(readiness._finish_s18_pending_handover(f.journey, f.nodes, f.rows))
        self.assertEqual([(kind, n) for kind, n, _ in f.events],
            [('transition', n) for n in range(4)] + [('seal_transition', n) for n in range(4)]
            + [(kind, n) for n in range(4) for kind in ('upload-manifest', 'install')]
            + [(kind, n) for n in range(4) for kind in ('upload-completion', 'release')])
        self.assertEqual([r['operation'] for r in f.assemblies], ['manifest', 'completion'])
        self.assertFalse(f.journey.fee_record.call_args.args[1]['financial_readiness_inferred'])
        f.journey.fee_handover.assert_not_called()

    def test_conflicting_pending_selection_refuses_before_seal(self):
        for change in ('status-id', 'status-bytes', 'unsealed', 'query', 'members', 'power', 'reference', 'root'):
            with self.subTest(change=change):
                f = self.fixture()
                if change == 'status-id': f.rows[1]['pending_transition_id_hex'] = 'aa' * 32
                elif change == 'status-bytes': f.rows[1]['pending_transition_b64'] = base64.b64encode(b'other').decode()
                elif change == 'unsealed': f.rows[1]['sealed'] = False
                elif change == 'query': f.views['transition_id_hex'] = 'bb' * 32
                elif change == 'members': f.views['target_members'][0]['key_hex'] = 'ee' * 32
                elif change == 'power': f.views['target_members'][0]['power'] = 0
                elif change == 'reference': f.views['target_authority_hex'] = tag(4097, 12)
                else: f.journey.native_directory = Path('/another/r3/native')
                with self.assertRaises(RuntimeError):
                    readiness._finish_s18_pending_handover(f.journey, f.nodes, f.rows)
                self.assertTrue(all(kind == 'transition' for kind, _, _ in f.events))
                self.assertEqual(f.assemblies, [])

    def test_non_s18_busy_and_expired_parent_do_not_mutate(self):
        for change in ('legacy', 'busy', 'expired'):
            with self.subTest(change=change):
                f = self.fixture()
                if change == 'legacy': f.journey.run._swaps_s18 = False
                elif change == 'busy': f.rows = f.rows[:3]
                else: f.journey.capture.deadline_ns = time.monotonic_ns() - 1
                if change == 'expired':
                    with self.assertRaisesRegex(RuntimeError, 'ORIGINAL_READY_PARENT_EXPIRED'):
                        readiness._finish_s18_pending_handover(f.journey, f.nodes, f.rows)
                else:
                    self.assertFalse(readiness._finish_s18_pending_handover(f.journey, f.nodes, f.rows))
                self.assertTrue(all(kind == 'transition' for kind, _, _ in f.events))

    def test_overtaken_pending_cut_still_needs_normal_fresh_handover(self):
        f = self.fixture()
        samples = iter([f.rows, [f.status() for _ in range(4)], [f.status() for _ in range(4)],
            [f.status(f.successor) for _ in range(4)], [f.status(f.successor) for _ in range(4)],
            [f.status(f.successor, ready=True) for _ in range(4)]])
        normal = f.journey.fee_control
        status_rows, index = [], 0
        def control(node, kind, **fields):
            nonlocal status_rows, index
            if kind != 'status': return normal(node, kind, **fields)
            self.assertEqual(fields, dict(allow_status_busy=True))
            if index % 4 == 0: status_rows = next(samples)
            result = status_rows[index % 4]
            index += 1
            return copy.deepcopy(result)
        def until(action, predicate, code, *, seconds):
            for _ in range(6):
                observed = action()
                if predicate(observed): return observed
            self.fail(code)
        f.journey.fee_control, f.journey.until = control, until
        original = f.journey.capture.deadline_ns, f.journey.recovery_deadline_ns
        readiness.Journey.financial_ready(f.journey, original[0] / 10**9)
        f.journey.fee_handover.assert_called_once_with(f.nodes)
        f.journey.history.assert_called_once_with(22)
        self.assertEqual(f.journey.fee_height, 26)
        self.assertEqual((f.journey.capture.deadline_ns, f.journey.recovery_deadline_ns), original)
        self.assertEqual([kind for kind, _, _ in f.events].count('seal_transition'), 4)


if __name__ == '__main__':
    unittest.main()
