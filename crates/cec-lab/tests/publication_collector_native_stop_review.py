#!/usr/bin/env python3
"""Public stop-race reproduction; no native engine, wallet, or protocol evidence.

--counterexample runs the original ordinary-stop assertion against actual source.
Default tests require it to pass and retain identity/nonzero-exit rejection checks.
The historical refusal characterization is an explicit selector, not a regression
expectation on fixed source. Its original failing evidence remains unchanged.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
from pathlib import Path
import sys
import time
import types
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]
spec = importlib.util.spec_from_file_location(
    'native_stop_review_fixture', ROOT / 'crates/cec-lab/tests/publication_collector_loss_lifecycle.py')
B = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = B
spec.loader.exec_module(B)
S, L, D = B.S, B.L, B.D
SOURCE = ROOT / 'scripts/cec-collector-loss-lifecycle.py'
COUNTEREXAMPLE = '--counterexample' in sys.argv
OBSERVATIONS = []


def setUpModule():
    D.setUpModule()  # Actual CPU16-19/4GiB and effective zero-swap checks.


def tearDownModule():
    D.tearDownModule()  # Full retained-child census and no remaining children.
    print(json.dumps({'schema': 'cec-native-stop-review-v1',
        'source_sha256': hashlib.sha256(SOURCE.read_bytes()).hexdigest(),
        'test_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        'observations': OBSERVATIONS,
        'scope': __doc__}, sort_keys=True), flush=True)


def proposal():
    old = 'S.owned_identity(item,True)\n                        time.sleep'
    new = 'S.owned_identity(item)\n                        time.sleep'
    raw = SOURCE.read_text()
    if raw.count(old) == 0:
        assert raw.count(new) == 1, 'EXACT_REVIEWED_POST_SIGNAL_IDENTITY_FORM_REQUIRED'
        return L  # Allows the same schedule/negative tests on an actual fixed checkout.
    assert raw.count(old) == 1 and raw.count(new) == 0
    changed = raw.replace(old, new)
    module = types.ModuleType('test_only_native_stop_proposal')
    exec(compile(changed, str(SOURCE) + ':IN_MEMORY_PROPOSAL', 'exec'), module.__dict__)
    return module


class Review(unittest.TestCase):
    close_children = B.Lifecycle.close_children
    until = B.Lifecycle.until
    survivors = B.Lifecycle.survivors

    def setUp(self):
        B.Lifecycle.setUp(self)
        group = D.RESOURCES['cgroup']
        base = Path('/sys/fs/cgroup') / group.lstrip('/')
        groups = [base, *(p.parent for p in base.rglob('memory.swap.max'))]
        rows = []
        for current in sorted(set(groups)):
            self.assertEqual((current / 'memory.swap.max').read_text().strip(), '0')
            self.assertEqual((current / 'memory.swap.current').read_text().strip(), '0')
            self.assertEqual((current / 'memory.swap.peak').read_text().strip(), '0')
            for value in (current / 'cgroup.procs').read_text().split():
                pid = int(value)
                proc = Path('/proc') / value
                status = dict(line.split(':', 1) for line in (proc / 'status').read_text().splitlines())
                self.assertEqual(status['VmSwap'].strip(), '0 kB')
                self.assertEqual((proc / 'cgroup').read_text().strip(),
                    '0::/' + str(current.relative_to('/sys/fs/cgroup')))
                rows.append({'pid': pid, 'start_ticks': S.process(pid)['start_ticks'], 'swap_kib': 0})
        self.assertTrue({item['child'].pid for item in self.items} <= {row['pid'] for row in rows})
        OBSERVATIONS.append({'whole_tree': rows, 'effective_swap_max': 0})

    def interleaving(self):
        """Real waitid reports live, then a real child exits before next identity read.

        The wrapper changes scheduling only. The first observed false is real;
        the delayed return allows the real SIGTERM handler to finish. No process
        identity, wait result, exit status, pidfd, or reap operation is fabricated.
        """
        item = self.by['v001-node']
        (self.directory / 'v001-node.json').write_text('[0,0.06]')
        original = S.exit_observed
        fired = []

        def observe(candidate):
            result = original(candidate)
            if candidate is item and candidate['record']['signals'] and not result and not fired:
                fired.append(True)
                until = time.monotonic() + 1
                while not original(candidate):
                    self.assertLess(time.monotonic(), until)
                    time.sleep(.001)
                self.assertEqual(S.process(item['child'].pid)['state'], 'Z')
                OBSERVATIONS.append({'negative_waitid_then_real_zombie': True,
                    'victim': 'v001-node', 'pid': item['child'].pid,
                    'start_ticks': item['record']['start_ticks']})
            return result
        return observe, fired

    def historical_frozen_source_refuses_ordinary_exit_race(self):
        lifecycle = L.FixedV001Lifecycle(S, self.run, self.items)
        observe, fired = self.interleaving()
        with patch.object(S, 'exit_observed', side_effect=observe):
            with self.assertRaisesRegex(S.Failure, '^OWNED_CHILD_NOT_LIVE$'):
                lifecycle.stop(self.until())
        self.assertEqual(fired, [True])
        self.assertEqual(lifecycle.expected_terminal_labels, ('v001-engine',))
        self.assertTrue(lifecycle.failed)
        self.assertFalse(self.by['v001-node']['record']['reaped'])
        self.assertEqual(self.by['v001-engine']['record']['exit_code'], 0)
        rows = {row['operator'] + '-' + row['kind']: row for row in self.run.processes()}
        self.assertEqual(rows['v001-engine']['terminal'], 'EXIT_OBSERVED')
        self.assertIsNone(rows['v001-node']['terminal'])
        self.survivors()
        OBSERVATIONS.append({'retained_failure': 'OWNED_CHILD_NOT_LIVE',
            'persisted_engine_terminal_only': True, 'survivors_untouched': True})

    def test_in_memory_proposal_accepts_same_ordinary_exit_race(self):
        module = proposal()
        lifecycle = module.FixedV001Lifecycle(S, self.run, self.items)
        observe, fired = self.interleaving()
        with patch.object(S, 'exit_observed', side_effect=observe):
            result = lifecycle.stop(self.until())
        self.assertEqual(fired, [True])
        self.assertEqual(result['status'], 'PASS')
        self.assertEqual(lifecycle.expected_terminal_labels, L.VICTIMS)
        self.survivors()
        self.assertEqual(self.run.guards, ['v001'])
        OBSERVATIONS.append({'in_memory_proposal': 'PASS', 'ordinary_victims': list(L.VICTIMS)})

    def test_in_memory_proposal_keeps_identity_change_refusal(self):
        module = proposal()
        lifecycle = module.FixedV001Lifecycle(S, self.run, self.items)
        observe, fired = self.interleaving()
        item = self.by['v001-node']
        ticks = item['record']['start_ticks']
        def tamper(candidate):
            value = observe(candidate)
            if candidate is item and fired and not value:
                item['record']['start_ticks'] = ticks + 1
            return value
        try:
            with patch.object(S, 'exit_observed', side_effect=tamper):
                with self.assertRaisesRegex(S.Failure, '^OWNED_CHILD_CHANGED$'):
                    lifecycle.stop(self.until())
        finally:
            item['record']['start_ticks'] = ticks
        self.assertEqual(fired, [True])
        self.survivors()

    def test_in_memory_proposal_keeps_nonzero_victim_refusal(self):
        module = proposal()
        lifecycle = module.FixedV001Lifecycle(S, self.run, self.items)
        (self.directory / 'v001-node.json').write_text('[7,0.03]')
        with self.assertRaisesRegex(module.Failure, '^FIXED_STOP_NONZERO_EXIT$'):
            lifecycle.stop(self.until())
        self.assertEqual(self.by['v001-node']['record']['exit_code'], 7)
        self.assertTrue(lifecycle.failed)
        self.survivors()

    def counterexample_ordinary_stop_must_succeed(self):
        lifecycle = L.FixedV001Lifecycle(S, self.run, self.items)
        observe, _ = self.interleaving()
        with patch.object(S, 'exit_observed', side_effect=observe):
            self.assertEqual(lifecycle.stop(self.until())['status'], 'PASS')

    test_ordinary_stop_must_succeed = counterexample_ordinary_stop_must_succeed


if __name__ == '__main__':
    if COUNTEREXAMPLE:
        sys.argv.remove('--counterexample')
        unittest.main(defaultTest='Review.counterexample_ordinary_stop_must_succeed', verbosity=2)
    else:
        unittest.main(verbosity=2)
