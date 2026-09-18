#!/usr/bin/env python3
"""Public clock/health fixtures for R1 polling; no native acceptance claim."""
import contextlib
import copy
import importlib.util
import os
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


P = load('readiness_window_publication', ROOT / 'scripts/ironwood-publication-namespace.py')
S = load('readiness_window_runtime', ROOT / 'scripts/ironwood-native-namespace-smoke.py')


class Clock:
    def __init__(self):
        self.value = 100 * P.NS
        self.sleeps = []

    def now(self):
        return self.value

    def sleep(self, seconds):
        assert 0 < seconds <= .1
        self.sleeps.append(seconds)
        self.value += max(1, round(seconds * P.NS))


class Tests(unittest.TestCase):
    def setUp(self):
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.directory = Path(self.stack.enter_context(tempfile.TemporaryDirectory(prefix='cec-readiness-window-')))
        self.clock = Clock()
        self.until = self.clock.now() + 45 * P.NS
        self.profile = {'artifact_sha256': {'Cargo.lock': 'a' * 64,
            'crypto-profile.json': 'b' * 64, 'crypto-lock.json': 'c' * 64}}
        self.manifest = {'config_hash_hex': 'd' * 64, 'profile_id_hex': 'e' * 64,
            'binaries': {'node': {'sha256': 'f' * 64}},
            'validators': [{'operator_id': 'v00' + str(i), 'api_address': 'public-' + str(i)} for i in range(4)]}
        self.health = {'config_hash_hex': 'd' * 64, 'profile_id_hex': 'e' * 64,
            'version_hashes': {'node_binary_sha256': 'f' * 64, 'cargo_lock_sha256': 'a' * 64,
                'crypto_profile_sha256': 'b' * 64, 'crypto_lock_sha256': 'c' * 64},
            'ready': True, 'signing_halted': False, 'height': 2, 'reserve_count': 1}
        self.session = types.SimpleNamespace(run=types.SimpleNamespace(manifest=self.manifest),
            continuity=lambda: None)
        self.calls = []
        self.response = lambda address: copy.deepcopy(self.health)
        self.request_cost_ns = 5_000_000
        self.control = types.SimpleNamespace(request=self.request)
        for target, name, value in [(P, 'S', S), (P.time, 'sleep', self.clock.sleep),
                (S, 'now_ns', self.clock.now), (S, 'DIRECTORY', self.directory),
                (S, 'PLAN', {'work_deadline_ns': self.until, 'stop_deadline_ns': self.until + P.NS,
                    'input': {'profile_identity': self.profile}}),
                (S, 'CALL_DEADLINE_NS', None), (S, 'CLEANING', False), (S, 'AUXILIARY', False),
                (S, 'STOP', False), (S, 'DRIVER_COMMON', None)]:
            self.stack.enter_context(patch.object(target, name, value))

    def request(self, address, body, *, timeout, deadline_ns):
        self.assertEqual(body, {'operation': 'get_health'})
        self.assertEqual(timeout, 1)
        self.assertEqual(deadline_ns, self.until)
        self.assertEqual(S.CALL_DEADLINE_NS, self.until)
        self.assertLess(self.clock.now(), self.until)
        self.calls.append((address, self.clock.now()))
        self.clock.value += min(self.request_cost_ns, self.until - self.clock.now())
        return self.response(address)

    def ready(self):
        return P.Session.ready(self.session, self.control, self.until)

    def test_checkpoint_two_after_ten_seconds_within_original_window(self):
        def later(_address):
            result = copy.deepcopy(self.health)
            result['height'] = 1 if self.clock.now() < 110 * P.NS else 2
            return result
        self.response = later
        self.assertEqual(set(self.ready()), {'v000', 'v001', 'v002', 'v003'})
        self.assertGreaterEqual(self.clock.now(), 110 * P.NS)
        self.assertLess(self.clock.now(), self.until)
        self.assertLessEqual(len(self.calls), 160)

    def test_already_ready_returns_without_sleep(self):
        self.assertEqual(len(self.ready()), 4)
        self.assertEqual(len(self.calls), 4)
        self.assertEqual(self.clock.sleeps, [])

    def test_never_ready_keeps_forty_rounds_and_absolute_bound(self):
        self.health['height'] = 1
        with self.assertRaisesRegex(P.Failure, 'PUBLICATION_NATIVE_READINESS_BOUND'):
            self.ready()
        self.assertEqual(len(self.calls), 160)
        self.assertGreaterEqual(self.calls[-4][1], self.until - 5 * P.NS)
        self.assertLess(self.clock.now(), self.until)
        self.assertFalse((self.directory / 'publication-native-readiness.json').exists())

    def test_transient_eof_can_recover_without_new_calls_budget(self):
        def later(_address):
            if self.clock.now() < 108 * P.NS:
                raise S.Failure('API_PREMATURE_EOF')
            return copy.deepcopy(self.health)
        self.response = later
        self.assertEqual(len(self.ready()), 4)
        self.assertLessEqual(len(self.calls), 160)

    def test_slow_calls_never_extend_declared_deadline(self):
        self.request_cost_ns = P.NS
        self.health['height'] = 1
        with self.assertRaises(S.Failure):
            self.ready()
        self.assertLessEqual(len(self.calls), 45)
        self.assertLessEqual(self.clock.now(), self.until)
        self.assertIsNone(S.CALL_DEADLINE_NS)

    def test_wrong_context_and_seed_count_remain_fatal(self):
        for field, value, error in [('config_hash_hex', '0' * 64, S.Failure),
                ('reserve_count', 0, P.Failure), ('reserve_count', True, P.Failure)]:
            with self.subTest(field=field, value=value):
                original = self.health[field]
                self.health[field] = value
                before = len(self.calls)
                with self.assertRaises(error):
                    self.ready()
                self.assertEqual(len(self.calls), before + 1)
                self.health[field] = original

    def test_stop_during_paced_wait_remains_fatal(self):
        self.health['height'] = 1
        original_sleep = self.clock.sleep
        def stop(seconds):
            original_sleep(seconds)
            S.STOP = True
        with patch.object(P.time, 'sleep', stop):
            with self.assertRaisesRegex(S.Failure, 'OPERATOR_STOPPED'):
                self.ready()
        self.assertEqual(len(self.calls), 4)
        self.assertFalse((self.directory / 'publication-native-readiness.json').exists())


if __name__ == '__main__':
    group = Path('/proc/self/cgroup').read_text().strip()[3:]
    base = Path('/sys/fs/cgroup') / group.lstrip('/')
    assert (base / 'memory.swap.max').read_text().strip() == '0'
    assert (base / 'memory.swap.current').read_text().strip() == '0'
    assert (base / 'memory.max').read_text().strip() == str(4 * 1024**3)
    assert os.sched_getaffinity(0) == {12, 13, 14, 15}
    unittest.main(verbosity=2)
