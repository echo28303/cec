#!/usr/bin/env python3
"""Pure health-polling regressions; no HTTP, native engine or process launch.

All retained response contents are public synthetic values, not run identities.
The clock and HTTP boundary exist only in this test module.
"""
import copy
import importlib.util
import io
import json
import os
from pathlib import Path
import sys
import types
import unittest
from unittest import mock
import uuid

sys.dont_write_bytecode = True
DIRECTORY = Path(__file__).resolve().parent


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


subject = load("cold_mode_health_unit_subject", DIRECTORY / "mode_replay.py")
cold = load("cold_mode_health_unit_files", DIRECTORY / "cold_backup.py")


class Clock:
    def __init__(self):
        self.now = 0.0
        self.sleeps = 0

    def monotonic(self):
        return self.now

    def sleep(self, seconds):
        self.sleeps += 1
        self.now += seconds


class HealthPollingTest(unittest.TestCase):
    def setUp(self):
        os.umask(0o077)
        self.directory = subject.ROOT / ".local" / ("cold-mode-health-public-unit-" + uuid.uuid4().hex)
        self.directory.mkdir(mode=0o700)
        cold.write_new(self.directory / "PUBLIC-SYNTHETIC-TEST.json", cold.encoded({
            "schema": "cec-cold-health-unit-public-synthetic-v0", "no_native_or_cec_signing_identity": True}))
        self.clock = Clock()
        self.opener = mock.Mock()
        self.fixture = subject.Fixture.__new__(subject.Fixture)
        self.fixture.run = types.SimpleNamespace(manifest={"config_hash_hex": "a"*64, "profile_id_hex": "b"*64,
            "binaries": {"node": {"sha256": "c"*64}}}, lab=types.SimpleNamespace(OPENER=self.opener))
        self.fixture.operator = {"api_address": "127.0.0.1:1"}
        self.fixture.directory, self.fixture.cold = self.directory, cold
        self.fixture.health_observations, self.fixture.health_started = [], 0.0
        self.fixture.post_restore_wait = None
        self.value = {"ready": True, "signing_halted": False, "height": 4,
            "config_hash_hex": "a"*64, "profile_id_hex": "b"*64,
            "version_hashes": {"node_binary_sha256": "c"*64},
            "reserve_count": 1, "reserve_budget": 100, "backlog": 0}
        for patch in [mock.patch.object(subject.time, "monotonic", self.clock.monotonic),
                      mock.patch.object(subject.time, "sleep", self.clock.sleep),
                      mock.patch("subprocess.Popen", side_effect=AssertionError("PURE_HEALTH_TEST_MUST_NOT_SPAWN"))]:
            patch.start()
            self.addCleanup(patch.stop)

    @staticmethod
    def response(value):
        return io.BytesIO(cold.encoded({"ok": True, "code": None, "data": value}))

    def observed(self, number=1):
        row = self.fixture.health_observations[number-1]
        path = self.directory / row["file"]
        raw = cold.read(path, subject.MAX_HEALTH_RESPONSE * 8)
        self.assertEqual(cold.sha(raw), row["sha256"])
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        return json.loads(raw)["response"]

    def test_wait_requires_ready_and_advanced_height_with_retained_observations(self):
        values = [dict(self.value, height=3), dict(self.value, ready=False), self.value]
        self.opener.open.side_effect = [self.response(value) for value in values]
        self.fixture.wait_restored_height(3)
        self.assertEqual(self.clock.sleeps, 2)
        self.assertEqual(self.fixture.post_restore_wait["status"], "PASS")
        self.assertEqual(self.fixture.post_restore_wait["ready_height"], 4)
        self.assertEqual(self.fixture.post_restore_wait["not_ready_observations"], 1)
        self.assertEqual(self.fixture.post_restore_wait["deadline_seconds"], 60)
        self.assertEqual([self.observed(i)["data"] for i in range(1, 4)], values)

    def test_normal_health_still_rejects_not_ready(self):
        self.opener.open.return_value = self.response(dict(self.value, ready=False))
        with self.assertRaisesRegex(subject.CaseFailure, "^READY_SAME_CONTEXT$"):
            self.fixture.health()
        self.assertEqual(self.clock.sleeps, 0)
        self.assertFalse(self.observed()["data"]["ready"])

    def test_identity_errors_and_halt_fail_immediately_even_when_not_ready(self):
        variants = [("config_hash_hex", "d"*64), ("profile_id_hex", "d"*64),
                    ("version_hashes", {"node_binary_sha256": "d"*64}), ("signing_halted", True)]
        for key, replacement in variants:
            with self.subTest(key=key):
                value = dict(self.value, ready=False)
                value[key] = replacement
                self.opener.open.return_value = self.response(value)
                with self.assertRaisesRegex(subject.CaseFailure, "^HEALTH_(IDENTITY_MISMATCH|SIGNING_HALTED)$"):
                    self.fixture.wait_restored_height(3)
                self.assertEqual(self.clock.sleeps, 0)
                self.assertEqual(self.fixture.post_restore_wait["status"], "FAIL")
                self.assertEqual(self.observed(len(self.fixture.health_observations))["data"], value)

    def test_malformed_consumed_fields_fail_immediately_and_are_retained(self):
        variants = [("ready", 1), ("signing_halted", None), ("height", True), ("height", 4097),
                    ("reserve_count", -1), ("reserve_budget", "100"), ("backlog", False),
                    ("version_hashes", [])]
        for key, replacement in variants:
            with self.subTest(key=key, replacement=replacement):
                value = copy.deepcopy(self.value)
                value[key] = replacement
                self.opener.open.return_value = self.response(value)
                with self.assertRaisesRegex(subject.CaseFailure, "^HEALTH_FIELDS_MALFORMED$"):
                    self.fixture.wait_restored_height(3)
                self.assertEqual(self.clock.sleeps, 0)
                self.assertEqual(self.observed(len(self.fixture.health_observations))["data"], value)

    def test_unexpected_api_error_is_retained_and_not_retried(self):
        envelope = {"ok": False, "code": "BUSY", "data": None}
        self.opener.open.return_value = io.BytesIO(cold.encoded(envelope))
        with self.assertRaisesRegex(subject.CaseFailure, "^SUCCESSFUL_API_ENVELOPE$"):
            self.fixture.wait_restored_height(3)
        self.assertEqual(self.clock.sleeps, 0)
        self.assertEqual(self.observed(), envelope)

    def test_transport_error_is_not_retried(self):
        self.opener.open.side_effect = OSError("PUBLIC SYNTHETIC TEST ERROR")
        with self.assertRaises(OSError):
            self.fixture.wait_restored_height(3)
        self.assertEqual(self.clock.sleeps, 0)
        self.assertEqual(self.fixture.health_observations, [])
        self.assertEqual(self.fixture.post_restore_wait["error"], "OSError")

    def test_not_ready_cannot_extend_original_sixty_second_deadline(self):
        self.opener.open.side_effect = lambda *_a, **_kw: self.response(dict(self.value, ready=False))
        with self.assertRaisesRegex(subject.CaseFailure, "^EMPTY_NATIVE_CHECKPOINT_DID_NOT_ADVANCE_AFTER_RESTORE$"):
            self.fixture.wait_restored_height(3)
        self.assertGreaterEqual(self.clock.now, 60)
        self.assertLess(self.clock.now, 60.2)
        self.assertLessEqual(len(self.fixture.health_observations), 601)
        self.assertEqual(self.fixture.post_restore_wait["status"], "FAIL")

    def test_response_after_deadline_cannot_become_success(self):
        def late_response(*_a, **_kw):
            self.clock.now = 61
            return self.response(self.value)
        self.opener.open.side_effect = late_response
        with self.assertRaisesRegex(subject.CaseFailure, "^EMPTY_NATIVE_CHECKPOINT_DID_NOT_ADVANCE_AFTER_RESTORE$"):
            self.fixture.wait_restored_height(3)
        self.assertEqual(self.fixture.post_restore_wait["status"], "FAIL")
        self.assertEqual(self.observed()["data"], self.value)

    def test_response_size_and_observation_count_are_bounded(self):
        self.opener.open.return_value = io.BytesIO(b" " * (subject.MAX_HEALTH_RESPONSE + 1))
        with self.assertRaisesRegex(subject.CaseFailure, "^API_RESPONSE_BOUND$"):
            self.fixture.health()
        self.assertEqual(self.fixture.health_observations, [])
        self.opener.open.return_value = self.response(self.value)
        with mock.patch.object(subject, "MAX_HEALTH_OBSERVATIONS", 0):
            with self.assertRaisesRegex(subject.CaseFailure, "^HEALTH_OBSERVATION_BOUND$"):
                self.fixture.health()
        self.assertEqual(self.fixture.health_observations, [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
