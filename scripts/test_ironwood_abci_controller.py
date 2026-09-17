#!/usr/bin/env python3
"""Bounded process and synthetic crash-predicate tests; no native CEC execution.

Run only in the allocated RAM-only wrapper on CPUs0-3. At most seven disposable
public ELF children are launched: three sleep, dash with four fixed exit cases.
The source-only review does not execute this file. The suite deadline is25s;
each ordinary child wait is3s and cleanup signals only retained direct pidfds.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import stat
import tempfile
import threading
import time
import types
import unittest
from unittest import mock


ROOT = Path(os.environ.get("CEC_LAB_REPOSITORY", str(Path(__file__).resolve().parents[1]))).resolve()
CONTROLLER = ROOT / "scripts/ironwood-abci-smoke.py"
CONTROLLER_SHA256 = "8575879bf941fe56696139b6dba8badc7961355b8ff1c08bdffb5b80aa67deb0"
PUBLIC_ELF_BYTES = 8 * 1024**2
SUITE_SECONDS = 25
CRITICAL = {signal.SIGINT, signal.SIGTERM, signal.SIGALRM}


def require(ok, code):
    if not ok:
        raise AssertionError(code)


def bounded_kernel(path, maximum=16384):
    with path.open("rb") as stream:
        raw = stream.read(maximum + 1)
    require(len(raw) <= maximum, "TEST_KERNEL_BOUND")
    return raw.decode().strip()


def swap_snapshot(cgroup):
    maximum = bounded_kernel(cgroup / "memory.swap.max")
    current = bounded_kernel(cgroup / "memory.swap.current")
    peak_file = cgroup / "memory.swap.peak"
    peak = bounded_kernel(peak_file) if peak_file.exists() else None
    require(maximum == current == "0" and peak in {None, "0"}, "TEST_REQUIRES_ZERO_SWAP")
    events = {}
    for line in bounded_kernel(cgroup / "memory.swap.events").splitlines():
        key, value = line.split()
        require(key in {"high", "max", "fail"} and key not in events and value.isdecimal(),
                "TEST_SWAP_EVENT_SCHEMA")
        events[key] = int(value)
    require(set(events) == {"high", "max", "fail"}, "TEST_SWAP_EVENT_CENSUS")
    return {"max_bytes": 0, "current_bytes": 0, "peak_bytes": None if peak is None else 0,
            "events": events}


class DummyOwner:
    """Only the process/command seam; no native run or authority is simulated."""

    def __init__(self, suite, directory):
        self.suite, self.directory, self.evidence = suite, directory, directory
        self.budget = suite.module.Budget()
        self.budget.until = suite.until
        self.boot = suite.boot
        self.cgroup, self.cgroup_relative = suite.cgroup, suite.cgroup_relative
        self.children, self.records, self.commands, self.images = [], [], [], {}
        self.flushes = 0

    def flush(self):
        self.flushes += 1

    def checked_identity(self):
        self.budget.check()
        self.suite.module.directory(self.directory)
        require(bounded_kernel(Path("/proc/self/cgroup")) == "0::" + self.cgroup_relative,
                "TEST_CONTROLLER_CGROUP_CHANGED")

    def image(self, source):
        """Copy only a fixed root-owned public ELF, then hold its private inode."""
        links = {Path("/usr/bin/sleep"): 1, Path("/usr/bin/dash"): 2}
        require(source in links, "TEST_PUBLIC_IMAGE_ALLOWLIST")
        module = self.suite.module
        # Public system dash has two packaged hardlinks on this workstation.
        # This reader is test-only; controller private images still require1.
        parent = os.open("/", os.O_RDONLY | os.O_DIRECTORY)
        try:
            for part in source.parts[1:-1]:
                following = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
                os.close(parent)
                parent = following
            fd = os.open(source.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
        finally:
            os.close(parent)
        try:
            before = os.fstat(fd)
            require(stat.S_ISREG(before.st_mode) and 1 <= before.st_size <= PUBLIC_ELF_BYTES
                    and before.st_nlink == links[source], "TEST_PUBLIC_IMAGE_BOUND")
            require(before.st_uid == 0 and before.st_mode & 0o022 == 0,
                    "TEST_PUBLIC_IMAGE_OWNER")
            raw = bytearray()
            while len(raw) <= before.st_size:
                self.budget.check()
                part = os.read(fd, min(65536, before.st_size + 1 - len(raw)))
                if not part:
                    break
                raw.extend(part)
            require(len(raw) == before.st_size and raw[:4] == b"\x7fELF"
                    and module.metadata(before) == module.metadata(os.fstat(fd))
                    == module.metadata(source.lstat())
                    and all((item.st_uid, item.st_mode, item.st_nlink)
                            == (before.st_uid, before.st_mode, before.st_nlink)
                            for item in (os.fstat(fd), source.lstat())), "TEST_PUBLIC_ELF_CHANGED")
        finally:
            os.close(fd)
        path = self.directory / source.name
        module.write_new(path, bytes(raw))
        path.chmod(0o500)
        actual = hashlib.sha256(raw).hexdigest()
        held, info = module.open_regular(path, PUBLIC_ELF_BYTES, private=True)
        self.images[path] = (held, module.metadata(info), actual)
        self.suite.public_images[str(source)] = actual
        return path


class ControllerProcessBoundaries(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.started, cls.until = time.monotonic(), time.monotonic() + SUITE_SECONDS
        cls.public_images, cls.terminal_children = {}, []
        require(sys_optimize() == 0, "TEST_ASSERTIONS_REQUIRED")
        require(len(os.listdir("/proc/self/task")) == 1, "TEST_REQUIRES_ONE_INITIAL_THREAD")
        require(not signal.pthread_sigmask(signal.SIG_BLOCK, set()).intersection(CRITICAL),
                "TEST_REQUIRES_UNBLOCKED_CRITICAL_SIGNALS")
        require(os.sched_getaffinity(0) == {0, 1, 2, 3}, "TEST_REQUIRES_CPU_0_3")
        group = bounded_kernel(Path("/proc/self/cgroup"))
        require(group.startswith("0::/user.slice/") and "\n" not in group, "TEST_REQUIRES_USER_CGROUP")
        cls.cgroup_relative = group[3:]
        cls.cgroup = Path("/sys/fs/cgroup") / cls.cgroup_relative.lstrip("/")
        require(cls.cgroup.resolve(strict=True) == cls.cgroup, "TEST_CGROUP_CANONICAL")
        memory = bounded_kernel(cls.cgroup / "memory.max")
        require(memory.isdecimal() and 0 < int(memory) <= 32 * 1024**3, "TEST_MEMORY_CEILING")
        cls.swap_before = swap_snapshot(cls.cgroup)
        cls.boot = bounded_kernel(Path("/proc/sys/kernel/random/boot_id"))
        with CONTROLLER.open("rb") as stream:
            raw = stream.read(1024**2 + 1)
        require(len(raw) <= 1024**2 and hashlib.sha256(raw).hexdigest() == CONTROLLER_SHA256,
                "TEST_HELD_CONTROLLER_PIN")
        cls.module = types.ModuleType("ironwood_abci_smoke_process_test")
        cls.module.__file__ = str(CONTROLLER)
        exec(compile(raw, str(CONTROLLER), "exec"), cls.module.__dict__)
        cls.command = cls.module.experiment_class(types.SimpleNamespace(Experiment=object)).command

    @classmethod
    def tearDownClass(cls):
        after = swap_snapshot(cls.cgroup)
        require(after["events"] == cls.swap_before["events"], "TEST_SWAP_EVENTS_CHANGED")
        require(time.monotonic() < cls.until, "TEST_SUITE_DEADLINE")
        print(json.dumps({"schema": "cec-ironwood-abci-controller-component-v1",
                          "controller_sha256": CONTROLLER_SHA256,
                          "public_image_sha256": cls.public_images,
                          "terminal_children": cls.terminal_children,
                          "swap_before": cls.swap_before, "swap_after": after,
                          "scope": "public ELF process boundaries and synthetic crash predicates; no native CEC execution"},
                         sort_keys=True), flush=True)

    def setUp(self):
        require(time.monotonic() < self.until, "TEST_SUITE_DEADLINE")
        self.temporary = Path(tempfile.mkdtemp(prefix="cec-ironwood-abci-controller-"))
        self.temporary.chmod(0o700)
        self.owner = DummyOwner(type(self), self.temporary)
        self.partial = []

    def same_identity_present(self, child):
        try:
            return self.module.process_fields(child.pid)[19] == child.row["start_ticks"]
        except FileNotFoundError:
            return False

    def terminal(self, child, expected):
        self.assertEqual(child.returncode, expected)
        self.assertEqual(child.row["exit_code"], expected)
        self.assertEqual(child.row["terminal"], "DIRECT_CHILD_REAPED")
        self.assertIsNone(child.pidfd)
        self.assertFalse(self.same_identity_present(child))
        self.assertEqual(child.members(), [])
        self.assertTrue(child.stdout.closed and child.stderr.closed)

    def tearDown(self):
        failures = []
        # Only these direct Popen handles can be signaled. The public test
        # executables do not fork; no process-name search or killpg is used.
        for child in self.owner.children:
            try:
                if child.returncode is None:
                    self.assertTrue(self.same_identity_present(child))
                    child.check()
                    signal.pidfd_send_signal(child.pidfd, signal.SIGKILL)
                    child.wait(min(2, max(0.001, self.until - time.monotonic())))
                self.terminal(child, child.returncode)
                type(self).terminal_children.append({
                    "test": self._testMethodName, "pid": child.pid,
                    "start_ticks": child.row["start_ticks"], "boot_id": child.row["boot_id"],
                    "exit_code": child.returncode, "exact_identity_absent": True})
            except BaseException:
                failures.append("TEST_OWNED_CHILD_CLEANUP_FAILED")
        for child in self.partial:
            for name in ("stdout", "stderr"):
                stream = getattr(child, name, None)
                if stream is not None:
                    stream.close()
        for fd, _, _ in self.owner.images.values():
            os.close(fd)
        if not failures:
            self.module.directory(self.temporary)
            shutil.rmtree(self.temporary)
        self.assertEqual(failures, [], "TEST_DISPOSABLE_FIXTURE_RETAINED_ON_CLEANUP_FAILURE")

    def new_partial(self, name):
        child = self.module.Child.__new__(self.module.Child)
        self.partial.append(child)
        return child, self.temporary / name

    def test_actual_held_elf_receives_sigterm_and_owned_identity_is_absent(self):
        image = self.owner.image(Path("/usr/bin/sleep"))
        child = self.module.Child(self.owner, "public-elf", [str(image), "10"],
                                  self.temporary / "sleep.log")
        self.assertIs(self.owner.children[0], child)
        self.assertIs(self.owner.records[0], child.row)
        self.assertTrue(self.same_identity_present(child))
        child.check()
        self.assertIsNone(child.poll())
        child.send_signal(signal.SIGTERM)
        self.assertEqual(child.wait(3), -signal.SIGTERM)
        self.terminal(child, -signal.SIGTERM)
        # Repeated wait must use the cached real status, not wait a reused PID.
        self.assertEqual(child.wait(1), -signal.SIGTERM)

    def test_each_preblocked_critical_signal_refuses_before_popen_and_restores_mask(self):
        image = self.owner.image(Path("/usr/bin/sleep"))
        original = signal.pthread_sigmask(signal.SIG_BLOCK, set())
        for number in sorted(CRITICAL):
            with self.subTest(signal=int(number)):
                child, log = self.new_partial(f"blocked-{int(number)}.log")
                signal.pthread_sigmask(signal.SIG_BLOCK, {number})
                try:
                    with mock.patch.object(self.module.subprocess, "Popen") as spawn:
                        with self.assertRaisesRegex(self.module.Failure, "^ORIGINAL_TERMINATION_MASK_MUST_BE_UNBLOCKED$"):
                            self.module.Child.__init__(child, self.owner, "refused", [str(image), "10"], log)
                        spawn.assert_not_called()
                    self.assertEqual(signal.pthread_sigmask(signal.SIG_BLOCK, set()), original | {number})
                    self.assertEqual(self.owner.children, [])
                    self.assertEqual(self.owner.records, [])
                finally:
                    signal.pthread_sigmask(signal.SIG_SETMASK, original)
        self.assertEqual(signal.pthread_sigmask(signal.SIG_BLOCK, set()), original)

    def test_missing_executable_requires_real_exit_of_retained_child(self):
        image = self.owner.image(Path("/usr/bin/sleep"))
        original_stat = Path.stat
        for exits in (False, True):
            with self.subTest(exits=exits):
                child = self.module.Child(self.owner, "public-elf", [str(image), "10"],
                                          self.temporary / f"exe-race-{int(exits)}.log")
                target, visits = Path(f"/proc/{child.pid}/exe"), []

                def missing_executable(path, *args, **kwargs):
                    if path == target:
                        visits.append(True)
                        if exits:
                            signal.pidfd_send_signal(child.pidfd, signal.SIGTERM)
                        raise FileNotFoundError("fixed executable exit race")
                    return original_stat(path, *args, **kwargs)

                with mock.patch.object(Path, "stat", missing_executable):
                    if exits:
                        child.check()
                    else:
                        with self.assertRaisesRegex(self.module.Failure, "^CHILD_EXECUTABLE_DISAPPEARED_WHILE_LIVE$"):
                            child.check()
                        self.assertIsNone(child.poll())
                self.assertEqual(visits, [True])
                self.assertIsNone(child.returncode)  # Confirmation did not reap.
                self.assertTrue(self.same_identity_present(child))
                if not exits:
                    child.send_signal(signal.SIGTERM)
                self.assertEqual(child.wait(3), -signal.SIGTERM)
                self.terminal(child, -signal.SIGTERM)

    def test_real_threaded_caller_refuses_before_popen(self):
        image = self.owner.image(Path("/usr/bin/sleep"))
        ready, release = threading.Event(), threading.Event()
        original = signal.pthread_sigmask(signal.SIG_BLOCK, set())

        def bounded_thread():
            ready.set()
            release.wait(3)

        thread = threading.Thread(target=bounded_thread, name="cec-public-process-refusal")
        thread.start()
        try:
            self.assertTrue(ready.wait(1))
            self.assertTrue(thread.is_alive())
            child, log = self.new_partial("thread-refused.log")
            with mock.patch.object(self.module.subprocess, "Popen") as spawn:
                with self.assertRaisesRegex(self.module.Failure, "^SINGLE_THREADED_SPAWN_REQUIRED$"):
                    self.module.Child.__init__(child, self.owner, "refused", [str(image), "10"], log)
                spawn.assert_not_called()
            self.assertEqual(self.owner.children, [])
            self.assertEqual(self.owner.records, [])
            self.assertEqual(signal.pthread_sigmask(signal.SIG_BLOCK, set()), original)
        finally:
            release.set()
            thread.join(timeout=2)
        self.assertFalse(thread.is_alive())

    def test_negative_command_accepts_only_actual_normal_exit_one(self):
        image = self.owner.image(Path("/usr/bin/dash"))
        cases = [("normal-one", "exit 1", 1), ("zero", "exit 0", 0),
                 ("panic-code", "exit 101", 101), ("signal", "kill -TERM $$", -signal.SIGTERM)]
        for name, program, expected in cases:
            with self.subTest(case=name):
                argv = [str(image), "-c", program]
                if expected == 1:
                    result = type(self).command(self.owner, name, argv, 3, success=False)
                    self.assertEqual(result.returncode, 1)
                else:
                    with self.assertRaisesRegex(self.module.Failure, "^HELPER_UNEXPECTED_EXIT_PRIVATE_LOG$"):
                        type(self).command(self.owner, name, argv, 3, success=False)
                self.assertEqual(self.owner.commands[-1]["exit_code"], expected)
                self.assertFalse(self.owner.commands[-1]["expected_success"])
                self.terminal(self.owner.children[-1], expected)

    def synthetic_crash(self, expected=86):
        """Fixed public log objects are parser inputs, never native evidence."""
        stage = expected == 86
        abci, rpc = 25110, 25111
        error = f"read message: read tcp 127.0.0.1:45678->127.0.0.1:{abci}: read: connection reset by peer" if stage else "read message: EOF"
        event = {"phase": "AFTER_DURABLE_STAGE" if stage else "AFTER_DURABLE_COMMIT_BEFORE_REPLY",
                 "height": 12, "state_hash": "ab" * 32, "crash": True}
        if stage:
            event["committed_height"] = 11

        def row(message, module=None, level="error", **fields):
            value = {"ts": "2026-09-17T19:00:00.000000001Z", "level": level, "_msg": message, **fields}
            if module is not None:
                value["module"] = module
            return value

        rows = [
            row("HTTP HANDLER", "rpc-server", err="json: unsupported type: func() (io.ReadCloser, error)"),
            row("executed block", "state", level="info", height=11, app_hash="cd" * 32),
            row("Stopping abci.socketClient for error: " + error, "abci-client", connection="consensus"),
            row("consensus connection terminated. Did the application crash? Please restart CometBFT", "proxy", err=error),
            row("error in proxyAppConn.FinalizeBlock" if stage else "client error during proxyAppConn.CommitSync", "state", err=error),
            row("CONSENSUS FAILURE!!!", "consensus", err="failed to apply block; error " + ("" if stage else "commit failed for application: ") + error,
                stack="fixed synthetic stack; not native evidence"),
            row("Stopping Node", level="info"),
            row("Stopped accept routine, as transport is closed", "p2p", numPeers=0),
            row("Closing rpc listener", level="info", listener="synthetic-loopback"),
            row("Error serving server", err=f"accept tcp 127.0.0.1:{rpc}: use of closed network connection"),
            row("Closing blockstore", level="info"), row("Closing statestore", level="info"),
            row("Closing evidencestore", level="info"),
            row("error while stopping consensus client", "proxy", error="already stopped"),
        ]
        arguments = {"expected_exit": expected, "application_exit": expected, "engine_exit": 1,
                     "event": event, "abci_port": abci, "rpc_port": rpc}
        return rows, arguments

    def synthetic_log(self, rows, marker=True):
        return b"".join(self.module.encoded(row) for row in rows) + (
            self.module.GUARD_DISCONNECT_MARKER + b"\n" if marker else b"")

    def test_declared_stage_and_commit_predicates_label_fail_closed_not_graceful(self):
        for expected in (86, 87):
            with self.subTest(expected=expected):
                rows, arguments = self.synthetic_crash(expected)
                raw = self.synthetic_log(rows)
                result = self.module.native_disconnect_outcome(raw, **arguments)
                self.assertEqual(result["outcome"], "FAIL_CLOSED_AFTER_DECLARED_ABCI_CRASH")
                self.assertFalse(result["normal_shutdown"])
                self.assertFalse(result["guard_close_success_claimed"])
                self.assertEqual(result["native_precheck"], "FRAMING_STATE_PREFIX_ONLY")
                self.assertEqual(result["semantic_history_acceptance"], "REQUIRES_SUBSEQUENT_GUARDED_STARTUP_AND_ORIGINAL_REPLAY")
                self.assertEqual(result["native_log_sha256"], hashlib.sha256(raw).hexdigest())

    def test_declared_crash_refuses_wrong_exit_or_harness_signal(self):
        rows, baseline = self.synthetic_crash()
        changes = [{"application_exit": value} for value in (0, 87, 101, -signal.SIGTERM)]
        changes += [{"engine_exit": value} for value in (0, 2, 101, -signal.SIGTERM)]
        changes += [{"engine_signal": signal.SIGTERM}, {"cleanup_signal": signal.SIGKILL}]
        for change in changes:
            with self.subTest(change=change), self.assertRaises(self.module.Failure):
                self.module.native_disconnect_outcome(self.synthetic_log(rows), **{**baseline, **change})

    def test_post_node_stop_disconnect_explains_absent_proxy_stop_errors(self):
        for expected in (86, 87):
            for position in (2, 8, 13):
                rows, arguments = self.synthetic_crash(expected)
                del rows[13]
                late = {"ts": rows[0]["ts"], "level": "error", "module": "abci-client",
                        "_msg": "Stopping abci.socketClient for error: read message: EOF",
                        "connection": "mempool"}
                rows.insert(position, late)
                with self.subTest(expected=expected, position=position):
                    if position != 8:
                        with self.assertRaisesRegex(self.module.Failure, "^POST_NODE_STOP_ABCI_DISCONNECT_REQUIRED$"):
                            self.module.native_disconnect_outcome(self.synthetic_log(rows), **arguments)
                    else:
                        result = self.module.native_disconnect_outcome(self.synthetic_log(rows), **arguments)
                        self.assertEqual(result["shutdown_observation"], "ABCI_SOCKET_ERROR_DURING_NODE_STOP")
                        self.assertFalse(result["normal_shutdown"])
                        self.assertFalse(result["guard_close_success_claimed"])
                        self.assertEqual(result["semantic_history_acceptance"],
                                         "REQUIRES_SUBSEQUENT_GUARDED_STARTUP_AND_ORIGINAL_REPLAY")
                        rows.insert(9, {"ts": rows[0]["ts"], "level": "error",
                                        "_msg": "problem closing blockstore", "err": "synthetic I/O refusal"})
                        with self.assertRaisesRegex(self.module.Failure, "^UNDECLARED_NATIVE_CRASH_ERROR$"):
                            self.module.native_disconnect_outcome(self.synthetic_log(rows), **arguments)

    def test_declared_crash_refuses_unknown_storage_wal_and_http_errors(self):
        for message, module, at in [("problem closing blockstore", None, 12),
                                    ("error on flush data to disk", "consensus", 6),
                                    ("unknown close failure", "proxy", 13),
                                    ("unknown early storage failure", "state", 0)]:
            rows, arguments = self.synthetic_crash()
            bad = {"ts": rows[0]["ts"], "level": "error", "_msg": message, "err": "synthetic I/O refusal"}
            if module is not None:
                bad["module"] = module
            rows.insert(at, bad)
            with self.subTest(message=message), self.assertRaisesRegex(self.module.Failure, "^UNDECLARED_NATIVE_CRASH_ERROR$"):
                self.module.native_disconnect_outcome(self.synthetic_log(rows), **arguments)
        rows, arguments = self.synthetic_crash()
        rows[0]["err"] = "another HTTP failure"
        with self.assertRaisesRegex(self.module.Failure, "^EXACT_PRIOR_RPC_LOG_SERIALIZATION_ERROR$"):
            self.module.native_disconnect_outcome(self.synthetic_log(rows), **arguments)

    def test_declared_crash_requires_exact_final_durable_event(self):
        rows, arguments = self.synthetic_crash()
        event = arguments["event"]
        invalid = [b"", self.module.encoded({**event, "crash": False}),
                   self.module.encoded(event) * 2,
                   self.module.encoded(event) + self.module.encoded({**event, "crash": False}),
                   self.module.encoded({**event, "committed_height": 12}),
                   self.module.encoded({**event, "state_hash": "00"}),
                   self.module.encoded({**event, "extra": True})]
        for raw in invalid:
            with self.subTest(raw_bytes=len(raw)), self.assertRaises(self.module.Failure):
                self.module.declared_crash_event(raw, 86)
        with self.assertRaises(self.module.Failure):
            self.module.declared_crash_event(self.module.encoded(event), 87)
        with self.assertRaisesRegex(self.module.Failure, "^DECLARED_DURABLE_EVENT_REQUIRED$"):
            self.module.native_disconnect_outcome(self.synthetic_log(rows), **{**arguments, "event": None})

    def test_declared_crash_binds_ports_call_and_panic_cause(self):
        for change in ({"abci_port": 25112}, {"rpc_port": 25112}):
            rows, arguments = self.synthetic_crash()
            with self.subTest(change=change), self.assertRaises(self.module.Failure):
                self.module.native_disconnect_outcome(self.synthetic_log(rows), **{**arguments, **change})
        for index, field, value in [(3, "err", "read message: EOF"), (4, "_msg", "client error during proxyAppConn.CommitSync"),
                                    (5, "err", "an unrelated panic"), (13, "error", "not started")]:
            rows, arguments = self.synthetic_crash()
            rows[index][field] = value
            with self.subTest(index=index, field=field), self.assertRaises(self.module.Failure):
                self.module.native_disconnect_outcome(self.synthetic_log(rows), **arguments)

    def test_declared_crash_requires_ordered_closes_and_exact_terminal_marker(self):
        for variant in ("missing-store", "reordered-store", "missing-proxy-close", "missing-marker", "trailing-json", "wrong-marker"):
            rows, arguments = self.synthetic_crash()
            if variant == "missing-store":
                del rows[11]
            elif variant == "reordered-store":
                rows[10], rows[12] = rows[12], rows[10]
            elif variant == "missing-proxy-close":
                del rows[13]
            raw = self.synthetic_log(rows, marker=variant != "missing-marker")
            if variant == "trailing-json":
                raw += self.module.encoded(rows[10])
            elif variant == "wrong-marker":
                raw = raw.replace(self.module.GUARD_DISCONNECT_MARKER, b"native guard failed closed: another cause")
            with self.subTest(variant=variant), self.assertRaises((self.module.Failure, ValueError)):
                self.module.native_disconnect_outcome(raw, **arguments)

    def test_timing_marker_skip_requires_exact_prevalidated_log_hash(self):
        rows, arguments = self.synthetic_crash()
        raw = self.synthetic_log(rows)
        accepted = self.module.native_disconnect_outcome(raw, **arguments)
        parsed = self.module.native_timing_events(raw, accepted["native_log_sha256"])
        self.assertEqual(parsed, rows)
        self.assertEqual([row for row in parsed if row["_msg"] == "executed block"], [rows[1]])
        with self.assertRaisesRegex(self.module.Failure, "^ONLY_FINAL_DECLARED_GUARD_MARKER$"):
            self.module.native_timing_events(raw)
        with self.assertRaisesRegex(self.module.Failure, "^TIMING_DECLARED_CRASH_LOG_HASH_UNCHANGED$"):
            self.module.native_timing_events(raw.replace(b"cdcd", b"abab"), accepted["native_log_sha256"])

    def test_normal_stop_cannot_reclassify_an_already_failed_engine(self):
        experiment = self.module.experiment_class(types.SimpleNamespace(Experiment=object))
        engine = types.SimpleNamespace(role="engine", returncode=1, row={"termination_signal": None})
        app = types.SimpleNamespace(role="application", row={"expected_exit": None})
        owner = types.SimpleNamespace(processes=[(engine, engine.row, None), (app, app.row, None)],
                                      checked_identity=lambda: None)
        with self.assertRaisesRegex(self.module.Failure, "^NORMAL_ENGINE_ALREADY_REAPED_AFTER_SIGTERM_ZERO$"):
            experiment.stop(owner)

    def test_timing_collects_handshake_replay_and_rejects_conflicting_results(self):
        def row(height, module, value):
            return {"ts": "2026-09-17T19:00:00.000000001Z", "level": "info", "_msg": "executed block",
                    "module": module, "height": height, "app_hash": value}

        # Height2 was staged before an intentional crash and returned during
        # real handshake replay. Height3 repeats a previously saved response.
        rows = [row(1, "state", "AB" * 32), row(2, "consensus", "CD" * 32),
                row(3, "state", "EF" * 32), row(3, "consensus", "EF" * 32)]
        executed = {0: "01" * 32}
        self.module.native_finalize_results(rows, executed)
        self.assertEqual(executed, {0: "01" * 32, 1: "ab" * 32, 2: "cd" * 32, 3: "ef" * 32})
        with self.assertRaisesRegex(self.module.Failure, "^NATIVE_FINALIZE_RESULT_UNIQUE$"):
            self.module.native_finalize_results([row(3, "consensus", "00" * 32)], executed)
        for change in [{"module": "unreviewed"}, {"level": "error"}, {"height": True},
                       {"height": "2"}, {"height": 0}, {"app_hash": "bad"}, {"extra": "field"}]:
            with self.subTest(change=change), self.assertRaisesRegex(self.module.Failure, "^NATIVE_FINALIZE_RESULT_SCHEMA$"):
                self.module.native_finalize_results([{**row(2, "consensus", "CD" * 32), **change}], {})


def sys_optimize():
    # Keep imports of the test target side-effect-free until root runs it.
    import sys
    return sys.flags.optimize


if __name__ == "__main__":
    unittest.main(verbosity=2)
