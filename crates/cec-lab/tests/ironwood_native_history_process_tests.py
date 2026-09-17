#!/usr/bin/env python3
"""Focused public-ELF tests of the exact NH adapter's owned-spawn seam.

No CEC run, keys, native engine, RPC, signing or monetary oracle is used. Run only
in a fresh RAM-only unit on CPUs4-5 with1GiB and a60s service cap. Eight methods
return at most eight direct sleep children; every returned handle is retained.
The suite work budget is30s. Scratch evidence is retained on success or failure.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import stat
import subprocess
import sys
import time
import types
import unittest


ROOT = Path(__file__).resolve().parents[3]
SELF = ROOT / "crates/cec-lab/tests/ironwood_native_history_process_tests.py"
ADAPTER = ROOT / "crates/cec-lab/tests/ironwood_native_history.py"
LEGACY = ROOT / "crates/cec-lab/tests/native_history_faults.py"
PINS = {
    ADAPTER: "7632be68881877c3f0f001ce727ee64b00d25971283bbedce1d5e4c5823e486e",
    LEGACY: "fe154c72a155595d13bd7331ff58c5b95b442192cf74eb9f6ea37e95feeecd1c",
    ROOT / "scripts/cec-ram-only.py": "02e195c7c7c73809277ff6ebbda04a5ac59ef3b06a69301e4788292575f06228",
}
CRITICAL = {signal.SIGINT, signal.SIGTERM, signal.SIGALRM}
SUITE_SECONDS, MAX_CHILDREN = 30, 8
PUBLIC_ELF = Path("/usr/bin/sleep")
ARGS = None


def require(value, code):
    if not value:
        raise AssertionError(code)


def metadata(info):
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns,
            info.st_ctime_ns, info.st_mode, info.st_uid, info.st_nlink)


def public_bytes(path, limit, *, system=False):
    require(path.is_absolute() and path.resolve(strict=True) == path, "PUBLIC_PATH_CANONICAL")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
                and 0 < before.st_size <= limit, "PUBLIC_FILE_BOUND")
        if system:
            require(before.st_uid == 0 and before.st_mode & 0o022 == 0,
                    "PUBLIC_SYSTEM_IMAGE_OWNER")
        raw = bytearray()
        while len(raw) <= before.st_size:
            part = os.read(fd, min(65536, before.st_size + 1 - len(raw)))
            if not part:
                break
            raw.extend(part)
        require(len(raw) == before.st_size and metadata(before) == metadata(os.fstat(fd))
                == metadata(path.lstat()), "PUBLIC_FILE_CHANGED")
        return bytes(raw)
    finally:
        os.close(fd)


def kernel(path, limit=16384):
    with path.open("rb") as stream:
        raw = stream.read(limit + 1)
    require(len(raw) <= limit, "PUBLIC_KERNEL_BOUND")
    return raw.decode().strip()


def write_new(path, value):
    data = (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode()
    require(len(data) <= 1024**2, "SYNTHETIC_EVIDENCE_BOUND")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())


def current_mask():
    return signal.pthread_sigmask(signal.SIG_BLOCK, set())


def swap_snapshot(group):
    values = {name: kernel(group / ("memory.swap." + name)) for name in ("max", "current", "events")}
    peak = group / "memory.swap.peak"
    values["peak"] = kernel(peak) if peak.exists() else None
    require(values["max"] == values["current"] == "0" and values["peak"] in (None, "0"),
            "TEST_ZERO_SWAP_REQUIRED")
    events = {}
    for line in values["events"].splitlines():
        key, number = line.split()
        require(key in {"high", "max", "fail"} and key not in events and number == "0",
                "TEST_ZERO_SWAP_EVENTS")
        events[key] = 0
    require(set(events) == {"high", "max", "fail"}, "TEST_SWAP_EVENT_FIELDS")
    return {"max_bytes": 0, "current_bytes": 0,
            "peak_bytes": None if values["peak"] is None else 0, "events": events}


def proc_fields(pid):
    return kernel(Path(f"/proc/{pid}/stat")).rsplit(")", 1)[1].split()


def identity_present(row):
    try:
        return proc_fields(row["pid"])[19] == row["start_ticks"]
    except FileNotFoundError:
        return False


class ProcessRun:
    """Only real public process identity/persistence; no native run stand-in."""

    def __init__(self, case, directory):
        self.case, self.path, self.lab = case, directory, None
        self.save_calls, self.saved, self.launch_masks = 0, [], []
        self.fail_save_once, self.fail_identity = False, False
        (directory / "logs").mkdir(mode=0o700)

    def processes(self):
        return []

    def latest(self, rows, operator, kind):
        return next((row for row in reversed(rows)
                     if row["operator"] == operator and row["kind"] == kind), None)

    def launch_arguments(self, _operator, kind):
        require(kind == "node", "PUBLIC_COMPONENT_NODE_LABEL_ONLY")
        self.launch_masks.append(current_mask())
        return [str(self.case.image), "20"]

    def save_processes(self, rows):
        self.save_calls += 1
        if self.fail_save_once:
            self.fail_save_once = False
            raise OSError("INJECTED_PROCESS_SAVE_FAILURE")
        self.saved = json.loads(json.dumps(rows))
        write_new(self.path / f"processes-{self.save_calls:02}.json", self.saved)

    def check_process(self, row):
        if self.fail_identity:
            return False
        if row["start_ticks"] is None or not identity_present(row):
            return False
        fields = proc_fields(row["pid"])
        require(fields[1] == str(os.getpid()) and fields[2] == fields[3] == str(row["pid"]),
                "PUBLIC_CHILD_PARENT_SESSION")
        require(os.readlink(f"/proc/{row['pid']}/exe") == str(self.case.image), "PUBLIC_CHILD_IMAGE")
        require(kernel(Path(f"/proc/{row['pid']}/cgroup")) == self.case.cgroup_text,
                "PUBLIC_CHILD_CGROUP")
        return fields[0] != "Z"

    def terminate(self, row):
        require(self.check_process(row), "PUBLIC_STOP_IDENTITY")
        fd = os.pidfd_open(row["pid"])
        try:
            require(self.check_process(row), "PUBLIC_STOP_IDENTITY_AFTER_PIDFD")
            signal.pidfd_send_signal(fd, signal.SIGTERM)
        finally:
            os.close(fd)


class SpawnHook:
    """Observe the real seam; only explicit injected failures bypass Popen."""

    def __init__(self, case, after=None, failure=False):
        self.case, self.after, self.failure, self.calls = case, after, failure, 0

    def __getattr__(self, name):
        return getattr(subprocess, name)

    def Popen(self, *args, **kwargs):
        self.calls += 1
        require(CRITICAL <= current_mask(), "ACTUAL_POPEN_MUST_BE_MASKED")
        if self.failure:
            raise OSError("INJECTED_POPEN_FAILURE")
        require(len(self.case.all_children) < MAX_CHILDREN, "PUBLIC_CHILD_COUNT_BOUND")
        child = subprocess.Popen(*args, **kwargs)
        # The adapter already blocks the critical signals here. Retain the
        # test's independent direct handle before any fixture observation.
        row = {"test": self.case._testMethodName, "pid": child.pid,
               "start_ticks": None, "boot_id": self.case.boot, "exit_code": None}
        self.case.all_children.append((child, row))
        self.case.children.append((child, row))
        fields = proc_fields(child.pid)
        row["start_ticks"] = fields[19]
        require(fields[1] == str(os.getpid()) and fields[2] == fields[3] == str(child.pid),
                "PUBLIC_POPEN_PARENT_SESSION")
        if self.after is not None:
            self.after(child, row)
        return child


class OwnedSpawnTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.scratch_created = False
        require(ARGS is not None and sys.flags.optimize == 0, "EXPLICIT_REVIEWED_TEST_REQUIRED")
        cls.started = time.monotonic()
        cls.until = cls.started + SUITE_SECONDS
        require(os.sched_getaffinity(0) == {4, 5}, "TEST_REQUIRES_CPUS_4_5")
        require(len(os.listdir("/proc/self/task")) == 1 and not current_mask().intersection(CRITICAL),
                "TEST_REQUIRES_SINGLE_UNBLOCKED_THREAD")
        cls.cgroup_text = kernel(Path("/proc/self/cgroup"))
        require(re.fullmatch(r"0::/user.slice/[^\n]+/cec-ram-ironwood-nh-own-[a-z0-9-]+\.service",
                             cls.cgroup_text), "TEST_DEDICATED_RAM_UNIT")
        cls.group = Path("/sys/fs/cgroup") / cls.cgroup_text[3:].lstrip("/")
        require(cls.group.resolve(strict=True) == cls.group, "TEST_CGROUP_CANONICAL")
        require(kernel(cls.group / "memory.max") == str(1024**3)
                and kernel(cls.group / "pids.max") == "256", "TEST_MEMORY_TASK_LIMIT")
        cpu = kernel(cls.group / "cpu.max").split()
        require(len(cpu) == 2 and all(v.isdecimal() for v in cpu)
                and int(cpu[1]) > 0 and int(cpu[0]) == 2 * int(cpu[1]), "TEST_CPU_QUOTA")
        cls.swap_before = swap_snapshot(cls.group)
        cls.initial_members = sorted(kernel(cls.group / "cgroup.procs").splitlines())
        cls.boot = kernel(Path("/proc/sys/kernel/random/boot_id"))
        raw = {path: public_bytes(path, 1024**2) for path in PINS}
        require(all(hashlib.sha256(raw[path]).hexdigest() == expected for path, expected in PINS.items()),
                "TEST_EXACT_ADAPTER_LEGACY_GUARD_PINS")
        require(hashlib.sha256(public_bytes(SELF, 1024**2)).hexdigest() == ARGS.test_sha256,
                "TEST_REVIEWED_SELF_PIN")
        cls.scratch = ARGS.scratch
        require(cls.scratch.is_absolute() and cls.scratch.parent == ROOT / ".local"
                and cls.scratch.parent.resolve(strict=True) == cls.scratch.parent
                and re.fullmatch(r"ironwood-nh-owned-process-[0-9]{2}", cls.scratch.name),
                "FRESH_PUBLIC_SCRATCH_SCOPE")
        cls.scratch.mkdir(mode=0o700)
        cls.scratch_created = True
        cls.image = cls.scratch / "public-sleep"
        image_raw = public_bytes(PUBLIC_ELF, 8 * 1024**2, system=True)
        require(image_raw.startswith(b"\x7fELF"), "PUBLIC_ELF_REQUIRED")
        fd = os.open(cls.image, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o500)
        with os.fdopen(fd, "wb") as stream:
            stream.write(image_raw)
            stream.flush()
            os.fsync(stream.fileno())
        cls.image_sha = hashlib.sha256(image_raw).hexdigest()
        cls.source_raw = raw
        cls.all_children, cls.observations = [], []
        cls.adapter = types.ModuleType("ironwood_nh_owned_adapter")
        cls.adapter.__file__ = str(ADAPTER)
        exec(compile(raw[ADAPTER], str(ADAPTER), "exec"), cls.adapter.__dict__)

    def setUp(self):
        require(time.monotonic() < self.until, "PUBLIC_SUITE_DEADLINE")
        self.children, self.owners = [], []
        self.mask = current_mask()
        self.base = types.ModuleType("ironwood_nh_owned_original")
        self.base.__file__ = str(LEGACY)
        exec(compile(self.source_raw[LEGACY], str(LEGACY), "exec"), self.base.__dict__)
        self.original_path = self.base.Path

    def fixture(self, suffix="0", *, after=None, failure=False):
        path = self.scratch / (self._testMethodName + "-" + suffix)
        path.mkdir(mode=0o700)
        run = ProcessRun(self, path)
        budget = self.adapter.Budget()
        budget.deadline = self.until
        hook = SpawnHook(self, after, failure)
        self.base.subprocess = hook
        owned = self.adapter.retained_owned_processes(run, self.base, budget)
        self.owners.append((owned, run))
        return owned, run, budget, hook

    def spawn(self, owned):
        return owned.spawn({"operator_id": "public-fixture"}, "node")

    def restored(self, hook, expected=None):
        self.assertEqual(current_mask(), self.mask if expected is None else expected)
        self.assertIs(self.base.subprocess, hook)

    def reaped_failure(self, owned, run):
        self.assertEqual(len(owned.children), 1)
        child, row = owned.children[0]
        self.assertIs(owned.records[0], row)
        self.assertIs(child, self.children[-1][0])
        self.assertEqual(child.returncode, -signal.SIGKILL)
        self.assertEqual(row["exit_code"], -signal.SIGKILL)
        self.assertEqual(row["terminal"], "OWNED_CHILD_REAPED_AFTER_FAILURE")
        self.assertEqual(run.saved, owned.records)
        self.assertFalse(identity_present(self.children[-1][1]))

    def tearDown(self):
        self.base.Path = self.original_path
        cleanup_errors = []
        for owned, run in self.owners:
            run.fail_identity = run.fail_save_once = False
            try:
                owned.cleanup()
            except BaseException:
                cleanup_errors.append("ORIGINAL_OWNED_CLEANUP_FAILED")
        for child, row in self.children:
            try:
                if child.returncode is None:
                    # Fallback authority is only this retained unreaped child.
                    if row["start_ticks"] is not None:
                        require(identity_present(row), "PUBLIC_FALLBACK_IDENTITY")
                    child.kill()
                    child.wait(timeout=min(2, max(0.001, self.until - time.monotonic())))
                row["exit_code"] = child.returncode
                require(child.returncode is not None and row["start_ticks"] is not None
                        and not identity_present(row), "PUBLIC_CHILD_TERMINAL_ABSENCE")
                row["exact_identity_absent"] = True
            except BaseException:
                cleanup_errors.append("PUBLIC_DIRECT_CHILD_CLEANUP_FAILED")
        self.assertEqual(current_mask(), self.mask)
        self.assertEqual(cleanup_errors, [], "PUBLIC_FAILURE_EVIDENCE_RETAINED")
        self.assertLess(time.monotonic(), self.until)

    def test_pending_critical_signal_delivered_only_after_exact_retention(self):
        for number in sorted(CRITICAL):
            with self.subTest(signal=int(number)):
                observations = []
                owned, run, budget, hook = self.fixture(str(int(number)))

                def after(child, _row):
                    self.assertEqual(owned.children, [])
                    os.kill(os.getpid(), number)
                    self.assertIn(number, signal.sigpending())
                    self.assertEqual(observations, [])

                def received(actual, frame):
                    observations.append({
                        "signal": actual, "child_retained": len(owned.children) == 1
                        and owned.children[0][0] is self.children[-1][0],
                        "record_retained": len(owned.records) == 1
                        and owned.records[0] is owned.children[0][1],
                        "binding_restored": self.base.subprocess is hook,
                        "mask_restored": current_mask() == self.mask})
                    budget.interrupted(actual, frame)

                hook.after = after
                previous = signal.signal(number, received)
                try:
                    with self.assertRaisesRegex(self.adapter.Failure, "^BOUNDED_CASE_INTERRUPTED$"):
                        self.spawn(owned)
                finally:
                    signal.signal(number, previous)
                self.assertEqual(observations, [{"signal": number, "child_retained": True,
                    "record_retained": True, "binding_restored": True, "mask_restored": True}])
                self.assertEqual(budget.signals, [number])
                self.assertEqual(run.launch_masks, [self.mask])
                self.restored(hook)
                owned.cleanup()
                self.assertEqual(owned.children[0][0].returncode, -signal.SIGTERM)
                type(self).observations.extend(observations)

    def test_child_preserves_original_noncritical_mask_and_unblocks_termination(self):
        previous = signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGUSR1})
        try:
            expected = previous | {signal.SIGUSR1}
            owned, run, _budget, hook = self.fixture()
            child, _row = self.spawn(owned)
            status = kernel(Path(f"/proc/{child.pid}/status"))
            field = re.findall(r"^SigBlk:\s+([0-9a-f]+)$", status, re.MULTILINE)
            self.assertEqual(len(field), 1)
            self.assertEqual(int(field[0], 16), sum(1 << (int(item) - 1) for item in expected))
            self.assertEqual(run.launch_masks, [expected])
            self.restored(hook, expected)
            owned.cleanup()
            self.assertEqual(child.returncode, -signal.SIGTERM)
        finally:
            signal.pthread_sigmask(signal.SIG_SETMASK, previous)

    def test_injected_popen_failure_restores_parent_mask_and_module_binding(self):
        owned, _run, _budget, hook = self.fixture(failure=True)
        with self.assertRaisesRegex(OSError, "^INJECTED_POPEN_FAILURE$"):
            self.spawn(owned)
        self.assertEqual(hook.calls, 1)
        self.assertEqual(owned.children, [])
        self.assertEqual(owned.records, [])
        self.assertEqual(self.children, [])
        self.restored(hook)

    def test_original_proc_identity_read_failure_reaps_retained_child(self):
        owned, run, _budget, hook = self.fixture()
        original_path = self.base.Path
        failures = []

        class FailedStatRead:
            def read_text(self):
                failures.append("read")
                raise OSError("INJECTED_PROCESS_STAT_FAILURE")

        def path(value, *args, **kwargs):
            if self.children and str(value) == f"/proc/{self.children[-1][0].pid}/stat":
                return FailedStatRead()
            return original_path(value, *args, **kwargs)

        self.base.Path = path
        try:
            with self.assertRaisesRegex(OSError, "^INJECTED_PROCESS_STAT_FAILURE$"):
                self.spawn(owned)
        finally:
            self.base.Path = original_path
        self.assertEqual(failures, ["read"])
        self.assertIsNone(owned.records[0]["start_ticks"])
        self.reaped_failure(owned, run)
        self.restored(hook)

    def test_original_identity_refusal_reaps_child_and_retains_exact_exit(self):
        owned, run, _budget, hook = self.fixture()
        run.fail_identity = True
        with self.assertRaisesRegex(self.base.FaultFailure, "^OWNED_PROCESS_EXITED_DURING_START$"):
            self.spawn(owned)
        self.assertIsNotNone(owned.records[0]["start_ticks"])
        self.assertEqual(run.save_calls, 2)
        self.reaped_failure(owned, run)
        self.restored(hook)

    def test_original_first_save_failure_reaps_child_and_persists_terminal_record(self):
        owned, run, _budget, hook = self.fixture()
        run.fail_save_once = True
        with self.assertRaisesRegex(OSError, "^INJECTED_PROCESS_SAVE_FAILURE$"):
            self.spawn(owned)
        self.assertEqual(run.save_calls, 2)
        self.reaped_failure(owned, run)
        self.restored(hook)

    def test_preblocked_critical_masks_refuse_before_actual_popen_and_restore(self):
        for number in sorted(CRITICAL):
            with self.subTest(signal=int(number)):
                previous = signal.pthread_sigmask(signal.SIG_BLOCK, {number})
                try:
                    owned, _run, _budget, hook = self.fixture(str(int(number)))
                    with self.assertRaisesRegex(self.adapter.Failure, "^ORIGINAL_SIGNALS_UNBLOCKED$"):
                        self.spawn(owned)
                    self.assertEqual(hook.calls, 0)
                    self.assertEqual(owned.children, [])
                    self.restored(hook, previous | {number})
                finally:
                    signal.pthread_sigmask(signal.SIG_SETMASK, previous)

    def test_elapsed_budget_after_spawn_keeps_original_deadline_and_retained_child(self):
        owned, run, budget, hook = self.fixture()

        def after(_child, _row):
            budget.deadline = time.monotonic() - 1

        hook.after = after
        with self.assertRaisesRegex(self.adapter.Failure, "^ORIGINAL_CASE_DEADLINE$"):
            self.spawn(owned)
        self.assertEqual(len(owned.children), 1)
        self.assertIs(owned.children[0][0], self.children[-1][0])
        self.assertIs(owned.records[0], owned.children[0][1])
        self.assertEqual(run.saved, owned.records)
        self.assertIsNone(owned.children[0][0].returncode)
        self.restored(hook)
        owned.cleanup()
        self.assertEqual(owned.children[0][0].returncode, -signal.SIGTERM)

    @classmethod
    def tearDownClass(cls):
        # Preserve the finite census even when an assertion failed. The outer
        # command log and wrapper closeout remain authoritative if writing fails.
        issues, after, members_restored = [], None, False
        try:
            after = swap_snapshot(cls.group)
            require(after == cls.swap_before, "TEST_SWAP_CHANGED")
        except (AssertionError, OSError, ValueError):
            issues.append("TEST_SWAP_READBACK_FAILED")
        if time.monotonic() >= cls.until:
            issues.append("PUBLIC_SUITE_DEADLINE")
        if not (len(cls.all_children) <= MAX_CHILDREN
                and all(child.returncode is not None and row.get("exact_identity_absent") is True
                        for child, row in cls.all_children)):
            issues.append("PUBLIC_CHILD_CENSUS")
        try:
            members_restored = sorted(kernel(cls.group / "cgroup.procs").splitlines()) == cls.initial_members
            require(members_restored, "PUBLIC_CGROUP_MEMBER_CENSUS_CHANGED")
            require(hashlib.sha256(public_bytes(cls.image, 8 * 1024**2)).hexdigest() == cls.image_sha,
                    "PUBLIC_IMAGE_CHANGED_AFTER_TESTS")
        except (AssertionError, OSError, ValueError):
            issues.append("PUBLIC_RESOURCE_READBACK_FAILED")
        record = {"schema": "cec-ironwood-nh-owned-process-component-v1", "self_sha256": ARGS.test_sha256,
            "source_sha256": {str(path.relative_to(ROOT)): value for path, value in PINS.items()},
            "public_image_sha256": cls.image_sha, "scratch": str(cls.scratch),
            "children": [row for _child, row in cls.all_children], "signal_observations": cls.observations,
            "swap_before": cls.swap_before, "swap_after": after, "cgroup_members_restored": members_restored,
            "closeout_errors": issues,
            "suite_elapsed_seconds": time.monotonic() - cls.started,
            "scope": "public ELF owned-spawn seam only; no native CEC or history oracle execution"}
        write_new(cls.scratch / "process-closeout.json", record)
        print(json.dumps(record, sort_keys=True), flush=True)
        require(not issues, "PUBLIC_COMPONENT_CLOSEOUT_FAILED")


def main():
    global ARGS
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--test-sha256", required=True)
    parser.add_argument("--scratch", type=Path, required=True)
    ARGS = parser.parse_args()
    require(re.fullmatch(r"[0-9a-f]{64}", ARGS.test_sha256), "TEST_SHA256_FORMAT")
    os.umask(0o077)
    sys.dont_write_bytecode = True
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(OwnedSpawnTests)
    require(suite.countTestCases() == 8, "EXACT_EIGHT_COMPONENT_METHODS")
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    summary = {"schema": "cec-ironwood-nh-owned-process-suite-v1", "status": "PASS" if result.wasSuccessful() else "FAIL",
               "tests_run": result.testsRun, "failures": len(result.failures), "errors": len(result.errors),
               "skipped": len(result.skipped), "self_sha256": ARGS.test_sha256}
    if getattr(OwnedSpawnTests, "scratch_created", False):
        write_new(ARGS.scratch / "suite-result.json", summary)
    print(json.dumps(summary, sort_keys=True), flush=True)
    return 0 if result.wasSuccessful() and result.testsRun == 8 and not result.skipped else 1


if __name__ == "__main__":
    raise SystemExit(main())
