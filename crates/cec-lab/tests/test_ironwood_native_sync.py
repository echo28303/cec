#!/usr/bin/env python3
"""Finite public-input/ELF component tests of the isolated sync adapter.

No native engine, node, wallet, proof, key, socket or CEC run is used. The real
children below are fresh single-link copies of public sleep/true executables;
their lifecycle checks are not native synchronization evidence. Run explicitly
through the RAM wrapper, with two allocated CPUs, 4 GiB and a 120 s service cap.
The suite has a 60 s work bound and at most 12 retained public child handles.
"""
from __future__ import annotations

import argparse
import checkpoint_fixture as CF
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import stat
import subprocess
import sys
import threading
import time
import types
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[3]
HERE = ROOT / "crates/cec-lab/tests"
ADAPTER = HERE / "ironwood_native_sync.py"
SELF = HERE / "test_ironwood_native_sync.py"
ARGS = None
RUNTIME = {}
CRITICAL = frozenset((signal.SIGINT, signal.SIGTERM, signal.SIGALRM))


def require(value, code):
    if not value:
        raise AssertionError(code)


def raw(path, limit=1024**2):
    require(path.is_absolute() and path.resolve(strict=True) == path, "PUBLIC_FILE_CANONICAL")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and 0 <= before.st_size <= limit,
                "PUBLIC_FILE_BOUND")
        result = bytearray()
        while len(result) < before.st_size:
            block = os.read(fd, min(65536, before.st_size - len(result)))
            require(block, "PUBLIC_FILE_CHANGED")
            result.extend(block)
        require(not os.read(fd, 1), "PUBLIC_FILE_GREW")
        identity = lambda m: (m.st_dev, m.st_ino, m.st_size, m.st_mtime_ns)
        require(identity(before) == identity(os.fstat(fd)) == identity(path.lstat()), "PUBLIC_FILE_CHANGED")
        return bytes(result)
    finally:
        os.close(fd)


def kernel(path, limit=16384):
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    require(len(data) <= limit, "KERNEL_METADATA_BOUND")
    return data.decode("ascii").strip()


def load(name, path, expected):
    data = raw(path)
    require(hashlib.sha256(data).hexdigest() == expected, "EXACT_COMPONENT_SOURCE_PIN")
    module = types.ModuleType(name)
    module.__file__ = str(path)
    sys.modules[name] = module
    exec(compile(data, str(path), "exec"), module.__dict__)
    return module


def fields(pid):
    return kernel(Path(f"/proc/{pid}/stat")).rsplit(")", 1)[1].split()


def present(row):
    try:
        return fields(row["pid"])[19] == row["start_ticks"]
    except FileNotFoundError:
        return False


def save_new(path, value):
    data = (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode()
    require(len(data) <= 1024**2, "TEST_RECORD_BOUND")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())


def swap(group):
    result = {name: kernel(group / ("memory.swap." + name)) for name in ("max", "current", "events")}
    result["peak"] = kernel(group / "memory.swap.peak") if (group / "memory.swap.peak").exists() else None
    require(result["max"] == result["current"] == "0" and result["peak"] in (None, "0"), "RAM_ONLY_COMPONENT_REQUIRED")
    require(all(line.split()[-1] == "0" for line in result["events"].splitlines()), "ZERO_SWAP_EVENTS")
    return result


class ProcessRun:
    """Only real public-child ownership, never a fake native acceptance oracle."""
    def __init__(self, case, directory):
        self.case, self.path, self.lab = case, directory, None
        self.records, self.saved = [], []
        self.fail_save, self.fail_identity = False, False
        (directory / "logs").mkdir(mode=0o700)

    def processes(self):
        return self.records

    @staticmethod
    def latest(rows, operator, kind):
        values = [x for x in rows if x["operator"] == operator and x["kind"] == kind]
        return values[-1] if values else None

    def launch_arguments(self, operator, kind):
        self.case.assertEqual(kind, "node")
        return [str(self.case.image), "30"]

    def check_process(self, row):
        return False if self.fail_identity else present(row)

    def save_processes(self, rows):
        if self.fail_save:
            self.fail_save = False
            raise OSError("INJECTED_SAVE_FAILURE")
        self.saved = copy.deepcopy(rows)

    def terminate(self, row):
        require(present(row), "ONLY_RETAINED_PUBLIC_PROCESS")
        fd = os.pidfd_open(row["pid"])
        try:
            require(present(row), "PUBLIC_PROCESS_IDENTITY")
            signal.pidfd_send_signal(fd, signal.SIGTERM)
        finally:
            os.close(fd)


class SpawnHook:
    def __init__(self, case, after=None, failure=False):
        self.case, self.after, self.failure, self.calls = case, after, failure, 0

    def __getattr__(self, name):
        return getattr(subprocess, name)

    def Popen(self, *args, **kwargs):
        self.calls += 1
        require(time.monotonic() < RUNTIME["until"] and len(RUNTIME["children"]) < 12,
                "FINITE_PUBLIC_CHILD_BOUND")
        require("preexec_fn" not in kwargs, "NO_PREEXEC_WITH_SELECTOR_THREAD")
        if self.failure:
            raise OSError("INJECTED_POPEN_FAILURE")
        child = subprocess.Popen(*args, **kwargs)
        row = {"test": self.case._testMethodName, "pid": child.pid, "start_ticks": None,
               "boot_id": RUNTIME["boot"], "exit_code": None}
        RUNTIME["children"].append((child, row))
        self.case.children.append((child, row))
        row["start_ticks"] = fields(child.pid)[19]
        if self.after is not None:
            self.after(child, row)
        return child


class AdapterTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        require(ARGS is not None and sys.flags.optimize == 0, "EXPLICIT_COMPONENT_ENTRY_POINT")
        RUNTIME.update(started=time.monotonic(), children=[], observations=[])
        RUNTIME["until"] = RUNTIME["started"] + 60
        require(not signal.pthread_sigmask(signal.SIG_BLOCK, set()).intersection(CRITICAL), "UNBLOCKED_COMPONENT_SIGNALS")
        require(sorted(os.sched_getaffinity(0)) == ARGS.cpus, "EXACT_ALLOCATED_COMPONENT_CPUS")
        text = kernel(Path("/proc/self/cgroup"))
        require(re.fullmatch(r"0::/user.slice/[^\n]+/cec-ram-ironwood-sync-tests-[a-z0-9-]+\.service", text),
                "DEDICATED_COMPONENT_RAM_WRAPPER")
        group = Path("/sys/fs/cgroup") / text[3:].lstrip("/")
        require(group.resolve(strict=True) == group and kernel(group / "memory.max") == str(4 * 1024**3)
                and kernel(group / "pids.max") == "256", "COMPONENT_MEMORY_TASK_LIMIT")
        quota = kernel(group / "cpu.max").split()
        require(len(quota) == 2 and all(x.isdecimal() for x in quota) and int(quota[1]) > 0
                and int(quota[0]) == 2 * int(quota[1]), "COMPONENT_TWO_CPU_QUOTA")
        RUNTIME.update(group=group, before=swap(group), initial_members=kernel(group / "cgroup.procs").split(),
                       boot=kernel(Path("/proc/sys/kernel/random/boot_id")))
        require(hashlib.sha256(raw(SELF)).hexdigest() == ARGS.test_sha256, "COMPONENT_SELF_PIN")
        cls.adapter = load("ironwood_sync_adapter_component", ADAPTER, ARGS.adapter_sha256)
        require(ARGS.scratch.parent == ROOT / ".local"
                and re.fullmatch(r"ironwood-native-sync-components-[0-9]{2}", ARGS.scratch.name), "NEW_PRIVATE_COMPONENT_SCOPE")
        ARGS.scratch.mkdir(mode=0o700)
        RUNTIME["scratch"] = ARGS.scratch
        cls.image, cls.true_image = ARGS.scratch / "public-sleep", ARGS.scratch / "public-true"
        for source, target in ((Path("/usr/bin/sleep"), cls.image), (Path("/usr/bin/true"), cls.true_image)):
            data = raw(source, 8 * 1024**2)
            require(data.startswith(b"\x7fELF") and source.stat().st_uid == 0 and source.stat().st_mode & 0o022 == 0,
                    "PUBLIC_SYSTEM_ELF")
            fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o500)
            with os.fdopen(fd, "wb") as output:
                output.write(data)
        cls.image_sha = hashlib.sha256(raw(cls.image)).hexdigest()
        cls.true_sha = hashlib.sha256(raw(cls.true_image)).hexdigest()

    def setUp(self):
        require(time.monotonic() < RUNTIME["until"], "ORIGINAL_COMPONENT_WORK_BOUND")
        self.children, self.owners, self.image_sets = [], [], []
        self.mask = signal.pthread_sigmask(signal.SIG_BLOCK, set())
        self.directory = ARGS.scratch / self._testMethodName
        self.directory.mkdir(mode=0o700)

    def modules(self):
        adapter = self.adapter
        def original(name):
            return load("sync_component_" + name + "_" + self._testMethodName,
                        HERE / (name + ".py"), adapter.SOURCE_PINS[adapter.PREFIX + name + ".py"])
        return original("native_history_faults"), original("mode_replay"), original("cold_backup")

    def fixture(self, suffix="", after=None, failure=False):
        ownership, commands, cold = self.modules()
        directory = self.directory / ("owned" + suffix)
        directory.mkdir(mode=0o700)
        run = ProcessRun(self, directory)
        budget = self.adapter.Budget()
        budget.work_until = budget.phase_until = RUNTIME["until"]
        signals = self.adapter.Signals()
        images = self.adapter.Images(budget)
        images.add(self.image, self.image_sha)
        self.image_sets.append(images)
        hook = SpawnHook(self, after, failure)
        ownership.subprocess = hook
        owned, helper = self.adapter.owned_classes(ownership, commands, signals, budget, images)
        instance = owned(run)
        self.owners.append((instance, run))
        return instance, run, signals, budget, hook, ownership, helper, cold

    def tearDown(self):
        errors = []
        for owned, run in self.owners:
            run.fail_identity = run.fail_save = False
            try:
                owned.cleanup()
            except BaseException:
                errors.append("PUBLIC_ORIGINAL_CLEANUP_FAILED")
        for child, row in self.children:
            try:
                if child.returncode is None:
                    require(present(row), "FALLBACK_POSITIVE_CHILD_IDENTITY")
                    child.kill()
                    child.wait(timeout=2)
                row.update(exit_code=child.returncode, exact_identity_absent=not present(row))
                require(row["exact_identity_absent"], "PUBLIC_CHILD_STILL_PRESENT")
            except BaseException:
                errors.append("PUBLIC_CHILD_CLOSEOUT_FAILED")
        for images in self.image_sets:
            images.close()
        self.assertEqual(signal.pthread_sigmask(signal.SIG_BLOCK, set()), self.mask)
        self.assertEqual(errors, [])
        self.assertLess(time.monotonic(), RUNTIME["until"])

    def valid_input(self):
        a = self.adapter
        return {"schema": "cec-ironwood-native-sync-input-v1", "case": "positive", "mode": "cec",
            "run": str(a.LOCAL / "runs/synthetic-never-created"), "run_id": "11" * 16,
            "manifest_sha256": "22" * 32, "sentinel_sha256": "33" * 32, "config_hash_hex": "44" * 32,
            "controller": str(a.LOCAL / "synthetic-controller-never-created"), "unit": "cec-native-sync-synthetic.service",
            "seed_input": str(a.LOCAL / "synthetic-seed-never-created.json"),
            "source_sha256": {**a.SOURCE_PINS, a.SELF: ARGS.adapter_sha256}, "profile_identity": copy.deepcopy(a.PROFILE),
            "build_records": {k: {"path": str(a.SUPPORT / "evidence/ironwood-migration/qualification-01" / name), "sha256": sha}
                              for k, (name, sha) in a.BUILD_PINS.items()},
            "initialization": {"path": str(a.SUPPORT / "evidence/synthetic-never-created.json"), "sha256": "55" * 32},
            "cpus": list(range(12))}

    def test_exact_input_schema_and_old_profile_refusal(self):
        value = self.valid_input()
        self.assertIs(self.adapter.validate_input(value), value)
        for field, changed in (("schema", "old"), ("case", "repair"), ("mode", "mock"), ("run_id", "bad"),
                               ("cpus", [0] * 12), ("unit", "foreign.service")):
            with self.subTest(field=field), self.assertRaises(self.adapter.Failure):
                self.adapter.validate_input(dict(value, **{field: changed}))
        old = copy.deepcopy(value)
        old["profile_identity"]["profile_name"] = "CEC-ORCHARD-FIXED-V2"
        with self.assertRaisesRegex(self.adapter.Failure, "EXACT_QUALIFIED_SOURCE_AND_PROFILE"):
            self.adapter.validate_input(old)
        with self.assertRaises(self.adapter.Failure):
            self.adapter.validate_input(dict(value, skip_profile=True))

    def test_caller_cannot_substitute_build_or_source_or_private_scope(self):
        for kind in ("build", "source", "path"):
            value = self.valid_input()
            if kind == "build":
                value["build_records"]["native_auditor"]["sha256"] = "00" * 32
            elif kind == "source":
                value["source_sha256"]["scripts/cec-lab"] = "00" * 32
            else:
                value["controller"] = value["run"] + "/inside"
            with self.subTest(kind=kind), self.assertRaises(self.adapter.Failure):
                self.adapter.validate_input(value)

    def test_initialization_joins_exact_h0_empty_ledger_and_external_absence(self):
        value = self.valid_input()
        record = {key: value[key] for key in ("run", "run_id", "manifest_sha256", "sentinel_sha256", "config_hash_hex")}
        record.update(schema="cec-ironwood-native-sync-initializer-closeout-v1", status="INITIALIZED_CLOSED_NATIVE_CASE_NOT_RUN",
            runtime_started=False, empty_process_history=True, launcher_absent=True, cgroup_absent=True,
            zero_swap_before_after=True, profile_id_hex=self.adapter.PROFILE["profile_id_hex"],
            unit_properties={"MainPID": "0", "ControlGroup": "", "LoadState": "not-found", "ActiveState": "inactive", "SubState": "dead"})
        self.adapter.validate_initialization(value, record)
        for key, altered in (("run_id", "66" * 16), ("runtime_started", True), ("zero_swap_before_after", False),
                             ("launcher_absent", False), ("empty_process_history", False)):
            with self.subTest(key=key), self.assertRaises(self.adapter.Failure):
                self.adapter.validate_initialization(value, dict(record, **{key: altered}))

    def test_absolute_work_and_cleanup_deadlines_never_renew(self):
        now = [0.0]
        budget = self.adapter.Budget(lambda: now[0])
        budget.enter(70)
        now[0] = 70
        with self.assertRaises(self.adapter.Failure):
            budget.remaining()
        now[0] = 530
        with self.assertRaises(self.adapter.Failure):
            budget.enter(10)
        with patch.object(self.adapter.signal, "setitimer"):
            budget.begin_cleanup()
        self.assertEqual(budget.cleanup_until, 595)
        now[0] = 595
        with self.assertRaises(self.adapter.Failure):
            budget.cleanup_remaining()

    def test_selected_reads_are_bounded_and_refuse_symlink(self):
        file = self.directory / "public-synthetic.json"
        file.write_bytes(b"{}")
        budget = self.adapter.Budget()
        self.assertEqual(self.adapter.consume(file, 2, budget, private=True)[0], b"{}")
        with self.assertRaises(self.adapter.Failure):
            self.adapter.consume(file, 1, budget, private=True)
        link = self.directory / "link"
        link.symlink_to(file.name)
        with self.assertRaises(OSError):
            self.adapter.consume(link, 2, budget, private=True)
        budget.read_bytes = self.adapter.MAX_READ
        with self.assertRaisesRegex(self.adapter.Failure, "PREFLIGHT_TOTAL_READ_BOUND"):
            self.adapter.consume(file, 2, budget, private=True)

    def test_signal_deferral_retains_before_raise_with_existing_thread(self):
        stop = threading.Event()
        thread = threading.Thread(target=lambda: stop.wait(10), daemon=False)
        thread.start()
        try:
            for number in sorted(CRITICAL):
                owned, run, signals, _budget, hook, module, _helpers, _cold = self.fixture(str(int(number)))
                def after(child, row):
                    self.assertEqual(owned.children, [])
                    self.assertGreater(signals.depth, 0)
                    os.kill(os.getpid(), number)
                    self.assertEqual(signals.received, [int(number)])
                    self.assertEqual(signals.pending, [int(number)])
                    self.assertEqual(signal.pthread_sigmask(signal.SIG_BLOCK, set()), self.mask)
                hook.after = after
                previous = signal.signal(number, signals)
                try:
                    with self.assertRaisesRegex(self.adapter.Failure, "NATIVE_SYNC_TERMINATED_AFTER_OWNERSHIP_RETAINED"):
                        owned.spawn({"operator_id": "public"}, "node")
                finally:
                    signal.signal(number, previous)
                self.assertEqual(len(owned.children), 1)
                self.assertIs(owned.children[0][0], self.children[-1][0])
                self.assertIs(owned.children[0][1], owned.records[0])
                self.assertEqual(run.saved, owned.records)
                self.assertIs(module.subprocess, hook)
                self.assertEqual(signals.depth, 0)
                owned.cleanup()
                self.assertEqual(owned.children[0][0].returncode, -signal.SIGTERM)
        finally:
            stop.set()
            thread.join(2)
            self.assertFalse(thread.is_alive())

    def test_child_mask_and_normal_sigterm_with_live_thread(self):
        stop = threading.Event()
        thread = threading.Thread(target=lambda: stop.wait(10))
        thread.start()
        try:
            owned, _run, signals, _budget, _hook, _module, _helpers, _cold = self.fixture()
            child, _ = owned.spawn({"operator_id": "public"}, "node")
            mask = re.findall(r"^SigBlk:\s+([0-9a-f]+)$", kernel(Path(f"/proc/{child.pid}/status")), re.MULTILINE)
            self.assertEqual(len(mask), 1)
            self.assertEqual(int(mask[0], 16), sum(1 << (int(x) - 1) for x in self.mask))
            self.assertEqual(signals.depth, 0)
            owned.cleanup()
            self.assertEqual(child.returncode, -signal.SIGTERM)
        finally:
            stop.set()
            thread.join(2)
            self.assertFalse(thread.is_alive())

    def test_popen_failure_restores_facade_and_signal_depth(self):
        owned, _run, signals, _budget, hook, module, _helpers, _cold = self.fixture(failure=True)
        with self.assertRaisesRegex(OSError, "INJECTED_POPEN_FAILURE"):
            owned.spawn({"operator_id": "public"}, "node")
        self.assertEqual((hook.calls, owned.children, signals.depth), (1, [], 0))
        self.assertIs(module.subprocess, hook)

    def test_original_save_and_identity_failures_keep_reaped_owned_child(self):
        for field in ("fail_save", "fail_identity"):
            owned, run, signals, _budget, hook, module, _helpers, _cold = self.fixture(field)
            setattr(run, field, True)
            with self.assertRaises((OSError, module.FaultFailure)):
                owned.spawn({"operator_id": "public"}, "node")
            self.assertEqual(len(owned.children), 1)
            self.assertEqual(owned.children[0][0].returncode, -signal.SIGKILL)
            self.assertEqual(owned.records[0]["terminal"], "OWNED_CHILD_REAPED_AFTER_FAILURE")
            self.assertEqual(signals.depth, 0)
            self.assertIs(module.subprocess, hook)

    def test_preblocked_critical_signal_refuses_before_popen(self):
        for number in sorted(CRITICAL):
            owned, _run, signals, _budget, hook, _module, _helpers, _cold = self.fixture(str(int(number)))
            previous = signal.pthread_sigmask(signal.SIG_BLOCK, {number})
            try:
                with self.assertRaisesRegex(self.adapter.Failure, "CHILD_SIGNALS_MUST_REMAIN_UNBLOCKED"):
                    owned.spawn({"operator_id": "public"}, "node")
                self.assertEqual((hook.calls, owned.children, signals.depth), (0, [], 0))
            finally:
                signal.pthread_sigmask(signal.SIG_SETMASK, previous)

    def test_helper_postterminal_original_deadline_is_checked(self):
        class Parent:
            def __init__(self):
                self.children = []
            def __call__(self, *args):
                now[0] = 3.0
                return {"exit_code": 0}
        now = [0.0]
        commands = types.SimpleNamespace(Commands=Parent, subprocess=subprocess)
        ownership = types.SimpleNamespace(OwnedProcesses=object)
        budget = self.adapter.Budget(lambda: now[0])
        with patch.object(self.adapter.time, "monotonic", side_effect=lambda: now[0]):
            _, helpers = self.adapter.owned_classes(ownership, commands, self.adapter.Signals(), budget, object())
            helper = helpers()
            with self.assertRaisesRegex(self.adapter.Failure, "ORIGINAL_HELPER_COMMAND_DEADLINE"):
                helper(["unused"], self.directory / "unused", 2)
        self.assertEqual(budget.work_until, 535)

    def test_helper_signal_is_delivered_after_retention_and_ledger_save(self):
        ownership, commands, cold = self.modules()
        budget = self.adapter.Budget()
        signals = self.adapter.Signals()
        images = self.adapter.Images(budget)
        images.add(self.image, self.image_sha)
        self.image_sets.append(images)
        hook = SpawnHook(self)
        commands.subprocess = hook
        _, helpers = self.adapter.owned_classes(ownership, commands, signals, budget, images)
        helper = helpers(cold, self.directory)
        observed = []
        def after(child, row):
            self.assertEqual(helper.children, [])
            os.kill(os.getpid(), signal.SIGTERM)
            observed.append((signals.depth, list(signals.pending)))
        hook.after = after
        previous = signal.signal(signal.SIGTERM, signals)
        try:
            with self.assertRaisesRegex(self.adapter.Failure, "NATIVE_SYNC_TERMINATED_AFTER_OWNERSHIP_RETAINED"):
                helper([str(self.image), "30"], self.directory / "helper.log", 5)
        finally:
            signal.signal(signal.SIGTERM, previous)
            helper.cleanup()
        self.assertEqual(observed, [(1, [int(signal.SIGTERM)])])
        self.assertEqual(len(helper.children), 1)
        self.assertEqual(helper.children[0][0].returncode, -signal.SIGTERM)
        self.assertEqual(helper.rows[0]["terminal"], "OWNED_HELPER_REAPED")
        self.assertEqual(signals.depth, 0)
        self.assertIs(commands.subprocess, hook)

    def test_profile_capture_exact_descriptor_and_normal_exit(self):
        _ownership, commands, cold = self.modules()
        budget = self.adapter.Budget()
        signals = self.adapter.Signals()
        images = self.adapter.Images(budget)
        images.add(self.true_image, self.true_sha)
        self.image_sets.append(images)
        capture = self.adapter.capture_class(commands, cold, self.directory, signals, budget, images,
                                            "cec-native-sync-component.service", self.true_image)
        hook = SpawnHook(self)
        descriptor = os.open(self.true_image, os.O_RDONLY)
        args = [str(self.true_image), "__profile_identity"]
        options = dict(executable=f"/proc/self/fd/{descriptor}", pass_fds=(descriptor,), cwd=ROOT,
                       stdin=subprocess.DEVNULL, capture_output=True, timeout=30, check=False,
                       env={**os.environ, "RAYON_NUM_THREADS": "1", "GOMAXPROCS": "1"})
        try:
            with patch.object(self.adapter, "subprocess", hook):
                response = capture.run(args, **options)
                self.assertEqual((response.returncode, response.stdout, response.stderr), (0, b"", b""))
                # Empty public true output cannot satisfy the unchanged real
                # profile validator; this case tests capture ownership only.
                self.assertEqual(len(capture.children), 1)
                self.assertEqual(capture.rows[0]["terminal"], "OWNED_HELPER_REAPED")
                with self.assertRaisesRegex(self.adapter.Failure, "FIXED_READ_ONLY_CAPTURE_COMMAND"):
                    capture.run([str(self.true_image), "init"], **options)
                with self.assertRaisesRegex(self.adapter.Failure, "PROFILE_CAPTURE_OPTIONS"):
                    capture.run(args, **dict(options, timeout=31))
        finally:
            capture.cleanup()
            os.close(descriptor)
        self.assertEqual(signals.depth, 0)

    def read_fixture(self, responses, phase=35):
        negative = load("sync_component_negative_" + self._testMethodName,
                        HERE / "native_sync_negative.py", self.adapter.SOURCE_PINS[self.adapter.PREFIX + "native_sync_negative.py"])
        now = [0.0]
        budget = self.adapter.Budget(lambda: now[0])
        budget.enter(phase)
        positive, _ = self.adapter.experiment_classes(negative.base, negative, budget)
        instance = object.__new__(positive)
        instance.budget = budget
        instance.run = types.SimpleNamespace(manifest={"config_hash_hex": "11" * 32, "profile_id_hex": "22" * 32})
        instance.read_observation_attempts, instance.observations, instance.calls = [], [], 0
        calls = []
        def http(address, payload, limit, native):
            calls.append((payload["operation"], limit, native))
            instance.calls += 1
            value = responses[min(instance.calls - 1, len(responses) - 1)]
            return value if type(value) is tuple else (value, json.dumps(value).encode())
        instance.http = http
        return instance, negative, now, calls

    def test_busy_then_health_preserves_actual_inherited_health_validator(self):
        health = {"config_hash_hex": "11" * 32, "profile_id_hex": "22" * 32, "height": 1,
                  "signing_halted": False, "ready": True}
        instance, negative, now, calls = self.read_fixture([
            {"ok": False, "data": None, "code": "BUSY"}, {"ok": True, "data": health, "code": None}])
        with patch.object(negative.time, "monotonic", side_effect=lambda: now[0]), \
             patch.object(negative.time, "sleep", side_effect=lambda seconds: now.__setitem__(0, now[0] + seconds)), \
             patch.object(negative.signal, "setitimer"), patch.object(negative.signal, "getitimer", return_value=(0, 0)):
            self.assertEqual(instance.health({"operator_id": "v003", "api_address": "127.0.0.1:1"}), health)
        self.assertEqual(calls, [("get_health", 65536, False)] * 2)
        self.assertEqual([x["busy"] for x in instance.read_observation_attempts], [True, False])
        health["signing_halted"] = True
        with self.assertRaisesRegex(negative.Failure, "HEALTH_CONTEXT_OR_HALT"):
            instance.health({"operator_id": "v003", "api_address": "127.0.0.1:1"})

    def test_busy_persistence_and_wrong_schema_fail_without_deadline_renewal(self):
        for response, label in (({"ok": False, "data": None, "code": "BUSY"}, "READ_ONLY_OBSERVATION_DEADLINE"),
                                ({"ok": False, "data": {}, "code": "BUSY"}, "UNEXPECTED_API_REJECTION"),
                                ({"ok": 1, "data": {}, "code": None}, "API_ENVELOPE"),
                                ({"ok": False, "data": None, "code": "HALTED"}, "UNEXPECTED_API_REJECTION")):
            instance, negative, now, calls = self.read_fixture([response])
            with patch.object(negative.time, "monotonic", side_effect=lambda: now[0]), \
                 patch.object(negative.time, "sleep", side_effect=lambda seconds: now.__setitem__(0, now[0] + seconds)), \
                 patch.object(negative.signal, "setitimer"), patch.object(negative.signal, "getitimer", return_value=(0, 0)):
                with self.assertRaisesRegex(negative.Failure, label):
                    instance.api({"api_address": "127.0.0.1:1"}, {"operation": "get_health"})
            self.assertLessEqual(now[0], 2)
            self.assertEqual(instance.budget.phase_until, 35)
            self.assertLessEqual(len(calls), 101)

    def test_positive_checkpoint_artifact_and_exact_not_found_limits(self):
        request = {"operation": "get_checkpoint", "height": 1}
        checkpoint = CF.checkpoint()
        raw = CF.frame(request, [checkpoint])
        instance, _negative, _now, calls = self.read_fixture([(CF.cp.decode_frame(raw, request), raw)])
        self.assertEqual(instance.api({"api_address": "127.0.0.1:1"}, request), checkpoint)
        self.assertEqual(calls, [("get_checkpoint", 16 * 1024**2, False)])
        for operation, expected, envelope, limit in (
            ("get_payment_status", None, {"ok": True, "data": {"status": "UNKNOWN"}, "code": None}, 65536),
            ("get_artifact", None, {"ok": True, "data": {"artifact_b64": "public"}, "code": None}, 65536),
            ("get_artifact", "NOT_FOUND", {"ok": False, "data": None, "code": "NOT_FOUND"}, 65536),
        ):
            instance, _negative, _now, calls = self.read_fixture([envelope])
            value = instance.api({"api_address": "127.0.0.1:1"}, {"operation": operation}, expected)
            self.assertEqual(value, envelope if expected else envelope["data"])
            self.assertEqual(calls, [(operation, limit, False)])

    def test_submission_and_dryrun_are_single_shot_on_busy(self):
        for operation in ("submit_payment", "dry_run"):
            instance, negative, _now, calls = self.read_fixture([{"ok": False, "data": None, "code": "BUSY"}])
            with self.assertRaisesRegex(negative.Failure, "UNEXPECTED_API_REJECTION"):
                instance.api({"api_address": "127.0.0.1:1"}, {"operation": operation})
            self.assertEqual(len(calls), 1)
            self.assertEqual(instance.read_observation_attempts, [])

    def test_repeated_cleanup_signals_are_recorded_without_interrupting(self):
        signals = self.adapter.Signals()
        signals.cleaning = True
        for _ in range(70):
            signals(signal.SIGTERM, None)
        self.assertEqual(signals.received, [int(signal.SIGTERM)] * 64)
        self.assertEqual(signals.coalesced, 6)
        self.assertEqual(signals.pending, [])

    def test_final_swap_observation_failure_preserves_failure(self):
        negative = load("sync_component_final_swap", HERE / "native_sync_negative.py",
                        self.adapter.SOURCE_PINS[self.adapter.PREFIX + "native_sync_negative.py"])
        result, errors = {"status": "PASS"}, []
        service = {"ram_only": {"after_cleanup_status": "NOT_RUN"}}
        with patch.object(negative, "service_swap_snapshot", side_effect=RuntimeError("SYNTHETIC_ZERO_SWAP_FAILURE")):
            negative.record_swap_after_cleanup(result, service, object(), errors)
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(service["ram_only"]["after_cleanup_status"], "FAIL")
        self.assertEqual(errors, ["CEC_ZERO_SWAP_AFTER_CLEANUP_FAILED"])


def main():
    global ARGS
    os.umask(0o077)
    sys.dont_write_bytecode = True
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scratch", type=Path, required=True)
    parser.add_argument("--adapter-sha256", required=True)
    parser.add_argument("--test-sha256", required=True)
    parser.add_argument("--cpus", required=True)
    ARGS = parser.parse_args()
    require(all(re.fullmatch("[0-9a-f]{64}", value) for value in (ARGS.adapter_sha256, ARGS.test_sha256)), "EXACT_REVIEW_HASHES")
    ARGS.cpus = [int(x) for x in ARGS.cpus.split(",")]
    require(len(ARGS.cpus) == 2 and ARGS.cpus == sorted(set(ARGS.cpus)), "TWO_COMPONENT_CPUS")
    result = unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(AdapterTests))
    errors = []
    for child, row in RUNTIME.get("children", []):
        try:
            if child.returncode is None:
                require(present(row), "FINAL_POSITIVE_CHILD_IDENTITY")
                child.kill()
                child.wait(timeout=2)
            row.update(exit_code=child.returncode, exact_identity_absent=not present(row))
            require(row["exact_identity_absent"], "FINAL_PUBLIC_CHILD_ABSENCE")
        except BaseException:
            errors.append("FINAL_PUBLIC_CHILD_CLOSEOUT_FAILED")
    after = None
    try:
        after = swap(RUNTIME["group"])
        require(sorted(kernel(RUNTIME["group"] / "cgroup.procs").split()) == sorted(RUNTIME["initial_members"]),
                "NO_COMPONENT_CGROUP_CHILD_LEFT")
        require(time.monotonic() < RUNTIME["until"], "COMPONENT_WORK_BOUND")
    except BaseException:
        errors.append("COMPONENT_FINAL_KERNEL_READBACK_FAILED")
    passed = result.wasSuccessful() and not errors
    record = {"schema": "cec-ironwood-native-sync-components-v1", "status": "PASS" if passed else "FAIL",
        "tests_run": result.testsRun, "failures": len(result.failures), "errors": len(result.errors),
        "source_sha256": ARGS.adapter_sha256, "tests_sha256": ARGS.test_sha256,
        "children": [row for _, row in RUNTIME.get("children", [])], "swap_before": RUNTIME.get("before"),
        "swap_after": after, "cleanup_errors": errors,
        "scope": "public component lifecycle/parser checks only; no CEC/native synchronization acceptance"}
    if "scratch" in RUNTIME:
        save_new(RUNTIME["scratch"] / "component-result.json", record)
    print(json.dumps({"status": record["status"], "tests_run": result.testsRun,
                      "children": len(RUNTIME.get("children", [])), "native_execution": "NOT_RUN"}))
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
