#!/usr/bin/env python3
"""Isolated Ironwood binding for the reviewed finite native-sync oracles.

Importing this file does not import a CEC module, run a child or create a socket.
Only the explicit reviewed-input entry point operates on one never-started run.
Original positive/negative scenario bodies and monetary/history assertions stay
in their unchanged, hash-pinned modules. No profile or signing-policy bypass.
"""
from __future__ import annotations

import argparse
from contextlib import ExitStack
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
import uuid

ROOT = Path(os.environ.get("CEC_LAB_REPOSITORY", str(Path(__file__).resolve().parents[3]))).resolve()
SUPPORT = ROOT.parent / "cec-support"
LOCAL = ROOT / ".local"
SELF = "crates/cec-lab/tests/ironwood_native_sync.py"
PREFIX = "crates/cec-lab/tests/"
CASES = ("positive", "sources-unavailable", "blocks-withheld", "uncommitted-anchor-probe")
CRITICAL = frozenset((signal.SIGINT, signal.SIGTERM, signal.SIGALRM))
WORK_SECONDS, CLEANUP_SECONDS = 535, 65
MAX_JSON, MAX_IMAGE, MAX_READ = 4 * 1024**2, 1024**3, 8 * 1024**3
CANDIDATE = "0e30afedccc3c8f1fd22ecb2d902d11aa2b51d2486a829d6de42c870b68c71e1"
GUARD = "ccd6952ddffccb2799f82ff2fea4c289349db2d4a0a1217725351fe97bce6e4a"
WALLET_HELPER = "be1e1e4a73389e332d6337178ac9834fb8f836d00872a737ace47d1b4e6b75a9"
AUDITOR = "94ebb02e8bb4f922eab9568879acf65d7614d293613348f532b1507c00dbf52e"
BINARIES = {
    "node": "f9c22856ccafc26b89ac99027b4892892e351ad9066546d934a9bfdab953e834",
    "wallet": "f11c84c5b9f1461303ea771175d005e27716e6899cea27955ea179b7d7c6b0de",
    "generator": "4407fc5e67a54ccb501710084d92557eb7c1b857c50778a59df653a6e3f3ecec",
    "engine": "7208bc199d77a540652ae511eb7bb3d416b9bc3c9e495fd672f6fca6c8ae078c",
    "engine_guard": GUARD,
    "helper": "3b3219ad0ceb314f2bb0823cfaf0000aebfae57c2621e084727bed252fb2cf79",
}
SOURCE_PINS = {
    "crates/cec-lab/tests/native_sync.py": "16e94c4b35bc1a8b8d4a8cd64112bf07339e2d389b26f209710183c3f80ab513",
    "crates/cec-lab/tests/native_sync_negative.py": "9361f6946665a5a4d78b63b14299b1dc4950125c91d0f9d55734a3d06e47537e",
    "crates/cec-lab/tests/native_sync_proxy.py": "3475bd0924f70a05639b7db988888594232b95e18e420633adc27b9ba6d4d319",
    "crates/cec-lab/tests/cold_backup.py": "8f797eaeed98895c945c2214356028f3811a932a43355b0c7fd6f0c0e4f3ecbf",
    "crates/cec-lab/tests/native_history_faults.py": "fe154c72a155595d13bd7331ff58c5b95b442192cf74eb9f6ea37e95feeecd1c",
    "crates/cec-lab/tests/mode_replay.py": "3b7d0613445fb4f04bd6664da091603153ef875a0fe07a0d606b9eea0076ff2b",
    "scripts/cec-lab": "34c465fd660e4bab2040861c2dc61267f210bfc29de7a3ed48dacca60c9ffe12",
    "scripts/cec-ram-only.py": "02e195c7c7c73809277ff6ebbda04a5ac59ef3b06a69301e4788292575f06228",
    "crates/cec-lab/examples/ironwood_anchor_sync_fixture.rs": "95f80667d2016a62e551a2301d14871a3e535c47b93bcee4ce4cc0b2cf62d93d",
    "tools/engine-guard/ironwood_sync_lifecycle_audit_test.go": "1697919e927e4fe3e34c04df5739a0bbab92d35bc1dbb851731246164a877b90"
}
PRODUCTION = {
    "files.go": "bc30b56944e69e5aa868137f6cd6fd1064624eb2e5b33345c48acf9fa663a9a9",
    "journal.go": "20f9506f6838053d482bffc2c00cd8c4a49a3825563bfac3fdd2be0074258998",
    "guard.go": "c6034988650057b1c51ecb08bb6ebc29a5c16c90d33e748d0a402a6be92644a8",
    "provider.go": "3b764232d7be69f632ca524941465cb25228f4f1eb02e0a5424ef9c77ae70066",
    "main.go": "8ebf9cfac0e2aac9b9887661cb8fb38246f0e6786317e87fec18d92b3ed900c0",
    "sync_protocol.go": "a0f3acd6a47b9e272b1e522ccf0a5c224db113765adc98d630167b3e6440239d",
    "sync_control.go": "0a5c773a9d4ec08db4a0b4788614b8ddf08dfa84633f5357807cf327c259938c",
    "sync_socket.go": "a3486d89b05f50a222508f93e990b72fcc11ee3e0c13c0a015f025edb00e0171",
    "sync_lifecycle.go": "17f2605059267ba161aa046d9229dcc3c7607ccae52688586c68e946eb1532fd",
    "sync_native.go": "efc91fb7458077ca985da4fe5ce4a0e1904edcdb5de32acc9648b7553c5d7c3c",
    "native_storage.go": "9584a8106117b665259dd2f84d240604ceb88c897f6e63e47c9d65bddaeec82c",
    "native_storage_protocol.go": "25984e6695041d97e502511e2d84f04fc8b14569bb79b127b16182751f51e29a"
}
BUILD_PINS = {
    "runtime": ("smoke-build-freeze-02.json", "0761f150b55a1459bcc4ef6c14b1200d56ba9784a823129c22fed8174fc7e114"),
    "wallet_helper": ("native-sync-helper-build-freeze-01.json", "d93c946315a8cf6ab654ca9ddedf8ec0311749ea937840e06eae605862063e35"),
    "native_auditor": ("native-sync-auditor-build-01.json", "4a9dda5b6ab2ed8019256eb1750fd18d76e622b259c3cd48f9b70a3188a4b860"),
}
PROFILE = {
    "schema": "cec-lab-profile-identity-v1",
    "profile_name": "CEC-IRONWOOD-V3",
    "profile_id_hex": "376223da6e86cc20289a02c369b8cbb1c3078fc95cf71d8a937a3da29b1e7abb",
    "driver_sha256": SOURCE_PINS["scripts/cec-lab"],
    "artifact_sha256": {
        "Cargo.lock": "5893c9e049e3442332616ead725a868ad06c71280d8ec4ee209f393a5d537a46",
        "crypto-lock.json": "3d71d19f5c5e885a3720ec182ddea6b7b660f498140165afe5e1ed6910d8e5ef",
        "crypto-profile.json": "769f988852b66031d1bc13ae65692cb43b3e5bb56781b67ad9824e765bdee1ee",
        "verification-key.bin": "c271fb29e25d3a16290593e93e3d8a5bb2c167ae4e0d087f4691429fb0a2f387",
    },
}


class Failure(Exception):
    pass


def need(value, code):
    if not value:
        raise Failure(code)


def pairs(items):
    result = {}
    for key, value in items:
        need(key not in result, "DUPLICATE_JSON_FIELD")
        result[key] = value
    return result


def parse(raw):
    return json.loads(raw, object_pairs_hook=pairs,
                      parse_constant=lambda _: (_ for _ in ()).throw(Failure("NONFINITE_JSON")))


def encoded(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode()


def hex_id(value, size=64):
    return type(value) is str and re.fullmatch("[0-9a-f]{" + str(size) + "}", value) is not None


def identity(meta):
    return (meta.st_dev, meta.st_ino, meta.st_size, meta.st_mtime_ns, meta.st_ctime_ns,
            meta.st_mode, meta.st_uid, meta.st_nlink)


def open_directory(path, private=False):
    """Descriptor-relative no-follow walk; no FIFO/device opens before type check."""
    need(path.is_absolute() and ".." not in path.parts, "CANONICAL_ABSOLUTE_PATH")
    fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        current = Path("/")
        for part in path.parts[1:]:
            following = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
            os.close(fd)
            fd = following
            current /= part
            if private and current.is_relative_to(LOCAL):
                info = os.fstat(fd)
                need(info.st_uid == os.getuid() and info.st_mode & 0o077 == 0, "PRIVATE_DIRECTORY_OWNER_MODE")
        return fd
    except BaseException:
        os.close(fd)
        raise


def open_file(path, maximum, private=False):
    parent = open_directory(path.parent, private)
    try:
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=parent)
    finally:
        os.close(parent)
    try:
        meta = os.fstat(fd)
        need(stat.S_ISREG(meta.st_mode) and meta.st_nlink == 1 and 0 <= meta.st_size <= maximum,
             "REGULAR_SINGLE_LINK_FILE_BOUND")
        need(not private or (meta.st_uid == os.getuid() and meta.st_mode & 0o077 == 0), "PRIVATE_FILE_OWNER_MODE")
        return fd, meta
    except BaseException:
        os.close(fd)
        raise


class Budget:
    def __init__(self, clock=time.monotonic):
        self.clock, self.started = clock, clock()
        self.work_until = self.started + WORK_SECONDS
        self.phase_until = self.work_until
        self.cleanup_until = None
        self.read_bytes = 0

    def enter(self, seconds):
        need(0 < seconds <= 195 and self.work_until - self.clock() >= seconds,
             "INSUFFICIENT_REMAINING_PHASE_BUDGET")
        self.phase_until = self.clock() + seconds

    def remaining(self):
        remaining = min(self.work_until, self.phase_until) - self.clock()
        need(self.cleanup_until is None and remaining > 0, "NATIVE_SYNC_PHASE_DEADLINE")
        return remaining

    def arm_work(self):
        remaining = self.work_until - self.clock()
        need(remaining > 0, "NATIVE_SYNC_WORK_DEADLINE")
        signal.setitimer(signal.ITIMER_REAL, remaining)

    def begin_cleanup(self):
        signal.setitimer(signal.ITIMER_REAL, 0)
        self.cleanup_until = min(self.started + 600, self.clock() + CLEANUP_SECONDS)

    def cleanup_remaining(self):
        remaining = self.cleanup_until - self.clock()
        need(remaining > 0, "NATIVE_SYNC_CLEANUP_DEADLINE")
        return remaining


def consume(path, maximum, budget, *, private=False, expected=None, contents=True, keep=False):
    """Bounded hashing of one stable held inode, with the original work clock."""
    fd, before = open_file(path, maximum, private)
    blocks, total, digest = [], 0, hashlib.sha256()
    try:
        while total < before.st_size:
            budget.remaining()
            need(budget.read_bytes < MAX_READ, "PREFLIGHT_TOTAL_READ_BOUND")
            block = os.read(fd, min(65536, before.st_size - total, MAX_READ - budget.read_bytes))
            need(block, "FILE_CHANGED_DURING_READ")
            total += len(block)
            budget.read_bytes += len(block)
            digest.update(block)
            if contents:
                blocks.append(block)
        budget.remaining()
        need(budget.read_bytes < MAX_READ, "PREFLIGHT_TOTAL_READ_BOUND")
        extra = os.read(fd, 1)
        budget.read_bytes += len(extra)
        need(not extra and identity(before) == identity(os.fstat(fd)) == identity(path.stat(follow_symlinks=False)),
             "FILE_CHANGED_DURING_READ")
        value = digest.hexdigest()
        need(expected is None or value == expected, "REVIEWED_FILE_HASH")
        budget.remaining()
        return b"".join(blocks), value, (fd, before) if keep else None
    finally:
        if not keep or sys.exc_info()[0] is not None:
            os.close(fd)


def module_from(name, path, expected, budget):
    raw, _, _ = consume(path, MAX_JSON, budget, expected=expected)
    module = types.ModuleType(name)
    module.__file__ = str(path)
    module.__name__ = name
    sys.modules[name] = module
    try:
        exec(compile(raw, str(path), "exec"), module.__dict__)
        budget.remaining()
        return module
    except BaseException:
        sys.modules.pop(name, None)
        raise


class Signals:
    """Thread-compatible exception deferral; child masks are never changed.

    Python delivers these handlers on the main thread. The selector worker
    receives no new signal mask and no unsafe preexec callback is used.
    """
    def __init__(self):
        self.depth, self.cleaning = 0, False
        self.received, self.pending = [], []
        self.coalesced = 0

    def __call__(self, number, _frame):
        if len(self.received) < 64:
            self.received.append(int(number))
        else:
            self.coalesced += 1
        if self.cleaning:
            return
        if self.depth:
            if len(self.pending) < 64:
                self.pending.append(int(number))
            return
        raise Failure("NATIVE_SYNC_TERMINATED")

    def begin(self):
        need(not signal.pthread_sigmask(signal.SIG_BLOCK, set()).intersection(CRITICAL),
             "CHILD_SIGNALS_MUST_REMAIN_UNBLOCKED")
        self.depth += 1

    def end(self):
        need(self.depth > 0, "SIGNAL_DEFERRAL_BALANCE")
        self.depth -= 1
        if not self.depth and self.pending and not self.cleaning:
            self.pending.clear()
            raise Failure("NATIVE_SYNC_TERMINATED_AFTER_OWNERSHIP_RETAINED")


class Images:
    def __init__(self, budget):
        self.budget, self.items = budget, {}

    def add(self, path, expected):
        need(path.is_absolute() and path.is_relative_to(LOCAL), "PRIVATE_FROZEN_IMAGE_PATH")
        if str(path) in self.items:
            need(self.items[str(path)][2] == expected, "DUPLICATE_IMAGE_CONFLICT")
            return
        _, _, held = consume(path, MAX_IMAGE, self.budget, private=True, expected=expected, contents=False, keep=True)
        fd, meta = held
        try:
            need(stat.S_IMODE(meta.st_mode) == 0o500, "FROZEN_IMAGE_MODE")
            self.items[str(path)] = (fd, meta, expected)
        except BaseException:
            os.close(fd)
            raise

    def options(self, argv, options):
        self.budget.remaining()
        need(argv and argv[0] in self.items and "preexec_fn" not in options
             and "executable" not in options and "pass_fds" not in options, "EXACT_FROZEN_CHILD_IMAGE")
        fd, before, _ = self.items[argv[0]]
        need(identity(os.fstat(fd)) == identity(before) == identity(Path(argv[0]).stat(follow_symlinks=False)),
             "EXECUTABLE_IDENTITY_CHANGED")
        return {**options, "executable": f"/proc/self/fd/{fd}", "pass_fds": (fd,)}

    def final(self):
        for path, (_, _, expected) in self.items.items():
            consume(Path(path), MAX_IMAGE, self.budget, private=True, expected=expected, contents=False)

    def close(self):
        for fd, _, _ in self.items.values():
            os.close(fd)
        self.items.clear()


def owned_classes(ownership, command_module, signals, budget, images):
    """Replace only Popen plumbing; inherited oracle/stop bodies remain intact."""
    class Owned(ownership.OwnedProcesses):
        def spawn(self, *args, **kwargs):
            need(kwargs.get("refusal_probe", False) is False, "NO_REFUSAL_PROBE_OR_RAW_SIGNER")
            original, held = ownership.subprocess, False
            class Spawn:
                def __getattr__(self, name):
                    return getattr(original, name)
                def Popen(self, argv, **options):
                    nonlocal held
                    need(not held, "ONE_DAEMON_PER_SPAWN")
                    options = images.options(argv, options)
                    signals.begin()
                    held = True
                    return original.Popen(argv, **options)
            try:
                ownership.subprocess = Spawn()
                item = super().spawn(*args, **kwargs)
                need(held and any(p is item[0] and r is item[1] for p, r in self.children)
                     and any(r is item[1] for r in self.records), "DAEMON_OWNERSHIP_RETAINED")
                budget.remaining()
                return item
            finally:
                ownership.subprocess = original
                if held:
                    signals.end()

    class Commands(command_module.Commands):
        def __init__(self, *args):
            super().__init__(*args)
            self.held = False

        def save(self):
            super().save()
            if self.held:
                # First save occurs after Popen, both retention lists and /proc
                # identity. A deferred signal can now safely unwind the caller.
                self.held = False
                signals.end()

        def __call__(self, argv, log, timeout, workers=1):
            need(len(self.children) < 64, "FINITE_HELPER_CENSUS")
            until = time.monotonic() + min(timeout, budget.remaining())
            original = command_module.subprocess
            outer = self
            class Spawn:
                def __getattr__(self, name):
                    return getattr(original, name)
                def Popen(self, values, **options):
                    need(not outer.held, "ONE_HELPER_PER_COMMAND")
                    options = images.options(values, options)
                    signals.begin()
                    outer.held = True
                    return original.Popen(values, **options)
            try:
                command_module.subprocess = Spawn()
                result = super().__call__(argv, log, min(timeout, budget.remaining()), workers)
                budget.remaining()
                need(time.monotonic() < until, "ORIGINAL_HELPER_COMMAND_DEADLINE")
                return result
            finally:
                command_module.subprocess = original
                if self.held:
                    self.held = False
                    signals.end()

    return Owned, Commands


def capture_class(command_module, cold, directory, signals, budget, images, unit, generator):
    """Retain the real read-only profile queries and two fixed systemctl calls.

    This is not a replacement for reference_profile_identity. That unchanged
    function still hashes the executable and validates its actual returned
    profile/artifact/driver identity. Only subprocess.run's ownership is replaced.
    """
    class Capture(command_module.Commands):
        def save(self):
            temporary = directory / (".capture-" + uuid.uuid4().hex)
            cold.write_new(temporary, encoded({"schema": "cec-ironwood-sync-capture-processes-v1",
                                              "processes": self.rows}))
            os.replace(temporary, directory / "capture-processes.json")
            cold.sync_directory(directory)

        def run(self, argv, **options):
            need(len(self.children) < 64 and type(argv) is list, "CAPTURE_COMMAND_CENSUS")
            profile = argv == [str(generator), "__profile_identity"]
            wanted = ["Id", "InvocationID", "MainPID", "ControlGroup", "RuntimeMaxUSec", "TimeoutStopUSec",
                      "KillMode", "SendSIGKILL", "MemoryMax", "TasksMax", "ActiveState", "CPUAffinity"]
            system = argv in (["systemctl", "--user", "show", unit, "--property=" + ",".join(wanted)],
                              ["systemctl", "--user", "show", unit, "-p", "MemorySwapMax"])
            need(profile or system, "FIXED_READ_ONLY_CAPTURE_COMMAND")
            common = {"capture_output": True, "timeout": 30 if profile else 5, "check": False}
            if profile:
                need(set(options) == {*common, "executable", "pass_fds", "cwd", "stdin", "env"}
                     and all(options[k] == v for k, v in common.items())
                     and options["cwd"] == ROOT and options["stdin"] == subprocess.DEVNULL
                     and options["env"].get("RAYON_NUM_THREADS") == "1"
                     and options["env"].get("GOMAXPROCS") == "1", "PROFILE_CAPTURE_OPTIONS")
                descriptors = options["pass_fds"]
                need(type(descriptors) is tuple and len(descriptors) == 1
                     and type(descriptors[0]) is int
                     and options["executable"] == f"/proc/self/fd/{descriptors[0]}", "PROFILE_HELD_EXECUTABLE")
                held, before, _ = images.items[str(generator)]
                need(identity(os.fstat(descriptors[0])) == identity(before) == identity(os.fstat(held))
                     == identity(generator.stat(follow_symlinks=False)), "PROFILE_DESCRIPTOR_IDENTITY")
                launch = {"executable": options["executable"], "pass_fds": descriptors,
                          "env": options["env"]}
                executable = str(generator)
                limit, owned_fd = 4096, None
            else:
                need(options == {**common, "text": True}, "SYSTEMCTL_CAPTURE_OPTIONS")
                executable = "/usr/bin/systemctl"
                _, image_hash, pair = consume(Path(executable), MAX_IMAGE, budget, contents=False, keep=True)
                owned_fd, before = pair
                launch = {"executable": f"/proc/self/fd/{owned_fd}", "pass_fds": (owned_fd,)}
                limit = 16384
            started = time.monotonic()
            until = started + min(common["timeout"], budget.remaining())
            label = f"capture-{len(self.rows) + 1:02}"
            stdout, stderr = directory / (label + ".stdout"), directory / (label + ".stderr")
            row = {"argv": list(argv), "executable": executable, "pid": None, "start_ticks": None,
                   "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
                   "timeout_seconds": common["timeout"], "terminal": None,
                   "stdout": str(stdout), "stderr": str(stderr)}
            if system:
                row["public_executable_sha256"] = image_hash
            child, deferred = None, False
            try:
                with stdout.open("xb") as out, stderr.open("xb") as err:
                    budget.remaining()
                    need(time.monotonic() < until, "CAPTURE_ORIGINAL_DEADLINE")
                    signals.begin()
                    deferred = True
                    child = subprocess.Popen(argv, **launch, cwd=ROOT, stdin=subprocess.DEVNULL,
                                             stdout=out, stderr=err, start_new_session=True)
                    self.children.append((child, row))
                    row["pid"] = child.pid
                    self.rows.append(row)
                    fields = Path(f"/proc/{child.pid}/stat").read_text().rsplit(")", 1)[1].split()
                    row["start_ticks"] = fields[19]
                    need(fields[2] == fields[3] == str(child.pid), "CAPTURE_OWNED_SESSION")
                    self.save()
                    deferred = False
                    signals.end()
                while not self.finished(child):
                    budget.remaining()
                    need(time.monotonic() < until, "CAPTURE_ORIGINAL_DEADLINE")
                    need(stdout.stat().st_size <= limit and stderr.stat().st_size <= limit,
                         "CAPTURE_OUTPUT_BOUND")
                    time.sleep(0.01)
                budget.remaining()
                need(time.monotonic() < until, "CAPTURE_ORIGINAL_DEADLINE")
                need(not any(x["pid"] != child.pid for x in command_module.group_members(child.pid)),
                     "CAPTURE_LEFT_DESCENDANTS")
                self.stop(child, row)
                out = consume(stdout, limit, budget, private=True)[0]
                err = consume(stderr, limit, budget, private=True)[0]
                budget.remaining()
                need(time.monotonic() < until, "CAPTURE_ORIGINAL_DEADLINE")
                row.update(duration_seconds=time.monotonic() - started, stdout_bytes=len(out), stderr_bytes=len(err))
                self.save()
                return subprocess.CompletedProcess(argv, child.returncode,
                    out.decode("utf-8", "strict") if system else out,
                    err.decode("utf-8", "strict") if system else err)
            except BaseException:
                if child is not None:
                    if row["start_ticks"] is None:
                        os.killpg(child.pid, signal.SIGKILL)
                        child.wait(timeout=5)
                        row.update(exit_code=child.returncode, terminal="UNRECORDED_OWNED_HELPER_REAPED")
                    else:
                        self.stop(child, row)
                raise
            finally:
                if owned_fd is not None:
                    os.close(owned_fd)
                if deferred:
                    signals.end()
    return Capture(cold, directory)


class RunFacade:
    def __init__(self, original, capture):
        self.original, self.run = original, capture.run

    def __getattr__(self, name):
        return getattr(self.original, name)


def public_json(path, expected, budget):
    need(path.is_absolute() and path.is_relative_to(SUPPORT), "PUBLIC_METADATA_SCOPE")
    return parse(consume(path, MAX_JSON, budget, expected=expected)[0])


def validate_input(value):
    fields = {"schema", "case", "mode", "run", "run_id", "manifest_sha256", "sentinel_sha256",
              "config_hash_hex", "controller", "unit", "seed_input", "source_sha256", "profile_identity",
              "build_records", "initialization", "cpus"}
    need(type(value) is dict and set(value) == fields and value["schema"] == "cec-ironwood-native-sync-input-v1",
         "STRICT_REVIEWED_INPUT_SCHEMA")
    need(value["case"] in CASES and value["mode"] in ("cec", "bft-control")
         and hex_id(value["run_id"], 32)
         and all(hex_id(value[k]) for k in ("manifest_sha256", "sentinel_sha256", "config_hash_hex")),
         "REVIEWED_CASE_CONTEXT")
    need(type(value["source_sha256"]) is dict and set(value["source_sha256"]) == {*SOURCE_PINS, SELF}
         and all(value["source_sha256"][k] == v for k, v in SOURCE_PINS.items())
         and hex_id(value["source_sha256"][SELF]) and value["profile_identity"] == PROFILE,
         "EXACT_QUALIFIED_SOURCE_AND_PROFILE")
    expected = {name: {"path": str(SUPPORT / "evidence/ironwood-migration/qualification-01" / filename),
                       "sha256": sha} for name, (filename, sha) in BUILD_PINS.items()}
    need(value["build_records"] == expected, "FIXED_ACTUAL_BUILD_RECORDS")
    need(type(value["initialization"]) is dict and set(value["initialization"]) == {"path", "sha256"}
         and hex_id(value["initialization"]["sha256"]), "REVIEWED_INITIALIZATION_RECORD")
    need(type(value["unit"]) is str
         and re.fullmatch(r"cec-native-sync-[a-z0-9][a-z0-9-]{0,63}\.service", value["unit"]),
         "DEDICATED_UNIT_NAME")
    need(type(value["cpus"]) is list and len(value["cpus"]) == 12
         and all(type(x) is int and 0 <= x < 4096 for x in value["cpus"])
         and value["cpus"] == sorted(set(value["cpus"])), "EXACT_TWELVE_CPU_ALLOCATION")
    for name in ("run", "controller", "seed_input"):
        need(type(value[name]) is str, "PRIVATE_PATH_STRING")
        path = Path(value[name])
        need(path.is_absolute() and path.is_relative_to(LOCAL) and ".." not in path.parts,
             "EXACT_PRIVATE_PATH")
    run, directory = Path(value["run"]), Path(value["controller"])
    need(run.parent == LOCAL / "runs" and not directory.is_relative_to(run)
         and not run.is_relative_to(directory), "DISJOINT_FRESH_CONTROLLER")
    return value


def reviewed_builds(value, budget):
    records = {name: public_json(Path(ref["path"]), ref["sha256"], budget)
               for name, ref in value["build_records"].items()}
    runtime, rust, go = (records[k] for k in ("runtime", "wallet_helper", "native_auditor"))
    need(runtime["schema"] == "cec-ironwood-smoke-build-freeze-v1"
         and runtime["source_commit"] == "b438dc44cf7774141451b499d3b65281484616aa"
         and runtime["driver_sha256"] == SOURCE_PINS["scripts/cec-lab"], "QUALIFIED_RUNTIME_FREEZE")
    for name, role in (("cec-node", "node"), ("cec-wallet", "wallet"), ("cec-lab", "generator")):
        need(runtime["binary_files"][name]["sha256"] == BINARIES[role], "QUALIFIED_RUNTIME_IMAGE")
    candidate = public_json(SUPPORT / "evidence/p6-native-storage/candidate-01/candidate-lock.json", CANDIDATE, budget)
    need(all(candidate["source_sha256"][name] == sha for name, sha in PRODUCTION.items()),
         "CANDIDATE_CURRENT_TWELVE_NATIVE_SOURCES")
    consume(ROOT / "artifacts/abci-engine-lock.json", MAX_JSON, budget,
            expected="e2baac2cf25f770403d8f7808b877fd1809cd3f9efa146680126a0320b88a097", contents=False)
    need(rust["schema"] == "cec-ironwood-native-sync-rust-helper-build-v1"
         and rust["status"] == "BUILD_AND_FOUR_PARSER_TESTS_PASS_NATIVE_NOT_RUN"
         and rust["candidate_lock_sha256"] == CANDIDATE
         and rust["source"]["sha256"] == SOURCE_PINS["crates/cec-lab/examples/ironwood_anchor_sync_fixture.rs"]
         and rust["binary"]["sha256"] == WALLET_HELPER
         and set(rust["commands"]) == {"format", "check", "clippy", "tests", "build"},
         "EXACT_NATIVE_WALLET_HELPER_BUILD")
    # Hard-pinned actual records establish the specific successful build, not a
    # caller-invented PASS label or an arbitrary executable of a similar name.
    for item in rust["commands"].values():
        record = public_json(Path(item["record"]["path"]), item["record"]["sha256"], budget)
        consume(Path(item["log"]["path"]), 16 * 1024**2, budget, expected=item["log"]["sha256"], contents=False)
        need(item["exit_code"] == record["exit_code"] == 0 and record["timed_out"] is False
             and record["log_sha256"] == item["log"]["sha256"]
             and item["launcher_and_cgroup_absent"] is True,
             "SUCCESSFUL_RUST_BUILD_COMMAND")
    need(go["schema"] == "cec-ironwood-native-sync-auditor-build-v1"
         and go["candidate_lock_sha256"] == CANDIDATE and go["launcher_binary_sha256"] == GUARD
         and go["production_sources_sha256"] == PRODUCTION
         and go["audit_source_sha256"] == SOURCE_PINS["tools/engine-guard/ironwood_sync_lifecycle_audit_test.go"]
         and go["binary"]["sha256"] == AUDITOR and set(go["commands"]) == {"compile", "vet", "frame-test"},
         "EXACT_NATIVE_AUDITOR_BUILD")
    need(all(go[name] == candidate[name] for name in
             ("upstream_commit", "go_mod_sha256", "go_sum_sha256", "go_toolchain"))
         and go["original_engine_lock_sha256"] == "e2baac2cf25f770403d8f7808b877fd1809cd3f9efa146680126a0320b88a097",
         "AUDITOR_EXACT_UPSTREAM_TOOLCHAIN_AND_LOCKS")
    for item in go["commands"].values():
        record = public_json(Path(item["record"]), item["sha256"], budget)
        need(record["exit_code"] == 0 and record["status"] == "TERMINAL" and record["ram_only"] is True,
             "SUCCESSFUL_GO_BUILD_COMMAND")
        for stream in ("stdout", "stderr"):
            ref = record[stream]
            consume(Path(ref["path"]), 16 * 1024**2, budget, expected=ref["sha256"], contents=False)
    for name, sha in PRODUCTION.items():
        consume(ROOT / "tools/engine-guard" / name, MAX_JSON, budget, expected=sha, contents=False)
    for name, sha in PROFILE["artifact_sha256"].items():
        path = ROOT / name if name == "Cargo.lock" else ROOT / "artifacts" / name
        consume(path, MAX_JSON, budget, expected=sha, contents=False)
    return records


def validate_initialization(value, record):
    need(record.get("schema") == "cec-ironwood-native-sync-initializer-closeout-v1"
         and record.get("status") == "INITIALIZED_CLOSED_NATIVE_CASE_NOT_RUN"
         and record.get("runtime_started") is False and record.get("empty_process_history") is True
         and record.get("launcher_absent") is True and record.get("cgroup_absent") is True
         and record.get("zero_swap_before_after") is True, "TERMINAL_FRESH_INITIALIZATION")
    for name in ("run", "run_id", "manifest_sha256", "sentinel_sha256", "config_hash_hex"):
        need(record.get(name) == value[name], "INITIALIZATION_CONTEXT")
    need(record.get("profile_id_hex") == PROFILE["profile_id_hex"]
         and record.get("unit_properties") == {"MainPID": "0", "ControlGroup": "", "LoadState": "not-found",
                                               "ActiveState": "inactive", "SubState": "dead"},
         "INITIALIZER_ABSENCE_AND_PROFILE")


def validate_run(value, run):
    manifest = run.manifest
    need(run.manifest_hash == value["manifest_sha256"] and manifest["run_id"] == value["run_id"]
         and manifest["sentinel_sha256"] == value["sentinel_sha256"]
         and manifest["config_hash_hex"] == value["config_hash_hex"] and manifest["mode"] == value["mode"]
         and manifest["profile_id_hex"] == PROFILE["profile_id_hex"]
         and manifest["guarded_engine"]["candidate_lock_sha256"] == CANDIDATE,
         "EXACT_FRESH_RUN_CONTEXT")
    need([v["operator_id"] for v in manifest["validators"]] == ["v000", "v001", "v002", "v003"]
         and len(manifest.get("native_peer_proxies", [])) == 12, "EXACT_N4_FROZEN_PROXY_ROSTER")
    for name, expected in {**BINARIES, "driver": SOURCE_PINS["scripts/cec-lab"]}.items():
        need(manifest["binaries"][name]["sha256"] == expected, "FROZEN_QUALIFIED_RUNTIME_REQUIRED")
    need(all(type(manifest["resources"][k]) is int and manifest["resources"][k] == 1 for k in
             ("proof_workers", "node_proof_threads", "engine_workers", "verification_workers", "collector_workers"))
         and manifest["resources"]["checkpoint_interval_ms"] == 5000, "ORIGINAL_WORKER_AND_CHECKPOINT_PLAN")
    need(not run.processes() and not any((run.path / name).exists() for name in
         ("LOCAL-APP-TEST.json", "NATIVE-SYNC-TEST.json")), "NEVER_STARTED_NATIVE_RUN")
    need(all(run.native_preflight(operator)["height"] == 0 for operator in manifest["validators"]),
         "PRISTINE_NATIVE_HISTORY")


def seed_input(path, budget):
    value = parse(consume(path, 65536, budget, private=True)[0])
    names = ("sender", "recipient", "respend_recipient", "historical_sender")
    amounts = ("amount", "respend_amount", "historical_amount")
    need(type(value) is dict and set(value) == {*names, *amounts}
         and all(type(value[k]) is str and re.fullmatch("[a-z][a-z0-9_]{0,31}", value[k]) for k in names)
         and len({value[k] for k in names}) == 4
         and all(type(value[k]) is int and 0 < value[k] < 2**63 for k in amounts), "EXACT_PRIVATE_PAYMENT_INPUT")
    return value


def experiment_classes(base, negative, budget):
    class WorkClock:
        def stage(self, *args):
            try:
                return super().stage(*args)
            finally:
                # The original stage may disarm its phase timer. Preserve the
                # single original work clock across later preflight/readback.
                left = budget.work_until - budget.clock()
                if left > 0:
                    signal.setitimer(signal.ITIMER_REAL, left)

    class Positive(WorkClock, base.Experiment):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self.read_observation_attempts = []

        observation_api = negative.Experiment.observation_api

        def api(self, operator, payload, expected_error=None):
            if payload.get("operation") in negative.READ_OBSERVATIONS:
                return self.observation_api(operator, payload, expected_error)
            return super().api(operator, payload, expected_error)

    class Negative(WorkClock, negative.Experiment):
        pass

    return Positive, Negative


def execute_case(experiment, case, result):
    for key, name, seconds, action in (
        ("initial", "initial_private_audit_and_payments", 80, experiment.prepare_initial),
        ("start", "genuine_native_start", 90, experiment.start),
        ("partition", "frozen_six_edge_native_partition", 35, experiment.partition),
        ("first_payment", "healthy_quorum_payment_checkpoint", 60, experiment.first_payment),
        ("second_payment_prepared", "verified_received_output_prepare", 60, experiment.prepare_respend),
    ):
        result[key] = experiment.stage(name, seconds, action)
    if case == "positive":
        result["native_sync"] = experiment.stage("production_unknown_anchor_native_lifecycle", 70, experiment.synchronize)
        result["respend"] = experiment.stage("actual_received_output_repend_and_historical_root", 45, experiment.respend)
        result["full_signed_replay"] = experiment.stage("independent_n4_full_signed_replay", 75, experiment.final_replay)
    else:
        result["settled_cec_baseline"] = experiment.stage("settled_target_no_commit_baseline", 10, experiment.settled_baseline)
        if case == "sources-unavailable":
            result["source_stop"] = experiment.stage("owned_higher_native_sources_stopped", 25, experiment.stop_hint_sources)
        result["negative"] = experiment.stage("bounded_negative_recovery_observation", 70, experiment.negative)
        if case == "blocks-withheld":
            result["cleanup_recovery"] = experiment.stage("separate_post_negative_cleanup_recovery", 60,
                                                         lambda: experiment.catchup(cleanup=True))
        result["signed_replay"] = experiment.stage("independent_negative_signed_replay", 75, experiment.negative_replay)
    result["normal_stop"] = experiment.stage("SIGINT_SIGTERM_owned_normal_shutdown", 30, lambda: experiment.stop(True))
    if case == "positive":
        result["stopped_history"] = experiment.stage("strict_retained_native_cec_history_audit", 50, experiment.final_audit)
    else:
        result["stopped_native_history"] = experiment.stage("strict_retained_native_history_audit", 35, experiment.negative_audit)


def bounded_error(error):
    # Every detailed child/API/log response remains private. Do not publish a
    # native exception or arbitrary path through the public status channel.
    message = str(error)
    return message if re.fullmatch(r"[A-Z][A-Z0-9_]{0,127}", message) else type(error).__name__


def self_only(service):
    group = service["properties"]["ControlGroup"]
    need(Path("/proc/self/cgroup").read_text().strip() == "0::" + group, "FINAL_CGROUP_CONTEXT")
    with (Path("/sys/fs/cgroup") / group.lstrip("/") / "cgroup.procs").open("rb") as stream:
        raw = stream.read(4097)
    need(len(raw) <= 4096 and raw.split() == [str(os.getpid()).encode()], "FINAL_CGROUP_MUST_CONTAIN_ONLY_CONTROLLER")


def main():
    budget, signals = Budget(), Signals()
    os.umask(0o077)
    sys.dont_write_bytecode = True
    os.environ["CEC_LAB_REPOSITORY"] = str(ROOT)
    for number in CRITICAL:
        signal.signal(number, signals)
    budget.arm_work()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--input-sha256", required=True)
    args = parser.parse_args()
    images = Images(budget)
    directory = run = experiment = capture = service = ram_guard = negative = cold = None
    value = None
    result = {"schema": "cec-ironwood-native-sync-result-v1", "status": "FAIL", "stages": [],
              "cleanup_errors": [], "native_execution": "NOT_RUN",
              "scope": "one exact fresh case; no general A4/A5 or valid-proof-at-never-committed-root claim"}
    with ExitStack() as stack:
        try:
            need(hex_id(args.input_sha256), "REVIEWED_INPUT_HASH")
            value = validate_input(parse(consume(args.input, MAX_JSON, budget, expected=args.input_sha256)[0]))
            for relative, expected in value["source_sha256"].items():
                consume(ROOT / relative, MAX_JSON, budget, expected=expected, contents=False)
            need(sorted(os.sched_getaffinity(0)) == value["cpus"], "EXACT_REVIEWED_CPU_AFFINITY")
            builds = reviewed_builds(value, budget)
            ref = value["initialization"]
            initialized = public_json(Path(ref["path"]), ref["sha256"], budget)
            validate_initialization(value, initialized)
            path, proposed = Path(value["run"]), Path(value["controller"])
            for private in (path, proposed.parent):
                os.close(open_directory(private, True))
            need(not proposed.exists() and not proposed.is_symlink(), "CONTROLLER_MUST_BE_NEW")
            cold = module_from("ironwood_sync_cold", ROOT / PREFIX / "cold_backup.py", SOURCE_PINS[PREFIX + "cold_backup.py"], budget)
            ownership = module_from("ironwood_sync_daemons", ROOT / PREFIX / "native_history_faults.py", SOURCE_PINS[PREFIX + "native_history_faults.py"], budget)
            commands = module_from("ironwood_sync_helpers", ROOT / PREFIX / "mode_replay.py", SOURCE_PINS[PREFIX + "mode_replay.py"], budget)
            proxy = module_from("ironwood_sync_proxy", ROOT / PREFIX / "native_sync_proxy.py", SOURCE_PINS[PREFIX + "native_sync_proxy.py"], budget)
            negative = module_from("ironwood_sync_negative", ROOT / PREFIX / "native_sync_negative.py", SOURCE_PINS[PREFIX + "native_sync_negative.py"], budget)
            base = negative.base
            # Enumerated context rebindings only. No original test methods,
            # validator rules, deadlines, signing guard or profile gate change.
            base.DRIVER = SOURCE_PINS["scripts/cec-lab"]
            base.COMMANDS = SOURCE_PINS[PREFIX + "mode_replay.py"]
            base.CANDIDATE, base.WALLET_HELPER, base.NATIVE_AUDITOR = CANDIDATE, WALLET_HELPER, AUDITOR
            base.BINARIES = {k: BINARIES[k] for k in ("node", "wallet", "generator")}
            lab = module_from("ironwood_sync_frozen_driver", path / "bin/cec-lab-driver.py", base.DRIVER, budget)
            run = lab.Run(path)
            run.lab = lab
            validate_run(value, run)
            consume(path / "RUN-SENTINEL.json", MAX_JSON, budget, private=True, expected=value["sentinel_sha256"], contents=False)
            for relative, expected in initialized["public_files_sha256"].items():
                need(type(relative) is str and not Path(relative).is_absolute() and ".." not in Path(relative).parts,
                     "INITIALIZATION_PUBLIC_FILE_SCOPE")
                consume(path / relative, MAX_JSON, budget, private=True, expected=expected, contents=False)
            for role, sha in BINARIES.items():
                images.add(Path(run.binary(role)), sha)
            helper, auditor = (Path(builds[k]["binary"]["path"]) for k in ("wallet_helper", "native_auditor"))
            images.add(helper, WALLET_HELPER)
            images.add(auditor, AUDITOR)
            seed = seed_input(Path(value["seed_input"]), budget)
            proposed.mkdir(mode=0o700)
            directory = proposed
            cold.write_new(directory / "operation.lock", b"")
            stack.enter_context(cold.file_lock(directory / "operation.lock"))
            result.update(case=value["case"], mode=value["mode"], run_id=value["run_id"],
                          manifest_sha256=value["manifest_sha256"], input_sha256=args.input_sha256,
                          source_sha256=value["source_sha256"], profile_identity=PROFILE,
                          build_records=value["build_records"], initialization=value["initialization"],
                          candidate_lock_sha256=CANDIDATE, wallet_helper_sha256=WALLET_HELPER, native_auditor_sha256=AUDITOR)
            capture = capture_class(commands, cold, directory, signals, budget, images, value["unit"], Path(run.binary("generator")))
            lab.subprocess = RunFacade(lab.subprocess, capture)
            base.subprocess = RunFacade(base.subprocess, capture)
            service, ram_guard = negative.ram_only_service(value["unit"])
            result["service_enforcement"] = service
            result["bounds"] = {"work_seconds": 535, "whole_seconds": 600, "service_runtime_seconds": 540,
                "service_stop_seconds": 60, "cleanup_allowance_seconds": 65, "heavy_workers": 12,
                "memory_bytes": 32 * 1024**3, "required_host_headroom_bytes": 16 * 1024**3,
                "swap_bytes": 0, "pids_max": 256, "proxy_selector_threads": 1,
                "helper_rayon_threads": 1, "nested_observer_go_threads": 2, "replay_heights": 128,
                "replay_total_bytes": 64 * 1024**2, "http_calls": 1200, "http_response_bytes": 128 * 1024**2,
                "read_only_observation_seconds": 2, "control_call_seconds": 2,
                "control_reply_observation_limit": 512, "coordinator_cycle_seconds": 60,
                "native_lifecycle_seconds": 15, "negative_phase_seconds": 70, "negative_observation_seconds": 65,
                "separate_cleanup_recovery_seconds": 60, "initial_submission_retries": 0,
                "adapter_total_read_bytes": MAX_READ, "adapter_read_budget_excludes_original_validators": True,
                "sampled_height_stop_is_not_literal_native_commit_cap": True}
            run.require_active_profile()  # Actual bounded compiled identity; never a test bypass.
            budget.remaining()
            marker = {"schema": "cec-native-sync-test-v0", "run_id": value["run_id"], "manifest_sha256": run.manifest_hash}
            with run.lock():
                validate_run(value, run)
                cold.write_new(path / "NATIVE-SYNC-TEST.json", encoded(marker))
            cold.write_new(directory / "CONTROLLER-SENTINEL.json", encoded({**marker,
                "canonical_path": str(directory), "source_sha256": value["source_sha256"][SELF],
                "input_sha256": args.input_sha256, "controller_id": uuid.uuid4().hex}))
            owned, helpers = owned_classes(ownership, commands, signals, budget, images)
            owner_interface, helper_interface = types.SimpleNamespace(OwnedProcesses=owned), types.SimpleNamespace(Commands=helpers)
            positive_class, negative_class = experiment_classes(base, negative, budget)
            constructor = positive_class if value["case"] == "positive" else negative_class
            extra = {} if value["case"] == "positive" else {"scenario": value["case"]}
            experiment = constructor(run, directory, helper, auditor, cold, owner_interface, helper_interface,
                                     proxy, budget, seed, **extra)
            result["native_execution"] = "STARTED_FINITE_CASE"
            execute_case(experiment, value["case"], result)
            budget.phase_until = budget.work_until
            lab.Run(path)
            cold.stopped(run)
            images.final()
            for relative, expected in value["source_sha256"].items():
                consume(ROOT / relative, MAX_JSON, budget, expected=expected, contents=False)
            budget.remaining()
            result["status"] = "PASS"
        except BaseException as error:
            result.update(status="FAIL", error=bounded_error(error))
        finally:
            signals.cleaning = True
            budget.begin_cleanup()
            errors = result["cleanup_errors"]
            actions = []
            if experiment is not None:
                actions.extend((lambda: experiment.stop(False), experiment.commands.cleanup))
            if capture is not None:
                actions.append(capture.cleanup)
            for action in actions:
                try:
                    budget.cleanup_remaining()
                    action()
                    budget.cleanup_remaining()
                except BaseException as error:
                    errors.append(bounded_error(error))
            if experiment is not None:
                if experiment.proxies is not None:
                    try:
                        result["proxy_counters"] = experiment.proxies.snapshot()
                        experiment.proxies.close()
                    except BaseException as error:
                        errors.append(bounded_error(error))
                for fd in experiment.fds:
                    try:
                        os.close(fd)
                    except OSError:
                        errors.append("OWNED_DESCRIPTOR_CLOSE_FAILED")
                result.update(stages=experiment.stages, cleanup_observations=experiment.cleanup_observations,
                    http_calls=experiment.calls, http_response_bytes=experiment.call_bytes,
                    signed_history_bytes=experiment.history_bytes,
                    read_only_observation_count=len(experiment.read_observation_attempts),
                    read_only_busy_count=sum(row["busy"] for row in experiment.read_observation_attempts),
                    all_recorded_direct_children_reaped=all(p.returncode is not None for p, _ in experiment.owned.children),
                    all_helper_groups_stopped=all(p.returncode is not None for p, _ in experiment.commands.children))
                if value["case"] != "positive":
                    result.update(negative_terminal_observed=experiment.terminal_observed,
                                  negative_complete=experiment.negative_complete,
                                  full_stopped_cec_semantic_audit="NOT_RUN")
            try:
                images.close()
                if run is not None:
                    cold.stopped(run)
                if service is not None:
                    self_only(service)
                budget.cleanup_remaining()
            except BaseException as error:
                errors.append(bounded_error(error))
            if service is not None and ram_guard is not None:
                negative.record_swap_after_cleanup(result, service, ram_guard, errors)
            result["capture_children"] = capture.rows if capture is not None else []
            result["all_capture_groups_stopped"] = capture is None or all(p.returncode is not None for p, _ in capture.children)
            result["termination_signals"] = signals.received
            result["coalesced_termination_signals"] = signals.coalesced
            if errors or signals.received or not result["all_capture_groups_stopped"]:
                result["status"] = "FAIL"
            result["duration_seconds"] = time.monotonic() - budget.started
            result["terminal_external_unit_cgroup_absence"] = "REQUIRED_CALLER_CLOSEOUT_NOT_INFERRED"
            if directory is not None:
                if experiment is not None:
                    for name, rows in (("health-observations.json", experiment.observations),
                                       ("control-observations.json", experiment.control_observations),
                                       ("read-only-observation-attempts.json", experiment.read_observation_attempts)):
                        experiment.save(name, rows)
                    if value["case"] != "positive":
                        experiment.save("negative-observations-final.json", experiment.negative_observations)
                cold.write_new(directory / "result.json", encoded(result))
    print(json.dumps({"status": result["status"], "run_id": value["run_id"] if value else None,
                      "result": str(directory / "result.json") if directory else None,
                      "error": result.get("error")}))
    return 0 if result["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
