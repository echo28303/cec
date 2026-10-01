#!/usr/bin/env python3
"""Explicit retirement of one stopped CEC run; never a launcher or repair tool.

Only the selected tree is removed. Metadata/log/evidence retention is private;
stdout and summary.public.json contain a fixed public projection. No old run is
restored on failure. No stored terminal flag substitutes for kernel absence.
"""
from __future__ import annotations

import argparse
import contextlib
import ctypes
import fcntl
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

MAX_FILES = 20_000
MAX_DEPTH = 32
MAX_BYTES = 8 * 1024**3
MAX_FILE = 1024**3
MAX_RETAIN = 256 * 1024**2
MAX_JSON = 4 * 1024**2
MAX_PROCESSES = 10_000
MAX_PROC_SCAN = 65_536
SECONDS = 180
CHUNK = 64 * 1024
DISPOSABLE = frozenset({"bin", "validators", "wallets", "keyrings", "public-history", "profile"})
FAILURE_STATES = frozenset({"FAIL", "FAILED", "ERROR", "BLOCKED", "RUNNING", "PENDING", "STALLED"})
HEX32 = re.compile(r"[0-9a-f]{32}")
HEX64 = re.compile(r"[0-9a-f]{64}")
BOOT = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")


class Refused(Exception):
    """Fixed codes only."""


def require(value, code):
    if not value:
        raise Refused(code)


def identifier(value, expression, code):
    require(type(value) is str and expression.fullmatch(value) is not None, code)
    return value


def pairs(items):
    result = {}
    for key, value in items:
        require(key not in result, "DUPLICATE_JSON_FIELD")
        result[key] = value
    return result


def encoded(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode()


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def decode(raw):
    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=pairs,
                           parse_constant=lambda _: (_ for _ in ()).throw(Refused("JSON_ENCODING")))
    except (UnicodeError, ValueError, RecursionError):
        raise Refused("JSON_ENCODING") from None
    require(type(value) is dict, "JSON_OBJECT_REQUIRED")
    return value


def relative(value):
    require(type(value) is str and 0 < len(value) <= 4096 and "\0" not in value, "RELATIVE_PATH")
    path = Path(value)
    require(not path.is_absolute() and str(path) == value
            and all(part not in ("", ".", "..") for part in path.parts), "RELATIVE_PATH")
    require(len(path.parts) <= MAX_DEPTH, "PATH_DEPTH")
    return path.parts


def absolute(value):
    require(type(value) is str and len(value) <= 4096 and value == str(Path(value)), "CANONICAL_PATH")
    path = Path(value)
    require(path.is_absolute() and all(p not in (".", "..") for p in path.parts), "CANONICAL_PATH")
    return path


def identity(info):
    return (info.st_dev, info.st_ino)


def file_identity(info):
    return (*identity(info), info.st_size, info.st_mtime_ns, info.st_ctime_ns, stat.S_IMODE(info.st_mode))


def private(info, directory=False, shared=False):
    require(info.st_uid == os.getuid() and info.st_mode & 0o077 == 0, "OWNER_ONLY_REQUIRED")
    require(stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode)
            and (stat.S_IMODE(info.st_mode) == 0o500 if shared else info.st_nlink == 1),
            "REGULAR_SINGLE_LINK_REQUIRED")


def store_root(repository, selected=None):
    selected = selected or os.environ.get("CEC_ARTIFACT_STORE")
    if selected is not None:
        return absolute(str(selected))
    result = subprocess.run(["git", "rev-parse", "--git-common-dir"], cwd=repository,
                            capture_output=True, text=True, timeout=10, check=False)
    require(result.returncode == 0, "ARTIFACT_STORE_ROOT_REQUIRED")
    common = Path(result.stdout.strip())
    common = common if common.is_absolute() else repository / common
    return common.resolve(strict=True).parent / ".local/artifact-store"


class SharedBinaries:
    """Only confirmed manifest binaries may share verified private store objects."""
    def __init__(self, repository, selected, manifest, stack):
        self.repository, self.selected, self.stack = repository, selected, stack
        self.root, self.fd = None, None
        self.digests = {}
        binaries = manifest.get("binaries")
        require(type(binaries) is dict and 1 <= len(binaries) <= 32, "MANIFEST_ARTIFACTS")
        for row in binaries.values():
            require(type(row) is dict, "BINARY_RECORD")
            name, wanted = row.get("file"), row.get("sha256")
            require(relative(name)[0] == "bin", "BINARY_PATH")
            identifier(wanted, HEX64, "BINARY_HASH")
            require(name not in self.digests or self.digests[name] == wanted, "BINARY_HASH")
            self.digests[name] = wanted

    def check(self, name, info):
        require(name in self.digests, "REGULAR_SINGLE_LINK_REQUIRED")
        private(info, shared=True)
        if self.fd is None:
            self.root = store_root(self.repository, self.selected)
            self.fd = open_absolute_directory(self.root)
            self.stack.callback(os.close, self.fd)
            private(os.fstat(self.fd), True)
        current_root = open_absolute_directory(self.root)
        try:
            require(identity(os.fstat(current_root)) == identity(os.fstat(self.fd)), "ARTIFACT_STORE_REPLACED")
        finally:
            os.close(current_root)
        with parent_at(self.fd, "objects/sha256/" + self.digests[name]) as (parent, leaf):
            named = os.stat(leaf, dir_fd=parent, follow_symlinks=False)
            private(named, shared=True)
            require(file_identity(named) == file_identity(info), "SHARED_BINARY_OBJECT_MISMATCH")
        return self.digests[name]


def mount_id(fd):
    with open(f"/proc/self/fdinfo/{fd}", "rb") as stream:
        raw = stream.read(4097)
    require(len(raw) <= 4096, "MOUNT_ID_BOUND")
    rows = [line.split(b":", 1)[1].strip() for line in raw.splitlines() if line.startswith(b"mnt_id:")]
    require(len(rows) == 1 and rows[0].isdigit(), "MOUNT_ID_UNAVAILABLE")
    return int(rows[0])


class Budget:
    def __init__(self):
        self.end = time.monotonic() + SECONDS

    def check(self):
        require(time.monotonic() < self.end, "CLEANUP_DEADLINE")


def open_absolute_directory(path):
    """Anchor every component; never resolve/follow a symlink."""
    fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for component in path.parts[1:]:
            next_fd = os.open(component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = next_fd
        return fd
    except BaseException:
        os.close(fd)
        raise


@contextlib.contextmanager
def parent_at(root, name, expected=None):
    parts = relative(name)
    fd = os.dup(root)
    try:
        for depth, part in enumerate(parts[:-1], 1):
            next_fd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = next_fd
            private(os.fstat(fd), True)
            require(mount_id(fd) == mount_id(root), "MOUNT_BOUNDARY")
            if expected is not None:
                row = expected.get("/".join(parts[:depth]), {})
                require(row.get("kind") == "directory"
                        and row.get("identity") == list(identity(os.fstat(fd))), "DELETE_ANCESTOR_CHANGED")
        yield fd, parts[-1]
    finally:
        os.close(fd)


def open_file(root, name, shared=None, shared_name=None):
    with parent_at(root, name) as (parent, leaf):
        before = os.stat(leaf, dir_fd=parent, follow_symlinks=False)
        shared_file = shared is not None and before.st_nlink > 1
        if shared_file:
            shared.check(shared_name or name, before)
        private(before, shared=shared_file)
        fd = os.open(leaf, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
        try:
            current = os.fstat(fd)
            private(current, shared=shared_file)
            require(mount_id(fd) == mount_id(parent), "MOUNT_BOUNDARY")
            require(file_identity(current) == file_identity(before), "FILE_REPLACED")
            return fd, current
        except BaseException:
            os.close(fd)
            raise


def read_file(root, name, maximum, budget):
    fd, before = open_file(root, name)
    try:
        require(0 <= before.st_size <= maximum, "FILE_SIZE_LIMIT")
        chunks, remaining = [], before.st_size
        while remaining:
            budget.check()
            raw = os.read(fd, min(CHUNK, remaining + 1))
            require(raw and len(raw) <= remaining, "FILE_CHANGED")
            chunks.append(raw)
            remaining -= len(raw)
        require(not os.read(fd, 1) and file_identity(os.fstat(fd)) == file_identity(before), "FILE_CHANGED")
        budget.check()
        return b"".join(chunks)
    finally:
        os.close(fd)


def read_json(root, name, budget):
    return decode(read_file(root, name, MAX_JSON, budget))


def hash_file(root, name, budget, expected=None, shared=None, shared_name=None):
    fd, before = open_file(root, name, shared, shared_name)
    try:
        require(before.st_size <= MAX_FILE, "FILE_SIZE_LIMIT")
        if expected is not None:
            require(file_identity(before) == tuple(expected["identity"]), "FILE_REPLACED")
        h, remaining = hashlib.sha256(), before.st_size
        while remaining:
            budget.check()
            raw = os.read(fd, min(CHUNK, remaining + 1))
            require(raw and len(raw) <= remaining, "FILE_CHANGED")
            h.update(raw)
            remaining -= len(raw)
        require(not os.read(fd, 1) and file_identity(os.fstat(fd)) == file_identity(before), "FILE_CHANGED")
        observed = h.hexdigest()
        if shared is not None and before.st_nlink > 1:
            require(observed == shared.check(shared_name or name, os.fstat(fd)), "SHARED_BINARY_HASH_MISMATCH")
        return {"kind": "file", "identity": list(file_identity(before)), "sha256": observed}
    finally:
        os.close(fd)


def children(fd, budget):
    result = []
    with os.scandir(fd) as entries:
        for entry in entries:
            budget.check()
            require(len(result) < MAX_FILES, "TREE_ENTRY_LIMIT")
            require(entry.name not in (".", "..") and "/" not in entry.name and len(entry.name) <= 255,
                    "TREE_NAME")
            result.append(entry.name)
    return sorted(result)


def inventory(root, budget, shared=None):
    result, total = {}, 0
    device = os.fstat(root).st_dev

    def walk(fd, prefix):
        nonlocal total
        for name in children(fd, budget):
            key = "/".join((*prefix, name))
            relative(key)
            info = os.stat(name, dir_fd=fd, follow_symlinks=False)
            require(info.st_dev == device, "MOUNT_BOUNDARY")
            require(len(result) < MAX_FILES, "TREE_ENTRY_LIMIT")
            if stat.S_ISDIR(info.st_mode):
                private(info, True)
                child = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
                try:
                    require(identity(os.fstat(child)) == identity(info), "DIRECTORY_REPLACED")
                    require(mount_id(child) == mount_id(root), "MOUNT_BOUNDARY")
                    result[key] = {"kind": "directory", "identity": list(identity(info)),
                                   "mode": stat.S_IMODE(info.st_mode)}
                    walk(child, (*prefix, name))
                finally:
                    os.close(child)
            else:
                shared_file = shared is not None and info.st_nlink > 1
                if shared_file:
                    shared.check(key, info)
                private(info, shared=shared_file)
                require(total + info.st_size <= MAX_BYTES, "TREE_BYTE_LIMIT")
                options = {"shared": shared, "shared_name": key} if shared_file else {}
                verified = hash_file(fd, name, budget, expected={"identity": list(file_identity(info))}, **options)
                total += verified["identity"][2]
                require(total <= MAX_BYTES, "TREE_BYTE_LIMIT")
                result[key] = verified
    walk(root, ())
    return result


def unchanged(root, expected, budget, shared=None):
    require(inventory(root, budget, shared) == expected, "RUN_CHANGED")


def write_new(root, name, raw):
    with parent_at(root, name) as (parent, leaf):
        fd = os.open(leaf, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=parent)
        try:
            offset = 0
            while offset < len(raw):
                count = os.write(fd, raw[offset:])
                require(count > 0, "EVIDENCE_WRITE_FAILED")
                offset += count
            os.fsync(fd)
        finally:
            os.close(fd)
        os.fsync(parent)


def mkdir_at(root, name):
    os.mkdir(name, 0o700, dir_fd=root)
    os.fsync(root)
    fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=root)
    private(os.fstat(fd), True)
    return fd


def existing_or_new_directory(root, name):
    try:
        return mkdir_at(root, name)
    except FileExistsError:
        fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=root)
        private(os.fstat(fd), True)
        return fd


def lock_file(root, name, stack):
    fd, before = open_file(root, name)
    stack.callback(os.close, fd)
    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    require(file_identity(os.fstat(fd)) == file_identity(before), "LOCK_FILE_CHANGED")
    return fd, name, before


def check_locks(root, locks):
    for held, name, before in locks:
        fd, current = open_file(root, name)
        os.close(fd)
        require(identity(current) == identity(before) == identity(os.fstat(held)), "LOCK_FILE_REPLACED")


def proc_read(path, maximum):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        raw = os.read(fd, maximum + 1)
        require(len(raw) <= maximum, "PROCESS_METADATA_BOUND")
        return raw.decode("ascii")
    except UnicodeError:
        raise Refused("PROCESS_METADATA_ENCODING") from None
    finally:
        os.close(fd)


def check_stopped(records, budget, proc=Path("/proc")):
    boot = proc_read(proc / "sys/kernel/random/boot_id", 64).strip()
    identifier(boot, BOOT, "BOOT_ID")
    groups = set()
    for row in records:
        budget.check()
        pid, ticks = row.get("pid"), row.get("start_ticks")
        require(type(pid) is int and 1 < pid < 2**31 and type(ticks) is str
                and re.fullmatch(r"[1-9][0-9]{0,19}", ticks) and int(ticks) < 2**64,
                "PROCESS_IDENTITY_REQUIRED")
        identifier(row.get("boot_id"), BOOT, "PROCESS_BOOT_ID")
        if row["boot_id"] != boot:
            continue
        groups.add(pid)  # Managed lab launches start a new session with this ID.
        try:
            fields = proc_read(proc / str(pid) / "stat", 8192).rsplit(")", 1)[1].split()
        except FileNotFoundError:
            continue
        require(len(fields) >= 20, "PROCESS_METADATA_ENCODING")
        require(fields[19] == ticks, "RECORDED_PID_REUSED")
        raise Refused("RECORDED_PROCESS_SURVIVES")  # Includes zombies and false terminal labels.
    if groups:
        count = 0
        with os.scandir(proc) as entries:
            for entry in entries:
                budget.check()
                if not entry.name.isdecimal():
                    continue
                count += 1
                require(count <= MAX_PROC_SCAN, "PROCESS_SCAN_BOUND")
                try:
                    fields = proc_read(proc / entry.name / "stat", 8192).rsplit(")", 1)[1].split()
                except FileNotFoundError:
                    continue
                require(len(fields) >= 20, "PROCESS_METADATA_ENCODING")
                require(fields[2].isdecimal() and fields[3].isdecimal(), "PROCESS_METADATA_ENCODING")
                require(int(fields[2]) not in groups and int(fields[3]) not in groups,
                        "RECORDED_SESSION_SURVIVOR")


def initial_cec(raw):
    """Initialization-only journal framing/checksums, not a monetary verifier."""
    require(raw[:16] == b"CEC-CONTINUITY1\0" and len(raw) >= 80, "CEC_INITIAL_HISTORY")
    offset, kinds = 80, []
    while offset < len(raw):
        require(len(kinds) < 2 and offset + 4 <= len(raw), "CEC_INITIAL_HISTORY")
        length = int.from_bytes(raw[offset:offset + 4], "little")
        offset += 4
        require(9 <= length <= 64 * 1024**2 and offset + length + 32 <= len(raw), "CEC_INITIAL_HISTORY")
        body = raw[offset:offset + length]
        check = hashlib.sha256(b"CEC-GUARD-FRAME-1" + len(body).to_bytes(8, "little") + body).digest()
        require(check == raw[offset + length:offset + length + 32]
                and int.from_bytes(body[1:9], "little") == 1, "CEC_INITIAL_HISTORY")
        kinds.append(body[0])
        offset += length + 32
    require(kinds == [1, 2], "CEC_INITIAL_HISTORY")


def validated_run(root, path, confirm, expected, budget):
    sentinel_raw = read_file(root, "RUN-SENTINEL.json", 65536, budget)
    sentinel = decode(sentinel_raw)
    manifest_raw = read_file(root, "manifest.json", MAX_JSON, budget)
    manifest = decode(manifest_raw)
    require(sha(manifest_raw) == confirm["manifest_sha256"]
            and read_file(root, "manifest.sha256", 65, budget).strip().decode("ascii") == sha(manifest_raw),
            "MANIFEST_HASH")
    require(sentinel.get("schema") == "cec-lab-run-v0" and sentinel.get("run_id") == confirm["run_id"]
            and sentinel.get("canonical_path") == str(path), "SENTINEL_CONTEXT")
    require(manifest.get("schema") == "cec-lab-manifest-v0" and manifest.get("run_id") == confirm["run_id"]
            and manifest.get("canonical_path") == str(path)
            and manifest.get("config_hash_hex") == confirm["config_hash"]
            and manifest.get("sentinel_sha256") == sha(sentinel_raw)
            and manifest.get("driver_sha256") == confirm["driver_sha256"], "MANIFEST_CONTEXT")
    immutable, binaries = manifest.get("immutable_files_sha256"), manifest.get("binaries")
    require(type(immutable) is dict and 1 <= len(immutable) <= MAX_FILES
            and type(binaries) is dict and 1 <= len(binaries) <= 32, "MANIFEST_ARTIFACTS")
    for name, wanted in immutable.items():
        relative(name)
        identifier(wanted, HEX64, "IMMUTABLE_HASH")
        require(name in expected and expected[name]["kind"] == "file"
                and expected[name]["sha256"] == wanted, "IMMUTABLE_CHANGED")
    for item in binaries.values():
        require(type(item) is dict, "BINARY_RECORD")
        name = item.get("file")
        require(relative(name)[0] == "bin", "BINARY_PATH")
        identifier(item.get("sha256"), HEX64, "BINARY_HASH")
        require(name in expected and expected[name]["sha256"] == item["sha256"], "BINARY_CHANGED")
    driver = binaries.get("driver", {})
    require(driver.get("file") == "bin/cec-lab-driver.py"
            and driver.get("sha256") == confirm["driver_sha256"], "FROZEN_SOURCE_CONTEXT")
    guarded = manifest.get("guarded_engine")
    require(manifest.get("native_signing_guard_version") == 1 and type(guarded) is dict
            and guarded.get("schema") == "cec-lab-guarded-engine-v0"
            and "guarded-engine-provenance.json" in immutable
            and read_json(root, "guarded-engine-provenance.json", budget) == guarded,
            "GUARDED_RUN_REQUIRED")
    require(binaries.get("engine_guard", {}).get("sha256") == guarded.get("launcher_binary_sha256")
            and binaries.get("engine", {}).get("sha256") == guarded.get("original_engine_binary_sha256"),
            "GUARD_BINARY_CONTEXT")
    for field in ("candidate_lock", "original_engine_lock"):
        name = guarded.get(field + "_file")
        require(type(name) is str and name in immutable
                and immutable[name] == guarded.get(field + "_sha256"), "GUARD_PROVENANCE_CONTEXT")
    for name in ("generated-public.json", "network-descriptor.json", "engine-genesis.json"):
        require(name in immutable, "REQUIRED_IMMUTABLE_MISSING")
    generated = read_json(root, "generated-public.json", budget)
    require(generated.get("schema") == "cec-lab-generated-v0"
            and generated.get("config_hash_hex") == confirm["config_hash"]
            and generated.get("profile_id_hex") == manifest.get("profile_id_hex")
            and generated.get("mode") == manifest.get("mode") in ("cec", "bft-control"), "GENERATED_CONTEXT")
    identifier(manifest.get("profile_id_hex"), HEX64, "PROFILE_ID")
    identifier(manifest.get("engine_genesis_sha256"), HEX64, "GENESIS_HASH")
    require(expected["engine-genesis.json"]["sha256"] == manifest["engine_genesis_sha256"], "GENESIS_HASH")
    validators = manifest.get("validators")
    require(type(validators) is list and 1 <= len(validators) <= 64, "ROSTER_BOUND")
    names = []
    for item in validators:
        require(type(item) is dict, "ROSTER_SHAPE")
        name = identifier(item.get("operator_id"), re.compile(r"v[0-9]{3}"), "OPERATOR_ID")
        require(name not in names, "DUPLICATE_OPERATOR")
        names.append(name)
        base = f"validators/{name}"
        require(item.get("node_config") == base + "/node.json"
                and item.get("engine_home") == base + "/comet-home"
                and item.get("native_guard_directory") == base + "/native-guard", "ROSTER_PATH")
        for filename in ("priv_validator_key.json", "node_key.json"):
            require(base + "/comet-home/config/" + filename in immutable, "NATIVE_KEY_PIN_REQUIRED")
        config = read_json(root, item["node_config"], budget)
        require(item["node_config"] in immutable and config.get("config_hash_hex") == confirm["config_hash"]
                and config.get("database") == str(path / base / "cec-data")
                and config.get("identity") == str(path / base / "identity"), "NODE_CONTEXT")
    public_nodes = generated.get("validators")
    require(type(public_nodes) is list and len(public_nodes) == len(names)
            and {v.get("operator_id") for v in public_nodes if type(v) is dict} == set(names), "GENERATED_ROSTER")
    process_document = read_json(root, "processes.json", budget)
    require(process_document.get("run_id") == confirm["run_id"]
            and process_document.get("manifest_sha256") == confirm["manifest_sha256"], "PROCESS_RECORD_CONTEXT")
    records = process_document.get("processes")
    require(type(records) is list and len(records) <= MAX_PROCESSES, "PROCESS_RECORD_BOUND")
    members = {item["operator_id"]: item for item in validators}
    for row in records:
        require(type(row) is dict and row.get("operator") in names and row.get("kind") in ("node", "engine"),
                "PROCESS_ROLE")
        role = "node" if row["kind"] == "node" else "engine_guard"
        require(role in binaries and row.get("executable") == str(path / binaries[role]["file"]),
                "PROCESS_EXECUTABLE_CONTEXT")
        argv = row.get("argv")
        require(type(argv) is list and 1 <= len(argv) <= 64 and argv[0] == row["executable"]
                and all(type(arg) is str and len(arg) <= 4096 for arg in argv), "PROCESS_ARGUMENTS")
        member = members[row["operator"]]
        wanted = [row["executable"], "--config", str(path / member["node_config"])] if role == "node" else [
            row["executable"], "start", "--home", str(path / member["engine_home"]),
            "--guard-dir", str(path / member["native_guard_directory"]), "--run-id", manifest["run_id"],
            "--cec-config-hash", manifest["config_hash_hex"], "--genesis-sha256", manifest["engine_genesis_sha256"]]
        require(argv == wanted, "PROCESS_ARGUMENT_CONTEXT")
        if "exit_code" in row:
            require(type(row["exit_code"]) is int and row["exit_code"] == 0, "FAILED_PROCESS_RETAINED")
        require(row.get("terminal") in (None, "STOPPED_EXIT_UNOBSERVED", "NOT_RUNNING_EXIT_UNOBSERVED",
                                       "OWNED_CHILD_REAPED"), "UNKNOWN_PROCESS_OUTCOME_RETAINED")
        require(row.get("termination_signal") not in ("SIGKILL", "SIGKILL_AFTER_10_SECONDS"),
                "FORCED_PROCESS_RETAINED")
    commands = manifest.get("commands")
    require(type(commands) is list and len(commands) <= 1024
            and all(type(item) is dict and type(item.get("exit_code")) is int and item["exit_code"] == 0
                    for item in commands),
            "FAILED_INITIALIZATION_RETAINED")
    return manifest, records


def guard_checks(root, manifest, records, expected, budget):
    lock_names = ["operation.lock"]
    pristine = not records
    for item in manifest["validators"]:
        name, base = item["operator_id"], f"validators/{item['operator_id']}"
        lock_names += [base + "/identity/cec-continuity.bin", base + "/native-guard/owner.lock",
                       base + "/comet-home/config/priv_validator_key.json"]
        guard = read_json(root, f"native-signing-guards/{name}.json", budget)
        require(guard.get("schema") == "cec-native-signing-guard-v0"
                and guard.get("run_id") == manifest["run_id"]
                and guard.get("manifest_sha256") == sha(read_file(root, "manifest.json", MAX_JSON, budget))
                and guard.get("operator_id") == name and guard.get("engine_may_have_signed") is False,
                "STOPPED_NATIVE_GUARD_REQUIRED")
        state = guard.get("state", {})
        require(type(state) is dict, "NATIVE_GUARD_STATE")
        for relative_name, wanted in [
            (base + "/comet-home/config/priv_validator_key.json", state.get("key_sha256")),
            (base + "/comet-home/data/priv_validator_state.json", state.get("state_sha256"))]:
            require(relative_name in expected and expected[relative_name]["sha256"] == wanted,
                    "STOPPED_NATIVE_HISTORY_CHANGED")
        journal = state.get("private_journal", {})
        current = expected.get(base + "/native-guard/journal.bin", {})
        require(type(journal) is dict and type(journal.get("bytes")) is int and journal["bytes"] > 0
                and current.get("kind") == "file" and journal.get("sha256") == current.get("sha256")
                and journal.get("bytes") == current.get("identity", [None, None, None])[2],
                "STOPPED_NATIVE_HISTORY_CHANGED")
        if pristine:
            require(guard.get("event") == "fresh_native_identity"
                    and all(type(state.get(k)) is int and state[k] == 0 for k in ("height", "round", "step")),
                    "UNRECORDED_NATIVE_HISTORY")
            require(read_json(root, base + "/comet-home/data/priv_validator_state.json", budget)
                    == {"height": "0", "round": 0, "step": 0}, "UNRECORDED_NATIVE_HISTORY")
            initial_cec(read_file(root, base + "/identity/cec-continuity.bin", 64 * 1024**2, budget))
    for name in expected:
        if name.startswith("keyrings/") and len(relative(name)) == 2 and expected[name]["kind"] == "directory":
            require(name + "/writer.lock" in expected, "MISSING_WALLET_LOCK")
        if name.startswith("keyrings/") and name.endswith("/writer.lock"):
            require(len(relative(name)) == 3, "WALLET_LOCK_PATH")
            lock_names.append(name)
    require(len(lock_names) <= 257, "WRITER_LOCK_BOUND")
    return lock_names, pristine


def failure_free(value, budget, depth=0):
    """Conservatively retain known failed/unfinished structured evidence in place."""
    budget.check()
    require(depth <= MAX_DEPTH, "EVIDENCE_DEPTH_LIMIT")
    if type(value) is dict:
        for key, item in value.items():
            if key in ("status", "state", "terminal") and type(item) is str:
                require(item not in FAILURE_STATES and not item.startswith(("FAIL", "ERROR"))
                        and "AFTER_FAILURE" not in item, "FAILED_OR_UNFINISHED_EVIDENCE_RETAINED")
            if key == "exit_code":
                require(type(item) is int and item == 0, "FAILED_OR_UNFINISHED_EVIDENCE_RETAINED")
            failure_free(item, budget, depth + 1)
    elif type(value) is list:
        for item in value:
            failure_free(item, budget, depth + 1)


def preservation(root, expected, budget):
    files = []
    total = 0
    for name, row in expected.items():
        if row["kind"] != "file" or relative(name)[0] in DISPOSABLE:
            continue
        if Path(name).name in ("INIT-FAILED.json", "LOCAL-APP-TEST.json"):
            raise Refused("FAILED_OR_TEST_RUN_RETAINED")
        total += row["identity"][2]
        require(total <= MAX_RETAIN, "PRESERVATION_BYTE_LIMIT")
        files.append(name)
        if name.endswith(".json"):
            failure_free(read_json(root, name, budget), budget)
    return files, total


def preserve(root, destination, files, expected, budget):
    created = set()
    for name in files:
        parts = relative(name)
        parent = os.dup(destination)
        try:
            for depth, part in enumerate(parts[:-1], 1):
                prefix = "/".join(parts[:depth])
                if prefix not in created:
                    child = mkdir_at(parent, part)
                    created.add(prefix)
                else:
                    child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
                os.close(parent)
                parent = child
            raw = read_file(root, name, MAX_RETAIN, budget)
            require(sha(raw) == expected[name]["sha256"], "PRESERVED_INPUT_CHANGED")
            write_new(parent, parts[-1], raw)
        finally:
            os.close(parent)


def rename_noreplace(source_parent, source_name, target_parent, target_name):
    function = getattr(ctypes.CDLL(None, use_errno=True), "renameat2", None)
    require(function is not None, "ATOMIC_NOREPLACE_UNAVAILABLE")
    function.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    function.restype = ctypes.c_int
    result = function(source_parent, os.fsencode(source_name), target_parent, os.fsencode(target_name), 1)
    if result:
        raise OSError(ctypes.get_errno(), "CLEANUP_ATOMIC_RETIRE_FAILED")


def remove_inventory(root, expected, budget, scope_check, shared=None):
    """No following links; check each entry against the retained inventory."""
    count = 0
    for name in sorted(expected, key=lambda p: (len(relative(p)), p), reverse=True):
        budget.check()
        scope_check()
        row = expected[name]
        with parent_at(root, name, expected) as (parent, leaf):
            info = os.stat(leaf, dir_fd=parent, follow_symlinks=False)
            if row["kind"] == "directory":
                private(info, True)
                require(list(identity(info)) == row["identity"], "DELETE_DIRECTORY_CHANGED")
                os.rmdir(leaf, dir_fd=parent)  # Fails on any unrecorded child.
            else:
                shared_file = shared is not None and info.st_nlink > 1
                private(info, shared=shared_file)
                if shared_file:
                    # Another alias's unlink can change ctime. Rehash the held
                    # inode before unlink while retaining every other binding.
                    wanted = shared.check(name, info)
                    actual, original = file_identity(info), tuple(row["identity"])
                    require(actual[:4] == original[:4] and actual[5:] == original[5:], "DELETE_FILE_CHANGED")
                    verified = hash_file(parent, leaf, budget, shared=shared, shared_name=name)
                    require(verified["sha256"] == row["sha256"] == wanted, "DELETE_FILE_CHANGED")
                else:
                    require(list(file_identity(info)) == row["identity"], "DELETE_FILE_CHANGED")
                os.unlink(leaf, dir_fd=parent)
                count += 1
            os.fsync(parent)
    require(children(root, budget) == [], "DELETE_SURVIVOR")
    return count


def cleanup(repository, path, confirm, artifact_store=None):
    budget = Budget()
    for key in ("config_hash", "manifest_sha256", "driver_sha256"):
        identifier(confirm.get(key), HEX64, "CONFIRMATION_ID")
    identifier(confirm.get("run_id"), HEX32, "CONFIRMATION_ID")
    repository, path = absolute(str(repository)), absolute(str(path))
    require(path.parent == repository / ".local/runs" and path.name not in ("", ".", ".."),
            "ONE_DIRECT_RUN_REQUIRED")
    summary = {"schema": "cec-run-cleanup-v1", "status": "REFUSED", "run_id": confirm["run_id"],
               "config_hash_hex": confirm["config_hash"], "manifest_sha256": confirm["manifest_sha256"],
               "driver_sha256": confirm["driver_sha256"], "keys_and_signing_history_retired_together": False,
               "fresh_identity_and_keys_required": True, "no_process_signals": True}
    control = None
    retired = False
    with contextlib.ExitStack() as stack:
        try:
            repository_fd = open_absolute_directory(repository)
            stack.callback(os.close, repository_fd)
            local = os.open(".local", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=repository_fd)
            stack.callback(os.close, local)
            private(os.fstat(local), True)
            runs = os.open("runs", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=local)
            stack.callback(os.close, runs)
            private(os.fstat(runs), True)
            root = os.open(path.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=runs)
            stack.callback(os.close, root)
            initial = os.fstat(root)
            private(initial, True)
            require(initial.st_dev == os.fstat(runs).st_dev, "MOUNT_BOUNDARY")
            require(mount_id(root) == mount_id(runs) == mount_id(local), "MOUNT_BOUNDARY")
            operation = lock_file(root, "operation.lock", stack)
            manifest_raw = read_file(root, "manifest.json", MAX_JSON, budget)
            require(sha(manifest_raw) == confirm["manifest_sha256"]
                    and read_file(root, "manifest.sha256", 65, budget).strip().decode("ascii")
                    == sha(manifest_raw), "MANIFEST_HASH")
            shared = SharedBinaries(repository, artifact_store, decode(manifest_raw), stack)
            expected = inventory(root, budget, shared)
            manifest, records = validated_run(root, path, confirm, expected, budget)
            lock_names, pristine = guard_checks(root, manifest, records, expected, budget)
            locks = [operation]
            locks += [lock_file(root, name, stack) for name in lock_names if name != "operation.lock"]
            check_stopped(records, budget)
            files, preserved_bytes = preservation(root, expected, budget)
            check_locks(root, locks)
            unchanged(root, expected, budget, shared)
            cleanup_root = existing_or_new_directory(local, "run-cleanup")
            stack.callback(os.close, cleanup_root)
            require(mount_id(cleanup_root) == mount_id(local), "MOUNT_BOUNDARY")
            control = mkdir_at(cleanup_root, confirm["run_id"])  # No existing retirement may be overwritten.
            stack.callback(os.close, control)
            require(mount_id(control) == mount_id(local), "MOUNT_BOUNDARY")
            archive = mkdir_at(control, "preserved")
            stack.callback(os.close, archive)
            preserve(root, archive, files, expected, budget)
            inventory_hash = sha(encoded(expected))
            write_new(control, "inventory.private.json", encoded(expected))
            write_new(control, "intent.private.json", encoded({
                "schema": "cec-run-retirement-intent-v1", "original_path": str(path), **confirm,
                "root_device": initial.st_dev, "root_inode": initial.st_ino, "inventory_sha256": inventory_hash,
                "preserved_files": files, "preserved_bytes": preserved_bytes,
                "recorded_never_started": pristine, "state": "RETIREMENT_PREPARED",
                "never_restore_or_reuse_identity": True}))
            summary.update(inventory_sha256=inventory_hash, preserved_files=len(files),
                           preserved_bytes=preserved_bytes, recorded_never_started=pristine)

            def scope_check():
                budget.check()
                current_repo = open_absolute_directory(repository)
                try:
                    require(identity(os.fstat(current_repo)) == identity(os.fstat(repository_fd)), "REPOSITORY_REPLACED")
                finally:
                    os.close(current_repo)
                for parent, name, held in [(repository_fd, ".local", local), (local, "runs", runs),
                                           (local, "run-cleanup", cleanup_root),
                                           (cleanup_root, confirm["run_id"], control)]:
                    require(identity(os.stat(name, dir_fd=parent, follow_symlinks=False)) == identity(os.fstat(held)),
                            "ANCESTOR_PATH_REPLACED")
                parent, name = (control, "retired-run") if retired else (runs, path.name)
                require(identity(os.stat(name, dir_fd=parent, follow_symlinks=False)) == identity(initial),
                        "RUN_PATH_REPLACED")

            check_stopped(records, budget)
            check_locks(root, locks)
            unchanged(root, expected, budget, shared)
            scope_check()
            rename_noreplace(runs, path.name, control, "retired-run")
            retired = True
            summary["keys_and_signing_history_retired_together"] = True
            os.fsync(runs)
            os.fsync(control)
            require(identity(os.stat("retired-run", dir_fd=control, follow_symlinks=False)) == identity(initial),
                    "RETIRED_PATH_REPLACED")
            check_stopped(records, budget)
            check_locks(root, locks)
            unchanged(root, expected, budget, shared)
            summary["removed_files"] = remove_inventory(root, expected, budget, scope_check, shared)
            require(identity(os.stat("retired-run", dir_fd=control, follow_symlinks=False)) == identity(initial),
                    "RETIRED_PATH_REPLACED")
            os.rmdir("retired-run", dir_fd=control)
            os.fsync(control)
            try:
                os.stat(path.name, dir_fd=runs, follow_symlinks=False)
            except FileNotFoundError:
                pass
            else:
                raise Refused("ORIGINAL_NAME_REAPPEARED")
            check_stopped(records, budget)
            summary["status"] = "REMOVED"
            write_new(control, "summary.public.json", encoded(summary))
            return summary
        except BaseException as error:
            code = str(error) if isinstance(error, Refused) else "CLEANUP_IO_OR_ENCODING_FAILURE"
            if isinstance(error, (KeyboardInterrupt, SystemExit)):
                code = "CLEANUP_INTERRUPTED"
            summary.update(status="INCOMPLETE_RETIRED" if retired else "REFUSED", code=code)
            if control is not None:
                try:
                    write_new(control, "failure.public.json", encoded(summary))
                except OSError:
                    pass
            if isinstance(error, Refused):
                raise
            raise Refused(code) from None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repository", required=True)
    parser.add_argument("--run-dir", required=True)
    parser.add_argument("--artifact-store", help="canonical private shared store; defaults to CEC_ARTIFACT_STORE or main checkout")
    parser.add_argument("--confirm-run-id", required=True)
    parser.add_argument("--confirm-config-hash", required=True)
    parser.add_argument("--confirm-manifest-sha256", required=True)
    parser.add_argument("--confirm-driver-sha256", required=True)
    parser.add_argument("--delete-selected-run", action="store_true", required=True)
    args = parser.parse_args()
    os.umask(0o077)

    interrupted_once = False

    def interrupted(_signum, _frame):
        nonlocal interrupted_once
        if not interrupted_once:
            interrupted_once = True
            raise Refused("CLEANUP_INTERRUPTED")

    signal.signal(signal.SIGTERM, interrupted)
    signal.signal(signal.SIGINT, interrupted)
    try:
        result = cleanup(args.repository, args.run_dir, {
            "run_id": args.confirm_run_id, "config_hash": args.confirm_config_hash,
            "manifest_sha256": args.confirm_manifest_sha256, "driver_sha256": args.confirm_driver_sha256},
            artifact_store=args.artifact_store)
    except Refused as error:
        print(json.dumps({"schema": "cec-run-cleanup-v1", "status": "REFUSED_OR_INCOMPLETE", "code": str(error)}))
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
