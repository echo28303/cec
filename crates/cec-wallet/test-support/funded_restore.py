#!/usr/bin/env python3
"""Copied, funded Ironwood wallet restoration against a fixed signed H7 history.

This never starts a server, validator, signer daemon or payment submission. Only
new private copies are passed to the wallet CLI. Original wallet/keyring/cache
fingerprints and status values stay in memory or private files, never the public
result. The caller reviews the exact public input and supplies its digest.
"""
from __future__ import annotations

import argparse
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
import types

ROOT = Path(os.environ.get("CEC_LAB_REPOSITORY", str(Path(__file__).resolve().parents[3]))).resolve()
RUN = ROOT / ".local/runs/ironwood-n4-cec-vertical-01"
FIXTURE = ROOT / ".local/ironwood-signed-scan-fixture-01"
SUPPORT = ROOT.parent / "cec-support"
HEIGHT, WORK_SECONDS, CLEANUP_SECONDS = 7, 300, 45
MAX_FILE, MAX_IMAGE = 65 * 1024**2, 1024**3
MAX_FILES, MAX_COPY, MAX_READ, MAX_OUTPUT, MAX_CHILDREN = 1024, 512 * 1024**2, 8 * 1024**3, 1024**2, 10
PUBLIC_FILES = {"engine-genesis.json", "final-observer.json"} | {
    "profile/" + name for name in ["crypto-profile.json", "crypto-lock.json", "verification-key.bin", "Cargo.lock"]
} | {f"final-blocks/{kind}-{height}.json" for kind in ["block", "commit"] for height in range(1, HEIGHT + 1)}
SOURCES = {
    "crates/cec-wallet/test-support/funded_restore.py", "crates/cec-wallet/test-support/signed_scan.py",
    "crates/cec-wallet/src/cli.rs", "crates/cec-wallet/src/lib.rs", "crates/cec-wallet/src/secret_store.rs",
    "crates/cec-wallet/src/bin/wallet.rs", "crates/cec-abci/src/observer.rs", "crates/cec-abci/src/native.rs",
    "crates/cec-abci/src/genesis.rs", "scripts/cec-ram-only.py", "scripts/cec-lab",
}
INPUT_FIELDS = {"schema", "run_id", "manifest_sha256", "sentinel_sha256", "processes_sha256",
                "alice_config_sha256", "fixture_sha256", "source_sha256", "wallet", "helper",
                "profile_id_hex", "build_record", "runtime", "public_report"}
BALANCES = {"SPENDABLE", "FINAL_NOT_YET_SPENDABLE", "PENDING", "GUARDED_SEED_RECOVERY"}
sys.dont_write_bytecode = True


class Failure(Exception):
    pass


def need(ok, code):
    if not ok:
        raise Failure(code)


def hex_id(value, size=64):
    return type(value) is str and re.fullmatch("[0-9a-f]{" + str(size) + "}", value) is not None


def pairs(items):
    out = {}
    for key, value in items:
        need(key not in out, "DUPLICATE_JSON_FIELD")
        out[key] = value
    return out


def parse(raw):
    return json.loads(raw, object_pairs_hook=pairs,
                      parse_constant=lambda _: (_ for _ in ()).throw(Failure("NONFINITE_JSON")))


def encode(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode()


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def meta(info):
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns, info.st_mode, info.st_uid)


def private_dir(path):
    info = path.lstat()
    need(path.is_absolute() and path.resolve(strict=True) == path and stat.S_ISDIR(info.st_mode)
         and info.st_uid == os.getuid() and info.st_mode & 0o077 == 0, "PRIVATE_DIRECTORY_REQUIRED")


def bounded_names(path, limit):
    private_dir(path)
    names = []
    with os.scandir(path) as iterator:
        for entry in iterator:
            need(len(names) < limit, "DIRECTORY_ENTRY_LIMIT")
            names.append(entry.name)
    return set(names)


def open_file(path, maximum, *, private=False):
    need(path.is_absolute() and ".." not in path.parts, "ABSOLUTE_FILE_REQUIRED")
    parent, fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY), None
    try:
        for part in path.parts[1:-1]:
            following = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
            os.close(parent)
            parent = following
        fd = os.open(path.name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=parent)
        info = os.fstat(fd)
        need(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and 0 <= info.st_size <= maximum,
             "REGULAR_FILE_BOUND")
        if private:
            need(info.st_uid == os.getuid() and info.st_mode & 0o077 == 0, "PRIVATE_FILE_REQUIRED")
        return fd, info
    except BaseException:
        if fd is not None:
            os.close(fd)
        raise
    finally:
        os.close(parent)


def sync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def write_new(path, raw, *, public=False):
    if public:
        info = path.parent.lstat()
        need(path.parent.resolve(strict=True) == path.parent and stat.S_ISDIR(info.st_mode)
             and info.st_uid == os.getuid(), "OWNED_PUBLIC_RESULT_DIRECTORY")
    else:
        private_dir(path.parent)
    need(len(raw) <= MAX_FILE, "NEW_FILE_BOUND")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    sync_dir(path.parent)


def kernel(path, maximum=65536):
    with path.open("rb") as stream:
        raw = stream.read(maximum + 1)
    need(len(raw) <= maximum, "KERNEL_OBSERVATION_LIMIT")
    return raw.decode().strip()


class Budget:
    def __init__(self):
        self.start = time.monotonic()
        self.until, self.cleanup_until = self.start + WORK_SECONDS, None
        self.stopping, self.signals, self.read_bytes, self.copy_bytes = False, [], 0, 0

    def check(self):
        need(not self.stopping and self.cleanup_until is None, "WORK_STOP_REQUESTED")
        return self.remaining()

    def remaining(self):
        left = (self.cleanup_until if self.cleanup_until is not None else self.until) - time.monotonic()
        need(left > 0, "ABSOLUTE_WORK_OR_CLEANUP_DEADLINE")
        return left

    def stop(self, number, _frame):
        if len(self.signals) < 64:
            self.signals.append(number)
        self.stopping = True
        if self.cleanup_until is None:
            raise Failure("SIGNAL_OR_WORK_DEADLINE")

    def cleanup(self):
        signal.setitimer(signal.ITIMER_REAL, 0)
        self.cleanup_until = min(self.start + WORK_SECONDS + CLEANUP_SECONDS,
                                 time.monotonic() + CLEANUP_SECONDS)

    def read(self, path, maximum=MAX_FILE, *, private=False, output=None, data=True):
        fd, before = open_file(path, maximum, private=private)
        digest, raw, length = hashlib.sha256(), bytearray(), 0
        try:
            need(before.st_size <= MAX_READ - self.read_bytes, "TOTAL_READ_BUDGET")
            if output is not None:
                need(before.st_size <= MAX_COPY - self.copy_bytes, "TOTAL_PRIVATE_COPY_BUDGET")
            while length <= before.st_size:
                self.remaining()
                allowance = MAX_READ - self.read_bytes
                need(allowance > 0, "TOTAL_READ_BUDGET")
                chunk = os.read(fd, min(65536, before.st_size + 1 - length, allowance))
                self.read_bytes += len(chunk)
                if not chunk:
                    break
                length += len(chunk)
                need(length <= before.st_size, "INPUT_GREW_DURING_READ")
                digest.update(chunk)
                if output is not None:
                    self.copy_bytes += len(chunk)
                    need(self.copy_bytes <= MAX_COPY, "TOTAL_PRIVATE_COPY_BUDGET")
                    output.write(chunk)
                if data:
                    need(maximum <= MAX_FILE, "ALLOCATED_INPUT_BOUND")
                    raw.extend(chunk)
            need(length == before.st_size and meta(before) == meta(os.fstat(fd)) == meta(path.lstat()),
                 "INPUT_CHANGED_DURING_READ")
            return bytes(raw), digest.hexdigest(), meta(before)
        finally:
            os.close(fd)


def load_ram(raw):
    module = types.ModuleType("funded_restore_ram")
    module.__file__ = str(ROOT / "scripts/cec-ram-only.py")
    exec(compile(raw, module.__file__, "exec"), module.__dict__)
    return module


def ram_contract(ram):
    group = kernel(Path("/proc/self/cgroup"))
    need(group.startswith("0::/user.slice/") and "\n" not in group
         and re.fullmatch(r"cec-ram-[a-z0-9-]{1,48}\.service", group.rsplit("/", 1)[1]), "RAM_WRAPPER_UNIT_REQUIRED")
    base = Path("/sys/fs/cgroup") / group[3:].lstrip("/")
    need(base.resolve(strict=True) == base and kernel(base / "memory.max") == str(8 * 1024**3)
         and kernel(base / "pids.max") == "256" and os.sched_getaffinity(0) == {0, 1}, "EFFECTIVE_RAM_CPU_TASK_LIMITS")
    quota = kernel(base / "cpu.max").split()
    need(len(quota) == 2 and all(x.isdecimal() for x in quota) and int(quota[1]) > 0
         and int(quota[0]) == 2 * int(quota[1]), "EFFECTIVE_CPU_QUOTA")
    available = re.findall(r"^MemAvailable:\s+([0-9]+) kB$", kernel(Path("/proc/meminfo")), re.MULTILINE)
    need(len(available) == 1 and int(available[0]) * 1024 >= 24 * 1024**3, "HOST_RAM_HEADROOM")
    disk = os.statvfs(ROOT)
    need(disk.f_bavail * disk.f_frsize >= 8 * 1024**3, "FRESH_DISK_HEADROOM")
    shown = subprocess.run(["systemctl", "--user", "show", group.rsplit("/", 1)[1],
        "--property=Id,ActiveState,ControlGroup,RuntimeMaxUSec,TimeoutStopUSec,KillMode,MemorySwapMax"],
        capture_output=True, text=True, timeout=5, check=False)
    need(shown.returncode == 0 and not shown.stderr and len(shown.stdout) <= 16384, "RAM_UNIT_PROPERTIES")
    properties = pairs(line.split("=", 1) for line in shown.stdout.splitlines())
    need(properties.get("Id") == group.rsplit("/", 1)[1] and properties.get("ActiveState") == "active"
         and properties.get("ControlGroup") == group[3:] and properties.get("RuntimeMaxUSec", "").replace(" ", "") == "6min"
         and properties.get("TimeoutStopUSec", "").replace(" ", "") == "10s"
         and properties.get("KillMode") == "control-group" and properties.get("MemorySwapMax") == "0", "BOUNDED_RAM_WRAPPER_CONTRACT")
    ids = kernel(base / "cgroup.procs").split()
    need(set(ids) == {str(os.getpid()), str(os.getppid())}, "WRAPPER_AND_CONTROLLER_ONLY_BEFORE_CHILDREN")
    baseline = {value: kernel(Path(f"/proc/{value}/stat")).rsplit(")", 1)[1].split()[19] for value in ids}
    return base, {"unit": properties["Id"], "properties": properties, "baseline_unit_processes": baseline,
                  "swap_before": ram.zero_swap_snapshot(group[3:]),
                  "swap_after": None, "cpus": [0, 1], "memory_max_bytes": 8 * 1024**3}


def absent(row):
    need(type(row.get("pid")) is int and row["pid"] > 0
         and type(row.get("start_ticks")) is str and re.fullmatch("[1-9][0-9]*", row["start_ticks"])
         and type(row.get("boot_id")) is str and re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", row["boot_id"]),
         "RETAINED_PROCESS_IDENTITY_FORMAT")
    if row["boot_id"] != kernel(Path("/proc/sys/kernel/random/boot_id")):
        return True
    try:
        fields = kernel(Path(f"/proc/{row['pid']}/stat")).rsplit(")", 1)[1].split()
        return fields[19] != row["start_ticks"]
    except FileNotFoundError:
        return True


class Restore:
    def __init__(self, contract, budget, cgroup, ram, resources):
        self.contract, self.budget, self.cgroup, self.ram, self.resources = contract, budget, cgroup, ram, resources
        self.runtime = Path(contract["runtime"])
        self.children, self.commands, self.locks, self.images = [], [], [], {}
        self.original_inventory = self.source_public = None
        self.created = False
        self.checks = []
        self.report = {"schema": "cec-funded-ironwood-restore-result-v1", "status": "RUNNING", "height": HEIGHT,
            "scope": "copied funded wallet signed-history restoration; no pending real-network resubmission",
            "runtime": str(self.runtime), "commands": self.commands, "checks": self.checks,
            "public_inputs": contract, "private_values_addresses_ids_hashes_exported": False}

    def copy_public(self, path, raw):
        need(len(raw) <= MAX_COPY - self.budget.copy_bytes, "TOTAL_COPY_BUDGET")
        self.budget.copy_bytes += len(raw)
        write_new(path, raw)

    def lock(self, path):
        fd, before = open_file(path, 0, private=True)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            need(meta(before) == meta(path.lstat()), "LOCK_INODE_CHANGED")
            self.locks.append((fd, path, meta(before)))
        except BaseException:
            os.close(fd)
            raise

    def json(self, path, maximum=MAX_FILE, private=True):
        return parse(self.budget.read(path, maximum, private=private)[0])

    def original_stopped(self):
        for name, wanted in [("manifest.json", self.contract["manifest_sha256"]),
                             ("RUN-SENTINEL.json", self.contract["sentinel_sha256"]),
                             ("processes.json", self.contract["processes_sha256"]),
                             ("wallet-configs/alice.json", self.contract["alice_config_sha256"])]:
            need(self.budget.read(RUN / name, 4 * 1024**2, private=True)[1] == wanted, "ORIGINAL_PUBLIC_BINDING_CHANGED")
        manifest, sentinel, processes = (self.json(RUN / name, 4 * 1024**2) for name in
                                         ["manifest.json", "RUN-SENTINEL.json", "processes.json"])
        need(manifest["schema"] == "cec-lab-manifest-v0" and sentinel["schema"] == "cec-lab-run-v0"
             and manifest["canonical_path"] == sentinel["canonical_path"] == str(RUN)
             and manifest["run_id"] == sentinel["run_id"] == processes["run_id"] == self.contract["run_id"]
             and manifest["sentinel_sha256"] == self.contract["sentinel_sha256"]
             and processes["manifest_sha256"] == self.contract["manifest_sha256"]
             and manifest["mode"] == "cec" and manifest["profile_id_hex"] == self.contract["profile_id_hex"]
             and {row["operator_id"] for row in manifest["validators"]} == {f"v{i:03}" for i in range(4)}
             and len(manifest["validators"]) == 4, "STOPPED_N4_IRONWOOD_CONTEXT")
        rows = processes["processes"]
        need(type(rows) is list and 1 <= len(rows) <= 32 and all(absent(row) for row in rows), "ALL_ORIGINAL_DAEMONS_ABSENT")
        return manifest

    def inventory(self):
        """Private-only byte/inode census; no validator directory is traversed."""
        records, count = {}, 0
        for root_name in ["wallets", "keyrings", "public-history"]:
            root = RUN / root_name
            private_dir(root)
            stack = [(root, 0)]
            while stack:
                self.budget.remaining()
                path, depth = stack.pop()
                need(depth <= 4, "ORIGINAL_TREE_DEPTH_BOUND")
                info = path.lstat()
                relative = str(path.relative_to(RUN))
                need(info.st_uid == os.getuid() and info.st_mode & 0o077 == 0, "ORIGINAL_PRIVATE_MODE")
                count += 1
                need(count <= MAX_FILES, "ORIGINAL_TREE_FILE_BOUND")
                if stat.S_ISDIR(info.st_mode):
                    private_dir(path)
                    with os.scandir(path) as scan:
                        children = []
                        for child in scan:
                            need(len(children) < MAX_FILES, "ORIGINAL_DIRECTORY_BOUND")
                            children.append(child.name)
                    records[relative] = ("directory", meta(info), tuple(sorted(children)))
                    stack.extend((path / name, depth + 1) for name in children)
                else:
                    _, digest, identity = self.budget.read(path, MAX_FILE, private=True, data=False)
                    records[relative] = ("file", identity, digest)
        return records

    def copy_leaf_tree(self, source, destination, expected_names):
        private_dir(source)
        with os.scandir(source) as iterator:
            names = []
            for entry in iterator:
                need(len(names) < 16, "COPY_DIRECTORY_BOUND")
                names.append(entry.name)
        need(set(names) == expected_names and len(names) == len(expected_names), "COMPLETE_WALLET_OR_KEYRING_CENSUS")
        destination.mkdir(mode=0o700)
        for name in sorted(names):
            target = destination / name
            with target.open("xb") as output:
                _, digest, _ = self.budget.read(source / name, MAX_FILE, private=True, output=output, data=False)
                output.flush()
                os.fsync(output.fileno())
            need(self.budget.read(target, MAX_FILE, private=True, data=False)[1] == digest, "PRIVATE_COPY_BYTES_DIFFER")
        sync_dir(destination)

    def initialize(self):
        private_dir(RUN)
        self.lock(RUN / "operation.lock")
        self.manifest = self.original_stopped()
        need(bounded_names(RUN / "wallets", 4) == {"alice", "bob", "recipient"}
             and bounded_names(RUN / "keyrings", 4) == {"alice", "bob", "recipient"}, "EXACT_ORIGINAL_WALLET_CENSUS")
        for name in ["alice", "bob", "recipient"]:
            self.lock(RUN / "keyrings" / name / "writer.lock")
        self.original_inventory = self.inventory()
        self.runtime.mkdir(mode=0o700)
        self.created = True
        for name in ["bin", "public", "configs", "private", "backups"]:
            (self.runtime / name).mkdir(mode=0o700)
        write_new(self.runtime / "FUNDED-RESTORE-TEST.json", encode({"schema": "cec-funded-wallet-restore-v1",
            "source_run_id": self.contract["run_id"], "mode": "COPY_ONLY_NO_SUBMISSION", "height": HEIGHT}))
        for role in ["wallet", "helper"]:
            row, target = self.contract[role], self.runtime / "bin" / role
            # Images have their own1GiB bound; the512MiB private-data copy budget
            # applies only to wallet/keyring/history, not these public ELF bytes.
            fd, before = open_file(Path(row["path"]), MAX_IMAGE, private=True)
            try:
                digest, length = hashlib.sha256(), 0
                with target.open("xb") as output:
                    while length < before.st_size:
                        self.budget.check()
                        chunk = os.read(fd, min(65536, before.st_size - length))
                        need(bool(chunk), "FROZEN_IMAGE_EOF")
                        digest.update(chunk)
                        output.write(chunk)
                        length += len(chunk)
                    output.flush()
                    os.fsync(output.fileno())
                need(not os.read(fd, 1) and meta(before) == meta(os.fstat(fd)) == meta(Path(row["path"]).lstat())
                     and digest.hexdigest() == row["sha256"], "FROZEN_IMAGE_IDENTITY")
            finally:
                os.close(fd)
            target.chmod(0o500)
            image_fd, info = open_file(target, MAX_IMAGE, private=True)
            self.images[role] = (image_fd, meta(info), target)
        self.source_public = {}
        (self.runtime / "public/profile").mkdir(mode=0o700)
        for relative, wanted in self.contract["fixture_sha256"].items():
            remaining = 64 * 1024**2 - sum(item[0][2] for item in self.source_public.values())
            need(remaining > 0, "TOTAL_AUTHENTICATED_H7_FIXTURE_BYTE_BOUND")
            raw, digest, identity = self.budget.read(FIXTURE / relative, min(MAX_FILE, remaining), private=True)
            need(digest == wanted, "AUTHENTICATED_PUBLIC_FIXTURE_HASH")
            self.source_public[relative] = (identity, digest)
            if not relative.startswith("final-blocks/"):
                self.copy_public(self.runtime / "public" / relative, raw)
        need(sum(item[0][2] for item in self.source_public.values()) <= 64 * 1024**2,
             "TOTAL_AUTHENTICATED_H7_FIXTURE_BYTE_BOUND")
        genesis = self.json(self.runtime / "public/engine-genesis.json")
        app = genesis["app_state"]
        descriptor = parse(bytes.fromhex(app["network_descriptor_hex"]))
        profile = self.json(self.runtime / "public/profile/crypto-profile.json")
        lock = self.json(self.runtime / "public/profile/crypto-lock.json")
        need(descriptor["mode"] == "cec" and len(descriptor["roster"]) == 4
             and descriptor["profile_id_hex"] == self.contract["profile_id_hex"]
             and app["config_hash_hex"] == self.manifest["config_hash_hex"]
             and profile["profile_name"] == lock["profile_name"] == "CEC-IRONWOOD-V3"
             and lock["status"] == "VERIFIED_LOCAL"
             and self.manifest["engine_genesis_sha256"] == self.contract["fixture_sha256"]["engine-genesis.json"]
             and self.json(self.runtime / "public/final-observer.json")["height"] == HEIGHT,
             "AUTHENTICATED_H7_N4_IRONWOOD_CONTEXT")
        need(bytes.fromhex(app["crypto_profile_descriptor_hex"]) == self.budget.read(
            self.runtime / "public/profile/crypto-profile.json", MAX_FILE, private=True)[0], "GENESIS_PROFILE_DESCRIPTOR_EXACT")
        for filename in ["crypto-profile.json", "crypto-lock.json", "verification-key.bin", "Cargo.lock"]:
            need(self.budget.read(RUN / "profile" / filename, MAX_FILE, private=True)[1]
                 == self.contract["fixture_sha256"]["profile/" + filename], "ORIGINAL_AND_FIXTURE_PROFILE_EQUAL")
        need(lock["verification_key_fingerprint"]["value_hex"] == self.contract["fixture_sha256"]["profile/verification-key.bin"]
             and lock["cargo_lock_sha256"] == self.contract["fixture_sha256"]["profile/Cargo.lock"], "PUBLIC_PROFILE_ARTIFACT_JOIN")
        original_config = self.json(RUN / "wallet-configs/alice.json", 65536)
        need(original_config["wallet_dir"] == str(RUN / "wallets/alice")
             and original_config["keyring_dir"] == str(RUN / "keyrings/alice")
             and original_config["history_cache"] == str(RUN / "public-history/alice")
             and original_config["expected_config_hash"] == self.manifest["config_hash_hex"]
             and original_config["expected_engine_sha256"] == self.manifest["engine_genesis_sha256"], "ORIGINAL_ALICE_PATH_AND_CONTEXT")
        self.copy_leaf_tree(RUN / "wallets/alice", self.runtime / "working-wallet", {"wallet.age"})
        self.copy_leaf_tree(RUN / "keyrings/alice", self.runtime / "working-keyring", {"identity.txt", "current-head", "writer.lock"})
        self.configs = {}
        for name in ["working", "journal", "seed"]:
            history = self.runtime / (name + "-history")
            history.mkdir(mode=0o700)
            for height in range(1, HEIGHT + 1):
                for kind in ["block", "commit"]:
                    relative = f"final-blocks/{kind}-{height}.json"
                    raw, digest, _ = self.budget.read(FIXTURE / relative, MAX_FILE, private=True)
                    need(digest == self.contract["fixture_sha256"][relative], "PUBLIC_HISTORY_CHANGED")
                    self.copy_public(history / f"{kind}-{height}.json", raw)
            config = {"schema": "cec-wallet-cli-v1", "wallet_dir": str(self.runtime / (name + "-wallet")),
                "keyring_dir": str(self.runtime / (name + "-keyring")), "api_address": "127.0.0.1:1",
                "engine_genesis_file": str(self.runtime / "public/engine-genesis.json"),
                "expected_engine_sha256": self.manifest["engine_genesis_sha256"], "expected_config_hash": self.manifest["config_hash_hex"],
                "native_observer": str(self.runtime / "bin/helper"), "crypto_profile": str(self.runtime / "public/profile/crypto-profile.json"),
                "crypto_lock": str(self.runtime / "public/profile/crypto-lock.json"), "verification_key": str(self.runtime / "public/profile/verification-key.bin"),
                "cargo_lock": str(self.runtime / "public/profile/Cargo.lock"), "history_cache": str(history), "proof_threads": 1}
            target = self.runtime / "configs" / (name + ".json")
            write_new(target, encode(config))
            self.configs[name] = target
        self.checks.append("ORIGINAL_STOPPED_CONTEXT_AND_PRIVATE_COPY_COMPLETE")

    def group_members(self, leader):
        members = []
        ids = kernel(self.cgroup / "cgroup.procs").split()
        need(len(ids) <= 256, "UNIT_PROCESS_BOUND")
        for value in ids:
            try:
                fields = kernel(Path(f"/proc/{value}/stat")).rsplit(")", 1)[1].split()
            except FileNotFoundError:
                continue
            if fields[2] == fields[3] == str(leader):
                members.append(int(value))
        return members

    @staticmethod
    def finished(child):
        return os.waitid(os.P_PID, child.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is not None

    def command(self, name, args):
        self.budget.check()
        need(len(self.children) < MAX_CHILDREN, "TEN_WALLET_COMMANDS_ONLY")
        need(args[0] in {"scan", "status", "export", "restore"}, "OFFLINE_COMMAND_FAMILY_ONLY")
        if args[0] in {"scan", "status"}:
            need(args[-2:] == ["--offline-height", str(HEIGHT)], "OFFLINE_H7_REQUIRED")
        image, expected, executable = self.images["wallet"]
        need(meta(os.fstat(image)) == expected == meta(executable.lstat()), "HELD_WALLET_IMAGE_CHANGED")
        stdout_path, stderr_path = (self.runtime / "private" / (name + suffix) for suffix in [".stdout", ".stderr"])
        row = {"name": name, "pid": None, "start_ticks": None, "boot_id": kernel(Path("/proc/sys/kernel/random/boot_id")),
               "exit_code": None, "terminal": None, "timeout_seconds": min(90, self.budget.check())}
        child, started = None, time.monotonic()
        with stdout_path.open("xb") as stdout, stderr_path.open("xb") as stderr:
            signals = {signal.SIGTERM, signal.SIGINT, signal.SIGALRM}
            need(len(os.listdir("/proc/self/task")) == 1, "SINGLE_THREADED_CONTROLLER_REQUIRED")
            previous = signal.pthread_sigmask(signal.SIG_BLOCK, signals)
            try:
                need(not previous.intersection(signals), "UNBLOCKED_ORIGINAL_TERMINATION_MASK")
                child = subprocess.Popen([str(executable), *args], executable=f"/proc/self/fd/{image}", pass_fds=(image,),
                    cwd=ROOT, stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr, start_new_session=True,
                    preexec_fn=lambda: signal.pthread_sigmask(signal.SIG_SETMASK, previous),
                    env={**os.environ, "RAYON_NUM_THREADS": "1", "GOMAXPROCS": "1"})
                self.children.append((child, row))
                row["pid"] = child.pid
                self.commands.append(row)
                fields = kernel(Path(f"/proc/{child.pid}/stat")).rsplit(")", 1)[1].split()
                row["start_ticks"] = fields[19]
                need(fields[2] == fields[3] == str(child.pid), "RETAINED_DIRECT_CHILD_SESSION")
            finally:
                signal.pthread_sigmask(signal.SIG_SETMASK, previous)
            until = started + row["timeout_seconds"]
            while not self.finished(child):
                self.budget.check()
                need(time.monotonic() < until, "WALLET_COMMAND_DEADLINE")
                need(stdout_path.stat().st_size <= MAX_OUTPUT and stderr_path.stat().st_size <= MAX_OUTPUT, "PRIVATE_COMMAND_OUTPUT_LIMIT")
                time.sleep(0.05)
            self.budget.check()
            need(time.monotonic() < until, "WALLET_COMMAND_DEADLINE")
            need(not [pid for pid in self.group_members(child.pid) if pid != child.pid], "WALLET_LEFT_NATIVE_HELPER")
            code = child.wait(timeout=1)
            row.update(exit_code=code, terminal="OWNED_CHILD_REAPED", duration_seconds=time.monotonic()-started)
        # Every command is positive; a panic/signal/nonzero is never accepted as
        # an expected negative. Raw diagnostics and status remain private.
        need(code == 0, "WALLET_COMMAND_FAILED_PRIVATE_LOG")
        stdout = self.budget.read(stdout_path, MAX_OUTPUT, private=True)[0]
        self.budget.read(stderr_path, MAX_OUTPUT, private=True, data=False)
        result = parse(stdout)
        self.budget.check()
        need(time.monotonic() < until, "WALLET_COMMAND_DEADLINE")
        return result

    def scan(self, name):
        result = self.command(name + "-scan", ["scan", "--config", str(self.configs[name]), "--offline-height", str(HEIGHT)])
        need(result == {"state": "INDEPENDENT_SCAN_COMPLETE", "height": HEIGHT}, "INDEPENDENT_SIGNED_H7_SCAN_REQUIRED")

    def status(self, name):
        result = self.command(name + "-status", ["status", "--config", str(self.configs[name]), "--offline-height", str(HEIGHT)])
        need(type(result) is dict and set(result) == {"height", "balances_atomic", "pending_tx_ids"}
             and result["height"] == HEIGHT and type(result["balances_atomic"]) is dict
             and set(result["balances_atomic"]) == BALANCES, "PRIVATE_STATUS_SCHEMA")
        for value in result["balances_atomic"].values():
            need(type(value) is str and re.fullmatch("0|[1-9][0-9]{0,19}", value)
                 and int(value) <= 2**64-1, "PRIVATE_BALANCE_ENCODING")
        pending = result["pending_tx_ids"]
        need(type(pending) is list and len(pending) <= 1024 and all(hex_id(x) for x in pending)
             and len(set(pending)) == len(pending), "PRIVATE_PENDING_ID_ENCODING")
        return result

    def fingerprint(self, path):
        return self.budget.read(path, MAX_FILE, private=True, data=False)[1]

    def exercise(self):
        self.scan("working")
        baseline = self.status("working")
        balances = {key: int(value) for key, value in baseline["balances_atomic"].items()}
        need(balances["SPENDABLE"] > 0 and balances["GUARDED_SEED_RECOVERY"] == 0
             and balances["FINAL_NOT_YET_SPENDABLE"] == 0, "FUNDED_FULL_HISTORY_BASELINE")
        self.checks.append("FUNDED_SPENDABLE_BASELINE_VERIFIED_PRIVATELY")
        current = self.fingerprint(self.runtime / "working-wallet/wallet.age")
        head = self.fingerprint(self.runtime / "working-keyring/current-head")
        for kind in ["journal", "seed"]:
            result = self.command("export-" + kind, ["export", "--config", str(self.configs["working"]),
                "--kind", kind, "--output", str(self.runtime / "backups" / (kind + ".age"))])
            need(result == {"state": "ENCRYPTED_BACKUP_CREATED", "kind": kind}, "ENCRYPTED_BACKUP_CREATED")
        need(self.fingerprint(self.runtime / "backups/journal.age") == current
             and self.fingerprint(self.runtime / "working-wallet/wallet.age") == current
             and self.fingerprint(self.runtime / "working-keyring/current-head") == head, "EXPORT_EXACT_CURRENT_JOURNAL_AND_ROLLBACK_HEAD")
        self.copy_leaf_tree(self.runtime / "working-keyring", self.runtime / "journal-keyring", {"identity.txt", "current-head", "writer.lock"})
        self.copy_leaf_tree(self.runtime / "working-keyring", self.runtime / "backup-source-keyring", {"identity.txt", "current-head", "writer.lock"})
        backup_keyring = {name: self.fingerprint(self.runtime / "backup-source-keyring" / name)
                          for name in ["identity.txt", "current-head", "writer.lock"]}
        result = self.command("restore-current-journal", ["restore", "--kind", "journal",
            "--wallet-dir", str(self.runtime / "journal-wallet"), "--keyring-dir", str(self.runtime / "journal-keyring"),
            "--archive", str(self.runtime / "backups/journal.age")])
        need(result == {"state": "JOURNAL_RESTORED_RESCAN_REQUIRED"}
             and self.fingerprint(self.runtime / "journal-wallet/wallet.age") == current
             and self.fingerprint(self.runtime / "journal-keyring/current-head") == head, "EXACT_CURRENT_JOURNAL_RESTORE")
        self.scan("journal")
        recovered = self.status("journal")
        need(recovered == baseline and self.fingerprint(self.runtime / "journal-wallet/wallet.age") == current
             and self.fingerprint(self.runtime / "journal-keyring/current-head") == head,
             "JOURNAL_BALANCES_PENDING_AND_EXACT_BYTES_PRESERVED")
        self.checks.append("CURRENT_JOURNAL_EXACT_BYTES_BALANCES_PENDING_AND_GUARDS_MATCH")
        result = self.command("restore-seed-only", ["restore", "--kind", "seed",
            "--wallet-dir", str(self.runtime / "seed-wallet"), "--keyring-dir", str(self.runtime / "seed-keyring"),
            "--source-keyring", str(self.runtime / "backup-source-keyring"), "--archive", str(self.runtime / "backups/seed.age")])
        need(result == {"state": "GUARDED_SEED_RECOVERY_RESCAN_REQUIRED"}, "SEED_RESTORE_MUST_BE_GUARDED")
        self.scan("seed")
        guarded = self.status("seed")
        amounts = {key: int(value) for key, value in guarded["balances_atomic"].items()}
        need(amounts["GUARDED_SEED_RECOVERY"] == sum(balances.values())
             and amounts["GUARDED_SEED_RECOVERY"] > 0 and not guarded["pending_tx_ids"]
             and all(amounts[key] == 0 for key in BALANCES - {"GUARDED_SEED_RECOVERY"}), "SEED_SAME_OWNED_UNSPENT_TOTAL_GUARDED_ONLY")
        need(all(self.fingerprint(self.runtime / "backup-source-keyring" / name) == digest for name, digest in backup_keyring.items())
             and self.fingerprint(self.runtime / "working-wallet/wallet.age") == current
             and self.fingerprint(self.runtime / "working-keyring/current-head") == head
             and self.fingerprint(self.runtime / "backups/journal.age") == current, "BACKUP_SOURCE_AND_WORKING_COPY_PRESERVED")
        self.checks.append("SEED_OWNED_UNSPENT_TOTAL_MATCHES_WITH_ZERO_SPENDABLE_AND_PENDING")
        # Never serialize baseline/recovered/guarded, pending IDs, ciphertext
        # digests, wrapping-identity digests or private backup digests publicly.

    def cleanup_children(self):
        failures = []
        for child, row in reversed(self.children):
            try:
                if child.returncode is not None:
                    need(not self.group_members(child.pid), "REAPED_HELPER_GROUP_REMAINS")
                    continue
                if row["start_ticks"] is not None:
                    need(not absent(row), "OWNED_CHILD_IDENTITY_CHANGED")
                for number, seconds in [(signal.SIGTERM, 4), (signal.SIGKILL, 2)]:
                    if self.finished(child) and not [pid for pid in self.group_members(child.pid) if pid != child.pid]:
                        break
                    os.killpg(child.pid, number)
                    row["cleanup_signal"] = number
                    until = time.monotonic() + min(seconds, self.budget.remaining())
                    while time.monotonic() < until:
                        if self.finished(child) and not [pid for pid in self.group_members(child.pid) if pid != child.pid]:
                            break
                        time.sleep(0.05)
                need(not [pid for pid in self.group_members(child.pid) if pid != child.pid], "OWNED_GROUP_CLEANUP_INCOMPLETE")
                row.update(exit_code=child.wait(timeout=min(2, self.budget.remaining())), terminal="OWNED_CHILD_REAPED_AFTER_FAILURE")
                need(absent(row), "OWNED_CHILD_NOT_ABSENT")
            except BaseException:
                failures.append("OWNED_CLI_OR_HELPER_CLEANUP_INCOMPLETE")
        return failures

    def preservation(self):
        if self.original_inventory is None:
            return "NOT_ESTABLISHED"
        self.original_stopped()
        need(self.inventory() == self.original_inventory, "ORIGINAL_WALLETS_KEYRINGS_HISTORY_CHANGED")
        if self.source_public is not None:
            for relative, expected in self.source_public.items():
                _, digest, identity = self.budget.read(FIXTURE / relative, MAX_FILE, private=True, data=False)
                need((identity, digest) == expected, "ORIGINAL_PUBLIC_FIXTURE_CHANGED")
        for fd, path, identity in self.locks:
            need(meta(os.fstat(fd)) == identity == meta(path.lstat()), "HELD_ORIGINAL_LOCK_REPLACED")
        return "BYTE_AND_INODE_IDENTICAL"

    def public_pins_after(self):
        for relative, wanted in self.contract["source_sha256"].items():
            need(self.budget.read(ROOT / relative, 4 * 1024**2)[1] == wanted, "FINAL_SOURCE_CLOSURE_CHANGED")
        for role in ["wallet", "helper"]:
            image, expected, path = self.images[role]
            need(meta(os.fstat(image)) == expected == meta(path.lstat()), "FINAL_IMAGE_INODE_CHANGED")
            # Stream public ELF input separately from private byte budgets.
            for target in [path, Path(self.contract[role]["path"])]:
                fd, before = open_file(target, MAX_IMAGE, private=True)
                try:
                    digest, length = hashlib.sha256(), 0
                    while length < before.st_size:
                        self.budget.remaining()
                        chunk = os.read(fd, min(65536, before.st_size - length))
                        need(bool(chunk), "FINAL_PUBLIC_IMAGE_EOF")
                        digest.update(chunk)
                        length += len(chunk)
                    need(not os.read(fd, 1) and meta(before) == meta(os.fstat(fd)) == meta(target.lstat())
                         and digest.hexdigest() == self.contract[role]["sha256"], "FINAL_PUBLIC_IMAGE_HASH")
                finally:
                    os.close(fd)


def checked_input(path, expected, budget):
    raw = budget.read(path, 65536, private=True)[0]
    need(hex_id(expected) and sha(raw) == expected, "REVIEWED_INPUT_HASH")
    value = parse(raw)
    need(type(value) is dict and set(value) == INPUT_FIELDS and value["schema"] == "cec-funded-ironwood-restore-input-v1"
         and hex_id(value["run_id"], 32) and all(hex_id(value[name]) for name in
             ["manifest_sha256", "sentinel_sha256", "processes_sha256", "alice_config_sha256", "profile_id_hex"]), "INPUT_SCHEMA")
    need(type(value["source_sha256"]) is dict and set(value["source_sha256"]) == SOURCES
         and type(value["fixture_sha256"]) is dict and set(value["fixture_sha256"]) == PUBLIC_FILES
         and all(hex_id(x) for x in [*value["source_sha256"].values(), *value["fixture_sha256"].values()]), "EXACT_SOURCE_PUBLIC_HISTORY_PIN_CENSUS")
    sources = {}
    for relative, wanted in value["source_sha256"].items():
        raw = budget.read(ROOT / relative, 4 * 1024**2)[0]
        need(sha(raw) == wanted, "SOURCE_CLOSURE_CHANGED")
        sources[relative] = raw
    need(sha(budget.read(Path(__file__).absolute(), 4 * 1024**2)[0]) == value["source_sha256"]["crates/cec-wallet/test-support/funded_restore.py"],
         "EXECUTED_CONTROLLER_PIN")
    for name in ["wallet", "helper", "build_record"]:
        row = value[name]
        need(type(row) is dict and set(row) == {"path", "sha256"} and hex_id(row["sha256"]), "QUALIFIED_IMAGE_OR_BUILD_ROW")
        path = Path(row["path"])
        need(path.is_absolute() and (path.is_relative_to(ROOT / ".local") if name != "build_record"
             else path.is_relative_to(SUPPORT / "evidence")), "QUALIFIED_IMAGE_OR_BUILD_PATH")
    need(budget.read(Path(value["build_record"]["path"]), 4 * 1024**2)[1] == value["build_record"]["sha256"], "REVIEWED_BUILD_RECORD_HASH")
    runtime, report = Path(value["runtime"]), Path(value["public_report"])
    need(runtime.is_absolute() and runtime.parent == ROOT / ".local/funded-wallet-restores"
         and re.fullmatch(r"ironwood-h7-[a-z0-9-]{1,40}", runtime.name)
         and not runtime.exists() and not runtime.is_symlink(), "FRESH_PRIVATE_RESTORE_DIRECTORY")
    need(report.is_absolute() and report.parent == SUPPORT / "evidence/ironwood-migration"
         and re.fullmatch(r"funded-restore-result-[0-9]{2}\.json", report.name)
         and not report.exists() and not report.is_symlink(), "FRESH_PUBLIC_RESULT_PATH")
    private_dir(runtime.parent)
    info = report.parent.lstat()
    need(report.parent.resolve(strict=True) == report.parent and stat.S_ISDIR(info.st_mode)
         and info.st_uid == os.getuid(), "OWNED_PUBLIC_REPORT_PARENT")
    return value, sources


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--input-sha256", required=True)
    args = parser.parse_args()
    os.umask(0o077)
    budget, task, failure, errors = Budget(), None, None, []
    for number in [signal.SIGTERM, signal.SIGINT, signal.SIGALRM]:
        signal.signal(number, budget.stop)
    signal.setitimer(signal.ITIMER_REAL, WORK_SECONDS)
    try:
        contract, sources = checked_input(args.input.absolute(), args.input_sha256, budget)
        ram = load_ram(sources["scripts/cec-ram-only.py"])
        cgroup, resources = ram_contract(ram)
        task = Restore(contract, budget, cgroup, ram, resources)
        task.initialize()
        task.exercise()
    except BaseException as error:
        failure = str(error) if type(error) is Failure else type(error).__name__
    finally:
        budget.cleanup()
        if task is not None:
            errors.extend(task.cleanup_children())
            original = "NOT_VERIFIED"
            try:
                original = task.preservation()
            except BaseException:
                errors.append("ORIGINAL_PRESERVATION_NOT_CONFIRMED")
            try:
                task.resources["swap_after"] = task.ram.zero_swap_snapshot()
                need(task.resources["swap_before"]["events"] == task.resources["swap_after"]["events"], "SWAP_EVENTS_CHANGED")
                need(all(child.returncode is not None for child, _ in task.children), "DIRECT_CHILD_NOT_REAPED")
                ids = kernel(task.cgroup / "cgroup.procs").split()
                baseline = task.resources["baseline_unit_processes"]
                need(set(ids) == set(baseline) and all(kernel(Path(f"/proc/{value}/stat")).rsplit(")", 1)[1].split()[19]
                     == baseline[value] for value in ids), "ONLY_EXACT_WRAPPER_AND_CONTROLLER_REMAIN")
                if set(task.images) == {"wallet", "helper"}:
                    task.public_pins_after()
            except BaseException:
                errors.append("FINAL_ZERO_SWAP_OR_CHILD_READBACK_FAILED")
            for image, _, _ in task.images.values():
                os.close(image)
            for fd, _, _ in reversed(task.locks):
                os.close(fd)
            passed = failure is None and not errors and not budget.signals and original == "BYTE_AND_INODE_IDENTICAL"
            task.report.update(status="PASS" if passed else "FAIL", failure=failure, cleanup_errors=errors,
                originals=original, resources=task.resources, work_seconds=WORK_SECONDS, cleanup_seconds=CLEANUP_SECONDS,
                duration_seconds=time.monotonic()-budget.start, received_signals=budget.signals,
                source_files=len(SOURCES), public_history_files=len(PUBLIC_FILES), wallet_cli_children=len(task.children),
                independent_h7_scan_or_status_commands=sum(row["name"].endswith(("-scan", "-status")) for row in task.commands),
                external_wrapper_unit_cgroup_closeout="REQUIRED_SEPARATELY", no_network_or_submission_command=True)
            # Contract contains only reviewed public pins/paths, never private
            # wallet values/ciphertext hashes; command rows omit argv/output/hash.
            write_new(Path(contract["public_report"]), encode(task.report), public=True)
            if task.created:
                write_new(task.runtime / "result.json", encode(task.report))
            print(json.dumps({"status": task.report["status"], "report": contract["public_report"],
                              "scope": task.report["scope"]}), flush=True)
        else:
            passed = False
            print(json.dumps({"status": "FAIL", "failure": failure, "before_restore_copy": True}), flush=True)
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
