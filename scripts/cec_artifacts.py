#!/usr/bin/env python3
"""Private immutable CEC executable storage. No deletion or full-copy fallback."""
from __future__ import annotations

import argparse
import contextlib
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import time

HEX = re.compile(r"[0-9a-f]{64}")
NAME = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9._-]{0,95}")
MAX_JSON = 8 * 1024**2
_AUDIT_PRIVILEGED = False


class Refused(ValueError):
    """Secret-safe fixed error codes."""


def need(value, code):
    if not value:
        raise Refused(code)


def encoded(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode()


def read_json(path):
    path = canonical(path)
    need(path.stat().st_size <= MAX_JSON, "JSON_BOUND")
    def pairs(rows):
        result = {}
        for key, value in rows:
            need(key not in result, "DUPLICATE_JSON_FIELD")
            result[key] = value
        return result
    with path.open("rb") as stream:
        return json.load(stream, object_pairs_hook=pairs)


def canonical(path):
    path = Path(os.path.abspath(path))
    need(path.resolve() == path, "SYMLINK_OR_NONCANONICAL_PATH")
    return path


def identity(info):
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns,
            info.st_mode, info.st_uid, info.st_gid)


def execution_image(info):
    # Same image used by cec-lab's existing immutable executable receipt.
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns,
            info.st_ctime_ns, info.st_mode, info.st_uid)


def verified_execution(path, digest, image):
    cache = getattr(sys, "_cec_s08_checked_executables", {})
    return cache.get((str(path), digest)) == image or any(
        expected == digest and observed == image for (_, expected), observed in tuple(cache.items()))


def observe(path, expected=None, readonly=False, *, deadline=None):
    need(deadline is None or type(deadline) in (int, float), "EXECUTABLE_DEADLINE")
    if deadline is not None:
        need(time.monotonic() < deadline, "EXECUTABLE_DEADLINE")
    path = canonical(path)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        need(stat.S_ISREG(before.st_mode) and before.st_uid == os.getuid()
             and not before.st_mode & 0o002, "EXECUTABLE_METADATA")
        if readonly:
            need(stat.S_IMODE(before.st_mode) == 0o500, "READONLY_EXECUTABLE_REQUIRED")
        if readonly and expected is not None and verified_execution(path, expected, execution_image(before)):
            digest = expected
        elif deadline is None:
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
        else:
            hashed = hashlib.sha256()
            while True:
                need(time.monotonic() < deadline, "EXECUTABLE_DEADLINE")
                chunk = stream.read(1024**2)
                need(time.monotonic() < deadline, "EXECUTABLE_DEADLINE")
                if not chunk:
                    break
                hashed.update(chunk)
            digest = hashed.hexdigest()
        after = os.fstat(stream.fileno())
        named = path.stat()
        need(identity(before) == identity(after) == identity(named)
             and before.st_ctime_ns == after.st_ctime_ns == named.st_ctime_ns,
             "SOURCE_CHANGED_DURING_READ")
    need(expected is None or digest == expected, "EXECUTABLE_HASH_MISMATCH")
    return digest, before


def fsync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def write_json(path, value, replace=False):
    path = canonical(path)
    fd, temporary = tempfile.mkstemp(prefix=".metadata-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(encoded(value)); stream.flush(); os.fsync(stream.fileno())
        os.chmod(temporary, 0o400)
        if replace:
            os.replace(temporary, path)
        else:
            os.link(temporary, path)
        fsync_dir(path.parent)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def journal_append(path, event):
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "ab") as stream:
        info = os.fstat(stream.fileno())
        need(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
             and stat.S_IMODE(info.st_mode) == 0o600 and info.st_nlink == 1, "JOURNAL_METADATA")
        stream.write(encoded(event)); stream.flush(); os.fsync(stream.fileno())
    fsync_dir(path.parent)


def resolve_store_root():
    explicit = os.environ.get("CEC_ARTIFACT_STORE")
    if explicit:
        return canonical(explicit)
    checkout = Path(os.environ.get("CEC_LAB_REPOSITORY", Path(__file__).resolve().parents[1]))
    common = subprocess.run(["git", "rev-parse", "--git-common-dir"], cwd=checkout,
                            check=True, capture_output=True, text=True).stdout.strip()
    git = (checkout / common).resolve()
    need(git.name == ".git", "MAIN_CHECKOUT_UNAVAILABLE")
    return canonical(git.parent / ".local/artifact-store")


@contextlib.contextmanager
def lease(path, wait=False):
    path = canonical(path)
    fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        info = os.fstat(fd)
        need(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
             and not info.st_mode & 0o077 and info.st_nlink == 1, "LOCK_METADATA")
        deadline = time.monotonic() + 60
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if not wait or time.monotonic() >= deadline:
                    raise
                time.sleep(0.05)
        yield
    finally:
        os.close(fd)


class Store:
    def __init__(self, root=None, free_margin=None, create=True):
        self.root = canonical(root if root is not None else resolve_store_root())
        self.margin = int(os.environ.get("CEC_ARTIFACT_FREE_MARGIN_BYTES", str(1024**3))) if free_margin is None else free_margin
        need(self.margin >= 0, "FREE_MARGIN")
        for directory in (self.root, self.root / "objects", self.root / "objects/sha256",
                          self.root / "builds", self.root / "refs", self.root / "journals"):
            if create:
                directory.mkdir(mode=0o700, parents=True, exist_ok=True)
            info = canonical(directory).stat()
            need(stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid()
                 and not info.st_mode & 0o077, "PRIVATE_STORE_REQUIRED")

    def object(self, digest):
        need(isinstance(digest, str) and HEX.fullmatch(digest), "OBJECT_DIGEST")
        return self.root / "objects/sha256" / digest

    def verify(self, digest, size=None, *, deadline=None):
        path = canonical(self.object(digest))
        need(deadline is None or type(deadline) in (int, float), "EXECUTABLE_DEADLINE")
        need(deadline is None or time.monotonic() < deadline, "EXECUTABLE_DEADLINE")
        info = path.lstat()
        need(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
             and stat.S_IMODE(info.st_mode) == 0o500, "READONLY_EXECUTABLE_REQUIRED")
        need(size is None or info.st_size == size, "OBJECT_LENGTH")
        before = execution_image(info)
        # The shared receipt is process-local immutable DATA, never a build or
        # authority decision. Same-inode aliases may reuse the actual read.
        cache = getattr(sys, "_cec_s08_checked_executables", {})
        if not verified_execution(path, digest, before):
            _, info = observe(path, digest, readonly=True, deadline=deadline)
            before = execution_image(info)
        need(execution_image(canonical(path).lstat()) == before, "SOURCE_CHANGED_DURING_READ")
        need(deadline is None or time.monotonic() < deadline, "EXECUTABLE_DEADLINE")
        cache[(str(path), digest)] = before
        sys._cec_s08_checked_executables = cache
        return path

    def import_file(self, source, expected=None):
        """Copy mutable build output once; never link the mutable source."""
        source = canonical(source)
        digest, before = observe(source, expected)
        with lease(self.root / "writer.lock", wait=True):
            destination = self.object(digest)
            if destination.exists():
                self.verify(digest, before.st_size)
                _, after = observe(source, digest)
                need(identity(before) == identity(after) and before.st_ctime_ns == after.st_ctime_ns,
                     "SOURCE_CHANGED_DURING_IMPORT")
                return digest
            fs = os.statvfs(self.root)
            need(fs.f_bavail * fs.f_frsize >= before.st_size + self.margin, "PUBLICATION_FREE_SPACE")
            fd, temporary = tempfile.mkstemp(prefix=".import-", dir=destination.parent)
            try:
                with os.fdopen(fd, "wb") as output, source.open("rb") as input_file:
                    need(identity(os.fstat(input_file.fileno())) == identity(before), "SOURCE_CHANGED_BEFORE_IMPORT")
                    while chunk := input_file.read(1024**2):
                        output.write(chunk)
                    output.flush(); os.fsync(output.fileno())
                os.chmod(temporary, 0o500)
                observe(temporary, digest, readonly=True)
                _, after = observe(source, digest)
                need(identity(before) == identity(after) and before.st_ctime_ns == after.st_ctime_ns,
                     "SOURCE_CHANGED_DURING_IMPORT")
                with open(temporary, "rb") as stream:
                    os.fsync(stream.fileno())
                # link is atomic and never overwrites an existing object.
                os.link(temporary, destination)
                fsync_dir(destination.parent)
            finally:
                if os.path.exists(temporary):
                    os.unlink(temporary)
            return digest

    def materialize(self, digest, destination, size=None):
        destination = canonical(destination)
        with lease(self.root / "writer.lock", wait=True):
            source = self.verify(digest, size)
            parent = destination.parent.stat()
            need(parent.st_uid == os.getuid() and not parent.st_mode & 0o022, "DESTINATION_PARENT")
            need(parent.st_dev == source.stat().st_dev, "HARDLINK_FILESYSTEM_UNSUPPORTED")
            try:
                os.link(source, destination, follow_symlinks=False)
            except OSError as error:
                if error.errno in (18, 95, 1):
                    raise Refused("HARDLINK_FILESYSTEM_UNSUPPORTED") from None
                raise
            fsync_dir(destination.parent)
            observe(destination, digest, readonly=True)
            return destination

    def publish_build(self, roles, provenance, selector=None):
        need(isinstance(roles, dict) and roles, "BUILD_ROLES")
        rows = {}
        for role, source in sorted(roles.items()):
            need(NAME.fullmatch(role), "ROLE_NAME")
            digest = self.import_file(source)
            rows[role] = {"sha256": digest, "bytes": self.verify(digest).stat().st_size}
        build = {"schema": "cec-artifact-build-v1", "roles": rows, "provenance": provenance}
        build_id = hashlib.sha256(encoded(build)).hexdigest()
        with lease(self.root / "writer.lock", wait=True):
            path = self.root / "builds" / (build_id + ".json")
            if path.exists():
                need(read_json(path) == build, "BUILD_MANIFEST_CORRUPT")
            else:
                write_json(path, build)
            if selector:
                need(NAME.fullmatch(selector), "SELECTOR_NAME")
                write_json(self.root / "refs" / (selector + ".json"), {"build_id": build_id}, replace=True)
        return build_id

    def select(self, selection):
        if not HEX.fullmatch(selection):
            need(NAME.fullmatch(selection), "SELECTOR_NAME")
            selection = read_json(self.root / "refs" / (selection + ".json"))["build_id"]
        need(HEX.fullmatch(selection), "BUILD_ID")
        build = read_json(self.root / "builds" / (selection + ".json"))
        need(hashlib.sha256(encoded(build)).hexdigest() == selection
             and build.get("schema") == "cec-artifact-build-v1", "BUILD_MANIFEST_CORRUPT")
        for row in build["roles"].values():
            self.verify(row["sha256"], row["bytes"])
        return selection, build


def process_references(root, inodes=()):
    root = canonical(root)
    owner = os.getuid()
    if _AUDIT_PRIVILEGED:
        os.seteuid(0)
    try:
        return _process_references(root, inodes, owner)
    finally:
        if _AUDIT_PRIVILEGED:
            os.seteuid(owner)


def _process_references(root, inodes, owner):
    """Read kernel references; inaccessible same-owner processes fail closed."""
    inodes = set(inodes)
    active, unknown = [], []
    for proc in Path("/proc").iterdir():
        if not proc.name.isdecimal() or int(proc.name) == os.getpid():
            continue
        try:
            if proc.stat().st_uid not in (owner, 0):
                continue
            fields = (proc / "stat").read_text().rsplit(")", 1)[1].split()
            if fields[0] == "Z":
                continue
            referenced = False
            for name in ("cwd", "exe"):
                target = (proc / name).readlink()
                if target.is_absolute() and (target == root or root in target.parents):
                    referenced = True
                info = (proc / name).stat()
                if (info.st_dev, info.st_ino) in inodes:
                    referenced = True
            for item in (proc / "fd").iterdir():
                try:
                    target = item.readlink()
                    if target.is_absolute() and (target == root or root in target.parents):
                        referenced = True
                    info = item.stat()
                    if (info.st_dev, info.st_ino) in inodes:
                        referenced = True
                except FileNotFoundError:
                    pass
            for line in (proc / "maps").read_text().splitlines():
                parts = line.split(None, 5)
                if len(parts) >= 5:
                    major, minor = (int(value, 16) for value in parts[3].split(":"))
                    if (os.makedev(major, minor), int(parts[4])) in inodes:
                        referenced = True
                if len(parts) == 6 and parts[5].startswith(str(root) + "/"):
                    referenced = True
            if referenced:
                active.append(int(proc.name))
        except (FileNotFoundError, ProcessLookupError):
            pass
        except (PermissionError, OSError):
            unknown.append(int(proc.name))
    return {"active_pids": active, "unreadable_pids": unknown}


def discover(roots):
    """Manifest-only migration authorization; no private state is inventoried."""
    candidates, skipped, references = [], [], []
    for root in roots:
        root = canonical(root)
        for base, directories, filenames in os.walk(root):
            directories[:] = [name for name in directories if not (Path(base) / name).is_symlink()
                              and name not in ("target", ".git", "artifact-store")]
            if "manifest.json" not in filenames:
                continue
            path = Path(base) / "manifest.json"
            try:
                raw = path.read_bytes()
                need(len(raw) <= MAX_JSON, "MANIFEST_BOUND")
                manifest = read_json(path)
                if manifest.get("schema") != "cec-lab-manifest-v0":
                    # Other source/candidate schemas require their own guards.
                    references.append({"manifest": str(path), "classification": "OTHER_SCHEMA_PROTECTED"})
                    continue
                if not manifest.get("binaries"):
                    continue
                digest = hashlib.sha256(raw).hexdigest()
                need((path.parent / "manifest.sha256").read_text().strip() == digest, "MANIFEST_CHECKSUM")
                sentinel = read_json(path.parent / "RUN-SENTINEL.json")
                need(sentinel.get("canonical_path") == str(path.parent)
                     and sentinel.get("run_id") == manifest.get("run_id")
                     and hashlib.sha256((path.parent / "RUN-SENTINEL.json").read_bytes()).hexdigest()
                     == manifest.get("sentinel_sha256"), "RUN_SENTINEL_CONTEXT")
                need((path.parent / "operation.lock").is_file(), "RUN_LEASE_MISSING")
                run_candidates = []
                for role, row in manifest["binaries"].items():
                    relative = Path(row["file"])
                    need(bool(relative.parts) and not relative.is_absolute() and ".." not in relative.parts
                         and relative.parts[0] == "bin" and HEX.fullmatch(row["sha256"]), "BINARY_PATH")
                    binary = canonical(path.parent / relative)
                    info = binary.stat()
                    need(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
                         and stat.S_IMODE(info.st_mode) == 0o500, "BINARY_METADATA")
                    run_candidates.append({"path": str(binary), "run": str(path.parent), "role": role,
                                       "sha256": row["sha256"], "manifest_sha256": digest,
                                       "identity": list(identity(info)), "allocated_bytes": info.st_blocks * 512})
                candidates.extend(run_candidates)
            except (OSError, ValueError, KeyError, TypeError) as error:
                skipped.append({"manifest": str(path), "reason": str(error) if isinstance(error, Refused) else type(error).__name__})
    # Overlapping allowlisted scopes do not duplicate references.
    return list({row["path"]: row for row in candidates}.values()), skipped, references


def approved_roots(roots):
    """CLI migrations are limited to registered CEC local runtime trees."""
    checkout = Path(__file__).resolve().parents[1]
    common = subprocess.run(["git", "rev-parse", "--git-common-dir"], cwd=checkout,
                            check=True, capture_output=True, text=True).stdout.strip()
    main = (checkout / common).resolve().parent
    registered = subprocess.run(["git", "worktree", "list", "--porcelain"], cwd=main,
                                check=True, capture_output=True, text=True).stdout
    allowed = [canonical(main / ".local"), canonical(main.parent / "cec-support/.local")]
    allowed += [canonical(Path(line[9:]) / ".local") for line in registered.splitlines()
                if line.startswith("worktree ")]
    for root in roots:
        path = canonical(root)
        need(any(path == parent or path.is_relative_to(parent) for parent in allowed), "ROOT_NOT_ALLOWLISTED")
    return [canonical(root) for root in roots]


def make_plan(roots, output, store):
    rows, skipped, references = discover(roots)
    verified, cache = [], {}
    for row in rows:
        try:
            with lease(Path(row["run"]) / "operation.lock"):
                info = Path(row["path"]).stat()
                key = (*identity(info), info.st_ctime_ns)
                if key not in cache:
                    cache[key] = observe(row["path"], readonly=True)[0]
                need(cache[key] == row["sha256"], "EXECUTABLE_HASH_MISMATCH")
                need(list(identity(info)) == row["identity"], "CANDIDATE_CHANGED")
                verified.append(row)
        except (OSError, ValueError) as error:
            skipped.append({"path": row["path"], "reason": str(error) if isinstance(error, Refused) else type(error).__name__})
    plan = {"schema": "cec-artifact-migration-v1", "store": str(store.root),
            "roots": [str(canonical(root)) for root in roots], "candidates": verified,
            "skipped": skipped, "protected_references": references}
    write_json(output, plan)
    return {"verified_candidates": len(verified), "distinct_digests": len({row["sha256"] for row in verified}),
            "skipped": len(skipped), "plan": str(output)}


def apply_plan(path, store, limit=None, enforce_scope=False):
    plan = read_json(path)
    need(plan.get("schema") == "cec-artifact-migration-v1" and plan["store"] == str(store.root), "PLAN_STORE")
    if enforce_scope:
        approved_roots(plan["roots"])
    plan_id = hashlib.sha256(encoded(plan)).hexdigest()
    journal = store.root / "journals" / (plan_id + ".jsonl")
    result = {"migrated": 0, "already_shared": 0, "skipped": 0, "released_inode_bytes": 0, "failures": []}
    with lease(store.root / "migration.lock"):
        for row in plan["candidates"]:
            if limit is not None and result["migrated"] >= limit:
                break
            temporary = None
            try:
                run, binary = canonical(row["run"]), canonical(row["path"])
                need(any(run.is_relative_to(canonical(root)) for root in plan["roots"])
                     and binary.is_relative_to(run / "bin"), "PLAN_ALLOWLIST")
                with lease(run / "operation.lock"):
                    need(hashlib.sha256((run / "manifest.json").read_bytes()).hexdigest()
                         == row["manifest_sha256"], "MANIFEST_CHANGED")
                    manifest = read_json(run / "manifest.json")
                    need((run / "manifest.sha256").read_text().strip() == row["manifest_sha256"], "MANIFEST_CHECKSUM")
                    binding = manifest["binaries"].get(row["role"])
                    need(type(binding) is dict, "PLAN_MANIFEST_BINDING")
                    need(canonical(run / binding["file"]) == binary and binding["sha256"] == row["sha256"],
                         "PLAN_MANIFEST_BINDING")
                    sentinel_path = run / "RUN-SENTINEL.json"
                    sentinel = read_json(sentinel_path)
                    need(sentinel.get("canonical_path") == str(run)
                         and sentinel.get("run_id") == manifest.get("run_id")
                         and hashlib.sha256(sentinel_path.read_bytes()).hexdigest() == manifest.get("sentinel_sha256"),
                         "RUN_SENTINEL_CONTEXT")
                    digest, before = observe(binary, row["sha256"], readonly=True)
                    obj = store.object(digest)
                    if obj.exists() and os.path.samestat(obj.stat(), before):
                        store.verify(digest, before.st_size)
                        result["already_shared"] += 1
                        continue
                    need(list(identity(before)) == row["identity"], "CANDIDATE_IDENTITY_CHANGED")
                    refs = process_references(run, [(before.st_dev, before.st_ino)])
                    need(not refs["active_pids"], "ACTIVE_RUN_OR_EXECUTABLE")
                    need(not refs["unreadable_pids"], "PROCESS_VISIBILITY_INCOMPLETE")
                    # Independent publication avoids adopting any mutable alias.
                    digest = store.import_file(binary, digest)
                    temporary = binary.parent / (".artifact-" + plan_id[:16] + "-" + binary.name)
                    if temporary.exists():
                        need(os.path.samefile(temporary, store.verify(digest)), "INTERRUPTED_BINDING_MISMATCH")
                        temporary.unlink()
                    published = store.verify(digest, before.st_size).stat()
                    need((published.st_uid, published.st_gid, stat.S_IMODE(published.st_mode))
                         == (before.st_uid, before.st_gid, stat.S_IMODE(before.st_mode)), "SHARED_METADATA_INCOMPATIBLE")
                    store.materialize(digest, temporary, before.st_size)
                    need(identity(binary.stat()) == identity(before), "CANDIDATE_CHANGED_BEFORE_REPLACE")
                    observe(binary, digest, readonly=True)
                    refs = process_references(run, [(before.st_dev, before.st_ino)])
                    need(not refs["active_pids"] and not refs["unreadable_pids"], "RUN_BECAME_ACTIVE_OR_UNKNOWN")
                    event = {"path": str(binary), "sha256": digest, "old_identity": row["identity"], "stage": "prepared"}
                    journal_append(journal, event)
                    os.replace(temporary, binary); temporary = None
                    fsync_dir(binary.parent)
                    observe(binary, digest, readonly=True)
                    result["migrated"] += 1
                    if before.st_nlink == 1:
                        result["released_inode_bytes"] += before.st_blocks * 512
                    event["stage"] = "replaced"
                    journal_append(journal, event)
            except (OSError, ValueError) as error:
                result["skipped"] += 1
                result["failures"].append({"path": row["path"], "reason": str(error) if isinstance(error, Refused) else type(error).__name__})
            finally:
                if temporary is not None and temporary.exists():
                    temporary.unlink()
        fsync_dir(store.root / "journals")
    result["journal"] = str(journal)
    return result


def cached_storage(roots):
    """Advisory accounting only; caller supplies the separately reviewed caches."""
    seen, rows = set(), []
    for root in dict.fromkeys(canonical(path) for path in roots):
        need(root.is_dir(), "CACHE_ROOT_DIRECTORY")
        allocated = apparent = files = 0
        for base, directories, names in os.walk(root, onerror=lambda error: (_ for _ in ()).throw(error)):
            directories[:] = [name for name in directories if not (Path(base) / name).is_symlink()]
            for name in names:
                info = (Path(base) / name).lstat()
                if not stat.S_ISREG(info.st_mode) or (info.st_dev, info.st_ino) in seen:
                    continue
                seen.add((info.st_dev, info.st_ino))
                allocated += info.st_blocks * 512; apparent += info.st_size; files += 1
        rows.append({"root": str(root), "allocated_unique_inode_bytes": allocated,
                     "apparent_unique_inode_bytes": apparent, "files": files})
    budget = int(os.environ.get("CEC_CACHE_BUDGET_BYTES", str(160 * 1024**3)))
    need(budget >= 0, "CACHE_BUDGET")
    total = sum(row["allocated_unique_inode_bytes"] for row in rows)
    return {"roots": rows, "allocated_unique_inode_bytes": total if roots else None,
            "advisory_budget_bytes": budget, "over_advisory_budget": total > budget if roots else None,
            "collection_enabled": False}


def inspect_store(store, cache_roots=()):
    rows, seen = [], set()
    allocated = 0
    for path in sorted((store.root / "objects/sha256").iterdir()):
        if not HEX.fullmatch(path.name):
            continue
        path = store.verify(path.name)
        info = path.stat()
        rows.append({"sha256": path.name, "bytes": info.st_size, "links": info.st_nlink})
        if (info.st_dev, info.st_ino) not in seen:
            allocated += info.st_blocks * 512; seen.add((info.st_dev, info.st_ino))
    # Validate small build/reference metadata against the objects already verified
    # above, rather than rehashing the same payload for every retained build.
    objects = {row["sha256"]: row["bytes"] for row in rows}
    builds, pinned = set(), set()
    unknown = False
    for path in (store.root / "builds").glob("*.json"):
        try:
            build = read_json(path)
            need(HEX.fullmatch(path.stem) and hashlib.sha256(encoded(build)).hexdigest() == path.stem
                 and build.get("schema") == "cec-artifact-build-v1", "BUILD_MANIFEST_CORRUPT")
            need(isinstance(build["roles"], dict) and build["roles"], "BUILD_ROLES")
            for role, row in build["roles"].items():
                need(NAME.fullmatch(role) and isinstance(row, dict)
                     and isinstance(row.get("sha256"), str) and HEX.fullmatch(row["sha256"])
                     and type(row.get("bytes")) is int and row["bytes"] >= 0
                     and row["sha256"] in objects and objects[row["sha256"]] == row["bytes"], "BUILD_OBJECT_BINDING")
                pinned.add(row["sha256"])
            builds.add(path.stem)
        except (OSError, ValueError, KeyError, TypeError):
            unknown = True
    selectors = 0
    for path in (store.root / "refs").glob("*.json"):
        try:
            need(NAME.fullmatch(path.stem) and read_json(path)["build_id"] in builds, "SELECTOR_BUILD")
            selectors += 1
        except (OSError, ValueError, KeyError, TypeError):
            unknown = True
    usage = process_references(store.root, seen)
    budget = int(os.environ.get("CEC_ARTIFACT_BUDGET_BYTES", str(128 * 1024**3)))
    need(budget >= 0, "ARTIFACT_BUDGET")
    return {"store": str(store.root), "objects": rows, "unique_payload_bytes": sum(row["bytes"] for row in rows),
            "unique_inode_allocated_bytes": allocated, "shared_references": sum(row["links"] - 1 for row in rows),
            "protected_builds": len(builds), "selectors": selectors, "build_pinned_digests": sorted(pinned),
            "unknown_build_references": unknown, "process_visibility_complete": not usage["unreadable_pids"],
            "observed_active_processes": len(usage["active_pids"]),
            "active_processes": len(usage["active_pids"]) if not usage["unreadable_pids"] else None,
            "advisory_budget_bytes": budget, "over_advisory_budget": allocated > budget,
            "caches": cached_storage(cache_roots),
            "free_bytes": os.statvfs(store.root).f_bavail * os.statvfs(store.root).f_frsize}


def gc_dry_run(store, roots):
    candidates, skipped, other = discover(roots)
    report = inspect_store(store)
    pinned = {row["sha256"] for row in candidates} | set(report["build_pinned_digests"])
    unknown = bool(skipped or other or report["unknown_build_references"]
                   or not report["process_visibility_complete"])
    # Scope completeness is deliberately not inferred from a directory census:
    # support candidate locks may refer to bytes outside supplied roots.
    return {"command": "gc-dry-run", "collection_enabled": False,
            "scope_complete": False, "unknown_references": unknown,
            "retained_objects": len(report["objects"]), "explicit_pinned_digests": len(pinned),
            "active_processes": report["active_processes"],
            "observed_active_processes": report["observed_active_processes"],
            "process_visibility_complete": report["process_visibility_complete"], "eligible_for_deletion": [],
            "reason": "UNIQUE_HISTORY_RETAINED_AND_REFERENCE_SCOPE_REQUIRES_REVIEW"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--store", type=Path)
    commands = parser.add_subparsers(dest="command", required=True)
    publish = commands.add_parser("publish")
    publish.add_argument("--role", action="append", required=True, help="role=/stable/output")
    publish.add_argument("--provenance", type=Path, required=True)
    publish.add_argument("--selector")
    select = commands.add_parser("select"); select.add_argument("build")
    materialize = commands.add_parser("materialize")
    materialize.add_argument("build"); materialize.add_argument("role"); materialize.add_argument("destination", type=Path)
    inspect = commands.add_parser("inspect")
    inspect.add_argument("--cache-root", type=Path, action="append", default=[])
    verify = commands.add_parser("verify"); verify.add_argument("digest")
    plan = commands.add_parser("plan"); plan.add_argument("--root", type=Path, action="append", required=True)
    plan.add_argument("--output", type=Path, required=True)
    apply = commands.add_parser("apply"); apply.add_argument("plan", type=Path); apply.add_argument("--limit", type=int)
    gc = commands.add_parser("gc-dry-run"); gc.add_argument("--root", type=Path, action="append", required=True)
    args = parser.parse_args(); os.umask(0o077)
    try:
        global _AUDIT_PRIVILEGED
        if os.getuid() == 0:
            # sudo execution needs privilege only for /proc census. All locks,
            # objects and run replacements are created as the original owner.
            need(args.command == "apply" and args.store is not None, "SUDO_ONLY_FOR_SCOPED_APPLY")
            owner = int(os.environ.get("SUDO_UID", "0"))
            group = int(os.environ.get("SUDO_GID", "0"))
            need(owner > 0 and canonical(args.store).stat().st_uid == owner, "SUDO_OWNER_BINDING")
            os.setgroups([])
            os.setresgid(group, group, 0)
            os.setresuid(owner, owner, 0)
            _AUDIT_PRIVILEGED = True
        store = Store(args.store, create=args.command not in ("select", "inspect", "verify", "gc-dry-run"))
        if args.command == "publish":
            roles = dict(item.split("=", 1) for item in args.role)
            need(len(roles) == len(args.role), "DUPLICATE_ROLE")
            result = {"build_id": store.publish_build(roles, read_json(args.provenance), args.selector)}
        elif args.command == "select":
            build_id, build = store.select(args.build); result = {"build_id": build_id, **build}
        elif args.command == "materialize":
            build_id, build = store.select(args.build)
            row = build["roles"][args.role]
            result = {"build_id": build_id, "path": str(store.materialize(row["sha256"], args.destination, row["bytes"]))}
        elif args.command == "inspect":
            result = inspect_store(store, args.cache_root)
        elif args.command == "verify":
            result = {"status": "PASS", "path": str(store.verify(args.digest))}
        elif args.command == "plan":
            result = make_plan(approved_roots(args.root), args.output, store)
        elif args.command == "apply":
            result = apply_plan(args.plan, store, args.limit, enforce_scope=True)
        else:
            result = gc_dry_run(store, args.root)
        print(json.dumps(result, sort_keys=True)); return 0
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as error:
        print(json.dumps({"status": "FAIL", "error": str(error) if isinstance(error, Refused) else type(error).__name__})); return 1


if __name__ == "__main__":
    raise SystemExit(main())
