#!/usr/bin/env python3
"""Test-only S05 observer confinement; no host-directory read mounts.

The trusted controller writes this manifest independently of the protected package.
Every read mount names one regular file and its SHA-256; the program and probe are
selected from those pins. Socket mounts name their exact inode and provider pins
(the reader still authenticates the protocol). Only /viewer is writable. `run`
and every restart reconstruct the same boundary and recheck all source identities.

CLI: check|preflight|run --manifest FILE [-- OBSERVER_ARGUMENTS ...]
Python: load_manifest(path), check(manifest), preflight(manifest),
        run(manifest, arguments, input_bytes=None, timeout_seconds=None).
"""
from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import signal
import stat
import subprocess
import sys

VERSION = 1
BWRAP = "/usr/bin/bwrap"
MAX_MANIFEST_BYTES = 8 * 1024 * 1024
MAX_INPUT_BYTES = 8 * 1024 * 1024
MAX_OUTPUT_BYTES = 32 * 1024 * 1024
MAX_TIMEOUT_SECONDS = 7200
ROLES = {"observer", "helper", "runtime", "probe", "package", "recipient",
         "cache_key", "public", "history"}
SHA256 = re.compile(r"[0-9a-f]{64}\Z")
ENV_NAME = re.compile(r"CEC_[A-Z0-9_]+\Z")


class Refusal(ValueError):
    pass


def _require(condition, message):
    if not condition:
        raise Refusal(message)


def _keys(value, required, optional=()):
    _require(isinstance(value, dict), "expected an object")
    _require(set(required) <= set(value) <= set(required) | set(optional),
             "missing or unknown manifest fields")


def _path(value):
    _require(isinstance(value, str) and value.startswith("/") and not value.startswith("//") and "\x00" not in value,
             "paths must be absolute and NUL-free")
    _require(str(PurePosixPath(value)) == value and ".." not in PurePosixPath(value).parts,
             "paths must be normalized")
    return value


def _within(path, ancestor):
    return path == ancestor or path.startswith(ancestor.rstrip("/") + "/")


def _sha(fd):
    os.lseek(fd, 0, os.SEEK_SET)
    digest = hashlib.sha256()
    while chunk := os.read(fd, 1024 * 1024):
        digest.update(chunk)
    os.lseek(fd, 0, os.SEEK_SET)
    return digest.hexdigest()


def _regular_pin(row):
    _keys(row, {"source", "destination", "sha256", "role"})
    source, destination = _path(row["source"]), _path(row["destination"])
    _require(isinstance(row["role"], str) and row["role"] in ROLES, "unsupported file role")
    _require(isinstance(row["sha256"], str) and SHA256.fullmatch(row["sha256"]),
             "invalid SHA-256 pin")
    _require(str(Path(source).resolve(strict=True)) == source,
             "source must be a canonical file path, without symlink ancestors")
    fd = os.open(source, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        _require(stat.S_ISREG(info.st_mode), "read mounts must be individual regular files")
        _require(_sha(fd) == row["sha256"], "read-file SHA-256 mismatch")
        if row["role"] in {"package", "recipient", "cache_key"}:
            _require(info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o600 and
                     info.st_nlink == 1, "private input must be caller-owned mode 0600, single link")
        if row["role"] in {"observer", "helper", "probe"}:
            _require(info.st_mode & 0o111 != 0, "selected executable is not executable")
        return fd, destination
    except BaseException:
        os.close(fd)
        raise


def load_manifest(path):
    with open(path, "rb") as source:
        raw = source.read(MAX_MANIFEST_BYTES + 1)
    _require(len(raw) <= MAX_MANIFEST_BYTES, "manifest too large")
    # Duplicate JSON keys are refused rather than silently replacing trusted pins.
    def pairs(items):
        result = {}
        for key, value in items:
            _require(key not in result, "duplicate manifest key")
            result[key] = value
        return result
    return json.loads(raw, object_pairs_hook=pairs)


@contextlib.contextmanager
def _selection(manifest):
    """Hold checked inodes open through bwrap's bind operation (no path-swap gap)."""
    _keys(manifest, {"version", "bwrap_sha256", "program", "files", "cache",
                     "sockets", "denied", "timeout_seconds"}, {"environment"})
    _require(manifest["version"] == VERSION, "unsupported sandbox manifest version")
    _require(type(manifest["timeout_seconds"]) is int and
             1 <= manifest["timeout_seconds"] <= MAX_TIMEOUT_SECONDS, "invalid timeout")
    files = manifest["files"]
    _require(isinstance(files, list) and 1 <= len(files) <= 16384, "invalid file count")
    sockets = manifest["sockets"]
    _require(isinstance(sockets, list) and len(sockets) <= 16, "invalid socket count")
    program = _path(manifest["program"])
    denied = manifest["denied"]
    _keys(denied, {"root", "owner", "catalog", "recovery"}, {"extra"})
    denied_paths = []
    for category, paths in denied.items():
        _require(isinstance(paths, list) and 1 <= len(paths) <= 64,
                 "each denied category needs explicit known host paths")
        for path in paths:
            path = _path(path)
            _require(path != "/" and os.path.lexists(path), "denied host path must exist")
            denied_paths.append(path)
    _keys(manifest["cache"], {"source", "destination"})
    cache = manifest["cache"]
    cache_source = _path(cache["source"])
    _require(cache["destination"] == "/viewer", "cache destination must be /viewer")
    _require(str(Path(cache_source).resolve(strict=True)) == cache_source,
             "cache source must be canonical")
    _require(all(not _within(p, cache_source) and not _within(cache_source, p)
                 for p in denied_paths), "cache overlaps private denied state")
    _require(Path(cache_source).name not in {".local", "fixture-input", "r1", "r2", "cec"},
             "cache must be a dedicated viewer directory")
    env = manifest.get("environment", {})
    _require(isinstance(env, dict) and len(env) <= 32, "invalid explicit environment")
    for name, value in env.items():
        _require((ENV_NAME.fullmatch(name) or
                  (name == "RAYON_NUM_THREADS" and value in {str(n) for n in range(1, 17)}))
                 and isinstance(value, str) and
                 len(value) <= 4096 and "\x00" not in value,
                 "only explicit bounded observer environment values are allowed")
    held = []
    try:
        bwrap_fd, _ = _regular_pin({"source": BWRAP, "destination": "/bwrap",
                                  "sha256": manifest["bwrap_sha256"], "role": "helper"})
        held.append(bwrap_fd)
        launcher = os.fstat(bwrap_fd)
        _require(launcher.st_uid == 0 and not launcher.st_mode & 0o022,
                 "system bwrap must be root-owned and not group/world writable")
        destinations = set()
        file_mounts = []
        role_paths = {role: [] for role in ROLES}
        for row in files:
            fd, destination = _regular_pin(row)
            held.append(fd)
            _require(not any(_within(destination, root) for root in
                             ("/viewer", "/proc", "/dev", "/sockets")), "reserved mount destination")
            _require(not any(_within(destination, p) for p in denied_paths),
                     "file destination exposes a denied private path")
            _require(destination not in destinations and destination != "/",
                     "duplicate or root mount destination")
            _require(not any(_within(row["source"], p) for p in denied_paths),
                     "read source exposes private denied state")
            _require(not _within(row["source"], cache_source),
                     "read-only sources must not come from the writable cache")
            destinations.add(destination)
            role_paths[row["role"]].append(destination)
            file_mounts.append((fd, destination))
        for role in ("observer", "probe", "package", "recipient", "cache_key"):
            _require(len(role_paths[role]) == 1, f"exactly one {role} file is required")
        _require(program == role_paths["observer"][0], "program is not the independent observer pin")
        _require(role_paths["public"] and role_paths["helper"],
                 "independent public and helper pins are required")
        # No mount may contain another file destination; even virtual nesting must
        # not turn an intended regular-file mount into an ancestor mount.
        _require(not any(str(parent) in destinations for destination in destinations
                         for parent in PurePosixPath(destination).parents),
                 "nested file destinations")
        cache_fd = os.open(cache_source, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW)
        held.append(cache_fd)
        cache_info = os.fstat(cache_fd)
        _require(cache_info.st_uid == os.getuid() and stat.S_IMODE(cache_info.st_mode) == 0o700,
                 "viewer cache must be owned by the caller and mode 0700")
        socket_mounts, socket_identities = [], set()
        for row in sockets:
            _keys(row, {"source", "destination", "device", "inode", "uid", "role",
                        "domain", "service", "public_key"})
            source, destination = _path(row["source"]), _path(row["destination"])
            _require(str(Path(source).resolve(strict=True)) == source,
                     "socket source must be canonical")
            _require(destination.startswith("/sockets/") and len(PurePosixPath(destination).parts) == 3 and
                     len(destination.encode()) <= 107,
                     "socket aliases must be bounded paths below /sockets")
            _require(destination not in destinations, "duplicate socket destination")
            _require(not any(_within(source, p) for p in denied_paths),
                     "socket source exposes denied private IPC")
            _require(all(type(row[k]) is int and row[k] >= 0 for k in ("device", "inode", "uid")),
                     "invalid socket inode pin")
            for key in ("role", "domain", "service", "public_key"):
                _require(isinstance(row[key], str) and 1 <= len(row[key]) <= 512 and
                         "\x00" not in row[key], "missing endpoint identity")
            _require(SHA256.fullmatch(row["public_key"]), "provider public key must be 32-byte hex")
            identity = tuple(row[k] for k in ("role", "domain", "service", "public_key"))
            _require(identity not in socket_identities, "duplicate provider endpoint identity")
            socket_identities.add(identity)
            fd = os.open(source, os.O_PATH | os.O_CLOEXEC | os.O_NOFOLLOW)
            held.append(fd)
            info = os.fstat(fd)
            _require(stat.S_ISSOCK(info.st_mode) and
                     (info.st_dev, info.st_ino, info.st_uid) ==
                     (row["device"], row["inode"], row["uid"]) and
                     info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o600,
                     "socket identity, ownership or mode changed")
            destinations.add(destination)
            socket_mounts.append((fd, destination))
        yield {"fds": held, "bwrap_fd": bwrap_fd, "files": file_mounts,
               "sockets": socket_mounts, "cache_fd": cache_fd, "roles": role_paths,
               "denied": denied_paths, "environment": env, "program": program,
               "timeout": manifest["timeout_seconds"]}
    finally:
        for fd in held:
            os.close(fd)


def _command(selected, program, arguments):
    command = [BWRAP, "--unshare-user", "--unshare-pid", "--unshare-net",
               "--unshare-ipc", "--unshare-uts", "--die-with-parent", "--new-session",
               "--cap-drop", "ALL", "--clearenv", "--proc", "/proc",
               "--perms", "0700", "--dir", "/sockets",
               "--dev-bind", "/dev/null", "/dev/null",
               "--dev-bind", "/dev/urandom", "/dev/urandom", "--remount-ro", "/dev/urandom",
               "--setenv", "HOME", "/viewer", "--setenv", "TMPDIR", "/viewer",
               "--setenv", "PATH", "/app", "--setenv", "LANG", "C",
               "--setenv", "LC_ALL", "C"]
    for name, value in sorted(selected["environment"].items()):
        command += ["--setenv", name, value]
    # The observer's private-file readers require canonical immediate parents
    # owned by its effective UID, mode0700. Apply the same simple rule to every
    # virtual file ancestor, including public config/control locations, rather
    # than relaxing those guards or adding more manifest roles.
    directories = {str(parent) for _, path in selected["files"]
                   for parent in PurePosixPath(path).parents if str(parent) != "/"}
    for directory in sorted(directories, key=lambda path: (path.count("/"), path)):
        command += ["--perms", "0700", "--dir", directory]
    for fd, destination in selected["files"] + selected["sockets"]:
        command += ["--ro-bind-fd", str(fd), destination]
    command += ["--bind-fd", str(selected["cache_fd"]), "/viewer",
                "--chmod", "0700", "/", "--remount-ro", "/proc",
                "--remount-ro", "/", "--chdir", "/viewer",
                "--", program, *arguments]
    return command


def _execute(selected, program, arguments, input_bytes=None, timeout_seconds=None):
    _require(all(isinstance(a, str) and "\x00" not in a for a in arguments), "invalid arguments")
    _require(input_bytes is None or
             (isinstance(input_bytes, bytes) and len(input_bytes) <= MAX_INPUT_BYTES), "input too large")
    timeout = selected["timeout"] if timeout_seconds is None else timeout_seconds
    _require(type(timeout) in (int, float) and 0 < timeout <= selected["timeout"],
             "operation timeout exceeds selected parent budget")
    command = _command(selected, program, arguments)
    # Only verified mount FDs are inherited by bwrap. It closes them before exec;
    # preflight verifies the observer sees no extra descriptors. The root-owned
    # system launcher is rechecked at exec; its verification FD is not inherited.
    launcher = os.stat(BWRAP, follow_symlinks=False)
    checked_launcher = os.fstat(selected["bwrap_fd"])
    _require((launcher.st_dev, launcher.st_ino, launcher.st_mtime_ns, launcher.st_size) ==
             (checked_launcher.st_dev, checked_launcher.st_ino,
              checked_launcher.st_mtime_ns, checked_launcher.st_size), "system launcher changed")
    mount_fds = tuple(fd for fd in selected["fds"] if fd != selected["bwrap_fd"])
    process = subprocess.Popen(command,
                               stdin=subprocess.PIPE if input_bytes is not None else subprocess.DEVNULL,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, env={},
                               close_fds=True, pass_fds=mount_fds, start_new_session=True)
    try:
        stdout, stderr = process.communicate(input_bytes, timeout=timeout)
    except BaseException:
        os.killpg(process.pid, signal.SIGKILL)
        process.communicate()
        raise
    _require(len(stdout) <= MAX_OUTPUT_BYTES and len(stderr) <= MAX_OUTPUT_BYTES,
             "sandbox output limit exceeded")
    return subprocess.CompletedProcess(command, process.returncode, stdout, stderr)


def check(manifest):
    with _selection(manifest) as selected:
        return {"version": VERSION, "files": len(selected["files"]),
                "sockets": len(selected["sockets"]), "program": selected["program"],
                "writable": "/viewer"}


def run(manifest, arguments=(), *, input_bytes=None, timeout_seconds=None):
    """One observer invocation; use this same function when reopening its cache."""
    with _selection(manifest) as selected:
        return _execute(selected, selected["program"], list(arguments), input_bytes, timeout_seconds)


PROBE = r'''
set -eu
probe=/viewer/$1; shift
fail() { printf '%s\n' "$1" >&2; exit 41; }
count=$1; shift
while [ "$count" -gt 0 ]; do
    [ ! -e "$1" ] && [ ! -L "$1" ] || fail 'private path or process alias is visible'
    shift; count=$((count - 1))
done
count=$1; shift
while [ "$count" -gt 0 ]; do
    [ -f "$1" ] && [ -r "$1" ] || fail 'approved input unavailable'
    shift; count=$((count - 1))
done
count=$1; shift
while [ "$count" -gt 0 ]; do
    [ -x "$1" ] || fail 'approved executable unavailable'
    shift; count=$((count - 1))
done
for path do [ -S "$path" ] || fail 'approved socket alias unavailable'; done
for fd in /proc/self/fd/*; do
    case "$fd" in /proc/self/fd/0|/proc/self/fd/1|/proc/self/fd/2) ;;
    *) [ ! -e "$fd" ] || fail 'unneeded inherited descriptor';;
    esac
done
[ "${HOME-}" = /viewer ] && [ "${TMPDIR-}" = /viewer ] || fail 'uncleared environment'
[ -z "${W03_SANDBOX_SECRET_CANARY-}" ] || fail 'ambient secret environment survived'
[ -r /proc/self/status ] && [ ! -w /proc/sysrq-trigger ] || fail 'private proc unavailable'
visible=0
for path in /proc/[0-9]*; do visible=$((visible + 1)); done
[ "$visible" -le 3 ] && [ "$$" -le 4 ] || fail 'host processes visible in proc'
[ ! -w / ] || fail 'root filesystem is writable'
[ ! -w /app ] || fail 'application directory is writable'
(set -C; : >"$probe") || fail 'private cache is not writable'
[ -f "$probe" ] || fail 'cache creation failed'
# Shell has no external rm executable in this boundary; the trusted parent removes
# this zero-byte preflight-only file after checking its exact private basename.
printf 'S05 observer sandbox isolation PASS\n'
'''


def preflight(manifest):
    """Probe the selected boundary twice, including restart and parent-FD denial.

    Protocol authentication/connection is the reader's separate pre-payment gate;
    this probe establishes exact socket inode visibility, not protocol trust.
    """
    with _selection(manifest) as selected:
        denied = list(selected["denied"])
        # Host process-root/cwd and namespace-local root aliases must not reopen
        # any original private path. Collision with a small namespace PID cannot
        # create a false pass: the same private leaf is checked below that alias.
        aliases = {"/proc/self/root", "/proc/1/root"}
        for pid in (os.getpid(), os.getppid()):
            aliases |= {f"/proc/{pid}/root", f"/proc/{pid}/cwd"}
        denied += [alias + path for alias in sorted(aliases) for path in selected["denied"]]
        readable = [p for _, p in selected["files"]]
        executable = sum((selected["roles"][r] for r in ("observer", "helper", "probe")), [])
        args = [str(len(denied)), *denied,
                str(len(readable)), *readable, str(len(executable)), *executable,
                *(p for _, p in selected["sockets"])]
        # Deliberately open an unrelated private root descriptor and make it
        # inheritable. The launcher must still close it. No secret bytes are read.
        private_fd = os.open(selected["denied"][0], os.O_PATH | os.O_CLOEXEC)
        try:
            os.set_inheritable(private_fd, True)
            for _ in range(2):
                name = ".sandbox-probe-" + os.urandom(16).hex()
                try:
                    result = _execute(selected, selected["roles"]["probe"][0],
                                      ["-c", PROBE, "s05-observer-isolation", name, *args],
                                      timeout_seconds=min(30, selected["timeout"]))
                    if result.returncode:
                        raise Refusal("actual isolation probe failed: " +
                                      result.stderr.decode("utf-8", "replace").strip())
                finally:
                    try:
                        info = os.stat(name, dir_fd=selected["cache_fd"], follow_symlinks=False)
                    except FileNotFoundError:
                        pass
                    else:
                        _require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and
                                 info.st_size == 0, "preflight marker changed; retained")
                        os.unlink(name, dir_fd=selected["cache_fd"])
        finally:
            os.close(private_fd)
        return {"status": "PASS", "isolation": "PASS", "restart": "PASS", "denied_paths": len(denied),
                "readable_files": len(readable), "socket_aliases": len(selected["sockets"]),
                "socket_protocol_authentication": "NOT_RUN"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("check", "preflight", "run"))
    parser.add_argument("--manifest", required=True)
    raw = sys.argv[1:]
    arguments = []
    if "--" in raw:
        boundary = raw.index("--")
        raw, arguments = raw[:boundary], raw[boundary + 1:]
    options = parser.parse_args(raw)
    _require(options.action == "run" or not arguments, "arguments are only allowed for run")
    manifest = load_manifest(options.manifest)
    if options.action == "check":
        print(json.dumps(check(manifest), sort_keys=True))
    elif options.action == "preflight":
        print(json.dumps(preflight(manifest), sort_keys=True))
    else:
        result = run(manifest, arguments)
        sys.stdout.buffer.write(result.stdout)
        sys.stderr.buffer.write(result.stderr)
        return result.returncode
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (Refusal, OSError, json.JSONDecodeError, subprocess.TimeoutExpired) as error:
        print(f"observer sandbox refused: {error}", file=sys.stderr)
        raise SystemExit(2)
