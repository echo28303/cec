#!/usr/bin/env python3
"""Run one already-compiled native quote caller in an isolated Linux netns."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import stat
import subprocess
import time


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def retained_inventory(paths):
    result = {}
    for path in paths:
        if not path.is_absolute() or path.resolve(strict=True) != path:
            raise ValueError("retained file must have its exact canonical path")
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid():
            raise ValueError("retained entry must be a regular owner file")
        result[path] = (
            info.st_dev, info.st_ino, info.st_uid, info.st_gid, info.st_mode,
            info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns,
            digest(path) if info.st_size <= 2 * 1024 * 1024 else None,
        )
    return result


def verify_network(trace, output):
    source = re.search(r"^selected source 127\.0\.0\.1:(\d+) signer ", output, re.M)
    if source is None:
        raise ValueError("missing selected source evidence")
    expected = int(source.group(1))
    connects = []
    for line in trace.read_text().splitlines():
        if re.search(r"\bsocket\(AF_INET", line) and not re.search(
            r"\bsocket\(AF_INET, SOCK_STREAM(?:\|[^,]+)?, IPPROTO_(?:IP|TCP)\)", line,
        ):
            raise ValueError("unexpected internet socket family or protocol")
        if re.search(r"\bconnect\(", line):
            match = re.search(r'sa_family=AF_INET, sin_port=htons\((\d+)\).*"127\.0\.0\.1"', line)
            if match is None:
                raise ValueError("unexpected connect family or destination")
            connects.append(int(match.group(1)))
        if re.search(r"\b(?:sendto|sendmsg)\(", line) and "sa_family=" in line:
            raise ValueError("unexpected unconnected send")
    if connects != [expected] * 8:
        raise ValueError("unexpected connect count or source port")
    return expected, len(connects)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--executable", type=Path, required=True)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--preserve-file", type=Path, action="append", default=[])
    args = parser.parse_args()
    executable = args.executable
    if not executable.is_absolute() or executable.resolve(strict=True) != executable:
        parser.error("supply the absolute canonical executable")
    if not executable.is_file() or not os.access(executable, os.X_OK):
        parser.error("the selected input must be executable")
    if not re.fullmatch(r"[0-9a-f]{64}", args.sha256) or digest(executable) != args.sha256:
        parser.error("the selected executable SHA-256 differs")
    output = args.output
    if not output.is_absolute() or not output.is_relative_to("/dev/shm"):
        parser.error("output must be an absent absolute directory under /dev/shm")
    if output.parent.resolve(strict=True) != output.parent or os.path.lexists(output):
        parser.error("output requires a canonical parent and an absent directory")
    before = retained_inventory(args.preserve_file)
    os.umask(0o077)
    output.mkdir(mode=0o700)
    trace = output / "network.trace"
    inside = (
        'ip link set lo up\n'
        'exec strace -f -qq -s 0 -e trace=network -o "$1" -- "$2" host "$3" "$4"'
    )
    host_inode = Path("/proc/thread-self/ns/net").stat().st_ino
    command = [
        "unshare", "--user", "--map-root-user", "--net", "--fork", "--kill-child",
        "/bin/sh", "-eu", "-c", inside, "s08-fixture", str(trace), str(executable),
        str(output / "fixture"), str(host_inode),
    ]
    started = time.monotonic()
    with (output / "host.stdout").open("xb") as stdout, (output / "host.stderr").open("xb") as stderr:
        process = subprocess.Popen(
            command, stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr,
            env={"PATH": "/usr/sbin:/usr/bin", "LANG": "C", "LC_ALL": "C"},
            start_new_session=True,
        )
        try:
            status = process.wait(timeout=120)
        finally:
            if process.poll() is None:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait()
    elapsed = time.monotonic() - started
    if retained_inventory(args.preserve_file) != before:
        raise RuntimeError("retained input inventory changed")
    if status != 0:
        raise RuntimeError(f"native quote caller exited {status}; review private host.stderr")
    if digest(executable) != args.sha256:
        raise RuntimeError("the executable changed during the run")
    host = (output / "host.stdout").read_text()
    port, connects = verify_network(trace, host)
    (output / "result.json").write_text(json.dumps({
        "executable_sha256": args.sha256,
        "source_endpoint": f"127.0.0.1:{port}",
        "selected_connects": connects,
        "other_connects": 0,
        "retained_files_identical": len(before),
        "elapsed_seconds": round(elapsed, 3),
    }, sort_keys=True) + "\n")
    print(host, end="")
    print(f"socket trace PASS, {connects} selected connects; {len(before)} retained files unchanged")


if __name__ == "__main__":
    main()
