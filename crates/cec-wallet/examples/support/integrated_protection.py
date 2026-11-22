#!/usr/bin/env python3
"""Run the S16 normal host against the elapsed retention term of the stopped S04 original."""

import argparse
import hashlib
import json
import os
import shutil
from pathlib import Path
import stat
import subprocess
import tempfile
import time


SOURCE = Path(__file__).resolve().parents[4]
RETAINED = Path("/dev/shm/cec-w21-s04-r1")
S04 = SOURCE.parent / "evidence/s04-protection-repair-v1"
SELECTION_SHA = "2d9b7170b532a8399818a2978c98e2755d9d6f0b06820a5117c4e492b0565d59"
COLD_SHA = "90fcdb7eb69dcc846f719fa2a8cc75a4585b46d395764584e15b2dc4cd2516fc"
INPUTS = (
    "clock", "custody/p", "funding-origin", "local-authorization.json",
    "native/blocks", "native/independent-pin-3.json", "owner-p.json",
    "p", "profile", "protected-worker", "provider-setup-inputs",
    "provider-setup-plan", "q", "r", "runtime-captures", "s04-cold.json",
    "s04-fixture-original-intent", "s04-maintainer-key",
    "s04-sender-cut.lock", "service-a", "service-b", "domain-a", "domain-b",
    "session-a", "session-b", "session-c", "setup-p", "w",
)


def digest(path):
    with path.open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


def record(path, payload):
    with path.open("x") as handle:
        json.dump(payload, handle, indent=2)
        handle.write("\n")


def inventory(root):
    rows = {}
    for path in sorted(root.rglob("*")):
        meta = path.lstat()
        assert stat.S_ISDIR(meta.st_mode) or stat.S_ISREG(meta.st_mode)
        rows[str(path.relative_to(root))] = (
            meta.st_mode, meta.st_uid, meta.st_dev, meta.st_ino, meta.st_nlink,
            meta.st_size, meta.st_mtime_ns, meta.st_ctime_ns,
        )
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage", type=Path)
    parser.add_argument("--binary", required=True, type=Path)
    parser.add_argument("--sha256", required=True)
    args = parser.parse_args()
    os.umask(0o077)
    binary = args.binary.resolve(strict=True)
    mode = binary.stat()
    assert (stat.S_ISREG(mode.st_mode) and mode.st_uid == os.getuid()
            and mode.st_mode & 0o100 and mode.st_mode & 0o7222 == 0)
    assert digest(binary) == args.sha256
    source_selection = S04 / "fixture-selection-resume-v6-v1.json"
    assert digest(source_selection) == SELECTION_SHA
    selected = json.loads(source_selection.read_text())
    assert selected["fixture"] == str(RETAINED)
    assert digest(RETAINED / "s04-cold.json") == COLD_SHA
    assert json.loads((S04 / "fixture-result-resume-v6-v1.json").read_text())["exit_code"] == 0
    pins = S04 / "fixture-stopped-v6-pre-resume-pins.json"
    assert digest(pins) == selected["stopped_pins_sha256_hex"]
    original = json.loads(pins.read_text())["s04-fixture-original-intent"]["sha256"]
    assert digest(RETAINED / "s04-fixture-original-intent") == original
    assert digest(RETAINED / "funding-origin") == selected["funding_origin_sha256_hex"]
    assert RETAINED.resolve(strict=True) == RETAINED
    historical = inventory(RETAINED)
    loss_trigger = RETAINED / "s04-copy-repair"
    loss_trigger_before = digest(loss_trigger)
    retained_pins = {
        name: digest(RETAINED / name)
        for name in (
            "funding-origin", "clock", "local-authorization.json",
            "native/independent-pin-3.json", "provider-setup-plan",
            "s04-cold.json", "s04-fixture-original-intent",
            "custody/p/account/keyring/current-head",
        )
    }
    assert not args.stage.resolve().is_relative_to(RETAINED)
    args.stage.mkdir(mode=0o700, parents=True)
    stage = args.stage.resolve(strict=True)

    with tempfile.TemporaryDirectory(prefix="cec-s16-protection-", dir="/dev/shm") as temporary:
        copy = Path(temporary)
        for name in INPUTS:
            destination = copy / name
            destination.parent.mkdir(mode=0o700, exist_ok=True, parents=True)
            subprocess.run(
                ["cp", "-a", "--reflink=auto", str(RETAINED / name), str(destination)],
                check=True,
            )
        selection = stage / "selection.json"
        record(selection, {
            "schema": "cec-w21-w27-s16-protection-v1",
            "fixture": selected["fixture"],
            "workers": selected["workers"],
            "history_helper": selected["history_helper"],
            "signed_fixture": selected["signed_fixture"],
            "public_engine_genesis": selected["public_engine_genesis"],
            "custody_copy": str(copy),
            "retained_sha256": retained_pins,
            "excluded_historical_loss_trigger_sha256": loss_trigger_before,
            "s04_selection_sha256": SELECTION_SHA,
            "s04_cold_observation_sha256": COLD_SHA,
            "coordinator_provenance": selected["coordinator_provenance"],
            "executable_sha256": args.sha256,
        })
        assert all(digest(copy / name) == expected for name, expected in retained_pins.items())
        command = [
            "/usr/bin/bwrap", "--unshare-user", "--unshare-pid", "--unshare-net",
            "--die-with-parent", "--clearenv", "--setenv", "PATH", "/usr/bin:/bin",
            "--setenv", "RAYON_NUM_THREADS", "4", "--setenv", "RUST_BACKTRACE", "1",
            "--ro-bind", "/", "/", "--proc", "/proc", "--dev", "/dev",
            "--perms", "1777", "--tmpfs", "/dev/shm",
            "--ro-bind", str(copy), str(copy), "--tmpfs", "/tmp",
            "--bind", str(stage), str(stage), "--bind", str(copy), str(RETAINED),
            "--chdir", str(SOURCE), "--", "/usr/bin/strace", "-f", "-s", "256",
            "-e", "trace=execve,execveat,connect,bind,listen",
            "-o", str(stage / "syscalls.log"), str(binary), str(selection),
            "--phase", "w21-integrated-protection",
        ]
        record(stage / "launch.json", command)
        captures = copy / "runtime-captures"
        older_captures = set(captures.iterdir())
        start = time.monotonic()
        with (stage / "stdout.log").open("x") as stdout, (stage / "stderr.log").open("x") as stderr:
            child = subprocess.run(command, stdout=stdout, stderr=stderr, stdin=subprocess.DEVNULL)
        elapsed = time.monotonic() - start
        capture_output = stage / "new-runtime-captures"
        capture_output.mkdir(mode=0o700)
        for capture in set(captures.iterdir()) - older_captures:
            if capture.is_file() and not capture.is_symlink():
                shutil.copyfile(capture, capture_output / capture.name)
        residue = sorted(str(path.relative_to(copy))
                         for path in copy.rglob("*") if path.is_socket())
        unchanged = inventory(RETAINED) == historical
        trigger_unchanged = digest(loss_trigger) == loss_trigger_before
        trace = stage / "syscalls.log"
        lines = trace.read_text().splitlines() if trace.is_file() else []
        socket_calls = [line for line in lines if "connect(" in line or "bind(" in line]
        ip_calls = sum("AF_INET" in line for line in socket_calls)
        signer_launches = sum("s07-fixture" in line and "execve(" in line for line in lines)
        record(stage / "result.json", {
            "exit_code": child.returncode,
            "elapsed_seconds": round(elapsed, 3),
            "unix_connect_bind_calls": sum("AF_UNIX" in line for line in socket_calls),
            "ip_connect_bind_calls": ip_calls,
            "fixture_signer_launches": signer_launches,
            "stopped_socket_residue": residue,
            "historical_inventory_entries": len(historical),
            "historical_inventory_unchanged": unchanged,
            "historical_loss_trigger_unchanged": trigger_unchanged,
        })
        assert child.returncode == 0, stage / "stderr.log"
        assert trace.is_file() and unchanged and trigger_unchanged
        assert not residue and ip_calls == signer_launches == 0
        print(stage)


if __name__ == "__main__":
    main()
