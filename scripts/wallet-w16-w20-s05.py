#!/usr/bin/env python3
"""Run one exact, owned S05 signed-NAM case and retain its private evidence."""

import argparse
import errno
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import signal
import socket
import stat
import subprocess
import sys
import tarfile
import time

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


SOURCE = Path(__file__).resolve().parents[1]
BASE = SOURCE / ".local/w16-w20/s05"
MOUNTS = ("w", "p", "q", "r", "runtime-captures")
RUNS = ("run-01", "run-02", "run-03", "run-04")
SERVICE_MAGIC = b"CECS05SR\x01"
SERVICE_SCOPE = b"CEC-W16-W20-S05-SERVICES-v1"


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def save_bytes(path, data):
    with path.open("xb") as out:
        out.write(data)
        out.flush()
        os.fsync(out.fileno())


def save_json(path, data):
    save_bytes(path, (json.dumps(data, indent=2) + "\n").encode())


def verify_selection(selected, run):
    assert run.parent.parent == BASE
    assert str(run) == selected["fixture"]
    assert selected["normal_fault_artifacts"] == 0
    actual = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=SOURCE, text=True).strip()
    assert actual == selected["source_head"]
    assert digest(SOURCE / "Cargo.lock") == selected["cargo_lock_sha256"]
    for source, expected in selected["source_files"].items():
        assert digest(SOURCE / source) == expected, source
    for pin in (selected["executable"], selected["history_helper"], selected["signed_fixture"],
                *selected["workers"].values()):
        path = Path(pin["path"])
        assert path.resolve(strict=True) == path and path.is_file()
        stat = path.stat()
        assert stat.st_uid == os.getuid() and stat.st_mode & 0o7222 == 0
        assert stat.st_mode & 0o100 and digest(path) == pin["sha256_hex"], path


def retain_services(run, record, scope=SERVICE_SCOPE):
    # The archive contains private enrollment material and provider state. Its
    # only disk representation is owner-only ciphertext and a separate key.
    image = io.BytesIO()
    with tarfile.open(fileobj=image, mode="w:gz") as archive:
        for name in MOUNTS:
            archive.add(run / name, arcname=name)
    nonce = os.urandom(12)
    key = AESGCM.generate_key(bit_length=256)
    payload = AESGCM(key).encrypt(nonce, image.getvalue(), scope)
    save_bytes(record / "services.key", key)
    save_bytes(record / "services.aesgcm", b"CECS05SR\x01" + nonce + payload)


def restore_services(run, record, scope=SERVICE_SCOPE):
    key_file = record / "services.key"
    retained = record / "services.aesgcm"
    for path in (key_file, retained):
        meta = path.lstat()
        assert stat.S_ISREG(meta.st_mode) and meta.st_uid == os.getuid()
        assert stat.S_IMODE(meta.st_mode) == 0o600 and meta.st_nlink == 1
    raw = retained.read_bytes()
    assert raw.startswith(SERVICE_MAGIC)
    prefix = len(SERVICE_MAGIC)
    image = AESGCM(key_file.read_bytes()).decrypt(
        raw[prefix:prefix + 12], raw[prefix + 12:], scope,
    )
    del raw
    with tarfile.open(fileobj=io.BytesIO(image), mode="r:gz") as archive:
        seen = set()
        for member in archive:
            path = PurePosixPath(member.name)
            assert path.parts and path.parts[0] in MOUNTS and ".." not in path.parts
            assert member.isfile() or member.isdir()
            assert member.name not in seen
            seen.add(member.name)
            archive.extract(member, path=run, filter="data")
        assert set(MOUNTS) <= seen


def clear_stale_client_sockets(run):
    parent = run / "custody/p/account"
    assert not (parent / "actor.sock").exists() and not (parent / "actor.sock.control").exists()
    fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for name in ("client.sock", "client.sock.control"):
            try:
                before = os.stat(name, dir_fd=fd, follow_symlinks=False)
            except FileNotFoundError:
                continue
            assert stat.S_ISSOCK(before.st_mode) and before.st_uid == os.getuid()
            assert stat.S_IMODE(before.st_mode) == 0o600
            with socket.socket(socket.AF_UNIX) as probe:
                probe.settimeout(2)
                try:
                    probe.connect(f"/proc/self/fd/{fd}/{name}")
                except OSError as error:
                    assert error.errno == errno.ECONNREFUSED
                else:
                    raise RuntimeError("retained client socket is still active")
            after = os.stat(name, dir_fd=fd, follow_symlinks=False)
            assert (before.st_dev, before.st_ino, before.st_uid, before.st_mode) == (
                after.st_dev, after.st_ino, after.st_uid, after.st_mode,
            )
            os.unlink(name, dir_fd=fd)
    finally:
        os.close(fd)


def run_inside(selection, selected, run, record, observe_record):
    assert os.getpid() <= 3, "require owned PID namespace before cleanup"
    for name in MOUNTS:
        (run / name).chmod(0o700)
    result = None
    started = time.monotonic()
    args = [selected["executable"]["path"], str(selection)]
    if observe_record:
        restore_services(run, observe_record)
        clear_stale_client_sockets(run)
        args.extend(["--phase", "reconcile"])
    try:
        with (record / "stdout").open("xb") as out, (record / "stderr").open("xb") as err:
            process = subprocess.Popen(
                args,
                cwd=SOURCE,
                env={"PATH": os.environ["PATH"], "RAYON_NUM_THREADS": "1"},
                stdout=out,
                stderr=err,
                start_new_session=True,
            )
            save_json(record / "process.json", {"namespace_pid": process.pid})
            result = process.wait()
    finally:
        children = [int(p.name) for p in Path("/proc").iterdir()
                    if p.name.isdigit() and int(p.name) not in (1, os.getpid())]
        for child in children:
            try:
                os.kill(child, signal.SIGTERM)
            except ProcessLookupError:
                pass
        deadline = time.monotonic() + 30
        while any(Path(f"/proc/{child}").exists() for child in children):
            assert time.monotonic() < deadline, "owned namespace child did not stop"
            time.sleep(0.1)
        retain_services(run, record)
        save_json(record / "result.json", {
            "exit_code": result,
            "elapsed_seconds": time.monotonic() - started,
            "service_root": str(run),
            "stopped_namespace_children": len(children),
        })
    return result if result is not None else 1


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("selection", type=Path)
    parser.add_argument("--inside-record", type=Path)
    parser.add_argument("--observe-record", type=Path)
    args = parser.parse_args()
    selection = args.selection.resolve(strict=True)
    selected = json.loads(selection.read_text())
    run = Path(selected["fixture"])
    assert run.name in RUNS and run == BASE / "fixture-work" / run.name
    observe = args.observe_record.resolve(strict=True) if args.observe_record else None
    if args.inside_record:
        return run_inside(selection, selected, run, args.inside_record, observe)
    verify_selection(selected, run)
    records = BASE / "records"
    if observe:
        assert run.name == "run-03" and observe.parent == records
        retained = json.loads((observe / "selection.json").read_text())
        result = json.loads((observe / "result.json").read_text())
        assert result["service_root"] == str(run) and result["exit_code"] is not None
        for field in ("fixture", "workers", "history_helper", "signed_fixture"):
            assert selected[field] == retained[field], field
        assert (run / "native/independent-pin-5.json").is_file()
        assert (run / "s05-part-0-approved.json").is_file()
        assert all(not any((run / name).iterdir()) for name in MOUNTS)
    else:
        assert not run.exists(), "existing run is retained and cannot be reinitialized"
        run.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        run.mkdir(mode=0o700)
        for name in MOUNTS:
            (run / name).mkdir(mode=0o700)
    records.mkdir(mode=0o700, exist_ok=True)
    phase = "observe-" if observe else ""
    record = records / f"{run.name}-{phase}{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}"
    record.mkdir(mode=0o700)
    save_json(record / "selection.json", selected)
    command = [
        "/usr/bin/bwrap", "--unshare-user", "--unshare-pid", "--die-with-parent",
        "--bind", "/", "/", "--proc", "/proc", "--dev", "/dev",
    ]
    for name in MOUNTS:
        command.extend(["--perms", "0700", "--tmpfs", str(run / name)])
    command.extend([
        "--", sys.executable, str(Path(__file__).resolve()), str(selection),
        "--inside-record", str(record),
    ])
    if observe:
        command.extend(["--observe-record", str(observe)])
    save_json(record / "launch.json", command)
    result = subprocess.run(command, cwd=SOURCE, check=False)
    print(json.dumps({"record": str(record), "exit_code": result.returncode}))
    return result.returncode


if __name__ == "__main__":
    sys.exit(main())
