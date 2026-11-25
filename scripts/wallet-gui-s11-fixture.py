#!/usr/bin/env python3
"""Provision the fresh S11 fixture and keep its isolated service loopback alive."""
from __future__ import annotations

import argparse
import fcntl
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import secrets
import signal
import subprocess
import time

CHECKOUT = Path(__file__).resolve().parents[1]
ROOT = Path("/run/user/1000/cec-tauri-s11-v2")
SCHEMA = "cec-wallet-gui-s11-artifacts-v1"
SELECTOR = "wallet_w06_w10_s05b_native::gui_s11::provision_source_and_serve"
ARTIFACT_ROLES = {
    "wallet_test", "signed_fixture", "helper", "archive", "provider", "coordinator",
    "envelope", "seal", "contact", "verifier", "current_discovery", "history",
    "engine", "engine_guard", "view_crypto", "view_scopes", "view_reader",
}
# Empty-wallet emergency reserve from wallet_store::protected_space for this
# selected fixture. The native indexed store also checks actual bytes/inodes
# throughout protection and recovery as obligations and space change.
EMERGENCY_RESERVE = 17_933_074_432
METADATA_ALLOCATION = 2 * 64 * 1024

spec = importlib.util.spec_from_file_location(
    "wallet_fixture_isolation", CHECKOUT / "scripts/wallet-w04-w05-s01b.py",
)
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)


def write(path: Path, data: bytes) -> None:
    with path.open("xb") as stream:
        os.fchmod(stream.fileno(), 0o600)
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())


def save(path: Path, data: dict) -> None:
    write(path, json.dumps(data, sort_keys=True).encode())


def publish(path: Path, data: dict) -> None:
    pending = path.with_suffix(".pending")
    save(pending, data)
    pending.rename(path)
    parent = os.open(path.parent, os.O_DIRECTORY | os.O_RDONLY | os.O_CLOEXEC)
    try:
        os.fsync(parent)
    finally:
        os.close(parent)


def read_roles(path: Path) -> tuple[dict, bytes]:
    base.need(path.is_absolute() and path.resolve(strict=True) == path,
              "canonical selected artifact manifest required")
    with path.open("rb") as stream:
        manifest = stream.read(262145)
    base.need(len(manifest) <= 262144, "bounded artifact manifest")
    selection = json.loads(manifest)
    base.need(set(selection) == {"schema", "roles", "source_files_sha256"}
              and selection["schema"] == SCHEMA
              and set(selection["roles"]) == ARTIFACT_ROLES,
              "exact GUI S11 executable role set required")
    files = selection["source_files_sha256"]
    base.need({"Cargo.lock", "experiments/pndr-mailbox/Cargo.lock",
               "experiments/pndr-private/Cargo.lock",
               "crates/cec-core/src/pndr_wallet_gui_s11_binding.rs",
               "crates/cec-wallet/src/wallet_gui_s11_fixture.rs",
               "scripts/wallet-gui-s11-fixture.py"} <= files.keys(),
              "selected consumed source maps and locks required")
    for name, digest in files.items():
        source = CHECKOUT / name
        base.need(source.is_relative_to(CHECKOUT) and source.resolve(strict=True) == source
                  and base.sha(source) == digest, "selected source changed")
    for role in selection["roles"].values():
        base.need(set(role) == {"path", "sha256_hex"}, "exact immutable pin fields required")
        selected = Path(role["path"])
        digest = role["sha256_hex"]
        base.need(selected.is_absolute() and selected.resolve(strict=True) == selected
                  and selected.name == digest and base.sha(selected) == digest
                  and selected.is_file() and os.access(selected, os.X_OK),
                  "role must be the exact immutable executable selected by its digest")
    return selection["roles"], manifest


def binaries(roles: dict) -> dict[str, Path]:
    files = {
        "/usr/bin/bwrap": Path("/usr/bin/bwrap").resolve(strict=True),
        "/bin/bash": Path("/bin/bash").resolve(strict=True),
        "/usr/bin/ldd": Path("/usr/bin/ldd").resolve(strict=True),
    }
    for binary in files.values():
        metadata = binary.stat()
        base.need(metadata.st_uid == 0 and not metadata.st_mode & 0o022,
                  "system sandbox and dynamic dependency reader must be trusted")
    base.need(files["/usr/bin/ldd"].read_bytes().startswith(b"#!/bin/bash\n"),
              "unexpected dynamic dependency reader")
    files.update({row["path"]: Path(row["path"]) for row in roles.values()})
    for binary in set(files.values()) - {files["/usr/bin/ldd"]}:
        result = subprocess.run(
            ["/usr/bin/ldd", str(binary)], env={"LANG": "C", "LC_ALL": "C"},
            capture_output=True, timeout=30,
        )
        if result.returncode == 0:
            files.update(base.libraries(binary))
        else:
            base.need(b"not a dynamic executable" in result.stderr
                      or b"statically linked" in result.stdout,
                      "selected binary dependency inspection failed")
    return files


def sandbox_command(files: dict[str, Path], roles: dict, selection: Path, *, resumed: bool) -> list[str]:
    command = [
        "/usr/bin/bwrap", "--unshare-all", "--die-with-parent", "--new-session",
        "--cap-drop", "ALL", "--clearenv", "--tmpfs", "/", "--proc", "/proc",
        "--dev", "/dev", "--tmpfs", "/tmp", "--tmpfs", "/dev/shm",
    ]
    parents = {str(parent) for target in [*files, str(ROOT), "/inputs"]
               for parent in Path(target).parents}
    for parent in sorted(parents - {"/", "/dev", "/dev/shm", "/proc", "/tmp"},
                         key=lambda value: (value.count("/"), value)):
        command.extend(["--perms", "0700", "--dir", parent])
    for target, source in files.items():
        command.extend(["--ro-bind", str(source), target])
    command.extend(["--bind", str(ROOT), str(ROOT),
                    "--bind", str(ROOT / "inputs"), "/inputs"])
    environment = {
        "TMPDIR": "/tmp", "LANG": "C", "LC_ALL": "C",
        "CEC_S01B_ROLES": str(selection),
        "CEC_WALLET_GUI_S11_FIXTURE": "1", "RAYON_NUM_THREADS": "4", "RUST_TEST_THREADS": "1",
    }
    if resumed:
        environment.update(
            CEC_WALLET_GUI_S11_RESUME_PROTECTION="1",
            CEC_W06_W10_S05B_RESUME_CAPTURE="1",
        )
    for name, value in environment.items():
        command.extend(["--setenv", name, value])
    command.extend(["--remount-ro", "/", "--chdir", str(ROOT), "--",
                    roles["wallet_test"]["path"],
                    "--exact", SELECTOR, "--ignored", "--nocapture", "--test-threads=1"])
    return command


def descendants(pid: int) -> list[int]:
    pending = [pid]
    found = []
    while pending:
        process = pending.pop()
        try:
            child_file = Path(f"/proc/{process}/task/{process}/children")
            pending.extend(map(int, child_file.read_text().split()))
        except FileNotFoundError:
            continue
        found.append(process)
    return found


def live_process(outer: int, executable: Path, inner_pid: int) -> dict:
    dev = executable.stat().st_dev
    inode = executable.stat().st_ino
    matches = []
    for pid in descendants(outer):
        proc = Path(f"/proc/{pid}")
        try:
            info = (proc / "exe").stat()
            if (info.st_dev, info.st_ino) != (dev, inode):
                continue
            status = (proc / "status").read_text().splitlines()
            ns_pids = next(row.split()[1:] for row in status if row.startswith("NSpid:"))
            if int(ns_pids[-1]) != inner_pid:
                continue
            start_ticks = int((proc / "stat").read_text().rsplit(") ", 1)[1].split()[19])
            matches.append({
                "pid": pid,
                "start_ticks": start_ticks,
                "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
                "user_namespace": os.readlink(proc / "ns/user"),
                "net_namespace": os.readlink(proc / "ns/net"),
            })
        except (FileNotFoundError, ProcessLookupError):
            continue
    base.need(len(matches) == 1, "exact live S11 setup test process namespace required")
    return matches[0]


def stop() -> None:
    base.private_dir(ROOT)
    base.private_dir(ROOT / "witness")
    path = ROOT / "witness/stop-request"
    if not path.exists():
        write(path, b"S11 stop requested\n")


def check_owner_capacity(path: Path) -> None:
    fs_type = subprocess.run(
        ["/usr/bin/stat", "--file-system", "--format=%T", str(path)],
        check=True, env={"LANG": "C", "LC_ALL": "C"}, capture_output=True,
    ).stdout.strip()
    base.need(fs_type == b"tmpfs", "owner storage must be on private tmpfs")
    stats = os.statvfs(path)
    fragment = stats.f_frsize or stats.f_bsize
    available_bytes = stats.f_bavail * fragment
    reserved_inodes = (EMERGENCY_RESERVE + fragment - 1) // fragment if fragment else 0
    base.need(fragment and available_bytes >= EMERGENCY_RESERVE + METADATA_ALLOCATION
              and stats.f_favail >= reserved_inodes + 16,
              "owner tmpfs needs the native emergency reserve in available bytes and inodes")


def storage_command(backing: Path, witness: Path, command: list[str]) -> list[str]:
    supervisor = """
import json, os, subprocess, sys
from pathlib import Path
root, witness = map(Path, sys.argv[1:3])
owner = Path("/proc/self")
facts = {
    "schema": "cec-wallet-gui-s11-storage-namespace-v1",
    "pid": os.getpid(),
    "start_ticks": int((owner / "stat").read_text().rsplit(") ", 1)[1].split()[19]),
    "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
    "user_namespace": os.readlink(owner / "ns/user"),
    "mount_namespace": os.readlink(owner / "ns/mnt"),
    "source_device": (root / "a").stat().st_dev,
    "destination_device": (root / "c").stat().st_dev,
    "provider_device": root.stat().st_dev,
}
assert facts["source_device"] == facts["destination_device"] != facts["provider_device"]
temporary = witness.with_suffix(".pending")
with temporary.open("x") as output:
    os.fchmod(output.fileno(), 0o600)
    json.dump(facts, output, sort_keys=True)
    output.flush()
    os.fsync(output.fileno())
temporary.rename(witness)
parent = os.open(witness.parent, os.O_DIRECTORY | os.O_RDONLY | os.O_CLOEXEC)
try:
    os.fsync(parent)
finally:
    os.close(parent)
raise SystemExit(subprocess.run(sys.argv[3:], close_fds=True).returncode)
"""
    return [
        "/usr/bin/bwrap", "--unshare-user", "--die-with-parent", "--ro-bind", "/", "/",
        "--bind", "/proc", "/proc", "--bind", str(ROOT), str(ROOT),
        "--bind", str(backing / "a"), str(ROOT / "a"),
        "--bind", str(backing / "c"), str(ROOT / "c"),
        "--dev", "/dev",
        "--", "/usr/bin/python3", "-B", "-c", supervisor, str(ROOT), str(witness), *command,
    ]


def run(selection: Path, *, resume_protection: bool, backing: Path | None) -> None:
    roles, manifest = read_roles(selection)
    files = binaries(roles)
    witnesses = ROOT / "witness"
    suffix = f"-protection-resume-{roles['wallet_test']['sha256_hex']}" if resume_protection else ""
    role_map = ROOT / "trust" / f"roles{suffix}.json"
    if backing is None:
        check_owner_capacity(ROOT.parent)
    else:
        base.private_dir(backing)
        base.need(backing.stat().st_dev != ROOT.parent.stat().st_dev,
                  "separate private owner backing required")
        check_owner_capacity(backing)
        for leaf in ("a", "c"):
            path = backing / leaf
            base.private_dir(path)
            base.need(path.stat().st_dev == backing.stat().st_dev,
                      "owned backing children must be on the selected filesystem")
        base.need(not any((backing / "c").iterdir()), "destination owner backing must be empty")
        if not resume_protection:
            base.need(not any((backing / "a").iterdir()), "fresh source owner backing must be empty")
    if resume_protection:
        base.private_dir(ROOT)
        base.need(not (ROOT / "recovery/full-wallet.cec").exists()
                  and not (ROOT / "trust/expectations").exists()
                  and not (witnesses / "fixture-ready.json").exists()
                  and not (witnesses / "stop-request").exists(),
                  "resume requires the unchanged stopped pre-capture original")
        base.need(((backing or ROOT) / "a/vault/account/protection-context").is_file(),
                  "the exact existing native protection context must be present")
        stopped = json.loads((witnesses / "launch-stopped.json").read_bytes())
        base.need(stopped["schema"] == "cec-wallet-gui-s11-fixture-launch-stopped-v1"
                  and stopped["exit_status"] == 101 and not stopped["services_healthy_close"],
                  "matching original pre-capture failure is required")
        with (witnesses / "setup.stderr").open("rb") as setup_log:
            capacity_refusal = b"PNDR_SETUP_PROTECT stage=BOOTSTRAP class=LOCAL_WALLET_RESOURCE_LIMIT\n"
            base.need(any(line == capacity_refusal for line in setup_log),
                      "exact enrolled-source capacity refusal is required")
        original_roles_file = ROOT / "trust/roles.json"
        first_launch = json.loads((witnesses / "launch.json").read_bytes())
        base.need(base.sha(original_roles_file) == first_launch["selection_sha256"],
                  "original role selection changed")
        original_roles = json.loads(original_roles_file.read_bytes())["roles"]
        base.need(roles["wallet_test"] != original_roles["wallet_test"]
                  and all(roles[name] == original_roles[name]
                          for name in ARTIFACT_ROLES - {"wallet_test"}),
                  "only the setup caller may change in exact protection resume")
    else:
        base.need(not os.path.lexists(ROOT), "fresh S11 v2 root must be absent")
        base.private_dir(ROOT, create=True)
        for leaf in ("a", "b", "c", "inputs", "public-retained", "recovery", "trust", "witness"):
            base.private_dir(ROOT / leaf, create=True)
        for purpose in ("a", "c", "package"):
            write(ROOT / "inputs" / purpose, secrets.token_hex(16).encode())
    lock = os.open(witnesses / ".owner-fixture.lock",
                   os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        run_owned(manifest, files, roles, role_map, witnesses, suffix, resume_protection, backing)
    finally:
        os.close(lock)


def run_owned(manifest: bytes, files: dict[str, Path], roles: dict, role_map: Path,
              witnesses: Path, suffix: str, resume_protection: bool, backing: Path | None) -> None:
    write(role_map, manifest)
    save(witnesses / f"launch{suffix}.json", {
        "schema": "cec-wallet-gui-s11-fixture-launch-v1", "selection_sha256": hashlib.sha256(manifest).hexdigest(),
        "setup_executable_sha256": roles["wallet_test"]["sha256_hex"], "selector": SELECTOR,
        "block_interval_ms": 12000, "epoch_blocks": 5, "setup_only_history": True,
    })
    if hasattr(os, "umask"):
        os.umask(0o077)
    command = sandbox_command(files, roles, role_map, resumed=resume_protection)
    if backing is not None:
        storage_witness = witnesses / f"storage-namespace-ready{suffix}.json"
        command = storage_command(backing, storage_witness, command)
    with (witnesses / f"setup{suffix}.stdout").open("xb") as out, (witnesses / f"setup{suffix}.stderr").open("xb") as err:
        proc = subprocess.Popen(command, env={}, stdin=subprocess.DEVNULL,
                                stdout=out, stderr=err, close_fds=True, start_new_session=True)
        try:
            ready = ROOT / "witness/fixture-ready.json"
            published = False
            while proc.poll() is None:
                if not published and ready.is_file():
                    try:
                        witness = json.loads(ready.read_bytes())
                    except json.JSONDecodeError:
                        continue
                    live = live_process(proc.pid, Path(roles["wallet_test"]["path"]),
                                        witness["inner_process_pid"])
                    witness.update(live, selection_sha256=base.sha(ROOT / "trust/desktop-operational.json"),
                                   roles_path=str(role_map), roles_sha256=base.sha(role_map),
                                   resume_selection_sha256=base.sha(ROOT / "trust/desktop-operational-resume.json"),
                                   cold_selection_sha256=base.sha(ROOT / "trust/desktop-operational-cold.json"),
                                   wrong_selection_sha256=base.sha(ROOT / "trust/desktop-operational-wrong.json"),
                                   expectations_sha256=base.sha(ROOT / "trust/expectations"),
                                   saved_package_sha256=base.sha(ROOT / "recovery/full-wallet.cec"))
                    if backing is not None:
                        witness.update(storage_namespace_path=str(storage_witness),
                                       storage_namespace_sha256=base.sha(storage_witness))
                    publish(ROOT / "witness/launch-ready.json", witness)
                    print("S11 isolated fixture, signed history and provider audit ready", flush=True)
                    published = True
                time.sleep(0.1)
        finally:
            if proc.poll() is None:
                stop()
                proc.wait()
        completion = ROOT / "witness/fixture-stopped.json"
        passed = (proc.returncode == 0 and published and completion.is_file()
                  and b"1 passed; 0 failed" in (witnesses / f"setup{suffix}.stdout").read_bytes())
        save(witnesses / f"launch{suffix}-stopped.json", {
            "schema": "cec-wallet-gui-s11-fixture-launch-stopped-v1",
            "exit_status": proc.returncode, "services_healthy_close": passed,
        })
        base.need(passed, "setup fixture or owned service drain failed; private evidence retained")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument("--roles", type=Path, help="exact current immutable role selection")
    modes.add_argument("--stop", action="store_true", help="request healthy shutdown of the owned service fixture")
    parser.add_argument("--resume-protection", action="store_true",
                        help="resume the exact enrolled source after a stopped capacity refusal")
    parser.add_argument("--storage-backing", type=Path,
                        help="private tmpfs with owner-only a and c directories")
    args = parser.parse_args()
    if args.stop and (args.storage_backing or args.resume_protection):
        parser.error("--storage-backing and --resume-protection select a role launch")
    if args.stop:
        stop()
        return

    def stop_signal(_signal, _frame):
        stop()

    signal.signal(signal.SIGINT, stop_signal)
    signal.signal(signal.SIGTERM, stop_signal)
    run(args.roles, resume_protection=args.resume_protection, backing=args.storage_backing)


if __name__ == "__main__":
    main()
