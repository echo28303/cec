#!/usr/bin/env python3
"""Run the ordinary Linux handoff against private copies of stopped S13 custody."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import time


SOURCE = Path(__file__).resolve().parents[4]
RETAINED = SOURCE / ".local/s13-r3"
KEM = SOURCE / ".local/s14/qualification-ce47334/bin/pndr-nd1-fixture"
KEM_SHA256 = "73fd920e48b0b2308fb8b087978e0aeea11c7c7bb6b5e3e7193f9b49c9db46e8"
PINNED = {
    "selection.json": "d05316994b3b94c97aab9a0d25fd6982e580d6601a1763eb95165692f8e4a18e",
    "review-resume-01/selection.json": "5e64a2e42b07507f25f08e699f6883be97712e2ab5ab5cc65d697853b827373f",
    "review-resume-01/native-stop.log": "8beab37c1bb0feea354cb8822d3c3fd35a76b0a9ac0fed4ce07652fd60941b48",
    "review-resume-01/s13-resumed-owner-sync.json": "815ed3442285455eb3ee7bf395f0ad9693522efaa49e5f10b2978a7c9b18cc0c",
    "review-resume-01/s13-separate-approval.json": "d6519ce691a67c7f5e7c10db6c08d17ee04ba29c6a1a0eadb590a4c03e1d0d38",
    "review-resume-01/s13-resumed-exact-edited-draft.json": "14d64b6850b462c7a8ae149be7bcd697a546f28c156a985b8f1a2b1ca3c5b53e",
    "direct-cold-passive.json": "68df0d887eec4f1ed38a1d7223623054ee69df131a642faa6f666bf4685c98d6",
    "native/manifest.json": "52a17227c6b5087f637e43d97d9af03d1d20be0e36cd263d848918c6e4845d24",
    "native/pndr-local-authorization.json": "045ea25ab9091fbe6d8ff7c18500076c3d4da0f74f86c51ed66946e47a5dc63e",
    "native/engine-genesis.json": "9ae3687f02c891f24c5e7a4d2b14931280e14246383cd4b52d4ae7b596ed448c",
    "native/independent-pin-59.json": "a3e2049d9b7d17591b062c3c95fbb20b5ed1cb348d8c7aba41f3bd03f80696da",
    "native/bin/cec-engine-observer": "436e1c95bd48f85b4984358bae3a5d59d363c1e8736d29d625dc6ffeabb87a71",
    "native/profile/nam-parameters.bin": "e1fb29749c7bd0870768044d5329b4e293cb2d44dae24db2554605427b19d0dd",
    "native/profile/nam-verifier.bin": "7f778accbd64f8269a9a48c0b68a49e3ed0842d5233657b3bfa2e9179fd7dcc5",
}
INPUTS = (
    "custody/p", "custody/q", "owner-p.json", "owner-q.json", "setup-p", "setup-q",
    "history", "direct-cold-passive.json", "selection.json", "review-resume-01/selection.json",
    "review-resume-01/native-stop.log", "review-resume-01/s13-resumed-owner-sync.json",
    "review-resume-01/s13-separate-approval.json", "review-resume-01/s13-resumed-exact-edited-draft.json",
    "native/manifest.json", "native/pndr-local-authorization.json", "native/engine-genesis.json",
    "native/independent-pin-59.json", "native/bin/cec-engine-observer", "native/profile",
)


def digest(path):
    with path.open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


def read(path):
    return json.loads(path.read_text())


def record(path, payload):
    with path.open("x") as handle:
        json.dump(payload, handle, indent=2)
        handle.write("\n")


def financial_state(root):
    files = []
    exact = {}
    trees = [root / "history"]
    for role in ("p", "q"):
        account = root / "custody" / role / "account"
        for directory in ("keyring", "wallet", "public-pages", "runtime-client"):
            trees.append(account / directory)
        runtime = account / "runtime-client"
        for path in [account / "keyring/current-head", *runtime.glob("*.json"), *runtime.glob("*.delivery.lock")]:
            exact[str(path.relative_to(root))] = digest(path)
    for tree in trees:
        for path in sorted(tree.rglob("*")):
            meta = path.lstat()
            assert stat.S_ISREG(meta.st_mode) or stat.S_ISDIR(meta.st_mode), path
            files.append((str(path.relative_to(root)), meta.st_mode, meta.st_uid,
                          meta.st_dev, meta.st_ino, meta.st_nlink, meta.st_size,
                          meta.st_mtime_ns, meta.st_ctime_ns))
    return {
        "exact_sha256": exact,
        "financial_inventory_entries": len(files),
        "financial_inventory_sha256": hashlib.sha256(json.dumps(files).encode()).hexdigest(),
    }


def signer_inventory(root):
    rows = []
    guards = root / "native/native-signing-guards"
    assert guards.is_dir()
    for path in sorted(guards.rglob("*")):
        meta = path.lstat()
        rows.append((str(path.relative_to(guards)), meta.st_mode, meta.st_uid, meta.st_dev,
                     meta.st_ino, meta.st_nlink, meta.st_size, meta.st_mtime_ns, meta.st_ctime_ns))
    assert rows
    return {"entries": len(rows), "sha256": hashlib.sha256(json.dumps(rows).encode()).hexdigest()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage", type=Path, help="new private output directory")
    parser.add_argument("--binary", required=True, type=Path, help="ordinary send_financial example")
    parser.add_argument("--sha256", required=True, help="independently selected example digest")
    parser.add_argument("--integrated", action="store_true", help="include the S16 selected export and draft")
    args = parser.parse_args()
    os.umask(0o077)
    binary = args.binary.resolve(strict=True)
    mode = binary.stat()
    assert (stat.S_ISREG(mode.st_mode) and mode.st_uid == os.getuid()
            and mode.st_mode & 0o100 and mode.st_mode & 0o7222 == 0)
    assert digest(binary) == args.sha256
    if args.integrated:
        kem = KEM.resolve(strict=True)
        mode = kem.stat()
        assert (kem == KEM and stat.S_ISREG(mode.st_mode) and mode.st_uid == os.getuid()
                and mode.st_mode & 0o100 and mode.st_mode & 0o7222 == 0)
        assert digest(kem) == KEM_SHA256
    retained = RETAINED.resolve(strict=True)
    assert retained == RETAINED
    for name, expected in PINNED.items():
        path = retained / name
        assert path.resolve(strict=True) == path and digest(path) == expected, name
    selected = read(retained / "selection.json")
    manifest = read(retained / "native/manifest.json")
    stopped = read(retained / "review-resume-01/native-stop.log")
    assert selected["fixture"] == str(retained) and manifest["run_id"] == stopped["run_id"]
    assert stopped["status"] == "STOPPED" and stopped["history_preserved"]

    assert not args.stage.resolve().is_relative_to(retained)
    args.stage.mkdir(mode=0o700, parents=True)
    stage = args.stage.resolve(strict=True)
    copy = stage / "custody-copy"
    copy.mkdir(mode=0o700)
    for name in INPUTS:
        destination = copy / name
        destination.parent.mkdir(exist_ok=True, parents=True, mode=0o700)
        subprocess.run(["cp", "-a", "--reflink=auto", str(retained / name), str(destination)], check=True)
    assert not any(path.is_symlink() for path in copy.rglob("*"))
    historical = financial_state(retained)
    signer_before = signer_inventory(retained)
    before = financial_state(copy)
    assert before["exact_sha256"] == historical["exact_sha256"]
    record(stage / "financial-before.json", before)
    inputs = {"retained": str(retained), "pinned_sha256": PINNED, "copied": INPUTS,
              "binary": str(binary), "binary_sha256": args.sha256}
    if args.integrated:
        inputs["kem_fixture"] = {"path": str(kem), "sha256": KEM_SHA256}
    record(stage / "inputs.json", inputs)

    command = [
        "/usr/bin/bwrap", "--unshare-user", "--unshare-pid", "--unshare-net", "--die-with-parent",
        "--clearenv", "--setenv", "PATH", "/usr/bin:/bin", "--setenv", "RAYON_NUM_THREADS", "4",
        "--setenv", "CEC_S15_HOME_ASSETS_EVIDENCE", str(stage), "--ro-bind", "/", "/",
        "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
        "--bind", str(stage), str(stage), "--bind", str(copy), str(retained), "--chdir", str(SOURCE), "--",
        "/usr/bin/strace", "-f", "-s", "256", "-e", "trace=execve,execveat,connect,bind,listen",
        "-o", str(stage / "syscalls.log"), str(binary), str(retained / "selection.json"),
        "--phase", "w21-integrated-handoff" if args.integrated else "w21-home-assets",
    ]
    if args.integrated:
        env_index = command.index("--clearenv") + 1
        command[env_index:env_index] = ["--setenv", "CEC_S16_KEM_FIXTURE", str(kem)]
    record(stage / "launch.json", command)
    start = time.monotonic()
    with (stage / "stdout.log").open("x") as stdout, (stage / "stderr.log").open("x") as stderr:
        child = subprocess.run(command, stdout=stdout, stderr=stderr)
    elapsed = time.monotonic() - start
    after = financial_state(copy)
    record(stage / "financial-after.json", after)
    trace = stage / "syscalls.log"
    lines = trace.read_text().splitlines() if trace.is_file() else []
    sockets = [line for line in lines
               if any(f"{call}(" in line for call in ("connect", "bind", "listen"))]
    app_path = re.compile(r'sun_path="/proc/self/fd/\d+/s16-client\.sock"')
    expected_socket_calls = sum(bool(app_path.search(line)) and "AF_UNIX" in line for line in sockets)
    listens = sum("listen(" in line for line in sockets)
    unexpected_sockets = len(sockets) - expected_socket_calls - listens if args.integrated else len(sockets)
    executions = [line for line in lines if "execve(" in line or "execveat(" in line]
    consumers = sum(f'execve("{binary}",' in line for line in executions)
    readers = sum('execve("/proc/self/fd/' in line and '"--genesis"' in line for line in executions)
    kem_jobs = sum(f'execve("{KEM}",' in line for line in executions)
    unexpected = len(executions) - consumers - readers - kem_jobs
    untouched = financial_state(retained) == historical
    signer_untouched = signer_inventory(retained) == signer_before
    record(stage / "result.json", {
        "exit_code": child.returncode, "elapsed_seconds": round(elapsed, 3),
        "connect_bind_listen_syscalls": len(sockets), "consumer_processes": consumers,
        "expected_app_path_connect_bind": expected_socket_calls, "listens": listens,
        "unexpected_socket_calls": unexpected_sockets, "kem_fixture_processes": kem_jobs,
        "signed_history_reader_processes": readers, "unexpected_child_processes": unexpected,
        "copied_financial_inventory_unchanged": before == after,
        "historical_financial_inventory_unchanged": untouched,
        "historical_signer_inventory": signer_before,
        "historical_signer_inventory_unchanged": signer_untouched,
    })
    assert child.returncode == 0, stage / "stderr.log"
    assert before == after and untouched and signer_untouched and trace.is_file()
    assert unexpected_sockets == unexpected == 0
    if args.integrated:
        assert consumers == listens == 3 and kem_jobs == 2 and expected_socket_calls > 3
    else:
        assert consumers == 2 and kem_jobs == 0
    print(stage)


if __name__ == "__main__":
    main()
