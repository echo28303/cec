#!/usr/bin/env python3
"""Run the exact S07 Derived-owner test in a fresh private tmpfs sandbox."""
from __future__ import annotations

import argparse
import importlib.util
import json
import os
from pathlib import Path
import re
import resource
import signal
import stat
import subprocess
import sys

C = Path(__file__).resolve().parents[1]
SCRIPT = C / "scripts/wallet-w06-w10-s07r1.py"
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("s07r1_sandbox", SCRIPT)
isolation = importlib.util.module_from_spec(spec)
spec.loader.exec_module(isolation)

ROOT = isolation.ROOT
SELECTOR = (
    "native_session::swap_custody::tests::"
    "genuine_external_companion_and_full_wallet_reopen_with_sources_denied"
)
ROLE_NAMES = {
    "signed_fixture", "helper", "archive", "provider", "coordinator", "envelope",
    "seal", "contact", "verifier", "current_discovery", "history", "engine", "engine_guard",
}
OPTIONAL_ROLES = {"wallet_test", "view_crypto", "view_scopes", "view_reader"}
ETH_FILES = {
    "contracts/native-eth-swap/artifacts/NativeEthSwap.bytecode.json",
    "contracts/native-eth-swap/artifacts/build-provenance.json",
    "contracts/native-eth-swap/src/NativeEthSwap.sol",
}
REQUIRED_SOURCES = ETH_FILES | {
    "scripts/cec-wallet-w21-s07-verify.py",
    "scripts/wallet-w04-w05-s01b.py",
    "scripts/wallet-w06-w10-s07r1.py",
    "crates/cec-core/src/pndr_p6_binding.rs",
    "crates/cec-core/src/pndr_s28_grant.rs",
    "crates/cec-core/src/pndr_wallet_s07r1_binding.rs",
    "crates/cec-wallet/src/wallet_w04_w05_s01b_native.rs",
    "crates/cec-wallet/src/native_swap_custody.rs",
    "crates/cec-wallet/src/native_swap_custody_backup.rs",
    "crates/cec-wallet/src/native_swap_custody_tests.rs",
    "crates/cec-wallet/src/native_swap_native_fixture_tests.rs",
    "crates/cec-wallet/src/native_swap_original.rs",
    "crates/cec-wallet/src/native_swap_original_fixture_tests.rs",
    "crates/cec-wallet/src/native_swap_signer.rs",
    "crates/cec-wallet/src/native_swap_signer_integration_tests.rs",
    "crates/cec-wallet/src/native_restore_staging.rs",
    "crates/cec-wallet/src/pndr_owner_restore.rs",
    "crates/cec-wallet/src/pndr_owner_services.rs",
    "crates/cec-wallet/src/pndr_recovery.rs",
    "crates/cec-wallet/src/protected_worker.rs",
    "crates/cec-wallet/src/protected_master_recovery/inactive.rs",
    "crates/cec-wallet/src/protected_master_recovery/inactive_external_swap.rs",
    "experiments/pndr-mailbox/src/laboratory.rs",
    "experiments/pndr-mailbox/src/bin/s17_coordinator/mod.rs",
    "experiments/pndr-mailbox/src/bin/s17_coordinator/current_local.rs",
    "experiments/pndr-mailbox/src/bin/s17_coordinator/multi_routes.rs",
    "experiments/pndr-mailbox/src/bin/s17_coordinator/w03_staged.rs",
    "experiments/pndr-mailbox/src/bin/s17_coordinator/wallet_s01b.rs",
    "experiments/pndr-private/src/bin/s17-archive-owner.rs",
}
TOOL_PINS = {
    "bitcoind": ("CEC_S07_BITCOIND", "c2e73c31a0b371bd0721bc8bb6d199736fa1f3d2bb45edb7c8056eab3cec168a"),
    "bitcoin_cli": ("CEC_S07_BITCOIN_CLI", "cbf9e57b8aa71f337bd790e8a6a3eac8739da00e476e0c0b646961599ee3b936"),
    "anvil": ("CEC_S07_ANVIL", "76c6f71ea90d71b0dca7d9f64cca4178d4abd80ba7337258e1a31d36fafa8a46"),
    "view_crypto": ("CEC_S01_VIEW_CRYPTO", "f848116a02e26c2f2862e3a3e9b95d25f1e75b5d9d9c289724c385234d8698c9"),
    "view_scopes": ("CEC_S01_VIEW_SCOPES", "35a7ad289a46d813b1ac43db55ec7486f9290166f42309f3eec48f25a119fc46"),
}
need, sha = isolation.need, isolation.sha


def unique_object(pairs):
    obj = dict(pairs)
    need(len(obj) == len(pairs), "duplicate input selection")
    return obj


def regular(path):
    need(path.is_absolute() and path.resolve(strict=True) == path, "canonical file required")
    info = path.lstat()
    need(stat.S_ISREG(info.st_mode), "individual regular file required")
    return info


def executable(path, digest, immutable=False):
    info = regular(path)
    need(type(digest) is str and re.fullmatch(r"[0-9a-f]{64}", digest), "full SHA-256 required")
    need(info.st_mode & 0o111 and (not immutable or info.st_mode & 0o222 == 0),
         "selected artifact must be executable and immutable where required")
    need(sha(path) == digest, "selected executable digest changed")
    return path


def roles_manifest(path):
    info = regular(path)
    need(info.st_uid == os.geteuid() and info.st_nlink == 1
         and stat.S_IMODE(info.st_mode) in (0o400, 0o600)
         and 1 <= info.st_size <= 262144, "bounded private role manifest required")
    with path.open("rb") as stream:
        raw = stream.read(262145)
    need(len(raw) == info.st_size, "role manifest changed during read")
    selected = json.loads(raw, object_pairs_hook=unique_object)
    need(type(selected) is dict and set(selected) == {"schema", "roles", "source_files_sha256"}
         and selected["schema"] == isolation.SCHEMA,
         "selected native manifest schema required")
    sources = selected["source_files_sha256"]
    need(type(sources) is dict and REQUIRED_SOURCES <= set(sources),
         "selected test and worker source readset required")
    for name, digest in sources.items():
        relative = Path(name)
        need(not relative.is_absolute() and ".." not in relative.parts
             and str(relative) == name, "canonical repository path required")
        target = C / relative
        regular(target)
        need(sha(target) == digest, "selected source digest changed")
    roles = selected["roles"]
    need(type(roles) is dict and ROLE_NAMES <= set(roles) <= ROLE_NAMES | OPTIONAL_ROLES,
         "exact native enrollment roles required")
    mounts, mounted = {}, {}
    for name, row in sorted(roles.items()):
        need(type(row) is dict and set(row) == {"path", "sha256_hex"},
             "exact immutable role pin required")
        path, digest = Path(row["path"]), row["sha256_hex"]
        need(path.name == digest, "immutable artifact filename must equal SHA-256")
        executable(path, digest, immutable=True)
        if name in ROLE_NAMES:
            alias = f"/artifacts/{digest}"
            mounts.setdefault(alias, path)
            mounted[name] = {"path": alias, "sha256_hex": digest}
    selected["roles"] = mounted
    return selected, mounts


def runtime_files(mounts):
    for alias in ("/usr/bin/bwrap", "/usr/bin/ldd", "/bin/bash"):
        path = Path(alias).resolve(strict=True)
        info = regular(path)
        need(info.st_uid == 0 and info.st_mode & 0o022 == 0, "trusted system tool required")
        mounts[alias] = path
    for path in sorted(set(mounts.values()) - {mounts["/usr/bin/ldd"]}):
        try:
            mounts.update(isolation.base.libraries(path))
        except subprocess.CalledProcessError as error:
            need(b"not a dynamic executable" in (error.stderr or b"")
                 or b"statically linked" in (error.output or b""),
                 "selected executable dependency inspection failed")
    for relative in ETH_FILES:
        target = C / relative
        need(not target.is_relative_to("/home") and not target.is_relative_to("/run"),
             "compiled contract input path would expose a denied ancestor")
        mounts[str(target)] = target


def private_log(path):
    return os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), "wb")


def run(command, output, seconds):
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    with private_log(output / "test.stdout") as stdout, private_log(output / "test.stderr") as stderr:
        process = subprocess.Popen(
            command, env={}, stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr,
            close_fds=True, start_new_session=True,
        )
        try:
            process.wait(timeout=seconds)
        finally:
            if process.poll() is None:
                try:
                    os.killpg(process.pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    try:
                        os.killpg(process.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    process.wait(timeout=10)
    need(process.returncode == 0, "S07 test process failed; see private output logs")
    with (output / "test.stdout").open("rb") as log:
        need(any(line.startswith(b"test result: ok. 1 passed; 0 failed; 0 ignored")
                 for line in log), "exact S07 test result missing from private output")


def terminate(_signal, _frame):
    raise InterruptedError("S07 launcher interrupted")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("roles", "test-executable", "bitcoind", "bitcoin-cli", "anvil",
                 "view-crypto", "view-scopes", "output"):
        parser.add_argument(f"--{name}", required=True, type=Path)
    parser.add_argument("--test-sha256", required=True)
    parser.add_argument("--seconds", type=int, default=1800)
    args = parser.parse_args()
    need(60 <= args.seconds <= 3600, "finite test deadline required")
    output = args.output
    shm = Path("/dev/shm")
    need(output.is_absolute() and output.is_relative_to(shm) and output != shm
         and output.parent.resolve(strict=True) == output.parent and not os.path.lexists(output),
         "absent canonical output under /dev/shm required")
    if output.parent != shm:
        isolation.private_dir(output.parent)
    isolation.tmpfs(output.parent)

    selected, mounts = roles_manifest(args.roles)
    mounts["/test/wallet"] = executable(args.test_executable, args.test_sha256)
    environment = {
        "HOME": "/tmp", "TMPDIR": str(ROOT), "LANG": "C", "LC_ALL": "C",
        "RAYON_NUM_THREADS": "4", "RUST_TEST_THREADS": "1",
        "CEC_W21_S07_NATIVE_SOURCE": "1", "CEC_S01B_ROLES": "/inputs/roles.json",
    }
    for name, (variable, digest) in TOOL_PINS.items():
        alias = "/tools/" + name.replace("_", "-")
        mounts[alias] = executable(getattr(args, name), digest)
        environment[variable] = alias
    runtime_files(mounts)

    isolation.private_dir(output, create=True)
    isolation.private_dir(output / "runtime", create=True)
    isolation.private_dir(output / "runtime/public-retained", create=True)
    roles = output / "roles.json"
    isolation.write(roles, json.dumps(selected, sort_keys=True).encode())
    signal.signal(signal.SIGTERM, terminate)
    command = isolation.sandbox(mounts, output, roles, environment, "/test/wallet", SELECTOR, True)
    # The compiled fixture references the three exact mounted contract files
    # through its crate directory and parent components. Create that empty
    # traversal directory without mounting any source checkout directories.
    remount = command.index("--remount-ro")
    command[remount:remount] = ["--perms", "0700", "--dir", str(C / "crates/cec-wallet")]
    run(command, output, args.seconds)
    print("S07 selected test passed. Private logs and test artifacts are retained.")


if __name__ == "__main__":
    main()
