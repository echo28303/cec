#!/usr/bin/env python3
"""Read the exact joined S20 q approval's local transport receipt offline."""

import argparse
import os
from pathlib import Path
import re
import stat
import subprocess
import sys

sys.dont_write_bytecode = True

from cec_artifacts import Refused, need, read_json, write_json

detached = __import__("wallet-gui-s20-detached")
ROOT = detached.LOGICAL_ROOT


def joined_original(owner, args, main):
    lane = args.backing / "desktop-renewed"
    paths = {name: lane / f"{name}.json" for name in (
        "journey", "cleanup", "native-owner-join", "diagnostic-close-request", "held-ipc-response",
    )}
    pins = {name: owner.s20.record_digest(owner, path) for name, path in paths.items()}
    need(pins["journey"] == args.warm_sha256 and pins["diagnostic-close-request"] == args.close_sha256,
         "S20_RETAINED_JOINED_FAILURE_PINS")
    warm, cleanup, joined, close, held = (read_json(path) for path in paths.values())
    checks = warm["checks"]
    [app] = warm["processes"]
    identity = app["host"]
    [native] = joined["owners"]
    expected_writer = {"actor_socket_absent": True, "writer_lock_released": True}
    installation = detached.digest(main / "public-retained/installation.json")
    need(warm["lane"] == "s20-renewed" and warm["result"] == "FAIL"
         and warm["failure_type"] == "KeyboardInterrupt" and "close_failure_type" not in warm
         and warm["closed"] == [app["local"]]
         and warm["executable_sha256"] == identity["executable_sha256"] == args.app_sha256
         and warm["bindings"]["selection_sha256"] == installation
         and warm["bindings"]["namespace_sha256"] == detached.digest(args.backing / "namespace.json")
         and close["app_pid"] == identity["pid"] and str(close["app_start_ticks"]) == str(identity["start_ticks"])
         and close["observations_without_original"] > 0 and close["acknowledgment_state"] == "unknown"
         and detached.HEX256.fullmatch(close["journey_sha256_at_request"])
         and cleanup == {"sandbox_exit_code": 130, "forced": False,
                         "relay_socket_removed": True, "relay_installed": True}
         and joined["journey_sha256"] == args.warm_sha256 and joined["writer"] == expected_writer
         and checks["owner_resources_joined"] == expected_writer
         and joined["result"] == "FAIL" and joined["native_stops"] == 1
         and joined["writer_verification_failure"] is None and native["runtime_present"] == "true"
         and native["terminal_error"] == "none" and native["unfinished_workers"] == "0"
         and joined["effect_totals"] == {"dispatch_attempts": 1, "dispatch_writes": 1,
                                         "proof_jobs_started": 0, "discovery_imported_payments": 0},
         "S20_RETAINED_ORDINARY_JOIN_AND_EFFECTS")
    try:
        live = owner.s13_setup.proc_identity(identity["pid"])
    except FileNotFoundError:
        pass
    else:
        need((live["boot_id"], str(live["start_ticks"])) != (identity["boot"], str(identity["start_ticks"])),
             "S20_RETAINED_ORDINARY_PROCESS_ALREADY_JOINED")
    intent = checks["approval_intent"]
    change = checks["exact_change_review"]
    [reviewed] = intent["review"]["changes"]
    need(held == checks["held_approval"] and held["state"] == "unknown" and held["batch_id"] is None
         and held["original_id"] == intent["original_id"] == intent["review"]["command_id"]
         and re.fullmatch(r"[0-9a-f]{32}", held["original_id"])
         and detached.HEX256.fullmatch(held["request_digest"])
         and checks["renderer_waiting_for_original"] is True
         and all(change[key] is True for key in ("visible", "while_hidden", "accessible"))
         and change["asset"] == reviewed["asset_hex"]
         and change["atoms"] == reviewed["atoms"] and re.fullmatch(r"[1-9][0-9]*", change["atoms"]),
         "S20_RETAINED_EXACT_ONE_APPROVAL")
    return held, change["atoms"], installation, pins


def command(main, desktop, selection, helper, held, change):
    cmd = ["/usr/bin/bwrap", "--unshare-user", "--unshare-net", "--unshare-pid", "--unshare-ipc",
           "--unshare-uts", "--die-with-parent", "--new-session", "--clearenv", "--proc", "/proc",
           "--dev", "/dev", "--tmpfs", "/tmp", "--ro-bind", "/usr", "/usr",
           "--ro-bind", "/etc/ld.so.cache", "/etc/ld.so.cache", "--setenv", "PATH", "/usr/bin",
           "--setenv", "HOME", "/tmp", "--setenv", "RAYON_NUM_THREADS", "4"]
    for name in ("/bin", "/lib", "/lib64"):
        cmd += ["--symlink", os.readlink(name), name]
    readonly = {
        ROOT / name: main / name for name in (
            "selection.json", "public-retained", "history", "audit-password", "native/profile",
            "native/bin/cec-engine-observer", "native/engine-genesis.json", "native/pndr-local-authorization.json",
        )
    }
    for pin in (*selection["workers"].values(), selection["history_helper"], selection["initial_receiver_worker"]):
        path = Path(pin["path"])
        readonly[path] = path
    target = Path("/s20-audit/send_financial")
    readonly[target] = helper
    readonly[ROOT / "desktop"] = desktop
    for destination, source in readonly.items():
        need(source.resolve(strict=True) == source, "S20_RETAINED_CANONICAL_MOUNT")
        cmd += ["--ro-bind", str(source), str(destination)]
    # The existing onboarding lease opens this same inode O_RDWR to flock it.
    # Every protected data file stays read-only, including request and receipt.
    lease = Path("source/.setup-v1.lock")
    entry = (desktop / lease).lstat()
    need(stat.S_ISREG(entry.st_mode) and stat.S_IMODE(entry.st_mode) == 0o600
         and entry.st_uid == os.getuid() and entry.st_nlink == 1 and entry.st_size == 0,
         "S20_RETAINED_NATIVE_SETUP_LEASE")
    cmd += ["--bind", str(desktop / lease), str(ROOT / "desktop" / lease), "--remount-ro", "/",
            "--chdir", str(ROOT), "--", str(target), str(ROOT / "selection.json"),
            "--phase", "gui-s20-installed-retained-attempt", held["original_id"], held["request_digest"], change]
    return cmd


def run(args):
    owner, selection = detached.frozen_owner(args.backing, args.selection_sha256)
    main, memory, expected = owner.s20.scope(owner, args.backing)
    need(expected == args.selection_sha256, "S20_RETAINED_SAME_SELECTION")
    held, change, installation, inputs = joined_original(owner, args, main)
    detached.executable(args.helper, args.helper_sha256)
    desktop = memory / "desktop"
    account = desktop / "source/account"
    detached.check_writer(account)
    cmd = command(main, desktop, selection, args.helper, held, change)
    sealed = {name: account / "runtime-client" / f"{held['original_id']}.{name}" for name in (
        "request.json", "receipt.json", "delivery.lock",
    )}
    sealed["route.json"] = account / f"native-original-{held['original_id']}.route.json"
    bound = {name: owner.s20.record_digest(owner, path, 2**20) for name, path in sealed.items()}
    output = main / detached.RENEWAL / f"retained-q-attempt-v{args.version}"
    output.mkdir(mode=0o700)
    observation = output / "transport.json"
    try:
        with observation.open("xb") as report, (output / "helper.stderr").open("xb") as error:
            process = subprocess.run(cmd, cwd="/", env={}, stdin=subprocess.DEVNULL,
                                     stdout=report, stderr=error, timeout=300, check=False)
            report.flush()
            os.fsync(report.fileno())
    except subprocess.TimeoutExpired:
        raise Refused("S20_RETAINED_HELPER_TIMEOUT") from None
    finally:
        detached.check_writer(account)
        need(all(owner.s20.record_digest(owner, path, 2**20) == bound[name] for name, path in sealed.items()),
             "S20_RETAINED_EXACT_SEALED_ORIGINAL_PRESERVED")
    need(process.returncode == 0, "S20_RETAINED_HELPER_FAILED")
    facts = read_json(observation)
    need(facts["schema"] == "cec-wallet-gui-s20-retained-attempt-v1"
         and facts["installation_sha256"] == installation and facts["original_id"] == held["original_id"]
         and facts["request_sha256"] == held["request_digest"] and facts["reviewed_change_matches"] is True
         and facts["auditor_financial_dispatch_counts"] == [0, 0] and facts["auditor_proof_jobs"] == 0,
         "S20_RETAINED_EXACT_NATIVE_OBSERVATION")
    result = output / "result.json"
    write_json(result, {"schema": "cec-wallet-gui-s20-retained-attempt-result-v1",
                        "selection_sha256": expected, "joined_failure_sha256": inputs,
                        "transport_sha256": detached.digest(observation), "sealed_file_sha256": bound,
                        "helper_sha256": args.helper_sha256, "launcher_sha256": detached.digest(Path(__file__).resolve()),
                        "writer_lock_released": True, "actor_socket_absent": True})
    print(detached.digest(result), flush=True)


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("backing", type=Path)
    for name in ("selection", "warm", "close", "app", "helper"):
        parser.add_argument(f"--{name}-sha256", required=True)
    parser.add_argument("--helper", type=Path, required=True)
    parser.add_argument("--version", type=int, default=1)
    args = parser.parse_args()
    need(args.version > 0 and all(detached.HEX256.fullmatch(getattr(args, f"{name}_sha256"))
         for name in ("selection", "warm", "close", "app", "helper")), "S20_RETAINED_ARGUMENTS")
    run(args)


if __name__ == "__main__":
    try:
        main()
    except Refused as error:
        sys.exit(str(error))
