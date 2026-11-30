#!/usr/bin/env python3
"""Audit the settled S20 original with the compatible offline q reader."""

import argparse
import fcntl
import hashlib
import importlib.util
import os
from pathlib import Path
import re
import stat
import subprocess
import sys

sys.dont_write_bytecode = True

from cec_artifacts import Refused, need, read_json, write_json


LOGICAL_ROOT = Path("/media/echo/WD4TB1/privacy_coin/cec/.local/gui-s18/r1")
SELECTION_SCHEMA = "cec-wallet-gui-s20-renewal-selection-v1"
RENEWAL = "s20-renewed-01"
HEX256 = re.compile(r"[0-9a-f]{64}")
ORIGINAL_FIELDS = ("original_id", "request_sha256", "transaction_id")


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def frozen_owner(backing, expected):
    need(backing.resolve(strict=True) == backing and backing.parent.name == ".local"
         and re.fullmatch(r"gui-s20-r1-[0-9]{2}", backing.name), "S20_DETACHED_BACKING")
    selection_path = backing / "main/selection.json"
    need(digest(selection_path) == expected, "S20_DETACHED_SELECTION_PIN")
    selection = read_json(selection_path)
    purpose = selection["qualification"]
    need(purpose["schema"] == SELECTION_SCHEMA and purpose["backing"] == str(backing)
         and selection["fixture"] == str(LOGICAL_ROOT), "S20_DETACHED_SELECTION_SCOPE")
    scripts = backing.parent.parent / "scripts"
    controller = scripts / "wallet-gui-s18-live.py"
    for path, pin in ((controller, selection["script_sha256"]),
                      (scripts / "wallet_gui_s20.py", purpose["controller_sha256"])):
        need(path.resolve(strict=True) == path and digest(path) == pin, "S20_DETACHED_FROZEN_CONTROLLER")
    sys.path.insert(0, str(scripts))
    spec = importlib.util.spec_from_file_location("s20_frozen_owner", controller)
    owner = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(owner)
    return owner, selection


def check_writer(account):
    path = account / "keyring/writer.lock"
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC), "rb") as lock:
        facts = os.fstat(lock.fileno())
        need(stat.S_ISREG(facts.st_mode) and facts.st_uid == os.getuid()
             and facts.st_nlink == 1 and not facts.st_mode & 0o077, "S20_DETACHED_OWNER_LOCK")
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        need(not os.path.lexists(account / "actor.sock"), "S20_DETACHED_OWNER_SOCKET")


def executable(path, pin):
    info = path.lstat()
    need(path.resolve(strict=True) == path and stat.S_ISREG(info.st_mode)
         and info.st_uid == os.getuid() and info.st_mode & 0o100
         and not info.st_mode & 0o222 and digest(path) == pin, "S20_DETACHED_HELPER_PIN")


def command(main, memory, selection, helper, observed):
    root = LOGICAL_ROOT
    cmd = ["/usr/bin/bwrap", "--unshare-user", "--unshare-net", "--unshare-pid",
           "--unshare-ipc", "--unshare-uts", "--die-with-parent", "--new-session",
           "--clearenv", "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
           "--ro-bind", "/usr", "/usr", "--ro-bind", "/etc/ld.so.cache", "/etc/ld.so.cache",
           "--setenv", "PATH", "/usr/bin", "--setenv", "HOME", "/tmp",
           "--setenv", "RAYON_NUM_THREADS", "4", "--setenv", "CEC_GUI_S20_DETACHED_AUDIT", "1"]
    for directory in ("/bin", "/lib", "/lib64"):
        cmd += ["--symlink", os.readlink(directory), directory]
    # Admission reads the original signed configuration and checks the q
    # endpoint directory type. No endpoint files or sockets are needed.
    for relative in ("admission", "q"):
        cmd += ["--perms", "0700", "--tmpfs", str(root / relative)]

    readonly = {
        root / name: main / name for name in (
            "selection.json", "history", "public-retained", "funding-origin", "audit-password",
            "peer-receiving.json", "peer-receiving-successor.json", "peer-incoming-settlement.json",
            "s18-signed-accounting.json", "native/profile", "native/bin/cec-engine-observer",
            "native/engine-genesis.json", "native/pndr-local-authorization.json",
        )
    }
    for name in ("history-trust", "runtime.json", "live-authorization.json", "signature",
                 "managed-successor-01.json"):
        relative = Path("admission") / name
        readonly[root / relative] = memory / relative
    for pin in (*selection["workers"].values(), selection["history_helper"],
                selection["initial_receiver_worker"]):
        path = Path(pin["path"])
        readonly[path] = path
    target = Path("/s20-audit/send_financial")
    readonly[target] = helper
    for destination, source in readonly.items():
        need(source.resolve(strict=True) == source, "S20_DETACHED_CANONICAL_MOUNT")
        cmd += ["--ro-bind", str(source), str(destination)]
    cmd += ["--bind", str(memory / "desktop"), str(root / "desktop"),
            "--remount-ro", "/", "--chdir", str(root), "--", str(target),
            str(root / "selection.json"), "--phase", "gui-s18-installed-audit",
            observed["original_id"], observed["request_sha256"]]
    return cmd


def run(args):
    owner, selected = frozen_owner(args.backing, args.selection_sha256)
    main, memory, expected = owner.s20.scope(owner, args.backing)
    need(expected == args.selection_sha256, "S20_DETACHED_SAME_SELECTION")
    record = main / RENEWAL
    cold_path = args.backing / "desktop-cold/journey.json"
    _, cold_join = owner.s20.wallet_request(owner, argparse.Namespace(
        backing=args.backing, warm=cold_path, sha256=args.cold_sha256), "cold")
    cold_report = read_json(cold_path)["checks"]
    cold = cold_report["cold_original"]
    observed_path = main / "exchange/onward-observed.json"
    observed = read_json(observed_path)
    signed_path = main / "s18-signed-accounting.json"
    incoming, onward = read_json(signed_path)["payments"]
    receipt_path = main / "peer-onward-intake.json"
    peer_join_path = main / "peer-intake-joined.json"
    peer_result_path = record / "peer-intake-result.json"
    peer_result = read_json(peer_result_path)
    peer_join = read_json(peer_join_path)
    peer_receipt = read_json(receipt_path)["incoming"]
    [peer_output] = peer_receipt["outputs"]
    observed_sha = digest(observed_path)
    need(observed["schema"] == "cec-wallet-gui-s18-onward-observed-v1"
         and re.fullmatch(r"[0-9a-f]{32}", observed["original_id"])
         and HEX256.fullmatch(observed["request_sha256"])
         and HEX256.fullmatch(observed["transaction_id"])
         and all(cold[key] == observed[key] for key in ORIGINAL_FIELDS)
         and cold["signed_handoff_sha256"] == observed_sha
         and cold["status"] == "confirmed" and cold["initial_protection"] == "established"
         and int(cold["confirmation_height"]) == observed["height"]
         and digest(signed_path) == observed["audit_sha256"]
         and onward["candidate"] == observed["transaction_id"]
         and onward["height"] == observed["height"]
         and onward["signed_successor_height"] == observed["successor_height"] == observed["height"] + 1,
         "S20_DETACHED_COLD_SIGNED_ORIGINAL")
    need(peer_result["result"] == "PASS" and peer_result["exit"] == 0
         and peer_result["receipt_sha256"] == digest(receipt_path)
         and peer_result["joined_sha256"] == digest(peer_join_path)
         and not any(peer_join[key] for key in ("access_active", "cleanup_pending", "cleanup_failed"))
         and peer_join["report"]["unfinished_workers"] == 0
         and peer_join["report"]["terminal_error"] is None
         and peer_result["candidate"] == peer_receipt["transaction_id_hex"] == onward["candidate"]
         and peer_result["height"] == peer_output["received_height"] == onward["height"]
         and peer_receipt["availability_cut"] is not None and peer_output["status"] == "available"
         and peer_output["output_index"] == 0, "S20_DETACHED_JOINED_PEER_RECEIPT")
    need(not os.path.lexists(record / "cold-audit-request.json")
         and not os.path.lexists(main / "exchange/stop"), "S20_DETACHED_SINGLE_FINISH_PATH")

    executable(args.helper, args.helper_sha256)
    account = memory / "desktop/source/account"
    check_writer(account)
    cmd = command(main, memory, selected, args.helper, observed)
    output = record / f"detached-q-audit-v{args.version}"
    output.mkdir(mode=0o700)
    native_path = output / "s18-installed-accounting.json"
    log_path = output / "helper.stderr"
    try:
        with native_path.open("xb") as native, log_path.open("xb") as log:
            result = subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=native, stderr=log,
                                    cwd="/", env={}, check=False, timeout=300)
            native.flush()
            os.fsync(native.fileno())
    except subprocess.TimeoutExpired:
        raise Refused("S20_DETACHED_NATIVE_HELPER_TIMEOUT") from None
    finally:
        check_writer(account)
    need(result.returncode == 0, "S20_DETACHED_NATIVE_HELPER_FAILED")

    audited = read_json(native_path)
    [change] = audited["reviewed_changes"]
    need(audited["schema"] == "cec-wallet-gui-s18-installed-accounting-v1"
         and audited["installation_sha256"] == cold_join["installation_sha256"]
         and audited["original"] == observed["original_id"]
         and audited["request_sha256"] == observed["request_sha256"]
         and audited["candidate"] == onward["candidate"]
         and audited["spent_received_output"]["candidate"] == incoming["candidate"]
         and audited["exact_admitted_money_originals"] == [observed["original_id"]]
         and audited["initial_protection"] == "established" and audited["retained_attempt_state"] == "receipt"
         and audited["approved_fee_atoms"] == onward["fee_atoms"]
         and change["amount"] == str(audited["change_atoms"]) == str(cold_report["cold_balance"]["atoms"])
         and change["asset_hex"] == bytes(peer_output["asset"]).hex()
         and peer_output["amount"] == {"visibility": "visible", "value": str(audited["principal_atoms"])}
         and audited["auditor_proof_jobs"] == 0 and audited["auditor_financial_dispatch_counts"] == [0, 0],
         "S20_DETACHED_Q_P_SIGNED_ACCOUNTING")
    write_json(output / "result.json", {
        "schema": "cec-wallet-gui-s20-detached-q-audit-v1", "result": "PASS",
        "cold_desktop": cold_join, "selection_sha256": expected,
        "onward_observed_sha256": observed_sha, "signed_accounting_sha256": observed["audit_sha256"],
        "peer_result_sha256": digest(peer_result_path), "peer_receipt_sha256": peer_result["receipt_sha256"],
        "launcher_sha256": digest(Path(__file__).resolve()), "helper_sha256": args.helper_sha256,
        "accounting_sha256": digest(native_path),
        "original_id": observed["original_id"], "request_sha256": observed["request_sha256"],
        "candidate": onward["candidate"], "height": onward["height"],
        "q_writer_released": True, "q_actor_socket_absent": True, "network_namespace_isolated": True,
    })
    print(digest(output / "result.json"), flush=True)


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("backing", type=Path)
    parser.add_argument("--selection-sha256", required=True)
    parser.add_argument("--cold-sha256", required=True)
    parser.add_argument("--helper", required=True, type=Path)
    parser.add_argument("--helper-sha256", required=True)
    parser.add_argument("--version", type=int, default=1)
    args = parser.parse_args()
    need(args.version > 0 and all(HEX256.fullmatch(pin) for pin in
         (args.selection_sha256, args.cold_sha256, args.helper_sha256)), "S20_DETACHED_ARGUMENTS")
    run(args)


if __name__ == "__main__":
    try:
        main()
    except Refused as error:
        sys.exit(str(error))
